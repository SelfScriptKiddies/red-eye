# MCP matrix runner

`suite.py` runs the case matrix of
`docs/superpowers/specs/2026-11-26-red-eye-mcp-test-plan.md` (groups A
to E plus the soak) against one red-eye MCP endpoint.
`mcpc.py` is its raw JSON-RPC client (standard library only) and is
also usable alone:

    python3 red-eye-mcp/tests/matrix/mcpc.py --url URL --token-file F list
    python3 red-eye-mcp/tests/matrix/mcpc.py --url URL --token-file F call get_component_health '{}'
    python3 red-eye-mcp/tests/matrix/mcpc.py --url URL --token-file F ping

## Run

    make matrix URL=https://analyzer.example/mcp TOKEN_FILE=/secure/mcp.cred CAFILE=/secure/ca.pem OUT=/tmp/opencode/r-matrix/results.json

or directly:

    python3 red-eye-mcp/tests/matrix/suite.py --url https://analyzer.example/mcp --token-file /secure/mcp.cred --ca /secure/ca.pem --out results.json --report report.md

Exit code is 1 when a must case fails; skips never block. Empty `URL`
or `TOKEN_FILE` is a usage error; an empty `CAFILE` is ignored (the
system store is used).

## Credential files

One file per credential, holding exactly one line: the secret value,
nothing else. Create them on the Red Eye AI page (`/ai`, MCP column)
or through `POST /api/mcp/tokens`. Keep them outside every repository,
mode 600, and delete them after the run. The client reads the file at
run time, keeps the value in memory only, and never prints it; nothing
in this directory stores one.

- main credential: `--token-file` (Makefile `TOKEN_FILE`)
- expired credential: `--expired-token-file`, created with
  `expires_in_secs` 1 or a short TTL, for B5
- web session: `--cookie-file` is a curl cookie jar
  (`curl -c cookies.txt` after an operator login), for B4

## Issuing a caller token

A caller token is a row in the `mcp_token` table (`database/init/13_soc_mcp.sql`).
The MCP endpoint itself never checks a local table: the transport middleware
(`middleware` in `red-eye-mcp/src/auth.rs`) forwards every presented bearer to
`BackendClient::authorize` (`red-eye-mcp/src/backend.rs`), which POSTs it to
the backend route `POST /api/mcp/tokens/authz`. That route (`authz` in
`backend/src/api/mcp/tokens.rs`) is guarded by the MCP service credential
(`bearer::require_service_token` against the `mcp_service_token` setting),
looks up the SHA-256 hash of the presented value in `mcp_token`, and answers
401 for unknown, expired and revoked tokens alike.

Procedure, as of v0.3.9:

1. Open a web session: `POST /api/login` with body
   `{"password": "<the web login password>"}` (`login` in
   `backend/src/api/auth.rs`; the session identity is the "player" web
   login, there is no separate admin role). Keep the cookie jar: every
   token management handler (`list_tokens`, `create_token`, `revoke_token`,
   `set_capability` in `backend/src/api/mcp/tokens.rs`) extracts `Identity`,
   and `IdentityMiddleware` (`backend/src/lib.rs`) rejects anonymous calls.
2. Create the token: `POST /api/mcp/tokens` with body
   `{"name": "...", "capability": "read_only"|"full_control",
   "expires_in_secs": <seconds>}` (`create_token`). The answer is 201 with
   the plaintext `token`, shown once; only its SHA-256 hash is stored.
3. Revoke when done: `DELETE /api/mcp/tokens/{id}` (`revoke_token`, a soft
   revoke that sets `revoked_at`). `GET /api/mcp/tokens` lists tokens;
   `PUT /api/mcp/tokens/{id}/capability` (`set_capability`) changes the
   scope later.

Scopes are `read_only` and `full_control` (a CHECK constraint on the
`mcp_token.capability` column). `full_control` additionally requires the
backend setting `mcp_service_capability=full_control`, otherwise `create_token`
answers 409. TTL: `expires_in_secs` is optional; absent means the token never
expires; the cap is 365 days (`MAX_EXPIRY_SECS`), and a non-positive or
over-cap value is silently ignored, which also yields a never-expiring token.
At most 100 tokens may exist (`MAX_TOKENS`).

The `soc/mcp-service-token` is not a caller token:
`POST /api/soc/mcp-service-token/generate[?rotate=true]`
(`generate_mcp_service_token` in `backend/src/api/soc/api.rs`) mints the
bearer between the red-eye-mcp service and the backend - the service sends it
on every backend call (`red-eye-mcp/src/backend.rs`) and `/api/mcp/tokens/authz`
requires it. Its hash lives in `app_settings`, not in `mcp_token`, so presenting
it as a caller token matches no row and every MCP call ends in 401.

Example (no real credential in any of these lines):

    curl -c cookies.txt -X POST https://analyzer.example/api/login \
         -H 'Content-Type: application/json' \
         -d '{"password": "<the web login password>"}'
    curl -b cookies.txt -X POST https://analyzer.example/api/mcp/tokens \
         -H 'Content-Type: application/json' \
         -d '{"name": "matrix-run", "capability": "read_only", "expires_in_secs": 86400}'
    # 201 {"id": 42, "token": "<plaintext, shown once>", "capability": "read_only", ...}
    curl -b cookies.txt -X DELETE https://analyzer.example/api/mcp/tokens/42

## Arguments

| Flag | Meaning |
|---|---|
| `--url` | MCP endpoint, e.g. `https://analyzer.example/mcp` (required) |
| `--token-file` | main credential file (required) |
| `--expired-token-file` | credential the backend rejects as expired; B5 skips without it |
| `--api-base` | backend origin, e.g. `http://central:8000`; B4 creates and revokes a session-scoped credential there |
| `--cookie-file` | cookie jar for `--api-base`; B4 skips without either |
| `--allow-mutation` | unlock B7, B8, B10, D5, D6, which change the running stand |
| `--harness` | hand-run harness results, e.g. `E2=pass,E3=fail`; E2/E3 skip without it |
| `--soak N` | run the must case `SOAK` with N sequential calls, e.g. `--soak 600` |
| `--only` | comma-separated case ids, e.g. `A4,A5` |
| `--ca` | stand CA file for https; absent is the system store |
| `--out` | results JSON: `{case: {"status": ..., "output": ...}}` |
| `--report` | markdown report with one table per group |

## Case notes

- B4 needs `--api-base` and `--cookie-file`: it creates a read-only
  credential through the web session, initializes, revokes, and
  expects 401.
- B3 sends the credential inside tool arguments and the three
  prohibited query parameter names (`token=`, `access_token=`, `auth=`)
  one probe each; the evidence names them only by index so no result
  file ever contains the word.
- B9 saturates the per-token rate limit: up to one window of pings,
  then it waits for recovery. Run it when no other client shares the
  credential.
- B7 with `--allow-mutation` re-checks that every mutation name is
  rejected in a read_only process; the full_control-credential half of
  B7, B8, B10, D5 and D6 stay hand steps on the central (restart the
  service with a wrong service credential, read the MCP_AUDIT log
  lines, restart the MCP container, stop the backend).
- D1 and D4 stay curl steps by design.
- E1 is postponed; E4 builds `get_selected_streams` links from the
  origin of `--url`, so `MCP_PUBLIC_URL` of the server must match it.
- SOAK (must) runs only with `--soak N`: N sequential calls over
  list_services, search_streams paging, and the per-stream reads of
  the first row, 50 ms apart, sleeping `Retry-After` on every 429.
