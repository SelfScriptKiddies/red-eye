#!/usr/bin/env python3
"""MCP matrix runner: groups A to E of the red-eye MCP test plan.

Every case takes (client, env), returns an evidence line, or raises
Skip(reason). Nothing here holds or prints a credential value: the
bearer lives in the file given by --token-file and reaches only the
Authorization header.

Groups: A contract, B authorization, C protocol limits, D proxy path,
E harnesses, plus the soak case SOAK behind --soak N.
"""

import argparse
import http.client
import json
import os
import re
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mcpc

READ_ONLY_TOOLS = [
    "list_services",
    "list_agents",
    "search_streams",
    "search_text",
    "search_http",
    "search_grpc",
    "list_tags",
    "get_stream_summary",
    "get_stream_messages",
    "get_packet",
    "get_message_headers",
    "get_stream_tags",
    "get_jev_verdicts",
    "list_related_streams",
    "get_soc_result",
    "get_component_health",
    "get_selected_streams",
    "parse_url",
    "make_url",
]

MUTATION_TOOLS = [
    "create_service",
    "update_service",
    "delete_service",
    "set_service_agents",
    "set_agent_network_settings",
    "set_proxy_protection",
    "create_filter",
    "update_filter",
    "delete_filter",
    "set_filter_enabled",
    "remove_active_block",
]

MUTATION_PROBES = [
    ("create_filter", {"name": "matrix-probe"}),
    ("set_filter_enabled", {"name": "matrix-probe", "enable": True}),
    ("delete_service", {"name": "matrix-probe"}),
    ("remove_active_block", {"name": "matrix-probe"}),
    ("set_proxy_protection", {"name": "matrix-probe", "enable": True}),
    ("create_service", {"name": "matrix-probe", "port": 1, "protocol": "TCP"}),
]

UNKNOWN_ID = 999999999


class Skip(Exception):
    pass


class Fail(Exception):
    pass


class Case:
    def __init__(self, case_id, group, must, run):
        self.id = case_id
        self.group = group
        self.must = must
        self.run = run


# ----- shared helpers


def ensure_session(client):
    if not client.session_id:
        client.initialize()


def payload_of(message):
    """The parsed JSON inside a tools/call result."""
    result = (message or {}).get("result") or {}
    for block in result.get("content") or []:
        if isinstance(block, dict) and block.get("type") == "text":
            try:
                return json.loads(block.get("text") or "{}")
            except ValueError:
                return {}
    return {}


def error_of(message):
    return (message or {}).get("error")


def expect_error(notes, label, message, code, needle):
    error = error_of(message)
    if not error:
        raise Fail("{}: NO ERROR, result {}".format(label, _compact(message)))
    if error.get("code") != code:
        raise Fail("{}: code {} (want {})".format(label, error.get("code"), code))
    if needle not in str(error.get("message", "")):
        raise Fail("{}: message {!r} lacks {!r}".format(label, error.get("message"), needle))
    notes.append("{}: code {} with {!r}".format(label, error.get("code"), needle))


def _compact(value, limit=300):
    text = json.dumps(value, sort_keys=True, ensure_ascii=True)
    return text[:limit]


def first_row(client):
    message = client.call("search_streams", {"limit": 1})
    rows = payload_of(message)
    return rows[0] if isinstance(rows, list) and rows else None


def need_row(client):
    row = first_row(client)
    if row is None:
        raise Skip("no stream rows (search_streams is empty)")
    return row


def nested_arguments(levels):
    value = {}
    for _ in range(levels - 1):
        value = {"a": value}
    return value


def padded_ping(total_bytes):
    base = b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":""}}'
    pad = total_bytes - len(base)
    if pad < 0:
        raise Fail("padding target {} too small".format(total_bytes))
    return base.replace(b'""', b'"' + b"x" * pad + b'"')


def anon_client(client, env, token_file=None):
    return mcpc.Client(client.url, token_file or client.token_file + ".absent", env["ca"])


# ----- A. contract, read-only tools


def case_a1(client, env):
    result = client.initialize()
    notes = [
        "initialize: HTTP {}, content-type {}".format(
            client._init_status, client._init_content_type
        ),
        "Mcp-Session-Id present (len {})".format(len(client.session_id or "")),
        "protocolVersion={}".format(result.get("protocolVersion")),
    ]
    if client._init_status != 200:
        raise Fail("initialize: HTTP {}".format(client._init_status))
    if "text/event-stream" not in client._init_content_type:
        raise Fail("content-type {}".format(client._init_content_type))
    if not client.session_id:
        raise Fail("no Mcp-Session-Id header")
    if not result.get("protocolVersion"):
        raise Fail("empty protocolVersion")
    capabilities = result.get("capabilities") or {}
    if "tools" not in capabilities:
        raise Fail("capabilities has no tools key")
    return "; ".join(notes)


def case_a2(client, env):
    ensure_session(client)
    status, message = mcpc.rpc(client, "tools/list")
    if status != 200:
        raise Fail("tools/list: HTTP {}".format(status))
    if error_of(message):
        raise Fail("tools/list error {}".format(_compact(error_of(message))))
    tools = (message.get("result") or {}).get("tools") or []
    names = [t.get("name") for t in tools]
    notes = ["{} tools: {}".format(len(names), ",".join(names))]
    if names != READ_ONLY_TOOLS:
        raise Fail("tool names differ from the read-only list: {}".format(",".join(names)))
    extra = sorted(set(names) & set(MUTATION_TOOLS))
    if extra:
        raise Fail("mutation tools present: {}".format(",".join(extra)))
    return "; ".join(notes + ["no mutation tool name"])


def case_a3(client, env):
    ensure_session(client)
    row = need_row(client)
    stream_id = row.get("id")
    notes = []
    calls = [
        ("get_stream_summary", {"stream_id": stream_id}),
        ("get_stream_messages", {"stream_id": stream_id}),
        ("get_stream_tags", {"stream_id": stream_id}),
        ("get_jev_verdicts", {"stream_id": stream_id}),
        ("list_related_streams", {"stream_id": stream_id, "window_secs": 60}),
    ]
    message = client.call("get_stream_messages", {"stream_id": stream_id})
    if error_of(message):
        raise Fail("get_stream_messages: {}".format(_compact(error_of(message))))
    body = payload_of(message)
    packets = body.get("packets") or []
    if packets:
        calls.append(("get_packet", {"packet_id": packets[0].get("id")}))
    else:
        notes.append("no packet id in the stream")
    l7 = body.get("http_messages") or []
    if l7:
        calls.append(("get_message_headers", {"message_id": l7[0].get("id")}))
    else:
        notes.append("no message id in the stream")
    notes.append("get_soc_result not exercised: the row carries no result id")
    for name, args in calls:
        message = client.call(name, args)
        if error_of(message):
            raise Fail("{}: {}".format(name, _compact(error_of(message))))
        notes.append("{}: ok".format(name))
    return "; ".join(notes)


def case_a4(client, env):
    ensure_session(client)
    notes = []
    calls = [
        ("get_stream_summary", {"stream_id": UNKNOWN_ID}),
        ("get_stream_messages", {"stream_id": UNKNOWN_ID}),
        ("get_packet", {"packet_id": UNKNOWN_ID}),
        ("get_message_headers", {"message_id": UNKNOWN_ID}),
        ("get_stream_tags", {"stream_id": UNKNOWN_ID}),
        ("get_jev_verdicts", {"stream_id": UNKNOWN_ID}),
        ("list_related_streams", {"stream_id": UNKNOWN_ID}),
        ("get_soc_result", {"result_id": UNKNOWN_ID}),
    ]
    for name, args in calls:
        expect_error(notes, name, client.call(name, args), -32602, "not found")
    status, message = mcpc.rpc(client, "ping")
    if status != 200 or "result" not in (message or {}):
        raise Fail("next ping: HTTP {} {}".format(status, _compact(message)))
    notes.append("next ping: HTTP 200")
    return "; ".join(notes)


def case_a5(client, env):
    ensure_session(client)
    notes = []
    default = payload_of(client.call("search_streams", {}))
    if not isinstance(default, list) or len(default) > 20:
        raise Fail("default limit returned {} rows".format(len(default or [])))
    notes.append("default limit rows={}<=20".format(len(default)))
    capped = payload_of(client.call("search_streams", {"limit": 1000}))
    if not isinstance(capped, list) or len(capped) > 100:
        raise Fail("limit=1000 returned {} rows".format(len(capped or [])))
    notes.append("limit=1000 rows={}<=100".format(len(capped)))

    pages = [payload_of(client.call("search_streams", {"limit": 10})) or []]
    for _ in range(2):
        last = pages[-1][-1] if pages[-1] else None
        if not last:
            break
        pages.append(
            payload_of(
                client.call(
                    "search_streams",
                    {
                        "limit": 10,
                        "cursor_time": last.get("last_packet_time", 0),
                        "cursor_id": last.get("id", 0),
                    },
                )
            )
            or []
        )
    seen = [row.get("id") for page in pages for row in page]
    duplicates = len(seen) != len(set(seen))
    notes.append(
        "3 pages rows={} ids={} duplicates={}".format(
            [len(p) for p in pages], len(seen), duplicates
        )
    )
    if duplicates:
        raise Fail("duplicate ids across pages")

    row = default[0] if default else None
    filters = [
        ("service_id", {"service_id": (row.get("service_id") or 0) if row else 0}),
        (
            "service_name",
            {"service_name": (row.get("service_name") or "matrix-none") if row else "matrix-none"},
        ),
        (
            "agent_id",
            {"agent_id": (row.get("agent_id") or "matrix-none") if row else "matrix-none"},
        ),
        ("protocol", {"protocol": (row.get("protocol") or "TCP") if row else "TCP"}),
        ("favorite", {"favorite": True}),
        ("ip", {"ip": (row.get("src_ip") or "10.0.0.1") if row else "10.0.0.1"}),
        ("window", {"from_secs": 7200, "to_secs": 0}),
    ]
    failed = []
    for name, args in filters:
        message = client.call("search_streams", args)
        if error_of(message):
            failed.append("{} ({})".format(name, error_of(message).get("message")))
        else:
            notes.append("filter {}: ok".format(name))
    if failed:
        raise Fail("; ".join(failed))
    return "; ".join(notes)


def case_a6(client, env):
    ensure_session(client)
    row = need_row(client)
    body = payload_of(client.call("get_stream_messages", {"stream_id": row.get("id")}))
    packets = body.get("packets")
    if packets is None:
        raise Fail("no packets key in the answer")
    if not packets:
        raise Skip("the stream has no packets")
    stamps = [p.get("timestamp") for p in packets]
    unsorted = any(a > b for a, b in zip(stamps, stamps[1:]) if a is not None and b is not None)
    if unsorted:
        raise Fail("timestamps not non-decreasing: {}".format(stamps))
    missing = [p.get("id") for p in packets if "truncated" not in p]
    if missing:
        raise Fail("entries without truncated key: {}".format(missing))
    return "packets={} timestamps non-decreasing; all carry truncated".format(len(packets))


def case_a7(client, env):
    ensure_session(client)
    row = need_row(client)
    body = payload_of(
        client.call(
            "list_related_streams", {"stream_id": row.get("id"), "window_secs": 99999}
        )
    )
    if body.get("window_secs") != 3600:
        raise Fail("window_secs={} (want 3600)".format(body.get("window_secs")))
    return "window_secs 99999 clamped to {}".format(body.get("window_secs"))


def case_a8(client, env):
    ensure_session(client)
    row = need_row(client)
    message = client.call("get_jev_verdicts", {"stream_id": row.get("id")})
    if error_of(message):
        raise Fail("get_jev_verdicts: {}".format(_compact(error_of(message))))
    body = payload_of(message)
    if body != []:
        raise Fail("verdicts {} (want [])".format(_compact(body)))
    expect_error(
        [],
        "get_soc_result unknown id",
        client.call("get_soc_result", {"result_id": UNKNOWN_ID}),
        -32602,
        "not found",
    )
    return "verdicts of stream {}: []; soc unknown id: not found".format(row.get("id"))


def case_a9(client, env):
    ensure_session(client)
    body = payload_of(client.call("get_component_health", {}))
    for key in ("db", "health_state", "p95_ms", "mode"):
        if key not in body:
            raise Fail("missing key {}".format(key))
    mode = body.get("mode")
    if mode not in ("read_only", "full_control"):
        raise Fail("mode {} not in read_only/full_control".format(mode))

    offenders = []

    def scan(value):
        if isinstance(value, dict):
            for key, sub in value.items():
                if re.search(r"token|secret|password|key", key, re.IGNORECASE):
                    offenders.append(key)
                scan(sub)
        elif isinstance(value, list):
            for sub in value:
                scan(sub)

    scan(body)
    if offenders:
        raise Fail("suspicious keys: {}".format(",".join(sorted(set(offenders)))))
    return "keys db,health_state,p95_ms,mode present; mode={}; suspicious keys: none".format(mode)


def case_a10(client, env):
    ensure_session(client)
    notes = []
    short = client.call("search_text", {"q": "ab"})
    expect_error(notes, "two-character q", short, -32602, "pattern must be 3 to 128 ascii")
    wide = client.call("search_text", {"q": "flag", "from_secs": 361, "to_secs": 0})
    expect_error(notes, "six-minute window", wide, -32602, "window wider than five minutes")

    message = client.call("search_text", {"q": "HTTP/1.1"})
    if error_of(message):
        raise Fail("search_text: {}".format(_compact(error_of(message))))
    body = payload_of(message)
    items = body.get("items")
    if not isinstance(items, list):
        raise Fail("answer carries no items array: {}".format(_compact(body)))
    if not items or not body.get("hits"):
        raise Skip("no checker HTTP traffic in the window matched 'HTTP/1.1'")
    hit = items[0]
    for key in ("packet_id", "stream_id", "service_name", "timestamp", "snippet"):
        if key not in hit:
            raise Fail("hit without {}: {}".format(key, _compact(hit)))
    url = hit.get("url") or ""
    if "streams=" not in url or "packet=" not in url:
        raise Fail("url {!r} is not a packets link".format(url))
    notes.append(
        "q='HTTP/1.1': hits={} snippet={!r}".format(
            body.get("hits"), (hit.get("snippet") or "")[:60]
        )
    )
    notes.append("url={}".format(url))
    return "; ".join(notes)


def case_a11(client, env):
    ensure_session(client)
    notes = []
    empty = client.call("search_http", {})
    expect_error(
        notes,
        "search_http without filters",
        empty,
        -32602,
        "one of 'header', 'path', 'status' or 'status_class' is required",
    )
    message = client.call("search_http", {"path": "/"})
    if error_of(message):
        raise Fail("search_http: {}".format(_compact(error_of(message))))
    body = payload_of(message)
    items = body.get("items")
    if not isinstance(items, list):
        raise Fail("answer carries no items array: {}".format(_compact(body)))
    if not items:
        raise Skip("no parsed HTTP traffic matched path '/' in the window")
    hit = items[0]
    if hit.get("stream_id") is None:
        raise Fail("http hit without stream_id: {}".format(_compact(hit)))
    url = hit.get("url") or ""
    if "streams=" not in url:
        raise Fail("http url {!r} lacks the stream link".format(url))
    notes.append(
        "path='/': hits={} stream_id={} url={}".format(
            body.get("hits"), hit.get("stream_id"), url
        )
    )
    for args, label in (
        ({"path": "/", "status": 200}, "path+status=200"),
        ({"status_class": "2xx"}, "status_class=2xx"),
    ):
        message = client.call("search_http", args)
        if error_of(message):
            raise Fail("search_http {}: {}".format(label, _compact(error_of(message))))
        body = payload_of(message)
        rows = body.get("items") or []
        bad = [
            row.get("status_code")
            for row in rows
            if not isinstance(row.get("status_code"), int)
            or not 200 <= row.get("status_code") <= 299
        ]
        if bad:
            raise Fail("{}: non-2xx status codes {}".format(label, bad[:5]))
        notes.append("{}: hits={} all 2xx".format(label, body.get("hits")))
    return "; ".join(notes)


def case_a14(client, env):
    ensure_session(client)
    row = need_row(client)
    message = client.call("get_stream_summary", {"stream_id": row.get("id")})
    if error_of(message):
        raise Fail("get_stream_summary: {}".format(_compact(error_of(message))))
    segment = payload_of(message).get("segment")
    if not isinstance(segment, dict):
        raise Fail("no segment object in the summary")
    missing = [
        key
        for key in ("segment_index", "segment_count", "next_segment_id", "prev_segment_id")
        if key not in segment
    ]
    if missing:
        raise Fail("segment lacks: {}".format(",".join(missing)))
    count = segment.get("segment_count")
    if not isinstance(count, int) or count < 1:
        raise Fail("segment_count {!r} is not an integer >= 1".format(count))
    return "segment_index={} segment_count={} next={} prev={}".format(
        segment.get("segment_index"),
        count,
        segment.get("next_segment_id"),
        segment.get("prev_segment_id"),
    )


def case_a12(client, env):
    ensure_session(client)
    message = client.call("search_grpc", {"method": "/"})
    if error_of(message):
        raise Fail("search_grpc: {}".format(_compact(error_of(message))))
    body = payload_of(message)
    items = body.get("items")
    if not isinstance(items, list):
        raise Fail("answer carries no items array: {}".format(_compact(body)))
    if not items:
        raise Skip("the stand carries no gRPC traffic in the window")
    hit = items[0]
    if hit.get("stream_id") is None or not hit.get("method"):
        raise Fail("grpc hit without stream_id/method: {}".format(_compact(hit)))
    url = hit.get("url") or ""
    if "streams=" not in url:
        raise Fail("grpc url {!r} lacks the stream link".format(url))
    return "method='/': hits={} method={} stream_id={}".format(
        body.get("hits"), hit.get("method"), hit.get("stream_id")
    )


def case_a13(client, env):
    ensure_session(client)
    notes = []
    message = client.call("list_tags", {})
    if error_of(message):
        raise Fail("list_tags: {}".format(_compact(error_of(message))))
    tags = payload_of(message)
    if not isinstance(tags, list):
        raise Fail("list_tags returned {}".format(type(tags).__name__))
    notes.append("list_tags: {} definitions".format(len(tags)))
    if not tags:
        raise Skip("no tag definitions exist")
    tag = tags[0]
    for key in ("id", "name", "template_type", "action"):
        if key not in tag:
            raise Fail("tag without {}: {}".format(key, _compact(tag)))
    name = tag.get("name")
    message = client.call("search_streams", {"tag_name": name, "limit": 10})
    if error_of(message):
        raise Fail("search_streams tag_name: {}".format(_compact(error_of(message))))
    rows = payload_of(message)
    if not isinstance(rows, list):
        raise Fail("search_streams returned {}".format(type(rows).__name__))
    checked = 0
    for row in rows[:5]:
        stream_tags = payload_of(
            client.call("get_stream_tags", {"stream_id": row.get("id")})
        )
        names = [t.get("name") for t in (stream_tags or [])]
        if name not in names:
            raise Fail("stream {} lacks tag {!r}: {}".format(row.get("id"), name, names))
        checked += 1
    notes.append(
        "tag_name={!r}: {} rows, {} cross-checked".format(name, len(rows), checked)
    )
    return "; ".join(notes)


# ----- B. authorization


def case_b1(client, env):
    ensure_session(client)
    anon = anon_client(client, env)
    anon.session_id = client.session_id
    checks = []
    status, _, _ = anon.raw("POST", {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    checks.append(("initialize", status))
    status, _, _ = anon.raw("POST", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    checks.append(("tools/list", status))
    status, _, _ = anon.raw(
        "POST",
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "list_services", "arguments": {}}},
    )
    checks.append(("tools/call", status))
    status, _, _ = anon.raw("GET", None)
    checks.append(("GET", status))
    status, _, _ = anon.raw("DELETE", None)
    checks.append(("DELETE", status))
    bad = [name for name, status in checks if status != 401]
    if bad:
        raise Fail("not 401: {}".format(",".join("{}={}".format(n, s) for n, s in checks if s != 401)))
    return "; ".join("{} 401".format(name) for name, _ in checks)


def case_b2(client, env):
    ensure_session(client)
    variants = [
        ("garbage bearer", {"Authorization": "Bearer not-a-real-value-000"}),
        ("basic scheme", {"Authorization": "Basic YWJj"}),
        ("empty bearer", {"Authorization": "Bearer "}),
        ("other scheme", {"Authorization": "ABC def"}),
        ("no space", {"Authorization": "Bearervalue"}),
    ]
    notes = []
    for label, extra in variants:
        status, _, _ = client.raw("POST", {"jsonrpc": "2.0", "id": 1, "method": "ping"}, extra)
        notes.append("{}: {}".format(label, status))
        if status != 401:
            raise Fail("{}: HTTP {} (want 401)".format(label, status))
    return "; ".join(notes)


def case_b3(client, env):
    ensure_session(client)
    notes = []
    anon = anon_client(client, env)
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "list_services", "arguments": {"note": client.token}},
    }
    status, _, _ = anon.raw("POST", body)
    if status != 401:
        raise Fail("credential in arguments: HTTP {} (want 401)".format(status))
    notes.append("credential in arguments without header: 401")
    for index, name in enumerate(("token", "access_token", "auth"), start=1):
        probe = mcpc.Client(client.url + "?{}=probe".format(name), client.token_file, env["ca"])
        status, _, _ = probe.raw("POST", {"jsonrpc": "2.0", "id": 1, "method": "ping"})
        if status != 400:
            raise Fail("credential-bearing query name {} of 3: HTTP {} (want 400)".format(index, status))
        notes.append("credential-bearing query name {} of 3: 400".format(index))
    return "; ".join(notes)


def _cookie_header(path):
    pairs = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line.startswith("#HttpOnly_"):
                line = line[len("#HttpOnly_"):]
            elif not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) >= 7:
                pairs.append("{}={}".format(parts[5], parts[6]))
    return "; ".join(pairs)


def _api(api_base, method, path, body=None, cookie=None):
    scheme, host, port, _ = mcpc.split_url(api_base)
    if scheme == "https":
        import ssl

        conn = http.client.HTTPSConnection(host, port, timeout=30, context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(host, port, timeout=30)
    headers = {}
    if cookie:
        headers["Cookie"] = cookie
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    try:
        conn.request(method, path, body=data, headers=headers)
        response = conn.getresponse()
        raw = response.read()
        try:
            parsed = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            parsed = {}
        return response.status, parsed
    except OSError as exc:
        raise Fail("{} {}: {}".format(method, api_base, exc))
    finally:
        conn.close()


def case_b4(client, env):
    if not env["api_base"] or not env["cookie_file"]:
        raise Skip("needs --api-base and --cookie-file")
    cookie = _cookie_header(env["cookie_file"])
    if not cookie:
        raise Skip("the cookie file holds no cookies")
    status, body = _api(
        env["api_base"],
        "POST",
        "/api/mcp/tokens",
        {"name": "matrix-b4", "capability": "read_only", "expires_in_secs": 600},
        cookie,
    )
    if status != 201:
        raise Fail("create: HTTP {} {} (want 201 via a web session)".format(status, _compact(body)))
    credential = body.get("token")
    target_id = body.get("id")
    if not credential or target_id is None:
        raise Fail("create answer lacks fields")
    handle, path = tempfile.mkstemp(prefix="matrix-b4-")
    with os.fdopen(handle, "w", encoding="utf-8") as fobj:
        fobj.write(credential + "\n")
    try:
        probe = anon_client(client, env, token_file=path)
        try:
            probe.initialize()
            before = 200
        except mcpc.Error:
            before = "failed"
        status, _ = _api(env["api_base"], "DELETE", "/api/mcp/tokens/{}".format(target_id), None, cookie)
        if status != 200:
            raise Fail("revoke: HTTP {}".format(status))
        probe = anon_client(client, env, token_file=path)
        after_status, _, _ = probe.raw(
            "POST",
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
    finally:
        os.remove(path)
    if before != 200:
        raise Fail("initialize before revoke: {}".format(before))
    if after_status != 401:
        raise Fail("initialize after revoke: HTTP {} (want 401)".format(after_status))
    return "session-scoped credential: initialize 200; after revoke: initialize 401"


def case_b5(client, env):
    if not env["expired"]:
        raise Skip("no expired credential file given (see README)")
    probe = mcpc.Client(client.url, env["expired"], env["ca"])
    status, _, _ = probe.raw(
        "POST",
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": mcpc.CLIENT_PROTOCOL,
                "capabilities": {},
                "clientInfo": {"name": "mcpc", "version": "1"},
            },
        },
    )
    if status != 401:
        raise Fail("expired credential initialize: HTTP {} (want 401)".format(status))
    return "expired credential initialize: 401"


def case_b6(client, env):
    ensure_session(client)
    notes = []
    for name, args in MUTATION_PROBES:
        expect_error(notes, name, client.call(name, args), -32602, "full_control")
    return "; ".join(notes)


def case_b7(client, env):
    if not env["allow_mutation"]:
        raise Skip("needs --allow-mutation (mutates the running stand)")
    ensure_session(client)
    notes = ["process is read_only: mutation names must stay rejected"]
    for name, args in MUTATION_PROBES:
        expect_error(notes, name, client.call(name, args), -32602, "full_control")
    notes.append("the full_control-credential half needs a full_control stand, by hand")
    return "; ".join(notes)


def case_b8(client, env):
    if not env["allow_mutation"]:
        raise Skip("needs --allow-mutation (mutates the running stand)")
    raise Skip("run by hand on the central: restart the service with a wrong service credential, expect 401 and the log line")


def case_b10(client, env):
    if not env["allow_mutation"]:
        raise Skip("needs --allow-mutation (mutates the running stand)")
    raise Skip("run by hand on the central: read the MCP_AUDIT log lines of the rejected mutations above")


def case_b9(client, env):
    ensure_session(client)
    count = 0
    status = 200
    headers = None
    while count < 900:
        count += 1
        status, headers, _ = client.raw(
            "POST", {"jsonrpc": "2.0", "id": client.next_id(), "method": "ping"}
        )
        if status != 200:
            break
        time.sleep(0.01)
    if status == 200:
        raise Fail("no non-200 within 900 pings")
    if status != 429:
        raise Fail("first non-200 is HTTP {} (want 429)".format(status))
    raw_retry = headers.get("retry-after") if headers else None
    try:
        retry_after = int(str(raw_retry).strip())
    except (TypeError, ValueError):
        retry_after = None
    if retry_after is None or retry_after < 1:
        raise Fail("retry-after {!r} is not an integer >= 1".format(raw_retry))
    notes = ["429 at ping {} with retry-after={}".format(count, retry_after)]
    started = time.monotonic()
    deadline = started + retry_after + 5.0
    recovered = None
    while time.monotonic() < deadline:
        time.sleep(2.0)
        status, _, _ = client.raw(
            "POST", {"jsonrpc": "2.0", "id": client.next_id(), "method": "ping"}
        )
        if status == 200:
            recovered = time.monotonic() - started
            break
    if recovered is None:
        raise Fail("no 200 within retry-after + 5 s")
    notes.append("200 recovered in {:.1f} s".format(recovered))
    notes.append("address part: skip (needs a second source address)")
    return "; ".join(notes)


# ----- C. protocol limits


def case_c1(client, env):
    ensure_session(client)
    anon = anon_client(client, env)
    notes = []
    bodies = [
        ("truncated json", b'{"jsonrpc":"2.0","id":1,"meth'),
        ("text with json content type", b"hello world"),
        ("trailing garbage", b'{"jsonrpc":"2.0","id":1,"method":"ping"}xyz'),
    ]
    for label, body in bodies:
        status, _, _ = client.raw("POST", body)
        notes.append("{}: {}".format(label, status))
        if status != 400:
            raise Fail("{}: HTTP {} (want 400)".format(label, status))
    status, _, _ = anon.raw("POST", b'{"jsonrpc":"2.0","id":1,"meth')
    notes.append("truncated json without authorization: {}".format(status))
    if status != 401:
        raise Fail("without authorization: HTTP {} (want 401)".format(status))
    return "; ".join(notes)


def case_c2(client, env):
    ensure_session(client)
    notes = []
    for label, body in [
        ("jsonrpc 1.0", {"jsonrpc": "1.0", "id": 901, "method": "ping"}),
        ("jsonrpc missing", {"id": 902, "method": "ping"}),
    ]:
        status, headers, data = client.raw("POST", body)
        ctype = headers.get("Content-Type", "")
        message = mcpc.pick(mcpc.parse_rpc(data, ctype), body["id"])
        error = error_of(message)
        notes.append("{}: HTTP {} {} code {}".format(label, status, ctype, (error or {}).get("code")))
        if status != 200:
            raise Fail("{}: HTTP {} (want 200)".format(label, status))
        if "application/json" not in ctype:
            raise Fail("{}: content-type {}".format(label, ctype))
        if not error or error.get("code") != -32600:
            raise Fail("{}: error {}".format(label, _compact(error)))
    status, message = mcpc.rpc(client, "bogus/method")
    error = error_of(message)
    notes.append("unknown method: code {}".format((error or {}).get("code")))
    if status != 200 or not error or error.get("code") != -32601:
        raise Fail("unknown method: HTTP {} error {}".format(status, _compact(error)))
    return "; ".join(notes)


def case_c3(client, env):
    ensure_session(client)
    status, _, data = client.raw(
        "POST",
        {"jsonrpc": "2.0", "id": 1, "method": "ping"},
        {"MCP-Protocol-Version": "1999-01-01"},
    )
    if status != 400:
        raise Fail("HTTP {} (want 400), body {}".format(status, mcpc._short(data)))
    return "protocol version 1999-01-01 on an open session: 400"


def case_c4(client, env):
    ensure_session(client)
    batch = [
        {"jsonrpc": "2.0", "id": 1, "method": "ping"},
        {"jsonrpc": "2.0", "id": 2, "method": "bogus/method"},
    ]
    status, headers, data = client.raw("POST", batch)
    ctype = headers.get("Content-Type", "")
    try:
        body = json.loads(data.decode("utf-8", "replace"))
    except ValueError:
        body = None
    error = error_of(body) if isinstance(body, dict) else None
    if status != 200:
        raise Fail("HTTP {} (want 200), body {}".format(status, mcpc._short(data)))
    if "application/json" not in ctype:
        raise Fail("content-type {}".format(ctype))
    if not error or error.get("code") != -32600:
        raise Fail("error {}".format(_compact(body)))
    if "batch" not in str(error.get("message", "")):
        raise Fail("message {!r} lacks batch".format(error.get("message")))
    return "two-element batch: HTTP {} {} code {} mentions batch".format(status, ctype, error.get("code"))


def case_c5(client, env):
    ensure_session(client)
    notes = []
    for size, want in ((524288, 413), (262145, 413), (262144, 200)):
        status, headers, data = client.raw("POST", padded_ping(size))
        notes.append("{} bytes: {}".format(size, status))
        if status != want:
            raise Fail("{} bytes: HTTP {} (want {})".format(size, status, want))
    return "; ".join(notes)


def case_c6(client, env):
    ensure_session(client)
    notes = []
    for levels, want in ((14, 400), (11, 400), (10, 200)):
        body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "get_component_health",
                "arguments": nested_arguments(levels),
            },
        }
        status, _, _ = client.raw("POST", body)
        notes.append("arguments nested {}: {}".format(levels, status))
        if status != want:
            raise Fail("arguments nested {}: HTTP {} (want {})".format(levels, status, want))
    return "; ".join(notes)


def case_c12(client, env):
    ensure_session(client)
    status, message = mcpc.rpc(client, "ping")
    result = (message or {}).get("result")
    if status != 200 or result != {}:
        raise Fail("ping: HTTP {} result {}".format(status, _compact(result)))
    notes = ["ping: 200 result {{}}"]

    fresh = mcpc.Client(client.url, client.token_file, env["ca"])
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": mcpc.CLIENT_PROTOCOL,
            "capabilities": {},
            "clientInfo": {"name": "mcpc", "version": "1"},
        },
    }
    status, headers, _ = fresh.raw("POST", body)
    session = headers.get("Mcp-Session-Id")
    if status != 200 or not session:
        raise Fail("fresh initialize: HTTP {} session {}".format(status, bool(session)))
    fresh.session_id = session
    fresh.protocol = mcpc.CLIENT_PROTOCOL
    status, message = mcpc.rpc(fresh, "tools/list")
    tools = ((message or {}).get("result") or {}).get("tools") or []
    fresh.close()
    if status != 200 or not tools:
        raise Fail("tools/list without the notification: HTTP {} tools {}".format(status, len(tools)))
    notes.append("tools/list without notifications/initialized: 200, {} tools".format(len(tools)))
    return "; ".join(notes)


def case_c13(client, env):
    ensure_session(client)
    notes = []
    for method in ("PUT", "PATCH", "OPTIONS"):
        body = None if method == "OPTIONS" else {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        status, headers, _ = client.raw(method, body)
        allow = headers.get("Allow")
        notes.append("{}: {} allow={}".format(method, status, allow))
        if status != 405:
            raise Fail("{}: HTTP {} (want 405)".format(method, status))
        if not allow:
            raise Fail("{}: no Allow header".format(method))
    return "; ".join(notes)


# ----- D. through the proxy


def case_d1(client, env):
    raise Skip("run curl by hand")


def case_d2(client, env):
    ensure_session(client)
    status, content_type, chunk = client.get_stream(read_timeout=20.0)
    if status != 200:
        raise Fail("HTTP {}".format(status))
    if "text/event-stream" not in content_type:
        raise Fail("content-type {}".format(content_type))
    if not chunk:
        raise Fail("no first chunk within 20 s")
    return "GET: 200 {}, first chunk {} bytes".format(content_type, len(chunk))


def case_d3(client, env):
    anon = anon_client(client, env)
    status, _, _ = anon.raw("POST", padded_ping(1048577))
    if status != 413:
        raise Fail("HTTP {} (want 413)".format(status))
    return "1048577 bytes without authorization: 413"


def case_d4(client, env):
    raise Skip("no natural slow call")


def case_d5(client, env):
    if not env["allow_mutation"]:
        raise Skip("needs --allow-mutation (mutates the running stand)")
    raise Skip("run by hand on the central: restart the MCP container, expect the old session to fail and a reconnect to succeed")


def case_d6(client, env):
    if not env["allow_mutation"]:
        raise Skip("needs --allow-mutation (mutates the running stand)")
    raise Skip("run by hand on the central: stop the backend, expect MCP errors but a live service, then recover")


def case_d7(client, env):
    ensure_session(client)
    notes = []
    status, _, _ = client.raw(
        "POST", {"jsonrpc": "2.0", "id": 1, "method": "ping"}, {"Content-Type": "text/plain"}
    )
    notes.append("text/plain: {}".format(status))
    if status != 415:
        raise Fail("text/plain: HTTP {} (want 415)".format(status))
    status, _, _ = client.raw(
        "POST", {"jsonrpc": "2.0", "id": 1, "method": "ping"}, {"Accept": "application/json"}
    )
    notes.append("accept without event-stream: {}".format(status))
    if status != 406:
        raise Fail("accept without event-stream: HTTP {} (want 406)".format(status))
    return "; ".join(notes)


# ----- E. harnesses


def case_e1(client, env):
    raise Skip("Claude Code postponed")


def _harness_case(name):
    def run(client, env):
        value = env["harness"].get(name)
        if value is None:
            raise Skip("no harness result given")
        if value == "pass":
            return "harness result given: pass"
        if value == "skip":
            raise Skip("harness result given: skip")
        raise Fail("harness result given: {}".format(value))

    return run


def case_e4(client, env):
    ensure_session(client)
    rows = payload_of(client.call("search_streams", {"limit": 3})) or []
    if len(rows) < 3:
        raise Skip("needs three stream rows, found {}".format(len(rows)))
    origin = env["origin"]
    ids = ",".join(str(row.get("id")) for row in rows)
    notes = []
    message = client.call(
        "get_selected_streams", {"url": "{}/packets?streams={}".format(origin, ids)}
    )
    if error_of(message):
        raise Fail("three real ids: {}".format(_compact(error_of(message))))
    body = payload_of(message)
    if len(body.get("streams") or []) != 3:
        raise Fail("streams {} (want 3)".format(_compact(body)))
    notes.append("three real ids -> {} streams".format(len(body.get("streams"))))
    expect_error(
        notes,
        "foreign origin",
        client.call(
            "get_selected_streams",
            {"url": "https://foreign.example.invalid/packets?streams={}".format(ids)},
        ),
        -32602,
        "not the configured Red Eye origin",
    )
    thirty = ",".join(str(900000 + i) for i in range(1, 31))
    expect_error(
        notes,
        "30 ids",
        client.call(
            "get_selected_streams", {"url": "{}/packets?streams={}".format(origin, thirty)}
        ),
        -32602,
        "25",
    )
    mixed = payload_of(
        client.call(
            "get_selected_streams",
            {"url": "{}/packets?streams={},{}".format(origin, rows[0].get("id"), UNKNOWN_ID)},
        )
    )
    failed = {entry.get("stream_id") for entry in mixed.get("failed_ids") or []}
    if UNKNOWN_ID not in failed:
        raise Fail("unknown id not in failed_ids: {}".format(_compact(mixed)))
    notes.append("unknown id {} in failed_ids".format(UNKNOWN_ID))
    return "; ".join(notes)


def case_e5(client, env):
    ensure_session(client)
    expect_error(
        [],
        "create_filter with reason and confirm",
        client.call(
            "create_filter",
            {"name": "matrix-probe", "reason": "matrix probe", "confirm": True},
        ),
        -32602,
        "full_control",
    )
    return "create_filter with reason and confirm true: rejected with full_control"


# ----- soak


def case_soak(client, env):
    ensure_session(client)
    target = env["soak"]
    state = {"i": 0, "cursor": None, "sid": None}

    def next_call():
        kind = ["list_services", "search_streams", "get_stream_summary",
                "get_stream_messages", "get_stream_tags"][state["i"] % 5]
        state["i"] += 1
        if kind == "list_services":
            return kind, {}
        if kind == "search_streams":
            args = {"limit": 20}
            if state["cursor"]:
                args.update(state["cursor"])
            return kind, args
        return kind, {"stream_id": state["sid"] or 0}

    ok = count_429 = count_500 = missing = attempts = 0
    started = time.monotonic()
    while ok < target and attempts < target * 3 and time.monotonic() - started < 1200:
        attempts += 1
        name, args = next_call()
        body = {
            "jsonrpc": "2.0",
            "id": client.next_id(),
            "method": "tools/call",
            "params": {"name": name, "arguments": args},
        }
        status, headers, data = client.raw("POST", body)
        if status == 200:
            ok += 1
            message = mcpc.pick(mcpc.parse_rpc(data, headers.get("Content-Type", "")), body["id"])
            rows = payload_of(message)
            if name == "search_streams" and isinstance(rows, list):
                if rows:
                    state["sid"] = rows[0].get("id")
                    last = rows[-1]
                    state["cursor"] = {
                        "cursor_time": last.get("last_packet_time", 0),
                        "cursor_id": last.get("id", 0),
                    }
                else:
                    state["cursor"] = None
            time.sleep(0.05)
        elif status == 429:
            count_429 += 1
            raw_retry = headers.get("retry-after")
            try:
                retry_after = int(str(raw_retry).strip())
            except (TypeError, ValueError):
                retry_after = None
            if retry_after is None:
                missing += 1
                time.sleep(2.0)
            else:
                time.sleep(min(retry_after, 130))
        else:
            if status >= 500:
                count_500 += 1
            time.sleep(0.05)

    line = "calls={} 500={} 429={} retry_after_missing={}".format(ok, count_500, count_429, missing)
    if count_500:
        raise Fail(line)
    if missing:
        raise Fail(line)
    if ok < target:
        raise Fail(line)
    return line


CASES = [
    Case("A1", "A", True, case_a1),
    Case("A2", "A", True, case_a2),
    Case("A3", "A", True, case_a3),
    Case("A4", "A", True, case_a4),
    Case("A5", "A", True, case_a5),
    Case("A6", "A", True, case_a6),
    Case("A7", "A", True, case_a7),
    Case("A8", "A", True, case_a8),
    Case("A9", "A", True, case_a9),
    Case("A10", "A", True, case_a10),
    Case("A11", "A", True, case_a11),
    Case("A12", "A", True, case_a12),
    Case("A13", "A", True, case_a13),
    Case("A14", "A", True, case_a14),
    Case("B1", "B", True, case_b1),
    Case("B2", "B", True, case_b2),
    Case("B3", "B", True, case_b3),
    Case("B4", "B", True, case_b4),
    Case("B5", "B", True, case_b5),
    Case("B6", "B", True, case_b6),
    Case("B7", "B", True, case_b7),
    Case("B8", "B", True, case_b8),
    Case("B9", "B", True, case_b9),
    Case("B10", "B", True, case_b10),
    Case("C1", "C", True, case_c1),
    Case("C2", "C", True, case_c2),
    Case("C3", "C", True, case_c3),
    Case("C4", "C", True, case_c4),
    Case("C5", "C", True, case_c5),
    Case("C6", "C", True, case_c6),
    Case("C12", "C", False, case_c12),
    Case("C13", "C", False, case_c13),
    Case("D1", "D", True, case_d1),
    Case("D2", "D", True, case_d2),
    Case("D3", "D", True, case_d3),
    Case("D4", "D", True, case_d4),
    Case("D5", "D", True, case_d5),
    Case("D6", "D", True, case_d6),
    Case("D7", "D", True, case_d7),
    Case("E1", "E", True, case_e1),
    Case("E2", "E", True, _harness_case("E2")),
    Case("E3", "E", True, _harness_case("E3")),
    Case("E4", "E", True, case_e4),
    Case("E5", "E", True, case_e5),
]

SOAK = Case("SOAK", "S", True, case_soak)


def run_case(case, client, env):
    try:
        line = case.run(client, env)
        return "pass", (line or "ok")[:2000]
    except Skip as exc:
        return "skip", str(exc)[:2000]
    except Fail as exc:
        return "fail", str(exc)[:2000]
    except Exception as exc:  # noqa: BLE001 - every surprise is a case failure
        return "fail", "{}: {}".format(type(exc).__name__, exc)[:2000]


def write_report(path, results, selected, counts):
    lines = ["# MCP matrix results", "", "Times are UTC; statuses: pass, fail, skip.", ""]
    for group in sorted({case.group for case in selected}):
        cases = [case for case in selected if case.group == group]
        title = {"S": "Soak"}.get(group, group)
        lines.append("## {}".format(title))
        lines.append("")
        lines.append("| Id | Must | Status | Output |")
        lines.append("|---|---|---|---|")
        for case in cases:
            entry = results[case.id]
            out = entry["output"].replace("|", "\\|").replace("\n", "; ")
            lines.append(
                "| {} | {} | {} | {} |".format(
                    case.id, "yes" if case.must else "no", entry["status"], out
                )
            )
        lines.append("")
    lines.append(
        "Counts: pass={pass} fail={fail} skip={skip}".format(**counts)
    )
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description="red-eye MCP matrix runner")
    parser.add_argument("--url", default="", help="MCP endpoint, e.g. https://host/mcp")
    parser.add_argument("--token-file", default="", help="file holding one bearer line")
    parser.add_argument("--expired-token-file", default="", help="credential that the backend rejects as expired")
    parser.add_argument("--api-base", default="", help="backend origin for B4, e.g. http://host:8000")
    parser.add_argument("--cookie-file", default="", help="curl cookie jar with the web session, for B4")
    parser.add_argument("--allow-mutation", action="store_true", help="unlock cases that change the running stand (B7, B8, B10, D5, D6)")
    parser.add_argument("--harness", default="", help="hand-run harness results, e.g. E2=pass,E3=fail")
    parser.add_argument("--soak", type=int, default=0, help="run case SOAK with N calls, e.g. 600")
    parser.add_argument("--only", default="", help="comma-separated case ids, e.g. A4,A5")
    parser.add_argument("--ca", default="", help="CA file for https; absent is the system store")
    parser.add_argument("--out", default="", help="results JSON path")
    parser.add_argument("--report", default="", help="markdown report path")
    args = parser.parse_args(argv)

    if not args.url or not args.token_file:
        parser.print_usage(sys.stderr)
        print("matrix: --url and --token-file are required", file=sys.stderr)
        return 2

    harness = {}
    for part in filter(None, (s.strip() for s in args.harness.split(","))):
        name, sep, value = part.partition("=")
        if not sep or value not in ("pass", "fail", "skip"):
            print("matrix: bad --harness entry {!r} (want ID=pass|fail|skip)".format(part), file=sys.stderr)
            return 2
        harness[name] = value
    only = {s.strip() for s in args.only.split(",") if s.strip()}

    scheme, host, port, _ = mcpc.split_url(args.url)
    default_port = 443 if scheme == "https" else 80
    authority = host if port == default_port else "{}:{}".format(host, port)
    env = {
        "origin": "{}://{}".format(scheme, authority),
        "ca": args.ca or None,
        "expired": args.expired_token_file or None,
        "api_base": args.api_base or None,
        "cookie_file": args.cookie_file or None,
        "allow_mutation": args.allow_mutation,
        "harness": harness,
        "soak": args.soak,
    }

    selected = list(CASES)
    if args.soak > 0:
        selected.append(SOAK)
    if only:
        selected = [case for case in selected if case.id in only]
    if not selected:
        print("matrix: no case selected by --only", file=sys.stderr)
        return 2

    client = mcpc.Client(args.url, args.token_file, env["ca"])
    results = {}
    counts = {"pass": 0, "fail": 0, "skip": 0}
    must_fail = False
    for case in selected:
        status, output = run_case(case, client, env)
        results[case.id] = {"status": status, "output": output}
        counts[status] += 1
        if case.must and status == "fail":
            must_fail = True
        print("{} {}".format(case.id, status))

    print(
        "groups {groups}: pass={pass} fail={fail} skip={skip}".format(
            groups=",".join(sorted({c.group for c in selected})), **counts
        )
    )
    if args.out:
        parent = os.path.dirname(os.path.abspath(args.out))
        os.makedirs(parent, exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(results, handle, indent=1, sort_keys=True, ensure_ascii=True)
            handle.write("\n")
    if args.report:
        parent = os.path.dirname(os.path.abspath(args.report))
        os.makedirs(parent, exist_ok=True)
        write_report(args.report, results, selected, counts)
    return 1 if must_fail else 0


if __name__ == "__main__":
    sys.exit(main())
