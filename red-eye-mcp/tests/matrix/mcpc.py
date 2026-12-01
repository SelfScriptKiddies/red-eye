#!/usr/bin/env python3
"""Raw JSON-RPC client for the red-eye MCP streamable-http endpoint.

Standard library only. The bearer value is read from a file on first
use, is kept in memory only, and is never printed; __repr__ shows the
path, not the value.

CLI:
    python3 mcpc.py --url URL --token-file F list
    python3 mcpc.py --url URL --token-file F call TOOL JSON
    python3 mcpc.py --url URL --token-file F ping
"""

import argparse
import http.client
import json
import ssl
import sys

CLIENT_PROTOCOL = "2025-06-18"
REQUEST_TIMEOUT = 60.0


class Error(Exception):
    pass


class Headers(dict):
    """Case-insensitive read view over the response header list."""

    def __init__(self, items):
        super().__init__((str(k).lower(), v) for k, v in items)

    def get(self, key, default=None):
        return super().get(key.lower(), default)

    def __getitem__(self, key):
        return super().__getitem__(key.lower())

    def __contains__(self, key):
        return super().__contains__(key.lower())


def split_url(url):
    """scheme://host[:port]/path -> (scheme, host, port, path)."""
    if "://" not in url:
        raise Error("url must look like scheme://host[:port]/path")
    scheme, tail = url.split("://", 1)
    path = "/"
    if "/" in tail:
        tail, rest = tail.split("/", 1)
        path = "/" + rest
    host, sep, port_text = tail.partition(":")
    if not host:
        raise Error("url has no host")
    if scheme == "https":
        port = int(port_text) if sep and port_text else 443
    elif scheme == "http":
        port = int(port_text) if sep and port_text else 80
    else:
        raise Error("only http and https urls are supported")
    return scheme, host, port, path or "/"


def read_token(path):
    # A missing file means the client sends no Authorization header;
    # that is how the suite produces unauthenticated requests.
    try:
        with open(path, "r", encoding="utf-8") as handle:
            value = handle.read().strip()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise Error("cannot read credential file {}: {}".format(path, exc.strerror))
    return value or None


def parse_rpc(data, content_type=""):
    """JSON-RPC messages from an SSE or application/json body."""
    if not data:
        return []
    text = data.decode("utf-8", "replace")
    sse_markers = ("data:", "event:", "id:", "retry:", ":")
    if "text/event-stream" in content_type or text.lstrip().startswith(sse_markers):
        messages = []
        chunks = []
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("data:"):
                chunks.append(line[5:].strip())
            elif not line and chunks:
                _decode(chunks, messages)
        _decode(chunks, messages)
        return [m for m in messages if isinstance(m, dict)]
    try:
        value = json.loads(text)
    except ValueError:
        return []
    if isinstance(value, dict):
        return [value]
    return [v for v in value if isinstance(v, dict)]


def _decode(chunks, out):
    if not chunks:
        return
    try:
        out.append(json.loads("\n".join(chunks)))
    except ValueError:
        pass
    chunks.clear()


def pick(messages, request_id):
    for message in messages:
        if isinstance(message, dict) and message.get("id") == request_id:
            return message
    return messages[0] if messages else None


def rpc(client, method, params=None, request_id=None):
    """One JSON-RPC POST -> (http status, message dict or None)."""
    rid = client.next_id() if request_id is None else request_id
    body = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        body["params"] = params
    status, headers, data = client.raw("POST", body)
    messages = parse_rpc(data, headers.get("Content-Type", ""))
    return status, pick(messages, rid)


class Client:
    def __init__(self, url, token_file, ca=None):
        self.url = url
        self.token_file = token_file
        self.ca = ca
        self.session_id = None
        self.protocol = None
        self._scheme, self._host, self._port, self._path = split_url(url)
        self._token = None
        self._token_read = False
        self._next_id = 0
        self._init_status = None
        self._init_content_type = ""

    def __repr__(self):
        return "Client({!r}, token_file={!r})".format(self.url, self.token_file)

    @property
    def token(self):
        if not self._token_read:
            self._token = read_token(self.token_file)
            self._token_read = True
        return self._token

    def next_id(self):
        self._next_id += 1
        return self._next_id

    def _connect(self, timeout):
        if self._scheme == "https":
            context = ssl.create_default_context(cafile=self.ca)
            return http.client.HTTPSConnection(self._host, self._port, timeout=timeout, context=context)
        return http.client.HTTPConnection(self._host, self._port, timeout=timeout)

    def _base_headers(self, for_get=False):
        headers = {
            "Accept": "text/event-stream, application/json"
            if for_get
            else "application/json, text/event-stream",
        }
        value = self.token
        if value:
            headers["Authorization"] = "Bearer " + value
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        if self.protocol:
            headers["MCP-Protocol-Version"] = self.protocol
        return headers

    def raw(self, method, body=None, extra_headers=None):
        """One HTTP request -> (status, headers, body bytes).

        body is a dict (JSON-encoded here) or raw bytes.
        """
        headers = self._base_headers(for_get=method == "GET")
        payload = None
        if body is not None:
            # A JSON-RPC batch is a list; dicts and lists both encode.
            payload = body if isinstance(body, (bytes, bytearray)) else json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if extra_headers:
            headers.update(extra_headers)
        conn = self._connect(REQUEST_TIMEOUT)
        try:
            conn.request(method, self._path, body=payload, headers=headers)
            response = conn.getresponse()
            status = response.status
            resp_headers = Headers(response.getheaders())
            data = response.read()
            return status, resp_headers, data
        except OSError as exc:
            raise Error("{} {}: {}".format(method, self.url, exc))

    def initialize(self):
        body = {
            "jsonrpc": "2.0",
            "id": self.next_id(),
            "method": "initialize",
            "params": {
                "protocolVersion": CLIENT_PROTOCOL,
                "capabilities": {},
                "clientInfo": {"name": "mcpc", "version": "1"},
            },
        }
        status, headers, data = self.raw("POST", body)
        self._init_status = status
        self._init_content_type = headers.get("Content-Type", "")
        if status != 200:
            raise Error("initialize: HTTP {} {}".format(status, _short(data)))
        message = pick(parse_rpc(data, self._init_content_type), body["id"])
        if not message or "result" not in message:
            raise Error("initialize: no result in answer")
        result = message["result"]
        session = headers.get("Mcp-Session-Id")
        if not session:
            raise Error("initialize: no Mcp-Session-Id header")
        self.session_id = session
        self.protocol = result.get("protocolVersion") or CLIENT_PROTOCOL
        try:
            self.raw("POST", {"jsonrpc": "2.0", "method": "notifications/initialized"})
        except Error:
            pass
        return result

    def call(self, tool, arguments=None, request_id=None):
        params = {"name": tool, "arguments": arguments if arguments is not None else {}}
        rid = self.next_id() if request_id is None else request_id
        status, message = rpc(self, "tools/call", params, request_id=rid)
        if status != 200:
            raise Error("tools/call {}: HTTP {}".format(tool, status))
        if message is None:
            raise Error("tools/call {}: no message in answer".format(tool))
        return message

    def get_stream(self, read_timeout=20.0):
        """GET /mcp -> (status, content type, first bytes)."""
        headers = self._base_headers(for_get=True)
        conn = self._connect(read_timeout)
        try:
            conn.request("GET", self._path, headers=headers)
            response = conn.getresponse()
            status = response.status
            content_type = response.getheader("Content-Type") or ""
            first = b""
            try:
                first = response.read(1)
            except (OSError, http.client.HTTPException):
                first = b""
            if first:
                try:
                    if conn.sock is not None:
                        conn.sock.settimeout(0.3)
                    first += response.read(4095)
                except (OSError, http.client.HTTPException):
                    pass
            return status, content_type, first
        except OSError as exc:
            raise Error("GET {}: {}".format(self.url, exc))
        finally:
            conn.close()

    def close(self):
        if not self.session_id:
            return None
        status, _, _ = self.raw("DELETE", None)
        self.session_id = None
        self.protocol = None
        return status


def _short(data, limit=200):
    text = data.decode("utf-8", "replace").strip()
    text = "".join(c if 32 <= ord(c) < 127 else "?" for c in text)
    return text[:limit]


def main(argv=None):
    parser = argparse.ArgumentParser(description="Minimal red-eye MCP client")
    parser.add_argument("--url", required=True)
    parser.add_argument("--token-file", required=True)
    parser.add_argument("--ca", default=None)
    parser.add_argument("cmd", nargs="+", help="list | call TOOL JSON | ping")
    args = parser.parse_args(argv)
    client = Client(args.url, args.token_file, args.ca)
    try:
        client.initialize()
        if args.cmd[0] == "ping" and len(args.cmd) == 1:
            status, message = rpc(client, "ping")
            print(json.dumps(message, indent=2, sort_keys=True))
        elif args.cmd[0] == "list" and len(args.cmd) == 1:
            _, message = rpc(client, "tools/list")
            for tool in (message.get("result") or {}).get("tools") or []:
                print(tool.get("name"))
        elif args.cmd[0] == "call" and len(args.cmd) == 3:
            message = client.call(args.cmd[1], json.loads(args.cmd[2]))
            print(json.dumps(message, indent=2, sort_keys=True))
        else:
            parser.error("usage: list | call TOOL JSON | ping")
    except (Error, ValueError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
