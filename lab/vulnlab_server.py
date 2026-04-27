"""
Local vulnerable web lab used to validate VulnScan Pro safely.
"""

from __future__ import annotations

import threading
import urllib.parse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


COOKIE_HEADER = "cookiesession1=lab-session; Path=/"


class VulnLabHandler(BaseHTTPRequestHandler):
    server_version = "VulnLab/1.0"

    def do_GET(self):  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/":
            body = f"""
            <html>
              <body>
                <h1>VulnScan Validation Lab</h1>
                <form action="/search" method="GET">
                  <input type="text" name="q" value="safe">
                  <button type="submit">Search</button>
                </form>
                <form action="/login" method="POST">
                  <input type="text" name="username" value="admin">
                  <input type="password" name="password" value="secret">
                  <button type="submit">Login</button>
                </form>
                <form action="/template" method="GET">
                  <input type="text" name="name" value="guest">
                  <button type="submit">Template</button>
                </form>
                <a href="/api/users?id=1">Users API</a>
                <a href="/download?file=note.txt">Download</a>
                <a href="/redir?next=/dashboard">Redirect</a>
                <a href="/fetch?url=http://example.com">Fetch</a>
                <a href="/template?name=guest">Template Link</a>
                <script src="/static/app.js"></script>
              </body>
            </html>
            """
            self._send_html(body, cookie=True, cors=True)
            return

        if parsed.path == "/search":
            payload = query.get("q", [""])[0]
            self._send_html(f"<html><body>Search results for: {payload}</body></html>")
            return

        if parsed.path == "/template":
            name = query.get("name", ["guest"])[0]
            if name in {"{{7*7}}", "${7*7}"}:
                rendered = "49"
            else:
                rendered = name
            self._send_html(f"<html><body>Template output: {rendered}</body></html>")
            return

        if parsed.path == "/api/users":
            user_id = query.get("id", ["1"])[0]
            if _looks_like_sqli(user_id):
                self._send_html("<html><body>SQLSTATE[42000]: syntax error or access violation</body></html>")
            else:
                self._send_html(f"<html><body>User {user_id}</body></html>")
            return

        if parsed.path == "/download":
            requested = query.get("file", ["note.txt"])[0]
            if "../" in requested or "etc/passwd" in requested.lower():
                self._send_text("root:x:0:0:root:/root:/bin/bash\n")
            else:
                self._send_text("safe file contents\n")
            return

        if parsed.path == "/redir":
            location = query.get("next", ["/"])[0]
            self.send_response(302)
            self.send_header("Location", location)
            self.end_headers()
            return

        if parsed.path == "/fetch":
            target = query.get("url", [""])[0]
            if any(indicator in target for indicator in ("169.254.169.254", "127.0.0.1", "localhost")):
                self._send_text("ami-id: ami-123456\ninstance-id: i-abcdef\n")
            else:
                self._send_text("external fetch ok\n")
            return

        if parsed.path == "/.git/HEAD":
            self._send_text("ref: refs/heads/main\n")
            return

        if parsed.path == "/.env":
            self._send_text("SECRET_KEY=lab-secret\nDATABASE_URL=postgres://lab:lab@db/internal\n")
            return

        if parsed.path == "/static/app.js":
            body = "console.log('validation lab');\n//# sourceMappingURL=/static/app.js.map\n"
            self._send_text(body, content_type="application/javascript")
            return

        if parsed.path == "/static/app.js.map":
            self._send_text('{"version":3,"sources":["src/app.ts"],"names":[],"mappings":""}', content_type="application/json")
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self):  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        content_length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(content_length).decode("utf-8", errors="replace")
        data = urllib.parse.parse_qs(raw_body)

        if parsed.path == "/login":
            username = data.get("username", [""])[0]
            password = data.get("password", [""])[0]
            if _looks_like_sqli(username) or _looks_like_sqli(password):
                self._send_html("<html><body>SQLSTATE[42000]: syntax error or access violation</body></html>")
                return
            self._send_html(f"<html><body>Welcome {username}</body></html>")
            return

        self.send_response(404)
        self.end_headers()

    def do_OPTIONS(self):  # noqa: N802
        self.send_response(204)
        self.send_header("Allow", "GET, POST, PUT, TRACE, OPTIONS")
        self.end_headers()

    def do_TRACE(self):  # noqa: N802
        header_value = self.headers.get("X-VulnScan-Trace", "")
        self._send_text(f"TRACE / HTTP/1.1\r\nX-VulnScan-Trace: {header_value}\r\n", content_type="message/http")

    def log_message(self, format, *args):  # noqa: A003
        return

    def _send_html(self, body: str, *, cookie: bool = False, cors: bool = False):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if cookie:
            self.send_header("Set-Cookie", COOKIE_HEADER)
        if cors:
            self.send_header("Access-Control-Allow-Origin", "https://evil.example")
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def _send_text(self, body: str, *, content_type: str = "text/plain; charset=utf-8"):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))


def create_lab_server(host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), VulnLabHandler)


@contextmanager
def run_lab_server(host: str = "127.0.0.1", port: int = 0):
    server = create_lab_server(host, port)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://{host}:{server.server_address[1]}/"
        yield server, thread, base_url
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _looks_like_sqli(value: str) -> bool:
    lowered = value.lower()
    return any(token in lowered for token in ("'", " or ", " union ", "--", "waitfor"))
