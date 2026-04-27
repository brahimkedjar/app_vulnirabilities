import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from engine.web_scanner import WebScanner


class ScannerFixtureHandler(BaseHTTPRequestHandler):
    server_version = "Fixture/1.0"
    seen_scan_keys = []
    seen_cookies = []

    def do_GET(self):
        if self.path == "/":
            self.__class__.seen_scan_keys.append(self.headers.get("X-Scan-Key"))
            self.__class__.seen_cookies.append(self.headers.get("Cookie", ""))
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            origin = self.headers.get("Origin")
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            self.wfile.write(
                f"""
                <html>
                  <body>
                    <a href="/next">next</a>
                    <script src="http://127.0.0.1:{self.server.server_address[1]}/static/app.js"></script>
                    <form action="http://127.0.0.1:{self.server.server_address[1]}/login" method="POST">
                      <input type="password" name="password">
                    </form>
                  </body>
                </html>
                """.encode("utf-8")
            )
            return
        if self.path == "/.git/HEAD":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"ref: refs/heads/main\n")
            return
        if self.path == "/.svn/entries":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"10\nsvn\nrepo\n")
            return
        if self.path == "/robots.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"User-agent: *\nDisallow: /admin\nDisallow: /private\n")
            return
        if self.path == "/backup.zip":
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.end_headers()
            self.wfile.write(b"PK\x03\x04backup")
            return
        if self.path == "/crossdomain.xml":
            self.send_response(200)
            self.send_header("Content-Type", "application/xml")
            self.end_headers()
            self.wfile.write(b'<?xml version="1.0"?><cross-domain-policy><allow-access-from domain="*" secure="false" /></cross-domain-policy>')
            return
        if self.path == "/clientaccesspolicy.xml":
            self.send_response(200)
            self.send_header("Content-Type", "application/xml")
            self.end_headers()
            self.wfile.write(b'<?xml version="1.0"?><access-policy><cross-domain-access><policy><allow-from http-request-headers="*"><domain uri="*" /></allow-from></policy></cross-domain-access></access-policy>')
            return
        if self.path == "/actuator/prometheus":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"jvm_memory_used_bytes 123\nhttp_server_requests_seconds_count 1\n")
            return
        if self.path == "/config.php.bak":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"<?php $db_password='secret'; $api_key='abc';")
            return
        if self.path == "/static/app.js.map":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(
                b'{"version":3,'
                b'"sources":["webpack:///src/app.ts","/srv/adhahi/private/admin.ts"],'
                b'"sourcesContent":["const apiKey = \\"supersecret12345\\"; fetch(\\"/api/private/report\\");"]}'
            )
            return
        if self.path == "/static/app.js":
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            self.wfile.write(
                b"const apiKey = 'bundle-secret-12345';"
                b"fetch('/api/private/report');"
                b"//# sourceMappingURL=app.js.map"
            )
            return
        if self.path == "/api/private/report":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"<html><body>Traceback (most recent call last)</body></html>")
            return
        if self.path == "/next":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"<html><body>ok</body></html>")
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(b"<html><body>ok</body></html>")

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Allow", "GET, POST, TRACE, PUT, OPTIONS")
        self.end_headers()

    def do_TRACE(self):
        self.send_response(200)
        self.send_header("Content-Type", "message/http")
        self.end_headers()
        reflected = self.headers.get("X-VulnScan-Trace", "")
        self.wfile.write(f"TRACE / HTTP/1.1\r\nX-VulnScan-Trace: {reflected}\r\n".encode("utf-8"))

    def log_message(self, format, *args):  # noqa: A003
        return


class SecondaryFixtureHandler(BaseHTTPRequestHandler):
    server_version = "FixtureSecondary/1.0"
    hit_count = 0

    def do_GET(self):
        if self.path == "/next":
            self.__class__.hit_count += 1
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"<html><body>Traceback (most recent call last)</body></html>")
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format, *args):  # noqa: A003
        return


class WebScannerTests(unittest.TestCase):
    def test_scanner_supports_infinite_timeout_sentinel(self):
        scanner = WebScanner(timeout=0, depth=0, active_scan=False, verbose=False)
        self.assertIsNone(scanner.timeout)
        self.assertIsNone(scanner.http.timeout)
        unlimited_scanner = WebScanner(timeout=5, depth=0, active_scan=False, verbose=False, max_pages=0)
        self.assertIsNone(unlimited_scanner.max_pages)

    def test_scanner_detects_new_web_checks(self):
        ScannerFixtureHandler.seen_scan_keys = []
        ScannerFixtureHandler.seen_cookies = []
        server = ThreadingHTTPServer(("127.0.0.1", 0), ScannerFixtureHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{server.server_address[1]}/"

        try:
            scanner = WebScanner(timeout=5, depth=0, active_scan=False, verbose=False)
            findings = scanner.scan(base_url)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

        finding_ids = {finding["id"] for finding in findings}
        self.assertIn("EXPOSED-GIT", finding_ids)
        self.assertIn("METHODS-DANGEROUS", finding_ids)
        self.assertIn("METHODS-TRACE", finding_ids)
        self.assertIn("CORS-REFLECT-CREDS", finding_ids)
        self.assertIn("EXPOSED-SOURCEMAP", finding_ids)
        self.assertIn("AUTH-PASSWORD-HTTP", finding_ids)
        self.assertIn("INFO-ROBOTS", finding_ids)
        self.assertIn("CROSSDOMAIN-WILDCARD", finding_ids)
        self.assertIn("CLIENTACCESS-WILDCARD", finding_ids)
        self.assertIn("EXPOSED-BACKUP-501", finding_ids)
        self.assertIn("EXPOSED-REPO-521", finding_ids)
        self.assertIn("EXPOSED-ACTUATOR-562", finding_ids)
        self.assertIn("EXPOSED-CONFIG-581", finding_ids)
        self.assertIn("SOURCEMAP-INTERNAL-PATH", finding_ids)
        self.assertIn("SOURCEMAP-SECRET", finding_ids)
        self.assertIn("SOURCEMAP-ENDPOINT-DISCOVERY", finding_ids)
        self.assertIn("JS-BUNDLE-SECRET", finding_ids)
        self.assertIn("JS-BUNDLE-ENDPOINT-DISCOVERY", finding_ids)

    def test_scanner_discovers_same_origin_routes_from_frontend_artifacts(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), ScannerFixtureHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{server.server_address[1]}/"

        try:
            scanner = WebScanner(timeout=5, depth=1, active_scan=False, verbose=False)
            findings = scanner.scan(base_url)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

        finding_ids = {finding["id"] for finding in findings}
        self.assertIn("INFO-003", finding_ids)
        self.assertIn("http://127.0.0.1:{}/api/private/report".format(server.server_address[1]), scanner._visited)

    def test_scanner_supports_profiles_scope_and_page_caps(self):
        ScannerFixtureHandler.seen_scan_keys = []
        ScannerFixtureHandler.seen_cookies = []
        SecondaryFixtureHandler.hit_count = 0

        primary_server = ThreadingHTTPServer(("127.0.0.1", 0), ScannerFixtureHandler)
        primary_thread = threading.Thread(target=primary_server.serve_forever, daemon=True)
        primary_thread.start()

        secondary_server = ThreadingHTTPServer(("127.0.0.1", 0), SecondaryFixtureHandler)
        secondary_thread = threading.Thread(target=secondary_server.serve_forever, daemon=True)
        secondary_thread.start()

        primary_url = f"http://127.0.0.1:{primary_server.server_address[1]}/"
        secondary_netloc = f"127.0.0.1:{secondary_server.server_address[1]}"

        try:
            limited_scanner = WebScanner(timeout=5, depth=1, active_scan=False, verbose=False, max_pages=1)
            limited_findings = limited_scanner.scan(primary_url)

            scoped_scanner = WebScanner(
                timeout=5,
                depth=1,
                active_scan=False,
                verbose=False,
                default_headers={"X-Scan-Key": "letmein"},
                cookies={"session": "alpha"},
                allowed_hosts=[secondary_netloc],
            )

            original_next = ScannerFixtureHandler.do_GET

            def patched_get(handler_self):
                if handler_self.path == "/next":
                    handler_self.send_response(302)
                    handler_self.send_header("Location", f"http://{secondary_netloc}/next")
                    handler_self.end_headers()
                    return
                return original_next(handler_self)

            ScannerFixtureHandler.do_GET = patched_get
            try:
                findings = scoped_scanner.scan(primary_url)
            finally:
                ScannerFixtureHandler.do_GET = original_next
        finally:
            primary_server.shutdown()
            primary_server.server_close()
            secondary_server.shutdown()
            secondary_server.server_close()
            primary_thread.join(timeout=2)
            secondary_thread.join(timeout=2)

        limited_ids = {finding["id"] for finding in limited_findings}
        finding_ids = {finding["id"] for finding in findings}

        self.assertNotIn("INFO-003", limited_ids)
        self.assertIn("INFO-003", finding_ids)
        self.assertIn("letmein", ScannerFixtureHandler.seen_scan_keys)
        self.assertTrue(any("session=alpha" in cookie for cookie in ScannerFixtureHandler.seen_cookies))
        self.assertGreater(SecondaryFixtureHandler.hit_count, 0)


if __name__ == "__main__":
    unittest.main()
