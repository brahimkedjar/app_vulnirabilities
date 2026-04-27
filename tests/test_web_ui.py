import json
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

from vulnscan_web import (
    WEB_UI_MAX_DEPTH,
    WEB_UI_MAX_PAGES,
    WEB_UI_MAX_REQUEST_DELAY,
    WEB_UI_MAX_TIMEOUT,
    _build_scan_options,
    create_server,
)


class WebUiTests(unittest.TestCase):
    def test_web_ui_clamps_extreme_web_options(self):
        options = _build_scan_options(
            {
                "depth": 999,
                "timeout": 1_000_000,
                "request_delay": 999,
                "max_pages": 500_000,
            }
        )

        self.assertEqual(options.depth, WEB_UI_MAX_DEPTH)
        self.assertEqual(options.timeout, 0)
        self.assertEqual(options.request_delay, WEB_UI_MAX_REQUEST_DELAY)
        self.assertEqual(options.max_pages, 0)

    def test_web_ui_preserves_zero_timeout_for_infinite_mode(self):
        options = _build_scan_options({"timeout": 0})
        self.assertEqual(options.timeout, 0)

    def test_web_ui_rejects_negative_timeout_values_by_clamping_to_zero(self):
        options = _build_scan_options({"timeout": -5, "request_delay": -1, "depth": -2, "max_pages": -10})
        self.assertEqual(options.timeout, 0)
        self.assertEqual(options.request_delay, 0.0)
        self.assertEqual(options.depth, 0)
        self.assertEqual(options.max_pages, 1)

    def test_web_ui_serves_interactive_assets(self):
        server = create_server("127.0.0.1", 0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{server.server_address[1]}"

        try:
            index = self._read_text(f"{base_url}/")
            script = self._read_text(f"{base_url}/assets/app.js")
            styles = self._read_text(f"{base_url}/assets/app.css")

            self.assertIn('id="status-elapsed"', index)
            self.assertIn('min="0"', index)
            self.assertIn('id="max-pages-input" type="number" min="0" value="50"', index)
            self.assertIn("Use 0 or any value above 100 for an infinite page cap.", index)
            self.assertIn("function startScanTimer()", script)
            self.assertIn("normalizeScanInputs(", script)
            self.assertIn("set to infinite", script)
            self.assertIn("showToast(", script)
            self.assertIn(".button-spinner", styles)
            self.assertIn(".toast", styles)
        finally:
            server.shutdown()
            server.server_close()
            server.app_state.shutdown()  # type: ignore[attr-defined]
            thread.join(timeout=2)

    def test_web_ui_scan_api_and_report(self):
        server = create_server("127.0.0.1", 0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base_url = f"http://127.0.0.1:{server.server_address[1]}"

        try:
            with tempfile.TemporaryDirectory() as tempdir:
                target = Path(tempdir) / "sample.py"
                target.write_text("eval(input())\n", encoding="utf-8")

                health_payload = self._read_json(f"{base_url}/api/health")
                self.assertEqual(health_payload["status"], "ok")

                scan_payload = self._read_json(
                    f"{base_url}/api/scan",
                    data={
                        "target": str(target),
                        "options": {
                            "enable_dependencies": False,
                            "enable_taint": True,
                            "enable_secrets": True,
                            "active_scan": True,
                            "depth": 1,
                            "timeout": 5,
                            "request_headers": {"X-Environment": "test"},
                            "cookies": {"session": "ui-test"},
                            "user_agent": "VulnScan-Pro-Test",
                            "request_delay": 0.0,
                            "max_pages": 5,
                            "allowed_hosts": ["127.0.0.1"],
                        },
                    },
                    method="POST",
                )
                job_id = scan_payload["job_id"]

                job_payload = None
                for _ in range(40):
                    job_payload = self._read_json(f"{base_url}/api/jobs/{job_id}")
                    if job_payload["status"] == "completed":
                        break
                    time.sleep(0.1)

                self.assertIsNotNone(job_payload)
                self.assertEqual(job_payload["status"], "completed")
                self.assertTrue(job_payload["result"]["summary"]["total"] >= 1)

                report = self._read_text(f"{base_url}/api/jobs/{job_id}/report?format=html")
                self.assertIn("VulnScan Pro", report)
        finally:
            server.shutdown()
            server.server_close()
            server.app_state.shutdown()  # type: ignore[attr-defined]
            thread.join(timeout=2)

    @staticmethod
    def _read_json(url: str, data: dict | None = None, method: str = "GET") -> dict:
        request = urllib.request.Request(url, method=method)
        if data is not None:
            encoded = json.dumps(data).encode("utf-8")
            request.data = encoded
            request.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.loads(response.read().decode("utf-8"))

    @staticmethod
    def _read_text(url: str) -> str:
        with urllib.request.urlopen(url, timeout=10) as response:
            return response.read().decode("utf-8")


if __name__ == "__main__":
    unittest.main()
