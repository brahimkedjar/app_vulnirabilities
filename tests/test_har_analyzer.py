import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine.har_analyzer import HarAnalyzer
from vulnscan import main


def _build_har() -> dict:
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "test", "version": "1.0"},
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": "https://adhahi.dz/",
                        "headers": [],
                    },
                    "response": {
                        "status": 200,
                        "headers": [
                            {"name": "Content-Type", "value": "text/html; charset=utf-8"},
                            {"name": "Set-Cookie", "value": "cookiesession1=abc123; Path=/; HttpOnly"},
                            {"name": "Server", "value": "nginx/1.24.0"},
                            {"name": "X-Powered-By", "value": "Express"},
                        ],
                        "content": {
                            "mimeType": "text/html; charset=utf-8",
                            "text": "<html><body>Traceback (most recent call last)</body></html>",
                        },
                    },
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "https://assets.adhahi.dz/assets/v1/static/js/main.js",
                        "headers": [],
                    },
                    "response": {
                        "status": 200,
                        "headers": [
                            {"name": "Content-Type", "value": "application/javascript"},
                        ],
                        "content": {
                            "mimeType": "application/javascript",
                            "text": "const key='sk_test_123456789012345678901234';fetch('/api/private/report');//# sourceMappingURL=main.js.map",
                        },
                    },
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "https://assets.adhahi.dz/assets/v1/static/js/main.js.map",
                        "headers": [],
                    },
                    "response": {
                        "status": 200,
                        "headers": [
                            {"name": "Content-Type", "value": "application/json"},
                        ],
                        "content": {
                            "mimeType": "application/json",
                            "text": json.dumps(
                                {
                                    "version": 3,
                                    "sources": [
                                        "webpack:///src/main.ts",
                                        "/srv/adhahi/private/admin.ts",
                                    ],
                                    "sourcesContent": [
                                        "const aws='AKIA1234567890ABCDEF'; fetch('/admin/export');"
                                    ],
                                }
                            ),
                        },
                    },
                },
            ],
        }
    }


class HarAnalyzerTests(unittest.TestCase):
    def test_har_analyzer_extracts_site_specific_findings(self):
        with tempfile.TemporaryDirectory() as tempdir:
            path = Path(tempdir) / "adhahi.har"
            path.write_text(json.dumps(_build_har()), encoding="utf-8")

            findings = HarAnalyzer().analyze_file(str(path))

        finding_ids = {finding["id"] for finding in findings}
        self.assertIn("AUTH-003-B", finding_ids)
        self.assertIn("CSRF-002", finding_ids)
        self.assertIn("HEADER-CSP", finding_ids)
        self.assertIn("HEADER-HSTS", finding_ids)
        self.assertIn("INFO-001", finding_ids)
        self.assertIn("INFO-002", finding_ids)
        self.assertIn("INFO-003", finding_ids)
        self.assertIn("JS-BUNDLE-SECRET", finding_ids)
        self.assertIn("JS-BUNDLE-ENDPOINT-DISCOVERY", finding_ids)
        self.assertIn("EXPOSED-SOURCEMAP", finding_ids)
        self.assertIn("SOURCEMAP-INTERNAL-PATH", finding_ids)
        self.assertIn("SOURCEMAP-SECRET", finding_ids)
        self.assertIn("SOURCEMAP-ENDPOINT-DISCOVERY", finding_ids)

    def test_cli_scans_har_files(self):
        with tempfile.TemporaryDirectory() as tempdir:
            path = Path(tempdir) / "adhahi.har"
            path.write_text(json.dumps(_build_har()), encoding="utf-8")

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                exit_code = main([str(path), "--format", "json", "--fail-on", "HIGH"])

        self.assertEqual(exit_code, 1)
        rendered = stdout.getvalue()
        self.assertIn('"findings"', rendered)
        self.assertIn("SOURCEMAP-SECRET", rendered)


if __name__ == "__main__":
    unittest.main()
