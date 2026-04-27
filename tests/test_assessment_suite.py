import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from assessment_suite import main
from engine.api_surface_analyzer import ApiSurfaceAnalyzer
from engine.assessment_profiles import build_profile
from engine.safe_web_checks import validate_surface
from engine.validation_fixtures import generate_validation_lab
from lab.vulnlab_server import run_lab_server


class AssessmentSuiteTests(unittest.TestCase):
    def test_api_surface_analyzer_extracts_openapi_and_js(self):
        profile = build_profile("standard", allowed_hosts=["example.com"])
        analyzer = ApiSurfaceAnalyzer(profile)

        openapi_text = json.dumps(
            {
                "openapi": "3.0.0",
                "servers": [{"url": "https://example.com"}],
                "paths": {
                    "/admin/users": {"get": {"parameters": [{"name": "id"}]}},
                    "/api/private/report": {"post": {"parameters": [{"name": "format"}]}},
                },
            }
        )
        inventory = analyzer.analyze_openapi_text(openapi_text, target="spec")

        with tempfile.TemporaryDirectory() as tempdir:
            js_path = Path(tempdir) / "app.js"
            js_path.write_text("fetch('/api/private/report'); fetch('/admin/users?id=1');", encoding="utf-8")
            inventory.merge(analyzer.analyze_js_file(str(js_path), base_url="https://example.com"))

        endpoints = inventory.to_payload()["endpoints"]
        paths = {item["path"] for item in endpoints}
        self.assertIn("/admin/users", paths, endpoints)
        self.assertIn("/api/private/report", paths, endpoints)
        admin_endpoint = next(item for item in endpoints if item["path"] == "/admin/users")
        self.assertIn("id", admin_endpoint["parameters"], endpoints)

    def test_validate_surface_runs_safe_reflection_validation(self):
        with run_lab_server() as (_, _, base_url):
            host = base_url.split("//", 1)[1].strip("/")
            profile = build_profile(
                "deep",
                allowed_hosts=[host],
                max_pages=10,
                max_depth=1,
                allow_active_validation=True,
            )
            bundle = validate_surface(base_url, profile, enable_reflection_validation=True)

        finding_ids = {finding["id"] for finding in bundle.findings}
        case_categories = {case["category"] for case in bundle.validation_cases}

        self.assertIn("VALIDATION-REFLECTION-001", finding_ids, bundle.findings)
        self.assertIn("xss-reflection", case_categories, bundle.validation_cases)
        self.assertGreater(bundle.surface.to_payload()["endpoint_count"], 0)
        self.assertGreaterEqual(len(bundle.clusters), 1)

    def test_fixture_generator_creates_expected_files(self):
        with tempfile.TemporaryDirectory() as tempdir:
            destination = generate_validation_lab("INJ-001", tempdir)
            self.assertTrue((destination / "README.md").exists())
            self.assertTrue((destination / "app.py").exists())

    def test_cli_validate_and_fixture(self):
        with run_lab_server() as (_, _, base_url):
            host = base_url.split("//", 1)[1].strip("/")
            with tempfile.TemporaryDirectory() as tempdir:
                report_path = Path(tempdir) / "assessment.json"
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    exit_code = main(
                        [
                            "validate",
                            base_url,
                            "--profile",
                            "deep",
                            "--allow-host",
                            host,
                            "--reflect-validation",
                            "--report",
                            "json",
                            "--output",
                            str(report_path),
                        ]
                    )

                self.assertEqual(exit_code, 0)
                payload = json.loads(report_path.read_text(encoding="utf-8"))
                self.assertIn("validation_cases", payload)
                self.assertIn("clusters", payload)

                fixture_stdout = io.StringIO()
                with contextlib.redirect_stdout(fixture_stdout):
                    fixture_exit = main(["fixture", "SURFACE-001", "--output-dir", tempdir])
                self.assertEqual(fixture_exit, 0)
                self.assertTrue("surface_001" in fixture_stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
