"""
Defensive Scanner v2 — integration and unit tests.

Tests added here bring the total suite to 39+ tests.
All Kali tool wrappers are tested with mocked availability (tools not
installed → skip finding); the pipeline is tested with a no-op scope.
"""

import json
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock, patch


# ──────────────────────────────────────────────────────────────────────────────
# 1. scope_validator v2 test IDs
# ──────────────────────────────────────────────────────────────────────────────

class ScopeValidatorV2Tests(unittest.TestCase):
    def test_v2_test_ids_are_accepted(self):
        from engine.scope_validator import PERMITTED_TEST_IDS
        v2_ids = {"amass_passive", "dnsrecon_passive", "sublist3r_passive",
                  "httpx_probe", "aquatone_passive"}
        for tid in v2_ids:
            self.assertIn(tid, PERMITTED_TEST_IDS,
                          f"v2 test ID '{tid}' missing from PERMITTED_TEST_IDS")

    def test_scope_document_accepts_v2_test_ids(self):
        from engine.scope_validator import ScopeDocument
        data = {
            "engagement_name": "V2 Test",
            "authorized_by":   "Tester",
            "date_signed":     "2025-01-01",
            "targets": [{
                "host": "example.com",
                "permitted_tests": ["amass_passive", "dnsrecon_passive",
                                    "sublist3r_passive", "httpx_probe"],
            }],
        }
        doc = ScopeDocument(data)
        doc.check_test("example.com", "amass_passive")   # must not raise
        doc.check_test("example.com", "dnsrecon_passive")
        doc.check_test("example.com", "httpx_probe")


# ──────────────────────────────────────────────────────────────────────────────
# 2. kali_wrapper v2 — new tool wrappers (skip when not installed)
# ──────────────────────────────────────────────────────────────────────────────

def _make_scope(host: str = "example.com", tests=None) -> "ScopeDocument":
    from engine.scope_validator import ScopeDocument
    return ScopeDocument({
        "engagement_name": "Test",
        "authorized_by":   "CI",
        "date_signed":     "2025-01-01",
        "targets": [{
            "host": host,
            "permitted_tests": tests or [
                "passive_recon", "port_scan", "web_scan",
                "header_check", "ssl_check", "dns_enum",
                "amass_passive", "dnsrecon_passive", "sublist3r_passive",
                "httpx_probe", "aquatone_passive",
            ],
        }],
    })


class KaliWrapperV2SkipTests(unittest.TestCase):
    """Verify every new wrapper returns a skip finding when the tool is absent."""

    def setUp(self):
        from engine import kali_wrapper
        self._orig = dict(kali_wrapper.TOOL_AVAILABLE)

    def tearDown(self):
        from engine import kali_wrapper
        kali_wrapper.TOOL_AVAILABLE.clear()
        kali_wrapper.TOOL_AVAILABLE.update(self._orig)

    def _force_unavailable(self, *tools):
        from engine import kali_wrapper
        for t in tools:
            kali_wrapper.TOOL_AVAILABLE[t] = False

    def test_amass_skips_when_not_installed(self):
        self._force_unavailable("amass")
        from engine.kali_wrapper import run_amass
        findings = run_amass("example.com", _make_scope())
        self.assertTrue(any(f["id"] == "TOOL-SKIP-001" for f in findings))

    def test_dnsrecon_skips_when_not_installed(self):
        self._force_unavailable("dnsrecon")
        from engine.kali_wrapper import run_dnsrecon
        findings = run_dnsrecon("example.com", _make_scope())
        self.assertTrue(any(f["id"] == "TOOL-SKIP-001" for f in findings))

    def test_sublist3r_skips_when_not_installed(self):
        self._force_unavailable("sublist3r")
        from engine.kali_wrapper import run_sublist3r
        findings = run_sublist3r("example.com", _make_scope())
        self.assertTrue(any(f["id"] == "TOOL-SKIP-001" for f in findings))

    def test_httpx_skips_when_not_installed(self):
        self._force_unavailable("httpx")
        from engine.kali_wrapper import run_httpx
        findings = run_httpx(["http://example.com"], _make_scope())
        self.assertTrue(any(f["id"] == "TOOL-SKIP-001" for f in findings))

    def test_aquatone_skips_when_not_installed(self):
        self._force_unavailable("aquatone", "aquatone-discover")
        from engine.kali_wrapper import run_aquatone
        findings = run_aquatone("example.com", _make_scope())
        self.assertTrue(any(f["id"] == "TOOL-SKIP-001" for f in findings))

    def test_tool_status_includes_v2_tools(self):
        from engine.kali_wrapper import tool_status
        status = tool_status()
        for tool in ("amass", "dnsrecon", "sublist3r", "httpx"):
            self.assertIn(tool, status)


# ──────────────────────────────────────────────────────────────────────────────
# 3. ScanPipeline
# ──────────────────────────────────────────────────────────────────────────────

class ScanPipelineTests(unittest.TestCase):
    def _scope(self):
        return _make_scope()

    def test_pipeline_runs_and_returns_findings_structure(self):
        """Pipeline with all tools absent still returns the correct result schema."""
        from engine import kali_wrapper
        # Force all tools absent so phases skip quickly
        orig = dict(kali_wrapper.TOOL_AVAILABLE)
        for k in list(kali_wrapper.TOOL_AVAILABLE):
            kali_wrapper.TOOL_AVAILABLE[k] = False
        try:
            from engine.scan_pipeline import ScanPipeline
            events = []
            pipeline = ScanPipeline(
                target="example.com",
                scope=self._scope(),
                progress_cb=events.append,
                tool_timeout=5,
            )
            result = pipeline.run()
        finally:
            kali_wrapper.TOOL_AVAILABLE.clear()
            kali_wrapper.TOOL_AVAILABLE.update(orig)

        self.assertIn("findings", result)
        self.assertIn("finding_counts", result)
        self.assertIn("started_at", result)
        self.assertIn("completed_at", result)
        self.assertIsInstance(result["findings"], list)
        # At least one progress event emitted
        self.assertTrue(len(events) > 0)

    def test_pipeline_emits_phase_start_events(self):
        from engine import kali_wrapper
        orig = dict(kali_wrapper.TOOL_AVAILABLE)
        for k in list(kali_wrapper.TOOL_AVAILABLE):
            kali_wrapper.TOOL_AVAILABLE[k] = False
        try:
            from engine.scan_pipeline import ScanPipeline
            events = []
            pipeline = ScanPipeline(
                target="example.com",
                scope=self._scope(),
                progress_cb=events.append,
                tool_timeout=5,
            )
            pipeline.run()
        finally:
            kali_wrapper.TOOL_AVAILABLE.clear()
            kali_wrapper.TOOL_AVAILABLE.update(orig)

        phase_starts = [e for e in events if e.get("type") == "phase_start"]
        self.assertGreaterEqual(len(phase_starts), 3,
                                "Expected at least 3 phase_start events")

    def test_pipeline_scope_gate_blocks_restricted_test(self):
        """Pipeline respects scope when only one test is permitted."""
        from engine import kali_wrapper
        from engine.scope_validator import ScopeDocument
        # Scope allows ONLY port_scan — all other tools should be skipped
        restricted_scope = ScopeDocument({
            "engagement_name": "Restricted",
            "authorized_by":   "CI",
            "date_signed":     "2025-01-01",
            "targets": [{"host": "example.com", "permitted_tests": ["port_scan"]}],
        })
        orig = dict(kali_wrapper.TOOL_AVAILABLE)
        for k in list(kali_wrapper.TOOL_AVAILABLE):
            kali_wrapper.TOOL_AVAILABLE[k] = False
        try:
            from engine.scan_pipeline import ScanPipeline
            events = []
            pipeline = ScanPipeline(
                target="example.com",
                scope=restricted_scope,
                progress_cb=events.append,
                tool_timeout=5,
            )
            result = pipeline.run()
        finally:
            kali_wrapper.TOOL_AVAILABLE.clear()
            kali_wrapper.TOOL_AVAILABLE.update(orig)

        # Should not raise; skipped events should appear
        skipped = [e for e in events if "Skipped" in e.get("message", "")]
        self.assertGreater(len(skipped), 0,
                           "Expected at least one skipped event for restricted scope")


# ──────────────────────────────────────────────────────────────────────────────
# 4. config.py
# ──────────────────────────────────────────────────────────────────────────────

class ConfigTests(unittest.TestCase):
    def test_config_exports_required_keys(self):
        import config
        self.assertTrue(hasattr(config, "TOOL_PATHS"))
        self.assertTrue(hasattr(config, "REPORTS_DIR"))
        self.assertTrue(hasattr(config, "WEB_HOST"))
        self.assertTrue(hasattr(config, "WEB_PORT"))

    def test_config_tool_paths_has_v2_tools(self):
        import config
        for tool in ("amass", "dnsrecon", "sublist3r", "httpx"):
            self.assertIn(tool, config.TOOL_PATHS)

    def test_config_env_override(self):
        import os
        import importlib
        os.environ["WEB_PORT"] = "9999"
        try:
            import config as _cfg
            importlib.reload(_cfg)
            self.assertEqual(_cfg.WEB_PORT, 9999)
        finally:
            del os.environ["WEB_PORT"]
            importlib.reload(_cfg)


# ──────────────────────────────────────────────────────────────────────────────
# 5. Web UI v2 — new endpoints
# ──────────────────────────────────────────────────────────────────────────────

class WebUiV2Tests(unittest.TestCase):
    def setUp(self):
        from vulnscan_web import create_server
        self.server = create_server("127.0.0.1", 0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.server.server_address
        self.base = f"http://{host}:{port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.server.app_state.shutdown()
        self.thread.join(timeout=2)

    # helpers
    def _get(self, path):
        with urllib.request.urlopen(self.base + path, timeout=5) as r:
            return json.loads(r.read())

    def _post(self, path, data):
        req = urllib.request.Request(
            self.base + path, method="POST",
            data=json.dumps(data).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read())

    def test_health_returns_version_2(self):
        body = self._get("/api/health")
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["version"], "2.0.0")

    def test_tools_endpoint_returns_dict(self):
        body = self._get("/api/tools")
        self.assertIsInstance(body, dict)
        # At least nmap is listed
        self.assertIn("nmap", body)

    def test_scope_validate_accepts_valid_scope(self):
        scope = {
            "engagement_name": "CI Test",
            "authorized_by":   "pytest",
            "date_signed":     "2025-01-01",
            "targets": [{"host": "example.com",
                         "permitted_tests": ["port_scan", "web_scan"]}],
        }
        body = self._post("/api/scope/validate", {"scope": scope})
        self.assertTrue(body["valid"])
        self.assertIn("CI Test", body["summary"])

    def test_scope_validate_rejects_missing_field(self):
        body = self._post("/api/scope/validate",
                          {"scope": {"engagement_name": "oops"}})
        self.assertFalse(body["valid"])
        self.assertIn("error", body)

    def test_reports_endpoint_returns_list(self):
        body = self._get("/api/reports")
        self.assertIn("reports", body)
        self.assertIsInstance(body["reports"], list)

    def test_sse_stream_emits_complete_for_file_scan(self):
        """POST /api/scan → subscribe SSE → receive done event."""
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "vuln.py"
            target.write_text("eval(input())\n", encoding="utf-8")

            scan_resp = self._post("/api/scan", {
                "target": str(target),
                "options": {"enable_dependencies": False},
            })
            job_id = scan_resp["job_id"]

            # Subscribe to SSE stream (line-by-line parsing)
            url = f"{self.base}/api/scan/stream/{job_id}"
            events_seen = []

            def consume():
                try:
                    with urllib.request.urlopen(url, timeout=15) as r:
                        buf = b""
                        while True:
                            chunk = r.read(256)
                            if not chunk:
                                break
                            buf += chunk
                            # Process complete lines
                            while b"\n" in buf:
                                line, buf = buf.split(b"\n", 1)
                                line = line.strip()
                                if line.startswith(b"data:"):
                                    raw = line[5:].strip()
                                    try:
                                        events_seen.append(json.loads(raw))
                                    except Exception:
                                        pass
                            if any(e.get("type") in ("done", "complete") for e in events_seen):
                                break
                except Exception:
                    pass

            t = threading.Thread(target=consume, daemon=True)
            t.start()
            t.join(timeout=20)

        done_events = [e for e in events_seen if e.get("type") in ("done", "complete")]
        self.assertTrue(len(done_events) > 0,
                        f"No done/complete SSE event received. Events: {events_seen[:5]}")


if __name__ == "__main__":
    unittest.main()
