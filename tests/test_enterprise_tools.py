import json
import tempfile
import unittest
from pathlib import Path

from defensive_scanner import main as defensive_main
from engine.enterprise_tools import (
    build_nikto_baseline_command,
    build_zap_baseline_command,
    deduplicate_findings,
    enterprise_tool_status,
    import_report,
    parse_nikto_json,
    parse_nmap_xml,
    parse_nuclei_jsonl,
    parse_openvas_xml,
    parse_zap_json,
)
from engine.scope_validator import ScopeDocument, ScopeViolation


def _scope(host="example.com", tests=None):
    return ScopeDocument({
        "engagement_name": "Enterprise fixture validation",
        "authorized_by": "Automated tests",
        "date_signed": "2026-01-01",
        "targets": [{
            "host": host,
            "permitted_tests": tests or [
                "port_scan",
                "web_scan",
                "zap_baseline",
                "nikto_baseline",
                "external_report_import",
            ],
        }],
        "excluded_tests": ["brute_force", "dos", "exploit"],
    })


NMAP_XML = """<?xml version="1.0"?>
<nmaprun><host><address addr="192.0.2.10" addrtype="ipv4"/>
<hostnames><hostname name="example.com" type="user"/></hostnames><ports>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/>
<service name="https" product="nginx" version="1.24.0"/>
<script id="ssl-cert" output="Certificate subject: CN=example.com"/></port>
</ports></host></nmaprun>"""

ZAP_JSON = json.dumps({
    "site": [{
        "@name": "https://example.com",
        "alerts": [{
            "pluginid": "10020",
            "alert": "Missing Anti-clickjacking Header",
            "riskcode": "1",
            "confidence": "2",
            "desc": "The response does not include frame protection.",
            "solution": "Send CSP frame-ancestors or X-Frame-Options.",
            "reference": "https://www.zaproxy.org/docs/alerts/10020/",
            "cweid": "1021",
            "instances": [{
                "uri": "https://example.com/",
                "method": "GET",
                "param": "",
                "evidence": "",
            }],
        }],
    }],
})

NIKTO_JSON = json.dumps({
    "host": "example.com",
    "ip": "192.0.2.10",
    "port": "443",
    "vulnerabilities": [{
        "id": "999103",
        "method": "GET",
        "url": "/",
        "msg": "The X-Content-Type-Options header is not set.",
    }],
})

NUCLEI_JSONL = json.dumps({
    "template-id": "http-missing-security-headers",
    "type": "http",
    "host": "https://example.com",
    "matched-at": "https://example.com/",
    "matcher-name": "strict-transport-security",
    "matcher-status": True,
    "info": {
        "name": "HTTP Missing Security Headers",
        "severity": "low",
        "description": "A recommended response header is absent.",
        "remediation": "Configure the missing response header.",
        "reference": ["https://owasp.org/www-project-secure-headers/"],
        "classification": {"cwe-id": ["CWE-693"], "cvss-score": 3.1},
    },
})

OPENVAS_XML = """<?xml version="1.0"?>
<get_reports_response status="200" status_text="OK"><report><results>
<result id="result-1"><name>TLS 1.0 Protocol Detection</name>
<host>192.0.2.10</host><port>443/tcp</port><threat>Medium</threat><severity>5.9</severity>
<description>The remote service accepts TLS 1.0.</description>
<solution>Disable TLS 1.0 and TLS 1.1.</solution><qod><value>99</value></qod>
<nvt oid="1.3.6.1.4.1.25623.1.0.117274"><name>TLS 1.0 Protocol Detection</name>
<refs><ref type="cve" id="CVE-2011-3389"/></refs></nvt></result>
</results></report></get_reports_response>"""


class EnterpriseParserTests(unittest.TestCase):
    def test_nmap_xml_inventory_and_nse(self):
        findings = parse_nmap_xml(NMAP_XML, "example.com")
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0]["metadata"]["port"], "443")
        self.assertEqual(findings[0]["source"], "external:nmap")

    def test_zap_json_preserves_risk_cwe_and_location(self):
        finding = parse_zap_json(ZAP_JSON, "https://example.com")[0]
        self.assertEqual(finding["severity"], "LOW")
        self.assertEqual(finding["cwe"], "CWE-1021")
        self.assertEqual(finding["file"], "https://example.com/")

    def test_nikto_json_normalization(self):
        finding = parse_nikto_json(NIKTO_JSON, "https://example.com")[0]
        self.assertEqual(finding["id"], "NIKTO-999103")
        self.assertEqual(finding["metadata"]["method"], "GET")
        self.assertIn("X-Content-Type-Options", finding["description"])

    def test_nuclei_jsonl_preserves_cvss_and_cwe(self):
        finding = parse_nuclei_jsonl(NUCLEI_JSONL, "https://example.com")[0]
        self.assertEqual(finding["severity"], "LOW")
        self.assertEqual(finding["cvss3"], 3.1)
        self.assertEqual(finding["cwe"], "CWE-693")

    def test_openvas_xml_preserves_qod_score_and_reference(self):
        finding = parse_openvas_xml(OPENVAS_XML, "example.com")[0]
        self.assertEqual(finding["severity"], "MEDIUM")
        self.assertEqual(finding["cvss3"], 5.9)
        self.assertEqual(finding["confidence"], "HIGH")
        self.assertIn("cve:CVE-2011-3389", finding["references"])

    def test_cross_tool_dedup_records_corroboration(self):
        first = parse_zap_json(ZAP_JSON, "https://example.com")[0]
        second = dict(first, source="external:manual-review")
        merged = deduplicate_findings([first, second])
        self.assertEqual(len(merged), 1)
        self.assertEqual(len(merged[0]["corroborated_by"]), 2)


class EnterpriseSafetyTests(unittest.TestCase):
    def test_zap_command_is_baseline_only(self):
        command = build_zap_baseline_command("zap-baseline.py", "https://example.com", "zap.json")
        self.assertIn("-I", command)
        self.assertNotIn("zap-full-scan.py", command)
        self.assertNotIn("-a", command)

    def test_nikto_command_excludes_intrusive_tuning_classes(self):
        command = build_nikto_baseline_command("nikto", "https://example.com", "nikto.json")
        tuning = command[command.index("-Tuning") + 1]
        self.assertEqual(tuning, "123b")
        for intrusive in "4567890ac":
            self.assertNotIn(intrusive, tuning)

    def test_report_import_requires_explicit_scope_permission(self):
        restricted = _scope(tests=["web_scan"])
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            handle.write(ZAP_JSON)
            path = handle.name
        try:
            with self.assertRaises(ScopeViolation):
                import_report("zap", path, "https://example.com", restricted)
        finally:
            Path(path).unlink(missing_ok=True)

    def test_tool_status_exposes_all_enterprise_integrations(self):
        status = enterprise_tool_status()
        for tool in ("zap-baseline", "nikto", "openvas-report-import"):
            self.assertIn(tool, status)

    def test_cli_imports_openvas_report_end_to_end(self):
        with tempfile.TemporaryDirectory() as tempdir:
            root = Path(tempdir)
            scope_path = root / "scope.json"
            report_path = root / "openvas.xml"
            output_path = root / "normalized.json"
            scope_path.write_text(json.dumps({
                "engagement_name": "Import test",
                "authorized_by": "CI",
                "date_signed": "2026-01-01",
                "targets": [{
                    "host": "example.com",
                    "permitted_tests": ["external_report_import"],
                }],
            }), encoding="utf-8")
            report_path.write_text(OPENVAS_XML, encoding="utf-8")

            exit_code = defensive_main([
                "import-report",
                "openvas",
                str(report_path),
                "--target", "example.com",
                "--scope", str(scope_path),
                "--output", str(output_path),
            ])

            self.assertEqual(exit_code, 0)
            payload = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["total_findings"], 1)
            self.assertEqual(payload["findings"][0]["source"], "external:openvas")


if __name__ == "__main__":
    unittest.main()
