import tempfile
import unittest
from pathlib import Path

from engine.dependency_scanner import DependencyScanner


class DependencyScannerTests(unittest.TestCase):
    def test_audit_path_reports_manifest_vulnerability(self):
        with tempfile.TemporaryDirectory() as tempdir:
            manifest = Path(tempdir) / "requirements.txt"
            manifest.write_text("django==2.2.0\n", encoding="utf-8")

            scanner = DependencyScanner()

            def fake_query_osv(dependencies):
                dependency = dependencies[0]
                return {
                    dependency: [{
                        "id": "GHSA-test-1234",
                        "summary": "Example advisory",
                        "database_specific": {"severity": "HIGH"},
                        "references": [{"url": "https://example.com/advisory"}],
                        "affected": [{
                            "ranges": [{
                                "events": [{"introduced": "0"}, {"fixed": "4.2.11"}],
                            }]
                        }],
                    }]
                }

            scanner._query_osv = fake_query_osv
            findings = scanner.audit_path(tempdir)

            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["package"], "django")
            self.assertEqual(findings[0]["fixed_versions"], ["4.2.11"])
            self.assertEqual(findings[0]["source"], "dependency")


if __name__ == "__main__":
    unittest.main()
