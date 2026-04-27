import unittest

from lab.validate_web_scanner import run_validation


class ValidationLabTests(unittest.TestCase):
    def test_validation_lab_has_no_missing_expected_findings(self):
        result = run_validation(depth=2, timeout=5, active_scan=True)
        self.assertTrue(result["passed"], msg=f"Missing findings: {result['missing_ids']}")


if __name__ == "__main__":
    unittest.main()
