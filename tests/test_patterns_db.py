import unittest

from engine.patterns_db import PATTERNS_BY_ID, VULNERABILITY_PATTERNS


class PatternCatalogTests(unittest.TestCase):
    def test_catalog_contains_large_generated_expansion(self):
        self.assertGreaterEqual(len(VULNERABILITY_PATTERNS), 430)

        expected_ids = {
            "FRONT-101",
            "FRONT-126",
            "API-122",
            "CLOUD-134",
            "MOBILE-122",
            "FRAME-120",
            "CONFX-401",
            "SRVX-450",
            "CIX-480",
            "MOBWV-530",
            "APIFL-560",
        }
        self.assertTrue(expected_ids.issubset(PATTERNS_BY_ID.keys()))


if __name__ == "__main__":
    unittest.main()
