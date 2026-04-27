import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from vulnscan import main


class CliTests(unittest.TestCase):
    def test_cli_fail_on_threshold(self):
        with tempfile.TemporaryDirectory() as tempdir:
            target = Path(tempdir) / "sample.py"
            target.write_text("eval(input())\n", encoding="utf-8")

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                exit_code = main([str(target), "--format", "json", "--no-deps", "--fail-on", "CRITICAL"])

            self.assertEqual(exit_code, 1)
            self.assertIn('"findings"', stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
