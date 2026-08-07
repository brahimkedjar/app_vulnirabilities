"""Container entry point for the VulnScan Pro GitHub Action."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from vulnscan import main


def run(argv: list[str]) -> int:
    if len(argv) != 4:
        print("Expected target, fail-on, min-severity, and output arguments.", file=sys.stderr)
        return 2

    target, fail_on, min_severity, output = argv
    output_path = Path(output).resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    result = main([
        target,
        "--format", "sarif",
        "--output", str(output_path),
        "--fail-on", fail_on,
        "--min-severity", min_severity,
        "--no-deps",
    ])

    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with Path(github_output).open("a", encoding="utf-8") as handle:
            handle.write(f"sarif={output_path}\n")
    return result


if __name__ == "__main__":
    raise SystemExit(run(sys.argv[1:]))

