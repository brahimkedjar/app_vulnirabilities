"""
Run VulnScan Pro against the local validation lab and verify expected findings.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from engine.reporter import render_report, write_report
from engine.web_scanner import WebScanner
from lab.vulnlab_server import run_lab_server


EXPECTED_IDS = {
    "CRYPTO-TLS",
    "HEADER-HSTS",
    "HEADER-CSP",
    "AUTH-003-A",
    "CSRF-002",
    "CSRF-001",
    "AUTH-PASSWORD-HTTP",
    "INJ-001-WEB",
    "XSS-WEB",
    "SSTI-WEB",
    "PATH-WEB",
    "REDIR-WEB",
    "SSRF-WEB",
    "EXPOSED-GIT",
    "EXPOSED-ENV",
    "EXPOSED-SOURCEMAP",
    "METHODS-DANGEROUS",
    "METHODS-TRACE",
    "CORS-REFLECT-CREDS",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="validate_web_scanner",
        description="Validate the web scanner against a controlled local vulnerable lab.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif", "html"),
        default="text",
        help="Output report format for the full scan report.",
    )
    parser.add_argument("--output", help="Optional report output path.")
    parser.add_argument("--depth", type=int, default=2, help="Crawler depth.")
    parser.add_argument("--timeout", type=int, default=5, help="Scanner timeout in seconds.")
    parser.add_argument("--passive", action="store_true", help="Disable active probes.")
    return parser


def run_validation(depth: int = 2, timeout: int = 5, active_scan: bool = True) -> dict:
    with run_lab_server() as (_, _, base_url):
        scanner = WebScanner(timeout=timeout, depth=depth, active_scan=active_scan, verbose=False)
        findings = scanner.scan(base_url)

    found_ids = {finding["id"] for finding in findings}
    missing_ids = sorted(EXPECTED_IDS - found_ids)
    unexpected_ids = sorted(found_ids - EXPECTED_IDS)

    return {
        "target": base_url,
        "findings": findings,
        "found_ids": sorted(found_ids),
        "missing_ids": missing_ids,
        "unexpected_ids": unexpected_ids,
        "passed": not missing_ids,
    }


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    result = run_validation(depth=args.depth, timeout=args.timeout, active_scan=not args.passive)
    report = render_report(result["findings"], args.format, result["target"], scanner_version="validation-lab")

    if args.output:
        output_path = Path(args.output)
        write_report(report, str(output_path))

    print("Validation target:", result["target"])
    print("Expected findings:", len(EXPECTED_IDS))
    print("Observed findings:", len(result["found_ids"]))
    print("Missing findings:", ", ".join(result["missing_ids"]) if result["missing_ids"] else "none")
    print("Validation status:", "PASS" if result["passed"] else "FAIL")
    print()

    if args.format == "json":
        print(json.dumps({
            "target": result["target"],
            "passed": result["passed"],
            "missing_ids": result["missing_ids"],
            "found_ids": result["found_ids"],
        }, indent=2))
    else:
        print(report)

    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
