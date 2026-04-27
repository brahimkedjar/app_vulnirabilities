"""
VulnScan Pro command-line interface.
"""

from __future__ import annotations

import argparse
import sys

import json as _json

from engine.reporter import build_burp_export, build_pentest_report, write_report
from engine.service import SCANNER_VERSION, ScanOptions, run_scan, should_fail


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vulnscan",
        description="Multi-language code and web vulnerability scanner.",
    )
    parser.add_argument("target", help="File path, directory path, or URL to scan.")
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif", "html", "pentest", "pentest-html", "burp"),
        default="text",
        help="Output format. 'pentest' = JSON + exploit payloads; 'pentest-html' = HTML pentest report; 'burp' = Burp/ZAP import.",
    )
    parser.add_argument("--output", help="Write the report to a file instead of stdout.")
    parser.add_argument(
        "--min-severity",
        choices=("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"),
        help="Only include findings at or above this severity.",
    )
    parser.add_argument(
        "--fail-on",
        choices=("LOW", "MEDIUM", "HIGH", "CRITICAL"),
        help="Exit with status 1 if findings meet or exceed this severity.",
    )
    parser.add_argument("--language", help="Force a source language for file scans.")
    parser.add_argument("--exclude", action="append", default=[], help="Regex path exclusion for directory scans.")
    parser.add_argument("--no-taint", action="store_true", help="Disable taint analysis for source scans.")
    parser.add_argument("--no-secrets", action="store_true", help="Disable secret detection for source scans.")
    parser.add_argument("--no-deps", action="store_true", help="Disable dependency manifest auditing.")
    parser.add_argument("--depth", type=int, default=2, help="Crawl depth for URL scans.")
    parser.add_argument("--timeout", type=int, default=10, help="HTTP timeout for URL and dependency scans.")
    parser.add_argument("--passive", action="store_true", help="Disable active HTTP probing for URL scans.")
    parser.add_argument("--header", action="append", default=[], help="Custom HTTP header for URL scans in Name: Value form.")
    parser.add_argument("--cookie", action="append", default=[], help="Cookie for URL scans in name=value form.")
    parser.add_argument("--user-agent", help="Override the default HTTP User-Agent for URL scans.")
    parser.add_argument("--delay", type=float, default=0.0, help="Delay in seconds between HTTP requests for URL scans.")
    parser.add_argument("--max-pages", type=int, default=50, help="Maximum number of pages to crawl per URL scan.")
    parser.add_argument("--allow-host", action="append", default=[], help="Additional allowed host or host:port for scoped URL scans.")
    parser.add_argument("--verbose", action="store_true", help="Print progress information during the scan.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {SCANNER_VERSION}")
    parser.add_argument(
        "--exploit-payloads",
        action="store_true",
        help="Enrich findings with PoC payloads, CVSS scores, and attack chain analysis (pentest mode).",
    )
    parser.add_argument(
        "--export-burp",
        metavar="FILE",
        help="Write a Burp Suite / ZAP compatible test-case JSON to FILE.",
    )
    parser.add_argument(
        "--list-shells",
        action="store_true",
        help="Print available reverse shell / webshell templates and exit.",
    )
    parser.add_argument(
        "--list-fuzzers",
        action="store_true",
        help="Print available fuzzer template classes and exit.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    # Informational list commands (no scan needed)
    if getattr(args, 'list_shells', False):
        try:
            from engine.exploit_templates import SHELL_TEMPLATES
            print("Available shell/webshell templates (replace ATTACKER/PORT):\n")
            for name, t in SHELL_TEMPLATES.items():
                print(f"  [{name}]")
                print(f"    {t['description']}")
                print(f"    Payload : {t['payload'][:120]}")
                print(f"    Usage   : {t['usage']}\n")
        except ImportError as exc:
            parser.exit(1, f"exploit_templates not available: {exc}\n")
        return 0

    if getattr(args, 'list_fuzzers', False):
        try:
            from engine.exploit_templates import FUZZER_TEMPLATES
            print("Available fuzzer template classes:\n")
            for cls, payloads in FUZZER_TEMPLATES.items():
                print(f"  {cls} ({len(payloads)} payloads)")
        except ImportError as exc:
            parser.exit(1, f"exploit_templates not available: {exc}\n")
        return 0

    # Promote --exploit-payloads to pentest format when no explicit format given
    if getattr(args, 'exploit_payloads', False) and args.format == 'text':
        args.format = 'pentest'

    options = ScanOptions(
        report_format=args.format,
        min_severity=args.min_severity,
        fail_on=args.fail_on,
        language=args.language,
        exclude=args.exclude,
        enable_taint=not args.no_taint,
        enable_secrets=not args.no_secrets,
        enable_dependencies=not args.no_deps,
        depth=args.depth,
        timeout=args.timeout,
        active_scan=not args.passive,
        verbose=args.verbose,
        request_headers=_parse_headers(args.header),
        cookies=_parse_cookies(args.cookie),
        user_agent=args.user_agent,
        request_delay=max(args.delay, 0.0),
        max_pages=max(args.max_pages, 1),
        allowed_hosts=args.allow_host,
    )
    try:
        result = run_scan(args.target, options)
    except FileNotFoundError as exc:
        parser.exit(2, f"{exc}\n")
    except Exception as exc:
        parser.exit(1, f"Scan failed: {exc}\n")

    # Burp export (independent of primary report)
    if getattr(args, 'export_burp', None):
        burp_data = build_burp_export(result.findings, args.target)
        burp_json = _json.dumps(burp_data, indent=2)
        write_report(burp_json, args.export_burp)
        print(f"Burp export written to {args.export_burp} ({len(burp_data['scan_items'])} test cases)")

    rendered = result.render(args.format)

    if args.output:
        write_report(rendered, args.output)
        if args.format == "text":
            print(rendered, end="")
        else:
            print(f"Report written to {args.output}")
            print(f"Findings: {result.summary['total']}")
    else:
        print(rendered, end="" if rendered.endswith("\n") else "\n")

    return 1 if should_fail(result.findings, args.fail_on) else 0

def _parse_headers(values: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in values:
        name, separator, value = item.partition(":")
        if not separator or not name.strip():
            raise SystemExit(f"Invalid header value: {item!r}. Expected Name: Value.")
        parsed[name.strip()] = value.strip()
    return parsed


def _parse_cookies(values: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in values:
        name, separator, value = item.partition("=")
        if not separator or not name.strip():
            raise SystemExit(f"Invalid cookie value: {item!r}. Expected name=value.")
        parsed[name.strip()] = value.strip()
    return parsed


if __name__ == "__main__":
    sys.exit(main())
