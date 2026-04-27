"""
Scoped defensive assessment suite for authorized environments.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from engine.assessment_profiles import build_profile
from engine.assessment_reporting import build_assessment_json, build_validation_burp_xml, render_assessment
from engine.api_surface_analyzer import ApiSurfaceAnalyzer, SurfaceInventory
from engine.har_analyzer import HarAnalyzer
from engine.reporter import write_report
from engine.risk_correlator import cluster_vulns
from engine.safe_web_checks import AssessmentBundle, build_validation_cases, validate_surface
from engine.service import SCANNER_VERSION, ScanOptions, run_scan_findings
from engine.validation_fixtures import available_fixtures, generate_validation_lab


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="assessment_suite",
        description="Scoped defensive assessment suite for authorized web and code reviews.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_parser = subparsers.add_parser("validate", help="Validate a scoped URL with passive discovery and low-risk checks.")
    validate_parser.add_argument("target", help="Authorized target URL.")
    validate_parser.add_argument("--profile", choices=("strict", "standard", "deep"), default="standard")
    validate_parser.add_argument("--report", choices=("text", "json", "html", "sarif"), default="text")
    validate_parser.add_argument("--output", help="Write the report to a file.")
    validate_parser.add_argument("--har", action="append", default=[], help="Supplemental HAR file.")
    validate_parser.add_argument("--openapi", action="append", default=[], help="Supplemental OpenAPI file.")
    validate_parser.add_argument("--js", action="append", default=[], help="Supplemental JS asset file.")
    validate_parser.add_argument("--allow-host", action="append", default=[], help="Additional in-scope host.")
    validate_parser.add_argument("--header", action="append", default=[], help="Custom header in Name: Value form.")
    validate_parser.add_argument("--cookie", action="append", default=[], help="Cookie in name=value form.")
    validate_parser.add_argument("--user-agent", help="Override the default user agent.")
    validate_parser.add_argument("--delay", type=float, default=None, help="Delay between requests.")
    validate_parser.add_argument("--timeout", type=int, default=None, help="HTTP timeout.")
    validate_parser.add_argument("--max-pages", type=int, default=None, help="Maximum pages to crawl.")
    validate_parser.add_argument("--depth", type=int, default=None, help="Maximum crawl depth.")
    validate_parser.add_argument("--reflect-validation", action="store_true", help="Run benign marker reflection checks.")
    validate_parser.add_argument("--export-burp", help="Write a safe Burp XML validation export.")

    correlate_parser = subparsers.add_parser("correlate", help="Correlate findings and surface evidence from a path, HAR, or URL.")
    correlate_parser.add_argument("target", help="File path, HAR, directory, or URL.")
    correlate_parser.add_argument("--profile", choices=("strict", "standard", "deep"), default="standard")
    correlate_parser.add_argument("--report", choices=("text", "json", "html", "sarif"), default="json")
    correlate_parser.add_argument("--output", help="Write the report to a file.")
    correlate_parser.add_argument("--har", action="append", default=[], help="Supplemental HAR file.")
    correlate_parser.add_argument("--openapi", action="append", default=[], help="Supplemental OpenAPI file.")
    correlate_parser.add_argument("--js", action="append", default=[], help="Supplemental JS asset file.")
    correlate_parser.add_argument("--allow-host", action="append", default=[], help="Additional in-scope host.")

    fixture_parser = subparsers.add_parser("fixture", help="Generate a local validation fixture.")
    fixture_parser.add_argument("pattern_id", choices=available_fixtures())
    fixture_parser.add_argument("--output-dir", default="lab/generated", help="Directory where the fixture should be created.")

    parser.add_argument("--version", action="version", version=f"%(prog)s {SCANNER_VERSION}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "validate":
        return _cmd_validate(args, parser)
    if args.command == "correlate":
        return _cmd_correlate(args, parser)
    if args.command == "fixture":
        return _cmd_fixture(args)
    parser.exit(2, "Unknown command.\n")


def _cmd_validate(args, parser: argparse.ArgumentParser) -> int:
    try:
        profile = build_profile(
            args.profile,
            allowed_hosts=args.allow_host,
            request_headers=_parse_headers(args.header),
            cookies=_parse_cookies(args.cookie),
            user_agent=args.user_agent,
            request_delay=args.delay,
            timeout=args.timeout,
            max_pages=args.max_pages,
            max_depth=args.depth,
            allow_active_validation=args.reflect_validation,
        )
        bundle = validate_surface(
            args.target,
            profile,
            har_files=args.har,
            openapi_files=args.openapi,
            js_files=args.js,
            enable_reflection_validation=args.reflect_validation,
        )
    except ValueError as exc:
        parser.exit(2, f"{exc}\n")
    except Exception as exc:  # pragma: no cover - surfaced to CLI
        parser.exit(1, f"Assessment failed: {exc}\n")

    rendered = render_assessment(bundle, args.report, scanner_version=SCANNER_VERSION)
    if args.output:
        write_report(rendered, args.output)
        if args.report == "text":
            print(rendered, end="")
        else:
            print(f"Report written to {args.output}")
    else:
        print(rendered, end="" if rendered.endswith("\n") else "\n")

    if args.export_burp:
        write_report(build_validation_burp_xml(bundle), args.export_burp)
        print(f"Validation Burp export written to {args.export_burp}")
    return 0


def _cmd_correlate(args, parser: argparse.ArgumentParser) -> int:
    try:
        profile = build_profile(args.profile, allowed_hosts=args.allow_host)
        bundle = _build_bundle_for_target(args.target, profile, har_files=args.har, openapi_files=args.openapi, js_files=args.js)
    except ValueError as exc:
        parser.exit(2, f"{exc}\n")
    except FileNotFoundError as exc:
        parser.exit(2, f"{exc}\n")
    except Exception as exc:  # pragma: no cover - surfaced to CLI
        parser.exit(1, f"Correlation failed: {exc}\n")

    rendered = render_assessment(bundle, args.report, scanner_version=SCANNER_VERSION)
    if args.output:
        write_report(rendered, args.output)
        print(f"Report written to {args.output}")
    else:
        print(rendered, end="" if rendered.endswith("\n") else "\n")
    return 0


def _cmd_fixture(args) -> int:
    destination = generate_validation_lab(args.pattern_id, args.output_dir)
    print(destination)
    return 0


def _build_bundle_for_target(
    target: str,
    profile,
    *,
    har_files: list[str],
    openapi_files: list[str],
    js_files: list[str],
) -> AssessmentBundle:
    analyzer = ApiSurfaceAnalyzer(profile)
    path = Path(target)

    if target.startswith(("http://", "https://")):
        return validate_surface(
            target,
            profile,
            har_files=har_files,
            openapi_files=openapi_files,
            js_files=js_files,
            enable_reflection_validation=False,
        )

    findings = []
    surface = SurfaceInventory(target=target)

    if path.is_file() and path.suffix.lower() == ".har":
        findings.extend(HarAnalyzer().analyze_file(target))
        surface.merge(analyzer.analyze_har_file(target))
    elif path.exists():
        findings.extend(
            run_scan_findings(
                target,
                ScanOptions(
                    report_format="json",
                    enable_dependencies=True,
                    active_scan=False,
                    depth=0,
                ),
            )
        )
        if path.is_file() and path.suffix.lower() == ".json":
            try:
                surface.merge(analyzer.analyze_openapi_file(target))
            except Exception:
                pass
        if path.is_file() and path.suffix.lower() in {".js", ".mjs", ".cjs"}:
            surface.merge(analyzer.analyze_js_file(target))
    else:
        raise FileNotFoundError(f"Target does not exist: {target}")

    for har_path in har_files:
        if Path(har_path).is_file():
            findings.extend(HarAnalyzer().analyze_file(har_path))
            surface.merge(analyzer.analyze_har_file(har_path))
    for openapi_path in openapi_files:
        if Path(openapi_path).is_file():
            surface.merge(analyzer.analyze_openapi_file(openapi_path))
    for js_path in js_files:
        if Path(js_path).is_file():
            surface.merge(analyzer.analyze_js_file(js_path))

    validation_cases = build_validation_cases(surface)
    clusters = cluster_vulns(findings, validation_cases)
    return AssessmentBundle(
        target=target,
        profile_name=profile.name,
        findings=findings,
        surface=surface,
        validation_cases=validation_cases,
        clusters=clusters,
    )


def _parse_headers(values: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in values:
        name, separator, value = item.partition(":")
        if not separator or not name.strip():
            raise ValueError(f"Invalid header value: {item!r}. Expected Name: Value.")
        parsed[name.strip()] = value.strip()
    return parsed


def _parse_cookies(values: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in values:
        name, separator, value = item.partition("=")
        if not separator or not name.strip():
            raise ValueError(f"Invalid cookie value: {item!r}. Expected name=value.")
        parsed[name.strip()] = value.strip()
    return parsed


if __name__ == "__main__":
    sys.exit(main())
