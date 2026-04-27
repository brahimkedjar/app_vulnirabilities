"""
Shared scan orchestration for the CLI and web UI.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from .analyzer import FileAnalyzer
from .dependency_scanner import DependencyScanner
from .har_analyzer import HarAnalyzer
from .reporter import filter_findings, render_report, sort_findings, summarize_findings
from .web_scanner import WebScanner


SCANNER_VERSION = "1.2.0"


@dataclass(slots=True)
class ScanOptions:
    report_format: str = "text"
    min_severity: Optional[str] = None
    fail_on: Optional[str] = None
    language: Optional[str] = None
    exclude: list[str] = field(default_factory=list)
    enable_taint: bool = True
    enable_secrets: bool = True
    enable_dependencies: bool = True
    depth: int = 2
    timeout: int = 10
    active_scan: bool = True
    verbose: bool = False
    request_headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    user_agent: Optional[str] = None
    request_delay: float = 0.0
    max_pages: int = 50
    allowed_hosts: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ScanResult:
    target: str
    findings: list[dict]
    summary: dict
    report_format: str
    fail_on: Optional[str] = None
    scanner_version: str = SCANNER_VERSION

    @property
    def should_fail(self) -> bool:
        return should_fail(self.findings, self.fail_on)

    def render(self, report_format: Optional[str] = None) -> str:
        selected_format = report_format or self.report_format
        return render_report(
            self.findings,
            selected_format,
            self.target,
            scanner_version=self.scanner_version,
        )

    def to_payload(self) -> dict:
        return {
            "target": self.target,
            "summary": self.summary,
            "findings": self.findings,
            "report_format": self.report_format,
            "scanner_version": self.scanner_version,
        }


def run_scan(target: str, options: ScanOptions) -> ScanResult:
    findings = run_scan_findings(target, options)
    filtered = sort_findings(filter_findings(findings, options.min_severity))
    return ScanResult(
        target=target,
        findings=filtered,
        summary=summarize_findings(filtered),
        report_format=options.report_format,
        fail_on=options.fail_on,
    )


def run_scan_findings(target: str, options: ScanOptions) -> list[dict]:
    if is_url(target):
        findings = _run_web_scan(target, options)
    elif is_har_path(target):
        findings = _run_har_scan(target, options)
    else:
        findings = _run_code_scan(target, options)
    return findings


def is_url(value: str) -> bool:
    parsed = urlparse(value)
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def is_har_path(value: str) -> bool:
    path = Path(value)
    return path.is_file() and path.suffix.lower() == ".har"


def should_fail(findings: list[dict], threshold: Optional[str]) -> bool:
    if not threshold:
        return False
    order = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    threshold_rank = order[threshold.upper()]
    for finding in findings:
        severity = str(finding.get("severity", "INFO")).upper()
        if order.get(severity, 0) >= threshold_rank:
            return True
    return False


def _run_code_scan(target: str, options: ScanOptions) -> list[dict]:
    path = Path(target)
    if not path.exists():
        raise FileNotFoundError(f"Target does not exist: {target}")

    analyzer = FileAnalyzer(
        verbose=options.verbose,
        enable_taint=options.enable_taint,
        enable_secrets=options.enable_secrets,
        forced_language=options.language,
    )
    findings = (
        analyzer.analyze_directory(str(path), exclude=options.exclude)
        if path.is_dir()
        else analyzer.analyze_file(str(path))
    )

    if options.enable_dependencies:
        dependency_scanner = DependencyScanner(timeout=options.timeout, verbose=options.verbose)
        findings.extend(dependency_scanner.audit_path(str(path)))

    return findings


def _run_har_scan(target: str, options: ScanOptions) -> list[dict]:
    path = Path(target)
    if not path.exists():
        raise FileNotFoundError(f"Target does not exist: {target}")
    analyzer = HarAnalyzer(verbose=options.verbose)
    return analyzer.analyze_file(str(path))


def _run_web_scan(target: str, options: ScanOptions) -> list[dict]:
    scanner = WebScanner(
        timeout=options.timeout,
        depth=max(options.depth, 0),
        active_scan=options.active_scan,
        verbose=options.verbose,
        default_headers=options.request_headers,
        cookies=options.cookies,
        user_agent=options.user_agent,
        request_delay=max(options.request_delay, 0.0),
        max_pages=max(options.max_pages, 1),
        allowed_hosts=options.allowed_hosts,
    )
    return scanner.scan(target)
