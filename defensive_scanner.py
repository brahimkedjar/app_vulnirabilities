#!/usr/bin/env python3
"""
Defensive Scanner v2 — authorized passive recon + validation test generator.

All scans require a signed scope document (JSON).  No active exploitation,
no brute-force, no destructive payloads are executed automatically.

Subcommands
-----------
  scan          Full passive pipeline (v2): nmap+amass+dnsrecon+sublist3r+
                whatweb+httpx+gobuster+nuclei+ssl — writes reports to --report-dir
  validate      Quick passive recon + Burp/ZAP test cases (v1, kept for compat)
  static        Static source-code analysis on a local path
  init-scope    Write a sample scope JSON template to fill in
  tools         Show which Kali/recon tools are installed
  import-report Normalize Nmap/ZAP/Nikto/Nuclei/OpenVAS reports

Usage examples
--------------
  # Create a scope file first
  python defensive_scanner.py init-scope scope.json --host example.com

  # Full v2 pipeline with timestamped reports
  python defensive_scanner.py scan https://example.com --scope scope.json

  # Save reports to custom directory
  python defensive_scanner.py scan https://example.com --scope scope.json --report-dir ./reports

  # Quick validate with Burp XML (v1 style)
  python defensive_scanner.py validate https://example.com --scope scope.json

  # Static analysis on local code (no scope required)
  python defensive_scanner.py static /path/to/project --format json

  # Check which tools are available
  python defensive_scanner.py tools
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import textwrap
import xml.etree.ElementTree as ET
from base64 import b64encode
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlparse

# ── Engine imports ────────────────────────────────────────────────────────────

sys.path.insert(0, str(Path(__file__).parent))

from engine.scope_validator import (
    ScopeDocument,
    ScopeViolation,
    load_scope,
    create_sample_scope,
)
from engine.kali_wrapper import (
    tool_status,
    run_nmap,
    run_whatweb,
    run_gobuster,
    run_nuclei,
    run_ssl_check,
    generate_validation_tests,
)
from engine.enterprise_tools import import_report

# ── Console helpers ───────────────────────────────────────────────────────────

def _safe(s: str) -> str:
    return s.replace("→", "->").replace("—", "-").replace("–", "-")


def _info(msg: str) -> None:
    print(f"[*] {_safe(msg)}", flush=True)


def _ok(msg: str) -> None:
    print(f"[+] {_safe(msg)}", flush=True)


def _warn(msg: str) -> None:
    print(f"[!] {_safe(msg)}", file=sys.stderr, flush=True)


def _err(msg: str) -> None:
    print(f"[-] {_safe(msg)}", file=sys.stderr, flush=True)


# ── Recon runner ─────────────────────────────────────────────────────────────

def run_passive_recon(target: str, scope: ScopeDocument, *,
                      timeout: int = 120) -> List[Dict]:
    """Run all available passive/safe recon tools and return merged findings."""
    all_findings: List[Dict] = []
    entry = scope.check_target(target)
    permitted = [t.lower() for t in entry.get("permitted_tests", [])]

    def _allowed(test_id: str) -> bool:
        return not permitted or test_id in permitted

    tools_run: List[str] = []
    tools_skipped: List[str] = []

    # nmap — port_scan
    if _allowed("port_scan"):
        _info("Running nmap (safe scripts)...")
        try:
            findings = run_nmap(target, scope, timeout=timeout)
            all_findings.extend(findings)
            tools_run.append("nmap")
        except ScopeViolation as e:
            _warn(str(e))
    else:
        tools_skipped.append("nmap (port_scan not in permitted_tests)")

    # whatweb — passive_recon
    if _allowed("passive_recon"):
        _info("Running whatweb (technology fingerprint)...")
        try:
            findings = run_whatweb(target, scope, timeout=30)
            all_findings.extend(findings)
            tools_run.append("whatweb")
        except ScopeViolation as e:
            _warn(str(e))
    else:
        tools_skipped.append("whatweb (passive_recon not in permitted_tests)")

    # gobuster — web_scan (only for http/https targets)
    if _allowed("web_scan") and target.startswith(("http://", "https://")):
        _info("Running gobuster (directory enumeration)...")
        try:
            findings = run_gobuster(target, scope, timeout=timeout)
            all_findings.extend(findings)
            tools_run.append("gobuster")
        except ScopeViolation as e:
            _warn(str(e))
    elif not target.startswith(("http://", "https://")):
        tools_skipped.append("gobuster (non-HTTP target)")
    else:
        tools_skipped.append("gobuster (web_scan not in permitted_tests)")

    # nuclei — web_scan
    if _allowed("web_scan") and target.startswith(("http://", "https://")):
        _info("Running nuclei (safe templates only)...")
        try:
            findings = run_nuclei(target, scope, timeout=timeout)
            all_findings.extend(findings)
            tools_run.append("nuclei")
        except ScopeViolation as e:
            _warn(str(e))

    # ssl_check
    if _allowed("ssl_check") and target.startswith("https://"):
        _info("Running SSL/TLS check...")
        try:
            findings = run_ssl_check(target, scope, timeout=60)
            all_findings.extend(findings)
            tools_run.append("ssl_check")
        except ScopeViolation as e:
            _warn(str(e))
    elif not target.startswith("https://"):
        tools_skipped.append("ssl_check (not an HTTPS target)")
    else:
        tools_skipped.append("ssl_check (ssl_check not in permitted_tests)")

    _ok(f"Recon complete: {len(tools_run)} tools ran, {len(all_findings)} findings")
    if tools_skipped:
        for s in tools_skipped:
            _info(f"  Skipped: {s}")

    return all_findings


# ── Report builders ───────────────────────────────────────────────────────────

def _severity_order(sev: str) -> int:
    return {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}.get(sev.upper(), 5)


def build_recon_json(target: str, scope: ScopeDocument,
                     findings: List[Dict], validation_tests: Optional[Dict]) -> Dict:
    counts: Dict[str, int] = {}
    for f in findings:
        sev = f.get("severity", "INFO").upper()
        counts[sev] = counts.get(sev, 0) + 1

    return {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scanner": "VulnScan Pro / defensive_scanner",
        "engagement": scope.engagement_name,
        "authorized_by": scope.authorized_by,
        "target": target,
        "finding_counts": counts,
        "total_findings": len(findings),
        "findings": sorted(findings, key=lambda f: _severity_order(f.get("severity", "INFO"))),
        "validation_tests": validation_tests,
    }


def build_burp_xml(validation_tests: Dict) -> str:
    """Convert generated test cases to a Burp Suite importable XML."""
    root = ET.Element("items", burpVersion="2023.1", exportTime=datetime.now().isoformat())

    for class_name, tests in validation_tests.get("test_classes", {}).items():
        for test in tests:
            item = ET.SubElement(root, "item")
            ET.SubElement(item, "time").text = datetime.now().isoformat()
            ET.SubElement(item, "url").text   = test.get("url", "")
            ET.SubElement(item, "host", ip="").text = urlparse(test.get("url","")).hostname or ""
            ET.SubElement(item, "port").text   = str(urlparse(test.get("url","")).port or
                                                     (443 if test.get("url","").startswith("https") else 80))
            ET.SubElement(item, "protocol").text = "https" if "https://" in test.get("url","") else "http"
            ET.SubElement(item, "method").text   = test.get("method", "GET")
            ET.SubElement(item, "path").text     = urlparse(test.get("url","")).path or "/"
            ET.SubElement(item, "extension").text = ""
            ET.SubElement(item, "comment").text  = (
                f"[{class_name}] {test.get('check', test.get('detection',''))}"
            )

            method = test.get("method", "GET")
            url = test.get("url", "")
            path = urlparse(url).path or "/"
            raw_headers = f"{method} {path} HTTP/1.1\r\nHost: {urlparse(url).hostname or ''}\r\n"
            body = ""
            if test.get("headers"):
                for k, v in test["headers"].items():
                    raw_headers += f"{k}: {v}\r\n"
            if method == "POST" and test.get("body"):
                body = json.dumps(test["body"])
                raw_headers += f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n"
            raw_headers += "\r\n"
            raw_request = (raw_headers + body).encode("utf-8", errors="replace")
            ET.SubElement(item, "request", base64="true").text = b64encode(raw_request).decode()
            ET.SubElement(item, "response", base64="true").text = ""
            ET.SubElement(item, "responseLength").text = "0"
            ET.SubElement(item, "mimetype").text = ""
            ET.SubElement(item, "highlight").text = ""
            ET.SubElement(item, "status").text = ""

    ET.indent(root, space="  ")
    return '<?xml version="1.0"?>\n' + ET.tostring(root, encoding="unicode")


def build_html_guide(target: str, scope: ScopeDocument,
                     findings: List[Dict], validation_tests: Optional[Dict]) -> str:
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M UTC")

    sev_colors = {
        "CRITICAL": "#e74c3c", "HIGH": "#e67e22",
        "MEDIUM":   "#f1c40f", "LOW":  "#2ecc71", "INFO": "#95a5a6",
    }

    def sev_badge(sev: str) -> str:
        col = sev_colors.get(sev.upper(), "#aaa")
        return (f'<span style="background:{col};color:#fff;padding:2px 8px;'
                f'border-radius:4px;font-size:0.8em;font-weight:bold">{sev}</span>')

    # Recon findings table
    rows = ""
    for f in sorted(findings, key=lambda x: _severity_order(x.get("severity","INFO"))):
        sev  = f.get("severity", "INFO").upper()
        rows += (
            f'<tr><td>{sev_badge(sev)}</td>'
            f'<td><code>{f.get("id","")}</code></td>'
            f'<td><strong>{f.get("name","")}</strong><br>'
            f'<small>{f.get("description","")[:200]}</small></td>'
            f'<td><small>{f.get("source","")}</small></td>'
            f'<td><small>{f.get("fix","") or "-"}</small></td></tr>\n'
        )

    # Validation tests table
    test_rows = ""
    if validation_tests:
        for class_name, tests in validation_tests.get("test_classes", {}).items():
            for t in tests:
                test_rows += (
                    f'<tr><td><code>{class_name}</code></td>'
                    f'<td><span class="method-badge">{t.get("method","GET")}</span></td>'
                    f'<td><code>{t.get("url","")}</code></td>'
                    f'<td>{t.get("check", t.get("detection",""))}</td>'
                    f'<td><em>{t.get("expected", t.get("manual_note",""))}</em></td></tr>\n'
                )

    counts: Dict[str, int] = {}
    for f in findings:
        sev = f.get("severity","INFO").upper()
        counts[sev] = counts.get(sev, 0) + 1

    summary_cards = "".join(
        f'<div class="card"><div class="num" style="color:{sev_colors.get(severity, "#aaa")}">'
        f'{counts.get(severity, 0)}</div><div class="lbl">{severity.title()}</div></div>'
        for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Defensive Scan Report — {target}</title>
  <style>
    :root {{--accent:#4f8ef7;--bg:#0d1117;--surface:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e}}
    *{{box-sizing:border-box;margin:0;padding:0}}
    body{{background:var(--bg);color:var(--text);font:14px/1.6 system-ui,sans-serif;padding:24px}}
    h1{{font-size:1.5rem;margin-bottom:4px}} h2{{font-size:1.1rem;margin:28px 0 10px;color:var(--accent)}}
    .meta{{color:var(--muted);font-size:.85rem;margin-bottom:24px}}
    .summary{{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:28px}}
    .card{{background:var(--surface);border:1px solid var(--border);border-radius:8px;
           padding:14px 22px;min-width:110px;text-align:center}}
    .card .num{{font-size:2rem;font-weight:700}} .card .lbl{{font-size:.75rem;color:var(--muted)}}
    table{{width:100%;border-collapse:collapse;margin-bottom:24px;background:var(--surface)}}
    th{{background:var(--border);padding:8px 10px;text-align:left;font-size:.8rem;color:var(--muted)}}
    td{{padding:8px 10px;border-bottom:1px solid var(--border);font-size:.83rem;vertical-align:top}}
    tr:hover td{{background:#1c2128}} code{{background:#21262d;padding:1px 5px;border-radius:3px}}
    .method-badge{{background:#4f8ef7;color:#fff;padding:1px 6px;border-radius:3px;font-size:.78rem}}
    .scope-box{{background:var(--surface);border:1px solid var(--border);border-radius:8px;
               padding:16px 20px;margin-bottom:28px;font-size:.88rem}}
    .scope-box p{{margin:2px 0}} .scope-box strong{{color:var(--accent)}}
    .warning-box{{background:#2d1e0e;border:1px solid #e67e22;border-radius:6px;
                 padding:12px 16px;margin-bottom:24px;font-size:.85rem;color:#f0a060}}
  </style>
</head>
<body>
<h1>Defensive Security Scan Report</h1>
<p class="meta">Target: <strong>{target}</strong> &nbsp;|&nbsp; Generated: {now_str}</p>

<div class="warning-box">
  This report is produced by <strong>VulnScan Pro Defensive Scanner</strong>.
  All scans were passive/read-only.  Validation tests below are for
  <strong>manual execution only</strong> on authorized systems.
</div>

<div class="scope-box">
  <p><strong>Engagement:</strong> {scope.engagement_name}</p>
  <p><strong>Authorized by:</strong> {scope.authorized_by}</p>
  <p><strong>Signed:</strong> {scope.date_signed} &nbsp;|&nbsp;
     <strong>Expires:</strong> {scope.expiry_date or 'no expiry'}</p>
</div>

<div class="summary">
  <div class="card"><div class="num">{len(findings)}</div><div class="lbl">Total</div></div>
  {summary_cards}
</div>

<h2>Recon Findings ({len(findings)})</h2>
<table>
  <tr><th>Severity</th><th>ID</th><th>Finding</th><th>Source</th><th>Fix</th></tr>
  {rows or '<tr><td colspan="5" style="text-align:center;color:var(--muted)">No findings</td></tr>'}
</table>

<h2>Validation Test Cases ({validation_tests.get("total_tests", 0) if validation_tests else 0})</h2>
<p style="color:var(--muted);font-size:.83rem;margin-bottom:10px">
  Import <code>validation_tests.xml</code> into Burp Suite or OWASP ZAP for manual testing.
  Do NOT automate — each test requires human review of results.
</p>
<table>
  <tr><th>Class</th><th>Method</th><th>URL</th><th>Check</th><th>Expected / Note</th></tr>
  {test_rows or '<tr><td colspan="5" style="text-align:center;color:var(--muted)">No test cases generated</td></tr>'}
</table>

</body>
</html>"""


# ── Static analysis wrapper ───────────────────────────────────────────────────

def run_static_analysis(path: str, min_severity: Optional[str] = None,
                        fmt: str = "text") -> int:
    """Run VulnScan Pro static analyzer on a local path.  Returns exit code."""
    try:
        from engine.service import run_scan
    except ImportError:
        _err("engine.service not found — cannot run static analysis.")
        return 1

    _info(f"Running static analysis on: {path}")
    try:
        result = run_scan(path, {
            "min_severity":    min_severity,
            "enable_taint":    True,
            "enable_secrets":  True,
            "enable_deps":     True,
        })
    except Exception as exc:
        _err(f"Static analysis failed: {exc}")
        return 1

    findings = result.get("findings", [])
    if min_severity:
        order = _severity_order(min_severity.upper())
        findings = [f for f in findings if _severity_order(f.get("severity","INFO")) <= order]

    if fmt == "json":
        print(json.dumps(result, indent=2, default=str))
    else:
        if not findings:
            _ok("No findings above threshold.")
        for f in sorted(findings, key=lambda x: _severity_order(x.get("severity","INFO"))):
            sev  = f.get("severity","INFO").upper()
            loc  = f'{f.get("file","?")}'
            line = f.get("line", 0)
            if line:
                loc += f":{line}"
            print(f"  [{sev:8s}] {f.get('id','?'):25s}  {loc}")
            print(f"             {f.get('name','')}")
            if f.get("fix"):
                print(f"             Fix: {f['fix'][:120]}")
            print()

    total = len(findings)
    _ok(f"Static analysis done: {total} finding(s) at or above threshold")
    return 0 if total == 0 else 1


# ── Subcommand handlers ───────────────────────────────────────────────────────

def cmd_validate(args: argparse.Namespace) -> int:
    # Load and display scope
    _info(f"Loading scope document: {args.scope}")
    try:
        scope = load_scope(args.scope)
    except (FileNotFoundError, ValueError) as exc:
        _err(f"Scope load failed: {exc}")
        return 1

    _ok("Scope document valid:")
    for line in scope.summary().splitlines():
        print(f"    {line}")
    print()

    # Validate target against scope
    try:
        scope.check_target(args.target)
    except ScopeViolation as exc:
        _err(str(exc))
        return 1

    _ok(f"Target '{args.target}' is in scope.")
    print()

    findings: List[Dict] = []
    validation_tests: Optional[Dict] = None

    # Passive recon
    if not args.tests_only:
        findings = run_passive_recon(args.target, scope, timeout=args.timeout)
        print()

    # Validation test generation
    if not args.recon_only:
        _info("Generating validation test cases (no requests sent)...")
        try:
            validation_tests = generate_validation_tests(args.target, scope)
            _ok(f"  {validation_tests['total_tests']} test cases across "
                f"{len(validation_tests['test_classes'])} categories")
        except ScopeViolation as exc:
            _warn(f"Test generation blocked by scope: {exc}")
        print()

    # Determine output prefix
    out_prefix = args.output or _default_prefix(args.target)
    out_dir = Path(out_prefix).parent
    out_dir.mkdir(parents=True, exist_ok=True)

    # Write JSON report
    json_path = Path(f"{out_prefix}_recon.json")
    report    = build_recon_json(args.target, scope, findings, validation_tests)
    json_path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    _ok(f"JSON report   -> {json_path}")

    # Write Burp XML
    if validation_tests and not args.recon_only:
        xml_path = Path(f"{out_prefix}_validation_tests.xml")
        xml_path.write_text(build_burp_xml(validation_tests), encoding="utf-8")
        _ok(f"Burp XML      -> {xml_path}")

    # Write HTML guide
    html_path = Path(f"{out_prefix}_manual_guide.html")
    html_path.write_text(
        build_html_guide(args.target, scope, findings, validation_tests),
        encoding="utf-8",
    )
    _ok(f"HTML guide    -> {html_path}")

    print()
    _ok("Defensive scan complete.")
    crit = sum(1 for f in findings if f.get("severity","").upper() == "CRITICAL")
    high = sum(1 for f in findings if f.get("severity","").upper() == "HIGH")
    print(f"    CRITICAL: {crit}  HIGH: {high}  TOTAL: {len(findings)}")
    return 0


def cmd_static(args: argparse.Namespace) -> int:
    return run_static_analysis(args.path,
                               min_severity=args.min_severity,
                               fmt=args.format)


def cmd_init_scope(args: argparse.Namespace) -> int:
    try:
        create_sample_scope(args.output, target_host=args.host)
        _info("Edit the file, fill in engagement details, then run validate.")
        return 0
    except Exception as exc:
        _err(f"Failed to write scope file: {exc}")
        return 1


def cmd_scan(args: argparse.Namespace) -> int:
    """Full v2 pipeline: all safe tools → timestamped reports in --report-dir."""
    _info(f"Loading scope document: {args.scope}")
    try:
        scope = load_scope(args.scope)
    except (FileNotFoundError, ValueError) as exc:
        _err(f"Scope load failed: {exc}")
        return 1

    _ok("Scope document valid:")
    for line in scope.summary().splitlines():
        print(f"    {line}")
    print()

    try:
        scope.check_target(args.target)
    except ScopeViolation as exc:
        _err(str(exc))
        return 1

    _ok(f"Target '{args.target}' is in scope.")
    print()

    # Build report directory: <report_dir>/<engagement_slug>/<timestamp>/
    engagement_slug = re.sub(r"[^\w\-]", "_", scope.engagement_name)[:40]
    ts_dir = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_dir = Path(args.report_dir) / engagement_slug / ts_dir
    report_dir.mkdir(parents=True, exist_ok=True)

    # Progress callback → console
    last_pct = [0]
    def _on_progress(event: Dict) -> None:
        pct = event.get("percent", 0)
        msg = event.get("message", "")
        if event["type"] == "phase_start":
            print()
            _info(f"{msg}")
        elif event["type"] == "finding":
            f = event.get("finding", {})
            sev = f.get("severity", "INFO")
            print(f"    [{sev:8s}] {f.get('name','')[:60]}")
        elif event["type"] == "complete":
            pass
        elif event["type"] == "error":
            _warn(msg)
        elif pct != last_pct[0]:
            _info(f"[{pct:3d}%] {msg}")
            last_pct[0] = pct

    try:
        from engine.scan_pipeline import ScanPipeline
    except ImportError:
        _err("engine.scan_pipeline not found — ensure v2 engine modules are present.")
        return 1

    pipeline = ScanPipeline(
        target       = args.target,
        scope        = scope,
        progress_cb  = _on_progress,
        tool_timeout = args.timeout,
    )
    result = pipeline.run()

    findings         = result["findings"]
    validation_tests = result.get("validation_tests")

    # ── Write outputs ──────────────────────────────────────────────────────
    print()
    prefix = report_dir / "scan"

    json_path = Path(f"{prefix}_recon.json")
    full_report = build_recon_json(args.target, scope, findings, validation_tests)
    full_report.update({
        "started_at":    result.get("started_at"),
        "completed_at":  result.get("completed_at"),
    })
    json_path.write_text(json.dumps(full_report, indent=2, default=str), encoding="utf-8")
    _ok(f"JSON report   -> {json_path}")

    if validation_tests:
        xml_path = Path(f"{prefix}_validation_tests.xml")
        xml_path.write_text(build_burp_xml(validation_tests), encoding="utf-8")
        _ok(f"Burp XML      -> {xml_path}")

    html_path = Path(f"{prefix}_manual_guide.html")
    html_path.write_text(
        build_html_guide(args.target, scope, findings, validation_tests),
        encoding="utf-8",
    )
    _ok(f"HTML guide    -> {html_path}")
    print()

    crit = result["finding_counts"].get("CRITICAL", 0)
    high = result["finding_counts"].get("HIGH", 0)
    _ok("Pipeline complete.")
    print(f"    CRITICAL: {crit}  HIGH: {high}  TOTAL: {len(findings)}")
    print(f"    Reports  : {report_dir}")
    return 0


def cmd_tools(_args: argparse.Namespace) -> int:
    status = tool_status()
    print("\nKali / recon tool availability:")
    print("-" * 38)
    for tool, state in sorted(status.items()):
        marker = "[+]" if state == "installed" else "[-]"
        print(f"  {marker}  {tool:<20s} {state}")
    print()
    return 0


def cmd_import_report(args: argparse.Namespace) -> int:
    """Normalize an external scanner report into the common finding schema."""
    _info(f"Loading scope document: {args.scope}")
    try:
        scope = load_scope(args.scope)
        findings = import_report(args.tool, args.report_file, args.target, scope)
    except (FileNotFoundError, ValueError, ScopeViolation) as exc:
        _err(str(exc))
        return 1

    report = build_recon_json(args.target, scope, findings, None)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    _ok(f"Imported {len(findings)} normalized finding(s) -> {output}")
    return 0


# ── Helpers ───────────────────────────────────────────────────────────────────

def _default_prefix(target: str) -> str:
    parsed = urlparse(target)
    host   = (parsed.hostname or target).replace(".", "_").replace(":", "_")
    ts     = datetime.now().strftime("%Y%m%d_%H%M")
    return f"scan_results/{host}_{ts}"


# ── CLI ───────────────────────────────────────────────────────────────────────

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="defensive_scanner",
        description=textwrap.dedent("""\
            VulnScan Pro — Defensive Validation Scanner
            All scans are passive/read-only and require a signed scope document.
        """),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # ── scan (v2 full pipeline) ───────────────────────────────────────────────
    p_scan = sub.add_parser(
        "scan",
        help="Full passive recon pipeline (v2): all tools → timestamped reports",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=textwrap.dedent("""\
            Run the complete passive recon pipeline:
            nmap (safe) → amass → dnsrecon → sublist3r → whatweb → httpx
            → gobuster → nuclei (safe) → ssl_check
            Then writes JSON + Burp XML + HTML guide to --report-dir.
        """),
    )
    p_scan.add_argument("target",          help="URL or hostname to assess")
    p_scan.add_argument("--scope",         required=True, metavar="FILE",
                        help="Path to signed scope JSON (required)")
    p_scan.add_argument("--report-dir",    default="./reports", metavar="DIR",
                        help="Root directory for output reports (default: ./reports)")
    p_scan.add_argument("--timeout",       type=int, default=120, metavar="SECS",
                        help="Per-tool timeout in seconds (default: 120)")
    p_scan.set_defaults(func=cmd_scan)

    # ── validate ──────────────────────────────────────────────────────────────
    p_val = sub.add_parser(
        "validate",
        help="Passive recon + Burp/ZAP test case generation (requires scope JSON)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=textwrap.dedent("""\
            Run passive recon tools + generate manual validation test cases.
            A signed scope JSON must be provided via --scope.
        """),
    )
    p_val.add_argument("target",        help="URL or hostname to assess")
    p_val.add_argument("--scope",       required=True, metavar="FILE",
                       help="Path to signed scope JSON (required)")
    p_val.add_argument("--output",      metavar="PREFIX",
                       help="Output file prefix (default: scan_results/<host>_<ts>)")
    p_val.add_argument("--recon-only",  action="store_true",
                       help="Run recon tools only; skip test generation")
    p_val.add_argument("--tests-only",  action="store_true",
                       help="Generate test cases only; skip tool execution")
    p_val.add_argument("--timeout",     type=int, default=120, metavar="SECS",
                       help="Per-tool timeout in seconds (default: 120)")
    p_val.set_defaults(func=cmd_validate)

    # ── static ────────────────────────────────────────────────────────────────
    p_st = sub.add_parser(
        "static",
        help="Static source-code analysis on a local path",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p_st.add_argument("path",          help="File or directory to scan")
    p_st.add_argument("--format",      choices=["text", "json"], default="text",
                      help="Output format (default: text)")
    p_st.add_argument("--min-severity", metavar="SEV",
                      choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                      help="Filter findings by minimum severity")
    p_st.set_defaults(func=cmd_static)

    # ── init-scope ────────────────────────────────────────────────────────────
    p_init = sub.add_parser(
        "init-scope",
        help="Write a sample scope JSON template for you to fill in",
    )
    p_init.add_argument("output",      help="Path to write the scope template")
    p_init.add_argument("--host",      default="example.com",
                        help="Primary target host to pre-fill (default: example.com)")
    p_init.set_defaults(func=cmd_init_scope)

    # ── tools ─────────────────────────────────────────────────────────────────
    p_tools = sub.add_parser("tools", help="Show installed Kali/recon tool status")
    p_tools.set_defaults(func=cmd_tools)

    # -- import-report -------------------------------------------------------
    p_import = sub.add_parser(
        "import-report",
        help="Normalize an external Nmap/ZAP/Nikto/Nuclei/OpenVAS report",
    )
    p_import.add_argument(
        "tool",
        choices=["nmap", "zap", "nikto", "nuclei", "openvas", "greenbone"],
        help="Report producer",
    )
    p_import.add_argument("report_file", help="Path to the XML, JSON, or JSONL report")
    p_import.add_argument("--target", required=True, help="Authorized target represented by the report")
    p_import.add_argument("--scope", required=True, metavar="FILE", help="Path to signed scope JSON")
    p_import.add_argument("--output", required=True, metavar="FILE", help="Normalized JSON output path")
    p_import.set_defaults(func=cmd_import_report)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args   = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
