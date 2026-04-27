"""
Finding summarization and report rendering utilities.
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional


SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
SEVERITY_RANK = {name: index for index, name in enumerate(reversed(SEVERITY_ORDER))}


def filter_findings(findings: Iterable[Dict], minimum_severity: Optional[str] = None) -> List[Dict]:
    results = list(findings)
    if not minimum_severity:
        return results

    threshold = minimum_severity.upper()
    allowed = {
        severity for severity in SEVERITY_ORDER
        if SEVERITY_ORDER.index(severity) <= SEVERITY_ORDER.index(threshold)
    }
    return [finding for finding in results if finding.get('severity', 'INFO').upper() in allowed]


def sort_findings(findings: Iterable[Dict]) -> List[Dict]:
    return sorted(
        findings,
        key=lambda finding: (
            -SEVERITY_RANK.get(str(finding.get('severity', 'INFO')).upper(), 0),
            str(finding.get('file', '')),
            int(finding.get('line', 0) or 0),
            str(finding.get('id', '')),
        ),
    )


def summarize_findings(findings: Iterable[Dict]) -> Dict:
    findings = list(findings)
    by_severity = {severity: 0 for severity in SEVERITY_ORDER}
    by_category: Dict[str, int] = {}
    by_source: Dict[str, int] = {}

    for finding in findings:
        severity = str(finding.get('severity', 'INFO')).upper()
        category = str(finding.get('category', 'UNKNOWN'))
        source = str(finding.get('source', 'unknown'))

        by_severity.setdefault(severity, 0)
        by_severity[severity] += 1
        by_category[category] = by_category.get(category, 0) + 1
        by_source[source] = by_source.get(source, 0) + 1

    return {
        'total': len(findings),
        'by_severity': by_severity,
        'by_category': dict(sorted(by_category.items())),
        'by_source': dict(sorted(by_source.items())),
    }


def build_json_report(findings: Iterable[Dict], target: str, *, scanner_version: str = '1.0.0') -> Dict:
    sorted_findings = sort_findings(findings)
    return {
        'tool': {
            'name': 'VulnScan Pro',
            'version': scanner_version,
        },
        'target': target,
        'generated_at': datetime.now(timezone.utc).isoformat(),
        'summary': summarize_findings(sorted_findings),
        'findings': sorted_findings,
    }


def build_text_report(findings: Iterable[Dict], target: str, *, scanner_version: str = '1.0.0') -> str:
    sorted_findings = sort_findings(findings)
    summary = summarize_findings(sorted_findings)
    lines = [
        "VulnScan Pro",
        f"Version: {scanner_version}",
        f"Target: {target}",
        f"Generated: {datetime.now(timezone.utc).isoformat()}",
        f"Findings: {summary['total']}",
        "Severity: " + ", ".join(f"{severity}={summary['by_severity'].get(severity, 0)}" for severity in SEVERITY_ORDER),
        "",
    ]

    if not sorted_findings:
        lines.append("No findings detected.")
        return "\n".join(lines)

    for finding in sorted_findings:
        location = _format_location(finding)
        lines.extend([
            f"[{finding.get('severity', 'INFO')}] {finding.get('id', 'UNKNOWN')} - {finding.get('name', 'Unnamed finding')}",
            f"Location: {location}",
            f"Category: {finding.get('category', 'UNKNOWN')} | Source: {finding.get('source', 'unknown')} | Confidence: {finding.get('confidence', 'UNKNOWN')}",
            f"Description: {finding.get('description', '').strip()}",
            f"Fix: {finding.get('fix', '').strip()}",
        ])
        references = finding.get('references') or []
        if references:
            lines.append("References: " + ", ".join(references[:3]))
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def build_sarif_report(findings: Iterable[Dict], target: str, *, scanner_version: str = '1.0.0') -> Dict:
    sorted_findings = sort_findings(findings)
    rules = {}
    results = []

    for finding in sorted_findings:
        rule_id = str(finding.get('id', 'UNKNOWN'))
        if rule_id not in rules:
            rules[rule_id] = {
                'id': rule_id,
                'name': finding.get('name', rule_id),
                'shortDescription': {'text': finding.get('name', rule_id)},
                'fullDescription': {'text': finding.get('description', '')},
                'help': {'text': finding.get('fix', '')},
                'properties': {
                    'tags': [
                        finding.get('category', 'UNKNOWN'),
                        finding.get('cwe', ''),
                        finding.get('owasp', ''),
                    ],
                    'security-severity': finding.get('severity', 'INFO'),
                },
            }

        physical_location = {
            'artifactLocation': {'uri': str(finding.get('file', target))},
        }
        if finding.get('line'):
            region = {'startLine': int(finding.get('line', 0))}
            if finding.get('column'):
                region['startColumn'] = int(finding.get('column'))
            physical_location['region'] = region

        results.append({
            'ruleId': rule_id,
            'level': _sarif_level(finding.get('severity', 'INFO')),
            'message': {'text': finding.get('description', '')},
            'locations': [{
                'physicalLocation': physical_location,
            }],
        })

    return {
        '$schema': 'https://json.schemastore.org/sarif-2.1.0.json',
        'version': '2.1.0',
        'runs': [{
            'tool': {
                'driver': {
                    'name': 'VulnScan Pro',
                    'version': scanner_version,
                    'informationUri': 'https://owasp.org',
                    'rules': list(rules.values()),
                }
            },
            'invocations': [{
                'executionSuccessful': True,
            }],
            'properties': {
                'target': target,
            },
            'results': results,
        }],
    }


def build_html_report(findings: Iterable[Dict], target: str, *, scanner_version: str = '1.0.0') -> str:
    sorted_findings = sort_findings(findings)
    summary = summarize_findings(sorted_findings)
    severity_cards = "".join(
        f"<div class='card'><strong>{html.escape(severity)}</strong><span>{summary['by_severity'].get(severity, 0)}</span></div>"
        for severity in SEVERITY_ORDER
    )
    rows = []
    for finding in sorted_findings:
        location = html.escape(_format_location(finding))
        references = "<br>".join(html.escape(ref) for ref in (finding.get('references') or [])[:3])
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(finding.get('severity', 'INFO')))}</td>"
            f"<td>{html.escape(str(finding.get('id', '')))}</td>"
            f"<td>{html.escape(str(finding.get('name', '')))}</td>"
            f"<td>{location}</td>"
            f"<td>{html.escape(str(finding.get('source', '')))}</td>"
            f"<td>{html.escape(str(finding.get('description', '')))}</td>"
            f"<td>{html.escape(str(finding.get('fix', '')))}</td>"
            f"<td>{references}</td>"
            "</tr>"
        )

    if not rows:
        rows.append("<tr><td colspan='8'>No findings detected.</td></tr>")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>VulnScan Pro Report</title>
  <style>
    :root {{
      color-scheme: light;
      --bg: #f7f4ef;
      --panel: #fffdfa;
      --ink: #1d1c1a;
      --muted: #6d6459;
      --line: #d8cfc3;
      --accent: #a63d2f;
    }}
    body {{
      margin: 0;
      font-family: "Segoe UI", "Helvetica Neue", sans-serif;
      background: linear-gradient(180deg, #f1ece5 0%, var(--bg) 100%);
      color: var(--ink);
    }}
    main {{
      max-width: 1200px;
      margin: 0 auto;
      padding: 32px 20px 48px;
    }}
    header {{
      margin-bottom: 24px;
    }}
    h1 {{
      margin: 0 0 8px;
      font-size: 2rem;
      letter-spacing: 0.02em;
    }}
    p {{
      margin: 4px 0;
      color: var(--muted);
    }}
    .summary {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
      gap: 12px;
      margin: 24px 0;
    }}
    .card {{
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 14px;
      padding: 18px;
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      box-shadow: 0 10px 30px rgba(0, 0, 0, 0.04);
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 14px;
      overflow: hidden;
    }}
    th, td {{
      border-bottom: 1px solid var(--line);
      padding: 12px;
      text-align: left;
      vertical-align: top;
      font-size: 0.95rem;
    }}
    th {{
      background: #f0e8dc;
    }}
    tbody tr:nth-child(odd) {{
      background: #fcfaf6;
    }}
    .accent {{
      color: var(--accent);
      font-weight: 700;
    }}
  </style>
</head>
<body>
  <main>
    <header>
      <h1>VulnScan Pro</h1>
      <p class="accent">Professional vulnerability report</p>
      <p>Target: {html.escape(target)}</p>
      <p>Version: {html.escape(scanner_version)} | Generated: {html.escape(datetime.now(timezone.utc).isoformat())}</p>
      <p>Total findings: {summary['total']}</p>
    </header>
    <section class="summary">{severity_cards}</section>
    <section>
      <table>
        <thead>
          <tr>
            <th>Severity</th>
            <th>ID</th>
            <th>Name</th>
            <th>Location</th>
            <th>Source</th>
            <th>Description</th>
            <th>Fix</th>
            <th>References</th>
          </tr>
        </thead>
        <tbody>
          {''.join(rows)}
        </tbody>
      </table>
    </section>
  </main>
</body>
</html>
"""


def build_pentest_report(findings: Iterable[Dict], target: str, *, scanner_version: str = '1.0.0') -> Dict:
    """
    JSON report enriched with exploit payloads, CVSS scores, live test cases,
    privesc chain analysis, and weaponized pattern context.
    For use in authorised penetration testing engagements only.
    """
    try:
        from .exploit_templates import enrich_finding, detect_privesc_chains, SHELL_TEMPLATES, FUZZER_TEMPLATES
    except ImportError:
        return build_json_report(findings, target, scanner_version=scanner_version)

    sorted_findings = sort_findings(findings)
    enriched = [enrich_finding(f) for f in sorted_findings]
    chains = detect_privesc_chains(sorted_findings)

    return {
        'tool': {'name': 'VulnScan Pro', 'version': scanner_version, 'mode': 'pentest'},
        'target': target,
        'generated_at': datetime.now(timezone.utc).isoformat(),
        'disclaimer': 'For use in authorised security assessments only.',
        'summary': summarize_findings(sorted_findings),
        'privesc_chains': chains,
        'findings': enriched,
        'fuzzer_templates': {k: v[:5] for k, v in FUZZER_TEMPLATES.items()},
        'shell_templates': SHELL_TEMPLATES,
    }


def build_burp_export(findings: Iterable[Dict], target: str) -> Dict:
    """
    Burp Suite / OWASP ZAP compatible import format.
    Produces a dict with a 'scan_items' list of HTTP request dicts.
    """
    try:
        from .exploit_templates import generate_live_tests
    except ImportError:
        return {'scan_items': []}

    items = []
    for finding in sort_findings(findings):
        pid = finding.get('id', '')
        for test in generate_live_tests(pid, target):
            items.append({
                'finding_id': pid,
                'finding_name': finding.get('name', pid),
                'severity': finding.get('severity', 'INFO'),
                'method': test['method'],
                'url': target.rstrip('/') + test['path'],
                'headers': test['headers'],
                'body': test['body'],
                'description': test['description'],
            })

    return {
        'format': 'VulnScan-Burp-Export/1.0',
        'target': target,
        'generated_at': datetime.now(timezone.utc).isoformat(),
        'scan_items': items,
    }


def build_pentest_html_report(findings: Iterable[Dict], target: str, *, scanner_version: str = '1.0.0') -> str:
    """HTML report with CVSS scores, exploit payloads section, and privesc chains."""
    try:
        from .exploit_templates import enrich_finding, detect_privesc_chains
        enrich = True
    except ImportError:
        enrich = False

    sorted_findings = sort_findings(findings)
    summary = summarize_findings(sorted_findings)

    severity_cards = "".join(
        f"<div class='card'><strong>{html.escape(s)}</strong><span>{summary['by_severity'].get(s, 0)}</span></div>"
        for s in SEVERITY_ORDER
    )

    chains_html = ''
    if enrich:
        chains = detect_privesc_chains(sorted_findings)
        if chains:
            chain_rows = ''.join(
                f"<tr><td class='sev-critical'>{html.escape(c['chain_id'])}</td>"
                f"<td>{html.escape(c['threat'])}</td>"
                f"<td>{html.escape(c['description'])}</td>"
                f"<td>{html.escape(', '.join(c['triggered_by']))}</td></tr>"
                for c in chains
            )
            chains_html = f"""
            <section>
              <h2>Attack Chain Analysis</h2>
              <table><thead><tr><th>Chain</th><th>Threat</th><th>Description</th><th>Triggered By</th></tr></thead>
              <tbody>{chain_rows}</tbody></table>
            </section>"""

    rows = []
    for finding in sorted_findings:
        ef = enrich_finding(finding) if enrich else finding
        location = html.escape(_format_location(finding))
        sev = str(finding.get('severity', 'INFO'))
        cvss = ef.get('cvss3')
        cvss_cell = f"<span class='cvss'>{cvss}</span>" if cvss else ''
        cve = html.escape(str(ef.get('cve') or ''))
        edb = ef.get('edb_id')
        edb_cell = f"<a href='https://www.exploit-db.com/exploits/{edb}' target='_blank'>EDB-{edb}</a>" if edb else ''

        payloads = ef.get('exploit_payloads', []) if enrich else []
        payload_cell = '<br>'.join(f"<code>{html.escape(p)}</code>" for p in payloads[:3])

        remediation = html.escape(str(ef.get('remediation') or finding.get('fix', '')))

        rows.append(
            f"<tr class='sev-{sev.lower()}'>"
            f"<td><span class='badge badge-{sev.lower()}'>{html.escape(sev)}</span></td>"
            f"<td>{html.escape(str(finding.get('id', '')))}</td>"
            f"<td>{html.escape(str(finding.get('name', '')))}</td>"
            f"<td><code>{location}</code></td>"
            f"<td>{cvss_cell} {cve}</td>"
            f"<td>{edb_cell}</td>"
            f"<td>{html.escape(str(finding.get('description', '')))}</td>"
            f"<td>{payload_cell}</td>"
            f"<td>{remediation}</td>"
            "</tr>"
        )

    if not rows:
        rows.append("<tr><td colspan='9'>No findings detected.</td></tr>")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>VulnScan Pro — Pentest Report</title>
  <style>
    :root {{
      --bg: #0d0f14; --panel: #151820; --ink: #e2e8f0; --muted: #7a8899;
      --line: #2a3040; --red: #ef4444; --orange: #f97316;
      --yellow: #eab308; --blue: #3b82f6; --green: #22c55e;
    }}
    body {{ margin: 0; font-family: "Segoe UI", monospace; background: var(--bg); color: var(--ink); }}
    main {{ max-width: 1400px; margin: 0 auto; padding: 32px 20px 48px; }}
    h1 {{ color: var(--red); font-size: 2rem; margin: 0 0 4px; }}
    h2 {{ color: var(--orange); border-bottom: 1px solid var(--line); padding-bottom: 8px; }}
    p {{ color: var(--muted); margin: 4px 0; }}
    .summary {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 10px; margin: 20px 0; }}
    .card {{ background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 16px;
             display: flex; justify-content: space-between; align-items: baseline; }}
    table {{ width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--line);
             border-radius: 10px; overflow: hidden; margin-bottom: 32px; }}
    th, td {{ border-bottom: 1px solid var(--line); padding: 10px 12px; text-align: left;
              vertical-align: top; font-size: 0.88rem; }}
    th {{ background: #1e2333; color: var(--muted); text-transform: uppercase; font-size: 0.78rem; }}
    code {{ background: #1e2333; padding: 2px 6px; border-radius: 4px; font-size: 0.82rem;
            display: inline-block; max-width: 300px; overflow-wrap: break-word; }}
    .badge {{ padding: 2px 8px; border-radius: 6px; font-size: 0.78rem; font-weight: 700; }}
    .badge-critical {{ background: #7f1d1d; color: #fca5a5; }}
    .badge-high {{ background: #7c2d12; color: #fdba74; }}
    .badge-medium {{ background: #713f12; color: #fde68a; }}
    .badge-low {{ background: #1e3a5f; color: #93c5fd; }}
    .badge-info {{ background: #1e293b; color: #94a3b8; }}
    .cvss {{ font-weight: 700; color: var(--orange); }}
    .sev-critical td {{ border-left: 3px solid var(--red); }}
    .sev-high td {{ border-left: 3px solid var(--orange); }}
    a {{ color: var(--blue); }}
    .disclaimer {{ background: #1c0a00; border: 1px solid #7c2d12; border-radius: 8px;
                   padding: 10px 16px; margin-bottom: 24px; color: #fca5a5; font-size: 0.85rem; }}
  </style>
</head>
<body>
  <main>
    <header>
      <h1>VulnScan Pro — Pentest Report</h1>
      <p>Target: {html.escape(target)} | Version: {html.escape(scanner_version)} | {html.escape(datetime.now(timezone.utc).isoformat())}</p>
    </header>
    <div class="disclaimer">For use in authorised security assessments only. Handle with care.</div>
    <section class="summary">{severity_cards}</section>
    {chains_html}
    <section>
      <h2>Findings with Exploit Context</h2>
      <table>
        <thead>
          <tr>
            <th>Severity</th><th>ID</th><th>Name</th><th>Location</th>
            <th>CVSS / CVE</th><th>EDB</th><th>Description</th>
            <th>PoC Payloads</th><th>Remediation</th>
          </tr>
        </thead>
        <tbody>{''.join(rows)}</tbody>
      </table>
    </section>
  </main>
</body>
</html>
"""


def render_report(findings: Iterable[Dict], report_format: str, target: str, *, scanner_version: str = '1.0.0') -> str:
    report_format = report_format.lower()
    if report_format == 'json':
        return json.dumps(build_json_report(findings, target, scanner_version=scanner_version), indent=2)
    if report_format == 'sarif':
        return json.dumps(build_sarif_report(findings, target, scanner_version=scanner_version), indent=2)
    if report_format == 'html':
        return build_html_report(findings, target, scanner_version=scanner_version)
    if report_format == 'pentest':
        return json.dumps(build_pentest_report(findings, target, scanner_version=scanner_version), indent=2)
    if report_format == 'pentest-html':
        return build_pentest_html_report(findings, target, scanner_version=scanner_version)
    if report_format == 'burp':
        return json.dumps(build_burp_export(findings, target), indent=2)
    return build_text_report(findings, target, scanner_version=scanner_version)


def write_report(content: str, destination: Optional[str]) -> None:
    if not destination:
        return
    Path(destination).write_text(content, encoding='utf-8')


def _format_location(finding: Dict) -> str:
    file_path = str(finding.get('file', '<unknown>'))
    line = finding.get('line')
    column = finding.get('column')
    if line and column:
        return f"{file_path}:{line}:{column}"
    if line:
        return f"{file_path}:{line}"
    return file_path


def _sarif_level(severity: object) -> str:
    severity = str(severity).upper()
    if severity == 'CRITICAL':
        return 'error'
    if severity == 'HIGH':
        return 'error'
    if severity == 'MEDIUM':
        return 'warning'
    return 'note'
