"""
Reporting helpers for the defensive assessment suite.
"""

from __future__ import annotations

import base64
import html
import json
from datetime import datetime, timezone
from typing import Dict
from urllib.parse import urlencode, urlparse
from xml.sax.saxutils import escape as xml_escape

from .reporter import build_sarif_report, sort_findings, summarize_findings
from .safe_web_checks import AssessmentBundle


def render_assessment(bundle: AssessmentBundle, report_format: str, *, scanner_version: str = "2.0.0") -> str:
    report_format = report_format.lower()
    if report_format == "json":
        return json.dumps(build_assessment_json(bundle, scanner_version=scanner_version), indent=2)
    if report_format == "sarif":
        return json.dumps(build_sarif_report(bundle.findings, bundle.target, scanner_version=scanner_version), indent=2)
    if report_format == "html":
        return build_assessment_html(bundle, scanner_version=scanner_version)
    return build_assessment_text(bundle, scanner_version=scanner_version)


def build_assessment_json(bundle: AssessmentBundle, *, scanner_version: str = "2.0.0") -> Dict:
    sorted_findings = sort_findings(bundle.findings)
    return {
        "tool": {"name": "VulnScan Defensive Assessment Suite", "version": scanner_version},
        "target": bundle.target,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": summarize_findings(sorted_findings),
        "profile": bundle.profile_name,
        "surface": bundle.surface.to_payload(),
        "validation_cases": bundle.validation_cases,
        "clusters": bundle.clusters,
        "findings": sorted_findings,
    }


def build_assessment_text(bundle: AssessmentBundle, *, scanner_version: str = "2.0.0") -> str:
    sorted_findings = sort_findings(bundle.findings)
    summary = summarize_findings(sorted_findings)
    lines = [
        "VulnScan Defensive Assessment Suite",
        f"Version: {scanner_version}",
        f"Target: {bundle.target}",
        f"Profile: {bundle.profile_name}",
        f"Generated: {datetime.now(timezone.utc).isoformat()}",
        f"Findings: {summary['total']}",
        f"Surface: endpoints={bundle.surface.to_payload()['endpoint_count']} forms={bundle.surface.to_payload()['form_count']} artifacts={bundle.surface.to_payload()['artifact_count']}",
        f"Validation cases: {len(bundle.validation_cases)}",
        f"Clusters: {len(bundle.clusters)}",
        "",
    ]

    if bundle.clusters:
        lines.append("Risk Clusters:")
        for cluster in bundle.clusters:
            lines.append(
                f"- [{cluster['severity']}] {cluster['cluster_id']} - {cluster['title']} ({cluster['member_count']} members)"
            )
        lines.append("")

    for finding in sorted_findings[:50]:
        lines.append(f"[{finding.get('severity', 'INFO')}] {finding.get('id', 'UNKNOWN')} - {finding.get('name', '')}")
        lines.append(f"Location: {finding.get('file', bundle.target)}")
        lines.append(f"Description: {finding.get('description', '')}")
        lines.append(f"Fix: {finding.get('fix', '')}")
        lines.append("")

    if len(sorted_findings) > 50:
        lines.append(f"... {len(sorted_findings) - 50} more findings omitted from text view")
    return "\n".join(lines).rstrip() + "\n"


def build_assessment_html(bundle: AssessmentBundle, *, scanner_version: str = "2.0.0") -> str:
    sorted_findings = sort_findings(bundle.findings)
    summary = summarize_findings(sorted_findings)
    severity_cards = "".join(
        f"<div class='card'><strong>{html.escape(level)}</strong><span>{summary['by_severity'].get(level, 0)}</span></div>"
        for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
    )
    cluster_rows = "".join(
        "<tr>"
        f"<td>{html.escape(cluster['severity'])}</td>"
        f"<td>{html.escape(cluster['cluster_id'])}</td>"
        f"<td>{html.escape(cluster['title'])}</td>"
        f"<td>{html.escape(str(cluster['member_count']))}</td>"
        f"<td>{html.escape(cluster['rationale'])}</td>"
        "</tr>"
        for cluster in bundle.clusters
    ) or "<tr><td colspan='5'>No clusters generated.</td></tr>"
    validation_rows = "".join(
        "<tr>"
        f"<td>{html.escape(case['case_id'])}</td>"
        f"<td>{html.escape(case['category'])}</td>"
        f"<td>{html.escape(case['endpoint'])}</td>"
        f"<td>{html.escape(case.get('parameter', ''))}</td>"
        f"<td>{html.escape(case.get('safe_probe', ''))}</td>"
        f"<td>{html.escape(case.get('fixture_id', ''))}</td>"
        "</tr>"
        for case in bundle.validation_cases[:80]
    ) or "<tr><td colspan='6'>No validation cases generated.</td></tr>"
    finding_rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(finding.get('severity', 'INFO')))}</td>"
        f"<td>{html.escape(str(finding.get('id', '')))}</td>"
        f"<td>{html.escape(str(finding.get('name', '')))}</td>"
        f"<td>{html.escape(str(finding.get('file', bundle.target)))}</td>"
        f"<td>{html.escape(str(finding.get('description', '')))}</td>"
        f"<td>{html.escape(str(finding.get('fix', '')))}</td>"
        "</tr>"
        for finding in sorted_findings[:120]
    ) or "<tr><td colspan='6'>No findings detected.</td></tr>"
    surface = bundle.surface.to_payload()

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Defensive Assessment Report</title>
  <style>
    :root {{
      --bg: #f2eee7;
      --panel: #fffdfa;
      --line: #d7cec1;
      --ink: #1d1c1a;
      --muted: #6a6258;
      --accent: #0f766e;
    }}
    body {{
      margin: 0;
      font-family: "Segoe UI", sans-serif;
      background: linear-gradient(180deg, #ebe4da 0%, var(--bg) 100%);
      color: var(--ink);
    }}
    main {{
      max-width: 1320px;
      margin: 0 auto;
      padding: 32px 20px 48px;
    }}
    .summary {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
      gap: 12px;
      margin: 20px 0;
    }}
    .card {{
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 14px;
      padding: 16px;
      display: flex;
      justify-content: space-between;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      background: var(--panel);
      border: 1px solid var(--line);
      margin-top: 16px;
    }}
    th, td {{
      padding: 10px 12px;
      border-bottom: 1px solid var(--line);
      vertical-align: top;
      text-align: left;
      font-size: 0.92rem;
    }}
    th {{
      color: var(--muted);
      text-transform: uppercase;
      font-size: 0.74rem;
      letter-spacing: 0.04em;
    }}
    section {{
      margin-top: 28px;
    }}
  </style>
</head>
<body>
  <main>
    <header>
      <h1>Defensive Assessment Report</h1>
      <p>Target: {html.escape(bundle.target)}</p>
      <p>Profile: {html.escape(bundle.profile_name)} | Generated: {html.escape(datetime.now(timezone.utc).isoformat())}</p>
      <p>Version: {html.escape(scanner_version)}</p>
    </header>
    <section class="summary">{severity_cards}</section>
    <section>
      <h2>Surface Summary</h2>
      <p>Endpoints: {surface['endpoint_count']} | Forms: {surface['form_count']} | Artifacts: {surface['artifact_count']}</p>
    </section>
    <section>
      <h2>Risk Clusters</h2>
      <table>
        <thead><tr><th>Severity</th><th>Cluster</th><th>Title</th><th>Members</th><th>Rationale</th></tr></thead>
        <tbody>{cluster_rows}</tbody>
      </table>
    </section>
    <section>
      <h2>Validation Cases</h2>
      <table>
        <thead><tr><th>ID</th><th>Category</th><th>Endpoint</th><th>Parameter</th><th>Safe Probe</th><th>Fixture</th></tr></thead>
        <tbody>{validation_rows}</tbody>
      </table>
    </section>
    <section>
      <h2>Findings</h2>
      <table>
        <thead><tr><th>Severity</th><th>ID</th><th>Name</th><th>Location</th><th>Description</th><th>Fix</th></tr></thead>
        <tbody>{finding_rows}</tbody>
      </table>
    </section>
  </main>
</body>
</html>
"""


def build_validation_burp_xml(bundle: AssessmentBundle) -> str:
    export_time = datetime.now(timezone.utc).strftime("%a %b %d %H:%M:%S UTC %Y")
    items = []
    for case in bundle.validation_cases:
        endpoint = str(case.get("endpoint", bundle.target))
        parsed = urlparse(endpoint)
        params = {}
        parameter = str(case.get("parameter", ""))
        if parameter and case.get("safe_probe"):
            params[parameter] = case["safe_probe"]
        path = parsed.path or "/"
        if params:
            path = f"{path}?{urlencode(params)}"
        request_raw = (
            f"{case.get('method', 'GET')} {path} HTTP/1.1\r\n"
            f"Host: {parsed.netloc}\r\n"
            "User-Agent: VulnScan-Assessment\r\n\r\n"
        )
        request_b64 = base64.b64encode(request_raw.encode("utf-8")).decode("ascii")
        comment = f"{case.get('case_id')} {case.get('category')} fixture={case.get('fixture_id', '')}".strip()
        items.append(
            f"""  <item>
    <time>{xml_escape(export_time)}</time>
    <url><![CDATA[{endpoint}]]></url>
    <host ip="">{xml_escape(parsed.netloc)}</host>
    <port>{parsed.port or (443 if parsed.scheme == 'https' else 80)}</port>
    <protocol>{xml_escape(parsed.scheme or 'http')}</protocol>
    <method><![CDATA[{case.get('method', 'GET')}]]></method>
    <path><![CDATA[{path}]]></path>
    <extension><![CDATA[]]></extension>
    <request base64="true"><![CDATA[{request_b64}]]></request>
    <status>0</status>
    <responselength>0</responselength>
    <mimetype>text/plain</mimetype>
    <response base64="true"><![CDATA[]]></response>
    <comment><![CDATA[{comment}]]></comment>
  </item>"""
        )
    return (
        '<?xml version="1.0"?>\n'
        '<!DOCTYPE items [<!ENTITY quot "&#34;">]>\n'
        f'<items burpVersion="2024.1.1" exportTime="{xml_escape(export_time)}">\n'
        + "\n".join(items)
        + "\n</items>\n"
    )
