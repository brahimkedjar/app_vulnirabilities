"""Enterprise defensive scanner adapters and report normalizers.

The runners in this module intentionally use low-impact assessment profiles.
Every network action is gated by a :class:`ScopeDocument`; report import is
also scope checked so data from unrelated engagements cannot be mixed into a
report accidentally.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

from .scope_validator import ScopeDocument


SEVERITY_BY_SCORE = (
    (9.0, "CRITICAL"),
    (7.0, "HIGH"),
    (4.0, "MEDIUM"),
    (0.1, "LOW"),
    (0.0, "INFO"),
)

ZAP_RISK = {"0": "INFO", "1": "LOW", "2": "MEDIUM", "3": "HIGH", "4": "CRITICAL"}
TEXT_SEVERITY = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "moderate": "MEDIUM",
    "low": "LOW",
    "log": "INFO",
    "info": "INFO",
    "informational": "INFO",
    "false positive": "INFO",
}


def _finding(
    tool: str,
    finding_id: str,
    name: str,
    severity: str,
    target: str,
    description: str,
    *,
    fix: str = "",
    evidence: str = "",
    references: Optional[List[str]] = None,
    confidence: str = "HIGH",
    category: str = "SECURITY_MISCONFIGURATION",
    cvss: Optional[float] = None,
    cwe: Optional[str] = None,
    metadata: Optional[Dict] = None,
) -> Dict:
    result = {
        "id": finding_id,
        "name": name,
        "severity": severity.upper(),
        "category": category,
        "source": f"external:{tool}",
        "confidence": confidence.upper(),
        "file": target,
        "line": 0,
        "description": description,
        "fix": fix,
        "references": references or [],
        "matched": evidence[:1000],
    }
    if cvss is not None:
        result["cvss3"] = cvss
    if cwe:
        result["cwe"] = cwe
    if metadata:
        result["metadata"] = metadata
    return result


def _clean_text(value: object) -> str:
    if value is None:
        return ""
    return re.sub(r"\s+", " ", str(value)).strip()


def _score_severity(score: object) -> str:
    try:
        numeric = float(score)
    except (TypeError, ValueError):
        return "INFO"
    for minimum, severity in SEVERITY_BY_SCORE:
        if numeric >= minimum:
            return severity
    return "INFO"


def _text_severity(value: object, default: str = "INFO") -> str:
    text = _clean_text(value).lower()
    if text in TEXT_SEVERITY:
        return TEXT_SEVERITY[text]
    return default


def _split_references(value: object) -> List[str]:
    if isinstance(value, list):
        return [_clean_text(item) for item in value if _clean_text(item)]
    text = _clean_text(value)
    if not text:
        return []
    return [item.strip() for item in re.split(r"[\r\n,]+", text) if item.strip()]


def parse_nmap_xml(xml_text: str, target: str) -> List[Dict]:
    """Normalize Nmap XML service and safe-NSE output."""
    root = ET.fromstring(xml_text)
    findings: List[Dict] = []
    for host in root.findall(".//host"):
        address_el = host.find("address")
        scanned_host = address_el.get("addr", target) if address_el is not None else target
        hostname_el = host.find("hostnames/hostname")
        hostname = hostname_el.get("name", "") if hostname_el is not None else ""
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            port_id = port.get("portid", "?")
            protocol = port.get("protocol", "tcp")
            service = port.find("service")
            service_name = service.get("name", "unknown") if service is not None else "unknown"
            product = service.get("product", "") if service is not None else ""
            version = service.get("version", "") if service is not None else ""
            detail = " ".join(part for part in (product, version) if part).strip()
            evidence = f"{scanned_host}:{port_id}/{protocol} {service_name} {detail}".strip()
            findings.append(_finding(
                "nmap",
                f"NMAP-OPEN-{protocol.upper()}-{port_id}",
                f"Open service: {service_name} on {port_id}/{protocol}",
                "INFO",
                hostname or scanned_host,
                "Network service discovered during scoped service inventory.",
                evidence=evidence,
                metadata={"host": scanned_host, "port": port_id, "protocol": protocol, "service": service_name},
            ))
            for script in port.findall("script"):
                script_id = script.get("id", "unknown")
                output = _clean_text(script.get("output"))
                if not output:
                    continue
                severity = "MEDIUM" if re.search(r"\b(vulnerable|weak|anonymous|default credentials?)\b", output, re.I) else "INFO"
                findings.append(_finding(
                    "nmap",
                    f"NMAP-NSE-{re.sub(r'[^A-Z0-9]+', '-', script_id.upper())[:40]}",
                    f"Nmap NSE: {script_id}",
                    severity,
                    hostname or scanned_host,
                    output,
                    evidence=f"{port_id}/{protocol}: {output}",
                    confidence="MEDIUM",
                    metadata={"port": port_id, "script_id": script_id},
                ))
    return findings


def parse_zap_json(json_text: str, target: str) -> List[Dict]:
    """Normalize the JSON report generated by ``zap-baseline.py``."""
    payload = json.loads(json_text)
    findings: List[Dict] = []
    for site in payload.get("site", []):
        site_name = site.get("@name") or site.get("name") or target
        for alert in site.get("alerts", []):
            instances = alert.get("instances") or [{}]
            first = instances[0] if instances else {}
            location = first.get("uri") or site_name
            plugin_id = str(alert.get("pluginid") or alert.get("alertRef") or "unknown")
            cwe_id = str(alert.get("cweid") or "").strip()
            evidence = first.get("evidence") or alert.get("evidence") or first.get("param") or ""
            findings.append(_finding(
                "zap",
                f"ZAP-{plugin_id}",
                _clean_text(alert.get("alert") or alert.get("name") or f"ZAP alert {plugin_id}"),
                ZAP_RISK.get(str(alert.get("riskcode", "0")), "INFO"),
                location,
                _clean_text(alert.get("desc") or alert.get("description")),
                fix=_clean_text(alert.get("solution")),
                evidence=_clean_text(evidence),
                references=_split_references(alert.get("reference")),
                confidence={"0": "LOW", "1": "LOW", "2": "MEDIUM", "3": "HIGH", "4": "HIGH"}.get(
                    str(alert.get("confidence", "2")), "MEDIUM"
                ),
                cwe=f"CWE-{cwe_id}" if cwe_id and cwe_id != "0" else None,
                metadata={
                    "site": site_name,
                    "method": first.get("method", "GET"),
                    "parameter": first.get("param", ""),
                    "instance_count": len(instances),
                },
            ))
    return findings


def parse_nikto_json(json_text: str, target: str) -> List[Dict]:
    """Normalize Nikto JSON output from current and older report shapes."""
    payload = json.loads(json_text)
    hosts = payload if isinstance(payload, list) else [payload]
    findings: List[Dict] = []
    for host in hosts:
        vulnerabilities = host.get("vulnerabilities") or host.get("items") or []
        host_target = host.get("host") or host.get("target") or target
        for item in vulnerabilities:
            item_id = str(item.get("id") or item.get("osvdb") or item.get("reference") or "unknown")
            uri = item.get("url") or item.get("uri") or item.get("path") or "/"
            location = uri if str(uri).startswith(("http://", "https://")) else f"{str(target).rstrip('/')}/{str(uri).lstrip('/')}"
            message = _clean_text(item.get("msg") or item.get("message") or item.get("description"))
            severity = _text_severity(item.get("severity"), "MEDIUM")
            findings.append(_finding(
                "nikto",
                f"NIKTO-{re.sub(r'[^A-Z0-9]+', '-', item_id.upper())[:40]}",
                message[:120] or f"Nikto check {item_id}",
                severity,
                location,
                message,
                fix="Review the exposed resource or server configuration and apply the vendor hardening guidance.",
                evidence=f"{item.get('method', 'GET')} {uri}",
                references=_split_references(item.get("references") or item.get("reference")),
                confidence="MEDIUM",
                metadata={"host": host_target, "method": item.get("method", "GET"), "nikto_id": item_id},
            ))
    return findings


def parse_nuclei_jsonl(jsonl_text: str, target: str) -> List[Dict]:
    """Normalize Nuclei JSONL findings."""
    findings: List[Dict] = []
    for raw_line in jsonl_text.splitlines():
        if not raw_line.strip():
            continue
        item = json.loads(raw_line)
        info = item.get("info", {})
        classification = info.get("classification") or {}
        template_id = str(item.get("template-id") or item.get("templateID") or "unknown")
        cwe_values = classification.get("cwe-id") or classification.get("cwe_id") or []
        if isinstance(cwe_values, str):
            cwe_values = [cwe_values]
        cwe = _clean_text(cwe_values[0]) if cwe_values else ""
        cvss = classification.get("cvss-score") or classification.get("cvss_score")
        try:
            cvss_number = float(cvss) if cvss is not None else None
        except (TypeError, ValueError):
            cvss_number = None
        extracted = item.get("extracted-results") or item.get("extracted_results") or []
        if isinstance(extracted, str):
            extracted = [extracted]
        findings.append(_finding(
            "nuclei",
            f"NUCLEI-{re.sub(r'[^A-Z0-9]+', '-', template_id.upper())[:50]}",
            _clean_text(info.get("name") or template_id),
            _text_severity(info.get("severity"), "INFO"),
            item.get("matched-at") or item.get("matched_at") or item.get("host") or target,
            _clean_text(info.get("description") or item.get("matcher-name") or template_id),
            fix=_clean_text(info.get("remediation")),
            evidence="; ".join(_clean_text(value) for value in extracted if _clean_text(value)),
            references=_split_references(info.get("reference")),
            confidence="HIGH" if item.get("matcher-status", True) else "MEDIUM",
            cvss=cvss_number,
            cwe=cwe or None,
            metadata={
                "template_id": template_id,
                "matcher": item.get("matcher-name", ""),
                "type": item.get("type", ""),
            },
        ))
    return findings


def parse_openvas_xml(xml_text: str, target: str) -> List[Dict]:
    """Normalize Greenbone/OpenVAS XML report results."""
    root = ET.fromstring(xml_text)
    findings: List[Dict] = []
    for result in root.findall(".//result"):
        name = _clean_text(result.findtext("name") or result.findtext("nvt/name") or "OpenVAS result")
        host = _clean_text(result.findtext("host")) or target
        port = _clean_text(result.findtext("port"))
        threat = _clean_text(result.findtext("threat"))
        score_text = _clean_text(result.findtext("severity"))
        try:
            score = float(score_text) if score_text else None
        except ValueError:
            score = None
        severity = _score_severity(score) if score is not None else _text_severity(threat, "INFO")
        nvt = result.find("nvt")
        oid = nvt.get("oid", "unknown") if nvt is not None else result.get("id", "unknown")
        refs = []
        if nvt is not None:
            for ref in nvt.findall("refs/ref"):
                ref_id = ref.get("id") or _clean_text(ref.text)
                ref_type = ref.get("type", "")
                if ref_id:
                    refs.append(f"{ref_type}:{ref_id}" if ref_type else ref_id)
        description = _clean_text(result.findtext("description") or result.findtext("nvt/summary"))
        solution = _clean_text(result.findtext("solution") or result.findtext("nvt/solution"))
        qod = _clean_text(result.findtext("qod/value"))
        findings.append(_finding(
            "openvas",
            f"OPENVAS-{re.sub(r'[^A-Z0-9]+', '-', str(oid).upper())[:50]}",
            name,
            severity,
            host,
            description,
            fix=solution,
            evidence=f"{host} {port} | QoD {qod}".strip(" |"),
            references=refs,
            confidence="HIGH" if qod.isdigit() and int(qod) >= 80 else "MEDIUM",
            cvss=score,
            metadata={"host": host, "port": port, "threat": threat, "qod": qod, "oid": oid},
        ))
    return findings


PARSERS = {
    "nmap": parse_nmap_xml,
    "zap": parse_zap_json,
    "nikto": parse_nikto_json,
    "nuclei": parse_nuclei_jsonl,
    "openvas": parse_openvas_xml,
    "greenbone": parse_openvas_xml,
}


def import_report(tool: str, path: str, target: str, scope: ScopeDocument) -> List[Dict]:
    """Import and normalize an external tool report after scope validation."""
    scope.check_test(target, "external_report_import")
    parser = PARSERS.get(tool.lower())
    if parser is None:
        raise ValueError(f"Unsupported report tool: {tool}. Supported: {', '.join(sorted(PARSERS))}")
    report_path = Path(path)
    if not report_path.is_file():
        raise FileNotFoundError(f"Report file not found: {path}")
    return deduplicate_findings(parser(report_path.read_text(encoding="utf-8", errors="replace"), target))


def _run_process(command: Sequence[str], *, timeout: int, cwd: Optional[str] = None) -> Tuple[int, str, str]:
    """Execute an argument vector without a command shell."""
    try:
        result = subprocess.run(
            list(command),
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=max(1, timeout),
            check=False,
        )
        return result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired as exc:
        return -1, exc.stdout or "", f"Tool timed out after {timeout} seconds"
    except (OSError, ValueError) as exc:
        return -1, "", str(exc)


def build_zap_baseline_command(executable: str, target: str, output_path: str, *, spider_minutes: int = 1) -> List[str]:
    return [
        executable,
        "-t", target,
        "-m", str(max(1, min(spider_minutes, 10))),
        "-J", output_path,
        "-I",
        "-s",
    ]


def build_nikto_baseline_command(executable: str, target: str, output_path: str, *, request_timeout: int = 10) -> List[str]:
    return [
        executable,
        "-h", target,
        "-ask", "no",
        "-nointeractive",
        "-Tuning", "123b",
        "-timeout", str(max(1, min(request_timeout, 30))),
        "-Format", "json",
        "-output", output_path,
    ]


def run_zap_baseline(
    target: str,
    scope: ScopeDocument,
    *,
    timeout: int = 300,
    spider_minutes: int = 1,
    executable: Optional[str] = None,
) -> List[Dict]:
    """Run ZAP's spider plus passive baseline rules only."""
    scope.check_test(target, "zap_baseline")
    if urlparse(target).scheme not in {"http", "https"}:
        raise ValueError("ZAP baseline requires an http:// or https:// URL")
    exe = executable or shutil.which("zap-baseline.py")
    if not exe:
        return [_tool_skip("zap", target, "zap-baseline.py was not found on PATH")]
    with tempfile.TemporaryDirectory(prefix="vulnscan-zap-") as tempdir:
        output = Path(tempdir) / "zap-report.json"
        command = build_zap_baseline_command(exe, target, str(output), spider_minutes=spider_minutes)
        rc, stdout, stderr = _run_process(command, timeout=timeout, cwd=tempdir)
        if output.is_file():
            return parse_zap_json(output.read_text(encoding="utf-8", errors="replace"), target)
        return [_tool_error("zap", target, rc, stdout, stderr)]


def run_nikto_baseline(
    target: str,
    scope: ScopeDocument,
    *,
    timeout: int = 300,
    request_timeout: int = 10,
    executable: Optional[str] = None,
) -> List[Dict]:
    """Run Nikto tuning classes 1, 2, 3 and b; intrusive classes stay disabled."""
    scope.check_test(target, "nikto_baseline")
    if urlparse(target).scheme not in {"http", "https"}:
        raise ValueError("Nikto baseline requires an http:// or https:// URL")
    exe = executable or shutil.which("nikto") or shutil.which("nikto.pl")
    if not exe:
        return [_tool_skip("nikto", target, "nikto was not found on PATH")]
    with tempfile.TemporaryDirectory(prefix="vulnscan-nikto-") as tempdir:
        output = Path(tempdir) / "nikto-report.json"
        command = build_nikto_baseline_command(exe, target, str(output), request_timeout=request_timeout)
        rc, stdout, stderr = _run_process(command, timeout=timeout, cwd=tempdir)
        if output.is_file():
            return parse_nikto_json(output.read_text(encoding="utf-8", errors="replace"), target)
        return [_tool_error("nikto", target, rc, stdout, stderr)]


def enterprise_tool_status() -> Dict[str, str]:
    """Return canonical status entries for enterprise adapters."""
    return {
        "zap-baseline": "installed" if shutil.which("zap-baseline.py") else "not found",
        "nikto": "installed" if shutil.which("nikto") or shutil.which("nikto.pl") else "not found",
        "openvas-report-import": "available",
        "nmap-report-import": "available",
        "nuclei-report-import": "available",
    }


def deduplicate_findings(findings: Iterable[Dict]) -> List[Dict]:
    """Collapse exact cross-tool duplicates while preserving corroborating sources."""
    merged: Dict[Tuple[str, str, str], Dict] = {}
    severity_rank = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    for finding in findings:
        key = (
            _clean_text(finding.get("name")).lower(),
            _clean_text(finding.get("file")).lower(),
            _clean_text(finding.get("matched")).lower(),
        )
        existing = merged.get(key)
        if existing is None:
            item = dict(finding)
            item["corroborated_by"] = [finding.get("source", "unknown")]
            merged[key] = item
            continue
        source = finding.get("source", "unknown")
        if source not in existing["corroborated_by"]:
            existing["corroborated_by"].append(source)
        if severity_rank.get(finding.get("severity", "INFO"), 0) > severity_rank.get(existing.get("severity", "INFO"), 0):
            existing["severity"] = finding["severity"]
        existing["references"] = sorted(set(existing.get("references", [])) | set(finding.get("references", [])))
    return list(merged.values())


def _tool_skip(tool: str, target: str, reason: str) -> Dict:
    return _finding(
        tool,
        "TOOL-SKIP-001",
        f"{tool} baseline skipped",
        "INFO",
        target,
        reason,
        fix=f"Install and expose {tool} on PATH, or import an existing report.",
    )


def _tool_error(tool: str, target: str, return_code: int, stdout: str, stderr: str) -> Dict:
    detail = _clean_text(stderr or stdout or "No report was produced")
    return _finding(
        tool,
        "TOOL-EXECUTION-001",
        f"{tool} baseline did not produce a report",
        "INFO",
        target,
        f"Process exit code {return_code}: {detail[:500]}",
        fix="Review the tool installation, target reachability, and per-tool timeout.",
        confidence="HIGH",
    )
