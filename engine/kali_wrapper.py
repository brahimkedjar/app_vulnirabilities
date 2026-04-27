"""
Defensive Kali tool wrapper — passive recon and validation generators only.

Philosophy
----------
* Every external tool call requires an explicit ScopeDocument check first.
* Only safe/passive tool flags are used — no exploitation, no brute-force.
* Tools that are not installed are reported as skipped, not silently ignored.
* All tool output is parsed into the same finding schema used by the rest of
  the VulnScan Pro engine so reports are unified.
* No tool runs automatically in a pipeline.  Each must be called individually
  so a human can review intermediate results.

Supported tools (checked for availability at import time)
----------------------------------------------------------
  nmap        – service/version discovery, safe NSE scripts only
  whatweb     – web technology fingerprinting
  gobuster    – directory enumeration (read-only GET requests)
  nuclei      – template-based scanner, safe/info tags only
  sslyze      – TLS configuration analysis (read-only)
  testssl     – TLS/SSL check (read-only)
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .scope_validator import ScopeDocument, ScopeViolation


# ──────────────────────────────────────────────────────────────────────────────
# Tool availability registry
# ──────────────────────────────────────────────────────────────────────────────

def _check(name: str) -> bool:
    return shutil.which(name) is not None


TOOL_AVAILABLE: Dict[str, bool] = {}

def _refresh_availability() -> None:
    for tool in (
        "nmap", "whatweb", "gobuster", "nuclei",
        "sslyze", "testssl.sh", "testssl",
        "amass", "dnsrecon", "sublist3r", "httpx",
    ):
        TOOL_AVAILABLE[tool] = _check(tool)

_refresh_availability()


def tool_status() -> Dict[str, str]:
    _refresh_availability()
    return {t: ("installed" if v else "not found") for t, v in TOOL_AVAILABLE.items()}


# ──────────────────────────────────────────────────────────────────────────────
# Shared helpers
# ──────────────────────────────────────────────────────────────────────────────

def _run(cmd: List[str], timeout: int = 120) -> Tuple[int, str, str]:
    """Run *cmd*, return (returncode, stdout, stderr).  Never raises."""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        return -1, "", f"Tool timed out after {timeout}s"
    except FileNotFoundError:
        return -1, "", f"Tool not found: {cmd[0]}"
    except Exception as exc:
        return -1, "", str(exc)


def _finding(tool: str, fid: str, name: str, severity: str, description: str,
             fix: str = "", target: str = "", refs: Optional[List[str]] = None) -> Dict:
    return {
        "id":          fid,
        "name":        name,
        "severity":    severity,
        "category":    "SECURITY_MISCONFIGURATION",
        "source":      f"kali:{tool}",
        "confidence":  "HIGH",
        "file":        target,
        "line":        0,
        "description": description,
        "fix":         fix,
        "references":  refs or [],
        "matched":     "",
    }


def _skip(tool: str, target: str) -> List[Dict]:
    return [_finding(tool, "TOOL-SKIP-001", f"{tool} not installed",
                     "INFO", f"{tool} is not installed — install it to enable this check.",
                     f"Install {tool}: https://github.com/{tool}", target)]


# ──────────────────────────────────────────────────────────────────────────────
# 1. Nmap — service and version discovery with safe NSE scripts only
# ──────────────────────────────────────────────────────────────────────────────

def run_nmap(target: str, scope: ScopeDocument, *,
             timeout: int = 120) -> List[Dict]:
    """
    Run nmap with -sV (version detect) and --script safe against *target*.
    Returns findings for open ports and detected vulnerabilities from safe scripts.
    Scope check: requires 'port_scan' permission.
    """
    scope.check_test(target, "port_scan")

    if not TOOL_AVAILABLE.get("nmap"):
        return _skip("nmap", target)

    host = _extract_host(target)

    with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tf:
        xml_path = tf.name

    cmd = [
        "nmap",
        "-sV",              # version detection
        "--script", "safe", # only NSE scripts tagged 'safe'
        "-Pn",              # skip host discovery ping
        "--open",           # only show open ports
        "-oX", xml_path,    # XML output
        host,
    ]
    rc, stdout, stderr = _run(cmd, timeout=timeout)
    findings: List[Dict] = []

    try:
        tree = ET.parse(xml_path)
        root = tree.getroot()
        for host_el in root.findall("host"):
            for port_el in host_el.findall(".//port"):
                state = port_el.findtext("state[@state]")
                port_el_state = port_el.find("state")
                if port_el_state is None or port_el_state.get("state") != "open":
                    continue
                portid   = port_el.get("portid", "?")
                protocol = port_el.get("protocol", "tcp")
                svc_el   = port_el.find("service")
                svc_name = svc_el.get("name", "unknown") if svc_el is not None else "unknown"
                svc_ver  = svc_el.get("version", "") if svc_el is not None else ""
                product  = svc_el.get("product", "") if svc_el is not None else ""

                desc = f"Open {protocol} port {portid}: {product} {svc_name} {svc_ver}".strip()
                findings.append(_finding("nmap", "NMAP-PORT-001",
                                         f"Open port {portid}/{protocol} ({svc_name})",
                                         "INFO", desc, "", target))

                # Script output
                for script_el in port_el.findall("script"):
                    sid   = script_el.get("id", "")
                    sout  = script_el.get("output", "").strip()
                    if sout:
                        sev = "MEDIUM" if any(w in sout.lower() for w in
                                              ("vuln", "weak", "default", "anonymous")) else "INFO"
                        findings.append(_finding("nmap", f"NMAP-SCRIPT-{sid.upper()[:20]}",
                                                  f"NSE {sid}", sev,
                                                  f"Port {portid}: {sout[:300]}", "", target))
    except Exception:
        if stdout:
            findings.append(_finding("nmap", "NMAP-RAW-001", "nmap output (text)",
                                     "INFO", stdout[:1000], "", target))
    finally:
        Path(xml_path).unlink(missing_ok=True)

    if not findings:
        findings.append(_finding("nmap", "NMAP-CLEAN-001", "No open ports found",
                                 "INFO", f"nmap found no open ports on {host}.", "", target))
    return findings


# ──────────────────────────────────────────────────────────────────────────────
# 2. WhatWeb — web technology fingerprinting
# ──────────────────────────────────────────────────────────────────────────────

def run_whatweb(target: str, scope: ScopeDocument, *,
                timeout: int = 30) -> List[Dict]:
    """
    Fingerprint the web stack on *target*.
    Scope check: requires 'passive_recon' permission.
    """
    scope.check_test(target, "passive_recon")

    if not TOOL_AVAILABLE.get("whatweb"):
        return _skip("whatweb", target)

    cmd = ["whatweb", "--log-json=-", "-a", "1", target]
    rc, stdout, stderr = _run(cmd, timeout=timeout)

    findings: List[Dict] = []
    try:
        for line in stdout.splitlines():
            if not line.strip():
                continue
            record = json.loads(line)
            for plugin_name, plugin_data in record.get("plugins", {}).items():
                versions = plugin_data.get("version", [])
                strings  = plugin_data.get("string", [])
                ver_str  = ", ".join(versions) if versions else ""
                str_str  = ", ".join(strings[:3])  if strings  else ""
                detail   = " | ".join(filter(None, [ver_str, str_str]))
                desc     = f"{plugin_name}: {detail}" if detail else plugin_name
                sev = "LOW" if versions else "INFO"
                findings.append(_finding("whatweb", f"TECH-{plugin_name[:20].upper()}-001",
                                          f"Technology detected: {plugin_name}",
                                          sev, desc,
                                          "Ensure detected software versions are up to date and necessary.",
                                          target))
    except Exception:
        if stdout.strip():
            findings.append(_finding("whatweb", "WHATWEB-RAW-001", "WhatWeb output",
                                     "INFO", stdout[:800], "", target))
    return findings or [_finding("whatweb", "WHATWEB-CLEAN-001", "No technology signatures found",
                                  "INFO", "WhatWeb found no identifiable signatures.", "", target)]


# ──────────────────────────────────────────────────────────────────────────────
# 3. Gobuster — directory enumeration (read-only GET requests, quiet mode)
# ──────────────────────────────────────────────────────────────────────────────

COMMON_WORDLIST_CANDIDATES = [
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "wordlists/common.txt",
]

_SENSITIVE_DIRS = re.compile(
    r"(admin|backup|config|\.git|\.env|\.svn|wp-admin|phpmyadmin|actuator"
    r"|metrics|debug|console|api/v\d|swagger|graphql)", re.I
)


def run_gobuster(target: str, scope: ScopeDocument, *,
                 wordlist: Optional[str] = None,
                 threads: int = 10,
                 timeout: int = 120) -> List[Dict]:
    """
    Enumerate directories on *target* using gobuster dir mode.
    Only GET requests; no brute-forcing credentials.
    Scope check: requires 'web_scan' permission.
    """
    scope.check_test(target, "web_scan")

    if not TOOL_AVAILABLE.get("gobuster"):
        return _skip("gobuster", target)

    wl = wordlist
    if not wl:
        for candidate in COMMON_WORDLIST_CANDIDATES:
            if Path(candidate).exists():
                wl = candidate
                break
    if not wl:
        return [_finding("gobuster", "GOBUSTER-NOWORDLIST-001",
                          "No wordlist found",
                          "INFO",
                          "gobuster requires a wordlist.  "
                          "Install SecLists or pass --wordlist to the scanner.",
                          "apt install seclists", target)]

    cmd = [
        "gobuster", "dir",
        "-u", target,
        "-w", wl,
        "-q",               # quiet — only show found paths
        "-t", str(threads),
        "--no-error",
        "-o", "-",          # stdout
    ]
    rc, stdout, stderr = _run(cmd, timeout=timeout)

    findings: List[Dict] = []
    status_re = re.compile(r"^(/\S*)\s+\(Status:\s*(\d+)\)")
    for line in stdout.splitlines():
        m = status_re.match(line.strip())
        if not m:
            continue
        path, status = m.group(1), m.group(2)
        is_sensitive = bool(_SENSITIVE_DIRS.search(path))
        sev = "HIGH" if is_sensitive else ("MEDIUM" if status in ("200", "301", "302") else "INFO")
        findings.append(_finding("gobuster", "DIR-FOUND-001",
                                  f"Directory/file found: {path} [{status}]",
                                  sev,
                                  f"HTTP {status}: {target.rstrip('/')}{path}",
                                  "Review whether this path should be publicly accessible.",
                                  target))
    return findings or [_finding("gobuster", "GOBUSTER-CLEAN-001",
                                  "No paths found", "INFO",
                                  f"gobuster found no paths on {target}.", "", target)]


# ──────────────────────────────────────────────────────────────────────────────
# 4. Nuclei — template-based scanner, safe/info tags ONLY
# ──────────────────────────────────────────────────────────────────────────────

def run_nuclei(target: str, scope: ScopeDocument, *,
               timeout: int = 120) -> List[Dict]:
    """
    Run nuclei with '-tags safe' and '-no-interactsh' flags.
    No exploit/RCE/brute-force templates are loaded.
    Scope check: requires 'web_scan' permission.
    """
    scope.check_test(target, "web_scan")

    if not TOOL_AVAILABLE.get("nuclei"):
        return _skip("nuclei", target)

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w") as tf:
        out_path = tf.name

    cmd = [
        "nuclei",
        "-u", target,
        "-tags", "safe,exposure,config,tech",   # no exploit templates
        "-no-interactsh",                        # no OOB callbacks
        "-silent",
        "-json",
        "-o", out_path,
    ]
    rc, stdout, stderr = _run(cmd, timeout=timeout)

    findings: List[Dict] = []
    SEV_MAP = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
               "low": "LOW", "info": "INFO", "unknown": "INFO"}
    try:
        for line in Path(out_path).read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            obj = json.loads(line)
            sev  = SEV_MAP.get(obj.get("info", {}).get("severity", "info"), "INFO")
            name = obj.get("info", {}).get("name", obj.get("template-id", "nuclei"))
            desc = obj.get("info", {}).get("description", "")
            refs = obj.get("info", {}).get("reference", []) or []
            matched = obj.get("matched-at", target)
            findings.append(_finding("nuclei", f"NUCLEI-{obj.get('template-id','X').upper()[:30]}",
                                      name, sev, desc or matched,
                                      obj.get("info", {}).get("remediation", ""),
                                      matched, refs))
    except Exception:
        pass
    finally:
        Path(out_path).unlink(missing_ok=True)

    return findings or [_finding("nuclei", "NUCLEI-CLEAN-001",
                                  "No issues found by nuclei", "INFO",
                                  "nuclei (safe templates) found no issues.", "", target)]


# ──────────────────────────────────────────────────────────────────────────────
# 5. SSL/TLS check — sslyze or testssl.sh
# ──────────────────────────────────────────────────────────────────────────────

def run_ssl_check(target: str, scope: ScopeDocument, *,
                  timeout: int = 60) -> List[Dict]:
    """
    Analyse TLS configuration using sslyze (preferred) or testssl.sh.
    Scope check: requires 'ssl_check' permission.
    """
    scope.check_test(target, "ssl_check")

    host = _extract_host(target)

    if TOOL_AVAILABLE.get("sslyze"):
        return _run_sslyze(host, target, timeout)
    testssl = "testssl.sh" if TOOL_AVAILABLE.get("testssl.sh") else \
              ("testssl"   if TOOL_AVAILABLE.get("testssl")    else None)
    if testssl:
        return _run_testssl(testssl, host, target, timeout)

    return _skip("sslyze/testssl", target)


def _run_sslyze(host: str, target: str, timeout: int) -> List[Dict]:
    cmd = ["sslyze", "--json_out=-", host]
    rc, stdout, stderr = _run(cmd, timeout=timeout)
    findings: List[Dict] = []
    try:
        data = json.loads(stdout)
        for server in data.get("server_scan_results", []):
            scan = server.get("scan_result", {})
            # Deprecated protocols
            for proto in ("ssl_2_0", "ssl_3_0", "tls_1_0", "tls_1_1"):
                result = scan.get(proto, {})
                if result.get("result", {}).get("accepted_cipher_suites"):
                    findings.append(_finding("sslyze", f"SSL-DEPRECATED-{proto.upper()}",
                                              f"Deprecated protocol accepted: {proto.replace('_','.')}",
                                              "HIGH",
                                              f"{proto.replace('_','.')} is deprecated and insecure.",
                                              f"Disable {proto.replace('_','.')} in your TLS configuration.",
                                              target,
                                              ["https://cwe.mitre.org/data/definitions/326.html"]))
            # Certificate expiry
            cert_info = scan.get("certificate_info", {}).get("result", {})
            for chain in cert_info.get("certificate_deployments", []):
                leaf = chain.get("received_certificate_chain", [{}])[0]
                subject = leaf.get("subject", {}).get("common_name", "?")
                not_after = leaf.get("not_after", "")
                if not_after:
                    findings.append(_finding("sslyze", "SSL-CERT-001",
                                              f"Certificate for {subject}",
                                              "INFO",
                                              f"Certificate expires: {not_after}", "", target))
    except Exception:
        if stdout.strip():
            findings.append(_finding("sslyze", "SSLYZE-RAW-001", "sslyze output",
                                     "INFO", stdout[:600], "", target))
    return findings or [_finding("sslyze", "SSL-CLEAN-001",
                                  "No TLS issues detected", "INFO",
                                  "sslyze found no major TLS issues.", "", target)]


def _run_testssl(exe: str, host: str, target: str, timeout: int) -> List[Dict]:
    cmd = [exe, "--jsonfile", "-", "--quiet", "--color", "0", host]
    rc, stdout, stderr = _run(cmd, timeout=timeout)
    findings: List[Dict] = []
    SEV = {"OK": "INFO", "INFO": "INFO", "LOW": "LOW",
           "MEDIUM": "MEDIUM", "HIGH": "HIGH", "CRITICAL": "CRITICAL",
           "WARN": "MEDIUM", "NOT ok": "HIGH"}
    try:
        for item in json.loads(stdout):
            severity = SEV.get(item.get("severity", "INFO"), "INFO")
            if severity == "INFO" and item.get("severity") == "OK":
                continue
            findings.append(_finding("testssl", f"TLS-{item.get('id','X').upper()[:25]}",
                                      item.get("finding", item.get("id", "TLS issue")),
                                      severity, item.get("finding", ""),
                                      "", target))
    except Exception:
        pass
    return findings or [_finding("testssl", "TLS-CLEAN-001",
                                  "No TLS issues detected", "INFO",
                                  "testssl found no major TLS issues.", "", target)]


# ──────────────────────────────────────────────────────────────────────────────
# 6. Validation test generator (Burp/ZAP XML — no auto-execution)
# ──────────────────────────────────────────────────────────────────────────────

def generate_validation_tests(target: str, scope: ScopeDocument) -> Dict:
    """
    Generate Burp Suite / ZAP import-ready test cases for MANUAL execution.
    Nothing is sent to the target here — this is a pure test-case generator.
    Scope check: requires 'header_check' permission (weakest requirement).
    """
    scope.check_test(target, "header_check")

    try:
        from .exploit_templates import generate_live_tests, FUZZER_TEMPLATES
    except ImportError:
        FUZZER_TEMPLATES = {}
        def generate_live_tests(pid, url=""): return []

    base = target.rstrip("/")

    tests = {
        "security_headers": _header_tests(base),
        "cors_misconfig":   _cors_tests(base),
        "csp_bypass":       _csp_tests(base),
        "sqli_validation":  _sqli_tests(base, FUZZER_TEMPLATES),
        "xss_validation":   _xss_tests(base, FUZZER_TEMPLATES),
        "path_traversal":   _path_tests(base, FUZZER_TEMPLATES),
        "ssrf_probes":      _ssrf_tests(base, FUZZER_TEMPLATES),
    }
    return {
        "target": target,
        "generated_for": "manual review and execution only",
        "total_tests": sum(len(v) for v in tests.values()),
        "test_classes": tests,
    }


def _header_tests(base: str) -> List[Dict]:
    return [
        {"method": "GET", "url": base + "/", "check": "missing Content-Security-Policy",
         "expected": "CSP header present", "description": "Verify CSP header is set."},
        {"method": "GET", "url": base + "/", "check": "missing Strict-Transport-Security",
         "expected": "HSTS header present", "description": "Verify HSTS is enforced."},
        {"method": "GET", "url": base + "/", "check": "missing X-Content-Type-Options",
         "expected": "nosniff present", "description": "Verify MIME sniffing protection."},
        {"method": "GET", "url": base + "/", "check": "missing X-Frame-Options",
         "expected": "DENY or SAMEORIGIN", "description": "Verify clickjacking protection."},
        {"method": "GET", "url": base + "/", "check": "missing Referrer-Policy",
         "expected": "strict-origin or no-referrer", "description": "Verify referrer policy."},
    ]


def _cors_tests(base: str) -> List[Dict]:
    return [
        {"method": "GET", "url": base + "/api/", "headers": {"Origin": "https://evil.com"},
         "check": "CORS wildcard or origin reflection",
         "expected": "ACAO should not be * or reflect arbitrary origin"},
        {"method": "GET", "url": base + "/api/", "headers": {"Origin": "null"},
         "check": "CORS null origin allowed",
         "expected": "ACAO should not be 'null'"},
    ]


def _csp_tests(base: str) -> List[Dict]:
    return [
        {"method": "GET", "url": base + "/", "check": "CSP allows 'unsafe-inline'",
         "expected": "script-src should not contain 'unsafe-inline'"},
        {"method": "GET", "url": base + "/", "check": "CSP allows 'unsafe-eval'",
         "expected": "script-src should not contain 'unsafe-eval'"},
        {"method": "GET", "url": base + "/", "check": "CSP allows * wildcard source",
         "expected": "No wildcard (*) in script-src"},
    ]


def _sqli_tests(base: str, fuzzers: Dict) -> List[Dict]:
    payloads = fuzzers.get("SQL_INJECTION", ["' OR 1=1--", "' AND SLEEP(5)--"])[:5]
    tests = []
    for payload in payloads:
        tests.append({
            "method": "GET",
            "url": base + f"/api/users?id={payload}",
            "payload": payload,
            "detection": "SQL error message, time delay, or data difference",
            "manual_note": "Compare response to baseline; check for DB error strings.",
        })
        tests.append({
            "method": "POST",
            "url": base + "/api/users",
            "body": {"id": payload},
            "payload": payload,
            "detection": "SQL error message or data change in response",
        })
    return tests


def _xss_tests(base: str, fuzzers: Dict) -> List[Dict]:
    payloads = fuzzers.get("XSS", ['<script>alert(1)</script>', '"><svg onload=alert(1)>'])[:4]
    return [{"method": "GET", "url": base + f"/search?q={p}", "payload": p,
             "detection": "Payload reflected in HTML response without encoding"}
            for p in payloads]


def _path_tests(base: str, fuzzers: Dict) -> List[Dict]:
    payloads = fuzzers.get("PATH_TRAVERSAL", ["../../../etc/passwd"])[:4]
    return [{"method": "GET", "url": base + f"/file?name={p}", "payload": p,
             "detection": "File content (e.g. root:x:0:0) visible in response"}
            for p in payloads]


def _ssrf_tests(base: str, fuzzers: Dict) -> List[Dict]:
    payloads = fuzzers.get("SSRF", ["http://169.254.169.254/"])[:3]
    return [{"method": "POST", "url": base + "/api/fetch",
             "body": {"url": p}, "payload": p,
             "detection": "Cloud metadata or internal host response returned"}
            for p in payloads]


# ──────────────────────────────────────────────────────────────────────────────
# 7. Amass — passive subdomain/DNS enumeration
# ──────────────────────────────────────────────────────────────────────────────

def run_amass(target: str, scope: ScopeDocument, *,
              timeout: int = 120) -> List[Dict]:
    """
    Run amass in passive-only mode to enumerate subdomains.
    No brute-force, no active probing.
    Scope check: requires 'amass_passive' permission.
    """
    scope.check_test(target, "amass_passive")

    if not TOOL_AVAILABLE.get("amass"):
        return _skip("amass", target)

    domain = _extract_host(target)
    cmd = ["amass", "enum", "-passive", "-d", domain]
    rc, stdout, stderr = _run(cmd, timeout=timeout)

    findings: List[Dict] = []
    seen: set = set()
    for line in stdout.splitlines():
        sub = line.strip()
        if sub and sub not in seen:
            seen.add(sub)
            findings.append(_finding(
                "amass", "AMASS-SUB-001",
                f"Subdomain: {sub}", "INFO",
                f"Passive DNS enumeration found subdomain: {sub}",
                "Ensure all subdomains are accounted for in your attack surface inventory.",
                target,
            ))

    return findings or [_finding("amass", "AMASS-CLEAN-001",
                                  "No subdomains found", "INFO",
                                  f"amass (passive) found no subdomains for {domain}.", "", target)]


# ──────────────────────────────────────────────────────────────────────────────
# 8. DNSRecon — passive DNS record enumeration
# ──────────────────────────────────────────────────────────────────────────────

def run_dnsrecon(target: str, scope: ScopeDocument, *,
                 timeout: int = 60) -> List[Dict]:
    """
    Run dnsrecon with standard record types (A, MX, NS, TXT, SOA).
    Passive lookups only — no zone-transfer attempts.
    Scope check: requires 'dnsrecon_passive' permission.
    """
    scope.check_test(target, "dnsrecon_passive")

    if not TOOL_AVAILABLE.get("dnsrecon"):
        return _skip("dnsrecon", target)

    domain = _extract_host(target)

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w") as tf:
        out_path = tf.name

    cmd = ["dnsrecon", "-d", domain, "-t", "std", "--json", out_path]
    rc, stdout, stderr = _run(cmd, timeout=timeout)

    findings: List[Dict] = []
    try:
        records = json.loads(Path(out_path).read_text(encoding="utf-8"))
        for rec in (records if isinstance(records, list) else []):
            rtype = rec.get("type", "?")
            name  = rec.get("name", "") or rec.get("target", "")
            addr  = rec.get("address", "") or rec.get("exchange", "") or rec.get("strings", "")
            if isinstance(addr, list):
                addr = ", ".join(addr)
            sev = "INFO"
            if rtype in ("SOA", "NS"):
                sev = "LOW"
            if name:
                findings.append(_finding(
                    "dnsrecon", f"DNS-{rtype}-001",
                    f"DNS {rtype} record: {name}",
                    sev,
                    f"{rtype} {name} -> {addr}".strip(" ->"),
                    "", target,
                ))
    except Exception:
        if stdout.strip():
            findings.append(_finding("dnsrecon", "DNSRECON-RAW-001", "dnsrecon output",
                                     "INFO", stdout[:600], "", target))
    finally:
        Path(out_path).unlink(missing_ok=True)

    return findings or [_finding("dnsrecon", "DNSRECON-CLEAN-001",
                                  "No DNS records returned", "INFO",
                                  f"dnsrecon found no records for {domain}.", "", target)]


# ──────────────────────────────────────────────────────────────────────────────
# 9. Sublist3r — passive subdomain discovery
# ──────────────────────────────────────────────────────────────────────────────

def run_sublist3r(target: str, scope: ScopeDocument, *,
                  timeout: int = 90) -> List[Dict]:
    """
    Run Sublist3r in passive mode (no brute-force flag).
    Scope check: requires 'sublist3r_passive' permission.
    """
    scope.check_test(target, "sublist3r_passive")

    if not TOOL_AVAILABLE.get("sublist3r"):
        return _skip("sublist3r", target)

    domain = _extract_host(target)
    cmd = ["sublist3r", "-d", domain, "-o", "-"]
    rc, stdout, stderr = _run(cmd, timeout=timeout)

    findings: List[Dict] = []
    seen: set = set()
    for line in stdout.splitlines():
        sub = line.strip()
        if sub and "." in sub and sub not in seen:
            seen.add(sub)
            findings.append(_finding(
                "sublist3r", "SUB-001",
                f"Subdomain discovered: {sub}", "INFO",
                f"Sublist3r found: {sub}",
                "Audit subdomain exposure and ensure each endpoint is in scope.",
                target,
            ))

    return findings or [_finding("sublist3r", "SUB-CLEAN-001",
                                  "No subdomains found", "INFO",
                                  f"sublist3r found no subdomains for {domain}.", "", target)]


# ──────────────────────────────────────────────────────────────────────────────
# 10. httpx — fast HTTP probing (read-only)
# ──────────────────────────────────────────────────────────────────────────────

def run_httpx(targets: List[str], scope: ScopeDocument, *,
              timeout: int = 30) -> List[Dict]:
    """
    Probe a list of hosts/URLs with httpx.
    Reports live hosts, status codes, titles, and technology hints.
    Scope check: requires 'httpx_probe' for each target.
    """
    for t in targets:
        scope.check_test(t, "httpx_probe")

    if not TOOL_AVAILABLE.get("httpx"):
        return _skip("httpx", targets[0] if targets else "")

    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as tf:
        tf.write("\n".join(targets))
        list_path = tf.name

    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as tf:
        out_path = tf.name

    cmd = [
        "httpx",
        "-l", list_path,
        "-silent",
        "-status-code",
        "-title",
        "-tech-detect",
        "-json",
        "-o", out_path,
        "-timeout", str(timeout // len(targets) if targets else 10),
    ]
    rc, stdout, stderr = _run(cmd, timeout=timeout)

    findings: List[Dict] = []
    try:
        for line in Path(out_path).read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            obj = json.loads(line)
            url    = obj.get("url", obj.get("input", ""))
            status = obj.get("status_code", "?")
            title  = obj.get("title", "")
            techs  = obj.get("tech", [])
            sev    = "INFO"
            if status in (200, 201, 301, 302):
                sev = "LOW" if techs else "INFO"
            desc = f"HTTP {status} — {title}" + (f" | Tech: {', '.join(techs)}" if techs else "")
            findings.append(_finding(
                "httpx", f"HTTPX-{status}-001",
                f"Live host: {url}",
                sev, desc,
                "Review all live endpoints and confirm they are in scope.",
                url,
            ))
    except Exception:
        pass
    finally:
        Path(list_path).unlink(missing_ok=True)
        Path(out_path).unlink(missing_ok=True)

    return findings or [_finding("httpx", "HTTPX-CLEAN-001",
                                  "No live hosts found", "INFO",
                                  "httpx found no responding hosts.", "", "")]


# ──────────────────────────────────────────────────────────────────────────────
# 11. Aquatone — passive URL/asset discovery
# ──────────────────────────────────────────────────────────────────────────────

def run_aquatone(target: str, scope: ScopeDocument, *,
                 timeout: int = 90) -> List[Dict]:
    """
    Run aquatone in discovery mode against a domain.
    Uses passive scan mode only — no active screenshot/crawling.
    Scope check: requires 'aquatone_passive' permission.

    Note: aquatone's modern version focuses on screenshots; if it is not
    installed, this returns a skip finding rather than raising.
    """
    scope.check_test(target, "aquatone_passive")

    # aquatone CLI name varies by distro
    exe = None
    for candidate in ("aquatone", "aquatone-discover"):
        if TOOL_AVAILABLE.get(candidate) or _check(candidate):
            exe = candidate
            break

    if exe is None:
        return _skip("aquatone", target)

    domain = _extract_host(target)
    with tempfile.TemporaryDirectory() as tmpdir:
        cmd = [exe, "--domain", domain, "--output", tmpdir]
        rc, stdout, stderr = _run(cmd, timeout=timeout)

        findings: List[Dict] = []
        hosts_file = Path(tmpdir) / "hosts.json"
        if hosts_file.exists():
            try:
                for host, data in json.loads(hosts_file.read_text()).items():
                    findings.append(_finding(
                        "aquatone", "AQUATONE-HOST-001",
                        f"Asset discovered: {host}", "INFO",
                        str(data)[:200], "", target,
                    ))
            except Exception:
                pass

        if not findings and stdout.strip():
            findings.append(_finding("aquatone", "AQUATONE-RAW-001",
                                     "aquatone output", "INFO",
                                     stdout[:600], "", target))

    return findings or [_finding("aquatone", "AQUATONE-CLEAN-001",
                                  "No assets found", "INFO",
                                  f"aquatone found no assets for {domain}.", "", target)]


# ──────────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────────

def _extract_host(target: str) -> str:
    from urllib.parse import urlparse
    if re.match(r'^https?://', target, re.I):
        return urlparse(target).hostname or target
    return target.split("/")[0].split(":")[0]
