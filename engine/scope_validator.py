"""
Scope document validator for defensive security assessments.

A scan is only permitted when a valid scope JSON has been loaded and the
target matches an entry in the 'targets' list.  This keeps human review
in the loop and creates an audit trail.

Scope JSON schema
-----------------
{
  "engagement_name": "Q2 Security Assessment",
  "authorized_by":   "Jane Smith, CISO",
  "date_signed":     "2025-01-01",
  "expiry_date":     "2025-03-31",          // optional
  "targets": [
    {
      "host":            "example.com",     // hostname or IP
      "ip_ranges":       ["10.0.0.0/24"],  // optional CIDR blocks
      "permitted_tests": ["passive_recon", "port_scan", "web_scan", "header_check"]
    }
  ],
  "excluded_tests": ["brute_force", "dos", "exploit"]
}

Permitted test identifiers
--------------------------
  passive_recon   – nmap safe scripts, whatweb, tech fingerprinting
  port_scan       – nmap service/version scan (no exploit scripts)
  web_scan        – gobuster dir enumeration, nuclei safe templates
  header_check    – HTTP security header analysis
  ssl_check       – TLS/SSL configuration check (sslyze / testssl)
  dns_enum        – Passive DNS enumeration
"""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import date, datetime
from pathlib import Path
from typing import Dict, List, Optional


PERMITTED_TEST_IDS = {
    # v1 — original identifiers
    "passive_recon",
    "port_scan",
    "web_scan",
    "header_check",
    "ssl_check",
    "dns_enum",
    # v2 — extended passive recon tools
    "amass_passive",
    "dnsrecon_passive",
    "sublist3r_passive",
    "httpx_probe",
    "aquatone_passive",
    # v3 - enterprise defensive assessment integrations
    "zap_baseline",
    "nikto_baseline",
    "external_report_import",
}

_DATE_FMT = "%Y-%m-%d"


class ScopeViolation(Exception):
    """Raised when a target or test type is not in the loaded scope."""


class ScopeDocument:
    def __init__(self, data: Dict):
        self._raw = data
        self._validate_schema(data)
        self.engagement_name: str = data["engagement_name"]
        self.authorized_by: str   = data["authorized_by"]
        self.date_signed: date    = self._parse_date(data["date_signed"])
        self.expiry_date: Optional[date] = (
            self._parse_date(data["expiry_date"]) if data.get("expiry_date") else None
        )
        self.targets: List[Dict]       = data["targets"]
        self.excluded_tests: List[str] = [t.lower() for t in data.get("excluded_tests", [])]

    # ── Public API ────────────────────────────────────────────────────────────

    def check_target(self, target: str) -> Dict:
        """
        Assert *target* is in scope.  Returns the matching target entry.
        Raises ScopeViolation if not permitted.
        """
        self._check_expiry()
        host = self._extract_host(target)
        for entry in self.targets:
            if self._host_matches(host, entry):
                return entry
        raise ScopeViolation(
            f"Target '{host}' is NOT in the scope document "
            f"(engagement: {self.engagement_name!r}).  "
            f"Add it to the scope file or choose an authorised target."
        )

    def check_test(self, target: str, test_id: str) -> None:
        """
        Assert *test_id* is permitted for *target*.
        Raises ScopeViolation if not permitted.
        """
        test_id = test_id.lower()
        if test_id not in PERMITTED_TEST_IDS:
            raise ScopeViolation(f"Unknown test type '{test_id}'.")
        if test_id in self.excluded_tests:
            raise ScopeViolation(
                f"Test '{test_id}' is explicitly excluded in this scope document."
            )
        entry = self.check_target(target)
        permitted = [t.lower() for t in entry.get("permitted_tests", [])]
        if permitted and test_id not in permitted:
            raise ScopeViolation(
                f"Test '{test_id}' is not in the permitted_tests list for "
                f"target '{entry['host']}'.  Permitted: {permitted}."
            )

    def summary(self) -> str:
        lines = [
            f"Engagement : {self.engagement_name}",
            f"Authorised : {self.authorized_by}",
            f"Signed     : {self.date_signed}",
            f"Expires    : {self.expiry_date or 'no expiry'}",
            f"Targets    : {len(self.targets)}",
        ]
        for t in self.targets:
            perms = ", ".join(t.get("permitted_tests", ["all"]))
            lines.append(f"  - {t['host']}  [{perms}]")
        if self.excluded_tests:
            lines.append(f"Excluded   : {', '.join(self.excluded_tests)}")
        return "\n".join(lines)

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _check_expiry(self) -> None:
        if self.expiry_date and date.today() > self.expiry_date:
            raise ScopeViolation(
                f"Scope document expired on {self.expiry_date}.  "
                "Obtain a new signed scope before continuing."
            )

    @staticmethod
    def _extract_host(target: str) -> str:
        """Strip scheme, path, port from a URL or return as-is for IPs/hostnames."""
        target = target.strip()
        if re.match(r'^https?://', target, re.I):
            from urllib.parse import urlparse
            return urlparse(target).hostname or target
        return target.split("/")[0].split(":")[0]

    @staticmethod
    def _host_matches(host: str, entry: Dict) -> bool:
        scope_host = entry.get("host", "").strip().lower().lstrip("*.")
        h = host.strip().lower()
        # exact match or subdomain
        if h == scope_host or h.endswith("." + scope_host):
            return True
        # CIDR match
        for cidr in entry.get("ip_ranges", []):
            try:
                net = ipaddress.ip_network(cidr, strict=False)
                if ipaddress.ip_address(host) in net:
                    return True
            except ValueError:
                pass
        return False

    @staticmethod
    def _parse_date(value: str) -> date:
        try:
            return datetime.strptime(value.strip(), _DATE_FMT).date()
        except ValueError:
            raise ValueError(f"Date must be YYYY-MM-DD, got: {value!r}")

    @staticmethod
    def _validate_schema(data: Dict) -> None:
        required = ("engagement_name", "authorized_by", "date_signed", "targets")
        for key in required:
            if key not in data:
                raise ValueError(f"Scope document missing required field: '{key}'")
        if not isinstance(data["targets"], list) or not data["targets"]:
            raise ValueError("'targets' must be a non-empty list.")
        for t in data["targets"]:
            if "host" not in t:
                raise ValueError(f"Each target entry must have a 'host' field: {t}")


def load_scope(path: str) -> ScopeDocument:
    """Load and validate a scope JSON file.  Returns a ScopeDocument."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Scope file not found: {path}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Scope file is not valid JSON: {exc}") from exc
    return ScopeDocument(data)


def create_sample_scope(path: str, target_host: str = "example.com") -> None:
    """Write a sample scope JSON to *path* for the user to fill in."""
    sample = {
        "engagement_name": "Security Assessment — fill in name",
        "authorized_by":   "Full Name, Title",
        "date_signed":     str(date.today()),
        "expiry_date":     "",
        "targets": [
            {
                "host": target_host,
                "ip_ranges": [],
                "permitted_tests": [
                    "passive_recon",
                    "port_scan",
                    "web_scan",
                    "header_check",
                    "ssl_check",
                    "zap_baseline",
                    "nikto_baseline",
                    "external_report_import",
                ]
            }
        ],
        "excluded_tests": ["brute_force", "dos", "exploit"]
    }
    Path(path).write_text(json.dumps(sample, indent=2), encoding="utf-8")
    print(f"[+] Sample scope written to {path}  — edit before scanning.")
