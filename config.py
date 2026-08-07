"""
VulnScan Pro / Defensive Scanner — central configuration.

All values can be overridden via environment variables.
"""

from __future__ import annotations

import os
from pathlib import Path

# ── Directory layout ──────────────────────────────────────────────────────────

REPORTS_DIR  = Path(os.environ.get("REPORTS_DIR",  "./reports"))
LOG_FILE     = Path(os.environ.get("LOG_FILE",     "/var/log/defensive_scanner.log"))

# ── Web UI server ─────────────────────────────────────────────────────────────

WEB_HOST       = os.environ.get("WEB_HOST", "127.0.0.1")
WEB_PORT       = int(os.environ.get("WEB_PORT", "8765"))
MAX_SCAN_WORKERS = int(os.environ.get("MAX_SCAN_WORKERS", "4"))

# ── Tool binary paths (override if not on $PATH) ─────────────────────────────

TOOL_PATHS: dict[str, str] = {
    "nmap":      os.environ.get("NMAP_PATH",      "nmap"),
    "whatweb":   os.environ.get("WHATWEB_PATH",   "whatweb"),
    "gobuster":  os.environ.get("GOBUSTER_PATH",  "gobuster"),
    "nuclei":    os.environ.get("NUCLEI_PATH",    "nuclei"),
    "sslyze":    os.environ.get("SSLYZE_PATH",    "sslyze"),
    "testssl":   os.environ.get("TESTSSL_PATH",   "testssl"),
    "amass":     os.environ.get("AMASS_PATH",     "amass"),
    "dnsrecon":  os.environ.get("DNSRECON_PATH",  "dnsrecon"),
    "sublist3r": os.environ.get("SUBLIST3R_PATH", "sublist3r"),
    "httpx":     os.environ.get("HTTPX_PATH",     "httpx"),
    "zap":       os.environ.get("ZAP_BASELINE_PATH", "zap-baseline.py"),
    "nikto":     os.environ.get("NIKTO_PATH", "nikto"),
    "gvm_cli":   os.environ.get("GVM_CLI_PATH", "gvm-cli"),
}

# ── Scan defaults ─────────────────────────────────────────────────────────────

DEFAULT_NMAP_TIMEOUT    = int(os.environ.get("NMAP_TIMEOUT",    "120"))
DEFAULT_NUCLEI_TIMEOUT  = int(os.environ.get("NUCLEI_TIMEOUT",  "120"))
DEFAULT_GOBUSTER_TIMEOUT= int(os.environ.get("GOBUSTER_TIMEOUT","120"))
DEFAULT_TOOL_TIMEOUT    = int(os.environ.get("TOOL_TIMEOUT",    "60"))
