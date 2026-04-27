"""
HAR-based website analysis.

This lets the scanner inspect real browser/proxy captures from the owner's
environment and extract security findings from responses, assets, cookies,
source maps, and application errors without live probing.
"""

from __future__ import annotations

import base64
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set
from urllib.parse import urljoin, urlparse

from .analyzer import _make_finding
from .patterns_db import SECRET_PATTERNS


SENSITIVE_ROUTE_RE = re.compile(
    r"(?i)/(api|graphql|auth|login|logout|admin|internal|private|account|user|users|profile|"
    r"payment|invoice|report|reset|token|session|orders?)\b"
)
INTERNAL_PATH_RE = re.compile(
    r"(?i)(?:[A-Z]:\\\\[^\"'\s]+|/(?:home|srv|var|app|opt|Users|data|build)/[^\"'\s]+|"
    r"webpack://[^\"'\s]+|file://[^\"'\s]+)"
)
ERROR_PATTERNS = [
    (r"Traceback \(most recent call last\)", "Python Traceback"),
    (r"at [A-Za-z0-9$.]+\.java:\d+", "Java Stack Trace"),
    (r"<b>Fatal error</b>:", "PHP Fatal Error"),
    (r"PHP Warning:", "PHP Warning"),
    (r"MySQLSyntaxErrorException", "MySQL Syntax Error"),
    (r"ORA-\d{5}", "Oracle Database Error"),
    (r"SQLSTATE\[", "SQL Error"),
    (r"Microsoft OLE DB Provider for SQL Server", "MSSQL Error"),
    (r"pg_query\(\): Query failed", "PostgreSQL Error"),
    (r"Uncaught (TypeError|ReferenceError|SyntaxError)", "JavaScript Exception"),
]
HTML_MIME_HINTS = ("text/html", "application/xhtml+xml")
JS_MIME_HINTS = ("javascript", "ecmascript", "application/x-javascript")


class HarAnalyzer:
    def __init__(self, *, verbose: bool = False):
        self.verbose = verbose
        self.findings: List[Dict[str, Any]] = []
        self._dedupe: Set[tuple] = set()
        self._seen_source_maps: Set[str] = set()

    def analyze_file(self, filepath: str) -> List[Dict[str, Any]]:
        self.findings = []
        self._dedupe = set()
        self._seen_source_maps = set()

        payload = json.loads(Path(filepath).read_text(encoding="utf-8"))
        entries = payload.get("log", {}).get("entries", [])
        if not isinstance(entries, list):
            return []

        for entry in entries:
            self._analyze_entry(entry)

        return self.findings

    def _analyze_entry(self, entry: Dict[str, Any]) -> None:
        request = entry.get("request", {}) or {}
        response = entry.get("response", {}) or {}
        url = str(request.get("url", "")).strip()
        if not url:
            return

        status = int(response.get("status", 0) or 0)
        headers = self._headers_to_dict(response.get("headers", []))
        body = self._decode_content(response.get("content", {}) or {})
        mime_type = str((response.get("content", {}) or {}).get("mimeType", "")).lower()

        if any(hint in mime_type for hint in HTML_MIME_HINTS):
            self._check_document_headers(url, headers)
            self._check_error_disclosure(url, body)
            self._check_cors(url, headers)

        self._check_set_cookie_headers(url, headers)
        self._check_technology_disclosure(url, headers)

        if url.endswith(".map") and status == 200:
            self._check_source_map(url, body)
        elif any(hint in mime_type for hint in JS_MIME_HINTS) or url.endswith(".js"):
            self._check_js_asset(url, body)

    @staticmethod
    def _headers_to_dict(headers: Iterable[Dict[str, Any]]) -> Dict[str, str]:
        result: Dict[str, str] = {}
        for header in headers:
            if not isinstance(header, dict):
                continue
            name = str(header.get("name", "")).strip().lower()
            value = str(header.get("value", "")).strip()
            if not name:
                continue
            if name in result:
                result[name] = f"{result[name]}\n{value}"
            else:
                result[name] = value
        return result

    @staticmethod
    def _decode_content(content: Dict[str, Any]) -> str:
        text = str(content.get("text", "") or "")
        if not text:
            return ""
        if str(content.get("encoding", "")).lower() == "base64":
            try:
                return base64.b64decode(text).decode("utf-8", errors="replace")
            except Exception:
                return text
        return text

    def _check_document_headers(self, url: str, headers: Dict[str, str]) -> None:
        required = {
            "strict-transport-security": (
                "HEADER-HSTS",
                "Missing HSTS Header",
                "Without HSTS, browsers may connect over HTTP, enabling downgrade attacks.",
                "Add: Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
                "MEDIUM",
            ),
            "content-security-policy": (
                "HEADER-CSP",
                "Missing Content-Security-Policy",
                "No CSP means XSS payloads can load arbitrary scripts.",
                "Add: Content-Security-Policy: default-src 'self'",
                "MEDIUM",
            ),
            "cross-origin-opener-policy": (
                "HEADER-COOP",
                "Missing Cross-Origin-Opener-Policy",
                "Without COOP, cross-window isolation is weaker and some cross-origin attacks remain easier.",
                "Add: Cross-Origin-Opener-Policy: same-origin",
                "LOW",
            ),
            "cross-origin-resource-policy": (
                "HEADER-CORP",
                "Missing Cross-Origin-Resource-Policy",
                "Without CORP, resources are more exposed to cross-origin embedding contexts than necessary.",
                "Add: Cross-Origin-Resource-Policy: same-site",
                "LOW",
            ),
            "permissions-policy": (
                "HEADER-PP",
                "Missing Permissions-Policy",
                "Without Permissions-Policy, pages can access camera, microphone, geolocation freely.",
                "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()",
                "LOW",
            ),
        }
        for header_name, (finding_id, name, desc, fix, severity) in required.items():
            if header_name not in headers:
                self._add(
                    finding_id,
                    name,
                    "SECURITY_MISCONFIGURATION",
                    "CWE-693",
                    "A05:2021",
                    severity,
                    url,
                    "",
                    desc,
                    fix,
                )

    def _check_set_cookie_headers(self, url: str, headers: Dict[str, str]) -> None:
        raw_cookies = headers.get("set-cookie", "")
        if not raw_cookies:
            return

        for cookie in [item for item in raw_cookies.split("\n") if item.strip()]:
            cookie_lower = cookie.lower()
            name = cookie.split("=", 1)[0].strip() or "cookie"
            if url.startswith("https://") and "secure" not in cookie_lower:
                self._add(
                    "AUTH-003-B",
                    f'Cookie "{name}" Missing Secure Flag',
                    "BROKEN_AUTHENTICATION",
                    "CWE-614",
                    "A07:2021",
                    "MEDIUM",
                    url,
                    cookie,
                    f'Cookie "{name}" transmitted over HTTP — vulnerable to network sniffing.',
                    "Set Secure flag on all cookies on HTTPS sites.",
                )
            if "samesite" not in cookie_lower:
                self._add(
                    "CSRF-002",
                    f'Cookie "{name}" Missing SameSite Attribute',
                    "CSRF",
                    "CWE-1275",
                    "A01:2021",
                    "MEDIUM",
                    url,
                    cookie,
                    f'Cookie "{name}" has no SameSite attribute — vulnerable to CSRF.',
                    "Set SameSite=Strict or SameSite=Lax on session cookies.",
                )

    def _check_technology_disclosure(self, url: str, headers: Dict[str, str]) -> None:
        server = headers.get("server", "")
        if server and re.search(r"\d", server):
            self._add(
                "INFO-001",
                "Server Version Disclosed",
                "INFORMATION_DISCLOSURE",
                "CWE-200",
                "A05:2021",
                "LOW",
                url,
                server,
                f"Server header reveals version info: '{server}'. Helps attackers target known CVEs.",
                "Remove or obscure the Server header in your web server configuration.",
            )

        powered = headers.get("x-powered-by", "")
        if powered:
            self._add(
                "INFO-002",
                "Technology Stack Disclosed (X-Powered-By)",
                "INFORMATION_DISCLOSURE",
                "CWE-200",
                "A05:2021",
                "LOW",
                url,
                powered,
                f"X-Powered-By reveals technology stack: '{powered}'.",
                "Remove X-Powered-By header in production.",
            )

    def _check_cors(self, url: str, headers: Dict[str, str]) -> None:
        acao = headers.get("access-control-allow-origin", "")
        acac = headers.get("access-control-allow-credentials", "")
        if acao == "*" and acac.lower() == "true":
            self._add(
                "MISCONFIG-002",
                "CORS – Wildcard with Credentials",
                "SECURITY_MISCONFIGURATION",
                "CWE-942",
                "A05:2021",
                "CRITICAL",
                url,
                f"ACAO: {acao}, ACAC: {acac}",
                "CORS wildcard origin with Allow-Credentials=true lets any site make authenticated cross-origin requests.",
                "Never combine Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true.",
            )

    def _check_error_disclosure(self, url: str, body: str) -> None:
        for pattern, name in ERROR_PATTERNS:
            if re.search(pattern, body):
                self._add(
                    "INFO-003",
                    f"Verbose Error Message – {name}",
                    "INFORMATION_DISCLOSURE",
                    "CWE-209",
                    "A05:2021",
                    "MEDIUM",
                    url,
                    f"[{name} found in response]",
                    f"Application exposes internal error details ({name}). Reveals stack, files, DB schema.",
                    "Configure a custom error handler that logs internally but shows only a generic message to users.",
                )
                break

    def _check_js_asset(self, url: str, body: str) -> None:
        discovered = self._extract_sensitive_urls(url, body)
        if discovered:
            self._add(
                "JS-BUNDLE-ENDPOINT-DISCOVERY",
                "JavaScript Bundle Reveals Sensitive Endpoints",
                "INFORMATION_DISCLOSURE",
                "CWE-200",
                "A05:2021",
                "MEDIUM",
                url,
                ", ".join(discovered[:3]),
                "A publicly served JavaScript bundle contains same-origin API or administrative routes. This exposes hidden application surface to unauthenticated users.",
                "Avoid shipping internal-only route constants in public bundles. Split internal/admin code from public assets and protect sensitive endpoints with strong access control.",
            )

        for secret_name, masked_match in self._find_secret_exposures(body):
            self._add(
                "JS-BUNDLE-SECRET",
                f"JavaScript Bundle Exposes Secret Pattern: {secret_name}",
                "SENSITIVE_DATA",
                "CWE-200",
                "A02:2021",
                "HIGH",
                url,
                masked_match,
                "A publicly served JavaScript bundle contains a string that matches a credential or secret pattern. Frontend assets are world-readable, so embedded secrets should be treated as exposed.",
                "Remove credentials from client-side bundles. Move them to server-side configuration or a secure backend proxy and rotate any exposed secret immediately.",
            )

        for mapping in re.findall(r"sourceMappingURL\s*=\s*([^\s'\"`]+)", body):
            map_url = urljoin(url, mapping.strip())
            if map_url in self._seen_source_maps:
                continue
            self._seen_source_maps.add(map_url)
            self._add(
                "EXPOSED-SOURCEMAP",
                "Source Map Referenced by JavaScript Bundle",
                "INFORMATION_DISCLOSURE",
                "CWE-200",
                "A05:2021",
                "MEDIUM",
                map_url,
                map_url,
                "A JavaScript bundle references a source map. If that file is publicly reachable it may reveal original source code, comments, internal paths, or hidden logic.",
                "Do not publish development source maps in production unless they are intentionally public and scrubbed.",
            )

    def _check_source_map(self, url: str, body: str) -> None:
        self._add(
            "EXPOSED-SOURCEMAP",
            "Source Map Exposed",
            "INFORMATION_DISCLOSURE",
            "CWE-200",
            "A05:2021",
            "MEDIUM",
            url,
            url,
            "A JavaScript source map is publicly accessible and may reveal original source code, comments, internal paths, or hidden logic.",
            "Do not publish development source maps in production unless they are intentionally public and scrubbed.",
        )

        try:
            payload = json.loads(body)
        except Exception:
            payload = {}

        sources = [str(item) for item in payload.get("sources", []) if item]
        sources_content = [str(item) for item in payload.get("sourcesContent", []) if item]
        combined = "\n".join(sources + sources_content)

        internal_path = next((entry for entry in sources if INTERNAL_PATH_RE.search(entry)), "")
        if not internal_path:
            match = INTERNAL_PATH_RE.search(combined)
            internal_path = match.group(0) if match else ""
        if internal_path:
            self._add(
                "SOURCEMAP-INTERNAL-PATH",
                "Source Map Leaks Internal Source Paths",
                "INFORMATION_DISCLOSURE",
                "CWE-200",
                "A05:2021",
                "MEDIUM",
                url,
                internal_path,
                "The exposed source map reveals internal filesystem or build paths. This leaks repository structure, deployment details, or developer workstation locations.",
                "Strip source maps from production builds or scrub absolute/internal paths before publishing them.",
            )

        discovered = self._extract_sensitive_urls(url, combined)
        if discovered:
            self._add(
                "SOURCEMAP-ENDPOINT-DISCOVERY",
                "Source Map Reveals Sensitive Endpoints",
                "INFORMATION_DISCLOSURE",
                "CWE-200",
                "A05:2021",
                "MEDIUM",
                url,
                ", ".join(discovered[:3]),
                "The exposed source map contains same-origin API or administrative endpoints. Attackers can use this metadata to enumerate hidden application functionality without brute-force discovery.",
                "Do not publish source maps for private application code in production. Protect sensitive endpoints with server-side access control even if they are referenced by frontend code.",
            )

        for secret_name, masked_match in self._find_secret_exposures(combined):
            self._add(
                "SOURCEMAP-SECRET",
                f"Source Map Exposes Secret Pattern: {secret_name}",
                "SENSITIVE_DATA",
                "CWE-200",
                "A02:2021",
                "HIGH",
                url,
                masked_match,
                "The exposed source map contains a string that matches a credential or secret pattern. Source maps are public artifacts when reachable from the web, so embedded secrets should be treated as compromised.",
                "Remove credentials from source code and frontend build artifacts. Rotate any exposed secret and disable public access to production source maps.",
            )

    def _extract_sensitive_urls(self, base_url: str, text: str) -> List[str]:
        discovered: List[str] = []
        for match in re.finditer(r"[\"']((?:https?://[^\"']+|/[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]{2,}))[\"']", text):
            raw = match.group(1).strip()
            if not SENSITIVE_ROUTE_RE.search(raw):
                continue
            normalized = urljoin(base_url, raw).split("#", 1)[0]
            parsed = urlparse(normalized)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                continue
            if normalized not in discovered:
                discovered.append(normalized)
            if len(discovered) >= 8:
                break
        return discovered

    def _find_secret_exposures(self, text: str) -> List[tuple[str, str]]:
        findings: List[tuple[str, str]] = []
        for pattern in SECRET_PATTERNS:
            regex = pattern.get("pattern", "")
            try:
                match = re.search(regex, text)
            except re.error:
                continue
            if not match:
                continue
            findings.append((str(pattern.get("name", "Secret")), self._mask_secret(match.group(0))))
            if len(findings) >= 3:
                break
        return findings

    @staticmethod
    def _mask_secret(value: str) -> str:
        cleaned = value.strip().replace("\r", "\\r").replace("\n", "\\n")
        if len(cleaned) <= 12:
            return cleaned[:3] + "..." if len(cleaned) > 3 else "***"
        return f"{cleaned[:6]}...{cleaned[-4:]}"

    def _add(
        self,
        vuln_id: str,
        name: str,
        category: str,
        cwe: str,
        owasp: str,
        severity: str,
        url: str,
        snippet: str,
        description: str,
        fix: str,
    ) -> None:
        dedupe_key = (vuln_id, url, snippet)
        if dedupe_key in self._dedupe:
            return
        self._dedupe.add(dedupe_key)
        self.findings.append(
            _make_finding(
                vuln_id,
                name,
                category,
                cwe,
                owasp,
                severity,
                "web",
                url,
                0,
                snippet,
                description,
                fix,
                {},
                [],
                "HIGH",
                "har",
            )
        )
