"""
Passive API and route surface discovery from URLs, HAR captures, OpenAPI specs,
and frontend assets.
"""

from __future__ import annotations

import json
import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set
from urllib.parse import parse_qsl, urljoin, urlparse

from .assessment_profiles import AssessmentProfile
from .web_scanner import HttpClient, PageParser


ROUTE_RE = re.compile(
    r"[\"']((?:https?://[^\"']+|/[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]{2,}))[\"']"
)
SENSITIVE_RE = re.compile(
    r"(?i)/(api|graphql|auth|login|logout|admin|internal|private|account|user|users|profile|"
    r"payment|invoice|report|reset|token|session|orders?)\b"
)
PARAM_RE = re.compile(r"(?i)\b([a-z_][a-z0-9_]{1,40})\b")


@dataclass(slots=True)
class SurfaceEndpoint:
    url: str
    path: str
    methods: Set[str] = field(default_factory=set)
    parameters: Set[str] = field(default_factory=set)
    sources: Set[str] = field(default_factory=set)
    sensitive: bool = False
    evidence: str = ""

    def to_payload(self) -> dict:
        return {
            "url": self.url,
            "path": self.path,
            "methods": sorted(self.methods),
            "parameters": sorted(self.parameters),
            "sources": sorted(self.sources),
            "sensitive": self.sensitive,
            "evidence": self.evidence,
        }


@dataclass(slots=True)
class SurfaceInventory:
    target: str
    endpoints: Dict[str, SurfaceEndpoint] = field(default_factory=dict)
    forms: List[dict] = field(default_factory=list)
    artifacts: List[dict] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def add_endpoint(
        self,
        url: str,
        *,
        method: Optional[str] = None,
        parameters: Optional[Iterable[str]] = None,
        source: str = "unknown",
        evidence: str = "",
    ) -> None:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            return
        key = parsed._replace(fragment="", query="").geturl().rstrip("/")
        endpoint = self.endpoints.get(key)
        if endpoint is None:
            endpoint = SurfaceEndpoint(
                url=key,
                path=parsed.path or "/",
                sensitive=bool(SENSITIVE_RE.search(parsed.path or "/")),
                evidence=evidence,
            )
            self.endpoints[key] = endpoint
        if method:
            endpoint.methods.add(method.upper())
        if parameters:
            endpoint.parameters.update(str(item) for item in parameters if str(item).strip())
        endpoint.sources.add(source)
        if not endpoint.evidence and evidence:
            endpoint.evidence = evidence

    def add_form(self, action: str, method: str, fields: Iterable[str], source: str) -> None:
        payload = {
            "action": action,
            "method": method.upper(),
            "fields": sorted(str(field) for field in fields if str(field).strip()),
            "source": source,
        }
        if payload not in self.forms:
            self.forms.append(payload)
        self.add_endpoint(
            action,
            method=method,
            parameters=payload["fields"],
            source=f"form:{source}",
            evidence="form-action",
        )

    def add_artifact(self, artifact_type: str, location: str, source: str) -> None:
        payload = {"type": artifact_type, "location": location, "source": source}
        if payload not in self.artifacts:
            self.artifacts.append(payload)

    def merge(self, other: "SurfaceInventory") -> None:
        for endpoint in other.endpoints.values():
            self.add_endpoint(
                endpoint.url,
                method=None,
                parameters=endpoint.parameters,
                source=",".join(sorted(endpoint.sources)),
                evidence=endpoint.evidence,
            )
            merged = self.endpoints[urlparse(endpoint.url)._replace(fragment="", query="").geturl().rstrip("/")]
            merged.methods.update(endpoint.methods)
            merged.sensitive = merged.sensitive or endpoint.sensitive
        for form in other.forms:
            self.add_form(form["action"], form["method"], form["fields"], form["source"])
        for artifact in other.artifacts:
            self.add_artifact(artifact["type"], artifact["location"], artifact["source"])
        for note in other.notes:
            if note not in self.notes:
                self.notes.append(note)

    def to_payload(self) -> dict:
        return {
            "target": self.target,
            "endpoint_count": len(self.endpoints),
            "form_count": len(self.forms),
            "artifact_count": len(self.artifacts),
            "endpoints": [item.to_payload() for item in sorted(self.endpoints.values(), key=lambda entry: entry.url)],
            "forms": self.forms,
            "artifacts": self.artifacts,
            "notes": self.notes,
        }


class ApiSurfaceAnalyzer:
    def __init__(self, profile: AssessmentProfile):
        self.profile = profile
        self.http = HttpClient(
            timeout=profile.timeout,
            default_headers=profile.request_headers,
            cookies=profile.cookies,
            user_agent=profile.user_agent,
            request_delay=profile.request_delay,
        )

    def analyze_url(self, target: str) -> SurfaceInventory:
        normalized = self.profile.normalize_target(target)
        inventory = SurfaceInventory(target=normalized)
        visited: Set[str] = set()
        fetched_scripts: Set[str] = set()
        fetched_maps: Set[str] = set()
        queue = deque([(normalized, 0)])

        while queue and len(visited) < self.profile.max_pages:
            current, depth = queue.popleft()
            if current in visited:
                continue
            if not self.profile.host_allowed(current):
                continue
            visited.add(current)

            response = self.http.get(current)
            if not response or response.get("error") or response.get("status") != 200:
                continue

            inventory.add_endpoint(
                current,
                method="GET",
                parameters=[name for name, _ in parse_qsl(urlparse(current).query)],
                source="crawl",
                evidence="page",
            )

            parser = PageParser(current)
            try:
                parser.feed(response.get("body", ""))
            except Exception:
                parser = PageParser(current)

            for form in parser.forms:
                inventory.add_form(
                    form.get("action", current),
                    form.get("method", "GET"),
                    [item.get("name", "") for item in form.get("inputs", [])],
                    source=current,
                )

            for link in parser.links:
                inventory.add_endpoint(
                    link,
                    method="GET",
                    parameters=[name for name, _ in parse_qsl(urlparse(link).query)],
                    source="link",
                    evidence=current,
                )
                if depth < self.profile.max_depth and self.profile.host_allowed(link):
                    queue.append((link, depth + 1))

            for script_url in parser.scripts[: self.profile.script_fetch_limit]:
                inventory.add_artifact("script", script_url, current)
                if script_url in fetched_scripts or not self.profile.host_allowed(script_url):
                    continue
                fetched_scripts.add(script_url)
                self._ingest_js_resource(script_url, inventory, fetched_maps)

        return inventory

    def analyze_har_file(self, path: str) -> SurfaceInventory:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        entries = payload.get("log", {}).get("entries", [])
        inventory = SurfaceInventory(target=str(path))
        for entry in entries:
            request = entry.get("request", {}) or {}
            response = entry.get("response", {}) or {}
            url = str(request.get("url", "")).strip()
            if not url:
                continue
            inventory.add_endpoint(
                url,
                method=str(request.get("method", "GET")),
                parameters=[name for name, _ in parse_qsl(urlparse(url).query)],
                source="har",
                evidence="request",
            )
            body = self._decode_har_content(response.get("content", {}) or {})
            mime_type = str((response.get("content", {}) or {}).get("mimeType", "")).lower()
            if "javascript" in mime_type or url.endswith(".js"):
                self._ingest_js_text(body, url, inventory, source="har-js")
            if url.endswith(".map"):
                self._ingest_source_map(body, url, inventory, source="har-map")
        return inventory

    def analyze_openapi_file(self, path: str, *, base_url: str = "") -> SurfaceInventory:
        return self.analyze_openapi_text(Path(path).read_text(encoding="utf-8"), target=base_url or path)

    def analyze_openapi_text(self, text: str, *, target: str = "openapi") -> SurfaceInventory:
        inventory = SurfaceInventory(target=target)
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            return self._analyze_openapi_yaml(text, target=target)

        base_url = ""
        servers = payload.get("servers", [])
        if isinstance(servers, list) and servers:
            first = servers[0]
            if isinstance(first, dict):
                base_url = str(first.get("url", "")).rstrip("/")

        for path_name, methods in (payload.get("paths", {}) or {}).items():
            if not isinstance(methods, dict):
                continue
            for method_name, details in methods.items():
                if method_name.lower() not in {"get", "post", "put", "patch", "delete", "options", "head"}:
                    continue
                url = urljoin(base_url + "/", str(path_name).lstrip("/")) if base_url else f"https://surface.local{path_name}"
                params = []
                if isinstance(details, dict):
                    for parameter in details.get("parameters", []) or []:
                        if isinstance(parameter, dict):
                            params.append(str(parameter.get("name", "")))
                inventory.add_endpoint(
                    url,
                    method=method_name.upper(),
                    parameters=params,
                    source="openapi",
                    evidence="spec",
                )
        return inventory

    def analyze_js_file(self, path: str, *, base_url: Optional[str] = None) -> SurfaceInventory:
        inventory = SurfaceInventory(target=base_url or path)
        self._ingest_js_text(Path(path).read_text(encoding="utf-8", errors="replace"), base_url or path, inventory, source="js-file")
        return inventory

    def _ingest_js_resource(self, script_url: str, inventory: SurfaceInventory, fetched_maps: Set[str]) -> None:
        response = self.http.get(script_url, allow_redirects=False)
        if not response or response.get("error") or response.get("status") != 200:
            return
        body = response.get("body", "")
        self._ingest_js_text(body, script_url, inventory, source="script")
        for mapping in re.findall(r"sourceMappingURL\s*=\s*([^\s'\"`]+)", body):
            map_url = urljoin(script_url, mapping.strip())
            inventory.add_artifact("source-map", map_url, script_url)
            if map_url in fetched_maps or not self.profile.host_allowed(map_url):
                continue
            fetched_maps.add(map_url)
            map_response = self.http.get(map_url, allow_redirects=False)
            if map_response and not map_response.get("error") and map_response.get("status") == 200:
                self._ingest_source_map(map_response.get("body", ""), map_url, inventory, source="source-map")

    def _ingest_js_text(self, text: str, base_url: str, inventory: SurfaceInventory, *, source: str) -> None:
        for match in ROUTE_RE.finditer(text):
            raw_url = match.group(1).strip()
            if not SENSITIVE_RE.search(raw_url):
                continue
            url = urljoin(base_url, raw_url).split("#", 1)[0]
            params = [name for name, _ in parse_qsl(urlparse(url).query)]
            inventory.add_endpoint(url, method="GET", parameters=params, source=source, evidence="asset-route")

    def _ingest_source_map(self, text: str, map_url: str, inventory: SurfaceInventory, *, source: str) -> None:
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            return
        for source_name in payload.get("sources", []) or []:
            if source_name:
                inventory.add_artifact("source-map-entry", str(source_name), map_url)
        for source_body in payload.get("sourcesContent", []) or []:
            if isinstance(source_body, str):
                self._ingest_js_text(source_body, map_url, inventory, source=source)

    def _analyze_openapi_yaml(self, text: str, *, target: str) -> SurfaceInventory:
        inventory = SurfaceInventory(target=target)
        current_path = ""
        for raw_line in text.splitlines():
            line = raw_line.rstrip()
            path_match = re.match(r"^\s{0,2}(/[^:]+):\s*$", line)
            if path_match:
                current_path = path_match.group(1)
                continue
            method_match = re.match(r"^\s{2,}(get|post|put|patch|delete|options|head):\s*$", line, re.IGNORECASE)
            if method_match and current_path:
                inventory.add_endpoint(
                    f"https://surface.local{current_path}",
                    method=method_match.group(1).upper(),
                    source="openapi-yaml",
                    evidence="spec",
                )
                continue
            parameter_match = re.match(r"^\s{4,}name:\s*([A-Za-z0-9_.-]+)\s*$", line)
            if parameter_match and current_path:
                key = f"https://surface.local{current_path}".rstrip("/")
                if key in inventory.endpoints:
                    inventory.endpoints[key].parameters.add(parameter_match.group(1))
        return inventory

    @staticmethod
    def _decode_har_content(content: Dict[str, object]) -> str:
        text = str(content.get("text", "") or "")
        if not text:
            return ""
        if str(content.get("encoding", "")).lower() == "base64":
            import base64

            try:
                return base64.b64decode(text).decode("utf-8", errors="replace")
            except Exception:
                return text
        return text
