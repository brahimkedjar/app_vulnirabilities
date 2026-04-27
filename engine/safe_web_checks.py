"""
Scoped, low-risk validation workflow for authorized defensive assessments.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional
from urllib.parse import urlparse

from .analyzer import _make_finding
from .api_surface_analyzer import ApiSurfaceAnalyzer, SurfaceInventory
from .assessment_profiles import AssessmentProfile, profile_to_scan_options
from .risk_correlator import cluster_vulns
from .service import run_scan_findings
from .web_scanner import HttpClient


MARKER_PREFIX = "vscan-marker"
XSS_LIKE_PARAMS = {"q", "query", "search", "term", "message", "comment", "content", "html", "body", "name", "title"}
FILE_LIKE_PARAMS = {"file", "path", "filename", "template", "view", "download"}
REDIRECT_LIKE_PARAMS = {"next", "url", "return", "redirect", "redirect_uri", "continue", "dest", "destination"}


@dataclass(slots=True)
class AssessmentBundle:
    target: str
    profile_name: str
    findings: List[Dict]
    surface: SurfaceInventory
    validation_cases: List[Dict]
    clusters: List[Dict]

    def to_payload(self) -> dict:
        return {
            "target": self.target,
            "profile": self.profile_name,
            "findings": self.findings,
            "surface": self.surface.to_payload(),
            "validation_cases": self.validation_cases,
            "clusters": self.clusters,
        }


def validate_surface(
    target: str,
    profile: AssessmentProfile,
    *,
    har_files: Optional[List[str]] = None,
    openapi_files: Optional[List[str]] = None,
    js_files: Optional[List[str]] = None,
    enable_reflection_validation: bool = False,
) -> AssessmentBundle:
    normalized = profile.normalize_target(target)
    findings = run_scan_findings(normalized, profile_to_scan_options(profile))

    analyzer = ApiSurfaceAnalyzer(profile)
    surface = analyzer.analyze_url(normalized)

    for har_path in har_files or []:
        if Path(har_path).is_file():
            surface.merge(analyzer.analyze_har_file(har_path))
    for openapi_path in openapi_files or []:
        if Path(openapi_path).is_file():
            surface.merge(analyzer.analyze_openapi_file(openapi_path, base_url=normalized))
    for js_path in js_files or []:
        if Path(js_path).is_file():
            surface.merge(analyzer.analyze_js_file(js_path, base_url=normalized))

    validation_cases = build_validation_cases(surface, limit=profile.validation_case_limit)
    if enable_reflection_validation or profile.allow_active_validation:
        findings.extend(validate_reflected_markers(validation_cases, profile))

    clusters = cluster_vulns(findings, validation_cases)
    return AssessmentBundle(
        target=normalized,
        profile_name=profile.name,
        findings=findings,
        surface=surface,
        validation_cases=validation_cases,
        clusters=clusters,
    )


def check_injection_points(validation_cases: Iterable[Dict]) -> List[Dict]:
    return [
        case
        for case in validation_cases
        if case.get("category") in {"input-review", "xss-reflection", "file-path-review", "redirect-review"}
    ]


def build_validation_cases(surface: SurfaceInventory, *, limit: int = 100) -> List[Dict]:
    cases: List[Dict] = []
    counter = 0

    for endpoint in surface.endpoints.values():
        methods = sorted(endpoint.methods) or ["GET"]
        method = methods[0]
        for parameter in sorted(endpoint.parameters):
            if counter >= limit:
                return cases
            lower = parameter.lower()
            case = {
                "case_id": f"case-{counter + 1:04d}",
                "endpoint": endpoint.url,
                "path": endpoint.path,
                "method": method,
                "parameter": parameter,
                "evidence": endpoint.evidence,
                "sensitive": endpoint.sensitive,
            }
            if lower in XSS_LIKE_PARAMS:
                case.update(
                    {
                        "category": "xss-reflection",
                        "safe_probe": f"{MARKER_PREFIX}-{counter + 1}",
                        "rationale": "Benign marker reflection check for user-controlled HTML or visible echo paths.",
                        "fixture_id": "XSS-001",
                    }
                )
            elif lower in FILE_LIKE_PARAMS:
                case.update(
                    {
                        "category": "file-path-review",
                        "safe_probe": "validation-note.txt",
                        "rationale": "Manual review case for file or template path handling using a local fixture.",
                        "fixture_id": "PATH-001",
                    }
                )
            elif lower in REDIRECT_LIKE_PARAMS:
                case.update(
                    {
                        "category": "redirect-review",
                        "safe_probe": "https://example.invalid/vscan",
                        "rationale": "Low-risk review case for redirect or outbound URL handling.",
                        "fixture_id": "SURFACE-001",
                    }
                )
            else:
                case.update(
                    {
                        "category": "input-review",
                        "safe_probe": f"{MARKER_PREFIX}-{parameter}-{counter + 1}",
                        "rationale": "General benign marker review for discovered input handling.",
                        "fixture_id": "INJ-001",
                    }
                )
            cases.append(case)
            counter += 1

        if endpoint.sensitive and counter < limit:
            cases.append(
                {
                    "case_id": f"case-{counter + 1:04d}",
                    "endpoint": endpoint.url,
                    "path": endpoint.path,
                    "method": method,
                    "parameter": "",
                    "category": "admin-surface-review",
                    "safe_probe": "",
                    "rationale": "Sensitive or administrative route discovered. Review authentication, authorization, and exposure posture.",
                    "fixture_id": "SURFACE-001",
                    "evidence": endpoint.evidence,
                    "sensitive": endpoint.sensitive,
                }
            )
            counter += 1
        if counter >= limit:
            return cases

    return cases


def validate_xss_reflected(endpoint: str, parameter: str, marker: str, profile: AssessmentProfile) -> Optional[Dict]:
    client = HttpClient(
        timeout=profile.timeout,
        default_headers=profile.request_headers,
        cookies=profile.cookies,
        user_agent=profile.user_agent,
        request_delay=profile.request_delay,
    )
    response = client.get(endpoint, params={parameter: marker})
    if not response or response.get("error") or response.get("status") != 200:
        return None
    body = response.get("body", "")
    content_type = str(response.get("headers", {}).get("Content-Type", "")).lower()
    if marker in body and "html" in content_type:
        return _make_finding(
            "VALIDATION-REFLECTION-001",
            "Reflected Marker Observed During Safe Validation",
            "INPUT_HANDLING",
            "CWE-20",
            "A03:2021",
            "LOW",
            "web",
            endpoint,
            0,
            f"{parameter}={marker}",
            "A benign validation marker was reflected in an HTML response. This does not prove XSS, but it identifies a user-controlled output path that deserves context-aware encoding review.",
            "Review server-side output encoding and templating for this parameter and confirm context-aware escaping in the browser.",
            {},
            [],
            "HIGH",
            "assessment",
        )
    return None


def validate_reflected_markers(validation_cases: Iterable[Dict], profile: AssessmentProfile) -> List[Dict]:
    findings: List[Dict] = []
    for case in validation_cases:
        if case.get("category") not in {"xss-reflection", "input-review"}:
            continue
        if str(case.get("method", "GET")).upper() != "GET":
            continue
        endpoint = str(case.get("endpoint", ""))
        if not profile.host_allowed(endpoint):
            continue
        parameter = str(case.get("parameter", ""))
        marker = str(case.get("safe_probe", ""))
        if not endpoint or not parameter or not marker:
            continue
        finding = validate_xss_reflected(endpoint, parameter, marker, profile)
        if finding is not None:
            findings.append(finding)
    return findings


def confirm_path_traversal_candidates(validation_cases: Iterable[Dict]) -> List[Dict]:
    return [case for case in validation_cases if case.get("category") == "file-path-review"]
