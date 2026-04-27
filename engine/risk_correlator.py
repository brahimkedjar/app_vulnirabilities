"""
Group related findings into reviewable risk clusters.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Dict, Iterable, List
from urllib.parse import urlparse


FRONTEND_IDS = {
    "EXPOSED-SOURCEMAP",
    "SOURCEMAP-INTERNAL-PATH",
    "SOURCEMAP-SECRET",
    "SOURCEMAP-ENDPOINT-DISCOVERY",
    "JS-BUNDLE-SECRET",
    "JS-BUNDLE-ENDPOINT-DISCOVERY",
}
SESSION_IDS = {"AUTH-003-B", "CSRF-002", "HEADER-HSTS"}
BROWSER_POLICY_IDS = {"HEADER-CSP", "HEADER-COOP", "HEADER-CORP", "HEADER-PP", "HEADER-XFO"}


def cluster_vulns(findings: Iterable[Dict], validation_cases: Iterable[Dict] | None = None) -> List[Dict]:
    finding_list = list(findings)
    case_list = list(validation_cases or [])
    clusters: List[Dict] = []

    if _matching_findings(finding_list, FRONTEND_IDS):
        clusters.append(
            _build_cluster(
                "frontend-artifact-exposure",
                "Frontend Artifact Exposure",
                _matching_findings(finding_list, FRONTEND_IDS),
                "Frontend bundles or source maps disclose implementation details, endpoints, or embedded secrets.",
                "Remove production source maps, keep secrets out of client assets, and separate internal-only routes from public bundles.",
                _matching_case_ids(case_list, {"xss-reflection", "admin-surface-review"}),
            )
        )

    if _matching_findings(finding_list, SESSION_IDS):
        clusters.append(
            _build_cluster(
                "session-hardening",
                "Session and Browser Session Hardening",
                _matching_findings(finding_list, SESSION_IDS),
                "Cookies or transport controls weaken session protection and increase exposure to CSRF or network interception.",
                "Set Secure and SameSite on session cookies and enforce HTTPS with HSTS.",
                _matching_case_ids(case_list, {"redirect-review", "input-review"}),
            )
        )

    if _matching_findings(finding_list, BROWSER_POLICY_IDS):
        clusters.append(
            _build_cluster(
                "browser-policy-hardening",
                "Browser Policy Hardening",
                _matching_findings(finding_list, BROWSER_POLICY_IDS),
                "Missing browser security headers reduce the margin of safety for XSS, embedding, and cross-origin isolation issues.",
                "Add CSP, X-Frame-Options or frame-ancestors, COOP, CORP, and Permissions-Policy as appropriate.",
                _matching_case_ids(case_list, {"xss-reflection"}),
            )
        )

    by_host: dict[str, list[Dict]] = defaultdict(list)
    by_category: dict[str, list[Dict]] = defaultdict(list)
    for finding in finding_list:
        location = str(finding.get("file") or finding.get("url") or "")
        host = urlparse(location).netloc or location.split(":", 1)[0]
        category = str(finding.get("category", "UNKNOWN"))
        if host:
            by_host[host].append(finding)
        by_category[category].append(finding)

    for host, items in sorted(by_host.items()):
        if len(items) < 3:
            continue
        clusters.append(
            _build_cluster(
                f"host-{host}",
                f"Concentrated Risk on {host}",
                items,
                f"Multiple findings are concentrated on {host}, which raises the remediation priority for that surface area.",
                "Review this host as a unit and apply the highest-leverage header, asset, and access-control fixes first.",
                _matching_case_ids(case_list, {"admin-surface-review", "input-review", "redirect-review"}),
            )
        )

    for category, items in sorted(by_category.items()):
        if len(items) < 4:
            continue
        clusters.append(
            _build_cluster(
                f"category-{category.lower().replace(' ', '-')}",
                f"{category.title()} Cluster",
                items,
                f"Several findings fall into the {category} category, suggesting a repeated implementation pattern rather than an isolated issue.",
                "Address the underlying framework or platform pattern once, then verify all affected endpoints and files.",
                _matching_case_ids(case_list, {"input-review", "xss-reflection", "file-path-review"}),
            )
        )

    unique: List[Dict] = []
    seen = set()
    for cluster in clusters:
        key = cluster["cluster_id"]
        if key not in seen:
            unique.append(cluster)
            seen.add(key)
    return unique


def _matching_findings(findings: Iterable[Dict], ids: set[str]) -> List[Dict]:
    return [finding for finding in findings if str(finding.get("id", "")) in ids]


def _matching_case_ids(cases: Iterable[Dict], categories: set[str]) -> List[str]:
    return [str(case.get("case_id")) for case in cases if str(case.get("category")) in categories]


def _build_cluster(
    cluster_id: str,
    title: str,
    findings: List[Dict],
    rationale: str,
    recommended_action: str,
    validation_case_ids: List[str],
) -> Dict:
    severities = [str(finding.get("severity", "INFO")).upper() for finding in findings]
    severity = "INFO"
    for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        if level in severities:
            severity = level
            break
    return {
        "cluster_id": cluster_id,
        "title": title,
        "severity": severity,
        "finding_ids": sorted({str(finding.get("id", "")) for finding in findings}),
        "member_count": len(findings),
        "rationale": rationale,
        "recommended_action": recommended_action,
        "validation_case_ids": sorted(set(validation_case_ids)),
    }
