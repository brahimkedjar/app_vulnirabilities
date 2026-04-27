"""
Scoped assessment profiles for read-only and low-risk validation workflows.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Optional
from urllib.parse import urlparse


@dataclass(slots=True)
class AssessmentProfile:
    name: str = "standard"
    allowed_hosts: list[str] = field(default_factory=list)
    request_headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    user_agent: Optional[str] = None
    request_delay: float = 0.1
    timeout: int = 10
    max_pages: int = 50
    max_depth: int = 2
    allow_active_validation: bool = False
    script_fetch_limit: int = 6
    source_map_fetch_limit: int = 4
    validation_case_limit: int = 100

    def normalize_target(self, target: str) -> str:
        parsed = urlparse(target)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError(f"Unsupported target: {target}")
        normalized = parsed._replace(fragment="").geturl().rstrip("/")
        host = parsed.netloc.lower()
        if self.allowed_hosts:
            allowed = {item.lower() for item in self.allowed_hosts}
            if host not in allowed:
                raise ValueError(f"Target host {host!r} is outside the allowed scope.")
        else:
            self.allowed_hosts = [host]
        return normalized

    def host_allowed(self, value: str) -> bool:
        parsed = urlparse(value)
        return parsed.netloc.lower() in {item.lower() for item in self.allowed_hosts}


PROFILE_PRESETS = {
    "strict": {
        "request_delay": 0.2,
        "max_pages": 25,
        "max_depth": 1,
        "allow_active_validation": False,
        "script_fetch_limit": 4,
        "source_map_fetch_limit": 2,
        "validation_case_limit": 40,
    },
    "standard": {
        "request_delay": 0.1,
        "max_pages": 60,
        "max_depth": 2,
        "allow_active_validation": False,
        "script_fetch_limit": 6,
        "source_map_fetch_limit": 4,
        "validation_case_limit": 100,
    },
    "deep": {
        "request_delay": 0.05,
        "max_pages": 120,
        "max_depth": 3,
        "allow_active_validation": True,
        "script_fetch_limit": 10,
        "source_map_fetch_limit": 6,
        "validation_case_limit": 180,
    },
}


def build_profile(
    name: str = "standard",
    *,
    allowed_hosts: Optional[list[str]] = None,
    request_headers: Optional[Dict[str, str]] = None,
    cookies: Optional[Dict[str, str]] = None,
    user_agent: Optional[str] = None,
    request_delay: Optional[float] = None,
    timeout: Optional[int] = None,
    max_pages: Optional[int] = None,
    max_depth: Optional[int] = None,
    allow_active_validation: Optional[bool] = None,
) -> AssessmentProfile:
    preset = PROFILE_PRESETS.get(name.lower())
    if preset is None:
        raise ValueError(f"Unknown profile: {name}")

    return AssessmentProfile(
        name=name.lower(),
        allowed_hosts=list(allowed_hosts or []),
        request_headers=dict(request_headers or {}),
        cookies=dict(cookies or {}),
        user_agent=user_agent,
        request_delay=preset["request_delay"] if request_delay is None else max(request_delay, 0.0),
        timeout=preset["timeout"] if "timeout" in preset else (10 if timeout is None else max(timeout, 1)),
        max_pages=preset["max_pages"] if max_pages is None else max(max_pages, 1),
        max_depth=preset["max_depth"] if max_depth is None else max(max_depth, 0),
        allow_active_validation=(
            preset["allow_active_validation"] if allow_active_validation is None else bool(allow_active_validation)
        ),
        script_fetch_limit=preset["script_fetch_limit"],
        source_map_fetch_limit=preset["source_map_fetch_limit"],
        validation_case_limit=preset["validation_case_limit"],
    )


def profile_to_scan_options(profile: AssessmentProfile):
    from .service import ScanOptions

    return ScanOptions(
        report_format="json",
        timeout=profile.timeout,
        depth=profile.max_depth,
        active_scan=False,
        request_headers=profile.request_headers,
        cookies=profile.cookies,
        user_agent=profile.user_agent,
        request_delay=profile.request_delay,
        max_pages=profile.max_pages,
        allowed_hosts=profile.allowed_hosts,
    )
