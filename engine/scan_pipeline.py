"""
Defensive scan pipeline — orchestrates passive recon tools in phases.

Phase layout
------------
  1  Port scan        nmap safe scripts                     0 →  15 %
  2  DNS enum         amass + dnsrecon + sublist3r (parallel) 15 → 45 %
  3  Web fingerprint  whatweb + httpx           (parallel)  45 → 65 %
  4  Content          gobuster + nuclei         (sequential) 65 → 85 %
  5  TLS              ssl_check                             85 → 100 %

Each phase is gated by the scope document — if the required test ID is not
in the target's permitted_tests list the phase is skipped silently.

Progress events
---------------
Each call to ``progress_cb`` receives a dict::

    {
      "type":    "progress" | "finding" | "phase_start" | "phase_done" | "complete" | "error",
      "phase":   str,
      "tool":    str,
      "percent": int (0-100),
      "message": str,
      "finding": dict | None,   # only for type=="finding"
    }

Return value from ``run()``
----------------------------
A dict with keys:
  target, engagement, authorized_by, started_at, completed_at,
  findings (list), finding_counts (dict), total_findings (int),
  validation_tests (dict | None)
"""

from __future__ import annotations

import logging
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from .scope_validator import ScopeDocument, ScopeViolation
from .kali_wrapper import (
    run_nmap, run_whatweb, run_gobuster, run_nuclei, run_ssl_check,
    run_amass, run_dnsrecon, run_sublist3r, run_httpx,
    generate_validation_tests,
)
from .enterprise_tools import run_nikto_baseline, run_zap_baseline

logger = logging.getLogger(__name__)

ProgressCallback = Callable[[Dict[str, Any]], None]


def _noop(_: Dict) -> None:
    pass


class ScanPipeline:
    """
    Orchestrate a full passive recon run and return unified findings.

    Example::

        pipeline = ScanPipeline(
            target="https://example.com",
            scope=scope_doc,
            progress_cb=lambda e: print(e["percent"], e["message"]),
        )
        result = pipeline.run()
        findings = result["findings"]
    """

    def __init__(
        self,
        target: str,
        scope: ScopeDocument,
        *,
        progress_cb: ProgressCallback = _noop,
        tool_timeout: int = 120,
        parallel_workers: int = 3,
    ) -> None:
        self.target           = target
        self.scope            = scope
        self.progress_cb      = progress_cb
        self.tool_timeout     = tool_timeout
        self.parallel_workers = parallel_workers

        self._findings: List[Dict] = []
        self._lock = threading.Lock()

    # ── Public API ────────────────────────────────────────────────────────────

    def run(self) -> Dict:
        """Execute all phases.  Returns result dict."""
        started_at = datetime.now(timezone.utc).isoformat()

        try:
            self._phase1_port_scan()
            self._phase2_dns(parallel=True)
            self._phase3_web(parallel=True)
            self._phase4_content()
            self._phase5_enterprise_web()
            self._phase6_tls()
        except Exception as exc:
            self._emit("error", "pipeline", f"Pipeline error: {exc}", 95)
            logger.exception("Pipeline error for %s", self.target)

        validation_tests = self._generate_tests()
        completed_at = datetime.now(timezone.utc).isoformat()
        self._emit("complete", "pipeline", "Scan complete.", 100)

        counts: Dict[str, int] = {}
        for f in self._findings:
            sev = f.get("severity", "INFO").upper()
            counts[sev] = counts.get(sev, 0) + 1

        return {
            "target":           self.target,
            "engagement":       self.scope.engagement_name,
            "authorized_by":    self.scope.authorized_by,
            "started_at":       started_at,
            "completed_at":     completed_at,
            "findings":         list(self._findings),
            "finding_counts":   counts,
            "total_findings":   len(self._findings),
            "validation_tests": validation_tests,
        }

    # ── Phases ────────────────────────────────────────────────────────────────

    def _phase1_port_scan(self) -> None:
        self._emit("phase_start", "nmap", "Phase 1: Port scan (nmap safe scripts)", 0)
        self._safe_run("nmap", run_nmap, self.target, self.scope, timeout=self.tool_timeout)
        self._emit("phase_done", "nmap", "Port scan complete.", 15)

    def _phase2_dns(self, parallel: bool = True) -> None:
        self._emit("phase_start", "dns", "Phase 2: DNS enumeration", 15)
        tasks = [
            ("amass",     lambda: self._safe_run("amass",     run_amass,     self.target, self.scope, timeout=self.tool_timeout)),
            ("dnsrecon",  lambda: self._safe_run("dnsrecon",  run_dnsrecon,  self.target, self.scope, timeout=60)),
            ("sublist3r", lambda: self._safe_run("sublist3r", run_sublist3r, self.target, self.scope, timeout=90)),
        ]
        self._run_tasks(tasks, start_pct=15, end_pct=45, parallel=parallel)
        self._emit("phase_done", "dns", "DNS enumeration complete.", 45)

    def _phase3_web(self, parallel: bool = True) -> None:
        self._emit("phase_start", "web-fp", "Phase 3: Web fingerprint", 45)
        tasks = [
            ("whatweb", lambda: self._safe_run("whatweb", run_whatweb, self.target, self.scope, timeout=30)),
            ("httpx",   self._run_httpx),
        ]
        self._run_tasks(tasks, start_pct=45, end_pct=65, parallel=parallel)
        self._emit("phase_done", "web-fp", "Web fingerprint complete.", 65)

    def _phase4_content(self) -> None:
        self._emit("phase_start", "content", "Phase 4: Content discovery", 65)
        self._safe_run("gobuster", run_gobuster, self.target, self.scope, timeout=self.tool_timeout)
        self._emit("progress", "gobuster", "gobuster complete.", 72)
        self._safe_run("nuclei", run_nuclei, self.target, self.scope, timeout=self.tool_timeout)
        self._emit("phase_done", "content", "Content discovery complete.", 80)

    def _phase5_enterprise_web(self) -> None:
        self._emit("phase_start", "enterprise-web", "Phase 5: ZAP and Nikto defensive baselines", 80)
        tasks = [
            ("zap", lambda: self._safe_run(
                "zap", run_zap_baseline, self.target, self.scope, timeout=max(self.tool_timeout, 180)
            )),
            ("nikto", lambda: self._safe_run(
                "nikto", run_nikto_baseline, self.target, self.scope, timeout=max(self.tool_timeout, 180)
            )),
        ]
        self._run_tasks(tasks, start_pct=80, end_pct=92, parallel=True)
        self._emit("phase_done", "enterprise-web", "Enterprise web baselines complete.", 92)

    def _phase6_tls(self) -> None:
        self._emit("phase_start", "ssl", "Phase 6: TLS/SSL check", 92)
        self._safe_run("ssl_check", run_ssl_check, self.target, self.scope, timeout=60)
        self._emit("phase_done", "ssl", "TLS check complete.", 100)

    # ── Tool runners ──────────────────────────────────────────────────────────

    def _run_httpx(self) -> None:
        try:
            findings = run_httpx([self.target], self.scope, timeout=30)
            self._add_findings(findings, "httpx")
        except ScopeViolation as e:
            self._emit("progress", "httpx", f"Skipped: {e}", 0)
        except Exception as exc:
            self._emit("progress", "httpx", f"httpx error: {exc}", 0)

    def _safe_run(self, tool: str, fn, *args, **kwargs) -> None:
        try:
            findings = fn(*args, **kwargs)
            self._add_findings(findings, tool)
        except ScopeViolation as e:
            self._emit("progress", tool, f"Skipped: {e}", 0)
        except Exception as exc:
            self._emit("progress", tool, f"{tool} error: {exc}", 0)
            logger.warning("%s error for %s: %s", tool, self.target, exc)

    # ── Parallel execution ────────────────────────────────────────────────────

    def _run_tasks(self, tasks: list, start_pct: int, end_pct: int,
                   parallel: bool = True) -> None:
        step = max(1, (end_pct - start_pct) // max(len(tasks), 1))
        if parallel:
            with ThreadPoolExecutor(max_workers=self.parallel_workers) as pool:
                future_map = {pool.submit(fn): name for name, fn in tasks}
                pct = start_pct
                for future in as_completed(future_map):
                    name = future_map[future]
                    pct  = min(pct + step, end_pct)
                    try:
                        future.result()
                        self._emit("progress", name, f"{name} complete.", pct)
                    except Exception as exc:
                        self._emit("progress", name, f"{name} error: {exc}", pct)
        else:
            pct = start_pct
            for name, fn in tasks:
                fn()
                pct = min(pct + step, end_pct)
                self._emit("progress", name, f"{name} complete.", pct)

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _generate_tests(self) -> Optional[Dict]:
        try:
            return generate_validation_tests(self.target, self.scope)
        except Exception:
            return None

    def _add_findings(self, findings: List[Dict], tool: str) -> None:
        with self._lock:
            self._findings.extend(findings)
        for f in findings:
            self._emit("finding", tool, f.get("name", ""), 0, finding=f)

    def _emit(self, event_type: str, tool: str, message: str, percent: int,
              finding: Optional[Dict] = None) -> None:
        event: Dict[str, Any] = {
            "type":    event_type,
            "tool":    tool,
            "message": message,
            "percent": percent,
        }
        if finding is not None:
            event["finding"] = finding
        try:
            self.progress_cb(event)
        except Exception:
            pass
