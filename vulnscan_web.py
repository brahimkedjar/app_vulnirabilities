#!/usr/bin/env python3
"""
VulnScan Pro — Browser UI server (v2).

Endpoints
---------
  GET  /                                  Browser UI (index.html)
  GET  /assets/*                          Static assets
  GET  /api/health                        {"status":"ok","scanner":"VulnScan Pro","version":"2.0.0"}
  GET  /api/tools                         Tool availability dict
  POST /api/scope/validate                Validate a scope JSON → {valid, summary, error}
  POST /api/scan                          Launch scan → {job_id, status}
  GET  /api/scan/stream/<job_id>          SSE stream of pipeline progress events
  GET  /api/jobs/<job_id>                 Job state + result
  GET  /api/jobs/<job_id>/report?format=  Rendered report (html/json/sarif/text)
  GET  /api/reports                       List of saved reports in REPORTS_DIR
  GET  /reports/<path>                    Serve a saved report file

Usage
-----
  python vulnscan_web.py                      # http://127.0.0.1:8765
  python vulnscan_web.py --host 0.0.0.0 --port 9000
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import os
import queue
import socketserver
import threading
import uuid
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

# ── Constants ─────────────────────────────────────────────────────────────────

UI_DIR = Path(__file__).parent / "ui"

WEB_UI_MAX_DEPTH         = 5
WEB_UI_MAX_TIMEOUT       = 30
WEB_UI_MAX_REQUEST_DELAY = 5.0
WEB_UI_MAX_PAGES         = 100
MAX_JSON_BODY_BYTES      = 1_048_576

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765

# ── Engine import ─────────────────────────────────────────────────────────────

import sys
sys.path.insert(0, str(Path(__file__).parent))

from engine.service import SCANNER_VERSION, ScanOptions, ScanResult, run_scan

try:
    from config import MAX_SCAN_WORKERS, REPORTS_DIR
except ImportError:
    MAX_SCAN_WORKERS = 4
    REPORTS_DIR = Path("./reports")


# ── Threading HTTP server ─────────────────────────────────────────────────────

class ThreadingHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
    """Handle each request in a daemon thread so SSE doesn't block the server."""
    daemon_threads    = True
    allow_reuse_address = True


# ── Scan options builder ──────────────────────────────────────────────────────

def _build_scan_options(raw: Dict[str, Any]) -> ScanOptions:
    """
    Build ScanOptions from a raw dict.

    Clamping rules:
    * depth, request_delay : capped at MAX; negatives → 0
    * timeout              : values > MAX → 0 (infinite); negatives → 0
    * max_pages            : values > MAX → 0 (infinite); negatives → 1 (minimum)
    """
    def _int(key: str, default: int) -> int:
        try:
            return int(raw.get(key, default))
        except (TypeError, ValueError):
            return default

    def _float(key: str, default: float) -> float:
        try:
            return float(raw.get(key, default))
        except (TypeError, ValueError):
            return default

    depth         = max(0, min(_int("depth",         2), WEB_UI_MAX_DEPTH))
    timeout_raw   = _int("timeout",  10)
    timeout       = 0 if timeout_raw > WEB_UI_MAX_TIMEOUT else max(0, timeout_raw)
    req_delay     = max(0.0, min(_float("request_delay", 0.0), WEB_UI_MAX_REQUEST_DELAY))
    max_pages_raw = _int("max_pages", 50)
    max_pages     = 0 if max_pages_raw > WEB_UI_MAX_PAGES else max(1, max_pages_raw)

    return ScanOptions(
        enable_taint        = bool(raw.get("enable_taint",       True)),
        enable_secrets      = bool(raw.get("enable_secrets",     True)),
        enable_dependencies = bool(raw.get("enable_dependencies",True)),
        active_scan         = bool(raw.get("active_scan",        True)),
        depth               = depth,
        timeout             = timeout,
        request_delay       = req_delay,
        max_pages           = max_pages,
        min_severity        = raw.get("min_severity") or None,
        language            = raw.get("language") or None,
        exclude             = raw.get("exclude") or [],
        request_headers     = dict(raw.get("request_headers") or {}),
        cookies             = dict(raw.get("cookies") or {}),
        user_agent          = raw.get("user_agent") or None,
        allowed_hosts       = list(raw.get("allowed_hosts") or []),
    )


# ── Application state ─────────────────────────────────────────────────────────

class AppState:
    """Thread-safe job registry with SSE event queues."""

    def __init__(self) -> None:
        self._lock     = threading.Lock()
        self._jobs:   Dict[str, Dict] = {}
        self._queues: Dict[str, List[queue.Queue]] = {}
        self._executor = ThreadPoolExecutor(
            max_workers=max(1, MAX_SCAN_WORKERS),
            thread_name_prefix="scan",
        )

    # ── Job management ────────────────────────────────────────────────────────

    def submit(self, job_id: str, target: str, options: ScanOptions) -> None:
        with self._lock:
            self._jobs[job_id] = {
                "job_id":       job_id,
                "target":       target,
                "status":       "queued",
                "started_at":   datetime.now(timezone.utc).isoformat(),
                "completed_at": None,
                "result":       None,
                "error":        None,
                "events":       [],
            }
            self._queues[job_id] = []
        self._executor.submit(self._run, job_id, target, options)

    def get(self, job_id: str) -> Optional[Dict]:
        with self._lock:
            return self._jobs.get(job_id)

    # ── SSE subscription ──────────────────────────────────────────────────────

    def subscribe(self, job_id: str) -> Optional[queue.Queue]:
        """Return a new queue fed with events for *job_id*, or None if unknown."""
        with self._lock:
            if job_id not in self._jobs:
                return None
            q: queue.Queue = queue.Queue()
            self._queues.setdefault(job_id, []).append(q)
            # Replay already-recorded events so late subscribers catch up
            for evt in self._jobs[job_id].get("events", []):
                q.put(evt)
            # If the job is already done, send a terminal event
            if self._jobs[job_id]["status"] in ("completed", "failed"):
                q.put({"type": "done"})
            return q

    def unsubscribe(self, job_id: str, q: queue.Queue) -> None:
        with self._lock:
            qs = self._queues.get(job_id, [])
            if q in qs:
                qs.remove(q)

    def _emit(self, job_id: str, event: Dict) -> None:
        with self._lock:
            if job_id in self._jobs:
                self._jobs[job_id].setdefault("events", []).append(event)
            for q in self._queues.get(job_id, []):
                q.put(event)

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False)

    # ── Scan runner ───────────────────────────────────────────────────────────

    def _run(self, job_id: str, target: str, options: ScanOptions) -> None:
        self._set_status(job_id, "running")
        self._emit(job_id, {"type": "status", "status": "running", "message": "Scan started."})
        try:
            result: ScanResult = run_scan(target, options)
            payload = result.to_payload()
            with self._lock:
                self._jobs[job_id]["status"]       = "completed"
                self._jobs[job_id]["completed_at"] = datetime.now(timezone.utc).isoformat()
                self._jobs[job_id]["result"]        = payload
            self._emit(job_id, {
                "type":    "complete",
                "percent": 100,
                "message": "Scan completed.",
                "summary": payload.get("summary", {}),
            })
        except Exception as exc:
            with self._lock:
                self._jobs[job_id]["status"]       = "failed"
                self._jobs[job_id]["completed_at"] = datetime.now(timezone.utc).isoformat()
                self._jobs[job_id]["error"]         = str(exc)
            self._emit(job_id, {"type": "error", "message": str(exc)})
        finally:
            self._emit(job_id, {"type": "done"})

    def _set_status(self, job_id: str, status: str) -> None:
        with self._lock:
            if job_id in self._jobs:
                self._jobs[job_id]["status"] = status


# ── Request handler ───────────────────────────────────────────────────────────

class VulnScanHandler(BaseHTTPRequestHandler):
    """HTTP handler for static files, REST API, and SSE streaming."""

    app_state: AppState  # injected via create_server

    def log_message(self, fmt: str, *args: Any) -> None:
        pass  # suppress default request log

    # ── Routing ───────────────────────────────────────────────────────────────

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path   = parsed.path

        if path == "/api/health":
            return self._json({"status": "ok", "scanner": "VulnScan Pro", "version": SCANNER_VERSION})
        if path == "/api/tools":
            return self._handle_tools()
        if path == "/api/reports":
            return self._handle_list_reports()
        if path.startswith("/reports/"):
            return self._handle_serve_report(path)
        if path.startswith("/api/scan/stream/"):
            return self._handle_sse(path.split("/api/scan/stream/", 1)[1])
        if path.startswith("/api/jobs/"):
            return self._handle_job_get(path, parsed.query)
        if path in ("/", ""):
            return self._serve_file(UI_DIR / "index.html")
        return self._serve_file(UI_DIR / path.lstrip("/"))

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/scan":
            return self._handle_scan_post()
        if parsed.path == "/api/scope/validate":
            return self._handle_scope_validate()
        self.send_error(HTTPStatus.NOT_FOUND)

    def do_OPTIONS(self) -> None:
        self.send_response(HTTPStatus.NO_CONTENT)
        self._cors_headers()
        self.end_headers()

    # ── Static file serving ───────────────────────────────────────────────────

    def _serve_file(self, path: Path) -> None:
        try:
            resolved = path.resolve()
            if not resolved.is_relative_to(UI_DIR.resolve()):
                self.send_error(HTTPStatus.FORBIDDEN, "Forbidden")
                return
        except (OSError, ValueError):
            self.send_error(HTTPStatus.FORBIDDEN, "Forbidden")
            return
        if not path.exists() or not path.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        data = path.read_bytes()
        mime, _ = mimetypes.guess_type(str(path))
        mime = mime or "application/octet-stream"
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type",   mime)
        self.send_header("Content-Length", str(len(data)))
        self._cors_headers()
        self.end_headers()
        self.wfile.write(data)

    # ── SSE streaming ─────────────────────────────────────────────────────────

    def _handle_sse(self, job_id: str) -> None:
        q = self.app_state.subscribe(job_id)
        if q is None:
            self.send_error(HTTPStatus.NOT_FOUND, "Job not found")
            return

        # Force-close after stream ends so clients receive EOF cleanly
        self.close_connection = True

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type",  "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection",    "close")
        self._cors_headers()
        self.end_headers()

        try:
            while True:
                try:
                    event = q.get(timeout=25)
                    data  = json.dumps(event, default=str)
                    self.wfile.write(f"data: {data}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    if event.get("type") == "done":
                        break
                except queue.Empty:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.app_state.unsubscribe(job_id, q)

    # ── API handlers ──────────────────────────────────────────────────────────

    def _handle_tools(self) -> None:
        try:
            from engine.kali_wrapper import tool_status
            self._json(tool_status())
        except Exception as exc:
            self._json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def _handle_scope_validate(self) -> None:
        body = self._read_json_body()
        if body is None:
            return
        scope_data = body.get("scope")
        if not scope_data:
            return self._json({"error": "scope field required"}, HTTPStatus.BAD_REQUEST)
        try:
            from engine.scope_validator import ScopeDocument
            doc = ScopeDocument(scope_data)
            self._json({"valid": True, "summary": doc.summary()})
        except Exception as exc:
            self._json({"valid": False, "error": str(exc)})

    def _handle_scan_post(self) -> None:
        body = self._read_json_body()
        if body is None:
            return
        target      = (body.get("target") or "").strip()
        options_raw = body.get("options") or {}
        if not target:
            return self._json({"error": "target is required"}, HTTPStatus.BAD_REQUEST)
        try:
            options = _build_scan_options(options_raw)
        except (ValueError, TypeError) as exc:
            return self._json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        job_id = str(uuid.uuid4())
        self.app_state.submit(job_id, target, options)
        self._json({"job_id": job_id, "status": "queued"}, HTTPStatus.ACCEPTED)

    def _handle_job_get(self, path: str, query: str) -> None:
        parts = [p for p in path.split("/") if p]
        if len(parts) < 3:
            return self.send_error(HTTPStatus.NOT_FOUND)
        job_id = parts[2]
        job    = self.app_state.get(job_id)
        if job is None:
            return self._json({"error": "job not found"}, HTTPStatus.NOT_FOUND)
        if len(parts) >= 4 and parts[3] == "report":
            return self._handle_report(job, query)
        self._json(job)

    def _handle_report(self, job: Dict, query: str) -> None:
        if job["status"] != "completed" or job["result"] is None:
            return self._json({"error": "scan not completed"}, HTTPStatus.CONFLICT)
        qs  = parse_qs(query)
        fmt = (qs.get("format", ["html"])[0]).lower()
        result = job["result"]
        try:
            from engine.reporter import render_report
            rendered = render_report(
                result["findings"], fmt, result["target"],
                scanner_version=result.get("scanner_version", ""),
            )
        except Exception as exc:
            return self._json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        ctype = {
            "json": "application/json",
            "html": "text/html; charset=utf-8",
        }.get(fmt, "text/plain; charset=utf-8")
        data = rendered.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type",   ctype)
        self.send_header("Content-Length", str(len(data)))
        self._cors_headers()
        self.end_headers()
        self.wfile.write(data)

    def _handle_list_reports(self) -> None:
        reports_dir = Path(REPORTS_DIR)
        entries: List[Dict] = []
        if reports_dir.exists():
            for f in sorted(reports_dir.rglob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:50]:
                rel = f.relative_to(reports_dir)
                entries.append({
                    "path":     str(rel).replace("\\", "/"),
                    "name":     f.stem,
                    "size":     f.stat().st_size,
                    "modified": datetime.fromtimestamp(f.stat().st_mtime, timezone.utc).isoformat(),
                })
        self._json({"reports": entries, "reports_dir": str(reports_dir)})

    def _handle_serve_report(self, path: str) -> None:
        rel = path.removeprefix("/reports/")
        target = (Path(REPORTS_DIR) / rel).resolve()
        try:
            if not target.is_relative_to(Path(REPORTS_DIR).resolve()):
                self.send_error(HTTPStatus.FORBIDDEN, "Forbidden")
                return
        except (OSError, ValueError):
            self.send_error(HTTPStatus.FORBIDDEN)
            return
        if not target.exists() or not target.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        data = target.read_bytes()
        mime, _ = mimetypes.guess_type(str(target))
        mime = mime or "application/octet-stream"
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type",   mime)
        self.send_header("Content-Length", str(len(data)))
        self._cors_headers()
        self.end_headers()
        self.wfile.write(data)

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _read_json_body(self) -> Optional[Dict]:
        length_str = self.headers.get("Content-Length", "0")
        try:
            length = int(length_str)
        except ValueError:
            self.send_error(HTTPStatus.BAD_REQUEST, "Invalid Content-Length")
            return None
        if length < 0 or length > MAX_JSON_BODY_BYTES:
            self.send_error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "JSON body too large")
            return None
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8")) if raw else {}
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.send_error(HTTPStatus.BAD_REQUEST, "Invalid JSON body")
            return None

    def _json(self, payload: Any, status: HTTPStatus = HTTPStatus.OK) -> None:
        data = json.dumps(payload, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type",   "application/json")
        self.send_header("Content-Length", str(len(data)))
        self._cors_headers()
        self.end_headers()
        self.wfile.write(data)

    def _cors_headers(self) -> None:
        origin = self.headers.get("Origin")
        allowed = {
            item.strip()
            for item in os.environ.get("WEB_CORS_ORIGINS", "").split(",")
            if item.strip()
        }
        if origin and origin in allowed:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")


# ── Server factory ────────────────────────────────────────────────────────────

def create_server(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> ThreadingHTTPServer:
    """Create (but do not start) the VulnScan Pro web server."""
    state = AppState()

    class _Handler(VulnScanHandler):
        pass

    _Handler.app_state = state   # type: ignore[attr-defined]
    server = ThreadingHTTPServer((host, port), _Handler)
    server.app_state = state     # type: ignore[attr-defined]
    return server


# ── CLI entry point ───────────────────────────────────────────────────────────

def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vulnscan_web",
        description="VulnScan Pro browser UI server (v2)",
    )
    parser.add_argument("--host",        default=DEFAULT_HOST)
    parser.add_argument("--port",        type=int, default=DEFAULT_PORT)
    parser.add_argument("--no-browser",  action="store_true",
                        help="Do not open the browser automatically")
    args   = parser.parse_args(argv)

    server = create_server(args.host, args.port)
    host, port = server.server_address
    url = f"http://{host}:{port}"
    print(f"[+] VulnScan Pro v2 running at {url}")
    print(f"    Press Ctrl+C to stop.")

    if not args.no_browser:
        threading.Timer(0.5, webbrowser.open, args=[url]).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down...")
    finally:
        server.app_state.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    main()
