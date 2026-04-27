# VulnScan Pro

Multi-language vulnerability scanner for source trees and web targets.

## What it does

- Static source analysis across multiple languages using regex rules, Python AST analysis, taint tracking, and secret detection
- Dependency manifest auditing through OSV for common ecosystems
- Web scanning for headers, cookies, information disclosure, forms, and common injection issues
- Exact file and line reporting, plus fix guidance and references
- Report export in `text`, `json`, `sarif`, or `html`

## Installation

Requires **Python 3.10+**. Core functionality uses only the standard library — no mandatory dependencies.

For enhanced HTTP session handling during web scans, install the optional dependency:

```powershell
pip install requests>=2.28.0
```

## CLI entry points

| Script | Purpose |
|---|---|
| `vulnscan.py` | Primary CLI scanner — file, directory, or URL targets |
| `main.py` | Alternative CLI with AI anomaly detection (`--ai-detect` flag) |
| `vulnscan_web.py` | Browser-based UI server (runs at `http://127.0.0.1:8765/`) |

## Quick start

Launch the browser interface:

```powershell
python vulnscan_web.py
```

If you do not want it to open the browser automatically:

```powershell
python vulnscan_web.py --no-browser
```

Validate the web scanner against the built-in local vulnerable lab:

```powershell
python -m lab.validate_web_scanner
```

Write the validation report to HTML:

```powershell
python -m lab.validate_web_scanner --format html --output lab-report.html
```

Scan a directory:

```powershell
python vulnscan.py C:\path\to\project
```

Scan a single file:

```powershell
python vulnscan.py C:\path\to\app.py --format json
```

Scan a website:

```powershell
python vulnscan.py https://example.com --depth 2
```

Scan an authenticated staging target with scoped hosts and custom headers:

```powershell
python vulnscan.py https://staging.example.com `
  --depth 3 `
  --allow-host api.staging.example.com `
  --header "Authorization: Bearer <token>" `
  --cookie "session=<value>" `
  --user-agent "VulnScan-Pro/Authorized-Staging" `
  --delay 0.2 `
  --max-pages 120
```

Write an HTML report:

```powershell
python vulnscan.py C:\path\to\project --format html --output report.html
```

Fail CI on high severity findings:

```powershell
python vulnscan.py C:\path\to\project --fail-on HIGH --format sarif --output results.sarif
```

## Notes

- Dependency auditing is best when manifests contain pinned versions.
- Active web scanning sends test payloads. Use it only on systems you own or are authorized to assess.
- Authenticated web scans can be configured from both the CLI and the browser UI with custom headers, cookies, user-agent overrides, request pacing, page caps, and explicit allowed-host scope.
- `requests` is optional. The scanner falls back to the standard library if it is not installed.
- The browser interface runs locally at `http://127.0.0.1:8765/` by default.
