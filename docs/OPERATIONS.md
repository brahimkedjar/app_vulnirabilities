# Operations And Authorization

## Deployment model

VulnScan Pro separates the scanner runtime from its public product site:

- Run source and dependency scans in developer workstations or CI runners.
- Run web and external-tool scans from an isolated assessment worker with explicit network scope.
- Run the browser dashboard on localhost or behind enterprise authentication and network controls.
- Deploy only the static product and documentation site to Vercel.

## Scope controls

Use `vulnscan-defensive init-scope` to create a scope document. Review target hosts, permitted tools, expiration, request limits, and authorization evidence before signing it. The defensive pipeline refuses operations that are absent from the scope.

Never place bearer tokens or session cookies in committed scope files. Supply runtime secrets using environment variables, a secret manager, or temporary CLI input on a trusted machine.

## Scan profiles

Start with passive checks, a depth of one or two, a page cap of 50 to 100, a 10 to 20 second per-request timeout, and a small request delay. Increase coverage only after observing target stability and obtaining approval for the added load.

An infinite request timeout or unlimited page crawl is not operationally safe. A dead endpoint can hold a worker forever, and crawler traps can create unbounded jobs. The dashboard therefore treats out-of-range values as an explicit unlimited mode only for local controlled testing; production jobs should always use finite bounds.

## External tools

The enterprise image includes lightweight CLI tools such as Nmap, Nuclei, Nikto, WhatWeb, and SSLyze. ZAP and OpenVAS should run as dedicated services; their reports are imported and normalized by VulnScan Pro. Tool availability varies by image and operating system. Check it with:

```bash
vulnscan-defensive tools
```

OpenVAS/Greenbone results are imported and normalized rather than launched automatically. This keeps credential and scheduler management inside the Greenbone deployment.

## Production hardening

- Bind the dashboard to `127.0.0.1` unless it is behind an authenticated reverse proxy.
- Use a dedicated non-root worker and a read-only root filesystem where practical.
- Mount report and scope directories separately and apply retention policies.
- Redact authorization headers, cookies, and secrets before sharing reports.
- Keep Nuclei templates and system packages patched.
- Send SARIF to private repository security dashboards, not public build artifacts.
- Monitor duration, request count, error rate, and target health during active validation.

## Incident handling

Stop the scan if the target degrades, scope changes, credentials appear in output, or a finding suggests immediate compromise. Preserve logs, notify the system owner, rotate exposed credentials, and follow the organization's incident-response process.
