# VulnScan Pro

[![CI](https://github.com/brahimkedjar/app_vulnirabilities/actions/workflows/ci.yml/badge.svg)](https://github.com/brahimkedjar/app_vulnirabilities/actions/workflows/ci.yml)
[![CodeQL](https://github.com/brahimkedjar/app_vulnirabilities/actions/workflows/codeql.yml/badge.svg)](https://github.com/brahimkedjar/app_vulnirabilities/actions/workflows/codeql.yml)
[![GitHub Release](https://img.shields.io/github/v/release/brahimkedjar/app_vulnirabilities)](https://github.com/brahimkedjar/app_vulnirabilities/releases/latest)
[![npm](https://img.shields.io/npm/v/@brahimkedjar/vulnscan-client)](https://www.npmjs.com/package/@brahimkedjar/vulnscan-client)
[![License](https://img.shields.io/badge/license-Apache--2.0-0f766e)](LICENSE)

VulnScan Pro is a defensive application-security assessment toolkit for source code, dependencies, infrastructure configuration, HAR traffic, APIs, and authorized web targets. It combines a 650-rule catalog with semantic analysis, taint tracking, endpoint discovery, scoped external-tool orchestration, and CI-ready reporting.

Website: [vulnscan-pro-nine.vercel.app](https://vulnscan-pro-nine.vercel.app)

> Use active and external-tool scans only on systems you own or are explicitly authorized to assess. Prefer the included local validation lab when developing detections.

## Capabilities

- Static and semantic analysis for Python, JavaScript, TypeScript, React, NestJS, Java, PHP, Ruby, Go, C#, C/C++, Kotlin, Swift, and configuration formats.
- Taint-flow, secret, dependency, IaC, HAR, OpenAPI, JavaScript route, and API-surface analysis.
- Authenticated and scope-bounded web crawling with configurable pacing, page limits, and passive or active profiles.
- Defensive integrations for Nmap, Nuclei, ZAP Baseline, Nikto, WhatWeb, SSLyze, and normalized OpenVAS/Greenbone imports.
- Text, JSON, HTML, SARIF, Burp validation, and assessment-bundle reports.
- Browser dashboard, Python CLI, npm API client, Docker images, and a GitHub Action.

## Install

Python 3.10 or newer is required.

```bash
python -m pip install "vulnscan-pro[http] @ https://github.com/brahimkedjar/app_vulnirabilities/releases/download/v2.0.0/vulnscan_pro-2.0.0-py3-none-any.whl"
vulnscan --version
```

Install the development version:

```bash
git clone https://github.com/brahimkedjar/app_vulnirabilities.git
cd app_vulnirabilities
python -m pip install -e ".[http,dev]"
```

## Quick Start

Scan a source tree and generate SARIF for CI:

```bash
vulnscan ./src --format sarif --output vulnscan.sarif --fail-on HIGH
```

Launch the local dashboard:

```bash
vulnscan-web
```

Scan an authorized staging site conservatively:

```bash
vulnscan https://staging.example.com \
  --depth 2 \
  --max-pages 100 \
  --timeout 15 \
  --delay 0.2 \
  --allow-host api.staging.example.com \
  --header "Authorization: Bearer <token>" \
  --format html \
  --output report.html
```

Run the scope-gated external-tool pipeline:

```bash
vulnscan-defensive init-scope scope.json --host staging.example.com
# Review and sign the scope file before running:
vulnscan-defensive scan https://staging.example.com --scope scope.json --report-dir reports
```

Validate against the included local lab:

```bash
python -m lab.validate_web_scanner
```

## Docker

Run the non-root core image:

```bash
docker build -t vulnscan-pro:2.0.0 .
docker run --rm -p 8765:8765 -v "${PWD}/reports:/reports" vulnscan-pro:2.0.0
```

Run the optional tool-rich image in an isolated assessment environment:

```bash
docker build -f Dockerfile.enterprise -t vulnscan-pro:enterprise .
docker compose --profile enterprise up vulnscan-enterprise
```

The enterprise profile adds only the network capabilities needed by Nmap. Do not expose the dashboard directly to the public internet.

## JavaScript Client

```bash
npm install @brahimkedjar/vulnscan-client
```

```js
import { VulnScanClient } from '@brahimkedjar/vulnscan-client';

const client = new VulnScanClient({ baseUrl: 'http://127.0.0.1:8765' });
const job = await client.startScan('./src', { active_scan: false });
const result = await client.waitForJob(job.job_id);
console.log(result.result.summary);
```

## GitHub Actions

```yaml
- uses: brahimkedjar/app_vulnirabilities@v2
  with:
    target: .
    fail-on: HIGH
    output: vulnscan.sarif

- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: vulnscan.sarif
```

## Reports And Accuracy

Findings are evidence for review, not proof that exploitation is possible. Validate high-impact findings in an isolated environment, tune exclusions for generated/vendor code, and preserve request pacing. No scanner can guarantee zero false negatives or complete vulnerability coverage.

## Documentation

- [Publication and deployment guide](docs/PUBLISHING.md)
- [Operations and authorization guide](docs/OPERATIONS.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
