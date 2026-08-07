# Publication And Deployment Guide

## Release checklist

```bash
python -m unittest discover -s tests -v
python -m build
python -m twine check dist/*
npm test --prefix packages/js-client
npm pack --dry-run --prefix packages/js-client
docker build -t vulnscan-pro:2.0.0 .
```

Update `CHANGELOG.md`, keep the version synchronized in `pyproject.toml`, `engine/service.py`, and `packages/js-client/package.json`, then create a signed or annotated `v2.0.0` tag.

## GitHub

Push the release branch, merge after CI and CodeQL pass, then publish a GitHub Release from the version tag. The release workflow attaches Python distributions. The container workflow publishes core and enterprise images to GHCR.

## PyPI

The `publish-pypi.yml` workflow uses PyPI Trusted Publishing and does not store a long-lived API token. In PyPI, create a pending publisher with:

- PyPI project: `vulnscan-pro`
- GitHub owner: `brahimkedjar`
- Repository: `app_vulnirabilities`
- Workflow: `publish-pypi.yml`
- Environment: `pypi`

After that one-time account setting, set the repository variable `PYPI_PUBLISH_ENABLED` to `true`, then rerun the release workflow. The workflow builds, verifies, and uploads the distribution. Until then, users can install the wheel attached to each GitHub Release.

## npm

The JavaScript API client is under `packages/js-client` and publishes as `@brahimkedjar/vulnscan-client`:

```bash
cd packages/js-client
npm test
npm publish --access public
```

Use npm provenance from CI for subsequent releases when possible.

## Containers

Published image tags:

```text
ghcr.io/brahimkedjar/app_vulnirabilities:2.0.0
ghcr.io/brahimkedjar/app_vulnirabilities:latest
ghcr.io/brahimkedjar/app_vulnirabilities:2.0.0-enterprise
ghcr.io/brahimkedjar/app_vulnirabilities:enterprise
```

Use the core image for the dashboard and built-in engine. Use the enterprise image only in a controlled worker network when external security tools are required.

## Vercel

The `site` directory is a static public landing page. It intentionally does not execute scans or accept target credentials.

```bash
cd site
vercel link
vercel deploy --prod
```

The actual scanner remains local, in CI, or inside an authenticated enterprise worker.

## Version support

Patch releases are backward compatible. Minor releases may add findings and report fields. Major releases may change CLI behavior or schemas. Pin versions in CI and container deployments.

