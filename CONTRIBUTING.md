# Contributing

## Development setup

```bash
python -m venv .venv
python -m pip install -e ".[http,dev]"
python -m unittest discover -s tests -v
```

## Pull requests

- Keep changes focused and add regression tests.
- Use local validation fixtures rather than third-party targets.
- Preserve the authorization and scope controls around external tools.
- Run the full unit test suite and package build before opening a pull request.
- Do not submit real secrets, customer reports, weaponized persistence, credential attacks, or stealth/evasion behavior.

## Detection rules

Each new rule should include a stable ID, severity, category, CWE/OWASP context where available, a remediation, and positive and negative fixtures.

