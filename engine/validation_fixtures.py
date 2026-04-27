"""
Local validation fixture generation for safe scanner verification.
"""

from __future__ import annotations

from pathlib import Path


FIXTURE_LIBRARY = {
    "INJ-001": {
        "README.md": (
            "# INJ-001 Validation Fixture\n\n"
            "This fixture intentionally builds a SQL query by concatenating untrusted input.\n"
            "Expected detections: INJ-001 and related taint findings.\n"
        ),
        "app.py": (
            "from flask import request\n\n"
            "def list_users(cursor):\n"
            "    user_id = request.args.get('id')\n"
            "    query = 'SELECT * FROM users WHERE id = ' + user_id\n"
            "    cursor.execute(query)\n"
        ),
    },
    "XSS-001": {
        "README.md": (
            "# XSS-001 Validation Fixture\n\n"
            "This fixture intentionally writes attacker-controlled HTML to a DOM sink.\n"
            "Expected detections: XSS-001, SEM-REACT-XSS-001, or related client-side findings.\n"
        ),
        "app.js": (
            "const userHtml = location.hash.slice(1);\n"
            "document.getElementById('out').innerHTML = userHtml;\n"
        ),
        "index.html": "<div id=\"out\"></div><script src=\"app.js\"></script>\n",
    },
    "PATH-001": {
        "README.md": (
            "# PATH-001 Validation Fixture\n\n"
            "This fixture intentionally joins an untrusted filename into a file path.\n"
            "Expected detections: PATH-001 and path traversal semantic warnings.\n"
        ),
        "download.py": (
            "from flask import request\n"
            "import os\n\n"
            "BASE = '/srv/data'\n\n"
            "def download():\n"
            "    name = request.args.get('file')\n"
            "    with open(os.path.join(BASE, name), 'r', encoding='utf-8') as handle:\n"
            "        return handle.read()\n"
        ),
    },
    "SURFACE-001": {
        "README.md": (
            "# Surface Discovery Fixture\n\n"
            "This fixture exposes an OpenAPI spec and frontend routes so the surface analyzer\n"
            "can validate endpoint and parameter discovery without touching a real target.\n"
        ),
        "openapi.json": (
            '{\n'
            '  "openapi": "3.0.0",\n'
            '  "servers": [{"url": "https://fixture.local"}],\n'
            '  "paths": {\n'
            '    "/admin/users": {"get": {"parameters": [{"name": "id"}]}},\n'
            '    "/api/private/report": {"post": {"parameters": [{"name": "format"}]}}\n'
            "  }\n"
            "}\n"
        ),
        "app.js": (
            "fetch('/api/private/report');\n"
            "fetch('/admin/users?id=1');\n"
        ),
    },
}


def available_fixtures() -> list[str]:
    return sorted(FIXTURE_LIBRARY)


def generate_validation_lab(pattern_id: str, destination: str) -> Path:
    fixture_id = pattern_id.upper()
    if fixture_id not in FIXTURE_LIBRARY:
        raise ValueError(f"Unknown fixture id: {pattern_id}")

    root = Path(destination).resolve() / fixture_id.lower().replace("-", "_")
    root.mkdir(parents=True, exist_ok=True)

    for relative_path, contents in FIXTURE_LIBRARY[fixture_id].items():
        target = root / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(contents, encoding="utf-8")

    return root
