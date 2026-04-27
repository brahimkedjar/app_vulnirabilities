"""
Dependency manifest auditing with OSV lookups.

This module parses common dependency manifests and optionally queries the OSV
API for known vulnerabilities in pinned package versions.
"""

from __future__ import annotations

import json
import os
import re
import ssl
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None

from .analyzer import _make_finding


OSV_QUERY_URL = "https://api.osv.dev/v1/querybatch"
SKIP_DIRS = {
    '.git', '.svn', 'node_modules', '__pycache__', '.tox', 'venv', '.venv',
    'env', '.env', 'dist', 'build', '.idea', '.vscode', 'vendor',
    'bower_components', '.pytest_cache', 'coverage',
}


@dataclass(frozen=True)
class Dependency:
    name: str
    version: str
    ecosystem: str
    file: str
    line: int
    language: str

    @property
    def snippet(self) -> str:
        separator = ':' if self.ecosystem == 'Maven' else '=='
        if self.ecosystem == 'npm':
            separator = '@'
        return f"{self.name}{separator}{self.version}"


class DependencyScanner:
    def __init__(self, timeout: int = 15, verbose: bool = False):
        self.timeout = None if timeout <= 0 else timeout
        self.verbose = verbose

    def audit_path(self, target: str) -> List[Dict]:
        manifest_paths = self._discover_manifest_paths(target)
        dependencies: List[Dependency] = []
        for manifest in manifest_paths:
            dependencies.extend(self._parse_manifest(manifest))

        if not dependencies:
            return []

        findings: List[Dict] = []
        for dependency, advisories in self._query_osv(dependencies).items():
            for advisory in advisories:
                findings.append(self._advisory_to_finding(dependency, advisory))
        return findings

    def _discover_manifest_paths(self, target: str) -> List[str]:
        path = Path(target)
        if path.is_file():
            return [str(path)] if self._is_manifest(path.name) else []

        discovered: List[str] = []
        for root, dirs, files in os.walk(path):
            dirs[:] = [dirname for dirname in dirs if dirname not in SKIP_DIRS]
            for filename in files:
                if self._is_manifest(filename):
                    discovered.append(str(Path(root) / filename))
        return discovered

    @staticmethod
    def _is_manifest(filename: str) -> bool:
        lowered = filename.lower()
        return (
            lowered.startswith('requirements') and lowered.endswith('.txt')
            or lowered in {'pyproject.toml', 'package-lock.json', 'package.json', 'go.mod', 'pom.xml'}
        )

    def _parse_manifest(self, manifest_path: str) -> List[Dependency]:
        filename = Path(manifest_path).name.lower()
        if filename.startswith('requirements') and filename.endswith('.txt'):
            return self._parse_requirements_txt(manifest_path)
        if filename == 'pyproject.toml':
            return self._parse_pyproject(manifest_path)
        if filename == 'package-lock.json':
            return self._parse_package_lock(manifest_path)
        if filename == 'package.json':
            return self._parse_package_json(manifest_path)
        if filename == 'go.mod':
            return self._parse_go_mod(manifest_path)
        if filename == 'pom.xml':
            return self._parse_pom(manifest_path)
        return []

    def _parse_requirements_txt(self, manifest_path: str) -> List[Dependency]:
        dependency_re = re.compile(r'^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|===)\s*([^\s;#]+)')
        dependencies: List[Dependency] = []
        with open(manifest_path, 'r', encoding='utf-8', errors='replace') as handle:
            for line_no, line in enumerate(handle, 1):
                if line.lstrip().startswith(('#', '-r', '-e')):
                    continue
                match = dependency_re.search(line)
                if match:
                    dependencies.append(Dependency(
                        name=match.group(1),
                        version=match.group(2),
                        ecosystem='PyPI',
                        file=manifest_path,
                        line=line_no,
                        language='python',
                    ))
        return dependencies

    def _parse_pyproject(self, manifest_path: str) -> List[Dependency]:
        if tomllib is None:
            return []

        dependencies: List[Dependency] = []
        with open(manifest_path, 'rb') as handle:
            data = tomllib.load(handle)

        def parse_specs(specs: Iterable[str]) -> None:
            for raw in specs:
                dependency = self._parse_python_dependency_spec(raw, manifest_path)
                if dependency:
                    dependencies.append(dependency)

        project = data.get('project', {})
        parse_specs(project.get('dependencies', []))

        poetry = data.get('tool', {}).get('poetry', {})
        for name, version in poetry.get('dependencies', {}).items():
            if name.lower() == 'python':
                continue
            dependency = self._python_dependency_from_name_version(name, version, manifest_path)
            if dependency:
                dependencies.append(dependency)

        return dependencies

    def _parse_package_lock(self, manifest_path: str) -> List[Dependency]:
        with open(manifest_path, 'r', encoding='utf-8', errors='replace') as handle:
            data = json.load(handle)

        seen = set()
        dependencies: List[Dependency] = []

        packages = data.get('packages')
        if isinstance(packages, dict):
            for package_path, package_data in packages.items():
                if not package_path or not package_path.startswith('node_modules/'):
                    continue
                name = package_data.get('name') or package_path.rsplit('node_modules/', 1)[-1]
                version = package_data.get('version')
                if not name or not version:
                    continue
                key = (name, version)
                if key in seen:
                    continue
                seen.add(key)
                dependencies.append(Dependency(
                    name=name,
                    version=version,
                    ecosystem='npm',
                    file=manifest_path,
                    line=1,
                    language='javascript',
                ))
            return dependencies

        for name, payload in data.get('dependencies', {}).items():
            version = payload.get('version')
            if not version:
                continue
            key = (name, version)
            if key in seen:
                continue
            seen.add(key)
            dependencies.append(Dependency(
                name=name,
                version=version,
                ecosystem='npm',
                file=manifest_path,
                line=1,
                language='javascript',
            ))
        return dependencies

    def _parse_package_json(self, manifest_path: str) -> List[Dependency]:
        with open(manifest_path, 'r', encoding='utf-8', errors='replace') as handle:
            data = json.load(handle)

        dependencies: List[Dependency] = []
        for section in ('dependencies', 'devDependencies'):
            for name, version in data.get(section, {}).items():
                normalized = self._normalize_semver(version)
                if not normalized:
                    continue
                dependencies.append(Dependency(
                    name=name,
                    version=normalized,
                    ecosystem='npm',
                    file=manifest_path,
                    line=1,
                    language='javascript',
                ))
        return dependencies

    def _parse_go_mod(self, manifest_path: str) -> List[Dependency]:
        dependencies: List[Dependency] = []
        require_re = re.compile(r'^\s*require\s+([^\s]+)\s+([^\s]+)')
        block_re = re.compile(r'^\s*([^\s]+)\s+([^\s]+)')
        in_block = False

        with open(manifest_path, 'r', encoding='utf-8', errors='replace') as handle:
            for line_no, line in enumerate(handle, 1):
                stripped = line.strip()
                if stripped.startswith('//'):
                    continue
                if stripped == 'require (':
                    in_block = True
                    continue
                if in_block and stripped == ')':
                    in_block = False
                    continue

                match = require_re.search(line) if not in_block else block_re.search(line)
                if match:
                    dependencies.append(Dependency(
                        name=match.group(1),
                        version=match.group(2),
                        ecosystem='Go',
                        file=manifest_path,
                        line=line_no,
                        language='go',
                    ))
        return dependencies

    def _parse_pom(self, manifest_path: str) -> List[Dependency]:
        try:
            tree = ET.parse(manifest_path)
        except ET.ParseError:
            return []

        root = tree.getroot()
        namespaces = {'m': root.tag.split('}')[0].strip('{')} if '}' in root.tag else {}
        dependency_paths = ['.//dependency']
        if namespaces:
            dependency_paths.insert(0, './/m:dependency')

        dependencies: List[Dependency] = []
        for path in dependency_paths:
            for dependency in root.findall(path, namespaces):
                group_id = self._xml_text(dependency, 'groupId', namespaces)
                artifact_id = self._xml_text(dependency, 'artifactId', namespaces)
                version = self._xml_text(dependency, 'version', namespaces)
                if not group_id or not artifact_id or not version or version.startswith('${'):
                    continue
                dependencies.append(Dependency(
                    name=f"{group_id}:{artifact_id}",
                    version=version,
                    ecosystem='Maven',
                    file=manifest_path,
                    line=1,
                    language='java',
                ))
        return dependencies

    def _parse_python_dependency_spec(self, raw_spec: str, manifest_path: str) -> Optional[Dependency]:
        name_match = re.match(r'^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.+)?$', raw_spec)
        if not name_match:
            return None
        name = name_match.group(1)
        version = self._normalize_python_specifier(name_match.group(2) or '')
        if not version:
            return None
        return Dependency(
            name=name,
            version=version,
            ecosystem='PyPI',
            file=manifest_path,
            line=1,
            language='python',
        )

    def _python_dependency_from_name_version(self, name: str, raw_version: object, manifest_path: str) -> Optional[Dependency]:
        if isinstance(raw_version, str):
            version = self._normalize_python_specifier(raw_version)
        elif isinstance(raw_version, dict):
            version = self._normalize_python_specifier(str(raw_version.get('version', '')))
        else:
            version = None
        if not version:
            return None
        return Dependency(
            name=name,
            version=version,
            ecosystem='PyPI',
            file=manifest_path,
            line=1,
            language='python',
        )

    @staticmethod
    def _normalize_python_specifier(specifier: str) -> Optional[str]:
        if not specifier:
            return None
        exact_match = re.search(r'(?:==|===|=)\s*([A-Za-z0-9_.+!-]+)', specifier)
        if exact_match:
            return exact_match.group(1)
        return None

    @staticmethod
    def _normalize_semver(version: str) -> Optional[str]:
        match = re.search(r'([0-9]+(?:\.[0-9A-Za-z-]+)+)', version)
        if match:
            return match.group(1)
        return None

    @staticmethod
    def _xml_text(element: ET.Element, tag_name: str, namespaces: Dict[str, str]) -> Optional[str]:
        if namespaces:
            node = element.find(f"m:{tag_name}", namespaces)
        else:
            node = element.find(tag_name)
        return node.text.strip() if node is not None and node.text else None

    def _query_osv(self, dependencies: List[Dependency]) -> Dict[Dependency, List[Dict]]:
        results: Dict[Dependency, List[Dict]] = {dependency: [] for dependency in dependencies}
        unique_dependencies = list(dict.fromkeys(dependencies))
        ctx = ssl.create_default_context()

        for start in range(0, len(unique_dependencies), 100):
            batch = unique_dependencies[start:start + 100]
            payload = {
                "queries": [
                    {
                        "package": {
                            "name": dependency.name,
                            "ecosystem": dependency.ecosystem,
                        },
                        "version": dependency.version,
                    }
                    for dependency in batch
                ]
            }
            request = urllib.request.Request(
                OSV_QUERY_URL,
                data=json.dumps(payload).encode('utf-8'),
                headers={'Content-Type': 'application/json', 'User-Agent': 'VulnScan-Pro/1.0'},
                method='POST',
            )
            try:
                with urllib.request.urlopen(request, timeout=self.timeout, context=ctx) as response:
                    body = json.loads(response.read().decode('utf-8'))
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
                if self.verbose:
                    print(f"[dependency] OSV query failed: {exc}")
                return {}

            for dependency, advisory_payload in zip(batch, body.get('results', [])):
                advisories = advisory_payload.get('vulns', [])
                if advisories:
                    results[dependency].extend(advisories)
        return results

    def _advisory_to_finding(self, dependency: Dependency, advisory: Dict) -> Dict:
        advisory_id = advisory.get('id', 'DEP-AUDIT')
        aliases = advisory.get('aliases', [])
        fixed_versions = self._extract_fixed_versions(advisory)
        summary = advisory.get('summary') or advisory.get('details') or 'Known vulnerability in a third-party dependency.'
        fix = (
            f"Upgrade {dependency.name} to a patched version such as {', '.join(fixed_versions[:3])}."
            if fixed_versions else
            f"Upgrade {dependency.name} to a patched version referenced by the advisory."
        )
        references = [item.get('url') for item in advisory.get('references', []) if item.get('url')][:5]
        severity = self._severity_from_advisory(advisory)
        finding = _make_finding(
            advisory_id,
            f"Vulnerable Dependency - {dependency.name} {dependency.version}",
            'VULNERABLE_COMPONENT',
            'CWE-1104',
            'A06:2021',
            severity,
            dependency.language,
            dependency.file,
            dependency.line,
            dependency.snippet,
            summary,
            fix,
            {},
            references,
            'HIGH',
            'dependency',
        )
        finding['package'] = dependency.name
        finding['package_version'] = dependency.version
        finding['ecosystem'] = dependency.ecosystem
        finding['aliases'] = aliases
        finding['fixed_versions'] = fixed_versions
        return finding

    @staticmethod
    def _extract_fixed_versions(advisory: Dict) -> List[str]:
        fixed_versions: List[str] = []
        for affected in advisory.get('affected', []):
            for range_info in affected.get('ranges', []):
                for event in range_info.get('events', []):
                    fixed_version = event.get('fixed')
                    if fixed_version and fixed_version not in fixed_versions:
                        fixed_versions.append(fixed_version)
        return fixed_versions

    @staticmethod
    def _severity_from_advisory(advisory: Dict) -> str:
        database_specific = advisory.get('database_specific', {})
        severity = str(database_specific.get('severity', '')).upper()
        if severity in {'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'}:
            return severity

        score = str((advisory.get('severity') or [{}])[0].get('score', ''))
        if score.upper().startswith('CVSS:'):
            return 'HIGH'
        numeric_score = None
        numeric_match = re.search(r'([0-9]+(?:\.[0-9]+)?)', score)
        if numeric_match:
            try:
                numeric_score = float(numeric_match.group(1))
            except ValueError:
                numeric_score = None

        if numeric_score is None:
            return 'HIGH'
        if numeric_score >= 9.0:
            return 'CRITICAL'
        if numeric_score >= 7.0:
            return 'HIGH'
        if numeric_score >= 4.0:
            return 'MEDIUM'
        return 'LOW'
