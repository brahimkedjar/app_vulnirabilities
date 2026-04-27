"""
VulnScan Pro – Ultimate Vulnerability Scanner
A comprehensive, multi-language static and dynamic vulnerability analysis tool.

Features:
- Static code analysis: 300+ patterns across 15+ languages
- Taint tracking for data flow analysis
- Secret detection with entropy analysis
- Web application scanning: passive + active probes
- Dependency vulnerability checking
- AI-assisted anomaly detection
- Multi-format reporting (JSON, SARIF, HTML)

Usage:
  python main.py [options] <target>

Targets:
  - Directory: python main.py /path/to/code
  - Single file: python main.py file.py
  - Website: python main.py https://example.com

Options:
  -o, --output FILE    Output file (default: vulns.json)
  -f, --format FMT     Output format: json, sarif, html (default: json)
  -v, --verbose        Verbose output
  --no-taint           Disable taint tracking
  --no-secrets         Disable secret detection
  --web-depth INT      Web crawl depth (default: 2)
  --active-scan        Enable active web scanning (default: passive only)
  --threads INT        Number of threads for web scanning (default: 4)
  --include PATTERN    File patterns to include (e.g., "*.js,*.py")
  --exclude PATTERN    File patterns to exclude
  --config FILE        Custom config file
  --ai-detect          Enable AI-based anomaly detection (experimental)

Examples:
  python main.py --verbose /path/to/project
  python main.py --active-scan https://myapp.com
  python main.py --format html --output report.html file.js
"""

import argparse
import json
import re
import sys
import os
from pathlib import Path
from typing import List, Dict, Any
from urllib.parse import urlparse

from engine.analyzer import FileAnalyzer
from engine.web_scanner import WebScanner
from engine.patterns_db import VULNERABILITY_PATTERNS

# ─────────────────────────────────────────────────────────────────────────────
# Reporting
# ─────────────────────────────────────────────────────────────────────────────

class Reporter:
    @staticmethod
    def to_json(findings: List[Dict]) -> str:
        return json.dumps(findings, indent=2, default=str)

    @staticmethod
    def to_sarif(findings: List[Dict], target: str) -> str:
        # SARIF format for integration with tools like GitHub Code Scanning
        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "VulnScan Pro",
                        "version": "2.0.0",
                        "informationUri": "https://github.com/vulnscan-pro/vulnscan",
                        "rules": []
                    }
                },
                "results": []
            }]
        }
        rule_map = {}
        for finding in findings:
            rule_id = finding['id']
            if rule_id not in rule_map:
                rule_map[rule_id] = {
                    "id": rule_id,
                    "name": finding['name'],
                    "shortDescription": {"text": finding['description']},
                    "help": {"text": finding['fix']},
                    "properties": {
                        "category": finding['category'],
                        "cwe": finding['cwe'],
                        "owasp": finding['owasp'],
                        "severity": finding['severity']
                    }
                }
                sarif['runs'][0]['tool']['driver']['rules'].append(rule_map[rule_id])

            location = {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding['file']},
                    "region": {"startLine": finding['line']}
                }
            }
            sarif['runs'][0]['results'].append({
                "ruleId": rule_id,
                "level": finding['severity'].lower(),
                "message": {"text": finding['description']},
                "locations": [location],
                "properties": {"confidence": finding['confidence'], "source": finding['source']}
            })
        return json.dumps(sarif, indent=2)

    @staticmethod
    def to_html(findings: List[Dict], target: str) -> str:
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VulnScan Pro Report – {target}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        .finding {{ border: 1px solid #ccc; margin: 10px 0; padding: 10px; }}
        .CRITICAL {{ border-color: #d32f2f; background: #ffebee; }}
        .HIGH {{ border-color: #f57c00; background: #fff3e0; }}
        .MEDIUM {{ border-color: #fbc02d; background: #fffde7; }}
        .LOW {{ border-color: #388e3c; background: #e8f5e8; }}
        .INFO {{ border-color: #1976d2; background: #e3f2fd; }}
        .severity {{ font-weight: bold; }}
        .file {{ font-family: monospace; color: #555; }}
        .code {{ background: #f5f5f5; padding: 5px; font-family: monospace; margin: 5px 0; }}
        .fix {{ background: #e8f5e8; padding: 5px; margin: 5px 0; }}
    </style>
</head>
<body>
    <h1>VulnScan Pro Vulnerability Report</h1>
    <p><strong>Target:</strong> {target}</p>
    <p><strong>Total Findings:</strong> {len(findings)}</p>
    <div id="summary">
        <h2>Summary</h2>
        <ul>
"""
        severity_counts = {}
        for f in findings:
            severity_counts[f['severity']] = severity_counts.get(f['severity'], 0) + 1
        for sev, count in severity_counts.items():
            html += f"            <li>{sev}: {count}</li>\n"
        html += "        </ul>\n    </div>\n    <div id=\"findings\">\n        <h2>Findings</h2>\n"
        for f in findings:
            html += f"""
        <div class="finding {f['severity']}">
            <div class="severity">{f['severity']} – {f['name']}</div>
            <div class="file">{f['file']}:{f['line']}</div>
            <div><strong>Description:</strong> {f['description']}</div>
            <div class="code"><pre>{f['code_snippet']}</pre></div>
            <div><strong>Fix:</strong> {f['fix']}</div>
            <div class="fix"><strong>Example:</strong> {f.get('fix_examples', {}).get('python', 'N/A')}</div>
            <div><strong>CWE:</strong> {f['cwe']} | <strong>OWASP:</strong> {f['owasp']}</div>
        </div>
"""
        html += "    </div>\n</body>\n</html>"
        return html

# ─────────────────────────────────────────────────────────────────────────────
# AI-Assisted Anomaly Detection (Experimental)
# ─────────────────────────────────────────────────────────────────────────────

class AIDetector:
    """Experimental AI-based anomaly detection for 'non-existing' vulnerabilities."""

    def __init__(self):
        self.anomalies = []

    def scan(self, source: str, filepath: str) -> List[Dict]:
        # Simple heuristic-based anomaly detection
        # In a real implementation, this would use ML models trained on vulnerable code
        lines = source.splitlines()
        findings = []

        # Detect unusual patterns that might indicate backdoors or obfuscation
        for lineno, line in enumerate(lines, 1):
            # Obfuscated code patterns
            if re.search(r'\\[xuU][0-9a-fA-F]{2,8}', line):  # Unicode escapes
                findings.append({
                    "id": "AI-001", "name": "Potential Obfuscation (Unicode Escapes)",
                    "category": "OBFUSCATION", "cwe": "CWE-710", "owasp": "A07:2021", "severity": "MEDIUM",
                    "language": "generic", "file": filepath, "line": lineno, "code_snippet": line.strip(),
                    "description": "Unicode escape sequences detected — may indicate obfuscated malicious code.",
                    "fix": "Review code for obfuscation. Ensure it's not hiding malicious intent.",
                    "fix_examples": {}, "references": [], "confidence": "LOW", "source": "ai"
                })

            # Suspicious function calls
            if re.search(r'\beval\s*\(|exec\s*\(|Function\s*\(|setTimeout\s*\(\s*[\'"][^\'"]*[\'"]\s*,\s*[^,]*[\'"][^\'"]*[\'"]', line):
                findings.append({
                    "id": "AI-002", "name": "Suspicious Dynamic Code Execution",
                    "category": "CODE_INJECTION", "cwe": "CWE-94", "owasp": "A03:2021", "severity": "HIGH",
                    "language": "javascript", "file": filepath, "line": lineno, "code_snippet": line.strip(),
                    "description": "Dynamic code execution detected — potential code injection vulnerability.",
                    "fix": "Avoid eval/exec. Use safer alternatives or validate inputs strictly.",
                    "fix_examples": {}, "references": [], "confidence": "MEDIUM", "source": "ai"
                })

            # Large entropy strings (potential encoded payloads)
            tokens = re.findall(r'[=:]\s*["\']([A-Za-z0-9+/=]{100,})["\']', line)
            for token in tokens:
                if len(token) > 100:  # Very long strings
                    findings.append({
                        "id": "AI-003", "name": "Large Encoded String (Potential Payload)",
                        "category": "MALWARE", "cwe": "CWE-506", "owasp": "A06:2021", "severity": "HIGH",
                        "language": "generic", "file": filepath, "line": lineno, "code_snippet": line.strip()[:100] + "...",
                        "description": f"Very long encoded string ({len(token)} chars) — may be base64-encoded malware or exploit.",
                        "fix": "Inspect the string content. If it's malicious, remove it.",
                        "fix_examples": {}, "references": [], "confidence": "LOW", "source": "ai"
                    })

        return findings

# ─────────────────────────────────────────────────────────────────────────────
# Dependency Checker
# ─────────────────────────────────────────────────────────────────────────────

class DependencyChecker:
    def scan(self, dirpath: str) -> List[Dict]:
        findings = []
        # Check package.json
        pkg_file = Path(dirpath) / 'package.json'
        if pkg_file.exists():
            try:
                with open(pkg_file) as f:
                    pkg = json.load(f)
                deps = {**pkg.get('dependencies', {}), **pkg.get('devDependencies', {})}
                for dep, ver in deps.items():
                    if self._is_vulnerable_dep(dep, ver):
                        findings.append({
                            "id": "DEP-001", "name": f"Vulnerable Dependency: {dep}@{ver}",
                            "category": "VULNERABLE_COMPONENT", "cwe": "CWE-1104", "owasp": "A06:2021", "severity": "HIGH",
                            "language": "javascript", "file": str(pkg_file), "line": 0, "code_snippet": f'"{dep}": "{ver}"',
                            "description": f"Dependency {dep} version {ver} has known vulnerabilities.",
                            "fix": "Update to a patched version. Run npm audit fix.",
                            "fix_examples": {"javascript": f"npm update {dep}"}, "references": ["https://npmjs.com/package/" + dep],
                            "confidence": "HIGH", "source": "dependency"
                        })
            except Exception:
                pass

        # Check requirements.txt
        req_file = Path(dirpath) / 'requirements.txt'
        if req_file.exists():
            try:
                with open(req_file) as f:
                    for line in f:
                        dep_ver = line.strip().split('==')
                        if len(dep_ver) == 2:
                            dep, ver = dep_ver
                            if self._is_vulnerable_dep(dep, ver):
                                findings.append({
                                    "id": "DEP-002", "name": f"Vulnerable Dependency: {dep}=={ver}",
                                    "category": "VULNERABLE_COMPONENT", "cwe": "CWE-1104", "owasp": "A06:2021", "severity": "HIGH",
                                    "language": "python", "file": str(req_file), "line": 0, "code_snippet": line.strip(),
                                    "description": f"Python dependency {dep} version {ver} has known vulnerabilities.",
                                    "fix": "Update to a patched version. Run pip install --upgrade {dep}.",
                                    "fix_examples": {"python": f"pip install --upgrade {dep}"}, "references": ["https://pypi.org/project/" + dep + "/"],
                                    "confidence": "HIGH", "source": "dependency"
                                })
            except Exception:
                pass

        return findings

    def _is_vulnerable_dep(self, dep: str, ver: str) -> bool:
        # Simplified check – in reality, integrate with vulnerability databases like CVE
        vuln_deps = {
            'log4j': ['2.0', '2.14.1', '2.15.0', '2.16.0'],  # Log4Shell
            'express': ['4.0.0', '4.17.2'],  # Various XSS
            'django': ['2.2', '3.0', '3.1'],  # SQL injection fixes
            'flask': ['1.0', '1.1'],  # Various
        }
        dep_lower = dep.lower()
        for vuln_dep, vuln_vers in vuln_deps.items():
            if vuln_dep in dep_lower:
                for vuln_ver in vuln_vers:
                    if ver.startswith(vuln_ver):
                        return True
        return False

# ─────────────────────────────────────────────────────────────────────────────
# Main Tool
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="VulnScan Pro – Ultimate Vulnerability Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )
    parser.add_argument('target', help='Target to scan (file, directory, or URL)')
    parser.add_argument('-o', '--output', default='vulns.json', help='Output file')
    parser.add_argument('-f', '--format', choices=['json', 'sarif', 'html'], default='json', help='Output format')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    parser.add_argument('--no-taint', action='store_true', help='Disable taint tracking')
    parser.add_argument('--no-secrets', action='store_true', help='Disable secret detection')
    parser.add_argument('--web-depth', type=int, default=2, help='Web crawl depth')
    parser.add_argument('--active-scan', action='store_true', help='Enable active web scanning')
    parser.add_argument('--threads', type=int, default=4, help='Threads for web scanning')
    parser.add_argument('--include', help='File patterns to include (comma-separated)')
    parser.add_argument('--exclude', help='File patterns to exclude (comma-separated)')
    parser.add_argument('--ai-detect', action='store_true', help='Enable AI-based anomaly detection')
    args = parser.parse_args()

    target = args.target
    is_url = target.startswith(('http://', 'https://'))
    is_file = os.path.isfile(target)
    is_dir = os.path.isdir(target)

    if not (is_url or is_file or is_dir):
        print(f"Error: Target '{target}' is not a valid file, directory, or URL.")
        sys.exit(1)

    findings = []

    # Code analysis
    if is_file or is_dir:
        analyzer = FileAnalyzer(
            verbose=args.verbose,
            enable_taint=not args.no_taint,
            enable_secrets=not args.no_secrets,
        )
        if is_file:
            findings.extend(analyzer.analyze_file(target))
        else:
            exclude = args.exclude.split(',') if args.exclude else None
            findings.extend(analyzer.analyze_directory(target, exclude))

        # Dependency check
        if is_dir:
            dep_checker = DependencyChecker()
            findings.extend(dep_checker.scan(target))

        # AI anomaly detection
        if args.ai_detect:
            ai_detector = AIDetector()
            if is_file:
                with open(target, 'r', encoding='utf-8', errors='replace') as f:
                    source = f.read()
                findings.extend(ai_detector.scan(source, target))
            else:
                for root, dirs, files in os.walk(target):
                    for filename in files:
                        filepath = os.path.join(root, filename)
                        try:
                            with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
                                source = f.read()
                            findings.extend(ai_detector.scan(source, filepath))
                        except Exception:
                            pass

    # Web analysis
    if is_url:
        scanner = WebScanner(
            depth=args.web_depth,
            threads=args.threads,
            active_scan=args.active_scan,
            verbose=args.verbose,
        )
        findings.extend(scanner.scan(target))

    # Sort findings by severity
    severity_order = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1, 'INFO': 0}
    findings.sort(key=lambda x: (-severity_order.get(x['severity'], 0), x['file'], x['line']))

    # Output
    if args.format == 'json':
        output = Reporter.to_json(findings)
    elif args.format == 'sarif':
        output = Reporter.to_sarif(findings, target)
    elif args.format == 'html':
        output = Reporter.to_html(findings, target)

    with open(args.output, 'w', encoding='utf-8') as f:
        f.write(output)

    if args.verbose:
        print(f"Scan complete. Found {len(findings)} vulnerabilities. Report saved to {args.output}")
        for f in findings[:10]:  # Show first 10
            print(f"[{f['severity']}] {f['file']}:{f['line']} – {f['name']}")
        if len(findings) > 10:
            print(f"... and {len(findings) - 10} more.")

if __name__ == '__main__':
    main()