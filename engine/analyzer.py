"""
VulnScan Pro – Static Code Analyzer
Multi-language file analysis: regex patterns, AST (Python), taint tracking, entropy-based secret detection.
"""

import re
import os
import ast
import math
from pathlib import Path
from typing import List, Dict, Any, Optional
from collections import defaultdict

from .patterns_db import (
    VULNERABILITY_PATTERNS, LANGUAGE_EXTENSIONS,
    TAINT_SOURCES, TAINT_SINKS, SECRET_PATTERNS,
    PATTERNS_BY_LANG, PATTERNS_BY_ID,
)

# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

SKIP_DIRS = {
    '.git', '.svn', 'node_modules', '__pycache__', '.tox', 'venv', '.venv',
    'env', '.env', 'dist', 'build', '.idea', '.vscode', 'vendor',
    'bower_components', '.pytest_cache', 'coverage',
}

BINARY_EXTENSIONS = {
    '.pyc', '.pyo', '.exe', '.dll', '.so', '.dylib', '.bin', '.obj',
    '.class', '.jar', '.war', '.ear', '.zip', '.tar', '.gz', '.bz2',
    '.rar', '.7z', '.png', '.jpg', '.jpeg', '.gif', '.ico', '.svg',
    '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
    '.mp3', '.mp4', '.avi', '.mov', '.woff', '.woff2', '.ttf', '.eot',
}

SEVERITY_RANK = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1, 'INFO': 0}
TAINT_CATEGORY_TO_PATTERN = {
    'sqli': 'INJ-001',
    'cmdi': 'INJ-010',
    'xss': 'XSS-001',
    'pathtrv': 'PATH-001',
    'ssrf': 'SSRF-001',
    'eval': 'INJ-020',
    'deser': 'DESER-001',
}


def shannon_entropy(data: str) -> float:
    if not data:
        return 0
    freq = defaultdict(int)
    for ch in data:
        freq[ch] += 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def detect_language(filepath: str) -> str:
    path = Path(filepath)
    name = path.name.lower()
    ext = path.suffix.lower()

    if name == 'dockerfile' or name.endswith('.dockerfile'):
        return 'dockerfile'
    if name in ('makefile', 'gnumakefile', 'rakefile', 'gemfile', 'podfile'):
        return 'generic'

    for lang, exts in LANGUAGE_EXTENSIONS.items():
        if ext in exts:
            return lang
    return 'generic'


def _make_finding(
    vuln_id: str, name: str, category: str, cwe: str, owasp: str,
    severity: str, language: str, filepath: str, line_no: int,
    line: str, description: str, fix: str, fix_examples: dict,
    references: list, confidence: str = "MEDIUM", source: str = "static",
    column: Optional[int] = None,
) -> Dict[str, Any]:
    return {
        "id": vuln_id,
        "name": name,
        "category": category,
        "cwe": cwe,
        "owasp": owasp,
        "severity": severity,
        "language": language,
        "file": filepath,
        "line": line_no,
        "column": column,
        "code_snippet": line.strip(),
        "description": description,
        "fix": fix,
        "fix_examples": fix_examples,
        "references": references,
        "confidence": confidence,
        "source": source,
    }


def _metadata_for_pattern(pattern_id: str) -> Dict[str, Any]:
    return PATTERNS_BY_ID.get(pattern_id, {})


def _make_taint_finding(
    category: str,
    language: str,
    filepath: str,
    line_no: int,
    line: str,
    detail: str,
    *,
    confidence: str = "HIGH",
    source: str = "taint",
    column: Optional[int] = None,
) -> Dict[str, Any]:
    pattern_id = TAINT_CATEGORY_TO_PATTERN.get(category, "")
    metadata = _metadata_for_pattern(pattern_id)
    base_name = metadata.get('name', category.upper())
    return _make_finding(
        pattern_id or f"TAINT-{category.upper()}",
        f"{base_name} (Taint)",
        metadata.get('category', 'INJECTION'),
        metadata.get('cwe', ''),
        metadata.get('owasp', ''),
        metadata.get('severity', 'HIGH'),
        language,
        filepath,
        line_no,
        line,
        detail,
        metadata.get('fix', 'Validate and constrain user input before it reaches sensitive operations.'),
        metadata.get('fix_examples', {}),
        metadata.get('references', []),
        confidence,
        source,
        column=column,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Python AST Analysis
# ─────────────────────────────────────────────────────────────────────────────

class PythonASTAnalyzer(ast.NodeVisitor):
    """Deep Python-specific analysis via the built-in AST module."""

    def __init__(self, filepath: str, source: str):
        self.filepath = filepath
        self.source = source
        self.findings: List[Dict] = []
        self.lines = source.splitlines()
        self._taint_vars: set = set()
        self._taint_origins: Dict[str, int] = {}

    def _lineno_snippet(self, node) -> tuple:
        lineno = getattr(node, 'lineno', 0)
        snippet = self.lines[lineno - 1] if 0 < lineno <= len(self.lines) else ''
        column = getattr(node, 'col_offset', None)
        if isinstance(column, int):
            column += 1
        return lineno, snippet, column

    @staticmethod
    def _expr_to_str(node) -> str:
        try:
            return ast.unparse(node) if hasattr(ast, 'unparse') else ''
        except Exception:
            return ''

    def _expr_is_tainted(self, node) -> bool:
        if isinstance(node, ast.Name) and node.id in self._taint_vars:
            return True

        expr = self._expr_to_str(node)
        if any(re.search(src, expr) for src in TAINT_SOURCES.get('python', [])):
            return True
        return any(re.search(r'\b' + re.escape(var) + r'\b', expr) for var in self._taint_vars)

    def _taint_reason(self, node) -> str:
        expr = self._expr_to_str(node)
        if any(re.search(src, expr) for src in TAINT_SOURCES.get('python', [])):
            return "direct user-controlled input"

        for var in sorted(self._taint_vars):
            if re.search(r'\b' + re.escape(var) + r'\b', expr):
                origin_line = self._taint_origins.get(var)
                if origin_line:
                    return f"tainted variable '{var}' propagated from line {origin_line}"
                return f"tainted variable '{var}'"
        return "user-controlled data"

    def _mark_tainted(self, target, node) -> None:
        if isinstance(target, ast.Name):
            self._taint_vars.add(target.id)
            self._taint_origins[target.id] = getattr(node, 'lineno', 0)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._mark_tainted(elt, node)

    def _add_taint_sink(self, node, category: str, data_node) -> None:
        lineno, snippet, column = self._lineno_snippet(node)
        reason = self._taint_reason(data_node)
        self.findings.append(_make_taint_finding(
            category,
            'python',
            self.filepath,
            lineno,
            snippet,
            f"{reason} flows into a {category.upper()} sink.",
            source='ast',
            column=column,
        ))

    def _add(self, node, vuln_id, name, category, cwe, owasp, severity, desc, fix, examples=None, refs=None):
        lineno, snippet, column = self._lineno_snippet(node)
        self.findings.append(_make_finding(
            vuln_id, name, category, cwe, owasp, severity,
            'python', self.filepath, lineno, snippet,
            desc, fix, examples or {}, refs or [], 'HIGH', 'ast', column=column
        ))

    # ── Taint sources: track assignments from request/input ──────────────

    def visit_Assign(self, node):
        """Track tainted variable assignments."""
        if self._expr_is_tainted(node.value):
            for target in node.targets:
                self._mark_tainted(target, node)
        self.generic_visit(node)

    # ── Detect dangerous function calls ──────────────────────────────────

    def visit_Call(self, node):
        func_str = self._expr_to_str(node)

        # eval / exec with non-literal
        if isinstance(node.func, ast.Name) and node.func.id in ('eval', 'exec', 'compile'):
            if node.args and not isinstance(node.args[0], ast.Constant):
                self._add(node, 'INJ-020', 'Code Injection – eval/exec',
                          'INJECTION', 'CWE-94', 'A03:2021', 'CRITICAL',
                          'eval/exec called with non-literal argument — possible code injection.',
                          'Never pass user data to eval/exec. Use ast.literal_eval for literals only.',
                          {'python': 'ast.literal_eval(user_input)'},
                          ['https://cwe.mitre.org/data/definitions/94.html'])

        # pickle.loads
        if 'pickle' in func_str and 'load' in func_str:
            self._add(node, 'DESER-001', 'Insecure Deserialization – pickle',
                      'DESERIALIZATION', 'CWE-502', 'A08:2021', 'CRITICAL',
                      'pickle.loads() on potentially untrusted data allows RCE.',
                      'Use json.loads(). If pickle is necessary, sign payloads with HMAC.',
                      {'python': 'data = json.loads(serialized)'},
                      ['https://docs.python.org/3/library/pickle.html'])

        # yaml.load without SafeLoader
        if 'yaml.load' in func_str:
            safe = any(
                isinstance(a, ast.Attribute) and 'safe' in ast.unparse(a).lower()
                for a in node.args + [kw.value for kw in node.keywords]
            ) if hasattr(ast, 'unparse') else False
            if not safe:
                self._add(node, 'DESER-003', 'Insecure YAML Deserialization',
                          'DESERIALIZATION', 'CWE-502', 'A08:2021', 'HIGH',
                          'yaml.load() without SafeLoader allows arbitrary Python object instantiation.',
                          'Use yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader).',
                          {'python': 'yaml.safe_load(data)'},
                          ['https://pyyaml.org/wiki/PyYAMLDocumentation'])

        # subprocess shell=True
        if 'subprocess' in func_str:
            for kw in node.keywords:
                if kw.arg == 'shell' and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add(node, 'INJ-010', 'Command Injection – subprocess shell=True',
                              'INJECTION', 'CWE-78', 'A03:2021', 'CRITICAL',
                              'subprocess called with shell=True — shell metacharacters in input enable command injection.',
                              'Use shell=False and pass a list of arguments.',
                              {'python': "subprocess.run(['cmd', arg], shell=False)"},
                              ['https://docs.python.org/3/library/subprocess.html'])

        # requests.get/post with unverified SSL
        if 'requests.' in func_str:
            for kw in node.keywords:
                if kw.arg == 'verify' and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    self._add(node, 'CRYPTO-005', 'SSL Verification Disabled',
                              'CRYPTOGRAPHIC_FAILURE', 'CWE-295', 'A02:2021', 'HIGH',
                              'SSL certificate verification disabled — vulnerable to MITM.',
                              'Remove verify=False. Fix the certificate instead.',
                              {}, ['https://cwe.mitre.org/data/definitions/295.html'])

        # hashlib.md5/sha1
        if re.search(r'hashlib\.(md5|sha1)', func_str, re.I):
            self._add(node, 'CRYPTO-001', 'Weak Hash (MD5/SHA1)',
                      'CRYPTOGRAPHIC_FAILURE', 'CWE-916', 'A02:2021', 'HIGH',
                      'MD5/SHA1 are cryptographically broken for password hashing.',
                      'Use bcrypt, Argon2id, or scrypt for passwords.',
                      {'python': 'import bcrypt; bcrypt.hashpw(pw.encode(), bcrypt.gensalt())'},
                      ['https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html'])

        # Track tainted data flowing into known sinks.
        for category, sink_patterns in TAINT_SINKS.get('python', {}).items():
            if not any(re.search(pattern, func_str) for pattern in sink_patterns):
                continue

            for arg in node.args:
                if self._expr_is_tainted(arg):
                    self._add_taint_sink(node, category, arg)
                    break
            else:
                for kw in node.keywords:
                    if self._expr_is_tainted(kw.value):
                        self._add_taint_sink(node, category, kw.value)
                        break

        self.generic_visit(node)

    # ── Detect assert used for security checks ────────────────────────────

    def visit_Assert(self, node):
        lineno, snippet = self._lineno_snippet(node)
        # Heuristic: assert used for auth/permission checks
        try:
            test_str = ast.unparse(node.test) if hasattr(ast, 'unparse') else ''
            if any(kw in test_str.lower() for kw in ('auth', 'permission', 'admin', 'role', 'is_authenticated')):
                self.findings.append(_make_finding(
                    'AUTH-010', 'Security Assert (disabled with -O)',
                    'BROKEN_AUTHENTICATION', 'CWE-617', 'A07:2021', 'HIGH',
                    'python', self.filepath, lineno, snippet,
                    'assert statements are disabled when Python runs with -O optimizations.',
                    'Replace security assertions with explicit if/raise checks.',
                    {'python': "if not user.is_authenticated:\n    raise PermissionError('Access denied')"},
                    ['https://cwe.mitre.org/data/definitions/617.html'],
                    'MEDIUM', 'ast'
                ))
        except Exception:
            pass
        self.generic_visit(node)


# ─────────────────────────────────────────────────────────────────────────────
# Taint Tracker (language-agnostic, line-level)
# ─────────────────────────────────────────────────────────────────────────────

class TaintTracker:
    """
    Simplified taint analysis: tracks user-controlled variable names across
    lines, then checks if they appear near dangerous sink calls.
    """

    ASSIGNMENT_PATTERNS = {
        'python': [
            re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$'),
        ],
        'javascript': [
            re.compile(r'^\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(.+?);?\s*$'),
            re.compile(r'^\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(.+?);?\s*$'),
        ],
        'typescript': [
            re.compile(r'^\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(.+?);?\s*$'),
            re.compile(r'^\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(.+?);?\s*$'),
        ],
        'php': [
            re.compile(r'^\s*(\$\w+)\s*=\s*(.+?);?\s*$'),
        ],
        'java': [
            re.compile(r'^\s*(?:final\s+)?(?:[\w<>\[\],?]+\s+)+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?);?\s*$'),
            re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?);?\s*$'),
        ],
        'go': [
            re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:=\s*(.+)$'),
            re.compile(r'^\s*var\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$'),
        ],
        'ruby': [
            re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$'),
        ],
    }

    def __init__(self, language: str):
        self.language = language
        self.sources = TAINT_SOURCES.get(language, []) + TAINT_SOURCES.get('generic', [])
        self.sinks = TAINT_SINKS.get(language, {})
        self.assignment_patterns = self.ASSIGNMENT_PATTERNS.get(language, self.ASSIGNMENT_PATTERNS.get('python', []))
        self._taint_vars: Dict[str, int] = {}

    def _extract_assignments(self, line: str) -> List[tuple]:
        assignments = []
        for pattern in self.assignment_patterns:
            match = pattern.search(line)
            if match:
                assignments.append((match.group(1), match.group(2)))
        return assignments

    def _line_is_tainted(self, text: str) -> bool:
        if any(re.search(src, text) for src in self.sources):
            return True
        return any(re.search(r'\b' + re.escape(name.lstrip('$')) + r'\b', text) or re.search(re.escape(name) + r'\b', text)
                   for name in self._taint_vars)

    def _tainted_variables_in(self, text: str) -> List[str]:
        hits = []
        for name in self._taint_vars:
            patterns = [re.escape(name) + r'\b']
            if not name.startswith('$'):
                patterns.append(r'\b' + re.escape(name) + r'\b')
            if any(re.search(pattern, text) for pattern in patterns):
                hits.append(name)
        return hits

    def analyze(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        max_passes = max(len(lines), 1)
        for _ in range(max_passes):
            changed = False
            for lineno, line in enumerate(lines, 1):
                stripped = line.lstrip()
                if stripped.startswith(('#', '//', '/*', '*', '--', "'")):
                    continue
                for target, rhs in self._extract_assignments(line):
                    if self._line_is_tainted(rhs) and target not in self._taint_vars:
                        self._taint_vars[target] = lineno
                        changed = True
            if not changed:
                break

        # Phase 2: find sink calls that contain tainted variables
        for lineno, line in enumerate(lines, 1):
            for category, sink_patterns in self.sinks.items():
                for sink_pat in sink_patterns:
                    sink_match = re.search(sink_pat, line)
                    if not sink_match:
                        continue
                    matched_vars = self._tainted_variables_in(line)
                    if matched_vars:
                        source_line = self._taint_vars.get(matched_vars[0])
                        detail = f"Tainted variable '{matched_vars[0]}' propagated from line {source_line} flows into a {category.upper()} sink."
                    elif any(re.search(src, line) for src in self.sources):
                        detail = f"Direct user-controlled input flows into a {category.upper()} sink."
                    else:
                        continue

                    findings.append(_make_taint_finding(
                        category,
                        self.language,
                        filepath,
                        lineno,
                        line,
                        detail,
                        column=sink_match.start() + 1,
                    ))
                    break
        return findings


# ─────────────────────────────────────────────────────────────────────────────
# Entropy / Secret Scanner
# ─────────────────────────────────────────────────────────────────────────────

class SecretScanner:
    HIGH_ENTROPY_THRESHOLD = 4.5
    MIN_SECRET_LENGTH = 20
    MAX_SECRET_LENGTH = 200

    # Strings that look like secrets but are usually safe (test values, etc.)
    FALSE_POSITIVE_PATTERNS = [
        r'^[a-z]+$',                  # all lowercase (probably a word)
        r'^\d+$',                     # all digits (probably a number)
        r'(?i)^(true|false|null|undefined)$',
        r'(?i)example|sample|placeholder|your_key_here|xxx+|\.\.\.+',
        r'^[0-9a-f]{1,8}$',          # short hex (CSS color, etc.)
    ]

    def __init__(self):
        self.compiled_secret_patterns = [
            (sp['name'], re.compile(sp['pattern']), sp['severity'])
            for sp in SECRET_PATTERNS
        ]
        self.fp_res = [re.compile(p) for p in self.FALSE_POSITIVE_PATTERNS]

    def _is_false_positive(self, value: str) -> bool:
        return any(r.search(value) for r in self.fp_res)

    def scan_line(self, line: str, lineno: int, filepath: str) -> List[Dict]:
        findings = []
        # Named secret patterns
        for name, pattern, severity in self.compiled_secret_patterns:
            m = pattern.search(line)
            if m:
                val = m.group(0)
                if not self._is_false_positive(val):
                    findings.append(_make_finding(
                        'SECRET-001', f'Secret Detected – {name}',
                        'SENSITIVE_DATA', 'CWE-312', 'A02:2021', severity,
                        'generic', filepath, lineno, line,
                        f'{name} found in source code. Credentials in code are exposed to anyone with repository access.',
                        'Move secrets to environment variables or a secrets manager. Rotate the exposed credential immediately.',
                        {}, ['https://cwe.mitre.org/data/definitions/312.html'],
                        'HIGH', 'secret', column=m.start() + 1
                    ))
                    return findings  # one finding per line

        # High-entropy string detection
        tokens = re.findall(r'[=:]\s*["\']([A-Za-z0-9+/=_\-\.]{20,200})["\']', line)
        for token in tokens:
            if (self.MIN_SECRET_LENGTH <= len(token) <= self.MAX_SECRET_LENGTH
                    and shannon_entropy(token) >= self.HIGH_ENTROPY_THRESHOLD
                    and not self._is_false_positive(token)):
                findings.append(_make_finding(
                    'SECRET-002', 'High-Entropy String (Possible Secret)',
                    'SENSITIVE_DATA', 'CWE-312', 'A02:2021', 'MEDIUM',
                    'generic', filepath, lineno, line,
                    f'High-entropy string (entropy={shannon_entropy(token):.2f}) may be a hardcoded secret or key.',
                    'Verify this is not a secret. If it is, move it to an environment variable.',
                    {}, ['https://cwe.mitre.org/data/definitions/312.html'],
                    'LOW', 'entropy', column=line.find(token) + 1
                ))
                break  # one per line

        return findings


# ─────────────────────────────────────────────────────────────────────────────
# Main File Analyzer
# ─────────────────────────────────────────────────────────────────────────────

class FileAnalyzer:
    def __init__(
        self,
        verbose: bool = False,
        enable_taint: bool = True,
        enable_secrets: bool = True,
        forced_language: Optional[str] = None,
    ):
        self.verbose = verbose
        self.enable_taint = enable_taint
        self.enable_secrets = enable_secrets
        self.forced_language = forced_language
        self.secret_scanner = SecretScanner()

        # Pre-compile all patterns
        self._compiled: Dict[str, List] = {}
        for p in VULNERABILITY_PATTERNS:
            compiled = []
            for pat in p.get('patterns', []):
                try:
                    compiled.append(re.compile(pat, re.IGNORECASE | re.MULTILINE))
                except re.error:
                    pass
            self._compiled[p['id']] = compiled

    # ── Public API ────────────────────────────────────────────────────────

    def analyze_file(self, filepath: str) -> List[Dict]:
        ext = Path(filepath).suffix.lower()
        if ext in BINARY_EXTENSIONS:
            return []
        try:
            with open(filepath, 'r', encoding='utf-8', errors='replace') as fh:
                source = fh.read()
        except (OSError, PermissionError) as e:
            if self.verbose:
                print(f"  [!] Cannot read {filepath}: {e}")
            return []
        lang = self.forced_language or detect_language(filepath)
        return self.analyze_code(source, filepath=filepath, language=lang)

    def analyze_directory(
        self,
        dirpath: str,
        exclude: Optional[List[str]] = None
    ) -> List[Dict]:
        findings = []
        exclude_patterns = [re.compile(p) for p in (exclude or [])]
        total = 0
        for root, dirs, files in os.walk(dirpath):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for filename in files:
                filepath = os.path.join(root, filename)
                if any(ep.search(filepath) for ep in exclude_patterns):
                    continue
                if Path(filepath).suffix.lower() in BINARY_EXTENSIONS:
                    continue
                total += 1
                if self.verbose:
                    print(f"  [>] {filepath}")
                findings.extend(self.analyze_file(filepath))
        if self.verbose:
            print(f"  [*] Scanned {total} files")
        return findings

    def analyze_code(
        self,
        source: str,
        filepath: str = '<buffer>',
        language: Optional[str] = None,
    ) -> List[Dict]:
        if not source.strip():
            return []
        lang = language or self.forced_language or 'generic'
        lines = source.splitlines()
        findings = []
        seen = set()  # deduplicate by (id, line)

        def add_unique(f):
            key = (f['id'], f['line'], f['file'])
            if key not in seen:
                seen.add(key)
                findings.append(f)

        # ── 1. Pattern-matching pass ──────────────────────────────────────
        relevant_patterns = (
            PATTERNS_BY_LANG.get(lang, []) +
            PATTERNS_BY_LANG.get('generic', [])
        )
        # Remove duplicates (a pattern may appear in both lists)
        seen_ids = set()
        unique_patterns = []
        for p in relevant_patterns:
            if p['id'] not in seen_ids:
                seen_ids.add(p['id'])
                unique_patterns.append(p)

        for vuln in unique_patterns:
            compiled = self._compiled.get(vuln['id'], [])
            for regex in compiled:
                for lineno, line in enumerate(lines, 1):
                    match = regex.search(line)
                    if match:
                        # Skip comment lines
                        stripped = line.lstrip()
                        if stripped.startswith(('#', '//', '/*', '*', '--', "'")):
                            continue
                        add_unique(_make_finding(
                            vuln['id'], vuln['name'], vuln['category'],
                            vuln.get('cwe', ''), vuln.get('owasp', ''),
                            vuln['severity'], lang, filepath, lineno, line,
                            vuln['description'], vuln['fix'],
                            vuln.get('fix_examples', {}),
                            vuln.get('references', []),
                            'MEDIUM', 'pattern',
                            column=match.start() + 1,
                        ))

        # ── 2. Python AST analysis ────────────────────────────────────────
        if lang == 'python':
            try:
                tree = ast.parse(source)
                ast_analyzer = PythonASTAnalyzer(filepath, source)
                ast_analyzer.visit(tree)
                for f in ast_analyzer.findings:
                    add_unique(f)
            except SyntaxError:
                pass  # unparseable Python

        # ── 3. Taint analysis ─────────────────────────────────────────────
        if self.enable_taint and lang in TAINT_SINKS:
            tracker = TaintTracker(lang)
            for f in tracker.analyze(lines, filepath):
                add_unique(f)

        # ── 4. Secret detection ───────────────────────────────────────────
        if self.enable_secrets:
            for lineno, line in enumerate(lines, 1):
                stripped = line.lstrip()
                if stripped.startswith(('#', '//', '/*', '*', '--', "'")):
                    continue
                for f in self.secret_scanner.scan_line(line, lineno, filepath):
                    add_unique(f)

        # ── 5. Language-specific checks ───────────────────────────────────
        findings.extend(self._language_specific(lang, lines, filepath, seen))

        # ── 6. Semantic analysis (framework-aware, AST structural) ────────
        if lang in ('python', 'javascript', 'typescript', 'java', 'csharp', 'go', 'kotlin', 'swift', 'php', 'ruby', 'dockerfile', 'yaml', 'terraform', 'xml', 'json', 'toml', 'ini', 'properties', 'dart'):
            try:
                from .semantic_analyzer import run_semantic_analysis
                for f in run_semantic_analysis(filepath, source, lang):
                    add_unique(f)
            except Exception:
                pass  # semantic analysis is best-effort

        # ── 7. IaC deep structural analysis ──────────────────────────────
        if lang in ('terraform', 'dockerfile', 'yaml'):
            try:
                from .iac_analyzer import run_iac_analysis
                for f in run_iac_analysis(filepath, source):
                    add_unique(f)
            except Exception:
                pass  # IaC analysis is best-effort

        # Sort by severity then line number
        findings.sort(key=lambda x: (
            -SEVERITY_RANK.get(x['severity'].upper(), 0), x['line']
        ))
        return findings

    # ── Language-specific supplemental checks ─────────────────────────────

    def _language_specific(self, lang: str, lines: List[str], filepath: str, seen: set) -> List[Dict]:
        findings = []

        def add(f):
            key = (f['id'], f['line'], f['file'])
            if key not in seen:
                seen.add(key)
                findings.append(f)

        if lang == 'javascript' or lang == 'typescript':
            findings.extend(self._check_js(lines, filepath, seen))
        elif lang == 'python':
            findings.extend(self._check_python_extra(lines, filepath, seen))
        elif lang == 'php':
            findings.extend(self._check_php(lines, filepath, seen))
        elif lang == 'java':
            findings.extend(self._check_java(lines, filepath, seen))
        elif lang == 'rust':
            findings.extend(self._check_rust(lines, filepath, seen))
        elif lang in ('c', 'cpp'):
            findings.extend(self._check_c_cpp(lines, filepath, seen))
        elif lang == 'go':
            findings.extend(self._check_go(lines, filepath, seen))
        elif lang == 'ruby':
            findings.extend(self._check_ruby(lines, filepath, seen))
        elif lang == 'csharp':
            findings.extend(self._check_csharp(lines, filepath, seen))
        elif lang == 'shell':
            findings.extend(self._check_shell(lines, filepath, seen))
        return findings

    def _check_js(self, lines, filepath, seen):
        findings = []

        def add(vid, name, cat, cwe, owasp, sev, lineno, line, desc, fix, examples=None, refs=None):
            key = (vid, lineno, filepath)
            if key not in seen:
                seen.add(key)
                findings.append(_make_finding(vid, name, cat, cwe, owasp, sev,
                    'javascript', filepath, lineno, line, desc, fix, examples or {}, refs or []))

        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith(('//', '/*', '*')):
                continue

            # postMessage without origin check
            if re.search(r'addEventListener\s*\(\s*["\']message["\']', line):
                if not re.search(r'event\.origin', line):
                    add('JS-001', 'postMessage Without Origin Check',
                        'BROKEN_ACCESS_CONTROL', 'CWE-346', 'A01:2021', 'HIGH',
                        lineno, line,
                        'message event listener without origin verification accepts messages from any window.',
                        "Always check event.origin before processing postMessage data.",
                        {'javascript': "window.addEventListener('message', (e) => { if (e.origin !== 'https://trusted.com') return; });"},
                        ['https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage'])

            # Sensitive data in localStorage
            if re.search(r'localStorage\.setItem\s*\([^,]+,\s*[^)]*(?:token|password|secret|key)', line, re.I):
                add('JS-002', 'Sensitive Data in localStorage',
                    'SENSITIVE_DATA', 'CWE-922', 'A02:2021', 'MEDIUM',
                    lineno, line,
                    'Sensitive data (token/password/key) stored in localStorage is accessible to any JS on the page (XSS risk).',
                    'Store security tokens in HttpOnly cookies. Never store secrets in localStorage.',
                    {}, ['https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html'])

            # JWT decode without verify
            if re.search(r'jwt\.(decode|verify)\s*\([^)]*,\s*\{[^}]*complete\s*:\s*true', line, re.I):
                add('CRYPTO-007', 'JWT – Possible Unverified Decode',
                    'CRYPTOGRAPHIC_FAILURE', 'CWE-347', 'A02:2021', 'HIGH',
                    lineno, line,
                    'JWT decoded without proper signature verification.',
                    'Always verify JWT signature with a strong key and explicit algorithm list.',
                    {}, ['https://cwe.mitre.org/data/definitions/347.html'])

        return findings

    def _check_python_extra(self, lines, filepath, seen):
        findings = []

        def add(vid, name, cat, cwe, owasp, sev, lineno, line, desc, fix, examples=None, refs=None):
            key = (vid, lineno, filepath)
            if key not in seen:
                seen.add(key)
                findings.append(_make_finding(vid, name, cat, cwe, owasp, sev,
                    'python', filepath, lineno, line, desc, fix, examples or {}, refs or []))

        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith('#'):
                continue

            # tempfile.mktemp (insecure)
            if re.search(r'tempfile\.mktemp\s*\(', line):
                add('RACE-002', 'Insecure Temp File (mktemp)',
                    'RACE_CONDITION', 'CWE-377', 'A04:2021', 'MEDIUM',
                    lineno, line,
                    'tempfile.mktemp() has a TOCTOU race — use NamedTemporaryFile or mkstemp instead.',
                    'Use tempfile.NamedTemporaryFile() or tempfile.mkstemp() for secure temp files.',
                    {'python': "with tempfile.NamedTemporaryFile(delete=False) as f: ..."},
                    ['https://docs.python.org/3/library/tempfile.html'])

            # os.chmod world-writable
            if re.search(r'os\.chmod\s*\([^,]+,\s*0o?[0-9]*[2367][0-9]{0,2}\s*\)', line):
                add('MISCONFIG-010', 'Overly Permissive File Permissions',
                    'SECURITY_MISCONFIGURATION', 'CWE-732', 'A05:2021', 'MEDIUM',
                    lineno, line,
                    'File permissions set to world-writable — allows any user to modify the file.',
                    'Use restrictive permissions: 0o600 (owner r/w only) or 0o644 (owner rw, others r).',
                    {'python': "os.chmod(path, 0o600)"},
                    ['https://cwe.mitre.org/data/definitions/732.html'])

        return findings

    def _check_php(self, lines, filepath, seen):
        findings = []

        def add(vid, name, cat, cwe, owasp, sev, lineno, line, desc, fix, examples=None, refs=None):
            key = (vid, lineno, filepath)
            if key not in seen:
                seen.add(key)
                findings.append(_make_finding(vid, name, cat, cwe, owasp, sev,
                    'php', filepath, lineno, line, desc, fix, examples or {}, refs or []))

        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith(('//', '#', '/*', '*')):
                continue

            # Direct output of superglobals
            if re.search(r'echo\s+\$_(GET|POST|REQUEST|COOKIE|SERVER)', line):
                add('XSS-002', 'Reflected XSS – Direct Superglobal Output',
                    'XSS', 'CWE-79', 'A03:2021', 'CRITICAL',
                    lineno, line,
                    'PHP superglobal directly echoed without HTML encoding — reflected XSS.',
                    'Use htmlspecialchars() with ENT_QUOTES.',
                    {'php': "echo htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');"},
                    ['https://owasp.org/www-community/attacks/xss/'])

            # md5/sha1 of password
            if re.search(r'(md5|sha1)\s*\(\s*\$password', line, re.I):
                add('CRYPTO-001', 'Weak Hash for Password',
                    'CRYPTOGRAPHIC_FAILURE', 'CWE-916', 'A02:2021', 'CRITICAL',
                    lineno, line,
                    'MD5/SHA1 used to hash password — trivially crackable.',
                    'Use password_hash($password, PASSWORD_ARGON2ID).',
                    {'php': "$hash = password_hash($password, PASSWORD_ARGON2ID);"},
                    ['https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html'])

        return findings

    def _check_java(self, lines, filepath, seen):
        findings = []

        def add(vid, name, cat, cwe, owasp, sev, lineno, line, desc, fix, examples=None, refs=None):
            key = (vid, lineno, filepath)
            if key not in seen:
                seen.add(key)
                findings.append(_make_finding(vid, name, cat, cwe, owasp, sev,
                    'java', filepath, lineno, line, desc, fix, examples or {}, refs or []))

        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith(('//', '/*', '*')):
                continue

            # Weak MessageDigest
            if re.search(r'MessageDigest\.getInstance\s*\(\s*"(MD5|SHA-1|SHA1)"', line):
                add('CRYPTO-001', 'Weak Hash Algorithm',
                    'CRYPTOGRAPHIC_FAILURE', 'CWE-327', 'A02:2021', 'HIGH',
                    lineno, line,
                    'MD5/SHA-1 are broken for security use.',
                    'Use SHA-256 or better. For passwords, use BCrypt/Argon2.',
                    {'java': 'MessageDigest.getInstance("SHA-256")'},
                    ['https://cwe.mitre.org/data/definitions/327.html'])

            # printStackTrace (info disclosure)
            if re.search(r'\.printStackTrace\s*\(', line):
                add('LOG-003', 'Stack Trace Exposed',
                    'INFORMATION_DISCLOSURE', 'CWE-209', 'A05:2021', 'MEDIUM',
                    lineno, line,
                    'printStackTrace() may expose sensitive implementation details in production.',
                    'Log exceptions via a logging framework; never print stack traces to user-facing output.',
                    {'java': "logger.error(\"Operation failed\", e);"},
                    ['https://cwe.mitre.org/data/definitions/209.html'])

        return findings

    def _check_rust(self, lines, filepath, seen):
        findings = []

        def add(vid, name, cat, cwe, owasp, sev, lineno, line, desc, fix, examples=None, refs=None):
            key = (vid, lineno, filepath)
            if key not in seen:
                seen.add(key)
                findings.append(_make_finding(vid, name, cat, cwe, owasp, sev,
                    'rust', filepath, lineno, line, desc, fix, examples or {}, refs or []))

        in_unsafe = False
        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith('//'):
                continue

            if re.search(r'\bunsafe\s*\{', line):
                in_unsafe = True
                add('RUST-UNSAFE-001', 'Rust unsafe Block',
                    'MEMORY_SAFETY', 'CWE-119', 'A04:2021', 'MEDIUM',
                    lineno, line,
                    'An unsafe block bypasses Rust memory-safety guarantees. Code inside may '
                    'dereference raw pointers, cause data races, or invoke undefined behaviour.',
                    'Minimise unsafe blocks. Document the invariants that make the code safe. '
                    'Prefer safe abstractions (e.g., Vec, slice) and audit every unsafe block.',
                    {'rust': '// If unavoidable, encapsulate in a dedicated safe wrapper function\n'
                             '// and add a SAFETY comment explaining the invariants.'},
                    ['https://doc.rust-lang.org/reference/unsafe-keyword.html',
                     'https://cwe.mitre.org/data/definitions/119.html'])

            # Raw pointer dereference (*ptr or *mut ptr) while inside or on an unsafe line
            if (in_unsafe or re.search(r'\bunsafe\b', line)):
                if re.search(r'\*\s*(mut\s+)?\w+\b', line) and not re.search(r'//.*\*', line):
                    add('RUST-RAW-PTR-001', 'Rust Raw Pointer Dereference',
                        'MEMORY_SAFETY', 'CWE-476', 'A04:2021', 'HIGH',
                        lineno, line,
                        'Raw pointer dereference inside an unsafe context — potential null or '
                        'dangling pointer, use-after-free, or buffer overread.',
                        'Validate the pointer is non-null before dereferencing. '
                        'Prefer safe Rust references (`&T`, `&mut T`) over raw pointers.',
                        {},
                        ['https://cwe.mitre.org/data/definitions/476.html'])

            if '}' in line and in_unsafe:
                in_unsafe = False

        return findings

    def _check_c_cpp(self, lines, filepath, seen):
        findings = []
        lang = 'cpp' if filepath.endswith(('.cpp', '.cc', '.cxx', '.hpp', '.hh')) else 'c'

        def add(vid, name, cat, cwe, owasp, sev, lineno, line, desc, fix, examples=None, refs=None):
            key = (vid, lineno, filepath)
            if key not in seen:
                seen.add(key)
                findings.append(_make_finding(vid, name, cat, cwe, owasp, sev,
                    lang, filepath, lineno, line, desc, fix, examples or {}, refs or []))

        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith(('//', '/*', '*')):
                continue

            if re.search(r'\bgets\s*\(', line):
                add('C-OVERFLOW-001', 'Dangerous Function: gets()',
                    'BUFFER_OVERFLOW', 'CWE-120', 'A04:2021', 'CRITICAL',
                    lineno, line,
                    'gets() reads from stdin with no length limit — the canonical stack buffer '
                    'overflow vector, removed from C11.',
                    'Replace with fgets(buf, sizeof(buf), stdin).',
                    {'c': 'fgets(buf, sizeof(buf), stdin);'},
                    ['https://cwe.mitre.org/data/definitions/120.html'])

            if re.search(r'\b(strcpy|strcat)\s*\(', line):
                add('C-OVERFLOW-002', 'Dangerous Function: strcpy()/strcat()',
                    'BUFFER_OVERFLOW', 'CWE-120', 'A04:2021', 'HIGH',
                    lineno, line,
                    'strcpy/strcat do not check destination buffer size and may overflow.',
                    'Use strncpy(dst, src, sizeof(dst)-1) with explicit null termination, or strncat().',
                    {'c': 'strncpy(dst, src, sizeof(dst) - 1);\ndst[sizeof(dst) - 1] = \'\\0\';'},
                    ['https://cwe.mitre.org/data/definitions/120.html'])

            # flag sprintf but not snprintf
            if re.search(r'\bv?sprintf\s*\(', line) and not re.search(r'\bv?snprintf\s*\(', line):
                add('C-OVERFLOW-003', 'Dangerous Function: sprintf()/vsprintf()',
                    'BUFFER_OVERFLOW', 'CWE-120', 'A04:2021', 'HIGH',
                    lineno, line,
                    'sprintf/vsprintf write formatted output without a length limit, '
                    'overflowing fixed-size destination buffers.',
                    'Use snprintf(buf, sizeof(buf), fmt, ...) which always null-terminates '
                    'and never exceeds the given size.',
                    {'c': 'snprintf(buf, sizeof(buf), "%s", input);'},
                    ['https://cwe.mitre.org/data/definitions/120.html'])

            # scanf with %s and no explicit width (e.g., %s but not %127s)
            if re.search(r'\bscanf\s*\(\s*"[^"]*(?<!\d)%s', line):
                add('C-OVERFLOW-004', 'Dangerous Function: scanf() Unbounded %s',
                    'BUFFER_OVERFLOW', 'CWE-120', 'A04:2021', 'HIGH',
                    lineno, line,
                    'scanf with %s reads an unlimited string from input — classic buffer overflow.',
                    'Specify a field width: scanf("%127s", buf) for a 128-byte buffer.',
                    {'c': 'scanf("%127s", buf);'},
                    ['https://cwe.mitre.org/data/definitions/120.html'])

            # Integer overflow in malloc/alloca size arithmetic
            if re.search(r'\b(malloc|alloca)\s*\(\s*\w+\s*\*\s*\w+', line):
                add('C-INTOVERFLOW-001', 'Integer Overflow in malloc() Size',
                    'INTEGER_OVERFLOW', 'CWE-190', 'A04:2021', 'HIGH',
                    lineno, line,
                    'Multiplication of two variables inside malloc() may overflow, '
                    'producing an undersized allocation and subsequent heap corruption.',
                    'Use calloc(count, sizeof(T)) which checks for overflow internally.',
                    {'c': 'buf = calloc(count, sizeof(struct item));\nif (!buf) abort();'},
                    ['https://cwe.mitre.org/data/definitions/190.html'])

            # Integer overflow in C++ new[]
            if re.search(r'\bnew\s+\w[\w<>*]*\s*\[\s*\w+\s*\*\s*\w+', line):
                add('CPP-INTOVERFLOW-001', 'Integer Overflow in new[] Size',
                    'INTEGER_OVERFLOW', 'CWE-190', 'A04:2021', 'HIGH',
                    lineno, line,
                    'new[] size computed by multiplication may overflow an integer type, '
                    'allocating less memory than expected.',
                    'Prefer std::vector<T>(count) which manages sizing safely.',
                    {'cpp': 'std::vector<Item> items(count);  // safe alternative'},
                    ['https://cwe.mitre.org/data/definitions/190.html'])

        return findings

    def _check_go(self, lines, filepath, seen):
        findings = []

        def add(vid, name, cat, cwe, owasp, sev, lineno, line, desc, fix, examples=None, refs=None):
            key = (vid, lineno, filepath)
            if key not in seen:
                seen.add(key)
                findings.append(_make_finding(vid, name, cat, cwe, owasp, sev,
                    'go', filepath, lineno, line, desc, fix, examples or {}, refs or []))

        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith(('//', '/*', '*')):
                continue

            # SQL string formatting
            if re.search(r'(?:db|tx|DB)\.(Query|QueryRow|Exec)\s*\(\s*fmt\.Sprintf', line):
                add('GO-SQLI-001', 'Go SQL Query via fmt.Sprintf (SQL Injection)',
                    'INJECTION', 'CWE-89', 'A03:2021', 'CRITICAL', lineno, line,
                    'Building SQL queries with fmt.Sprintf and user-controlled data allows SQL injection. '
                    'The entire query is passed as a single string with no parameterization.',
                    'Use database/sql prepared statements with placeholders: db.Query("SELECT * FROM users WHERE id=?", id)',
                    {'go': 'rows, err := db.Query("SELECT name FROM users WHERE id = ?", userID)'},
                    ['https://cwe.mitre.org/data/definitions/89.html'])

            # Weak random
            if re.search(r'rand\.(?:Intn|Float64|Seed|New)\s*\(', line) and 'crypto' not in ''.join(lines[:20]):
                add('GO-RAND-001', 'Go Weak Pseudo-Random Number (math/rand)',
                    'CRYPTOGRAPHIC_FAILURE', 'CWE-338', 'A02:2021', 'HIGH', lineno, line,
                    'math/rand is a deterministic PRNG. Values are predictable once the seed is known. '
                    'Never use for tokens, passwords, keys, or CSRF values.',
                    'Use crypto/rand: n, err := rand.Int(rand.Reader, max)',
                    {'go': 'import "crypto/rand"\nn, err := rand.Int(rand.Reader, big.NewInt(100))'},
                    ['https://cwe.mitre.org/data/definitions/338.html'])

            # TLS skip verify
            if re.search(r'InsecureSkipVerify\s*:\s*true', line):
                add('GO-TLS-001', 'Go TLS Certificate Verification Disabled',
                    'CRYPTOGRAPHIC_FAILURE', 'CWE-295', 'A02:2021', 'HIGH', lineno, line,
                    'InsecureSkipVerify: true disables TLS certificate validation, making the connection '
                    'vulnerable to man-in-the-middle attacks.',
                    'Remove InsecureSkipVerify. Use x509.CertPool for custom CA bundles.',
                    {'go': 'tlsCfg := &tls.Config{RootCAs: certPool}'},
                    ['https://cwe.mitre.org/data/definitions/295.html'])

            # Command injection via shell
            if re.search(r'exec\.Command\s*\(\s*"(?:sh|bash|cmd\.exe|powershell)"\s*,\s*"-c"', line):
                add('GO-CMDI-001', 'Go Command Injection via Shell -c',
                    'INJECTION', 'CWE-78', 'A03:2021', 'CRITICAL', lineno, line,
                    'Passing user input to sh -c or bash -c executes it as shell code, allowing '
                    'command injection.',
                    'Pass arguments as a slice: exec.Command("ls", "-la", sanitizedPath)',
                    {},
                    ['https://cwe.mitre.org/data/definitions/78.html'])

            # Hardcoded credentials
            if re.search(r'(?i)(?:password|secret|apiKey|token)\s*:?=\s*"[^"]{8,}"', line):
                if not re.search(r'(?:os\.Getenv|viper\.|config\.)', line):
                    add('GO-CRED-001', 'Go Hardcoded Credential',
                        'SENSITIVE_DATA', 'CWE-798', 'A02:2021', 'CRITICAL', lineno, line,
                        'Hardcoded credentials in Go source are readable by anyone with repository access.',
                        'Load secrets from environment variables: os.Getenv("SECRET_KEY")',
                        {'go': 'password := os.Getenv("DB_PASSWORD")'},
                        ['https://cwe.mitre.org/data/definitions/798.html'])

            # path traversal
            if re.search(r'filepath\.Join\s*\([^)]*(?:r\.|req\.|c\.|query|param|Param)', line):
                add('GO-PATH-001', 'Go Path Traversal via filepath.Join with User Input',
                    'PATH_TRAVERSAL', 'CWE-22', 'A01:2021', 'HIGH', lineno, line,
                    'filepath.Join does not sanitize ".." components from user input, allowing traversal outside the base directory.',
                    'Use filepath.Clean and verify the result starts with the allowed base: strings.HasPrefix(clean, base)',
                    {'go': 'clean := filepath.Clean(filepath.Join(base, userPath))\nif !strings.HasPrefix(clean, base) { return errors.New("path traversal") }'},
                    ['https://cwe.mitre.org/data/definitions/22.html'])

            # text/template (not html-safe)
            if re.search(r'text/template', line):
                add('GO-XSS-001', 'Go text/template Used Instead of html/template (XSS Risk)',
                    'XSS', 'CWE-79', 'A03:2021', 'HIGH', lineno, line,
                    'text/template does not HTML-escape output. When rendering HTML, use html/template '
                    'which auto-escapes all values.',
                    'Replace "text/template" import with "html/template" for any HTTP response rendering.',
                    {'go': 'import "html/template"'},
                    ['https://cwe.mitre.org/data/definitions/79.html'])

            # MD5/SHA1
            if re.search(r'"crypto/(?:md5|sha1)"', line):
                algo = 'MD5' if 'md5' in line else 'SHA1'
                add(f'GO-CRYPTO-00{"1" if algo=="MD5" else "2"}',
                    f'Go {algo} Cryptographic Hash Used',
                    'CRYPTOGRAPHIC_FAILURE', 'CWE-327', 'A02:2021', 'HIGH', lineno, line,
                    f'{algo} is cryptographically broken. Do not use for password hashing, certificates, or integrity checking.',
                    'Use SHA-256 (crypto/sha256) or SHA-3 for integrity. For passwords, use bcrypt or argon2.',
                    {'go': 'import "crypto/sha256"\nh := sha256.Sum256(data)'},
                    ['https://cwe.mitre.org/data/definitions/327.html'])

        return findings

    def _check_ruby(self, lines, filepath, seen):
        findings = []

        def add(vid, name, cat, cwe, owasp, sev, lineno, line, desc, fix, examples=None, refs=None):
            key = (vid, lineno, filepath)
            if key not in seen:
                seen.add(key)
                findings.append(_make_finding(vid, name, cat, cwe, owasp, sev,
                    'ruby', filepath, lineno, line, desc, fix, examples or {}, refs or []))

        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith('#'):
                continue

            # eval with user input
            if re.search(r'\b(?:eval|instance_eval|class_eval|module_eval)\s*\(?\s*(?:params|request|gets|user_input)', line):
                add('RUBY-EVAL-001', 'Ruby eval() with User-Controlled Input (RCE)',
                    'INJECTION', 'CWE-95', 'A03:2021', 'CRITICAL', lineno, line,
                    'Calling eval() with user-controlled input executes arbitrary Ruby code.',
                    'Never pass user input to eval. Use whitelisted method dispatch instead.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/95.html'])

            # system/exec injection
            if re.search(r'(?:`|system|exec|spawn)\s*[\("]\s*(?:#\{(?:params|request)|params\[|request\.)', line):
                add('RUBY-CMDI-001', 'Ruby Command Injection via system/exec/backtick',
                    'INJECTION', 'CWE-78', 'A03:2021', 'CRITICAL', lineno, line,
                    'Interpolating user-controlled variables into shell commands enables command injection.',
                    'Use array form of system/exec: system("ls", "-la", user_path) which bypasses the shell.',
                    {'ruby': 'system("ls", "-la", sanitized_path)  # array form — no shell expansion'},
                    ['https://cwe.mitre.org/data/definitions/78.html'])

            # YAML.load unsafe
            if re.search(r'YAML\.load\s*\(', line) and not re.search(r'safe_load|YAML::safe', line):
                add('RUBY-YAML-001', 'Ruby Unsafe YAML.load() (Deserialization RCE)',
                    'DESERIALIZATION', 'CWE-502', 'A08:2021', 'HIGH', lineno, line,
                    'YAML.load() can deserialize arbitrary Ruby objects. Attacker-controlled YAML '
                    'can instantiate dangerous classes and execute code.',
                    'Use YAML.safe_load() which only creates basic Ruby types.',
                    {'ruby': 'data = YAML.safe_load(user_yaml)'},
                    ['https://cwe.mitre.org/data/definitions/502.html'])

            # Marshal.load
            if re.search(r'Marshal\.load\s*\(', line):
                add('RUBY-MARSHAL-001', 'Ruby Marshal.load() Unsafe Deserialization',
                    'DESERIALIZATION', 'CWE-502', 'A08:2021', 'HIGH', lineno, line,
                    'Marshal.load deserializes arbitrary Ruby objects. With attacker-controlled data, '
                    'this allows code execution via gadget chains.',
                    'Never deserialize untrusted data with Marshal. Use JSON for data interchange.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/502.html'])

            # Rails SQL injection via where string interpolation
            if re.search(r'\.where\s*\(\s*"[^"]*#\{', line):
                add('RUBY-SQLI-001', 'Rails SQL Injection via String Interpolation in where()',
                    'INJECTION', 'CWE-89', 'A03:2021', 'CRITICAL', lineno, line,
                    'String interpolation inside where() bypasses parameterization and allows SQL injection.',
                    'Use placeholder syntax: where("name = ?", params[:name]) or hash syntax: where(name: params[:name])',
                    {'ruby': 'User.where("email = ?", params[:email])  # safe parameterized'},
                    ['https://cwe.mitre.org/data/definitions/89.html'])

            # skip_before_action auth bypass
            if re.search(r'skip_before_action\s*:(?:require_login|authenticate|auth)', line):
                add('RUBY-AUTH-BYPASS-001', 'Rails Auth Check Skipped (skip_before_action)',
                    'BROKEN_ACCESS_CONTROL', 'CWE-284', 'A01:2021', 'HIGH', lineno, line,
                    'Skipping an authentication before_action removes the auth check for all actions '
                    'in the controller, potentially exposing protected functionality.',
                    'Audit each skip_before_action. If needed for specific actions, use only: or except: constraints.',
                    {'ruby': 'skip_before_action :require_login, only: [:public_action]'},
                    ['https://owasp.org/www-project-top-ten/'])

            # VERIFY_NONE
            if re.search(r'OpenSSL::SSL::VERIFY_NONE', line):
                add('RUBY-TLS-001', 'Ruby OpenSSL SSL Verification Disabled',
                    'CRYPTOGRAPHIC_FAILURE', 'CWE-295', 'A02:2021', 'HIGH', lineno, line,
                    'Setting VERIFY_NONE disables certificate validation, enabling MITM attacks.',
                    'Remove VERIFY_NONE. Use verify_mode = OpenSSL::SSL::VERIFY_PEER (the default).',
                    {},
                    ['https://cwe.mitre.org/data/definitions/295.html'])

            # html_safe with user input
            if re.search(r'(?:params|request\.|user_input)[^\n]*\.html_safe', line):
                add('RUBY-XSS-001', 'Ruby html_safe with User Input (XSS)',
                    'XSS', 'CWE-79', 'A03:2021', 'HIGH', lineno, line,
                    'Calling html_safe on user input disables Rails auto-escaping, injecting raw HTML/JS.',
                    'Never call html_safe on user input. Use sanitize() if HTML is needed.',
                    {'ruby': 'sanitize(params[:description], tags: %w[p br])  # safe subset'},
                    ['https://cwe.mitre.org/data/definitions/79.html'])

        return findings

    def _check_csharp(self, lines, filepath, seen):
        findings = []

        def add(vid, name, cat, cwe, owasp, sev, lineno, line, desc, fix, examples=None, refs=None):
            key = (vid, lineno, filepath)
            if key not in seen:
                seen.add(key)
                findings.append(_make_finding(vid, name, cat, cwe, owasp, sev,
                    'csharp', filepath, lineno, line, desc, fix, examples or {}, refs or []))

        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith('//'):
                continue

            # SqlCommand with string concat
            if re.search(r'CommandText\s*[+]=|new\s+SqlCommand\s*\([^)]*\+', line):
                add('CS-SQLI-001', 'C# SQL Injection via String Concatenation',
                    'INJECTION', 'CWE-89', 'A03:2021', 'CRITICAL', lineno, line,
                    'Building SQL command text with string concatenation allows SQL injection.',
                    'Use SqlCommand with parameters: cmd.Parameters.AddWithValue("@id", userId)',
                    {'csharp': 'cmd.CommandText = "SELECT * FROM users WHERE id=@id";\ncmd.Parameters.AddWithValue("@id", userId);'},
                    ['https://cwe.mitre.org/data/definitions/89.html'])

            # BinaryFormatter deserialization
            if re.search(r'\bBinaryFormatter\s*\(\s*\)', line):
                add('CS-DESER-001', 'C# BinaryFormatter Deserialization (RCE Risk)',
                    'DESERIALIZATION', 'CWE-502', 'A08:2021', 'CRITICAL', lineno, line,
                    'BinaryFormatter is unsafe for deserializing untrusted data — removed in .NET 7+. '
                    'Attackers can construct gadget chains that execute code during deserialization.',
                    'Migrate to System.Text.Json or MessagePack. Never deserialize untrusted binary data.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/502.html'])

            # Response.Write XSS
            if re.search(r'Response\.Write\s*\([^)]*(?:Request|QueryString|Form|Params|HttpContext)', line):
                add('CS-XSS-001', 'C# XSS via Response.Write with Request Data',
                    'XSS', 'CWE-79', 'A03:2021', 'HIGH', lineno, line,
                    'Writing unencoded request data directly to the response allows cross-site scripting.',
                    'HTML-encode output: HttpUtility.HtmlEncode(value) before writing to Response.',
                    {'csharp': 'Response.Write(HttpUtility.HtmlEncode(Request.QueryString["q"]));'},
                    ['https://cwe.mitre.org/data/definitions/79.html'])

            # ValidateAntiForgeryToken missing
            if re.search(r'\[HttpPost\]', line):
                # Check next 3 lines for the attribute
                context = ''.join(lines[lineno:min(lineno+3, len(lines))])
                if not re.search(r'ValidateAntiForgeryToken', context):
                    add('CS-CSRF-001', 'C# POST Action Missing [ValidateAntiForgeryToken]',
                        'CSRF', 'CWE-352', 'A01:2021', 'HIGH', lineno, line,
                        '[HttpPost] action without [ValidateAntiForgeryToken] is vulnerable to CSRF.',
                        'Add [ValidateAntiForgeryToken] attribute above every [HttpPost] action.',
                        {'csharp': '[HttpPost]\n[ValidateAntiForgeryToken]\npublic ActionResult Update(Model m) { }'},
                        ['https://cwe.mitre.org/data/definitions/352.html'])

            # Path traversal
            if re.search(r'(?:File\.ReadAllText|File\.WriteAllText|File\.Open)\s*\([^)]*(?:Request|QueryString|Form|Params)', line):
                add('CS-PATH-001', 'C# Path Traversal via Request Data in File Operation',
                    'PATH_TRAVERSAL', 'CWE-22', 'A01:2021', 'HIGH', lineno, line,
                    'Using request data directly in file paths allows path traversal attacks.',
                    'Use Path.GetFullPath and verify result starts within allowed base directory.',
                    {'csharp': 'var full = Path.GetFullPath(Path.Combine(baseDir, userPath));\nif (!full.StartsWith(baseDir)) throw new SecurityException();'},
                    ['https://cwe.mitre.org/data/definitions/22.html'])

            # Certificate validation bypass
            if re.search(r'ServerCertificateValidationCallback\s*=\s*\([^)]*\)\s*=>\s*true', line):
                add('CS-TLS-001', 'C# TLS Certificate Validation Bypassed',
                    'CRYPTOGRAPHIC_FAILURE', 'CWE-295', 'A02:2021', 'HIGH', lineno, line,
                    'Returning true from ServerCertificateValidationCallback disables all certificate '
                    'validation, making TLS connections vulnerable to MITM.',
                    'Remove the callback or implement proper chain and hostname validation.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/295.html'])

            # DES/3DES
            if re.search(r'(?:DESCryptoServiceProvider|TripleDESCryptoServiceProvider)\s*\(\s*\)', line):
                add('CS-CRYPTO-001', 'C# DES/3DES Cipher Used (Weak)',
                    'CRYPTOGRAPHIC_FAILURE', 'CWE-327', 'A02:2021', 'HIGH', lineno, line,
                    'DES uses 56-bit keys (broken). 3DES is deprecated and vulnerable to Sweet32. '
                    'Both are too slow and weak for modern use.',
                    'Use AES-256-GCM: Aes.Create() with mode = CipherMode.GCM.',
                    {'csharp': 'using var aes = Aes.Create();\naes.KeySize = 256;\naes.Mode = CipherMode.CBC;'},
                    ['https://cwe.mitre.org/data/definitions/327.html'])

            # LDAP injection
            if re.search(r'DirectorySearcher\s*\([^)]*\+[^)]*(?:Request|QueryString|Form)', line):
                add('CS-LDAP-001', 'C# LDAP Injection via DirectorySearcher',
                    'INJECTION', 'CWE-90', 'A03:2021', 'HIGH', lineno, line,
                    'Concatenating user input into LDAP filter strings allows LDAP injection, '
                    'potentially bypassing authentication or enumerating directory entries.',
                    'Use LDAP encoding: SecurityElement.Escape(userInput) before inserting into filters.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/90.html'])

        return findings

    def _check_shell(self, lines, filepath, seen):
        findings = []

        def add(vid, name, cat, cwe, owasp, sev, lineno, line, desc, fix, examples=None, refs=None):
            key = (vid, lineno, filepath)
            if key not in seen:
                seen.add(key)
                findings.append(_make_finding(vid, name, cat, cwe, owasp, sev,
                    'shell', filepath, lineno, line, desc, fix, examples or {}, refs or []))

        has_set_e = any(re.search(r'\bset\s+-[A-Za-z]*e', l) for l in lines[:20])

        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith('#'):
                continue

            # eval with variable
            if re.search(r'\beval\s+["\$`]', line):
                add('SH-EVAL-001', 'Shell eval with Variable (Command Injection Risk)',
                    'INJECTION', 'CWE-78', 'A03:2021', 'CRITICAL', lineno, line,
                    'eval executes its argument as shell code. If the argument contains user-controlled '
                    'data, arbitrary commands can be injected.',
                    'Avoid eval entirely. Use arrays and parameter expansion to pass complex values.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/78.html'])

            # curl/wget pipe to bash
            if re.search(r'(?:curl|wget)[^\n]*\|\s*(?:bash|sh)\b', line):
                add('SH-CURLBASH-001', 'Shell curl/wget Piped Directly to Bash',
                    'SUPPLY_CHAIN', 'CWE-494', 'A06:2021', 'CRITICAL', lineno, line,
                    'Piping a remote script directly to bash executes unreviewed remote code. '
                    'If the download URL is compromised or MITM-intercepted, malicious code runs.',
                    'Download to a file first, review/verify checksum, then execute.',
                    {'shell': 'curl -fsSL https://example.com/install.sh -o install.sh\nsha256sum -c checksums.txt\nbash install.sh'},
                    ['https://cwe.mitre.org/data/definitions/494.html'])

            # chmod 777
            if re.search(r'chmod\s+(?:0?777|[ao]\+[rwx]+)\s', line):
                add('SH-CHMOD777-001', 'Shell chmod 777 World-Writable Permission',
                    'SECURITY_MISCONFIGURATION', 'CWE-732', 'A05:2021', 'HIGH', lineno, line,
                    'Setting world-writable permissions allows any user to modify the file, '
                    'enabling privilege escalation or backdoor injection.',
                    'Grant only the minimum permissions required: chmod 755 for executables, 644 for data files.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/732.html'])

            # Hardcoded credentials
            if re.search(r'(?i)(?:PASSWORD|SECRET|API_KEY|TOKEN|PASSWD)\s*=\s*["\'][^"\']{6,}["\']', line):
                if not re.search(r'(?:\$\(|`|example|placeholder|your_|<)', line):
                    add('SH-CRED-001', 'Shell Hardcoded Credential in Script',
                        'SENSITIVE_DATA', 'CWE-798', 'A02:2021', 'CRITICAL', lineno, line,
                        'Credentials hardcoded in shell scripts are visible in process listings and '
                        'version control history.',
                        'Load secrets from environment variables or a secrets manager. '
                        'Use: PASSWORD=$(cat /run/secrets/db_pass) or read from environment.',
                        {},
                        ['https://cwe.mitre.org/data/definitions/798.html'])

            # rm -rf with variable
            if re.search(r'\brm\s+-[Rrfv]*r[Rrfv]*\s+["$]', line):
                add('SH-RMRF-001', 'Shell rm -rf with Variable (Dangerous Deletion)',
                    'SECURITY_MISCONFIGURATION', 'CWE-73', 'A05:2021', 'HIGH', lineno, line,
                    'rm -rf with an unquoted or user-controlled variable can delete unintended paths '
                    'if the variable is empty or contains glob characters.',
                    'Always quote variables: rm -rf "${dir:?variable is unset}". '
                    'Validate the path before deletion.',
                    {'shell': 'rm -rf "${target_dir:?path variable is empty}"'},
                    ['https://cwe.mitre.org/data/definitions/73.html'])

            # base64 decode and execute
            if re.search(r'base64\s+(?:--?decode|-d)[^\n]*\|\s*(?:bash|sh)', line):
                add('SH-OBFUSC-001', 'Shell Base64-Decoded Payload Executed (Obfuscation)',
                    'INJECTION', 'CWE-78', 'A03:2021', 'CRITICAL', lineno, line,
                    'Decoding base64 and piping to bash is a common obfuscation technique for '
                    'malicious payloads and webshell launchers.',
                    'Review the decoded content. Legitimate scripts do not need base64 obfuscation.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/78.html'])

            # Private key material
            if re.search(r'-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH)\s+PRIVATE\s+KEY-----', line):
                add('SH-KEY-001', 'Private Key Material Embedded in Shell Script',
                    'SENSITIVE_DATA', 'CWE-312', 'A02:2021', 'CRITICAL', lineno, line,
                    'An RSA/EC private key is embedded in a shell script. Anyone with script access '
                    'can extract and use the key.',
                    'Store private keys in a secrets manager or hardware security module. '
                    'Never embed them in scripts or source code.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/312.html'])

        return findings
