"""
VulnScan Pro – Semantic Analyzer
Framework-aware route extraction, cross-function taint tracking, and deep AST analysis.
Complements the regex-based patterns_db with structural understanding of code.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .analyzer import _make_finding


# ─────────────────────────────────────────────────────────────────────────────
# Route extraction — Flask, Django, FastAPI, Express (regex-based for JS)
# ─────────────────────────────────────────────────────────────────────────────

class RouteInfo:
    __slots__ = ('method', 'path', 'handler', 'line', 'decorators', 'auth_protected')

    def __init__(self, method: str, path: str, handler: str, line: int,
                 decorators: List[str], auth_protected: bool):
        self.method = method
        self.path = path
        self.handler = handler
        self.line = line
        self.decorators = decorators
        self.auth_protected = auth_protected


# Decorator names that indicate authentication / authorization enforcement
_AUTH_DECORATOR_PATTERNS = re.compile(
    r'(?i)(login_required|permission_required|require_http_methods|'
    r'requires_auth|jwt_required|token_required|auth_required|'
    r'authenticated|authorize|authenticated_user|check_auth|'
    r'api_key_required|oauth_required|requires_permission|'
    r'role_required|admin_required|staff_required)',
)

# Sensitive path segments that suggest protected functionality
_SENSITIVE_PATH_SEGMENTS = re.compile(
    r'(?i)/(admin|dashboard|settings|profile|account|payment|order|'
    r'invoice|report|user|users|config|secret|private|internal|'
    r'manage|management|api/v\d+/(admin|user|secret|private))',
)

# Auth middleware patterns in route definitions (Flask/Express)
_AUTH_MIDDLEWARE_PATTERNS = re.compile(
    r'(?i)(before_request|middleware|auth_middleware|authenticate|'
    r'verify_token|check_permission|require_auth)',
)


class ApiEndpointExtractor:
    """
    Extracts HTTP route definitions from Python source and identifies
    endpoints that handle sensitive operations without apparent auth protection.
    """

    def __init__(self):
        self.routes: List[RouteInfo] = []

    def extract_from_source(self, source: str, filepath: str) -> List[RouteInfo]:
        self.routes = []
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return []

        # Walk all function definitions looking for route decorators
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue

            route_info = self._extract_route_from_function(node)
            if route_info:
                self.routes.append(route_info)

        return self.routes

    def _extract_route_from_function(self, node) -> Optional[RouteInfo]:
        decorators = node.decorator_list
        if not decorators:
            return None

        route_path = None
        http_methods: List[str] = []
        decorator_names: List[str] = []
        auth_protected = False

        for dec in decorators:
            dec_str = self._decorator_to_str(dec)
            decorator_names.append(dec_str)

            if _AUTH_DECORATOR_PATTERNS.search(dec_str):
                auth_protected = True

            # Flask: @app.route('/path', methods=['GET','POST'])
            # or @blueprint.route(...)
            if re.search(r'\.route\s*\(', dec_str):
                path, methods = self._parse_route_call(dec)
                if path:
                    route_path = path
                    http_methods = methods or ['GET']

            # FastAPI: @app.get('/path'), @router.post('/path'), etc.
            elif re.search(r'\.(get|post|put|patch|delete|head|options)\s*\(', dec_str, re.I):
                m = re.search(r'\.(get|post|put|patch|delete|head|options)\s*\((["\'])(.*?)\2', dec_str, re.I)
                if m:
                    route_path = m.group(3)
                    http_methods = [m.group(1).upper()]

            # Django: @api_view(['GET', 'POST'])
            elif re.search(r'api_view\s*\(', dec_str):
                methods = re.findall(r'["\']([A-Z]+)["\']', dec_str)
                http_methods = methods or ['GET']

        # Check function body for auth middleware calls
        if not auth_protected:
            auth_protected = self._body_has_auth_check(node)

        if not route_path:
            return None

        method_str = ','.join(http_methods) if http_methods else 'GET'
        return RouteInfo(
            method=method_str,
            path=route_path,
            handler=node.name,
            line=node.lineno,
            decorators=decorator_names,
            auth_protected=auth_protected,
        )

    def _parse_route_call(self, dec_node) -> Tuple[Optional[str], List[str]]:
        path: Optional[str] = None
        methods: List[str] = []
        try:
            call = dec_node if isinstance(dec_node, ast.Call) else None
            if call is None:
                return None, []
            # First positional arg is the path
            if call.args:
                first = call.args[0]
                if isinstance(first, ast.Constant):
                    path = str(first.value)
            # keyword args: methods=[...]
            for kw in call.keywords:
                if kw.arg == 'methods' and isinstance(kw.value, ast.List):
                    for elt in kw.value.elts:
                        if isinstance(elt, ast.Constant):
                            methods.append(str(elt.value).upper())
        except Exception:
            pass
        return path, methods

    def _decorator_to_str(self, node) -> str:
        try:
            if isinstance(node, ast.Name):
                return node.id
            if isinstance(node, ast.Attribute):
                return f'{self._decorator_to_str(node.value)}.{node.attr}'
            if isinstance(node, ast.Call):
                func_str = self._decorator_to_str(node.func)
                # Include first string arg in representation
                args_str = ''
                if node.args and isinstance(node.args[0], ast.Constant):
                    args_str = f'("{node.args[0].value}"'
                    for kw in node.keywords:
                        if kw.arg == 'methods':
                            args_str += f', methods={ast.unparse(kw.value)}'
                    args_str += ')'
                return f'{func_str}{args_str}'
        except Exception:
            pass
        return ''

    def _body_has_auth_check(self, func_node) -> bool:
        for node in ast.walk(func_node):
            if isinstance(node, ast.Call):
                call_str = ''
                try:
                    if isinstance(node.func, ast.Attribute):
                        call_str = node.func.attr
                    elif isinstance(node.func, ast.Name):
                        call_str = node.func.id
                except Exception:
                    pass
                if call_str and _AUTH_MIDDLEWARE_PATTERNS.search(call_str):
                    return True
            # Check for `if current_user.is_authenticated` style guards
            if isinstance(node, ast.If):
                try:
                    test_str = ast.unparse(node.test)
                    if _AUTH_DECORATOR_PATTERNS.search(test_str):
                        return True
                except Exception:
                    pass
        return False


# ─────────────────────────────────────────────────────────────────────────────
# Cross-function taint tracker
# ─────────────────────────────────────────────────────────────────────────────

class CrossFileTaintTracker:
    """
    Tracks taint flowing from user-controlled sources, through function
    call chains, to dangerous sinks — even across multiple functions.
    Operates on a single Python module (AST).
    """

    TAINT_SOURCES = frozenset({
        'request', 'args', 'form', 'json', 'data', 'cookies', 'headers',
        'params', 'environ', 'query_string', 'values', 'files', 'get_json',
        'get_data', 'input', 'argv', 'environ', 'getenv',
    })

    DANGEROUS_SINKS = {
        # (sink_name, finding_id, severity, description, fix)
        'execute':   ('TAINT-SQL-001', 'CRITICAL',
                      'Tainted data flows into a database execute() call — SQL injection risk.',
                      'Use parameterized queries with placeholders (?/%s), never string-format SQL.'),
        'raw':       ('TAINT-SQL-002', 'CRITICAL',
                      'Tainted data used in a Django raw() query.',
                      'Use parameterized queries.'),
        'eval':      ('TAINT-EVAL-001', 'CRITICAL',
                      'Tainted data reaches eval() — arbitrary code execution.',
                      'Never eval() user input. Use ast.literal_eval() for safe deserialization.'),
        'exec':      ('TAINT-EXEC-001', 'CRITICAL',
                      'Tainted data reaches exec() — arbitrary code execution.',
                      'Never exec() user input.'),
        'system':    ('TAINT-CMD-001', 'CRITICAL',
                      'Tainted data reaches os.system() — command injection.',
                      'Use subprocess with a list of arguments, never shell=True with user input.'),
        'popen':     ('TAINT-CMD-002', 'CRITICAL',
                      'Tainted data reaches popen() — command injection.',
                      'Use subprocess.run with shell=False and a pre-validated argument list.'),
        'run':       ('TAINT-CMD-003', 'HIGH',
                      'Tainted data may reach subprocess.run() — potential command injection.',
                      'Pass arguments as a list, not a string. Never set shell=True with user data.'),
        'render':    ('TAINT-SSTI-001', 'HIGH',
                      'Tainted data passed to a template render() call — possible SSTI.',
                      'Never pass raw user input as template code. Use a context dictionary.'),
        'render_template_string': ('TAINT-SSTI-002', 'CRITICAL',
                      'Tainted data passed to render_template_string() — direct SSTI.',
                      'Never render user input as a Jinja2 template.'),
        'open':      ('TAINT-PATH-001', 'HIGH',
                      'Tainted data reaches open() — path traversal or arbitrary file read.',
                      'Validate the path with os.path.realpath and confirm it starts inside allowed directory.'),
        'Markup':    ('TAINT-XSS-001', 'HIGH',
                      'Tainted data wrapped in Markup() disables Jinja2 auto-escaping — XSS risk.',
                      'Do not mark user-controlled data as safe. Use Jinja2 auto-escaping.'),
        'deserialize': ('TAINT-DESER-001', 'HIGH',
                        'Tainted data passed to deserialization — possible object injection.',
                        'Validate and restrict deserialized types. Prefer JSON over pickle.'),
        'loads':     ('TAINT-DESER-002', 'HIGH',
                      'Tainted data passed to pickle.loads() or yaml.load() — deserialization risk.',
                      'Use json.loads() for data. If using yaml, call yaml.safe_load().'),
        'redirect':  ('TAINT-REDIR-001', 'MEDIUM',
                      'Tainted data used in a redirect — potential open redirect.',
                      'Validate redirect URLs against an explicit allowlist of trusted hosts.'),
        'send_file': ('TAINT-PATH-002', 'HIGH',
                      'Tainted data reaches send_file() — path traversal risk.',
                      'Use os.path.basename and validate the resulting path stays within the allowed directory.'),
        'format':    ('TAINT-FMT-001', 'MEDIUM',
                      'Tainted data used in str.format() on a user-supplied template string.',
                      'Use a fixed template string; never allow users to supply the format template.'),
    }

    def __init__(self):
        self._tainted_names: Set[str] = set()
        self._function_taints: Dict[str, Set[str]] = {}
        self._findings: List[Dict] = []

    def analyze(self, source: str, filepath: str) -> List[Dict]:
        self._tainted_names = set()
        self._function_taints = {}
        self._findings = []

        try:
            tree = ast.parse(source)
        except SyntaxError:
            return []

        # First pass: collect taint propagation through function defs
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._analyze_function(node, filepath)

        return self._findings

    def _analyze_function(self, func_node, filepath: str):
        tainted: Set[str] = set()

        # Function parameters that match taint sources (e.g., def view(request, ...))
        for arg in func_node.args.args:
            if arg.arg in self.TAINT_SOURCES:
                tainted.add(arg.arg)

        for node in ast.walk(func_node):
            if isinstance(node, ast.Assign):
                self._track_assignment(node, tainted)
            elif isinstance(node, ast.Call):
                self._check_sink(node, tainted, filepath)

    def _track_assignment(self, assign_node, tainted: Set[str]):
        value_str = ''
        try:
            value_str = ast.unparse(assign_node.value)
        except Exception:
            return

        # Check if any tainted name appears in the right-hand side
        rhs_tainted = any(name in value_str for name in tainted)

        # Also catch attribute access on request: request.args.get('x')
        if re.search(r'\b(request|args|form|json|data|cookies|headers|params)\b', value_str):
            rhs_tainted = True

        if rhs_tainted:
            for target in assign_node.targets:
                try:
                    target_name = ast.unparse(target)
                    tainted.add(target_name)
                except Exception:
                    pass

    def _check_sink(self, call_node: ast.Call, tainted: Set[str], filepath: str):
        sink_name = ''
        try:
            if isinstance(call_node.func, ast.Attribute):
                sink_name = call_node.func.attr
            elif isinstance(call_node.func, ast.Name):
                sink_name = call_node.func.id
        except Exception:
            return

        if sink_name not in self.DANGEROUS_SINKS:
            return

        # Check if any argument to the sink is tainted
        all_args = list(call_node.args) + [kw.value for kw in call_node.keywords]
        for arg in all_args:
            try:
                arg_str = ast.unparse(arg)
            except Exception:
                continue

            if any(name in arg_str for name in tainted) or re.search(
                r'\b(request|args|form|json|data|cookies|headers|params)\b', arg_str
            ):
                finding_id, severity, desc, fix = self.DANGEROUS_SINKS[sink_name]
                self._findings.append(_make_finding(
                    finding_id,
                    f'Taint Flow: user input → {sink_name}()',
                    'TAINT_FLOW',
                    'CWE-20',
                    'A03:2021',
                    severity,
                    'python',
                    filepath,
                    call_node.lineno,
                    arg_str[:120],
                    desc,
                    fix,
                    {},
                    [],
                ))
                break


# ─────────────────────────────────────────────────────────────────────────────
# Semantic checker — structural AST checks beyond regex
# ─────────────────────────────────────────────────────────────────────────────

class SemanticChecker:
    """
    Performs AST-level checks on Python files that regex can't reliably detect:
    - Hardcoded default credentials
    - Debug mode enabled in production frameworks
    - Insecure default configurations
    - Unsafe deserialization
    - Missing authentication on sensitive endpoints
    """

    def analyze(self, source: str, filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return findings

        findings.extend(self._check_debug_mode(tree, source, filepath))
        findings.extend(self._check_hardcoded_credentials(tree, filepath))
        findings.extend(self._check_unsafe_yaml(tree, filepath))
        findings.extend(self._check_pickle_loads(tree, filepath))
        findings.extend(self._check_insecure_flask_config(tree, filepath))
        findings.extend(self._check_assert_auth(tree, filepath))
        findings.extend(self._check_unprotected_admin_routes(tree, source, filepath))
        return findings

    def _check_debug_mode(self, tree, source: str, filepath: str) -> List[Dict]:
        findings = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            for target in node.targets:
                try:
                    name = ast.unparse(target)
                except Exception:
                    continue
                if re.search(r'(?i)\bDEBUG\b', name):
                    try:
                        val = ast.unparse(node.value)
                    except Exception:
                        continue
                    if val.lower() in ('true', '1'):
                        findings.append(_make_finding(
                            'SEM-DEBUG-001',
                            'Debug Mode Enabled (Hardcoded)',
                            'SECURITY_MISCONFIGURATION',
                            'CWE-489',
                            'A05:2021',
                            'HIGH',
                            'python',
                            filepath,
                            node.lineno,
                            f'{name} = {val}',
                            'Debug mode hardcoded to True exposes detailed error pages, '
                            'the interactive debugger, and framework internals to end users.',
                            'Read DEBUG from environment: DEBUG = os.environ.get("DEBUG", "false").lower() == "true"',
                            {},
                            ['https://owasp.org/www-project-top-ten/'],
                        ))
        return findings

    def _check_hardcoded_credentials(self, tree, filepath: str) -> List[Dict]:
        findings = []
        suspicious_names = re.compile(
            r'(?i)(password|passwd|secret|api_key|apikey|token|credential|'
            r'auth_key|auth_token|private_key|access_key|secret_key|'
            r'db_pass|db_password|database_password)'
        )
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            for target in node.targets:
                try:
                    name = ast.unparse(target)
                except Exception:
                    continue
                if not suspicious_names.search(name):
                    continue
                if not isinstance(node.value, ast.Constant):
                    continue
                val = str(node.value.value)
                # Only flag non-empty, non-placeholder values
                if len(val) < 4 or re.search(r'(?i)(your_|<|>|example|placeholder|changeme|xxx|dummy)', val):
                    continue
                findings.append(_make_finding(
                    'SEM-CRED-001',
                    'Hardcoded Credential in Source',
                    'SENSITIVE_DATA',
                    'CWE-798',
                    'A02:2021',
                    'CRITICAL',
                    'python',
                    filepath,
                    node.lineno,
                    f'{name} = "***"',
                    f'Hardcoded credential assigned to "{name}". Anyone with source access '
                    'has these credentials, and they cannot be rotated without a code change.',
                    'Read secrets from environment variables or a secrets manager. '
                    'Use python-decouple, python-dotenv, or AWS Secrets Manager.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/798.html'],
                ))
        return findings

    def _check_unsafe_yaml(self, tree, filepath: str) -> List[Dict]:
        findings = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            try:
                if isinstance(node.func, ast.Attribute):
                    if node.func.attr == 'load':
                        obj = ast.unparse(node.func.value)
                        if 'yaml' in obj.lower():
                            # Check if Loader= is specified and is a safe loader
                            loader_arg = None
                            for kw in node.keywords:
                                if kw.arg == 'Loader':
                                    loader_arg = ast.unparse(kw.value)
                            if loader_arg is None or 'safe' not in loader_arg.lower():
                                findings.append(_make_finding(
                                    'SEM-YAML-001',
                                    'Unsafe yaml.load() Without Safe Loader',
                                    'DESERIALIZATION',
                                    'CWE-502',
                                    'A08:2021',
                                    'HIGH',
                                    'python',
                                    filepath,
                                    node.lineno,
                                    ast.unparse(node)[:120] if hasattr(ast, 'unparse') else 'yaml.load(...)',
                                    'yaml.load() without Loader=yaml.SafeLoader can execute arbitrary '
                                    'Python when deserializing attacker-controlled YAML.',
                                    'Replace with yaml.safe_load(stream) or pass Loader=yaml.SafeLoader.',
                                    {'python': 'data = yaml.safe_load(stream)'},
                                    ['https://cwe.mitre.org/data/definitions/502.html'],
                                ))
            except Exception:
                pass
        return findings

    def _check_pickle_loads(self, tree, filepath: str) -> List[Dict]:
        findings = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            try:
                func_str = ast.unparse(node.func)
                if re.search(r'\bpickle\.(loads?|Unpickler)\b', func_str):
                    findings.append(_make_finding(
                        'SEM-PICKLE-001',
                        'Unsafe Deserialization via pickle',
                        'DESERIALIZATION',
                        'CWE-502',
                        'A08:2021',
                        'HIGH',
                        'python',
                        filepath,
                        node.lineno,
                        func_str,
                        'Deserializing pickle data from an untrusted source allows arbitrary '
                        'code execution at deserialization time.',
                        'Use json or msgpack for untrusted data. If pickle is necessary, '
                        'sign the payload with HMAC and verify before loading.',
                        {},
                        ['https://cwe.mitre.org/data/definitions/502.html'],
                    ))
            except Exception:
                pass
        return findings

    def _check_insecure_flask_config(self, tree, filepath: str) -> List[Dict]:
        findings = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            for target in node.targets:
                try:
                    name = ast.unparse(target)
                except Exception:
                    continue
                # app.config['SECRET_KEY'] = 'weak' or SECRET_KEY = '...'
                if re.search(r'(?i)SECRET_KEY', name):
                    if isinstance(node.value, ast.Constant):
                        val = str(node.value.value)
                        if len(val) < 20 or re.search(r'(?i)(secret|key|change|default|dev|test)', val):
                            findings.append(_make_finding(
                                'SEM-SECRET-KEY-001',
                                'Weak or Default Flask SECRET_KEY',
                                'CRYPTOGRAPHIC_FAILURE',
                                'CWE-321',
                                'A02:2021',
                                'CRITICAL',
                                'python',
                                filepath,
                                node.lineno,
                                f'{name} = "***"',
                                'Flask uses SECRET_KEY to sign session cookies. A guessable key '
                                'allows attackers to forge sessions and impersonate any user.',
                                'Generate a strong random key: python -c "import secrets; print(secrets.token_hex(32))" '
                                'and load it from an environment variable.',
                                {'python': 'app.secret_key = os.environ["SECRET_KEY"]'},
                                ['https://flask.palletsprojects.com/en/latest/config/#SECRET_KEY'],
                            ))
        return findings

    def _check_assert_auth(self, tree, filepath: str) -> List[Dict]:
        """Detect `assert user.is_authenticated` used as an auth gate — disabled by -O flag."""
        findings = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assert):
                continue
            try:
                test_str = ast.unparse(node.test)
            except Exception:
                continue
            if re.search(r'(?i)(authenticated|is_admin|has_permission|logged_in|authorized)', test_str):
                findings.append(_make_finding(
                    'SEM-ASSERT-AUTH-001',
                    'Authentication via assert Statement',
                    'BROKEN_ACCESS_CONTROL',
                    'CWE-617',
                    'A01:2021',
                    'HIGH',
                    'python',
                    filepath,
                    node.lineno,
                    test_str[:120],
                    'Python assert statements are removed when running with the -O (optimize) flag. '
                    'Using assert for authentication or authorization checks is silently bypassed '
                    'in optimized builds.',
                    'Replace assert with an explicit if-raise block: '
                    'if not user.is_authenticated: raise PermissionDenied()',
                    {'python': 'if not user.is_authenticated:\n    raise PermissionDenied("Login required")'},
                    ['https://cwe.mitre.org/data/definitions/617.html'],
                ))
        return findings

    def _check_unprotected_admin_routes(self, tree, source: str, filepath: str) -> List[Dict]:
        findings = []
        extractor = ApiEndpointExtractor()
        routes = extractor.extract_from_source(source, filepath)
        for route in routes:
            if route.auth_protected:
                continue
            if _SENSITIVE_PATH_SEGMENTS.search(route.path):
                findings.append(_make_finding(
                    'SEM-ROUTE-001',
                    f'Sensitive Route Without Auth Decorator: {route.path}',
                    'BROKEN_ACCESS_CONTROL',
                    'CWE-284',
                    'A01:2021',
                    'HIGH',
                    'python',
                    filepath,
                    route.line,
                    f'{route.method} {route.path} → {route.handler}()',
                    f'The route "{route.path}" ({route.method}) handles sensitive functionality '
                    'but has no auth decorator (@login_required, @jwt_required, etc.) and no '
                    'apparent auth check in the function body.',
                    'Add @login_required (Django), @jwt_required (Flask-JWT), or equivalent. '
                    'Verify access control in integration tests.',
                    {},
                    ['https://owasp.org/www-project-top-ten/'],
                ))
        return findings


# ─────────────────────────────────────────────────────────────────────────────
# JavaScript / TypeScript semantic checks (regex-based structural analysis)
# ─────────────────────────────────────────────────────────────────────────────

class JsSemanticChecker:
    """
    Structural security checks for JavaScript/TypeScript source files
    that go beyond what the pattern database captures.
    """

    def analyze(self, source: str, filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        lines = source.splitlines()
        findings.extend(self._check_express_routes(lines, filepath))
        findings.extend(self._check_jwt_none(lines, filepath))
        findings.extend(self._check_prototype_pollution(lines, filepath))
        findings.extend(self._check_insecure_cors(lines, filepath))
        findings.extend(self._check_hardcoded_secrets(lines, filepath))
        findings.extend(self._check_react_dangerous_html(lines, filepath))
        findings.extend(self._check_react_token_storage(lines, filepath))
        findings.extend(self._check_nestjs_routes(lines, filepath))
        findings.extend(self._check_nestjs_cors(lines, filepath))
        findings.extend(self._check_vue_v_html(lines, filepath))
        findings.extend(self._check_vue_router_guards(lines, filepath))
        findings.extend(self._check_angular_trust_bypass(lines, filepath))
        findings.extend(self._check_angular_route_guards(lines, filepath))
        findings.extend(self._check_electron_preferences(lines, filepath))
        return findings

    def _check_express_routes(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        route_pattern = re.compile(
            r"(?:app|router)\.(get|post|put|patch|delete)\s*\(\s*['\"]([^'\"]+)['\"]"
        )
        auth_pattern = re.compile(
            r'(?i)(authenticat|authoriz|requireAuth|verifyToken|checkPermission|'
            r'passport\.authenticate|jwt\.verify|isAuthenticated|requireLogin)'
        )

        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith(('//', '/*', '*')):
                continue
            m = route_pattern.search(line)
            if not m:
                continue
            method, path = m.group(1).upper(), m.group(2)
            if not _SENSITIVE_PATH_SEGMENTS.search(path):
                continue

            # Check: is there an auth middleware argument on the same line?
            if auth_pattern.search(line):
                continue

            # Check the next 5 lines for auth calls
            context = ' '.join(lines[lineno:min(lineno + 5, len(lines))])
            if auth_pattern.search(context):
                continue

            findings.append(_make_finding(
                'SEM-JS-ROUTE-001',
                f'Sensitive Express Route Without Auth Middleware: {path}',
                'BROKEN_ACCESS_CONTROL',
                'CWE-284',
                'A01:2021',
                'HIGH',
                'javascript',
                filepath,
                lineno,
                line.strip()[:120],
                f'Express route "{method} {path}" appears to handle sensitive functionality '
                'but does not pass an auth middleware function.',
                'Add auth middleware: router.get("/admin", requireAuth, handler)',
                {'javascript': "router.get('/admin/users', verifyJWT, (req, res) => { ... })"},
                ['https://owasp.org/www-project-top-ten/'],
            ))
        return findings

    def _check_jwt_none(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            if re.search(r'(?i)algorithm\s*[:=]\s*["\']none["\']', line):
                findings.append(_make_finding(
                    'SEM-JWT-NONE-001',
                    'JWT Algorithm Set to "none"',
                    'BROKEN_AUTHENTICATION',
                    'CWE-347',
                    'A07:2021',
                    'CRITICAL',
                    'javascript',
                    filepath,
                    lineno,
                    line.strip()[:120],
                    'Setting JWT algorithm to "none" disables signature verification, allowing '
                    'attackers to forge tokens with arbitrary claims.',
                    'Always specify a strong algorithm (RS256 or HS256). '
                    'Never allow the algorithm to be specified in the token header.',
                    {'javascript': "jwt.verify(token, secret, { algorithms: ['RS256'] })"},
                    ['https://cwe.mitre.org/data/definitions/347.html'],
                ))
        return findings

    def _check_prototype_pollution(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            if re.search(r'(?i)\.__proto__\s*\[', line) or \
               re.search(r'(?i)constructor\.prototype\s*\[', line) or \
               re.search(r'Object\.assign\s*\(\s*\w+\s*,\s*(?:req\.|body|params|query)', line):
                findings.append(_make_finding(
                    'SEM-PP-001',
                    'Prototype Pollution Risk',
                    'INJECTION',
                    'CWE-1321',
                    'A03:2021',
                    'HIGH',
                    'javascript',
                    filepath,
                    lineno,
                    line.strip()[:120],
                    'Merging or assigning user-controlled objects into __proto__ or constructor.prototype '
                    'pollutes the Object prototype, affecting all objects in the application.',
                    'Use Object.create(null) for merge targets. Validate and sanitize keys '
                    'before merging (reject "__proto__", "constructor", "prototype" keys).',
                    {},
                    ['https://cwe.mitre.org/data/definitions/1321.html'],
                ))
        return findings

    def _check_insecure_cors(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            # cors({ origin: '*' }) or cors({ origin: true })
            if re.search(r'cors\s*\(\s*\{[^}]*origin\s*:\s*(?:[\'"]?\*[\'"]?|true)', line):
                findings.append(_make_finding(
                    'SEM-CORS-001',
                    'CORS Configured to Allow All Origins',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-942',
                    'A05:2021',
                    'HIGH',
                    'javascript',
                    filepath,
                    lineno,
                    line.strip()[:120],
                    'CORS middleware configured with origin: "*" or origin: true allows any '
                    'website to make cross-origin requests to this API.',
                    "Specify explicit origins: cors({ origin: ['https://app.example.com'] })",
                    {'javascript': "app.use(cors({ origin: ['https://app.example.com'] }))"},
                    ['https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny'],
                ))
        return findings

    def _check_hardcoded_secrets(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        secret_pattern = re.compile(
            r'(?i)(secret|password|api_key|apikey|auth_token|private_key|jwt_secret)'
            r'\s*[:=]\s*["\']([^"\']{8,})["\']'
        )
        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith(('//', '/*', '*')):
                continue
            m = secret_pattern.search(line)
            if m:
                val = m.group(2)
                if re.search(r'(?i)(process\.env|config\.|placeholder|example|your_)', line):
                    continue
                findings.append(_make_finding(
                    'SEM-JS-CRED-001',
                    f'Hardcoded Secret: {m.group(1)}',
                    'SENSITIVE_DATA',
                    'CWE-798',
                    'A02:2021',
                    'CRITICAL',
                    'javascript',
                    filepath,
                    lineno,
                    line.strip()[:120].replace(val, '***'),
                    f'Credential "{m.group(1)}" is hardcoded in source. '
                    'Anyone with repository access has this secret.',
                    'Load secrets from environment variables: process.env.SECRET_KEY',
                    {'javascript': 'const jwtSecret = process.env.JWT_SECRET;'},
                    ['https://cwe.mitre.org/data/definitions/798.html'],
                ))
        return findings

    def _check_react_dangerous_html(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if 'dangerouslySetInnerHTML' not in stripped:
                continue
            if re.search(r'(?i)(dompurify|sanitizeHtml|sanitizedHtml)', stripped):
                continue
            findings.append(_make_finding(
                'SEM-REACT-XSS-001',
                'React dangerouslySetInnerHTML Without Sanitization Signal',
                'XSS',
                'CWE-79',
                'A03:2021',
                'HIGH',
                'javascript',
                filepath,
                lineno,
                stripped[:120],
                'React dangerouslySetInnerHTML bypasses normal escaping. Without an explicit sanitizer, untrusted content can lead to XSS.',
                'Prefer rendering text nodes. If HTML rendering is required, sanitize with a library such as DOMPurify before assigning __html.',
                {'javascript': 'const safeHtml = DOMPurify.sanitize(untrustedHtml);\n<div dangerouslySetInnerHTML={{ __html: safeHtml }} />'},
                ['https://cwe.mitre.org/data/definitions/79.html'],
            ))
        return findings

    def _check_react_token_storage(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if re.search(r'(?i)(localStorage|sessionStorage)\.setItem\s*\([^,]+,\s*[^)]*(token|jwt|auth|session|secret)', stripped):
                findings.append(_make_finding(
                    'SEM-REACT-STORAGE-001',
                    'React Frontend Stores Sensitive Token in Web Storage',
                    'SENSITIVE_DATA',
                    'CWE-922',
                    'A02:2021',
                    'MEDIUM',
                    'javascript',
                    filepath,
                    lineno,
                    stripped[:120],
                    'Persisting auth tokens in localStorage or sessionStorage makes them available to any script running in the page context, which increases XSS impact.',
                    'Prefer HttpOnly cookies for session tokens. If storage is unavoidable, minimize token lifetime and harden CSP/XSS defenses.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/922.html'],
                ))
        return findings

    def _check_nestjs_routes(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        controller_annots: List[Tuple[int, str]] = []
        method_annots: List[Tuple[int, str]] = []
        controller_path = ''
        controller_guarded = False
        class_depth = 0
        in_controller = False

        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith(('//', '/*', '*')):
                continue

            if stripped.startswith('@'):
                if in_controller:
                    method_annots.append((lineno, stripped))
                else:
                    controller_annots.append((lineno, stripped))
                continue

            class_match = re.search(r'(?i)\bexport\s+class\s+\w+Controller\b|\bclass\s+\w+Controller\b', stripped)
            if class_match:
                controller_path = self._extract_ts_decorator_path(controller_annots, '@Controller')
                controller_guarded = self._has_nest_guard(controller_annots)
                in_controller = True
                class_depth = stripped.count('{') - stripped.count('}')
                controller_annots = []
                continue

            if in_controller:
                route_path = self._extract_ts_route_path(method_annots)
                if route_path:
                    full_path = self._join_route_parts(controller_path, route_path)
                    if _SENSITIVE_PATH_SEGMENTS.search(full_path) and not (controller_guarded or self._has_nest_guard(method_annots)):
                        findings.append(_make_finding(
                            'SEM-NEST-ROUTE-001',
                            f'Sensitive NestJS Route Without Guard: {full_path}',
                            'BROKEN_ACCESS_CONTROL',
                            'CWE-284',
                            'A01:2021',
                            'HIGH',
                            'typescript',
                            filepath,
                            lineno,
                            f'{full_path} -> {stripped[:80]}',
                            'A sensitive NestJS route appears without @UseGuards, @Roles, or a comparable authorization decorator on the controller or handler.',
                            'Protect sensitive controllers and handlers with @UseGuards(AuthGuard(...)) and role-based authorization where required.',
                            {'typescript': "@UseGuards(AuthGuard('jwt'))\n@Get('/admin/users')"},
                            ['https://cwe.mitre.org/data/definitions/284.html'],
                        ))
                method_annots = []
                class_depth += stripped.count('{') - stripped.count('}')
                if class_depth <= 0:
                    in_controller = False
                    controller_path = ''
                    controller_guarded = False
                    method_annots = []
            else:
                controller_annots = []

        return findings

    def _check_nestjs_cors(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if re.search(r'(?i)enableCors\s*\(\s*\{[^}]*origin\s*:\s*(true|[\'"]\*[\'"])', stripped):
                findings.append(_make_finding(
                    'SEM-NEST-CORS-001',
                    'NestJS enableCors Allows Broad Origins',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-942',
                    'A05:2021',
                    'HIGH',
                    'typescript',
                    filepath,
                    lineno,
                    stripped[:120],
                    'NestJS enableCors is configured with origin: true or "*", which can allow untrusted browser origins to call the API.',
                    'Restrict enableCors to explicit trusted origins and review credential settings.',
                    {'typescript': "app.enableCors({ origin: ['https://app.example.com'], credentials: true });"},
                    ['https://cwe.mitre.org/data/definitions/942.html'],
                ))
        return findings

    def _check_vue_v_html(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if 'v-html' not in stripped:
                continue
            if re.search(r'(?i)(dompurify|sanitize|sanitized)', stripped):
                continue
            findings.append(_make_finding(
                'SEM-VUE-XSS-001',
                'Vue v-html Without Sanitization Signal',
                'XSS',
                'CWE-79',
                'A03:2021',
                'HIGH',
                'typescript',
                filepath,
                lineno,
                stripped[:120],
                'Vue v-html renders raw HTML directly into the DOM. Without explicit sanitization, untrusted content can lead to XSS.',
                'Prefer text interpolation. If HTML rendering is required, sanitize untrusted markup before binding it to v-html.',
                {},
                ['https://cwe.mitre.org/data/definitions/79.html'],
            ))
        return findings

    def _check_vue_router_guards(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        route_pattern = re.compile(r'path\s*:\s*[\'"]([^\'"]+)[\'"]')
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            match = route_pattern.search(stripped)
            if not match:
                continue
            path = match.group(1)
            if not _SENSITIVE_PATH_SEGMENTS.search(path):
                continue
            context = ' '.join(lines[lineno - 1:min(len(lines), lineno + 4)])
            if re.search(r'(?i)(beforeEnter|meta\s*:\s*\{[^}]*requiresAuth|authGuard|canActivate)', context):
                continue
            findings.append(_make_finding(
                'SEM-VUE-ROUTE-001',
                f'Sensitive Vue Route Without Auth Guard Signal: {path}',
                'BROKEN_ACCESS_CONTROL',
                'CWE-284',
                'A01:2021',
                'HIGH',
                'typescript',
                filepath,
                lineno,
                stripped[:120],
                'A sensitive Vue route appears without beforeEnter, requiresAuth metadata, or another nearby auth guard signal.',
                'Add route guards or requiresAuth metadata and enforce authorization before entering sensitive views.',
                {},
                ['https://cwe.mitre.org/data/definitions/284.html'],
            ))
        return findings

    def _check_angular_trust_bypass(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        trust_patterns = {
            'SEM-NG-XSS-001': r'bypassSecurityTrustHtml\s*\(',
            'SEM-NG-XSS-002': r'bypassSecurityTrustScript\s*\(',
            'SEM-NG-XSS-003': r'bypassSecurityTrustUrl\s*\(',
        }
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            for finding_id, pattern in trust_patterns.items():
                if re.search(pattern, stripped):
                    findings.append(_make_finding(
                        finding_id,
                        'Angular DomSanitizer Trust Bypass Usage',
                        'XSS',
                        'CWE-79',
                        'A03:2021',
                        'HIGH' if finding_id != 'SEM-NG-XSS-002' else 'CRITICAL',
                        'typescript',
                        filepath,
                        lineno,
                        stripped[:120],
                        'Angular DomSanitizer bypass methods disable built-in safety checks and should not be fed untrusted content.',
                        'Remove bypassSecurityTrust* usage for untrusted data. Use Angular-safe bindings or sanitize the data before rendering.',
                        {},
                        ['https://cwe.mitre.org/data/definitions/79.html'],
                    ))
        return findings

    def _check_angular_route_guards(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        route_pattern = re.compile(r'path\s*:\s*[\'"]([^\'"]+)[\'"]')
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            match = route_pattern.search(stripped)
            if not match:
                continue
            path = match.group(1)
            if not _SENSITIVE_PATH_SEGMENTS.search(path):
                continue
            context = ' '.join(lines[lineno - 1:min(len(lines), lineno + 5)])
            if re.search(r'(?i)canActivate|canMatch|canLoad|authGuard', context):
                continue
            findings.append(_make_finding(
                'SEM-NG-ROUTE-001',
                f'Sensitive Angular Route Without Guard Signal: {path}',
                'BROKEN_ACCESS_CONTROL',
                'CWE-284',
                'A01:2021',
                'HIGH',
                'typescript',
                filepath,
                lineno,
                stripped[:120],
                'A sensitive Angular route appears without canActivate/canMatch/canLoad guards nearby.',
                'Protect sensitive Angular routes with auth guards and enforce authorization server-side as well.',
                {},
                ['https://cwe.mitre.org/data/definitions/284.html'],
            ))
        return findings

    def _check_electron_preferences(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        risky_preferences = {
            'SEM-ELECTRON-001': ('nodeIntegration', 'Electron nodeIntegration enabled exposes Node APIs to renderer content.'),
            'SEM-ELECTRON-002': ('contextIsolation', 'Electron contextIsolation disabled weakens the boundary between preload and page scripts.'),
            'SEM-ELECTRON-003': ('webSecurity', 'Electron webSecurity disabled removes core browser-origin protections.'),
        }
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            for finding_id, (setting, description) in risky_preferences.items():
                if finding_id == 'SEM-ELECTRON-002':
                    matched = re.search(r'contextIsolation\s*:\s*false', stripped)
                elif finding_id == 'SEM-ELECTRON-003':
                    matched = re.search(r'webSecurity\s*:\s*false', stripped)
                else:
                    matched = re.search(r'nodeIntegration\s*:\s*true', stripped)
                if not matched:
                    continue
                findings.append(_make_finding(
                    finding_id,
                    f'Electron Unsafe WebPreference: {setting}',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-16',
                    'A05:2021',
                    'HIGH',
                    'javascript',
                    filepath,
                    lineno,
                    stripped[:120],
                    description,
                    'Harden BrowserWindow webPreferences and keep untrusted content in a locked-down renderer or isolated process.',
                    {},
                    ['https://www.electronjs.org/docs/latest/tutorial/security'],
                ))
        return findings

    @staticmethod
    def _extract_ts_decorator_path(annotations: List[Tuple[int, str]], decorator_name: str) -> str:
        for _, annotation in annotations:
            if annotation.startswith(decorator_name):
                match = re.search(r'["\']([^"\']+)["\']', annotation)
                if match:
                    return match.group(1)
        return ''

    def _extract_ts_route_path(self, annotations: List[Tuple[int, str]]) -> Optional[str]:
        for _, annotation in annotations:
            if re.search(r'(?i)^@(Get|Post|Put|Patch|Delete|All)\b', annotation):
                match = re.search(r'["\']([^"\']+)["\']', annotation)
                return match.group(1) if match else '/'
        return None

    @staticmethod
    def _has_nest_guard(annotations: List[Tuple[int, str]]) -> bool:
        return any(re.search(r'(?i)@(UseGuards|Roles|SetMetadata|Auth)', annotation) for _, annotation in annotations)

    @staticmethod
    def _join_route_parts(base_path: str, route_path: str) -> str:
        parts = [part.strip('/') for part in (base_path, route_path) if part not in ('', '/')]
        return '/' + '/'.join(parts) if parts else '/'


# ─────────────────────────────────────────────────────────────────────────────
# Java / PHP / Ruby semantic checks
# ─────────────────────────────────────────────────────────────────────────────

class JavaSemanticChecker:
    """
    Structural security checks for Spring-style Java source.
    """

    _AUTH_ANNOTATIONS = re.compile(r'(?i)@(PreAuthorize|Secured|RolesAllowed|PermitAll|DenyAll)')
    _MAPPING_ANNOTATIONS = re.compile(
        r'(?i)@(RequestMapping|GetMapping|PostMapping|PutMapping|PatchMapping|DeleteMapping)\s*\((.*?)\)'
    )

    def analyze(self, source: str, filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        lines = source.splitlines()
        findings.extend(self._check_sensitive_mappings(lines, filepath))
        findings.extend(self._check_spring_security(lines, filepath))
        findings.extend(self._check_permissive_cors(lines, filepath))
        return findings

    def _check_sensitive_mappings(self, lines: List[str], filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        pending_annotations: List[Tuple[int, str]] = []

        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith(('//', '/*', '*')):
                continue

            if stripped.startswith('@'):
                pending_annotations.append((lineno, stripped))
                continue

            if not re.search(r'\b(public|private|protected)\b', stripped):
                pending_annotations = []
                continue

            route_path = self._extract_java_route_path(pending_annotations)
            if route_path and _SENSITIVE_PATH_SEGMENTS.search(route_path):
                if not any(self._AUTH_ANNOTATIONS.search(annotation) for _, annotation in pending_annotations):
                    findings.append(_make_finding(
                        'SEM-JAVA-ROUTE-001',
                        f'Sensitive Spring Route Without Authorization Annotation: {route_path}',
                        'BROKEN_ACCESS_CONTROL',
                        'CWE-284',
                        'A01:2021',
                        'HIGH',
                        'java',
                        filepath,
                        lineno,
                        f'{route_path} -> {stripped[:80]}',
                        'A sensitive Spring route appears without an authorization annotation such as @PreAuthorize or @Secured.',
                        'Protect sensitive controller methods with @PreAuthorize, @Secured, or equivalent service-level authorization checks.',
                        {'java': '@PreAuthorize("hasRole(\'ADMIN\')")\n@GetMapping("/admin/users")'},
                        ['https://cwe.mitre.org/data/definitions/284.html'],
                    ))
            pending_annotations = []

        return findings

    def _extract_java_route_path(self, annotations: List[Tuple[int, str]]) -> Optional[str]:
        route_parts: List[str] = []
        for _, annotation in annotations:
            match = self._MAPPING_ANNOTATIONS.search(annotation)
            if not match:
                continue
            args = match.group(2)
            path_match = re.search(r'["\']([^"\']+)["\']', args)
            if path_match:
                route_parts.append(path_match.group(1))
        if not route_parts:
            return None
        return ''.join(route_parts)

    def _check_spring_security(self, lines: List[str], filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if re.search(r'(?i)\bcsrf\s*\(\s*\)\s*\.disable\s*\(', stripped) or \
               re.search(r'(?i)csrf\s*\(\s*AbstractHttpConfigurer::disable\s*\)', stripped):
                findings.append(_make_finding(
                    'SEM-JAVA-CSRF-001',
                    'Spring Security CSRF Protection Disabled',
                    'CSRF',
                    'CWE-352',
                    'A01:2021',
                    'HIGH',
                    'java',
                    filepath,
                    lineno,
                    stripped,
                    'Spring Security CSRF protection is explicitly disabled. This is risky for browser-based session flows.',
                    'Keep CSRF enabled for browser-facing applications. Disable it only for strictly non-browser token-based APIs with compensating controls.',
                    {},
                    ['https://docs.spring.io/spring-security/reference/servlet/exploits/csrf.html'],
                ))
            if re.search(r'(?i)requestMatchers\s*\([^)]*(/admin|/users|/account|/api/admin)[^)]*\)\s*\.permitAll\s*\(', stripped):
                findings.append(_make_finding(
                    'SEM-JAVA-AUTH-001',
                    'Sensitive Spring Route Explicitly permitAll()',
                    'BROKEN_ACCESS_CONTROL',
                    'CWE-284',
                    'A01:2021',
                    'CRITICAL',
                    'java',
                    filepath,
                    lineno,
                    stripped,
                    'Spring Security configuration allows unrestricted access to a sensitive route via permitAll().',
                    'Replace permitAll() with role or authority checks for sensitive route matchers.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/284.html'],
                ))
        return findings

    def _check_permissive_cors(self, lines: List[str], filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if re.search(r'(?i)@CrossOrigin\s*\([^)]*origins\s*=\s*["\']\*["\']', stripped):
                findings.append(_make_finding(
                    'SEM-JAVA-CORS-001',
                    'Spring @CrossOrigin Allows All Origins',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-942',
                    'A05:2021',
                    'HIGH',
                    'java',
                    filepath,
                    lineno,
                    stripped,
                    'The controller enables CORS for all origins, which broadens the attack surface for browser-based clients.',
                    'Restrict @CrossOrigin to explicit trusted origins.',
                    {'java': '@CrossOrigin(origins = "https://app.example.com")'},
                    ['https://cwe.mitre.org/data/definitions/942.html'],
                ))
        return findings


class PhpSemanticChecker:
    """
    Structural security checks for common Laravel-style PHP patterns.
    """

    def analyze(self, source: str, filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        lines = source.splitlines()
        findings.extend(self._check_sensitive_routes(lines, filepath))
        findings.extend(self._check_mass_assignment(lines, filepath))
        findings.extend(self._check_debug_mode(lines, filepath))
        return findings

    def _check_sensitive_routes(self, lines: List[str], filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        route_pattern = re.compile(r"(?i)Route::(get|post|put|patch|delete)\s*\(\s*['\"]([^'\"]+)['\"]")
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith(('//', '#', '/*', '*')):
                continue
            match = route_pattern.search(stripped)
            if not match:
                continue
            path = match.group(2)
            if not _SENSITIVE_PATH_SEGMENTS.search(path):
                continue
            if re.search(r'(?i)->middleware\s*\(\s*[\'"][^\'"]*auth', stripped):
                continue
            findings.append(_make_finding(
                'SEM-PHP-ROUTE-001',
                f'Sensitive Laravel Route Without auth Middleware: {path}',
                'BROKEN_ACCESS_CONTROL',
                'CWE-284',
                'A01:2021',
                'HIGH',
                'php',
                filepath,
                lineno,
                stripped[:120],
                'A sensitive Laravel route appears without auth middleware in the route definition.',
                'Attach auth middleware to the route or route group, and enforce policy checks in the controller.',
                {'php': "Route::get('/admin/users', [AdminController::class, 'index'])->middleware('auth');"},
                ['https://cwe.mitre.org/data/definitions/284.html'],
            ))
        return findings

    def _check_mass_assignment(self, lines: List[str], filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if re.search(r'(?i)\$guarded\s*=\s*\[\s*\]', stripped) or \
               re.search(r'(?i)\$fillable\s*=\s*\[\s*[\'"]\*[\'"]\s*\]', stripped):
                findings.append(_make_finding(
                    'SEM-PHP-MASS-001',
                    'Laravel Mass Assignment Protection Disabled',
                    'BROKEN_ACCESS_CONTROL',
                    'CWE-915',
                    'A01:2021',
                    'HIGH',
                    'php',
                    filepath,
                    lineno,
                    stripped,
                    'The model allows unrestricted mass assignment, which can let attackers set protected fields such as is_admin or role.',
                    'Use an explicit $fillable allowlist or guarded denylist that does not disable protection globally.',
                    {'php': "protected $fillable = ['name', 'email'];"},
                    ['https://cwe.mitre.org/data/definitions/915.html'],
                ))
        return findings

    def _check_debug_mode(self, lines: List[str], filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if re.search(r'(?i)ini_set\s*\(\s*[\'"]display_errors[\'"]\s*,\s*(1|true|[\'"]on[\'"])\s*\)', stripped) or \
               re.search(r'(?i)APP_DEBUG\s*=\s*true\b', stripped):
                findings.append(_make_finding(
                    'SEM-PHP-DEBUG-001',
                    'PHP Debug/Error Display Enabled',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-489',
                    'A05:2021',
                    'HIGH',
                    'php',
                    filepath,
                    lineno,
                    stripped,
                    'PHP debug or error display is enabled, which can expose stack traces, paths, and internal state to users.',
                    'Disable display_errors and APP_DEBUG in production. Log errors server-side only.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/489.html'],
                ))
        return findings


class RubySemanticChecker:
    """
    Structural security checks for Rails-style Ruby source.
    """

    def analyze(self, source: str, filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        lines = source.splitlines()
        findings.extend(self._check_controller_auth(lines, filepath))
        findings.extend(self._check_skip_before_action(lines, filepath))
        findings.extend(self._check_mass_assignment(lines, filepath))
        return findings

    def _check_controller_auth(self, lines: List[str], filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        class_pattern = re.compile(r'^\s*class\s+(\w+Controller)\b')
        for index, line in enumerate(lines):
            match = class_pattern.search(line)
            if not match:
                continue
            controller_name = match.group(1)
            if not re.search(r'(?i)(Admin|Users|Accounts|Payments|Orders|Reports)', controller_name):
                continue
            block = '\n'.join(lines[index:index + 20])
            if re.search(r'(?i)before_action\s+:authenticate_\w+!', block) or \
               re.search(r'(?i)before_action\s+:require_\w+', block):
                continue
            findings.append(_make_finding(
                'SEM-RB-ROUTE-001',
                f'Rails Sensitive Controller Without Authentication Filter: {controller_name}',
                'BROKEN_ACCESS_CONTROL',
                'CWE-284',
                'A01:2021',
                'HIGH',
                'ruby',
                filepath,
                index + 1,
                line.strip(),
                'A sensitive Rails controller appears without a before_action authentication filter near the top of the class.',
                'Add before_action :authenticate_user! or an equivalent authorization filter for sensitive controllers.',
                {'ruby': 'class AdminController < ApplicationController\n  before_action :authenticate_user!\nend'},
                ['https://cwe.mitre.org/data/definitions/284.html'],
            ))
        return findings

    def _check_skip_before_action(self, lines: List[str], filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if re.search(r'(?i)skip_before_action\s+:authenticate_\w+!', stripped):
                findings.append(_make_finding(
                    'SEM-RB-AUTH-001',
                    'Rails Authentication Filter Explicitly Skipped',
                    'BROKEN_ACCESS_CONTROL',
                    'CWE-284',
                    'A01:2021',
                    'HIGH',
                    'ruby',
                    filepath,
                    lineno,
                    stripped,
                    'The controller explicitly skips an authentication before_action, which can expose protected actions.',
                    'Remove skip_before_action for protected controllers or scope it narrowly to documented public actions only.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/284.html'],
                ))
        return findings

    def _check_mass_assignment(self, lines: List[str], filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if re.search(r'(?i)\.permit!\s*$', stripped):
                findings.append(_make_finding(
                    'SEM-RB-MASS-001',
                    'Rails Strong Parameters Bypassed with permit!',
                    'BROKEN_ACCESS_CONTROL',
                    'CWE-915',
                    'A01:2021',
                    'HIGH',
                    'ruby',
                    filepath,
                    lineno,
                    stripped,
                    'permit! disables strong parameter filtering and allows all submitted attributes through.',
                    'Replace permit! with an explicit allowlist of permitted attributes.',
                    {'ruby': 'params.require(:user).permit(:name, :email)'},
                    ['https://cwe.mitre.org/data/definitions/915.html'],
                ))
        return findings


# ─────────────────────────────────────────────────────────────────────────────
# .NET / Go / Mobile config semantic checks
# ─────────────────────────────────────────────────────────────────────────────

class DotNetSemanticChecker:
    """
    Structural security checks for ASP.NET-style C# code.
    """

    def analyze(self, source: str, filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        lines = source.splitlines()
        findings.extend(self._check_controller_auth(lines, filepath))
        findings.extend(self._check_debug_middleware(lines, filepath))
        findings.extend(self._check_permissive_cors(lines, filepath))
        return findings

    def _check_controller_auth(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        class_attrs: List[Tuple[int, str]] = []
        method_attrs: List[Tuple[int, str]] = []
        controller_route = ''
        controller_guarded = False
        in_controller = False
        class_depth = 0

        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith(('//', '/*', '*')):
                continue

            if stripped.startswith('['):
                if in_controller:
                    method_attrs.append((lineno, stripped))
                else:
                    class_attrs.append((lineno, stripped))
                continue

            if re.search(r'\bclass\s+\w+Controller\b', stripped):
                controller_route = self._extract_dotnet_route(class_attrs)
                controller_guarded = any(re.search(r'(?i)\[(Authorize|AllowAnonymous)', attr) for _, attr in class_attrs)
                in_controller = True
                class_depth = stripped.count('{') - stripped.count('}')
                class_attrs = []
                continue

            if in_controller:
                route_path = self._extract_dotnet_route(method_attrs)
                if route_path:
                    full_path = self._join_route_parts(controller_route, route_path)
                    if _SENSITIVE_PATH_SEGMENTS.search(full_path):
                        if any(re.search(r'(?i)\[AllowAnonymous\]', attr) for _, attr in method_attrs):
                            findings.append(_make_finding(
                                'SEM-CS-ROUTE-002',
                                f'Sensitive ASP.NET Route Marked AllowAnonymous: {full_path}',
                                'BROKEN_ACCESS_CONTROL',
                                'CWE-284',
                                'A01:2021',
                                'CRITICAL',
                                'csharp',
                                filepath,
                                lineno,
                                f'{full_path} -> {stripped[:80]}',
                                'A sensitive ASP.NET route is explicitly marked [AllowAnonymous], which disables authentication requirements.',
                                'Remove [AllowAnonymous] from sensitive controllers/actions and protect them with [Authorize] and policy checks.',
                                {},
                                ['https://cwe.mitre.org/data/definitions/284.html'],
                            ))
                        elif not (controller_guarded or any(re.search(r'(?i)\[Authorize', attr) for _, attr in method_attrs)):
                            findings.append(_make_finding(
                                'SEM-CS-ROUTE-001',
                                f'Sensitive ASP.NET Route Without Authorize Attribute: {full_path}',
                                'BROKEN_ACCESS_CONTROL',
                                'CWE-284',
                                'A01:2021',
                                'HIGH',
                                'csharp',
                                filepath,
                                lineno,
                                f'{full_path} -> {stripped[:80]}',
                                'A sensitive ASP.NET controller action appears without [Authorize] protection.',
                                'Add [Authorize] or policy-based authorization to sensitive controllers and actions.',
                                {'csharp': '[Authorize]\n[HttpGet("admin/users")]'},
                                ['https://cwe.mitre.org/data/definitions/284.html'],
                            ))
                method_attrs = []
                class_depth += stripped.count('{') - stripped.count('}')
                if class_depth <= 0:
                    in_controller = False
                    controller_route = ''
                    controller_guarded = False
                    method_attrs = []
            else:
                class_attrs = []

        return findings

    def _check_debug_middleware(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if 'UseDeveloperExceptionPage' in stripped:
                findings.append(_make_finding(
                    'SEM-CS-DEBUG-001',
                    'ASP.NET Developer Exception Page Enabled',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-489',
                    'A05:2021',
                    'HIGH',
                    'csharp',
                    filepath,
                    lineno,
                    stripped,
                    'Developer exception middleware exposes stack traces and internal details to clients.',
                    'Use developer exception middleware only in local development environments.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/489.html'],
                ))
        return findings

    def _check_permissive_cors(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if 'AllowAnyOrigin' in stripped or 'SetIsOriginAllowed' in stripped:
                findings.append(_make_finding(
                    'SEM-CS-CORS-001',
                    'ASP.NET CORS Policy Allows Broad Origins',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-942',
                    'A05:2021',
                    'HIGH',
                    'csharp',
                    filepath,
                    lineno,
                    stripped[:120],
                    'The ASP.NET CORS policy allows any origin or dynamically approves origins, which broadens browser attack surface.',
                    'Use WithOrigins(...) with an explicit allowlist of trusted origins.',
                    {'csharp': 'policy.WithOrigins("https://app.example.com").AllowCredentials();'},
                    ['https://cwe.mitre.org/data/definitions/942.html'],
                ))
        return findings

    @staticmethod
    def _extract_dotnet_route(attributes: List[Tuple[int, str]]) -> str:
        for _, attribute in attributes:
            if re.search(r'(?i)\[(Route|HttpGet|HttpPost|HttpPut|HttpPatch|HttpDelete)', attribute):
                match = re.search(r'["\']([^"\']+)["\']', attribute)
                if match:
                    return match.group(1)
        return ''

    @staticmethod
    def _join_route_parts(base_path: str, route_path: str) -> str:
        parts = [part.strip('/') for part in (base_path, route_path) if part not in ('', '/')]
        return '/' + '/'.join(parts) if parts else '/'


class GoSemanticChecker:
    """
    Structural security checks for common Go web patterns.
    """

    def analyze(self, source: str, filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        lines = source.splitlines()
        findings.extend(self._check_sensitive_routes(lines, filepath))
        findings.extend(self._check_cors(lines, filepath))
        findings.extend(self._check_pprof(lines, filepath))
        return findings

    def _check_sensitive_routes(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        route_pattern = re.compile(
            r'(?i)(HandleFunc|GET|POST|PUT|PATCH|DELETE)\s*\(\s*["`]([^"`]+)["`]'
        )
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith('//'):
                continue
            match = route_pattern.search(stripped)
            if not match:
                continue
            path = match.group(2)
            if not _SENSITIVE_PATH_SEGMENTS.search(path):
                continue
            context = ' '.join(lines[max(0, lineno - 1):min(len(lines), lineno + 3)])
            if re.search(r'(?i)(auth|authorize|middleware|jwt|session)', context):
                continue
            findings.append(_make_finding(
                'SEM-GO-ROUTE-001',
                f'Sensitive Go Route Without Auth Middleware Signal: {path}',
                'BROKEN_ACCESS_CONTROL',
                'CWE-284',
                'A01:2021',
                'HIGH',
                'go',
                filepath,
                lineno,
                stripped[:120],
                'A sensitive Go route appears without nearby authentication or middleware signals.',
                'Wrap sensitive handlers with explicit auth middleware and verify authorization at the handler/service layer.',
                {},
                ['https://cwe.mitre.org/data/definitions/284.html'],
            ))
        return findings

    def _check_cors(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if re.search(r'(?i)AllowOrigins\s*:\s*\[\]string\s*\{\s*["`]\*["`]\s*\}', stripped) or \
               re.search(r'(?i)cors\.Default\s*\(\s*\)', stripped):
                findings.append(_make_finding(
                    'SEM-GO-CORS-001',
                    'Go CORS Configuration Allows All Origins',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-942',
                    'A05:2021',
                    'HIGH',
                    'go',
                    filepath,
                    lineno,
                    stripped[:120],
                    'The Go application configures permissive CORS for all origins.',
                    'Restrict CORS to explicit trusted origins and review credentials behavior.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/942.html'],
                ))
        return findings

    def _check_pprof(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if 'net/http/pprof' in stripped or re.search(r'(?i)pprof\.(Register|Handler)', stripped):
                findings.append(_make_finding(
                    'SEM-GO-PPROF-001',
                    'Go pprof Endpoint Exposure Signal',
                    'INFORMATION_DISCLOSURE',
                    'CWE-200',
                    'A05:2021',
                    'MEDIUM',
                    'go',
                    filepath,
                    lineno,
                    stripped[:120],
                    'pprof exposure can reveal performance data, goroutines, heap snapshots, and internal application behavior.',
                    'Expose pprof only on localhost, internal admin listeners, or behind strong authentication.',
                    {},
                    ['https://pkg.go.dev/net/http/pprof'],
                ))
        return findings


class ServiceConfigSemanticChecker:
    """
    Security checks for service and application config files such as properties,
    ini, toml, json, and similar key-value oriented formats.
    """

    _CHECKS = (
        ('SEM-SVC-001', 'Redis Protected Mode Disabled', r'(?i)protected-mode\s*(=|:)?\s*(no|false)', 'SECURITY_MISCONFIGURATION', 'CWE-250', 'A05:2021', 'HIGH'),
        ('SEM-SVC-002', 'Redis Binds to All Interfaces', r'(?i)\bbind\s*(=|:)?\s*(0\.0\.0\.0|\*)', 'SECURITY_MISCONFIGURATION', 'CWE-200', 'A05:2021', 'HIGH'),
        ('SEM-SVC-003', 'MongoDB Authorization Disabled', r'(?i)authorization\s*(=|:)?\s*(disabled|false|off)', 'BROKEN_ACCESS_CONTROL', 'CWE-306', 'A01:2021', 'HIGH'),
        ('SEM-SVC-004', 'MongoDB Binds to All Interfaces', r'(?i)(bindIpAll\s*(=|:)?\s*true|bindIp\s*(=|:)?\s*0\.0\.0\.0)', 'SECURITY_MISCONFIGURATION', 'CWE-200', 'A05:2021', 'HIGH'),
        ('SEM-SVC-005', 'Elasticsearch Security Disabled', r'(?i)xpack\.security\.enabled\s*(=|:)?\s*(false|0|off)', 'BROKEN_ACCESS_CONTROL', 'CWE-306', 'A01:2021', 'HIGH'),
        ('SEM-SVC-006', 'RabbitMQ TLS Verification Disabled', r'(?i)ssl_options\.verify\s*(=|:)?\s*verify_none', 'CRYPTOGRAPHIC_FAILURE', 'CWE-295', 'A02:2021', 'HIGH'),
        ('SEM-SVC-007', 'PostgreSQL Trust Authentication Configured', r'(?i)\bhost(all|ssl|nossl)?\s+all\s+all\s+0\.0\.0\.0/0\s+trust\b', 'BROKEN_ACCESS_CONTROL', 'CWE-306', 'A01:2021', 'CRITICAL'),
        ('SEM-SVC-008', 'PostgreSQL SSL Disabled', r'(?i)\bssl\s*=\s*(off|false|0)\b', 'CRYPTOGRAPHIC_FAILURE', 'CWE-319', 'A02:2021', 'HIGH'),
        ('SEM-SVC-009', 'MySQL Skip Grant Tables Enabled', r'(?i)skip-grant-tables', 'BROKEN_ACCESS_CONTROL', 'CWE-306', 'A01:2021', 'CRITICAL'),
        ('SEM-SVC-010', 'Grafana Anonymous Auth Enabled', r'(?i)auth\.anonymous\.enabled\s*(=|:)?\s*(true|1|on)', 'BROKEN_ACCESS_CONTROL', 'CWE-306', 'A01:2021', 'HIGH'),
        ('SEM-SVC-011', 'Vault TLS Disable Enabled', r'(?i)\btls_disable\s*(=|:)?\s*(1|true|on)\b', 'CRYPTOGRAPHIC_FAILURE', 'CWE-295', 'A02:2021', 'HIGH'),
        ('SEM-SVC-012', 'Nginx autoindex Enabled in Config', r'(?i)\bautoindex\s+(on|true)\b', 'SECURITY_MISCONFIGURATION', 'CWE-548', 'A05:2021', 'MEDIUM'),
        ('SEM-SVC-013', 'Apache Options Indexes Enabled', r'(?i)\bOptions\b[^\n]*\bIndexes\b', 'SECURITY_MISCONFIGURATION', 'CWE-548', 'A05:2021', 'MEDIUM'),
        ('SEM-SVC-014', 'Jenkins Unsecured Authorization Strategy', r'(?i)authorizationStrategy[^<\n]*(Unsecured|Legacy)', 'BROKEN_ACCESS_CONTROL', 'CWE-306', 'A01:2021', 'HIGH'),
    )

    def analyze(self, source: str, filepath: str, language: str) -> List[Dict]:
        findings: List[Dict] = []
        lines = source.splitlines()
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith(('#', '//', ';')):
                continue
            for finding_id, title, pattern, category, cwe, owasp, severity in self._CHECKS:
                if re.search(pattern, stripped):
                    findings.append(_make_finding(
                        finding_id,
                        title,
                        category,
                        cwe,
                        owasp,
                        severity,
                        language,
                        filepath,
                        lineno,
                        stripped[:120],
                        f'{title} was detected in a configuration file. This setting weakens the security posture of the associated service or framework.',
                        'Remove the insecure setting, restrict exposure to trusted networks, and enable the secure default for authentication or transport.',
                        {},
                        ['https://owasp.org/www-project-top-ten/'],
                    ))
        return findings


class MobileCodeSemanticChecker:
    """
    Security checks for Android/iOS source files beyond manifest/plist configuration.
    """

    def analyze(self, source: str, filepath: str, language: str) -> List[Dict]:
        findings: List[Dict] = []
        lines = source.splitlines()
        if language == 'kotlin':
            findings.extend(self._check_android_webview(lines, filepath))
            findings.extend(self._check_android_tls(lines, filepath))
        elif language == 'swift':
            findings.extend(self._check_ios_network(lines, filepath))
            findings.extend(self._check_ios_webview(lines, filepath))
        return findings

    def _check_android_webview(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        checks = {
            'SEM-MOBILE-CODE-001': (r'setJavaScriptEnabled\s*\(\s*true\s*\)|javaScriptEnabled\s*=\s*true', 'Android WebView Enables JavaScript', 'Enabling JavaScript in WebView increases XSS and bridge abuse risk when rendering untrusted content.'),
            'SEM-MOBILE-CODE-002': (r'addJavascriptInterface\s*\(', 'Android addJavascriptInterface Usage', 'JavaScript interfaces expose native methods to web content and can be abused by malicious pages.'),
            'SEM-MOBILE-CODE-003': (r'setAllowFileAccess\s*\(\s*true\s*\)|allowFileAccess\s*=\s*true|setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)', 'Android WebView File Access Relaxed', 'Relaxed WebView file access settings broaden local file and origin exposure.'),
            'SEM-MOBILE-CODE-004': (r'setSafeBrowsingEnabled\s*\(\s*false\s*\)', 'Android Safe Browsing Disabled', 'Disabling Safe Browsing removes URL and content reputation protections for embedded browsing flows.'),
            'SEM-MOBILE-CODE-005': (r'MIXED_CONTENT_ALWAYS_ALLOW|setMixedContentMode\s*\([^)]*ALWAYS_ALLOW', 'Android Mixed Content Always Allowed', 'Allowing mixed content weakens HTTPS protections and can expose users to downgraded subresource loading.'),
        }
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            for finding_id, (pattern, title, description) in checks.items():
                if re.search(pattern, stripped):
                    findings.append(_make_finding(
                        finding_id,
                        title,
                        'SECURITY_MISCONFIGURATION' if finding_id != 'SEM-MOBILE-CODE-002' else 'XSS',
                        'CWE-16' if finding_id != 'SEM-MOBILE-CODE-002' else 'CWE-749',
                        'A05:2021' if finding_id != 'SEM-MOBILE-CODE-002' else 'A03:2021',
                        'HIGH',
                        'kotlin',
                        filepath,
                        lineno,
                        stripped[:120],
                        description,
                        'Lock down WebView settings and expose only the minimum features required for the app workflow.',
                        {},
                        ['https://developer.android.com/privacy-and-security/risks/insecure-webview-native-bridges'],
                    ))
        return findings

    def _check_android_tls(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        patterns = {
            'SEM-MOBILE-CODE-006': (r'hostnameVerifier\s*\{\s*[^}]*true\s*\}|return\s+true\s*;\s*\}', 'Android HostnameVerifier Always Returns True'),
            'SEM-MOBILE-CODE-007': (r'onReceivedSslError[\s\S]{0,200}\.proceed\s*\(\s*\)|checkServerTrusted\s*\([^)]*\)\s*\{\s*\}|SslErrorHandler[^\n]*\n[^\n]*\.proceed\s*\(\s*\)', 'Android TLS Validation Bypass'),
        }
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            for finding_id, (pattern, title) in patterns.items():
                if re.search(pattern, stripped):
                    findings.append(_make_finding(
                        finding_id,
                        title,
                        'CRYPTOGRAPHIC_FAILURE',
                        'CWE-295',
                        'A02:2021',
                        'CRITICAL',
                        'kotlin',
                        filepath,
                        lineno,
                        stripped[:120],
                        'The mobile code appears to bypass hostname or certificate validation, enabling active man-in-the-middle attacks.',
                        'Restore platform TLS validation and trust only the intended certificate chain and hostname.',
                        {},
                        ['https://cwe.mitre.org/data/definitions/295.html'],
                    ))
        return findings

    def _check_ios_network(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if re.search(r'completionHandler\s*\(\s*\.useCredential\s*,\s*URLCredential\(trust:', stripped):
                findings.append(_make_finding(
                    'SEM-IOS-CODE-001',
                    'iOS Server Trust Bypass',
                    'CRYPTOGRAPHIC_FAILURE',
                    'CWE-295',
                    'A02:2021',
                    'CRITICAL',
                    'swift',
                    filepath,
                    lineno,
                    stripped[:120],
                    'The URLSession challenge handler appears to trust the server certificate unconditionally.',
                    'Validate the certificate chain and hostname explicitly, or delegate to platform defaults.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/295.html'],
                ))
            if re.search(r'URL\s*\(\s*string:\s*"http://', stripped):
                findings.append(_make_finding(
                    'SEM-IOS-CODE-002',
                    'iOS URLSession Uses Plain HTTP',
                    'CRYPTOGRAPHIC_FAILURE',
                    'CWE-319',
                    'A02:2021',
                    'MEDIUM',
                    'swift',
                    filepath,
                    lineno,
                    stripped[:120],
                    'The app constructs a plain HTTP URL in source code, which weakens transport security.',
                    'Use HTTPS endpoints only and keep ATS exceptions as narrow as possible.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/319.html'],
                ))
        return findings

    def _check_ios_webview(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if re.search(r'loadHTMLString\s*\([^,]*(html|body|content|markup|input)', stripped):
                findings.append(_make_finding(
                    'SEM-IOS-CODE-003',
                    'WKWebView loadHTMLString With Dynamic Input',
                    'XSS',
                    'CWE-79',
                    'A03:2021',
                    'HIGH',
                    'swift',
                    filepath,
                    lineno,
                    stripped[:120],
                    'Loading dynamic HTML directly into WKWebView can expose the app to script injection if the content is not sanitized.',
                    'Prefer remote trusted content or sanitize HTML before passing it to loadHTMLString.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/79.html'],
                ))
        return findings


class MobileConfigSemanticChecker:
    """
    Security checks for AndroidManifest / plist style XML configuration.
    """

    def analyze(self, source: str, filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        lines = source.splitlines()
        findings.extend(self._check_android_manifest(lines, filepath))
        findings.extend(self._check_ios_ats(lines, filepath))
        return findings

    def _check_android_manifest(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if 'android:debuggable="true"' in stripped:
                findings.append(_make_finding(
                    'SEM-MOBILE-001',
                    'Android Manifest Enables Debuggable Build',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-489',
                    'A05:2021',
                    'HIGH',
                    'xml',
                    filepath,
                    lineno,
                    stripped,
                    'android:debuggable="true" allows debugger attachment and can expose internal runtime state on production builds.',
                    'Ensure release manifests set android:debuggable="false" and derive debug flags from build variants.',
                    {},
                    ['https://developer.android.com/privacy-and-security/risks/android-debuggable'],
                ))
            if 'android:usesCleartextTraffic="true"' in stripped:
                findings.append(_make_finding(
                    'SEM-MOBILE-002',
                    'Android Manifest Allows Cleartext Traffic',
                    'CRYPTOGRAPHIC_FAILURE',
                    'CWE-319',
                    'A02:2021',
                    'HIGH',
                    'xml',
                    filepath,
                    lineno,
                    stripped,
                    'The app allows cleartext network traffic, which weakens transport security and can expose credentials or API traffic.',
                    'Set android:usesCleartextTraffic="false" and define a strict network security config.',
                    {},
                    ['https://developer.android.com/privacy-and-security/security-config'],
                ))
            if 'android:allowBackup="true"' in stripped:
                findings.append(_make_finding(
                    'SEM-MOBILE-003',
                    'Android Manifest Allows App Backup',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-530',
                    'A05:2021',
                    'MEDIUM',
                    'xml',
                    filepath,
                    lineno,
                    stripped,
                    'allowBackup can expose application data to device backup extraction if sensitive data is stored locally.',
                    'Disable backups for apps handling sensitive data or use backup rules to exclude secrets.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/530.html'],
                ))
            if re.search(r'android:exported="true"', stripped) and re.search(r'<(activity|service|receiver|provider)\b', stripped):
                findings.append(_make_finding(
                    'SEM-MOBILE-004',
                    'Android Component Exported Publicly',
                    'BROKEN_ACCESS_CONTROL',
                    'CWE-926',
                    'A01:2021',
                    'MEDIUM',
                    'xml',
                    filepath,
                    lineno,
                    stripped[:120],
                    'An Android component is exported publicly. Without permissions or intent validation, other apps may invoke it.',
                    'Export only components that must be public, and protect them with permissions and strict input validation.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/926.html'],
                ))
        return findings

    def _check_ios_ats(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if 'NSAllowsArbitraryLoads' in stripped:
                context = '\n'.join(lines[lineno - 1:min(len(lines), lineno + 3)])
                if re.search(r'(?i)<true\s*/?>', context):
                    findings.append(_make_finding(
                        'SEM-MOBILE-005',
                        'iOS ATS Allows Arbitrary Loads',
                        'CRYPTOGRAPHIC_FAILURE',
                        'CWE-319',
                        'A02:2021',
                        'HIGH',
                        'xml',
                        filepath,
                        lineno,
                        stripped,
                        'The iOS App Transport Security configuration allows arbitrary network loads, weakening HTTPS enforcement.',
                        'Remove NSAllowsArbitraryLoads or scope ATS exceptions narrowly to required domains.',
                        {},
                        ['https://developer.apple.com/documentation/bundleresources/information_property_list/nsapptransportsecurity'],
                    ))
        return findings


# ─────────────────────────────────────────────────────────────────────────────
# Docker / YAML / Terraform semantic checks
# ─────────────────────────────────────────────────────────────────────────────

class DockerfileSemanticChecker:
    """
    Security checks for Dockerfiles that require instruction-level context.
    """

    def analyze(self, source: str, filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        lines = source.splitlines()
        user_instructions: List[Tuple[int, str]] = []

        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith('#'):
                continue

            user_match = re.match(r'(?i)^USER\s+(.+)$', stripped)
            if user_match:
                user_instructions.append((lineno, user_match.group(1).strip()))

            if re.match(r'(?i)^EXPOSE\s+(22|2375|2376)\b', stripped):
                findings.append(_make_finding(
                    'SEM-DOCKER-PORT-001',
                    'Sensitive Service Port Exposed in Dockerfile',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-668',
                    'A05:2021',
                    'MEDIUM',
                    'dockerfile',
                    filepath,
                    lineno,
                    stripped,
                    'The Dockerfile exposes a port commonly associated with SSH or Docker daemon access. '
                    'Exposing these ports broadens attack surface and may unintentionally publish admin services.',
                    'Do not expose SSH or Docker daemon ports from application containers. Publish only required app ports.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/668.html'],
                ))

        if not user_instructions:
            findings.append(_make_finding(
                'SEM-DOCKER-USER-001',
                'Dockerfile Missing Non-Root USER',
                'SECURITY_MISCONFIGURATION',
                'CWE-250',
                'A05:2021',
                'HIGH',
                'dockerfile',
                filepath,
                1,
                'USER',
                'The Dockerfile never switches to a non-root user. Containers running as root increase the impact of a container breakout or app compromise.',
                'Create an application user and end the Dockerfile with USER <appuser>.',
                {'dockerfile': 'RUN addgroup --system app && adduser --system --ingroup app app\nUSER app'},
                ['https://cwe.mitre.org/data/definitions/250.html'],
            ))
        else:
            last_line, last_user = user_instructions[-1]
            if re.fullmatch(r'(?i)(root|0)(?::0)?', last_user):
                findings.append(_make_finding(
                    'SEM-DOCKER-USER-002',
                    'Dockerfile Final USER Is Root',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-250',
                    'A05:2021',
                    'HIGH',
                    'dockerfile',
                    filepath,
                    last_line,
                    f'USER {last_user}',
                    'The final Docker image runs as root. If the application is compromised, the attacker inherits root privileges inside the container.',
                    'Switch to a dedicated non-root runtime user before the final CMD/ENTRYPOINT.',
                    {'dockerfile': 'RUN addgroup --system app && adduser --system --ingroup app app\nUSER app'},
                    ['https://cwe.mitre.org/data/definitions/250.html'],
                ))

        return findings


class YamlSemanticChecker:
    """
    Security checks for Kubernetes-style YAML manifests.
    """

    def analyze(self, source: str, filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        lines = source.splitlines()
        findings.extend(self._check_github_actions(lines, filepath, source))
        findings.extend(self._check_docker_compose(lines, filepath, source))
        is_k8s_like = re.search(r'(?im)^\s*(apiVersion|kind)\s*:', source) is not None
        if not is_k8s_like:
            return findings

        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith('#'):
                continue

            if re.search(r'(?i)^privileged\s*:\s*true\b', stripped):
                findings.append(_make_finding(
                    'SEM-K8S-001',
                    'Kubernetes Container Runs Privileged',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-250',
                    'A05:2021',
                    'CRITICAL',
                    'yaml',
                    filepath,
                    lineno,
                    stripped,
                    'A privileged container can access host devices and kernel features, greatly increasing the impact of compromise.',
                    'Set privileged: false and remove unnecessary Linux capabilities.',
                    {'yaml': 'securityContext:\n  privileged: false\n  allowPrivilegeEscalation: false\n  capabilities:\n    drop: [ALL]'},
                    ['https://kubernetes.io/docs/concepts/security/pod-security-standards/'],
                ))

            if re.search(r'(?i)^(allowPrivilegeEscalation|hostNetwork|hostPID|hostIPC)\s*:\s*true\b', stripped):
                field = stripped.split(':', 1)[0]
                findings.append(_make_finding(
                    'SEM-K8S-002',
                    f'Kubernetes Dangerous Security Context: {field}',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-250',
                    'A05:2021',
                    'HIGH',
                    'yaml',
                    filepath,
                    lineno,
                    stripped,
                    f'The Kubernetes manifest enables {field}, which weakens workload isolation and increases host exposure.',
                    f'Set {field}: false unless there is a documented and reviewed operational requirement.',
                    {},
                    ['https://kubernetes.io/docs/concepts/security/pod-security-standards/'],
                ))

            if re.search(r'(?i)^hostPath\s*:', stripped):
                findings.append(_make_finding(
                    'SEM-K8S-003',
                    'Kubernetes hostPath Volume Mounted',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-668',
                    'A05:2021',
                    'HIGH',
                    'yaml',
                    filepath,
                    lineno,
                    stripped,
                    'hostPath mounts give the container direct access to the node filesystem. This is dangerous for multi-tenant or internet-facing workloads.',
                    'Avoid hostPath for application workloads. Use projected, configMap, secret, or persistentVolume claims instead.',
                    {},
                    ['https://kubernetes.io/docs/concepts/storage/volumes/#hostpath'],
                ))

            if re.search(r'(?i)^(runAsNonRoot\s*:\s*false|runAsUser\s*:\s*0)\b', stripped):
                findings.append(_make_finding(
                    'SEM-K8S-004',
                    'Kubernetes Workload Configured to Run as Root',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-250',
                    'A05:2021',
                    'HIGH',
                    'yaml',
                    filepath,
                    lineno,
                    stripped,
                    'The manifest explicitly allows the workload to run as root, increasing the impact of application compromise.',
                    'Set runAsNonRoot: true and use a non-zero runAsUser.',
                    {'yaml': 'securityContext:\n  runAsNonRoot: true\n  runAsUser: 10001'},
                    ['https://kubernetes.io/docs/concepts/security/pod-security-standards/'],
                ))

            if re.search(r'(?i)\bcluster-admin\b', stripped):
                findings.append(_make_finding(
                    'SEM-K8S-005',
                    'Kubernetes Manifest Grants cluster-admin',
                    'BROKEN_ACCESS_CONTROL',
                    'CWE-266',
                    'A01:2021',
                    'CRITICAL',
                    'yaml',
                    filepath,
                    lineno,
                    stripped,
                    'The manifest references cluster-admin, which grants full administrative control over the cluster.',
                    'Replace cluster-admin with the narrowest namespace-scoped Role or ClusterRole required for the workload.',
                    {},
                    ['https://kubernetes.io/docs/reference/access-authn-authz/rbac/'],
                ))

        return findings

    def _check_docker_compose(self, lines: List[str], filepath: str, source: str) -> List[Dict]:
        findings: List[Dict] = []
        is_compose_like = re.search(r'(?im)^\s*services\s*:\s*$', source) is not None
        if not is_compose_like:
            return findings

        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith('#'):
                continue

            if re.search(r'(?i)^privileged\s*:\s*true\b', stripped):
                findings.append(_make_finding(
                    'SEM-COMPOSE-001',
                    'docker-compose Service Runs Privileged',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-250',
                    'A05:2021',
                    'CRITICAL',
                    'yaml',
                    filepath,
                    lineno,
                    stripped,
                    'A docker-compose service runs in privileged mode, which dramatically increases the impact of container compromise.',
                    'Remove privileged mode and grant only the minimal capabilities required for the service.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/250.html'],
                ))

            if re.search(r'(?i)^network_mode\s*:\s*host\b', stripped):
                findings.append(_make_finding(
                    'SEM-COMPOSE-002',
                    'docker-compose Uses Host Network Mode',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-668',
                    'A05:2021',
                    'HIGH',
                    'yaml',
                    filepath,
                    lineno,
                    stripped,
                    'A docker-compose service uses host networking, which weakens isolation and exposes host services directly.',
                    'Use bridged networking and publish only the explicit ports required by the application.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/668.html'],
                ))

            if '/var/run/docker.sock' in stripped:
                findings.append(_make_finding(
                    'SEM-COMPOSE-003',
                    'docker-compose Mounts Docker Socket',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-250',
                    'A05:2021',
                    'CRITICAL',
                    'yaml',
                    filepath,
                    lineno,
                    stripped[:120],
                    'Mounting the Docker socket gives the container control over the host Docker daemon and often the host itself.',
                    'Avoid mounting /var/run/docker.sock into application containers.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/250.html'],
                ))

            if re.search(r'(?i)^user\s*:\s*(root|0)(:0)?\b', stripped):
                findings.append(_make_finding(
                    'SEM-COMPOSE-004',
                    'docker-compose Service Runs as Root',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-250',
                    'A05:2021',
                    'HIGH',
                    'yaml',
                    filepath,
                    lineno,
                    stripped,
                    'A docker-compose service explicitly runs as root, increasing the impact of runtime compromise.',
                    'Set a non-root user for the service and keep writable paths minimal.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/250.html'],
                ))

            if re.search(r'(?i)^\s*-\s*"(22|2375|2376|3306|5432):\1"', stripped):
                findings.append(_make_finding(
                    'SEM-COMPOSE-005',
                    'docker-compose Publishes Sensitive Administrative Port',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-668',
                    'A05:2021',
                    'HIGH',
                    'yaml',
                    filepath,
                    lineno,
                    stripped,
                    'A docker-compose service publishes a sensitive administrative or data-service port to the host.',
                    'Publish only application ports that must be reachable, and avoid exposing management or database ports directly.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/668.html'],
                ))

            if re.search(r'(?i)^cap_add\s*:\s*$|-\s*SYS_ADMIN\b', stripped):
                findings.append(_make_finding(
                    'SEM-COMPOSE-006',
                    'docker-compose Adds SYS_ADMIN Capability',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-250',
                    'A05:2021',
                    'HIGH',
                    'yaml',
                    filepath,
                    lineno,
                    stripped[:120],
                    'Granting SYS_ADMIN substantially broadens what a containerized process can do on the host kernel interface.',
                    'Drop all capabilities by default and add back only narrowly required capabilities.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/250.html'],
                ))

        return findings

    def _check_github_actions(self, lines: List[str], filepath: str, source: str) -> List[Dict]:
        findings: List[Dict] = []
        is_actions_workflow = re.search(r'(?im)^\s*jobs\s*:\s*$', source) and re.search(r'(?im)^\s*on\s*:\s*', source)
        if not is_actions_workflow:
            return findings

        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith('#'):
                continue

            if re.search(r'^\s*pull_request_target\s*:', stripped):
                findings.append(_make_finding(
                    'SEM-CI-001',
                    'GitHub Actions Uses pull_request_target',
                    'SUPPLY_CHAIN',
                    'CWE-829',
                    'A06:2021',
                    'HIGH',
                    'yaml',
                    filepath,
                    lineno,
                    stripped,
                    'pull_request_target runs in the context of the base repository and can become dangerous when combined with untrusted pull request code or writable tokens.',
                    'Prefer pull_request for untrusted contributions, or isolate pull_request_target workflows so they never execute attacker-controlled code.',
                    {},
                    ['https://securitylab.github.com/research/github-actions-preventing-pwn-requests/'],
                ))

            if re.search(r'permissions\s*:\s*write-all', stripped):
                findings.append(_make_finding(
                    'SEM-CI-002',
                    'GitHub Actions Grants write-all Permissions',
                    'BROKEN_ACCESS_CONTROL',
                    'CWE-732',
                    'A01:2021',
                    'HIGH',
                    'yaml',
                    filepath,
                    lineno,
                    stripped,
                    'The workflow grants broad write permissions to the GITHUB_TOKEN, increasing blast radius if the job is compromised.',
                    'Grant the minimum token permissions required per workflow or per job.',
                    {},
                    ['https://docs.github.com/actions/security-guides/automatic-token-authentication'],
                ))

            if re.search(r'uses\s*:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@v?\d+(?:\.\d+)?(?:\.\d+)?\b', stripped):
                findings.append(_make_finding(
                    'SEM-CI-003',
                    'GitHub Actions Third-Party Action Not Pinned to Commit SHA',
                    'SUPPLY_CHAIN',
                    'CWE-829',
                    'A06:2021',
                    'MEDIUM',
                    'yaml',
                    filepath,
                    lineno,
                    stripped[:120],
                    'The workflow references an action by tag or version rather than a full commit SHA, which makes the dependency mutable.',
                    'Pin third-party actions to a full commit SHA and review update cadence separately.',
                    {},
                    ['https://docs.github.com/actions/security-guides/security-hardening-for-github-actions'],
                ))

            if re.search(r'persist-credentials\s*:\s*true', stripped):
                findings.append(_make_finding(
                    'SEM-CI-004',
                    'actions/checkout Persists Credentials',
                    'BROKEN_ACCESS_CONTROL',
                    'CWE-522',
                    'A07:2021',
                    'MEDIUM',
                    'yaml',
                    filepath,
                    lineno,
                    stripped,
                    'Persisting checkout credentials exposes the token to later steps and scripts in the job.',
                    'Set persist-credentials: false unless later steps explicitly require Git push access.',
                    {},
                    ['https://github.com/actions/checkout'],
                ))

            if re.search(r'ACTIONS_ALLOW_UNSECURE_COMMANDS\s*:\s*true', stripped):
                findings.append(_make_finding(
                    'SEM-CI-005',
                    'GitHub Actions Enables Unsecure Commands',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-94',
                    'A05:2021',
                    'HIGH',
                    'yaml',
                    filepath,
                    lineno,
                    stripped,
                    'The workflow enables deprecated unsecure commands, which weakens command-channel protections.',
                    'Remove ACTIONS_ALLOW_UNSECURE_COMMANDS and use supported environment file mechanisms instead.',
                    {},
                    ['https://github.blog/changelog/2020-11-09-github-actions-removing-set-env-and-add-path-commands-on-november-16/'],
                ))

        return findings


class TerraformSemanticChecker:
    """
    Security checks for common Terraform misconfigurations that need block context.
    """

    def analyze(self, source: str, filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        lines = source.splitlines()

        for index, line in enumerate(lines):
            stripped = line.strip()
            if not stripped or stripped.startswith(('#', '//')):
                continue

            window = '\n'.join(lines[index:index + 10])
            lineno = index + 1

            if re.search(r'(?i)cidr_blocks\s*=\s*\[[^\]]*"0\.0\.0\.0/0"', window):
                if re.search(r'(?i)(from_port|to_port)\s*=\s*(22|3389|5432|3306|6379)\b', window):
                    findings.append(_make_finding(
                        'SEM-TF-001',
                        'Terraform Security Group Opens Sensitive Port to the Internet',
                        'SECURITY_MISCONFIGURATION',
                        'CWE-284',
                        'A05:2021',
                        'CRITICAL',
                        'terraform',
                        filepath,
                        lineno,
                        stripped,
                        'A Terraform rule allows 0.0.0.0/0 access to a sensitive management or data service port.',
                        'Restrict cidr_blocks to trusted IP ranges or a private network, and avoid exposing management ports publicly.',
                        {},
                        ['https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/security_group'],
                    ))
                    continue
                if re.search(r'(?i)(protocol\s*=\s*"-1"|from_port\s*=\s*0\b)', window):
                    findings.append(_make_finding(
                        'SEM-TF-002',
                        'Terraform Rule Allows Broad Internet Exposure',
                        'SECURITY_MISCONFIGURATION',
                        'CWE-284',
                        'A05:2021',
                        'HIGH',
                        'terraform',
                        filepath,
                        lineno,
                        stripped,
                        'A Terraform network rule exposes a broad port range to 0.0.0.0/0.',
                        'Restrict ingress rules to explicit ports and trusted CIDR ranges only.',
                        {},
                        ['https://cwe.mitre.org/data/definitions/284.html'],
                    ))

            if re.search(r'(?i)\bacl\s*=\s*"public-read(-write)?"', window) or re.search(r'(?i)block_public_(acls|policy)\s*=\s*false', window):
                findings.append(_make_finding(
                    'SEM-TF-003',
                    'Terraform Configures Public Object Storage Access',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-200',
                    'A05:2021',
                    'CRITICAL',
                    'terraform',
                    filepath,
                    lineno,
                    stripped,
                    'The Terraform configuration appears to allow public object storage access or disables public access blocking.',
                    'Set public access block controls to true and use private ACLs/policies by default.',
                    {},
                    ['https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html'],
                ))

            if re.search(r'(?i)(storage_encrypted|encrypted)\s*=\s*false\b', window):
                findings.append(_make_finding(
                    'SEM-TF-004',
                    'Terraform Disables Storage Encryption',
                    'CRYPTOGRAPHIC_FAILURE',
                    'CWE-311',
                    'A02:2021',
                    'HIGH',
                    'terraform',
                    filepath,
                    lineno,
                    stripped,
                    'The Terraform configuration explicitly disables encryption at rest for managed storage.',
                    'Enable encryption for databases, block storage, and buckets by default, ideally with customer-managed keys where required.',
                    {},
                    ['https://cwe.mitre.org/data/definitions/311.html'],
                ))

        return findings


# ─────────────────────────────────────────────────────────────────────────────
# Main entry point — called by the service layer
# ─────────────────────────────────────────────────────────────────────────────

def run_semantic_analysis(filepath: str, source: str, language: str) -> List[Dict]:
    """
    Run all applicable semantic checks for the given file and return findings.
    This is the single entry point called from the analysis pipeline.
    """
    findings: List[Dict] = []

    if language == 'python':
        checker = SemanticChecker()
        findings.extend(checker.analyze(source, filepath))

        taint_tracker = CrossFileTaintTracker()
        findings.extend(taint_tracker.analyze(source, filepath))

    elif language in ('javascript', 'typescript'):
        js_checker = JsSemanticChecker()
        findings.extend(js_checker.analyze(source, filepath))
    elif language == 'java':
        findings.extend(JavaSemanticChecker().analyze(source, filepath))
    elif language == 'csharp':
        findings.extend(DotNetSemanticChecker().analyze(source, filepath))
    elif language == 'go':
        findings.extend(GoSemanticChecker().analyze(source, filepath))
    elif language == 'kotlin':
        findings.extend(MobileCodeSemanticChecker().analyze(source, filepath, language))
    elif language == 'swift':
        findings.extend(MobileCodeSemanticChecker().analyze(source, filepath, language))
    elif language in ('json', 'toml', 'ini', 'properties'):
        findings.extend(ServiceConfigSemanticChecker().analyze(source, filepath, language))
    elif language == 'php':
        findings.extend(PhpSemanticChecker().analyze(source, filepath))
    elif language == 'ruby':
        findings.extend(RubySemanticChecker().analyze(source, filepath))
    elif language == 'dockerfile':
        findings.extend(DockerfileSemanticChecker().analyze(source, filepath))
    elif language == 'yaml':
        findings.extend(YamlSemanticChecker().analyze(source, filepath))
    elif language == 'terraform':
        findings.extend(TerraformSemanticChecker().analyze(source, filepath))
    elif language == 'xml':
        findings.extend(MobileConfigSemanticChecker().analyze(source, filepath))

    return findings
