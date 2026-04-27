"""
VulnScan Pro – Web Application Scanner
Passive + active scanning: headers, cookies, forms, injection probing, SSL/TLS analysis.
AUTHORIZED USE ONLY.
"""

import re
import json
import ssl
import time
import socket
import threading
import urllib.request
import urllib.parse
import urllib.error
from typing import List, Dict, Any, Optional, Set
from collections import deque
from html.parser import HTMLParser

from .analyzer import _make_finding
from .patterns_db import SECRET_PATTERNS

# ─────────────────────────────────────────────────────────────────────────────
# Attempt to import requests (optional dependency)
# ─────────────────────────────────────────────────────────────────────────────
try:
    import requests
    from requests.packages.urllib3.exceptions import InsecureRequestWarning
    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

# ─────────────────────────────────────────────────────────────────────────────
# Payloads
# ─────────────────────────────────────────────────────────────────────────────

SQLI_PAYLOADS = [
    ("'", ["syntax error", "mysql_fetch", "ORA-", "SQLite", "pg_query",
           "Unclosed quotation", "SQLSTATE", "microsoft sql", "driver sql"]),
    ("' OR '1'='1", ["admin", "user", "email", "password"]),
    ("' OR 1=1--", ["syntax", "error"]),
    ("1 AND 1=2 UNION SELECT NULL--", ["null", "union"]),
    ("'; WAITFOR DELAY '0:0:5'--", []),  # time-based blind (long response)
]

XSS_PAYLOADS = [
    '<script>alert("xvs")</script>',
    '"><script>alert("xvs")</script>',
    "'><img src=x onerror=alert('xvs')>",
    '<svg/onload=alert("xvs")>',
    'javascript:alert("xvs")',
    '{{7*7}}',         # template injection
    '${7*7}',
]
XSS_MARKER = 'xvs'

PATH_TRAVERSAL_PAYLOADS = [
    '../../../etc/passwd',
    '..%2F..%2F..%2Fetc%2Fpasswd',
    '....//....//....//etc/passwd',
    '%2e%2e/%2e%2e/%2e%2e/etc/passwd',
]
PATH_TRAVERSAL_SIGNATURES = ['root:x:', 'root:*:', '[boot loader]', 'Windows NT']

SSRF_INTERNAL = [
    'http://127.0.0.1/',
    'http://localhost/',
    'http://169.254.169.254/latest/meta-data/',
    'http://[::1]/',
]

OPEN_REDIRECT_PAYLOADS = [
    '//evil.example.com',
    'https://evil.example.com',
    '//evil.example.com/path',
]

SSTI_PAYLOADS = [
    ('{{7*7}}', '49'),
    ('${7*7}', '49'),
]

# XXE payloads — SSRF via external entity
XXE_PAYLOAD = '<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data/">]><root>&xxe;</root>'
XXE_OOB_MARKERS = ['ami-id', 'instance-id', 'local-hostname', 'security-credentials']
XXE_ERROR_MARKERS = ['SYSTEM', 'entity', 'DOCTYPE', 'XML parsing', 'SAXParseException', 'XMLSyntaxError']

# Parameter pollution payloads
HPP_PARAM = 'id'
HPP_VALUES = ['1', '1&id=2', '1%26id%3D2']

# Common admin/sensitive paths for auth bypass testing
AUTH_BYPASS_PATHS = [
    '/admin', '/admin/', '/admin/dashboard', '/admin/users',
    '/api/admin', '/api/internal', '/actuator', '/actuator/beans',
    '/actuator/env', '/management', '/debug', '/console',
    '/phpmyadmin', '/wp-admin', '/wp-login.php',
]

# Header-based auth bypass attempts
AUTH_BYPASS_HEADERS = [
    {'X-Forwarded-For': '127.0.0.1'},
    {'X-Real-IP': '127.0.0.1'},
    {'X-Originating-IP': '127.0.0.1'},
    {'X-Remote-IP': '127.0.0.1'},
    {'X-Client-IP': '127.0.0.1'},
    {'X-Custom-IP-Authorization': '127.0.0.1'},
    {'X-Forward-For': '127.0.0.1'},
]

CORS_TEST_ORIGIN = 'https://evil.example'
CORS_NULL_ORIGIN = 'null'
SOURCE_MAP_MAX_FETCHES = 6
SCRIPT_FETCH_MAX = 4
ARTIFACT_ANALYSIS_CHAR_LIMIT = 2_000_000
DISCOVERED_ENDPOINTS_MAX = 8
DEFAULT_USER_AGENT = 'VulnScan-Pro/1.2 (Security Scanner - Authorized Use Only)'
SENSITIVE_ROUTE_RE = re.compile(
    r'(?i)/(api|graphql|auth|login|logout|admin|internal|private|account|user|users|profile|'
    r'payment|invoice|report|reset|token|session|orders?)\b'
)
INTERNAL_PATH_RE = re.compile(
    r'(?i)(?:[A-Z]:\\\\[^"\'\s]+|/(?:home|srv|var|app|opt|Users|data|build)/[^"\'\s]+|'
    r'webpack://[^"\'\s]+|file://[^"\'\s]+)'
)

# GraphQL introspection query — minimal form that reveals the full schema
GRAPHQL_INTROSPECTION_QUERY = '{"query":"{__schema{types{name}}}"}'

# Common paths where GraphQL endpoints live
GRAPHQL_PATHS = ['/graphql', '/api/graphql', '/v1/graphql', '/query', '/gql']

# Common Swagger / OpenAPI doc paths
SWAGGER_PATHS = [
    '/swagger.json', '/swagger.yaml', '/swagger/v1/swagger.json',
    '/api-docs', '/api-docs.json', '/api/docs',
    '/openapi.json', '/openapi.yaml',
    '/v1/api-docs', '/v2/api-docs', '/v3/api-docs',
    '/docs', '/redoc',
]

# HTTP override headers to test
HTTP_OVERRIDE_HEADERS = [
    'X-HTTP-Method-Override',
    'X-Method-Override',
    'X-HTTP-Method',
    '_method',
]

EXPOSED_PATH_CHECKS = [
    {
        'path': '/.git/HEAD',
        'id': 'EXPOSED-GIT',
        'name': 'Exposed Git Metadata',
        'severity': 'CRITICAL',
        'description': 'Git repository metadata is publicly accessible. Attackers may reconstruct source code, secrets, and commit history.',
        'fix': 'Block access to .git paths at the web server or CDN layer.',
        'signatures': [r'^ref:\s+refs/heads/', r'^ref:\s+refs/remotes/'],
    },
    {
        'path': '/.env',
        'id': 'EXPOSED-ENV',
        'name': 'Exposed Environment File',
        'severity': 'CRITICAL',
        'description': 'An environment configuration file is publicly accessible. It may contain credentials, secrets, or database connection strings.',
        'fix': 'Store .env files outside the web root and block public access to dotfiles.',
        'signatures': [r'(?im)^(app_key|secret_key|database_url|db_password|redis_url|api_key)\s*='],
    },
    {
        'path': '/server-status',
        'id': 'EXPOSED-SERVER-STATUS',
        'name': 'Apache Server Status Exposed',
        'severity': 'HIGH',
        'description': 'Apache server-status is accessible and exposes request, worker, and backend details.',
        'fix': 'Disable mod_status publicly or restrict it by IP and authentication.',
        'signatures': [r'<title>Apache Status', r'Server Version:', r'Scoreboard Key'],
    },
    {
        'path': '/phpinfo.php',
        'id': 'EXPOSED-PHPINFO',
        'name': 'phpinfo() Output Exposed',
        'severity': 'HIGH',
        'description': 'A phpinfo page is publicly accessible and reveals PHP modules, paths, versions, and environment details.',
        'fix': 'Remove phpinfo() files from production environments.',
        'signatures': [r'<title>phpinfo\(\)</title>', r'PHP Version', r'phpinfo\(\)'],
    },
    {
        'path': '/actuator/env',
        'id': 'EXPOSED-ACTUATOR-ENV',
        'name': 'Spring Actuator Environment Exposed',
        'severity': 'CRITICAL',
        'description': 'Spring Actuator environment data is publicly accessible and may disclose secrets and internal configuration.',
        'fix': 'Restrict Actuator endpoints with authentication and network policy.',
        'signatures': [r'"activeProfiles"', r'"propertySources"', r'"systemProperties"'],
    },
    {
        'path': '/actuator/heapdump',
        'id': 'EXPOSED-HEAPDUMP',
        'name': 'Heap Dump Endpoint Exposed',
        'severity': 'CRITICAL',
        'description': 'A heap dump endpoint is accessible. Heap dumps may contain credentials, tokens, and application secrets.',
        'fix': 'Disable or restrict heap dump endpoints in production.',
        'content_types': ['application/octet-stream', 'application/x-java-archive'],
    },
    {
        'path': '/robots.txt',
        'id': 'INFO-ROBOTS',
        'name': 'robots.txt Discloses Sensitive Paths',
        'severity': 'LOW',
        'description': 'robots.txt contains disallowed paths that reveal administrative or sensitive application areas to unauthenticated users.',
        'fix': 'Do not rely on robots.txt for secrecy. Remove sensitive administrative paths from public discovery or protect them strongly.',
        'signatures': [r'(?im)^Disallow:\s*/(admin|backup|private|internal|debug|staging|console|manage)'],
    },
    {
        'path': '/crossdomain.xml',
        'id': 'CROSSDOMAIN-WILDCARD',
        'name': 'Permissive crossdomain.xml Policy',
        'severity': 'MEDIUM',
        'description': 'A legacy Flash crossdomain policy allows broad or wildcard access to the application origin.',
        'fix': 'Remove crossdomain.xml if not required. Otherwise restrict allowed domains to the narrowest trusted list.',
        'signatures': [r'allow-access-from[^>]+domain="(\*|https?://\*)"', r'site-control[^>]+permitted-cross-domain-policies="all"'],
    },
    {
        'path': '/clientaccesspolicy.xml',
        'id': 'CLIENTACCESS-WILDCARD',
        'name': 'Permissive clientaccesspolicy.xml Policy',
        'severity': 'MEDIUM',
        'description': 'A Silverlight client access policy allows wildcard domains or broad cross-domain access.',
        'fix': 'Remove clientaccesspolicy.xml if it is no longer needed, or restrict domains and headers to explicit trusted values.',
        'signatures': [r'(?is)<domain\s+uri="\*"', r'(?is)<allow-from>[\s\S]*<domain\s+uri="\*"'],
    },
]


def _generated_exposed_checks(prefix: str, start: int, paths: List[str], name_template: str,
                              severity: str, description: str, fix: str,
                              signatures: List[str] = None, content_types: List[str] = None) -> List[Dict[str, Any]]:
    checks = []
    for offset, path in enumerate(paths):
        checks.append({
            'path': path,
            'id': f'{prefix}-{start + offset}',
            'name': name_template.format(path=path),
            'severity': severity,
            'description': description,
            'fix': fix,
            'signatures': signatures or [],
            'content_types': content_types or [],
        })
    return checks


EXPOSED_PATH_CHECKS.extend(_generated_exposed_checks(
    'EXPOSED-BACKUP',
    501,
    [
        '/backup.zip', '/backup.tar.gz', '/site-backup.zip', '/www-backup.zip',
        '/public-backup.zip', '/app-backup.zip', '/archive.zip', '/latest-backup.zip',
        '/db-backup.sql.gz', '/dump.sql.gz', '/backup.sql', '/database.sql',
        '/db.sql', '/export.sql', '/storage.sql',
    ],
    'Backup or Dump Artifact Exposed: {path}',
    'HIGH',
    'A backup archive or database dump appears to be publicly accessible. These files often contain source code, credentials, user data, or configuration secrets.',
    'Remove backup artifacts from the web root, store them outside publicly served paths, and block them at the web server or CDN layer.',
    content_types=['application/zip', 'application/octet-stream', 'application/gzip', 'application/x-gzip', 'application/sql'],
))
EXPOSED_PATH_CHECKS.extend(_generated_exposed_checks(
    'EXPOSED-REPO',
    521,
    [
        '/.svn/entries', '/.svn/wc.db', '/.hg/hgrc', '/.hg/store/00changelog.i',
        '/.bzr/branch/branch.conf', '/.git/config', '/.git/index', '/.git/logs/HEAD',
        '/.DS_Store', '/.idea/workspace.xml',
    ],
    'Repository or Workspace Metadata Exposed: {path}',
    'HIGH',
    'Version-control or local workspace metadata is publicly accessible. This can reveal source structure, secrets, repository history, or developer environment details.',
    'Block access to repository metadata, dotfiles, and IDE artifacts in the web root.',
    signatures=[r'(?i)(svn|git|mercurial|branch\.conf|workspace\.xml|ref: refs/heads/|core\.repositoryformatversion)'],
    content_types=['text/plain', 'application/octet-stream', 'application/xml'],
))
EXPOSED_PATH_CHECKS.extend(_generated_exposed_checks(
    'EXPOSED-LOG',
    541,
    [
        '/storage/logs/laravel.log', '/logs/app.log', '/logs/error.log',
        '/debug.log', '/application.log', '/runtime.log', '/var/log/app.log',
        '/log/app.log', '/server.log', '/trace.log',
    ],
    'Application Log Exposed: {path}',
    'HIGH',
    'An application log file is publicly accessible. Logs frequently include stack traces, secrets, tokens, file paths, and internal network details.',
    'Store logs outside the web root and block public access to log directories and filenames.',
    signatures=[r'(?i)(exception|traceback|stack trace|sqlstate|token|authorization|password|error)'],
    content_types=['text/plain', 'text/html'],
))
EXPOSED_PATH_CHECKS.extend(_generated_exposed_checks(
    'EXPOSED-ACTUATOR',
    561,
    [
        '/actuator/mappings', '/actuator/prometheus', '/actuator/configprops',
        '/actuator/beans', '/actuator/threaddump', '/actuator/metrics',
        '/jolokia/list', '/jolokia/read/java.lang:type=Memory',
        '/swagger-ui.html', '/swagger-ui/index.html',
        '/redoc', '/v3/api-docs', '/v2/api-docs', '/openapi.json', '/api-docs',
    ],
    'Framework Diagnostic or API Doc Endpoint Exposed: {path}',
    'MEDIUM',
    'A framework diagnostic, actuator, metrics, or API documentation endpoint is publicly accessible and may disclose routes, beans, memory data, or internal operational details.',
    'Disable public diagnostic endpoints or place them behind authentication and network restrictions.',
    signatures=[r'(?i)(swagger|openapi|paths|mappings|metrics|prometheus|jolokia|beans|threaddump|memory)'],
    content_types=['application/json', 'text/html', 'text/plain'],
))
EXPOSED_PATH_CHECKS.extend(_generated_exposed_checks(
    'EXPOSED-CONFIG',
    581,
    [
        '/config.php.bak', '/config.php~', '/web.config.bak', '/settings.py.bak',
        '/.env.bak', '/.env.old', '/config/database.yml', '/application.properties',
        '/bootstrap.yml', '/local.settings.json',
    ],
    'Configuration File Exposed: {path}',
    'CRITICAL',
    'A configuration file or backup appears to be publicly accessible. These files often contain credentials, connection strings, or deployment secrets.',
    'Remove configuration backups from the web root and block direct access to application config files.',
    signatures=[r'(?i)(password|secret|api[_-]?key|jdbc:|database|connection|string|spring:|APP_KEY|DB_HOST)'],
    content_types=['text/plain', 'application/json', 'application/xml'],
))

# ─────────────────────────────────────────────────────────────────────────────
# HTML Parser
# ─────────────────────────────────────────────────────────────────────────────

class PageParser(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__()
        self.base_url = base_url
        self.links: List[str] = []
        self.forms: List[Dict] = []
        self.inputs: List[Dict] = []
        self.scripts: List[str] = []
        self.external_scripts: List[Dict] = []
        self.resources: List[Dict] = []
        self.comments: List[str] = []
        self._current_form: Optional[Dict] = None

    def handle_starttag(self, tag, attrs):
        attrs_dict = dict(attrs)
        if tag == 'a':
            href = attrs_dict.get('href', '')
            if href and not href.startswith(('#', 'mailto:', 'javascript:')):
                url = urllib.parse.urljoin(self.base_url, href)
                if url.startswith(('http://', 'https://')):
                    self.links.append(url)

        elif tag == 'form':
            self._current_form = {
                'action': urllib.parse.urljoin(self.base_url, attrs_dict.get('action', '')),
                'method': attrs_dict.get('method', 'get').upper(),
                'inputs': [],
                'enctype': attrs_dict.get('enctype', ''),
            }
            self.forms.append(self._current_form)

        elif tag in ('input', 'textarea', 'select'):
            input_data = {
                'name': attrs_dict.get('name', ''),
                'type': attrs_dict.get('type', 'text'),
                'value': attrs_dict.get('value', 'test'),
            }
            if self._current_form:
                self._current_form['inputs'].append(input_data)
            self.inputs.append(input_data)

        elif tag in ('script', 'img', 'iframe', 'audio', 'video', 'source'):
            resource_url = attrs_dict.get('src')
            if resource_url:
                self.resources.append({
                    'tag': tag,
                    'url': urllib.parse.urljoin(self.base_url, resource_url),
                })
            if tag == 'script' and resource_url:
                full_url = urllib.parse.urljoin(self.base_url, resource_url)
                self.scripts.append(full_url)
                self.external_scripts.append({
                    'url': full_url,
                    'has_integrity': 'integrity' in attrs_dict,
                })

        elif tag == 'link':
            resource_url = attrs_dict.get('href')
            if resource_url:
                self.resources.append({
                    'tag': tag,
                    'url': urllib.parse.urljoin(self.base_url, resource_url),
                })

    def handle_endtag(self, tag):
        if tag == 'form':
            self._current_form = None

    def handle_data(self, data):
        pass

    def handle_comment(self, data):
        self.comments.append(data)


# ─────────────────────────────────────────────────────────────────────────────
# HTTP Client wrapper
# ─────────────────────────────────────────────────────────────────────────────

class HttpClient:
    def __init__(
        self,
        timeout: Optional[float] = 10,
        *,
        default_headers: Optional[Dict[str, str]] = None,
        cookies: Optional[Dict[str, str]] = None,
        user_agent: Optional[str] = None,
        request_delay: float = 0.0,
    ):
        self.timeout = None if timeout is None or timeout <= 0 else timeout
        self.default_headers = dict(default_headers or {})
        self.cookies = dict(cookies or {})
        self.user_agent = user_agent or DEFAULT_USER_AGENT
        self.request_delay = max(request_delay, 0.0)
        self._rate_lock = threading.Lock()
        self._last_request_at = 0.0
        self.session = None
        if HAS_REQUESTS:
            self.session = requests.Session()
            self.session.verify = False
            session_headers = {'User-Agent': self.user_agent}
            session_headers.update(self.default_headers)
            self.session.headers.update(session_headers)
            if self.cookies:
                self.session.cookies.update(self.cookies)

    def request(
        self,
        method: str,
        url: str,
        params: dict = None,
        data: dict = None,
        json_data: dict = None,
        headers: dict = None,
        allow_redirects: bool = True,
    ) -> Optional[Dict]:
        try:
            self._pace()
            merged_headers = self._merged_headers(headers)
            if self.session:
                resp = self.session.request(
                    method.upper(),
                    url,
                    params=params,
                    data=data,
                    json=json_data,
                    headers=merged_headers,
                    timeout=self.timeout,
                    allow_redirects=allow_redirects,
                )
                return {
                    'url': resp.url,
                    'status': resp.status_code,
                    'headers': dict(resp.headers),
                    'body': resp.text,
                    'elapsed': resp.elapsed.total_seconds(),
                    'final_url': resp.url,
                }
            return self._urllib_request(
                method.upper(),
                url,
                params=params,
                data=data,
                json_data=json_data,
                headers=merged_headers,
                allow_redirects=allow_redirects,
            )
        except Exception as e:
            return {'error': str(e), 'url': url, 'status': 0, 'headers': {}, 'body': '', 'elapsed': 0}

    def get(self, url: str, params: dict = None, headers: dict = None, allow_redirects: bool = True) -> Optional[Dict]:
        return self.request('GET', url, params=params, headers=headers, allow_redirects=allow_redirects)

    def post(
        self,
        url: str,
        data: dict = None,
        json_data: dict = None,
        headers: dict = None,
        allow_redirects: bool = True,
    ) -> Optional[Dict]:
        return self.request('POST', url, data=data, json_data=json_data, headers=headers, allow_redirects=allow_redirects)

    def _urllib_request(
        self,
        method: str,
        url: str,
        params: dict = None,
        data: dict = None,
        json_data: dict = None,
        headers: dict = None,
        allow_redirects: bool = True,
    ) -> Dict:
        if params:
            url += '?' + urllib.parse.urlencode(params)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        request_headers = self._merged_headers(headers)

        payload = None
        if json_data is not None:
            payload = json.dumps(json_data).encode('utf-8')
            request_headers.setdefault('Content-Type', 'application/json')
        elif data is not None:
            payload = urllib.parse.urlencode(data).encode()
            request_headers.setdefault('Content-Type', 'application/x-www-form-urlencoded')

        req = urllib.request.Request(url, data=payload, headers=request_headers, method=method)

        if allow_redirects:
            opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
        else:
            class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, req, fp, code, msg, headers, newurl):
                    return None

            opener = urllib.request.build_opener(
                NoRedirectHandler(),
                urllib.request.HTTPSHandler(context=ctx),
            )

        try:
            with opener.open(req, timeout=self.timeout) as resp:
                body = '' if method == 'HEAD' else resp.read().decode('utf-8', errors='replace')
                return {
                    'url': url, 'status': resp.getcode(),
                    'headers': dict(resp.headers), 'body': body,
                    'elapsed': 0, 'final_url': resp.geturl(),
                }
        except urllib.error.HTTPError as e:
            return {
                'url': url,
                'status': e.code,
                'headers': dict(getattr(e, 'headers', {})),
                'body': e.read().decode('utf-8', errors='replace') if hasattr(e, 'read') else '',
                'elapsed': 0,
                'final_url': url,
            }
        except Exception as e:
            return {'error': str(e), 'url': url, 'status': 0, 'headers': {}, 'body': '', 'elapsed': 0}

    def _pace(self) -> None:
        if self.request_delay <= 0:
            return
        with self._rate_lock:
            now = time.monotonic()
            elapsed = now - self._last_request_at
            if self._last_request_at and elapsed < self.request_delay:
                time.sleep(self.request_delay - elapsed)
            self._last_request_at = time.monotonic()

    def _merged_headers(self, headers: Optional[Dict[str, str]]) -> Dict[str, str]:
        merged = {'User-Agent': self.user_agent}
        merged.update(self.default_headers)
        if self.cookies and not self.session:
            merged.setdefault('Cookie', self._cookie_header())
        if headers:
            merged.update(headers)
        return merged

    def _cookie_header(self) -> str:
        return '; '.join(f'{name}={value}' for name, value in self.cookies.items())


# ─────────────────────────────────────────────────────────────────────────────
# Web Scanner
# ─────────────────────────────────────────────────────────────────────────────

class WebScanner:
    def __init__(
        self,
        timeout: Optional[float] = 10,
        depth: int = 2,
        threads: int = 4,
        active_scan: bool = True,
        verbose: bool = False,
        default_headers: Optional[Dict[str, str]] = None,
        cookies: Optional[Dict[str, str]] = None,
        user_agent: Optional[str] = None,
        request_delay: float = 0.0,
        max_pages: int = 50,
        allowed_hosts: Optional[List[str]] = None,
    ):
        self.timeout = None if timeout is None or timeout <= 0 else timeout
        self.depth = depth
        self.threads = threads
        self.active_scan = active_scan
        self.verbose = verbose
        self.http = HttpClient(
            self.timeout,
            default_headers=default_headers,
            cookies=cookies,
            user_agent=user_agent,
            request_delay=request_delay,
        )
        self.max_pages = None if max_pages is None or max_pages <= 0 else max_pages
        self._configured_allowed_hosts = {
            normalized
            for host in (allowed_hosts or [])
            for normalized in [self._normalize_allowed_host(host)]
            if normalized
        }
        self.allowed_hosts: Set[str] = set()
        self._visited: Set[str] = set()
        self._lock = threading.Lock()
        self.findings: List[Dict] = []
        self._finding_keys: Set[tuple] = set()
        self._probed_origins: Set[str] = set()
        self._probed_graphql_origins: Set[str] = set()
        self._probed_swagger_origins: Set[str] = set()
        self._probed_jwt_origins: Set[str] = set()
        self._probed_xxe_origins: Set[str] = set()
        self._probed_auth_bypass_origins: Set[str] = set()
        self._probed_rate_limit_origins: Set[str] = set()
        self._checked_method_paths: Set[str] = set()
        self._checked_source_maps: Set[str] = set()
        self._checked_script_assets: Set[str] = set()
        self._base_domain = ''
        self._pages_scanned = 0

    def scan(self, start_url: str) -> List[Dict]:
        self.findings = []
        self._visited = set()
        self._finding_keys = set()
        self._probed_origins = set()
        self._probed_graphql_origins = set()
        self._probed_swagger_origins = set()
        self._probed_jwt_origins = set()
        self._probed_xxe_origins = set()
        self._probed_auth_bypass_origins = set()
        self._probed_rate_limit_origins = set()
        self._checked_method_paths = set()
        self._checked_source_maps = set()
        self._checked_script_assets = set()
        self._pages_scanned = 0
        self._base_domain = urllib.parse.urlparse(start_url).netloc.lower()
        self.allowed_hosts = set(self._configured_allowed_hosts)
        if self._base_domain:
            self.allowed_hosts.add(self._base_domain)
        queue = deque([(start_url, 0)])

        while queue:
            if self.max_pages is not None and self._pages_scanned >= self.max_pages:
                break
            url, depth = queue.popleft()
            if not self._is_allowed_url(url):
                continue
            normalized = self._normalize_url(url)
            with self._lock:
                if normalized in self._visited:
                    continue
                self._visited.add(normalized)

            if self.verbose:
                print(f"  [web] {url}")

            self._probe_origin(url)
            self._probe_graphql(url)
            self._probe_swagger(url)
            self._probe_jwt_none_algorithm(url)
            self._probe_xxe(url)
            self._probe_auth_bypass(url)
            self._probe_rate_limit(url)
            resp = self.http.get(url)
            if not resp or resp.get('error'):
                continue
            if not self._response_is_allowed(resp):
                continue
            self._pages_scanned += 1

            # Parse page for links and forms first so passive checks can use parser
            try:
                parser = PageParser(url)
                parser.feed(resp.get('body', ''))
            except Exception:
                parser = PageParser(url)

            # Passive checks on every page
            self._passive_checks(url, resp, parser)

            # Check HTML comments for sensitive info
            self._check_comments(url, parser.comments)
            self._check_mixed_content(url, parser.resources)
            discovered_script_links = self._inspect_script_assets(url, parser)
            discovered_map_links = self._check_source_maps(url, parser, resp)
            self._check_password_forms(url, parser.forms)

            # Active scanning
            if self.active_scan:
                for form in parser.forms:
                    action = form.get('action', '')
                    action_domain = urllib.parse.urlparse(action).netloc or self._base_domain
                    if action_domain != self._base_domain:
                        continue
                    self._test_form(form, resp.get('body', ''))
                self._test_url_params(url, resp)
                self._test_parameter_pollution(url)

            # Crawl links within same domain
            if depth < self.depth:
                for link in parser.links + discovered_script_links + discovered_map_links:
                    if self._is_allowed_url(link):
                        queue.append((link, depth + 1))

        return self.findings

    # ── Passive Checks ────────────────────────────────────────────────────

    def _passive_checks(self, url: str, resp: Dict, parser: 'PageParser' = None):
        self._check_security_headers(url, resp)
        self._check_cookies(url, resp)
        self._check_information_disclosure(url, resp)
        self._check_ssl(url)
        self._check_http_methods(url)
        self._check_cors_behavior(url)
        self._probe_cors_null_origin(url)
        self._probe_http_override(url)
        self._check_cache_control(url, resp)
        if parser is not None:
            self._check_sri(url, parser)

    def _check_security_headers(self, url: str, resp: Dict):
        headers = {k.lower(): v for k, v in resp.get('headers', {}).items()}
        required = {
            'strict-transport-security': ('HEADER-HSTS', 'Missing HSTS Header',
                'Without HSTS, browsers may connect over HTTP, enabling downgrade attacks.',
                'Add: Strict-Transport-Security: max-age=63072000; includeSubDomains; preload', 'MEDIUM'),
            'x-content-type-options': ('HEADER-XCTO', 'Missing X-Content-Type-Options',
                'Without nosniff, browser may MIME-sniff responses, enabling script execution.',
                'Add: X-Content-Type-Options: nosniff', 'LOW'),
            'x-frame-options': ('HEADER-XFO', 'Missing X-Frame-Options',
                'Page can be embedded in an iframe, enabling clickjacking attacks.',
                'Add: X-Frame-Options: DENY (or use CSP frame-ancestors)', 'MEDIUM'),
            'content-security-policy': ('HEADER-CSP', 'Missing Content-Security-Policy',
                'No CSP means XSS payloads can load arbitrary scripts.',
                "Add: Content-Security-Policy: default-src 'self'", 'MEDIUM'),
            'referrer-policy': ('HEADER-RP', 'Missing Referrer-Policy',
                'Without Referrer-Policy, full URL (including query params) may be sent to third parties.',
                'Add: Referrer-Policy: strict-origin-when-cross-origin', 'LOW'),
            'permissions-policy': ('HEADER-PP', 'Missing Permissions-Policy',
                'Without Permissions-Policy, pages can access camera, microphone, geolocation freely.',
                'Add: Permissions-Policy: camera=(), microphone=(), geolocation=()', 'LOW'),
            'cross-origin-opener-policy': ('HEADER-COOP', 'Missing Cross-Origin-Opener-Policy',
                'Without COOP, cross-window isolation is weaker and some cross-origin attacks remain easier.',
                'Add: Cross-Origin-Opener-Policy: same-origin', 'LOW'),
            'cross-origin-resource-policy': ('HEADER-CORP', 'Missing Cross-Origin-Resource-Policy',
                'Without CORP, resources are more exposed to cross-origin embedding contexts than necessary.',
                'Add: Cross-Origin-Resource-Policy: same-site', 'LOW'),
        }
        for header_name, (vid, name, desc, fix, sev) in required.items():
            if header_name not in headers:
                self._add(vid, name, 'SECURITY_MISCONFIGURATION', 'CWE-693', 'A05:2021', sev,
                          url, 0, '', desc, fix)

        # Check CSP for unsafe directives
        csp = headers.get('content-security-policy', '')
        if csp:
            if 'unsafe-inline' in csp:
                self._add('HEADER-CSP-UNSAFE', 'CSP Allows unsafe-inline',
                          'SECURITY_MISCONFIGURATION', 'CWE-693', 'A05:2021', 'MEDIUM',
                          url, 0, csp,
                          "CSP 'unsafe-inline' allows inline scripts, weakening XSS protection.",
                          "Replace unsafe-inline with nonces or hashes.")
            if 'unsafe-eval' in csp:
                self._add('HEADER-CSP-EVAL', 'CSP Allows unsafe-eval',
                          'SECURITY_MISCONFIGURATION', 'CWE-693', 'A05:2021', 'MEDIUM',
                          url, 0, csp,
                          "CSP 'unsafe-eval' allows eval() and similar dynamic code execution.",
                          "Remove unsafe-eval from CSP. Refactor code to not use eval.")

        # Server header info disclosure
        server = headers.get('server', '')
        if server and re.search(r'[0-9]', server):
            self._add('INFO-001', 'Server Version Disclosed',
                      'INFORMATION_DISCLOSURE', 'CWE-200', 'A05:2021', 'LOW',
                      url, 0, server,
                      f"Server header reveals version info: '{server}'. Helps attackers target known CVEs.",
                      "Remove or obscure the Server header in your web server configuration.")

        # X-Powered-By
        powered = headers.get('x-powered-by', '')
        if powered:
            self._add('INFO-002', 'Technology Stack Disclosed (X-Powered-By)',
                      'INFORMATION_DISCLOSURE', 'CWE-200', 'A05:2021', 'LOW',
                      url, 0, powered,
                      f"X-Powered-By reveals technology stack: '{powered}'.",
                      "Remove X-Powered-By header (e.g., app.disable('x-powered-by') in Express).")

        # CORS
        acao = headers.get('access-control-allow-origin', '')
        acac = headers.get('access-control-allow-credentials', '')
        if acao == '*' and acac.lower() == 'true':
            self._add('MISCONFIG-002', 'CORS – Wildcard with Credentials',
                      'SECURITY_MISCONFIGURATION', 'CWE-942', 'A05:2021', 'CRITICAL',
                      url, 0, f'ACAO: {acao}, ACAC: {acac}',
                      'CORS wildcard origin with Allow-Credentials=true lets any site make authenticated cross-origin requests.',
                      "Never combine Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true.")
        elif acao == '*':
            self._add('MISCONFIG-CORS-WILDCARD', 'CORS – Wildcard Origin',
                      'SECURITY_MISCONFIGURATION', 'CWE-942', 'A05:2021', 'MEDIUM',
                      url, 0, f'ACAO: {acao}',
                      'CORS allows requests from any origin. This increases attack surface and may expose public API data broadly.',
                      "Restrict Access-Control-Allow-Origin to the exact origins that require access.")

    def _check_cookies(self, url: str, resp: Dict):
        headers = {k.lower(): v for k, v in resp.get('headers', {}).items()}
        raw_cookies = headers.get('set-cookie', '')
        if not raw_cookies:
            return

        is_https = url.startswith('https://')
        cookies = raw_cookies if isinstance(raw_cookies, list) else [raw_cookies]

        for cookie in cookies:
            cookie_lower = cookie.lower()
            name = cookie.split('=')[0].strip()

            if 'httponly' not in cookie_lower:
                self._add('AUTH-003-A', f'Cookie "{name}" Missing HttpOnly Flag',
                          'BROKEN_AUTHENTICATION', 'CWE-1004', 'A07:2021', 'MEDIUM',
                          url, 0, cookie,
                          f'Cookie "{name}" is accessible to JavaScript — enables cookie theft via XSS.',
                          "Set HttpOnly flag on all session cookies.")

            if is_https and 'secure' not in cookie_lower:
                self._add('AUTH-003-B', f'Cookie "{name}" Missing Secure Flag',
                          'BROKEN_AUTHENTICATION', 'CWE-614', 'A07:2021', 'MEDIUM',
                          url, 0, cookie,
                          f'Cookie "{name}" transmitted over HTTP — vulnerable to network sniffing.',
                          "Set Secure flag on all cookies on HTTPS sites.")

            if 'samesite' not in cookie_lower:
                self._add('CSRF-002', f'Cookie "{name}" Missing SameSite Attribute',
                          'CSRF', 'CWE-1275', 'A01:2021', 'MEDIUM',
                          url, 0, cookie,
                          f'Cookie "{name}" has no SameSite attribute — vulnerable to CSRF.',
                          "Set SameSite=Strict or SameSite=Lax on session cookies.")

    def _check_information_disclosure(self, url: str, resp: Dict):
        body = resp.get('body', '')
        status = resp.get('status', 0)

        # Stack traces / error messages
        error_patterns = [
            (r'Traceback \(most recent call last\)', 'Python Traceback'),
            (r'at [A-Za-z0-9$.]+\.java:\d+', 'Java Stack Trace'),
            (r'<b>Fatal error</b>:', 'PHP Fatal Error'),
            (r'PHP Warning:', 'PHP Warning'),
            (r'MySQLSyntaxErrorException', 'MySQL Syntax Error'),
            (r'ORA-\d{5}', 'Oracle Database Error'),
            (r'SQLSTATE\[', 'SQL Error (PDO/SQLAlchemy)'),
            (r'Microsoft OLE DB Provider for SQL Server', 'MSSQL Error'),
            (r'pg_query\(\): Query failed', 'PostgreSQL Error'),
            (r'Uncaught (TypeError|ReferenceError|SyntaxError)', 'JavaScript Exception'),
            (r'javax\.servlet\.ServletException', 'Java Servlet Error'),
            (r'ActiveRecord::', 'Rails ActiveRecord Error'),
        ]
        for pattern, name in error_patterns:
            if re.search(pattern, body):
                self._add('INFO-003', f'Verbose Error Message – {name}',
                          'INFORMATION_DISCLOSURE', 'CWE-209', 'A05:2021', 'MEDIUM',
                          url, 0, f'[{name} found in response]',
                          f'Application exposes internal error details ({name}). Reveals stack, files, DB schema.',
                          "Configure a custom error handler that logs internally but shows only a generic message to users.")

        # Private IP addresses in response
        if re.search(r'\b(10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)\b', body):
            self._add('INFO-004', 'Internal IP Address Disclosed',
                      'INFORMATION_DISCLOSURE', 'CWE-200', 'A05:2021', 'LOW',
                      url, 0, '[private IP found in body]',
                      'Internal IP addresses leaked in response — reveals network topology.',
                      "Remove internal IPs from all responses.")

        # Email addresses in body
        emails = re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', body)
        if emails:
            self._add('INFO-005', 'Email Addresses Disclosed',
                      'INFORMATION_DISCLOSURE', 'CWE-200', 'A05:2021', 'LOW',
                      url, 0, f'Found: {emails[:3]}',
                      'Email addresses exposed in HTML source may be harvested for spam or phishing.',
                      "Use contact forms instead of mailto links. Obfuscate emails if displayed.")

        # Directory listing
        if re.search(r'Index of /', body) and re.search(r'<title>Index of', body, re.I):
            self._add('MISCONFIG-020', 'Directory Listing Enabled',
                      'SECURITY_MISCONFIGURATION', 'CWE-548', 'A05:2021', 'MEDIUM',
                      url, 0, '[Directory listing detected]',
                      'Web server lists directory contents — exposes file structure and potentially sensitive files.',
                      "Disable directory listing in web server config (e.g., Options -Indexes in Apache).")

        # AWS keys in page
        if re.search(r'AKIA[0-9A-Z]{16}', body):
            self._add('SECRET-001', 'AWS Access Key Exposed in Response',
                      'SENSITIVE_DATA', 'CWE-312', 'A02:2021', 'CRITICAL',
                      url, 0, '[AWS key found in response body]',
                      'AWS Access Key ID exposed in HTTP response. Attacker can access AWS services.',
                      "Revoke the key immediately. Never include credentials in web responses.")

    def _check_ssl(self, url: str):
        if not url.startswith('https://'):
            self._add('CRYPTO-TLS', 'Site Served Over HTTP (No TLS)',
                      'CRYPTOGRAPHIC_FAILURE', 'CWE-319', 'A02:2021', 'HIGH',
                      url, 0, url,
                      'Application served over unencrypted HTTP — credentials and data in plaintext.',
                      "Deploy TLS. Redirect all HTTP to HTTPS. Use HSTS.")
            return

        try:
            hostname = urllib.parse.urlparse(url).netloc.split(':')[0]
            ctx = ssl.create_default_context()
            with socket.create_connection((hostname, 443), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    proto = ssock.version()
                    cipher_name, _, bits = ssock.cipher()

                    if proto in ('TLSv1', 'TLSv1.1', 'SSLv2', 'SSLv3'):
                        self._add('CRYPTO-TLS-VER', f'Outdated TLS Version ({proto})',
                                  'CRYPTOGRAPHIC_FAILURE', 'CWE-326', 'A02:2021', 'HIGH',
                                  url, 0, proto,
                                  f'Server supports deprecated {proto}. Vulnerable to downgrade attacks.',
                                  "Disable TLS 1.0 and 1.1. Support only TLS 1.2 and TLS 1.3.")

                    if bits and bits < 128:
                        self._add('CRYPTO-TLS-BITS', f'Weak Cipher ({cipher_name}, {bits} bits)',
                                  'CRYPTOGRAPHIC_FAILURE', 'CWE-327', 'A02:2021', 'HIGH',
                                  url, 0, cipher_name,
                                  f'Cipher suite uses only {bits} bits — below security threshold.',
                                  "Disable weak cipher suites. Use ECDHE with AES-GCM.")
        except ssl.SSLCertVerificationError as e:
            self._add('CRYPTO-CERT', 'SSL Certificate Error',
                      'CRYPTOGRAPHIC_FAILURE', 'CWE-295', 'A02:2021', 'HIGH',
                      url, 0, str(e),
                      'SSL certificate validation failed — may indicate expired, self-signed, or spoofed cert.',
                      "Fix certificate: renew if expired, use a trusted CA, verify hostname matches.")
        except Exception:
            pass  # connection issues — skip

    def _check_comments(self, url: str, comments: List[str]):
        for comment in comments:
            sensitive_patterns = [
                (r'(?i)(password|passwd|pwd)\s*[:=]\s*\S+', 'Password in HTML Comment'),
                (r'(?i)(api.?key|apikey|token)\s*[:=]\s*\S+', 'API Key in HTML Comment'),
                (r'(?i)(todo|fixme|hack|workaround).*?(sql|inject|xss|vuln)', 'Security TODO in Comment'),
                (r'(?i)(debug|test|remove before|staging)\s*(url|endpoint|password)', 'Debug Info in Comment'),
                (r'AKIA[0-9A-Z]{16}', 'AWS Key in HTML Comment'),
            ]
            for pat, name in sensitive_patterns:
                if re.search(pat, comment):
                    self._add('INFO-006', f'{name}',
                              'INFORMATION_DISCLOSURE', 'CWE-615', 'A05:2021', 'MEDIUM',
                              url, 0, comment[:200],
                              f'Sensitive information found in HTML comment: {name}.',
                              "Remove all sensitive data from HTML comments before deployment.")

    def _probe_origin(self, url: str):
        parsed = urllib.parse.urlparse(url)
        origin = f'{parsed.scheme}://{parsed.netloc}'
        if origin in self._probed_origins:
            return
        self._probed_origins.add(origin)

        for check in EXPOSED_PATH_CHECKS:
            target = urllib.parse.urljoin(origin, check['path'])
            if not self._is_allowed_url(target):
                continue
            resp = self.http.get(target, allow_redirects=False)
            if not resp or resp.get('error') or resp.get('status') != 200:
                continue

            body = resp.get('body', '')
            headers = {k.lower(): v for k, v in resp.get('headers', {}).items()}
            content_type = str(headers.get('content-type', '')).lower()
            signatures = check.get('signatures', [])
            content_types = check.get('content_types', [])

            signature_hit = any(re.search(pattern, body, re.M) for pattern in signatures)
            type_hit = any(expected in content_type for expected in content_types)
            if signature_hit or type_hit:
                self._add(
                    check['id'],
                    check['name'],
                    'SECURITY_MISCONFIGURATION',
                    'CWE-538',
                    'A05:2021',
                    check['severity'],
                    target,
                    0,
                    check['path'],
                    check['description'],
                    check['fix'],
                )

    def _check_http_methods(self, url: str):
        if url in self._checked_method_paths:
            return
        self._checked_method_paths.add(url)

        options_resp = self.http.request('OPTIONS', url, allow_redirects=False)
        if options_resp and not options_resp.get('error'):
            allow_header = ''
            headers = options_resp.get('headers', {})
            for key in ('Allow', 'allow', 'Access-Control-Allow-Methods', 'access-control-allow-methods'):
                if key in headers:
                    allow_header = str(headers[key])
                    break

            dangerous = sorted({
                method.strip().upper()
                for method in re.split(r'[, ]+', allow_header)
                if method.strip().upper() in {'TRACE', 'TRACK', 'PUT', 'DELETE'}
            })
            if dangerous:
                self._add(
                    'METHODS-DANGEROUS',
                    'Dangerous HTTP Methods Enabled',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-16',
                    'A05:2021',
                    'HIGH' if any(method in {'TRACE', 'TRACK'} for method in dangerous) else 'MEDIUM',
                    url,
                    0,
                    allow_header,
                    f'The endpoint advertises potentially dangerous HTTP methods: {", ".join(dangerous)}.',
                    'Disable unnecessary methods such as TRACE, TRACK, PUT, and DELETE unless explicitly required and protected.',
                )

        trace_resp = self.http.request(
            'TRACE',
            url,
            headers={'X-VulnScan-Trace': 'trace-test'},
            allow_redirects=False,
        )
        if trace_resp and not trace_resp.get('error') and trace_resp.get('status') in (200, 201):
            body = trace_resp.get('body', '')
            if 'trace-test' in body.lower() or 'trace' in body[:200].lower():
                self._add(
                    'METHODS-TRACE',
                    'TRACE Method Enabled',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-16',
                    'A05:2021',
                    'HIGH',
                    url,
                    0,
                    'TRACE',
                    'TRACE is enabled and appears to reflect request data, which can aid cross-site tracing and debugging abuse.',
                    'Disable TRACE at the web server, reverse proxy, and CDN layers.',
                )

    def _check_cors_behavior(self, url: str):
        resp = self.http.request(
            'GET',
            url,
            headers={'Origin': CORS_TEST_ORIGIN},
            allow_redirects=False,
        )
        if not resp or resp.get('error'):
            return

        headers = {k.lower(): v for k, v in resp.get('headers', {}).items()}
        acao = str(headers.get('access-control-allow-origin', ''))
        acac = str(headers.get('access-control-allow-credentials', ''))

        if acao == CORS_TEST_ORIGIN and acac.lower() == 'true':
            self._add(
                'CORS-REFLECT-CREDS',
                'CORS Reflects Arbitrary Origin with Credentials',
                'SECURITY_MISCONFIGURATION',
                'CWE-942',
                'A05:2021',
                'CRITICAL',
                url,
                0,
                f'Origin: {CORS_TEST_ORIGIN}',
                'The server reflects an arbitrary Origin header and allows credentials, enabling authenticated cross-origin abuse.',
                'Use a strict allowlist for trusted origins and never reflect arbitrary Origin values with credentials.',
            )
        elif acao == CORS_TEST_ORIGIN:
            self._add(
                'CORS-REFLECT',
                'CORS Reflects Arbitrary Origin',
                'SECURITY_MISCONFIGURATION',
                'CWE-942',
                'A05:2021',
                'MEDIUM',
                url,
                0,
                f'Origin: {CORS_TEST_ORIGIN}',
                'The server reflects an arbitrary Origin header, indicating permissive CORS behavior.',
                'Return Access-Control-Allow-Origin only for a fixed allowlist of trusted origins.',
            )

    def _check_cache_control(self, url: str, resp: Dict):
        headers = {k.lower(): v for k, v in resp.get('headers', {}).items()}
        cache_control = headers.get('cache-control', '').lower()
        body = resp.get('body', '').lower()
        sensitive_keywords = ('password', 'token', 'account', 'credit', 'ssn', 'secret', 'auth')
        if any(kw in body for kw in sensitive_keywords):
            if 'no-store' not in cache_control:
                self._add(
                    'HEADER-CACHE',
                    'Sensitive Page Missing Cache-Control: no-store',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-525',
                    'A05:2021',
                    'LOW',
                    url, 0, cache_control or '(none)',
                    'Sensitive page response can be stored in browser or proxy caches, '
                    'exposing private data to subsequent users on shared devices.',
                    'Add Cache-Control: no-store, no-cache, must-revalidate to responses '
                    'that contain sensitive data (account pages, authentication flows, tokens).',
                )

    def _check_sri(self, url: str, parser: 'PageParser'):
        base_domain = urllib.parse.urlparse(url).netloc
        for script_info in parser.external_scripts:
            script_url = script_info.get('url', '')
            has_integrity = script_info.get('has_integrity', False)
            if not script_url or has_integrity:
                continue
            script_domain = urllib.parse.urlparse(script_url).netloc
            if script_domain and script_domain != base_domain:
                self._add(
                    'SRI-001',
                    'External Script Missing Subresource Integrity (SRI)',
                    'SUPPLY_CHAIN',
                    'CWE-829',
                    'A06:2021',
                    'MEDIUM',
                    url, 0, script_url,
                    f'External script from {script_domain} is loaded without an integrity= '
                    f'attribute. If the CDN is compromised, malicious script runs in your '
                    f"users' browsers.",
                    'Add integrity="sha384-<hash>" and crossorigin="anonymous" attributes '
                    'to all cross-origin <script> tags. Generate SRI hashes at '
                    'https://www.srihash.org/',
                )

    def _check_mixed_content(self, url: str, resources: List[Dict]):
        if not url.startswith('https://'):
            return

        insecure_resources = [
            resource['url']
            for resource in resources
            if resource.get('url', '').startswith('http://')
        ]
        if insecure_resources:
            self._add(
                'MIXED-CONTENT',
                'Mixed Content Loads Insecure Resources',
                'SECURITY_MISCONFIGURATION',
                'CWE-319',
                'A05:2021',
                'MEDIUM',
                url,
                0,
                insecure_resources[0],
                'The HTTPS page loads at least one resource over plain HTTP, weakening transport security and enabling content tampering.',
                'Serve all scripts, images, stylesheets, and frames over HTTPS only.',
            )

    def _inspect_script_assets(self, url: str, parser: PageParser) -> List[str]:
        discovered: List[str] = []
        for script_url in parser.scripts[:SCRIPT_FETCH_MAX]:
            if script_url in self._checked_script_assets:
                continue
            if not self._is_allowed_url(script_url):
                continue
            self._checked_script_assets.add(script_url)

            script_resp = self.http.get(script_url, allow_redirects=False)
            if not script_resp or script_resp.get('error') or script_resp.get('status') != 200:
                continue
            if not self._response_is_allowed(script_resp):
                continue

            headers = {k.lower(): v for k, v in script_resp.get('headers', {}).items()}
            content_type = str(headers.get('content-type', '')).lower()
            body = script_resp.get('body', '')
            if 'javascript' not in content_type and 'ecmascript' not in content_type and '.js' not in script_url:
                continue

            artifact_text = body[:ARTIFACT_ANALYSIS_CHAR_LIMIT]
            discovered.extend(self._extract_sensitive_urls(script_url, artifact_text))
            self._report_discovered_urls(
                'JS-BUNDLE-ENDPOINT-DISCOVERY',
                'JavaScript Bundle Reveals Sensitive Endpoints',
                script_url,
                artifact_text,
                discovered,
                'A publicly served JavaScript bundle contains same-origin API or administrative routes. '
                'This exposes hidden application surface to unauthenticated users.',
                'Avoid shipping internal-only route constants in public bundles. Split internal/admin code '
                'from public assets and protect sensitive endpoints with strong access control.',
            )

            for secret_name, masked_match in self._find_secret_exposures(artifact_text):
                self._add(
                    'JS-BUNDLE-SECRET',
                    f'JavaScript Bundle Exposes Secret Pattern: {secret_name}',
                    'SENSITIVE_DATA',
                    'CWE-200',
                    'A02:2021',
                    'HIGH',
                    script_url,
                    0,
                    masked_match,
                    'A publicly served JavaScript bundle contains a string that matches a credential or secret '
                    'pattern. Frontend assets are world-readable, so embedded secrets should be treated as exposed.',
                    'Remove credentials from client-side bundles. Move them to server-side configuration or a secure '
                    'backend proxy and rotate any exposed secret immediately.',
                )

        return discovered[:DISCOVERED_ENDPOINTS_MAX]

    def _check_source_maps(self, url: str, parser: PageParser, resp: Dict) -> List[str]:
        discovered: List[str] = []
        candidates = []
        body = resp.get('body', '')
        for comment in re.findall(r'sourceMappingURL\s*=\s*([^\s\'"]+)', body):
            candidates.append(urllib.parse.urljoin(url, comment.strip()))

        for script_url in parser.scripts[:SOURCE_MAP_MAX_FETCHES]:
            if script_url.endswith('.js'):
                candidates.append(f'{script_url}.map')

        unique_candidates = []
        for candidate in candidates:
            if candidate not in unique_candidates:
                unique_candidates.append(candidate)

        for candidate in unique_candidates[:SOURCE_MAP_MAX_FETCHES]:
            if candidate in self._checked_source_maps:
                continue
            if not self._is_allowed_url(candidate):
                continue
            self._checked_source_maps.add(candidate)
            map_resp = self.http.get(candidate, allow_redirects=False)
            if not map_resp or map_resp.get('error') or map_resp.get('status') != 200:
                continue

            headers = {k.lower(): v for k, v in map_resp.get('headers', {}).items()}
            content_type = str(headers.get('content-type', '')).lower()
            map_body = map_resp.get('body', '')
            if 'json' in content_type or '"sources"' in map_body or '"version"' in map_body:
                self._add(
                    'EXPOSED-SOURCEMAP',
                    'Source Map Exposed',
                    'INFORMATION_DISCLOSURE',
                    'CWE-200',
                    'A05:2021',
                    'MEDIUM',
                    candidate,
                    0,
                    candidate,
                    'A JavaScript source map is publicly accessible and may reveal original source code, comments, internal paths, or hidden logic.',
                    'Do not publish development source maps in production unless they are intentionally public and scrubbed.',
                )
                discovered.extend(self._analyze_source_map(candidate, map_body))

        return discovered[:DISCOVERED_ENDPOINTS_MAX]

    def _analyze_source_map(self, source_map_url: str, map_body: str) -> List[str]:
        discovered: List[str] = []
        artifact_text = map_body[:ARTIFACT_ANALYSIS_CHAR_LIMIT]

        try:
            payload = json.loads(map_body)
        except Exception:
            payload = {}

        sources = [str(item) for item in payload.get('sources', []) if item]
        sources_content = [str(item) for item in payload.get('sourcesContent', []) if item]
        combined_text = "\n".join((sources + sources_content))[:ARTIFACT_ANALYSIS_CHAR_LIMIT]
        internal_path = next((entry for entry in sources if INTERNAL_PATH_RE.search(entry)), '')
        if not internal_path:
            match = INTERNAL_PATH_RE.search(combined_text)
            internal_path = match.group(0) if match else ''
        if internal_path:
            self._add(
                'SOURCEMAP-INTERNAL-PATH',
                'Source Map Leaks Internal Source Paths',
                'INFORMATION_DISCLOSURE',
                'CWE-200',
                'A05:2021',
                'MEDIUM',
                source_map_url,
                0,
                internal_path,
                'The exposed source map reveals internal filesystem or build paths. This leaks repository structure, '
                'deployment details, or developer workstation locations.',
                'Strip source maps from production builds or scrub absolute/internal paths before publishing them.',
            )

        discovered.extend(self._extract_sensitive_urls(source_map_url, combined_text or artifact_text))
        self._report_discovered_urls(
            'SOURCEMAP-ENDPOINT-DISCOVERY',
            'Source Map Reveals Sensitive Endpoints',
            source_map_url,
            combined_text or artifact_text,
            discovered,
            'The exposed source map contains same-origin API or administrative endpoints. Attackers can use this '
            'metadata to enumerate hidden application functionality without brute-force discovery.',
            'Do not publish source maps for private application code in production. Protect sensitive endpoints with '
            'server-side access control even if they are referenced by frontend code.',
        )

        for secret_name, masked_match in self._find_secret_exposures(combined_text or artifact_text):
            self._add(
                'SOURCEMAP-SECRET',
                f'Source Map Exposes Secret Pattern: {secret_name}',
                'SENSITIVE_DATA',
                'CWE-200',
                'A02:2021',
                'HIGH',
                source_map_url,
                0,
                masked_match,
                'The exposed source map contains a string that matches a credential or secret pattern. Source maps are '
                'public artifacts when reachable from the web, so embedded secrets should be treated as compromised.',
                'Remove credentials from source code and frontend build artifacts. Rotate any exposed secret and disable '
                'public access to production source maps.',
            )

        return discovered[:DISCOVERED_ENDPOINTS_MAX]

    def _extract_sensitive_urls(self, base_url: str, text: str) -> List[str]:
        discovered: List[str] = []
        for match in re.finditer(r'["\']((?:https?://[^"\']+|/[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]{2,}))["\']', text):
            raw_url = match.group(1).strip()
            if not SENSITIVE_ROUTE_RE.search(raw_url):
                continue
            normalized = urllib.parse.urljoin(base_url, raw_url)
            normalized = normalized.split('#', 1)[0]
            if not self._is_allowed_url(normalized):
                continue
            if normalized not in discovered:
                discovered.append(normalized)
            if len(discovered) >= DISCOVERED_ENDPOINTS_MAX:
                break
        return discovered

    def _find_secret_exposures(self, text: str) -> List[tuple]:
        findings: List[tuple] = []
        for pattern in SECRET_PATTERNS:
            match = re.search(pattern.get('pattern', ''), text)
            if not match:
                continue
            secret_name = str(pattern.get('name', 'Secret'))
            findings.append((secret_name, self._mask_secret(match.group(0))))
            if len(findings) >= 3:
                break
        return findings

    @staticmethod
    def _mask_secret(value: str) -> str:
        cleaned = str(value).strip().replace('\r', '\\r').replace('\n', '\\n')
        if len(cleaned) <= 12:
            return cleaned[:3] + '...' if len(cleaned) > 3 else '***'
        return f'{cleaned[:6]}...{cleaned[-4:]}'

    def _report_discovered_urls(
        self,
        finding_id: str,
        name: str,
        artifact_url: str,
        artifact_text: str,
        discovered: List[str],
        description: str,
        fix: str,
    ) -> None:
        if not discovered:
            return
        snippet = ', '.join(discovered[:3])
        self._add(
            finding_id,
            name,
            'INFORMATION_DISCLOSURE',
            'CWE-200',
            'A05:2021',
            'MEDIUM',
            artifact_url,
            0,
            snippet,
            description,
            fix,
        )

    def _check_password_forms(self, url: str, forms: List[Dict]):
        for form in forms:
            has_password = any(inp.get('type', '').lower() == 'password' for inp in form.get('inputs', []))
            if not has_password:
                continue

            action = form.get('action') or url
            if action.startswith('http://'):
                self._add(
                    'AUTH-PASSWORD-HTTP',
                    'Password Form Posts Over HTTP',
                    'BROKEN_AUTHENTICATION',
                    'CWE-319',
                    'A07:2021',
                    'HIGH',
                    action,
                    0,
                    action,
                    'A password form submits to an HTTP endpoint, exposing credentials to interception.',
                    'Serve the form and its submission endpoint exclusively over HTTPS.',
                )

    # ── Active Checks ─────────────────────────────────────────────────────

    def _test_form(self, form: Dict, baseline_body: str):
        if not form.get('action') or not form.get('inputs'):
            return

        method = form.get('method', 'GET')
        action = form.get('action')
        if not self._is_allowed_url(action):
            return

        # Check for CSRF token
        inputs = form.get('inputs', [])
        has_csrf = any(
            re.search(r'(?i)(csrf|_token|authenticity|nonce)', inp.get('name', ''))
            for inp in inputs
        )
        if not has_csrf and method == 'POST':
            self._add('CSRF-001', 'Missing CSRF Token in Form',
                      'CSRF', 'CWE-352', 'A01:2021', 'HIGH',
                      action, 0, f'Form action: {action}',
                      f'POST form at {action} has no CSRF token — vulnerable to cross-site request forgery.',
                      "Add a CSRF token field. Validate it server-side on every state-changing request.")

        # Build base data dict
        base_data = {inp['name']: inp.get('value', 'test') for inp in inputs if inp.get('name')}

        for inp in inputs:
            iname = inp.get('name', '')
            itype = inp.get('type', 'text')
            if not iname or itype in ('submit', 'button', 'image', 'reset', 'hidden', 'file'):
                continue

            # SQL injection test
            for payload, error_sigs in SQLI_PAYLOADS:
                test_data = {**base_data, iname: payload}
                start = time.time()
                if method == 'POST':
                    resp = self.http.post(action, data=test_data)
                else:
                    resp = self.http.get(action, params=test_data)
                elapsed = time.time() - start

                if resp and not resp.get('error'):
                    if not self._response_is_allowed(resp):
                        continue
                    body = resp.get('body', '').lower()
                    if any(sig.lower() in body for sig in error_sigs if sig):
                        self._add('INJ-001-WEB', f'SQL Injection – Form Field "{iname}"',
                                  'INJECTION', 'CWE-89', 'A03:2021', 'CRITICAL',
                                  action, 0, f'Field: {iname}, Payload: {payload}',
                                  f'Form field "{iname}" at {action} appears vulnerable to SQL injection (error-based).',
                                  "Use parameterized queries. Validate all input server-side.")
                        break

                    # Time-based blind check (only for the WAITFOR payload)
                    if 'WAITFOR' in payload and elapsed >= 4:
                        self._add('INJ-001-BLIND', f'Possible Blind SQLi – Form Field "{iname}"',
                                  'INJECTION', 'CWE-89', 'A03:2021', 'HIGH',
                                  action, 0, f'Field: {iname}, Response delay: {elapsed:.1f}s',
                                  f'Form field "{iname}" caused {elapsed:.1f}s delay with time-based SQLi payload — possible blind injection.',
                                  "Use parameterized queries. Investigate response time anomalies.")

            # XSS test
            for xss_payload in XSS_PAYLOADS:
                test_data = {**base_data, iname: xss_payload}
                if method == 'POST':
                    resp = self.http.post(action, data=test_data)
                else:
                    resp = self.http.get(action, params=test_data)

                if resp and not resp.get('error'):
                    if not self._response_is_allowed(resp):
                        continue
                    body = resp.get('body', '')
                    if XSS_MARKER in body and (xss_payload in body or urllib.parse.unquote(xss_payload) in body):
                        self._add('XSS-WEB', f'Reflected XSS – Form Field "{iname}"',
                                  'XSS', 'CWE-79', 'A03:2021', 'HIGH',
                                  action, 0, f'Field: {iname}, Payload: {xss_payload[:60]}',
                                  f'Field "{iname}" reflects XSS payload unescaped — cross-site scripting confirmed.',
                                  "HTML-encode all output. Enable Content-Security-Policy.")
                        break

            # SSTI test
            for payload, expected in SSTI_PAYLOADS:
                test_data = {**base_data, iname: payload}
                if method == 'POST':
                    resp = self.http.post(action, data=test_data)
                else:
                    resp = self.http.get(action, params=test_data)

                if resp and not resp.get('error'):
                    if not self._response_is_allowed(resp):
                        continue
                    body = resp.get('body', '')
                    if expected in body and expected not in baseline_body:
                        self._add('SSTI-WEB', f'Possible SSTI – Form Field "{iname}"',
                                  'INJECTION', 'CWE-94', 'A03:2021', 'HIGH',
                                  action, 0, f'Field: {iname}, Payload: {payload}',
                                  f'Field "{iname}" caused template expression output ({expected}) in the response — possible server-side template injection.',
                                  "Never render user input as template code. Treat it strictly as data.")
                        break

    def _test_url_params(self, url: str, resp: Dict):
        parsed = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qs(parsed.query)
        if not params:
            return

        baseline_body = resp.get('body', '')

        for param in params:
            # SQL injection
            for payload, error_sigs in SQLI_PAYLOADS:
                test_params = {**{k: v[0] for k, v in params.items()}, param: payload}
                test_url = parsed._replace(query=urllib.parse.urlencode(test_params)).geturl()
                test_resp = self.http.get(test_url)
                if not test_resp or test_resp.get('error'):
                    continue
                if not self._response_is_allowed(test_resp):
                    continue
                body = test_resp.get('body', '').lower()
                if any(sig.lower() in body for sig in error_sigs if sig):
                    self._add('INJ-001-WEB', f'SQL Injection - Param "{param}"',
                              'INJECTION', 'CWE-89', 'A03:2021', 'CRITICAL',
                              url, 0, f'Param: {param}, Payload: {payload}',
                              f'URL parameter "{param}" appears vulnerable to SQL injection.',
                              "Use parameterized queries and validate all user-controlled input.")
                    break

            # XSS
            for payload in XSS_PAYLOADS:
                test_params = {**{k: v[0] for k, v in params.items()}, param: payload}
                test_url = parsed._replace(query=urllib.parse.urlencode(test_params)).geturl()
                test_resp = self.http.get(test_url)
                if not test_resp or test_resp.get('error'):
                    continue
                if not self._response_is_allowed(test_resp):
                    continue
                body = test_resp.get('body', '')
                if XSS_MARKER in body and (payload in body or urllib.parse.unquote(payload) in body):
                    self._add('XSS-WEB', f'Reflected XSS - Param "{param}"',
                              'XSS', 'CWE-79', 'A03:2021', 'HIGH',
                              url, 0, f'Param: {param}, Payload: {payload[:60]}',
                              f'URL parameter "{param}" reflects HTML/JS payloads without escaping.',
                              "HTML-encode output and enforce a restrictive Content-Security-Policy.")
                    break

            # SSTI
            for payload, expected in SSTI_PAYLOADS:
                test_params = {**{k: v[0] for k, v in params.items()}, param: payload}
                test_url = parsed._replace(query=urllib.parse.urlencode(test_params)).geturl()
                test_resp = self.http.get(test_url)
                if not test_resp or test_resp.get('error'):
                    continue
                if not self._response_is_allowed(test_resp):
                    continue
                body = test_resp.get('body', '')
                if expected in body and expected not in baseline_body:
                    self._add('SSTI-WEB', f'Possible SSTI - Param "{param}"',
                              'INJECTION', 'CWE-94', 'A03:2021', 'HIGH',
                              url, 0, f'Param: {param}, Payload: {payload}',
                              f'URL parameter "{param}" caused template expression output ({expected}) in the response.',
                              "Never render user input as template code. Treat it strictly as data.")
                    break

            # Path traversal
            for payload in PATH_TRAVERSAL_PAYLOADS:
                test_params = {**{k: v[0] for k, v in params.items()}, param: payload}
                test_url = parsed._replace(query=urllib.parse.urlencode(test_params)).geturl()
                r = self.http.get(test_url)
                if r and not r.get('error'):
                    if not self._response_is_allowed(r):
                        continue
                    body = r.get('body', '')
                    if any(sig in body for sig in PATH_TRAVERSAL_SIGNATURES):
                        self._add('PATH-WEB', f'Path Traversal – Param "{param}"',
                                  'PATH_TRAVERSAL', 'CWE-22', 'A01:2021', 'CRITICAL',
                                  url, 0, f'Param: {param}, Payload: {payload}',
                                  f'URL parameter "{param}" is vulnerable to path traversal — /etc/passwd content detected.',
                                  "Resolve canonical paths and validate they start within allowed base directory.")
                        break

            # Open redirect
            for payload in OPEN_REDIRECT_PAYLOADS:
                test_params = {**{k: v[0] for k, v in params.items()}, param: payload}
                test_url = parsed._replace(query=urllib.parse.urlencode(test_params)).geturl()
                r = self.http.get(test_url, allow_redirects=False)
                if r and not r.get('error'):
                    loc = r.get('headers', {}).get('location', r.get('headers', {}).get('Location', ''))
                    if loc and any(p in loc for p in OPEN_REDIRECT_PAYLOADS):
                        self._add('REDIR-WEB', f'Open Redirect – Param "{param}"',
                                  'OPEN_REDIRECT', 'CWE-601', 'A01:2021', 'MEDIUM',
                                  url, 0, f'Param: {param}, Redirect to: {loc}',
                                  f'URL parameter "{param}" redirects to external URL without validation.',
                                  "Validate redirect destinations against an allowlist of trusted URLs.")
                        break

            # SSRF probe (only mark as potential — no actual internal access expected)
            for ssrf_url in SSRF_INTERNAL[:1]:  # limit to one probe
                test_params = {**{k: v[0] for k, v in params.items()}, param: ssrf_url}
                test_url = parsed._replace(query=urllib.parse.urlencode(test_params)).geturl()
                r = self.http.get(test_url)
                if r and not r.get('error') and r.get('status', 0) == 200:
                    if not self._response_is_allowed(r):
                        continue
                    body = r.get('body', '')
                    # Only report if response looks like it came from an internal service
                    if re.search(r'(ami-id|instance-id|local-hostname|169\.254)', body):
                        self._add('SSRF-WEB', f'SSRF – Param "{param}" Fetches Internal Resources',
                                  'SSRF', 'CWE-918', 'A10:2021', 'CRITICAL',
                                  url, 0, f'Param: {param}, Internal URL fetched: {ssrf_url}',
                                  f'Parameter "{param}" caused the server to fetch the internal URL {ssrf_url} — cloud metadata accessible.',
                                  "Validate URLs against an allowlist. Block access to private IP ranges.")

    # ── Advanced Active Probes ────────────────────────────────────────────

    def _probe_graphql(self, base_url: str):
        """Probe common GraphQL endpoints for unauthenticated introspection."""
        parsed = urllib.parse.urlparse(base_url)
        origin = f'{parsed.scheme}://{parsed.netloc}'
        if origin in self._probed_graphql_origins:
            return
        self._probed_graphql_origins.add(origin)
        for path in GRAPHQL_PATHS:
            target = origin + path
            if not self._is_allowed_url(target):
                continue
            # POST introspection query
            resp = self.http.post(
                target,
                json_data={"query": "{__schema{types{name}}}"},
                headers={'Content-Type': 'application/json'},
            )
            if not resp or resp.get('error'):
                continue
            body = resp.get('body', '')
            status = resp.get('status', 0)
            if status == 200 and '"__schema"' in body and '"types"' in body:
                self._add(
                    'GRAPHQL-INTROSPECTION-001',
                    'GraphQL Introspection Enabled (Unauthenticated)',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-200',
                    'A05:2021',
                    'MEDIUM',
                    target, 0, path,
                    'GraphQL introspection is enabled and returns the full schema without '
                    'authentication. Attackers can enumerate all types, queries, mutations, '
                    'and fields to map the entire API surface.',
                    'Disable introspection in production. If needed for tooling, restrict it '
                    'to authenticated internal users.',
                )
                # Check for depth-limit absence — send a deeply nested query
                self._probe_graphql_depth(target)
                break

            # GET fallback (some endpoints accept query param)
            resp_get = self.http.get(target, params={'query': '{__schema{types{name}}}'})
            if resp_get and not resp_get.get('error'):
                gbody = resp_get.get('body', '')
                if resp_get.get('status') == 200 and '"__schema"' in gbody:
                    self._add(
                        'GRAPHQL-INTROSPECTION-001',
                        'GraphQL Introspection Enabled via GET (Unauthenticated)',
                        'SECURITY_MISCONFIGURATION',
                        'CWE-200',
                        'A05:2021',
                        'MEDIUM',
                        target, 0, path,
                        'GraphQL introspection is accessible via GET without authentication.',
                        'Disable introspection in production environments.',
                    )
                    break

    def _probe_graphql_depth(self, graphql_url: str):
        """Send a deeply nested query to check for query depth limits."""
        deep_query = '{"query":"{ a { a { a { a { a { a { a { a { a { a { __typename } } } } } } } } } } }"}'
        resp = self.http.post(
            graphql_url,
            json_data={"query": "{ a { a { a { a { a { a { a { a { a { a { __typename } } } } } } } } } } }"},
            headers={'Content-Type': 'application/json'},
        )
        if not resp or resp.get('error'):
            return
        body = resp.get('body', '')
        # If there's no "errors" about depth/complexity, the server has no depth limit
        if resp.get('status') == 200 and '"errors"' not in body:
            self._add(
                'GRAPHQL-DEPTH-001',
                'GraphQL Query Depth Limit Not Enforced',
                'SECURITY_MISCONFIGURATION',
                'CWE-400',
                'A05:2021',
                'MEDIUM',
                graphql_url, 0, '(deeply nested query accepted)',
                'The GraphQL endpoint accepted a deeply nested query without an error. '
                'Without depth/complexity limits, attackers can craft exponentially expensive '
                'queries (DoS via query amplification).',
                'Implement query depth and complexity limits using a library such as '
                'graphql-depth-limit (Node) or graphene-django-query-optimizer (Python).',
            )
        _ = deep_query  # used for reference only

    def _probe_swagger(self, base_url: str):
        """Discover publicly exposed Swagger/OpenAPI documentation."""
        parsed = urllib.parse.urlparse(base_url)
        origin = f'{parsed.scheme}://{parsed.netloc}'
        if origin in self._probed_swagger_origins:
            return
        self._probed_swagger_origins.add(origin)
        for path in SWAGGER_PATHS:
            target = origin + path
            if not self._is_allowed_url(target):
                continue
            resp = self.http.get(target, allow_redirects=False)
            if not resp or resp.get('error') or resp.get('status') != 200:
                continue
            body = resp.get('body', '')
            headers = {k.lower(): v for k, v in resp.get('headers', {}).items()}
            ct = headers.get('content-type', '')

            is_swagger = (
                ('"swagger"' in body or '"openapi"' in body) and
                ('"paths"' in body or '"info"' in body)
            ) or re.search(r'<title>(Swagger UI|ReDoc|API Documentation)</title>', body, re.I)

            if is_swagger or ('json' in ct and ('swagger' in body.lower() or 'openapi' in body.lower())):
                self._add(
                    'EXPOSED-SWAGGER-001',
                    'Swagger/OpenAPI Documentation Publicly Exposed',
                    'INFORMATION_DISCLOSURE',
                    'CWE-200',
                    'A05:2021',
                    'MEDIUM',
                    target, 0, path,
                    'The API documentation (Swagger/OpenAPI) is publicly accessible. '
                    'It reveals all endpoints, parameters, authentication requirements, '
                    'and data models — a detailed attack map for the API.',
                    'Restrict Swagger UI and API docs to authenticated users or internal '
                    'network access only. Remove from public-facing environments.',
                )
                # Also check for sensitive routes in the spec
                self._analyze_swagger_spec(target, body)
                break

    def _analyze_swagger_spec(self, doc_url: str, body: str):
        """Look for sensitive paths and missing auth in a Swagger spec."""
        # Find paths that look sensitive
        sensitive_paths = re.findall(
            r'["\']/(admin|internal|debug|secret|private|manage|config)[^"\']*["\']',
            body, re.I
        )
        if sensitive_paths:
            self._add(
                'EXPOSED-SWAGGER-SENSITIVE-001',
                'Swagger Spec Exposes Sensitive API Paths',
                'INFORMATION_DISCLOSURE',
                'CWE-200',
                'A05:2021',
                'HIGH',
                doc_url, 0, str(sensitive_paths[:3]),
                f'The public API spec documents sensitive endpoint paths: {sensitive_paths[:3]}. '
                'These paths are now known to attackers without any active probing.',
                'Remove sensitive internal routes from public API specs. '
                'Use separate internal-only specs for admin endpoints.',
            )

    def _probe_http_override(self, url: str):
        """Test if the server honours HTTP method override headers (e.g. X-HTTP-Method-Override)."""
        if url in self._checked_method_paths:
            return

        for override_header in HTTP_OVERRIDE_HEADERS:
            # Try overriding a GET to DELETE — most dangerous override
            resp = self.http.request(
                'POST',
                url,
                headers={
                    override_header: 'DELETE',
                    'Content-Type': 'application/x-www-form-urlencoded',
                },
                allow_redirects=False,
            )
            if not resp or resp.get('error'):
                continue
            status = resp.get('status', 0)
            # 2xx means the override was honoured and the action succeeded
            if 200 <= status < 300:
                self._add(
                    'HTTP-OVERRIDE-001',
                    f'HTTP Method Override via {override_header}',
                    'SECURITY_MISCONFIGURATION',
                    'CWE-16',
                    'A05:2021',
                    'HIGH',
                    url, 0, f'{override_header}: DELETE',
                    f'The server honours the "{override_header}" header, allowing clients '
                    'to perform DELETE (and potentially other) operations via POST requests. '
                    'This bypasses firewall rules or middleware that filter by HTTP method.',
                    'Disable HTTP method override middleware in production, or restrict it '
                    'to authenticated clients and log all override usage.',
                )
                break

    def _probe_cors_null_origin(self, url: str):
        """Test if the server grants ACAO for the null origin (sandboxed iframe bypass)."""
        resp = self.http.request(
            'GET',
            url,
            headers={'Origin': CORS_NULL_ORIGIN},
            allow_redirects=False,
        )
        if not resp or resp.get('error'):
            return
        headers = {k.lower(): v for k, v in resp.get('headers', {}).items()}
        acao = str(headers.get('access-control-allow-origin', ''))
        acac = str(headers.get('access-control-allow-credentials', '')).lower()
        if acao == 'null':
            sev = 'CRITICAL' if acac == 'true' else 'HIGH'
            self._add(
                'CORS-NULL-001',
                'CORS Allows null Origin (Sandboxed Iframe Bypass)',
                'SECURITY_MISCONFIGURATION',
                'CWE-942',
                'A05:2021',
                sev,
                url, 0, f'ACAO: {acao}, ACAC: {acac}',
                'The server returns Access-Control-Allow-Origin: null. Sandboxed iframes '
                'and some redirected requests send Origin: null, so this allows malicious '
                'embedded pages to make cross-origin requests as if they were trusted.' +
                (' With credentials allowed, full session hijacking is possible.' if acac == 'true' else ''),
                'Never allowlist the null origin. Use an explicit set of trusted HTTPS origins.',
            )

    def _probe_xxe(self, base_url: str):
        """Send XML with an external entity to forms and JSON endpoints — detect XXE."""
        parsed = urllib.parse.urlparse(base_url)
        origin = f'{parsed.scheme}://{parsed.netloc}'
        if origin in self._probed_xxe_origins:
            return
        self._probed_xxe_origins.add(origin)

        # Try common XML-accepting endpoints
        xml_paths = ['/api/', '/api/v1/', '/api/v2/', '/upload', '/import', '/parse', '/convert', '/xml']
        for path in xml_paths:
            target = origin + path
            if not self._is_allowed_url(target):
                continue
            resp = self.http.post(
                target,
                headers={'Content-Type': 'application/xml'},
                data={'_raw': XXE_PAYLOAD},
            )
            if not resp or resp.get('error'):
                continue
            body = resp.get('body', '')
            status = resp.get('status', 0)
            if status in (200, 400, 422, 500):
                # Check for OOB data or error reflection
                if any(m in body for m in XXE_OOB_MARKERS):
                    self._add(
                        'XXE-ACTIVE-WEB-001',
                        'XXE – External Entity Injection (SSRF to Metadata)',
                        'XXE', 'CWE-611', 'A05:2021', 'CRITICAL',
                        target, 0, path,
                        'XML External Entity injection reached cloud metadata service — '
                        'server-side request forgery via XXE confirmed. AWS/GCP credentials may be exposed.',
                        'Disable DOCTYPE processing in the XML parser. Use a allowlist of permitted entities. '
                        'Set FEATURE_SECURE_PROCESSING on Java parsers.',
                    )
                elif any(m in body for m in XXE_ERROR_MARKERS) and 'DOCTYPE' in body:
                    self._add(
                        'XXE-ERROR-WEB-001',
                        'XXE – DOCTYPE Processing Enabled (Error-Based)',
                        'XXE', 'CWE-611', 'A05:2021', 'HIGH',
                        target, 0, path,
                        'XML parser reflected DOCTYPE/entity content in the error response, '
                        'indicating external entity processing is enabled.',
                        'Disable DOCTYPE/external entity processing. '
                        'Validate XML against a schema before parsing.',
                    )

    def _probe_auth_bypass(self, base_url: str):
        """Test sensitive paths for IP-spoofing header auth bypass and direct access."""
        parsed = urllib.parse.urlparse(base_url)
        origin = f'{parsed.scheme}://{parsed.netloc}'
        if origin in self._probed_auth_bypass_origins:
            return
        self._probed_auth_bypass_origins.add(origin)

        for path in AUTH_BYPASS_PATHS:
            target = origin + path
            if not self._is_allowed_url(target):
                continue

            # First check — direct access (no spoofing)
            direct = self.http.get(target, allow_redirects=False)
            if not direct or direct.get('error'):
                continue
            direct_status = direct.get('status', 0)

            # If already 200, that's a directly exposed admin endpoint
            if direct_status == 200:
                body = direct.get('body', '')
                if re.search(r'(?i)(dashboard|admin|management|control\s*panel|logout|users\s*list)', body):
                    self._add(
                        'AUTH-DIRECT-001',
                        f'Admin/Sensitive Path Directly Accessible: {path}',
                        'BROKEN_ACCESS_CONTROL', 'CWE-284', 'A01:2021', 'CRITICAL',
                        target, 0, path,
                        f'Sensitive path "{path}" is publicly accessible without authentication.',
                        'Restrict this path with authentication middleware. '
                        'Verify access controls in integration tests.',
                    )
                continue

            # If protected (401/403), try IP spoofing bypass
            if direct_status in (401, 403):
                for bypass_headers in AUTH_BYPASS_HEADERS:
                    resp = self.http.get(target, headers=bypass_headers, allow_redirects=False)
                    if resp and not resp.get('error') and resp.get('status') == 200:
                        header_name = list(bypass_headers.keys())[0]
                        self._add(
                            'AUTH-BYPASS-IP-001',
                            f'Auth Bypass via {header_name} Header: {path}',
                            'BROKEN_ACCESS_CONTROL', 'CWE-290', 'A01:2021', 'CRITICAL',
                            target, 0, f'{header_name}: 127.0.0.1',
                            f'The path "{path}" returned 403/401 without the IP header, but returned '
                            f'200 with {header_name}: 127.0.0.1 — access control trusts a spoofable header.',
                            'Never trust IP address headers (X-Forwarded-For, X-Real-IP) for authorization. '
                            'Use session-based authentication instead.',
                        )
                        break

    def _probe_rate_limit(self, base_url: str):
        """Test login/auth endpoints for missing rate limiting."""
        parsed = urllib.parse.urlparse(base_url)
        origin = f'{parsed.scheme}://{parsed.netloc}'
        if origin in self._probed_rate_limit_origins:
            return
        self._probed_rate_limit_origins.add(origin)

        rate_limit_paths = ['/login', '/signin', '/api/login', '/api/auth', '/auth/login', '/user/login']
        for path in rate_limit_paths:
            target = origin + path
            if not self._is_allowed_url(target):
                continue

            # Send 10 rapid POST requests with wrong credentials
            blocked = False
            for attempt in range(10):
                resp = self.http.post(
                    target,
                    data={'username': 'testuser', 'password': f'wrongpass{attempt}'},
                    headers={'Content-Type': 'application/x-www-form-urlencoded'},
                    allow_redirects=False,
                )
                if not resp or resp.get('error'):
                    break
                status = resp.get('status', 0)
                body = resp.get('body', '')
                # Rate limit indicators: 429, "too many", "rate limit", "locked", "blocked"
                if status == 429 or re.search(r'(?i)(too many|rate limit|locked|blocked|throttl)', body):
                    blocked = True
                    break

            if not blocked and attempt >= 8:
                self._add(
                    'RATE-LIMIT-001',
                    f'No Rate Limiting on Auth Endpoint: {path}',
                    'BROKEN_AUTHENTICATION', 'CWE-307', 'A07:2021', 'HIGH',
                    target, 0, path,
                    f'The auth endpoint "{path}" accepted 10 rapid failed login attempts without '
                    'rate limiting or lockout. This enables credential stuffing and brute-force attacks.',
                    'Implement rate limiting (e.g., 5 attempts/minute per IP). '
                    'Add account lockout after N failures. Use CAPTCHA for suspicious patterns.',
                )
                break

    def _test_parameter_pollution(self, url: str):
        """Test for HTTP Parameter Pollution vulnerabilities."""
        parsed = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qs(parsed.query)
        if not params:
            return

        baseline = self.http.get(url)
        if not baseline or baseline.get('error'):
            return
        baseline_body = baseline.get('body', '')

        for param in list(params.keys())[:3]:
            original_val = params[param][0]
            # Duplicate the param with a different value
            test_url = url + ('' if '?' in url else '?')
            if '?' in url:
                test_url = url + f'&{param}=POLLUTED'
            else:
                test_url = url + f'?{param}={original_val}&{param}=POLLUTED'

            resp = self.http.get(test_url)
            if not resp or resp.get('error'):
                continue
            if not self._response_is_allowed(resp):
                continue
            body = resp.get('body', '')
            if 'POLLUTED' in body and 'POLLUTED' not in baseline_body:
                self._add(
                    'HPP-001',
                    f'HTTP Parameter Pollution – Param "{param}" Reflected',
                    'INJECTION', 'CWE-20', 'A03:2021', 'MEDIUM',
                    url, 0, f'Param: {param}, duplicate reflected in response',
                    f'Sending duplicate "{param}" parameters causes the "POLLUTED" value to appear '
                    'in the response. Server processes the second (attacker-controlled) value instead '
                    'of the first, bypassing validation on the original value.',
                    'Parse multi-value parameters explicitly. Reject or ignore duplicate parameters. '
                    'Validate the final resolved value, not just the first occurrence.',
                )
                break

    def _probe_jwt_none_algorithm(self, base_url: str):
        """Send a JWT with alg=none to test if the server accepts unsigned tokens."""
        parsed_check = urllib.parse.urlparse(base_url)
        origin_check = f'{parsed_check.scheme}://{parsed_check.netloc}'
        if origin_check in self._probed_jwt_origins:
            return
        self._probed_jwt_origins.add(origin_check)
        import base64
        # Craft a JWT with alg=none — header.payload.empty-signature
        header = base64.b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b'=').decode()
        payload = base64.b64encode(
            b'{"sub":"1","role":"admin","iat":9999999999}'
        ).rstrip(b'=').decode()
        none_token = f'{header}.{payload}.'

        parsed = urllib.parse.urlparse(base_url)
        origin = f'{parsed.scheme}://{parsed.netloc}'
        test_paths = ['/api/me', '/api/profile', '/api/user', '/me', '/profile', '/whoami']

        for path in test_paths:
            target = origin + path
            if not self._is_allowed_url(target):
                continue
            resp = self.http.get(
                target,
                headers={'Authorization': f'Bearer {none_token}'},
            )
            if not resp or resp.get('error'):
                continue
            status = resp.get('status', 0)
            body = resp.get('body', '')
            # 200 + user data in response = likely accepted
            if status == 200 and re.search(r'(?i)(user|email|name|id|role|admin)', body):
                self._add(
                    'JWT-NONE-ALG-001',
                    'JWT "none" Algorithm Accepted (Signature Bypass)',
                    'BROKEN_AUTHENTICATION',
                    'CWE-347',
                    'A07:2021',
                    'CRITICAL',
                    target, 0, f'alg=none token accepted at {path}',
                    'The server accepted a JWT with alg=none (no signature). This allows '
                    'an attacker to forge tokens with arbitrary claims — including admin role '
                    '— without knowing the secret key.',
                    'Explicitly specify allowed algorithms when verifying JWTs. '
                    'Reject tokens with alg=none. Use a library that does not support none by default.',
                )
                break

    # ── Helper ────────────────────────────────────────────────────────────

    def _add(self, vid, name, cat, cwe, owasp, sev, url, lineno, snippet, desc, fix, examples=None, refs=None):
        dedupe_key = (vid, url, snippet)
        if dedupe_key in self._finding_keys:
            return
        self._finding_keys.add(dedupe_key)
        self.findings.append(_make_finding(
            vid, name, cat, cwe, owasp, sev,
            'web', url, lineno, snippet,
            desc, fix, examples or {}, refs or [], 'HIGH', 'web'
        ))

    @staticmethod
    def _normalize_url(url: str) -> str:
        parsed = urllib.parse.urlparse(url)
        return parsed._replace(fragment='').geturl().rstrip('/')

    @staticmethod
    def _normalize_allowed_host(value: str) -> str:
        text = str(value).strip().lower()
        if not text:
            return ''
        if '://' in text:
            return urllib.parse.urlparse(text).netloc.lower()
        return text

    def _is_allowed_url(self, url: str) -> bool:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in {'http', 'https'} or not parsed.netloc:
            return False
        host = parsed.netloc.lower()
        hostname = (parsed.hostname or '').lower()
        for allowed in self.allowed_hosts:
            if ':' in allowed:
                if host == allowed:
                    return True
            elif hostname == allowed or host == allowed:
                return True
        return False

    def _response_is_allowed(self, response: Dict) -> bool:
        return self._is_allowed_url(response.get('final_url') or response.get('url', ''))
