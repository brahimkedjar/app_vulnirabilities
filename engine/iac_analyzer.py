"""
VulnScan Pro – Infrastructure as Code (IaC) Analyzer
Deep static analysis for Terraform, Docker, Kubernetes (YAML), and GitHub Actions CI/CD files.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional

from .analyzer import _make_finding


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _iac_finding(vid: str, name: str, category: str, cwe: str, owasp: str,
                 severity: str, lang: str, filepath: str, lineno: int,
                 snippet: str, desc: str, fix: str,
                 refs: Optional[List[str]] = None) -> Dict:
    return _make_finding(
        vid, name, category, cwe, owasp, severity, lang,
        filepath, lineno, snippet, desc, fix, {}, refs or [],
        'HIGH', 'iac',
    )


def _lines(source: str) -> List[str]:
    return source.splitlines()


# ─────────────────────────────────────────────────────────────────────────────
# Terraform Analyzer
# ─────────────────────────────────────────────────────────────────────────────

class TerraformAnalyzer:
    """
    Deep structural analysis of .tf files beyond the regex patterns_db covers.
    Understands resource blocks and their attribute relationships.
    """

    def analyze(self, source: str, filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        lines = _lines(source)
        findings.extend(self._check_provider_secrets(lines, filepath))
        findings.extend(self._check_aws_resources(lines, filepath))
        findings.extend(self._check_gcp_resources(lines, filepath))
        findings.extend(self._check_azure_resources(lines, filepath))
        findings.extend(self._check_encryption(lines, filepath))
        findings.extend(self._check_logging_monitoring(lines, filepath))
        return findings

    def _check_provider_secrets(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith('#'):
                continue
            # Hardcoded provider credentials
            if re.search(r'(?i)(?:access_key|secret_key|password|token|private_key)\s*=\s*"[^${\s][^"]{4,}"', line):
                if not re.search(r'(?:var\.|local\.|data\.|module\.)', line):
                    findings.append(_iac_finding(
                        'TF-CRED-001', 'Terraform Hardcoded Credential in Provider',
                        'SENSITIVE_DATA', 'CWE-798', 'A02:2021', 'CRITICAL',
                        'terraform', filepath, lineno, line.strip()[:120],
                        'Hardcoded credentials in Terraform provider configuration are committed to '
                        'version control and visible to anyone with repository access.',
                        'Use environment variables (AWS_ACCESS_KEY_ID) or a secrets manager. '
                        'Reference via: access_key = var.aws_access_key',
                        ['https://developer.hashicorp.com/terraform/language/values/variables'],
                    ))
        return findings

    def _check_aws_resources(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        in_block: Optional[str] = None
        block_start = 0
        block_lines: List[tuple] = []
        brace_depth = 0

        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith('#'):
                continue

            # Track resource block entry
            m = re.match(r'resource\s+"([^"]+)"\s+"([^"]+)"', stripped)
            if m:
                in_block = m.group(1)
                block_start = lineno
                block_lines = []
                brace_depth = 0

            if in_block:
                block_lines.append((lineno, line))
                brace_depth += line.count('{') - line.count('}')
                if brace_depth <= 0 and len(block_lines) > 1:
                    block_text = '\n'.join(l for _, l in block_lines)
                    findings.extend(self._analyze_aws_block(
                        in_block, block_text, block_lines, filepath
                    ))
                    in_block = None
                    block_lines = []

        return findings

    def _analyze_aws_block(self, resource_type: str, block: str,
                           block_lines: List[tuple], filepath: str) -> List[Dict]:
        findings = []
        first_lineno = block_lines[0][0] if block_lines else 0

        # S3 Bucket — public access
        if resource_type == 'aws_s3_bucket':
            if re.search(r'acl\s*=\s*"public-read(?:-write)?"', block):
                findings.append(_iac_finding(
                    'TF-S3-PUBLIC-001', 'Terraform AWS S3 Bucket Public ACL',
                    'SECURITY_MISCONFIGURATION', 'CWE-732', 'A05:2021', 'HIGH',
                    'terraform', filepath, first_lineno, f'resource "{resource_type}"',
                    'Public-read or public-read-write ACL makes all bucket objects accessible to the internet.',
                    'Use private ACL and configure an explicit bucket policy for controlled public access.',
                ))

        # Security Group — unrestricted ingress
        if resource_type in ('aws_security_group', 'aws_security_group_rule'):
            if re.search(r'cidr_blocks\s*=\s*\["0\.0\.0\.0/0"\]', block):
                if re.search(r'ingress', block):
                    findings.append(_iac_finding(
                        'TF-SG-001', 'Terraform Security Group Allows All Ingress (0.0.0.0/0)',
                        'SECURITY_MISCONFIGURATION', 'CWE-732', 'A05:2021', 'HIGH',
                        'terraform', filepath, first_lineno, f'resource "{resource_type}"',
                        'Security group allows inbound traffic from any IP on the specified port. '
                        'This exposes the resource to the entire internet.',
                        'Restrict cidr_blocks to specific known IP ranges. '
                        'For internal services, use VPC CIDR only.',
                    ))

        # RDS — publicly accessible
        if resource_type == 'aws_db_instance':
            if re.search(r'publicly_accessible\s*=\s*true', block):
                findings.append(_iac_finding(
                    'TF-RDS-PUBLIC-001', 'Terraform RDS Instance Publicly Accessible',
                    'SECURITY_MISCONFIGURATION', 'CWE-732', 'A05:2021', 'CRITICAL',
                    'terraform', filepath, first_lineno, f'resource "{resource_type}"',
                    'RDS instance is publicly accessible — database port reachable from the internet.',
                    'Set publicly_accessible = false. Place the instance in a private subnet.',
                ))
            if not re.search(r'storage_encrypted\s*=\s*true', block):
                findings.append(_iac_finding(
                    'TF-RDS-ENCRYPT-001', 'Terraform RDS Storage Encryption Disabled',
                    'CRYPTOGRAPHIC_FAILURE', 'CWE-311', 'A02:2021', 'HIGH',
                    'terraform', filepath, first_lineno, f'resource "{resource_type}"',
                    'RDS storage encryption is not enabled — data at rest is unencrypted.',
                    'Add storage_encrypted = true and specify kms_key_id for key management.',
                ))
            if not re.search(r'deletion_protection\s*=\s*true', block):
                findings.append(_iac_finding(
                    'TF-RDS-DEL-001', 'Terraform RDS Deletion Protection Not Enabled',
                    'SECURITY_MISCONFIGURATION', 'CWE-16', 'A05:2021', 'MEDIUM',
                    'terraform', filepath, first_lineno, f'resource "{resource_type}"',
                    'Without deletion protection, the database can be accidentally or maliciously deleted.',
                    'Add deletion_protection = true to prevent unintended deletion.',
                ))

        # IAM policy — wildcard permissions
        if resource_type in ('aws_iam_policy', 'aws_iam_role_policy'):
            if re.search(r'"Action"\s*:\s*"\s*\*\s*"', block) or re.search(r'actions\s*=\s*\["[*]"\]', block):
                findings.append(_iac_finding(
                    'TF-IAM-WILDCARD-001', 'Terraform IAM Policy Grants All Actions (*)',
                    'BROKEN_ACCESS_CONTROL', 'CWE-269', 'A01:2021', 'CRITICAL',
                    'terraform', filepath, first_lineno, f'resource "{resource_type}"',
                    'IAM policy with Action: "*" grants full access to all AWS services — '
                    'violates principle of least privilege.',
                    'List only the specific actions required: actions = ["s3:GetObject", "s3:PutObject"]',
                ))

        # CloudTrail — logging disabled
        if resource_type == 'aws_cloudtrail':
            if re.search(r'enable_logging\s*=\s*false', block):
                findings.append(_iac_finding(
                    'TF-CT-001', 'Terraform CloudTrail Logging Disabled',
                    'SECURITY_MISCONFIGURATION', 'CWE-778', 'A09:2021', 'HIGH',
                    'terraform', filepath, first_lineno, f'resource "{resource_type}"',
                    'CloudTrail logging is disabled — API activity will not be recorded for audit.',
                    'Set enable_logging = true and enable multi-region coverage.',
                ))

        # ECR repository — scan on push disabled
        if resource_type == 'aws_ecr_repository':
            if not re.search(r'scan_on_push\s*=\s*true', block):
                findings.append(_iac_finding(
                    'TF-ECR-001', 'Terraform ECR Scan-On-Push Disabled',
                    'VULNERABLE_COMPONENT', 'CWE-1104', 'A06:2021', 'MEDIUM',
                    'terraform', filepath, first_lineno, f'resource "{resource_type}"',
                    'Container images are not automatically scanned for known CVEs when pushed.',
                    'Enable scan_on_push = true in image_scanning_configuration block.',
                ))

        return findings

    def _check_gcp_resources(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            if re.search(r'require_ssl\s*=\s*false', line):
                findings.append(_iac_finding(
                    'TF-GCP-SQL-SSL-001', 'Terraform GCP Cloud SQL SSL Not Required',
                    'CRYPTOGRAPHIC_FAILURE', 'CWE-319', 'A02:2021', 'HIGH',
                    'terraform', filepath, lineno, line.strip()[:120],
                    'Cloud SQL instance does not require SSL connections — database traffic unencrypted.',
                    'Set require_ssl = true in ip_configuration block.',
                ))
        return findings

    def _check_azure_resources(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            if re.search(r'enable_https_traffic_only\s*=\s*false', line):
                findings.append(_iac_finding(
                    'TF-AZ-STORAGE-001', 'Terraform Azure Storage Allows HTTP (Not HTTPS-Only)',
                    'CRYPTOGRAPHIC_FAILURE', 'CWE-319', 'A02:2021', 'HIGH',
                    'terraform', filepath, lineno, line.strip()[:120],
                    'Azure Storage account allows HTTP traffic — credentials and data transferred in plaintext.',
                    'Set enable_https_traffic_only = true.',
                ))
            if re.search(r'min_tls_version\s*=\s*"TLS1_0"', line):
                findings.append(_iac_finding(
                    'TF-AZ-TLS-001', 'Terraform Azure Storage Allows TLS 1.0',
                    'CRYPTOGRAPHIC_FAILURE', 'CWE-326', 'A02:2021', 'HIGH',
                    'terraform', filepath, lineno, line.strip()[:120],
                    'TLS 1.0 is deprecated and vulnerable to POODLE and BEAST attacks.',
                    'Set min_tls_version = "TLS1_2".',
                ))
        return findings

    def _check_encryption(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            if re.search(r'encrypted\s*=\s*false', line):
                findings.append(_iac_finding(
                    'TF-ENCRYPT-001', 'Terraform Resource Encryption Disabled',
                    'CRYPTOGRAPHIC_FAILURE', 'CWE-311', 'A02:2021', 'HIGH',
                    'terraform', filepath, lineno, line.strip()[:120],
                    'An infrastructure resource has encryption explicitly disabled.',
                    'Enable encryption at rest. Use a KMS key for key management.',
                ))
        return findings

    def _check_logging_monitoring(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            if re.search(r'enable_(?:logging|log_data_access)\s*=\s*false', line):
                findings.append(_iac_finding(
                    'TF-LOG-001', 'Terraform Logging Explicitly Disabled',
                    'SECURITY_MISCONFIGURATION', 'CWE-778', 'A09:2021', 'MEDIUM',
                    'terraform', filepath, lineno, line.strip()[:120],
                    'Logging disabled on resource — security events will not be captured.',
                    'Enable logging. Centralize logs to a SIEM or immutable log store.',
                ))
        return findings


# ─────────────────────────────────────────────────────────────────────────────
# Dockerfile Analyzer
# ─────────────────────────────────────────────────────────────────────────────

class DockerfileAnalyzer:
    """
    Deep analysis of Dockerfiles for security misconfigurations.
    """

    def analyze(self, source: str, filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        lines = _lines(source)
        findings.extend(self._check_root_user(lines, filepath))
        findings.extend(self._check_secrets_in_env(lines, filepath))
        findings.extend(self._check_apt_pinning(lines, filepath))
        findings.extend(self._check_curl_pipe(lines, filepath))
        findings.extend(self._check_privileged_capabilities(lines, filepath))
        findings.extend(self._check_healthcheck(lines, filepath))
        findings.extend(self._check_latest_tag(lines, filepath))
        findings.extend(self._check_add_remote(lines, filepath))
        return findings

    def _check_root_user(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        has_non_root_user = any(
            re.match(r'USER\s+(?!root\b)(?!0\b)\S', line.lstrip(), re.I)
            for line in lines
        )
        if not has_non_root_user:
            findings.append(_iac_finding(
                'DOCKER-ROOT-001', 'Dockerfile Runs as root (No USER Instruction)',
                'SECURITY_MISCONFIGURATION', 'CWE-250', 'A05:2021', 'HIGH',
                'dockerfile', filepath, 1, '(entire Dockerfile)',
                'Container runs as root by default. If the container is compromised, '
                'attackers have root privileges inside — and potentially host access.',
                'Add USER nonroot (or a numeric UID) before the final CMD/ENTRYPOINT: '
                'RUN addgroup -S app && adduser -S app -G app\nUSER app',
                ['https://docs.docker.com/develop/dev-best-practices/'],
            ))
        return findings

    def _check_secrets_in_env(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            if re.match(r'\s*(?:ENV|ARG)', line, re.I):
                if re.search(r'(?i)(?:password|secret|api_key|token|private_key|passwd)\s*[=\s]\s*\S+', line):
                    if not re.search(r'(?:\$\{|\$ENV|ARG\s+\w+$)', line):
                        findings.append(_iac_finding(
                            'DOCKER-SECRET-001', 'Dockerfile Hardcoded Secret in ENV/ARG',
                            'SENSITIVE_DATA', 'CWE-798', 'A02:2021', 'CRITICAL',
                            'dockerfile', filepath, lineno, line.strip()[:120],
                            'Secrets in ENV or ARG instructions are baked into the image layer history '
                            'and exposed to anyone who can pull or inspect the image.',
                            'Use Docker secrets (--secret) or environment injection at runtime: '
                            'docker run -e DB_PASS=$(cat /run/secrets/db_pass) ...',
                            ['https://docs.docker.com/engine/swarm/secrets/'],
                        ))
        return findings

    def _check_apt_pinning(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            if re.search(r'\bapt(?:-get)?\s+install\b', line, re.I):
                if not re.search(r'=\d', line):
                    findings.append(_iac_finding(
                        'DOCKER-APT-001', 'Dockerfile apt-get install Without Version Pinning',
                        'SUPPLY_CHAIN', 'CWE-1104', 'A06:2021', 'MEDIUM',
                        'dockerfile', filepath, lineno, line.strip()[:120],
                        'Unpinned apt packages may install different versions on rebuilds, '
                        'introducing supply chain risk or breaking reproducibility.',
                        'Pin package versions: apt-get install -y nginx=1.24.0-1~bookworm',
                    ))
                    break
        return findings

    def _check_curl_pipe(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            if re.search(r'(?:curl|wget)[^\n]*\|\s*(?:bash|sh)\b', line):
                findings.append(_iac_finding(
                    'DOCKER-CURLBASH-001', 'Dockerfile curl/wget Piped to bash',
                    'SUPPLY_CHAIN', 'CWE-494', 'A06:2021', 'HIGH',
                    'dockerfile', filepath, lineno, line.strip()[:120],
                    'Piping a remote download to bash executes unreviewed code from the internet. '
                    'MITM or CDN compromise executes malicious code in every image build.',
                    'Download to a file, verify the checksum, then execute.',
                ))
        return findings

    def _check_privileged_capabilities(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            if re.search(r'--privileged', line):
                findings.append(_iac_finding(
                    'DOCKER-PRIV-001', 'Dockerfile Uses --privileged Flag',
                    'SECURITY_MISCONFIGURATION', 'CWE-250', 'A05:2021', 'CRITICAL',
                    'dockerfile', filepath, lineno, line.strip()[:120],
                    '--privileged gives the container full root access to the host system, '
                    'breaking container isolation.',
                    'Remove --privileged. Grant only specific capabilities: --cap-add NET_ADMIN',
                ))
            if re.search(r'--cap-add\s+ALL\b', line):
                findings.append(_iac_finding(
                    'DOCKER-CAP-001', 'Dockerfile Adds All Linux Capabilities',
                    'SECURITY_MISCONFIGURATION', 'CWE-250', 'A05:2021', 'HIGH',
                    'dockerfile', filepath, lineno, line.strip()[:120],
                    '--cap-add ALL grants all Linux capabilities, essentially the same as --privileged.',
                    'List only specific required capabilities: --cap-add NET_ADMIN --cap-add SYS_PTRACE',
                ))
        return findings

    def _check_healthcheck(self, lines: List[str], filepath: str) -> List[Dict]:
        has_healthcheck = any(re.match(r'\s*HEALTHCHECK\b', l, re.I) for l in lines)
        if not has_healthcheck:
            return [_iac_finding(
                'DOCKER-HEALTH-001', 'Dockerfile Missing HEALTHCHECK Instruction',
                'SECURITY_MISCONFIGURATION', 'CWE-16', 'A05:2021', 'LOW',
                'dockerfile', filepath, 1, '(entire Dockerfile)',
                'Without a HEALTHCHECK, orchestrators cannot detect when the container is '
                'misbehaving and will continue sending traffic to unhealthy instances.',
                'Add a HEALTHCHECK: HEALTHCHECK --interval=30s CMD curl -f http://localhost/health || exit 1',
            )]
        return []

    def _check_latest_tag(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            if re.match(r'\s*FROM\s+\S+:latest\b', line, re.I) or re.match(r'\s*FROM\s+[^:@\s]+\s*$', line, re.I):
                if not line.strip().upper().startswith('FROM SCRATCH'):
                    findings.append(_iac_finding(
                        'DOCKER-TAG-001', 'Dockerfile Uses :latest or Unpinned Image Tag',
                        'SUPPLY_CHAIN', 'CWE-1104', 'A06:2021', 'MEDIUM',
                        'dockerfile', filepath, lineno, line.strip()[:120],
                        ':latest or unpinned tags can resolve to different images on each build, '
                        'introducing supply chain risk and breaking reproducibility.',
                        'Pin to a specific digest: FROM python:3.12.3-slim@sha256:<hash>',
                    ))
        return findings

    def _check_add_remote(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            if re.match(r'\s*ADD\s+https?://', line, re.I):
                findings.append(_iac_finding(
                    'DOCKER-ADD-URL-001', 'Dockerfile ADD with Remote URL (Use RUN curl Instead)',
                    'SUPPLY_CHAIN', 'CWE-494', 'A06:2021', 'MEDIUM',
                    'dockerfile', filepath, lineno, line.strip()[:120],
                    'ADD with a URL does not allow checksum verification before extraction. '
                    'Supply chain attacks or MITM can inject malicious content.',
                    'Use RUN curl -fsSL <url> -o file.tar.gz && echo "<sha256> file.tar.gz" | sha256sum -c -',
                ))
        return findings


# ─────────────────────────────────────────────────────────────────────────────
# Kubernetes YAML Analyzer
# ─────────────────────────────────────────────────────────────────────────────

class KubernetesAnalyzer:
    """
    Analyzes Kubernetes manifest YAML files for security misconfigurations.
    """

    def analyze(self, source: str, filepath: str) -> List[Dict]:
        findings: List[Dict] = []
        # Only analyze if it looks like a Kubernetes manifest
        if not re.search(r'apiVersion|kind:\s*(?:Pod|Deployment|DaemonSet|StatefulSet|Job|CronJob)', source):
            return findings

        lines = _lines(source)
        findings.extend(self._check_security_context(source, lines, filepath))
        findings.extend(self._check_host_namespaces(lines, filepath))
        findings.extend(self._check_image_pull_policy(lines, filepath))
        findings.extend(self._check_secrets_in_env(lines, filepath))
        findings.extend(self._check_resource_limits(source, lines, filepath))
        findings.extend(self._check_rbac(source, lines, filepath))
        findings.extend(self._check_network_policy(source, filepath))
        return findings

    def _check_security_context(self, source: str, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            if re.search(r'privileged\s*:\s*true', line):
                findings.append(_iac_finding(
                    'K8S-PRIV-001', 'Kubernetes Container Runs in Privileged Mode',
                    'SECURITY_MISCONFIGURATION', 'CWE-250', 'A05:2021', 'CRITICAL',
                    'yaml', filepath, lineno, line.strip(),
                    'Privileged containers have full host access — equivalent to root on the node. '
                    'A compromised privileged container owns the Kubernetes node.',
                    'Remove privileged: true. Use specific capabilities: capabilities: {add: [NET_ADMIN]}',
                ))
            if re.search(r'allowPrivilegeEscalation\s*:\s*true', line):
                findings.append(_iac_finding(
                    'K8S-PRIVESC-001', 'Kubernetes Allows Privilege Escalation',
                    'SECURITY_MISCONFIGURATION', 'CWE-269', 'A01:2021', 'HIGH',
                    'yaml', filepath, lineno, line.strip(),
                    'allowPrivilegeEscalation: true allows processes to gain more privileges '
                    'than their parent, enabling setuid binary abuse.',
                    'Set allowPrivilegeEscalation: false in securityContext.',
                ))
            if re.search(r'runAsNonRoot\s*:\s*false', line):
                findings.append(_iac_finding(
                    'K8S-ROOT-001', 'Kubernetes Container Explicitly Allowed to Run as Root',
                    'SECURITY_MISCONFIGURATION', 'CWE-250', 'A05:2021', 'HIGH',
                    'yaml', filepath, lineno, line.strip(),
                    'runAsNonRoot: false explicitly permits the container to run as UID 0.',
                    'Set runAsNonRoot: true and specify a non-root runAsUser.',
                ))
            if re.search(r'runAsUser\s*:\s*0\b', line):
                findings.append(_iac_finding(
                    'K8S-UID0-001', 'Kubernetes Container Runs as UID 0 (root)',
                    'SECURITY_MISCONFIGURATION', 'CWE-250', 'A05:2021', 'HIGH',
                    'yaml', filepath, lineno, line.strip(),
                    'Container process runs as root (UID 0), maximizing blast radius on escape.',
                    'Set runAsUser to a non-zero UID: runAsUser: 1000',
                ))
            if re.search(r'readOnlyRootFilesystem\s*:\s*false', line):
                findings.append(_iac_finding(
                    'K8S-WRITABLE-ROOT-001', 'Kubernetes Container Root Filesystem is Writable',
                    'SECURITY_MISCONFIGURATION', 'CWE-732', 'A05:2021', 'MEDIUM',
                    'yaml', filepath, lineno, line.strip(),
                    'A writable root filesystem enables attackers to modify container binaries '
                    'and plant persistence after compromise.',
                    'Set readOnlyRootFilesystem: true. Mount writable volumes only where needed.',
                ))
        return findings

    def _check_host_namespaces(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            for field, vid, name in [
                ('hostPID', 'K8S-HOSTPID-001', 'Kubernetes hostPID Enabled'),
                ('hostNetwork', 'K8S-HOSTNET-001', 'Kubernetes hostNetwork Enabled'),
                ('hostIPC', 'K8S-HOSTIPC-001', 'Kubernetes hostIPC Enabled'),
            ]:
                if re.search(rf'{field}\s*:\s*true', line):
                    findings.append(_iac_finding(
                        vid, name, 'SECURITY_MISCONFIGURATION', 'CWE-284', 'A01:2021', 'HIGH',
                        'yaml', filepath, lineno, line.strip(),
                        f'{field}: true shares the host {field[4:].lower()} namespace with the container, '
                        'breaking pod isolation and enabling host-level reconnaissance.',
                        f'Remove {field}: true unless strictly required by the workload.',
                    ))
        return findings

    def _check_image_pull_policy(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            if re.search(r'image\s*:\s*\S+:latest\b', line):
                findings.append(_iac_finding(
                    'K8S-IMAGE-LATEST-001', 'Kubernetes Pod Uses :latest Image Tag',
                    'SUPPLY_CHAIN', 'CWE-1104', 'A06:2021', 'MEDIUM',
                    'yaml', filepath, lineno, line.strip(),
                    ':latest tag can pull different images between deployments, breaking '
                    'reproducibility and potentially introducing vulnerabilities.',
                    'Pin to a specific digest: image: nginx@sha256:<hash>',
                ))
        return findings

    def _check_secrets_in_env(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            if re.search(r'(?i)(?:name|value)\s*:\s*["\']?(?:password|secret|token|api_key|credential|private)', line):
                # Check if this is a hard-coded value (not a secretKeyRef)
                if re.search(r'value\s*:\s*["\'][^"\']{4,}["\']', line):
                    findings.append(_iac_finding(
                        'K8S-SECRET-ENV-001', 'Kubernetes Secret Hardcoded in env value',
                        'SENSITIVE_DATA', 'CWE-798', 'A02:2021', 'HIGH',
                        'yaml', filepath, lineno, line.strip()[:120],
                        'Hardcoded secrets in environment values are stored in etcd unencrypted '
                        'and visible in kubectl describe pod output.',
                        'Use secretKeyRef to reference a Kubernetes Secret: '
                        'valueFrom: {secretKeyRef: {name: my-secret, key: password}}',
                    ))
        return findings

    def _check_resource_limits(self, source: str, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        # Simple heuristic: containers block without limits
        if re.search(r'containers:', source) and not re.search(r'limits:', source):
            findings.append(_iac_finding(
                'K8S-NO-LIMITS-001', 'Kubernetes Containers Have No Resource Limits',
                'SECURITY_MISCONFIGURATION', 'CWE-770', 'A05:2021', 'HIGH',
                'yaml', filepath, 1, '(containers without resource limits)',
                'Without resource limits, a container can consume all CPU and memory on the node, '
                'causing a denial of service to co-located workloads.',
                'Set resources.limits.cpu and resources.limits.memory for each container.',
            ))
        return findings

    def _check_rbac(self, source: str, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        if not re.search(r'kind:\s*(?:ClusterRole|Role)\b', source):
            return findings
        for lineno, line in enumerate(lines, 1):
            if re.search(r'verbs\s*:', line):
                context = ''.join(lines[lineno:min(lineno+3, len(lines))])
                if re.search(r'-\s*["\']?\*["\']?', context):
                    findings.append(_iac_finding(
                        'K8S-RBAC-WILDCARD-001', 'Kubernetes RBAC Role Has Wildcard Verbs (*)',
                        'BROKEN_ACCESS_CONTROL', 'CWE-732', 'A01:2021', 'HIGH',
                        'yaml', filepath, lineno, line.strip(),
                        'Wildcard verbs grant full CRUD access to the specified resources, '
                        'violating least-privilege and enabling privilege escalation.',
                        'List only required verbs: verbs: [get, list, watch]',
                    ))
                    break
        return findings

    def _check_network_policy(self, source: str, filepath: str) -> List[Dict]:
        findings = []
        if re.search(r'kind:\s*(?:Deployment|StatefulSet|DaemonSet)', source):
            if not re.search(r'kind:\s*NetworkPolicy', source):
                findings.append(_iac_finding(
                    'K8S-NO-NETPOL-001', 'Kubernetes Workload Has No NetworkPolicy',
                    'SECURITY_MISCONFIGURATION', 'CWE-284', 'A01:2021', 'MEDIUM',
                    'yaml', filepath, 1, '(workload without NetworkPolicy)',
                    'Without a NetworkPolicy, any pod can reach any other pod in the cluster. '
                    'A compromised pod can pivot freely to other services.',
                    'Create a NetworkPolicy that restricts ingress/egress to only required peers.',
                ))
        return findings


# ─────────────────────────────────────────────────────────────────────────────
# GitHub Actions Analyzer
# ─────────────────────────────────────────────────────────────────────────────

class GithubActionsAnalyzer:
    """
    Analyzes GitHub Actions workflow YAML files for CI/CD security issues.
    """

    def analyze(self, source: str, filepath: str) -> List[Dict]:
        if not re.search(r'(?:on:|jobs:|runs-on:)', source):
            return []
        findings: List[Dict] = []
        lines = _lines(source)
        findings.extend(self._check_script_injection(lines, filepath))
        findings.extend(self._check_unpinned_actions(lines, filepath))
        findings.extend(self._check_pull_request_target(source, lines, filepath))
        findings.extend(self._check_secrets_in_run(lines, filepath))
        findings.extend(self._check_permissions(source, lines, filepath))
        return findings

    def _check_script_injection(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            # ${{ github.event.* }} in run: step is a script injection vector
            if re.search(r'\$\{\{\s*github\.event\.(?:head_commit\.message|pull_request\.(?:title|body|head\.ref)|issue\.(?:title|body))', line):
                findings.append(_iac_finding(
                    'CICD-INJECT-001', 'GitHub Actions Script Injection via github.event Context',
                    'INJECTION', 'CWE-94', 'A03:2021', 'HIGH',
                    'yaml', filepath, lineno, line.strip()[:120],
                    'Embedding github.event.pull_request.title or similar in a run: step '
                    'allows an attacker to inject shell commands via a malicious PR title.',
                    'Assign the value to an environment variable and reference that: '
                    'env: TITLE: ${{ github.event.pull_request.title }}\n    run: echo "$TITLE"',
                ))
        return findings

    def _check_unpinned_actions(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            # uses: owner/action@v1 (tag, not digest)
            m = re.search(r'uses:\s+([^\s@]+)@([^\s]+)', line)
            if m:
                ref = m.group(2)
                if not re.match(r'[0-9a-f]{40}', ref):
                    findings.append(_iac_finding(
                        'CICD-PIN-001', 'GitHub Actions Step Uses Mutable Tag (Not Pinned to SHA)',
                        'SUPPLY_CHAIN', 'CWE-1104', 'A06:2021', 'MEDIUM',
                        'yaml', filepath, lineno, line.strip()[:120],
                        f'Action pinned to tag "{ref}" — a tag can be changed by the action owner '
                        'at any time, including to deliver malicious code.',
                        'Pin to a full commit SHA: uses: actions/checkout@a81bbbf...',
                    ))
        return findings

    def _check_pull_request_target(self, source: str, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        if not re.search(r'pull_request_target', source):
            return findings
        if re.search(r'actions/checkout', source) and re.search(r'ref\s*:\s*\$\{\{\s*github\.event\.pull_request\.head\.', source):
            findings.append(_iac_finding(
                'CICD-PRT-001', 'GitHub Actions pull_request_target With Checkout of PR Head (Pwn Request)',
                'INJECTION', 'CWE-829', 'A06:2021', 'CRITICAL',
                'yaml', filepath, 1, '(pull_request_target workflow)',
                'pull_request_target has write permissions and secrets access. Checking out '
                'the PR head ref executes untrusted code with elevated permissions — '
                'the classic "Pwn Request" pattern.',
                'Never check out pull request code in pull_request_target workflows. '
                'If needed, use a separate pull_request workflow without write permissions.',
                ['https://securitylab.github.com/research/github-actions-preventing-pwn-requests/'],
            ))
        return findings

    def _check_secrets_in_run(self, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        for lineno, line in enumerate(lines, 1):
            # echo ${{ secrets.* }} pattern — secrets in output
            if re.search(r'echo\s+\$\{\{\s*secrets\.', line):
                findings.append(_iac_finding(
                    'CICD-SECRET-ECHO-001', 'GitHub Actions Secret Echoed to Stdout',
                    'SENSITIVE_DATA', 'CWE-532', 'A02:2021', 'HIGH',
                    'yaml', filepath, lineno, line.strip()[:120],
                    'Echoing a secret to stdout may expose it in workflow logs, even when '
                    'GitHub masks known secret values.',
                    'Never echo secrets. Pass them via environment variables directly to the command that needs them.',
                ))
        return findings

    def _check_permissions(self, source: str, lines: List[str], filepath: str) -> List[Dict]:
        findings = []
        if not re.search(r'permissions\s*:', source):
            findings.append(_iac_finding(
                'CICD-PERMS-001', 'GitHub Actions Workflow Missing Explicit permissions Block',
                'SECURITY_MISCONFIGURATION', 'CWE-272', 'A01:2021', 'MEDIUM',
                'yaml', filepath, 1, '(no permissions block)',
                'Without an explicit permissions block, the workflow may inherit write '
                'permissions from repository defaults, violating least privilege.',
                'Add permissions: read-all or scope specific permissions:\n'
                'permissions:\n  contents: read\n  pull-requests: write',
            ))
        return findings


# ─────────────────────────────────────────────────────────────────────────────
# Main entry point
# ─────────────────────────────────────────────────────────────────────────────

def run_iac_analysis(filepath: str, source: str) -> List[Dict]:
    """
    Detect file type and run the appropriate IaC analyzer(s).
    Returns combined findings list.
    """
    findings: List[Dict] = []
    path = Path(filepath)
    name_lower = path.name.lower()
    suffix_lower = path.suffix.lower()

    if suffix_lower in ('.tf', '.tfvars'):
        findings.extend(TerraformAnalyzer().analyze(source, filepath))

    elif name_lower in ('dockerfile',) or name_lower.endswith('.dockerfile') or suffix_lower == '.dockerfile':
        findings.extend(DockerfileAnalyzer().analyze(source, filepath))

    elif suffix_lower in ('.yml', '.yaml'):
        findings.extend(KubernetesAnalyzer().analyze(source, filepath))
        if '.github/workflows' in filepath.replace('\\', '/'):
            findings.extend(GithubActionsAnalyzer().analyze(source, filepath))

    return findings
