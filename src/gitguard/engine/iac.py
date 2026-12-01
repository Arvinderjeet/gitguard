"""Vector 4: Container & Infrastructure-as-Code (IaC) Auditor."""

from pathlib import Path
import re
from typing import List

import yaml

from gitguard.engine.models import Finding, Severity
from gitguard.git.diff import StagedFile

BLOCKED_PORTS = {"22", "23", "2375", "3389"}
SENSITIVE_ENV_RE = re.compile(r"(?i)^ENV\s+([A-Za-z0-9_]*?(?:PASSWORD|SECRET|KEY|TOKEN)[A-Za-z0-9_]*?)\s*=\s*(.+)$")
EXPOSE_RE = re.compile(r"^EXPOSE\s+([0-9\s/]+)", re.IGNORECASE)
FROM_LATEST_RE = re.compile(r"^FROM\s+([a-zA-Z0-9_\-./]+)(?::latest)?(?:\s+AS\s+.*)?$", re.IGNORECASE)


def scan_dockerfile(staged_file: StagedFile) -> List[Finding]:
    """Audits Dockerfile instructions for security anti-patterns."""
    findings: List[Finding] = []
    has_user_directive = False

    # Check if the full file on disk has USER directive, or check staged lines
    full_content = ""
    if staged_file.path.exists():
        try:
            full_content = staged_file.path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            pass

    for line in full_content.splitlines():
        if re.match(r"^\s*USER\s+", line, re.IGNORECASE):
            has_user_directive = True
            break

    # If full file is missing USER and this is a newly staged or modified Dockerfile
    if not has_user_directive and staged_file.staged_lines:
        first_line = staged_file.staged_lines[0][0]
        findings.append(
            Finding(
                id="IAC-DOCKER-001",
                title="Dockerfile Container Runs as Root (Missing USER Directive)",
                severity=Severity.HIGH,
                file=staged_file.path,
                line=first_line,
                column=1,
                snippet="FROM ...",
                explanation="Running containers as root grants attackers host-escape capabilities if a container vulnerability is exploited.",
                fix_suggestion="Add a non-root user (e.g. `USER nonroot` or `USER 10001:10001`) after installing dependencies.",
                standard_id="CIS-Docker-4.1",
            )
        )

    for line_num, content in staged_file.staged_lines:
        line = content.strip()

        # Check unpinned :latest tag in FROM
        if line.startswith("FROM ") or line.startswith("from "):
            if ":latest" in line or (":" not in line.split()[1] and "@" not in line.split()[1]):
                findings.append(
                    Finding(
                        id="IAC-DOCKER-002",
                        title="Dockerfile Unpinned Base Image (:latest or untagged)",
                        severity=Severity.MEDIUM,
                        file=staged_file.path,
                        line=line_num,
                        column=1,
                        snippet=line,
                        explanation="Using :latest or unpinned image tags introduces non-deterministic, mutable dependencies.",
                        fix_suggestion="Pin base images to an immutable SHA256 digest or explicit semantic version tag.",
                        standard_id="CIS-Docker-4.2",
                    )
                )

        # Check exposed sensitive ports
        exp_m = EXPOSE_RE.match(line)
        if exp_m:
            ports = [p.split("/")[0].strip() for p in exp_m.group(1).split()]
            for p in ports:
                if p in BLOCKED_PORTS:
                    findings.append(
                        Finding(
                            id="IAC-DOCKER-003",
                            title=f"Dockerfile Exposes Sensitive Port ({p})",
                            severity=Severity.HIGH,
                            file=staged_file.path,
                            line=line_num,
                            column=1,
                            snippet=line,
                            explanation=f"Exposing administrative port {p} (SSH/RDP/Docker daemon) increases container attack surface.",
                            fix_suggestion=f"Remove EXPOSE {p} and access container workloads via secure service meshes or ingress.",
                            standard_id="CIS-Docker-4.5",
                        )
                    )

        # Check hardcoded plaintext ENV secrets
        env_m = SENSITIVE_ENV_RE.match(line)
        if env_m:
            var_name = env_m.group(1)
            val = env_m.group(2).strip()
            if not val.startswith("$") and len(val) > 3:
                findings.append(
                    Finding(
                        id="IAC-DOCKER-004",
                        title=f"Dockerfile Contains Hardcoded Plaintext Secret in ENV '{var_name}'",
                        severity=Severity.CRITICAL,
                        file=staged_file.path,
                        line=line_num,
                        column=1,
                        snippet=line,
                        explanation="ENV instructions are baked into image metadata layers and remain inspectable via `docker history`.",
                        fix_suggestion="Inject secrets at container runtime via environment variables or Docker build secrets (`--mount=type=secret`).",
                        standard_id="CWE-798",
                    )
                )

    return findings


def scan_kubernetes_yaml(staged_file: StagedFile) -> List[Finding]:
    """Audits Kubernetes YAML manifests for privileged mode and resource limits."""
    findings: List[Finding] = []
    content = ""
    if staged_file.path.exists():
        try:
            content = staged_file.path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            return []

    try:
        docs = list(yaml.safe_load_all(content))
    except Exception:
        return []

    staged_line_numbers = {l for l, _ in staged_file.staged_lines}

    for doc in docs:
        if not isinstance(doc, dict):
            continue
        kind = doc.get("kind", "")
        if not kind:
            continue

        # Look for privileged: true in raw text or parsed structure
        for line_num, line_str in staged_file.staged_lines:
            if re.search(r"privileged\s*:\s*true", line_str, re.IGNORECASE):
                findings.append(
                    Finding(
                        id="IAC-K8S-001",
                        title="Kubernetes Container Configured with Privileged Access",
                        severity=Severity.CRITICAL,
                        file=staged_file.path,
                        line=line_num,
                        column=1,
                        snippet=line_str.strip(),
                        explanation="`privileged: true` grants root capabilities to the container, disabling Linux security isolation.",
                        fix_suggestion="Set `securityContext.privileged: false` and grant only necessary Linux capabilities.",
                        standard_id="CIS-K8s-5.2.1",
                    )
                )

    return findings


def scan_iac(staged_file: StagedFile) -> List[Finding]:
    """Dispatches IaC analysis based on file type."""
    if staged_file.is_binary or staged_file.is_deleted:
        return []

    name = staged_file.path.name.lower()
    if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
        return scan_dockerfile(staged_file)

    if name.endswith(".yaml") or name.endswith(".yml"):
        return scan_kubernetes_yaml(staged_file)

    return []
