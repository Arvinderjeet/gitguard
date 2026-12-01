"""Vector 1: Secrets & Shannon Entropy Detection Engine."""

import collections
import math
from pathlib import Path
import re
from typing import List, Optional, Pattern, Tuple

from gitguard.engine.models import Finding, Severity
from gitguard.git.diff import StagedFile

# High-fidelity regex signatures
SECRET_RULES: List[Tuple[str, str, Pattern[str], Severity, str]] = [
    (
        "SEC-AWS-001",
        "AWS Access Key ID Detected",
        re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        Severity.CRITICAL,
        "Rotate the leaked AWS access key immediately and configure AWS Secrets Manager or IAM roles.",
    ),
    (
        "SEC-GITHUB-001",
        "GitHub Personal Access Token Detected",
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{36,255})\b"),
        Severity.CRITICAL,
        "Revoke this GitHub token immediately in your GitHub developer settings.",
    ),
    (
        "SEC-STRIPE-001",
        "Stripe Live API Secret Key Detected",
        re.compile(r"\b(sk_live_[0-9a-zA-Z]{24,})\b"),
        Severity.CRITICAL,
        "Revoke this Stripe key in the Stripe Dashboard to prevent unauthorized financial transactions.",
    ),
    (
        "SEC-SLACK-001",
        "Slack Incoming Webhook URL Detected",
        re.compile(r"(https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+)"),
        Severity.HIGH,
        "Regenerate the Slack webhook in the Slack API console and load via environment variables.",
    ),
    (
        "SEC-PRIVKEY-001",
        "Asymmetric Private Key Block Detected",
        re.compile(r"-----BEGIN (?:RSA|EC|DSA|OPENSSH|PGP) PRIVATE KEY-----"),
        Severity.CRITICAL,
        "Remove the private key from staged Git files and regenerate key pairs.",
    ),
    (
        "SEC-OPENAI-001",
        "OpenAI API Secret Key Detected",
        re.compile(r"\b(sk-[a-zA-Z0-9]{48})\b"),
        Severity.CRITICAL,
        "Revoke the OpenAI key in platform.openai.com and inject via environment variables.",
    ),
]

# Whitelist patterns for entropy false positives
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{32,64}$")
STRING_TOKEN_RE = re.compile(r"""["']([A-Za-z0-9!@#$%^&*()_+=\-`~[\]{}|:;<>?,./]{20,})["']""")


def calculate_shannon_entropy(token: str) -> float:
    """Calculates mathematical Shannon entropy H(X) = -sum(p_i * log2(p_i))."""
    if not token:
        return 0.0
    length = len(token)
    counts = collections.Counter(token)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def is_entropy_whitelisted(token: str) -> bool:
    """Returns True if the high-entropy string is a benign hash or UUID."""
    if UUID_RE.match(token):
        return True
    if HEX_HASH_RE.match(token):
        return True
    # Repetitive sequences: e.g. "00000000000000000000"
    if len(set(token)) <= 4:
        return True
    return False


def scan_secrets(staged_file: StagedFile) -> List[Finding]:
    """Scans added/modified staged lines for secrets and high entropy."""
    if staged_file.is_binary or staged_file.is_deleted:
        return []

    findings: List[Finding] = []

    for line_num, content in staged_file.staged_lines:
        # 1. Regex DFA signature scanning
        for rule_id, title, pattern, severity, fix in SECRET_RULES:
            match = pattern.search(content)
            if match:
                findings.append(
                    Finding(
                        id=rule_id,
                        title=title,
                        severity=severity,
                        file=staged_file.path,
                        line=line_num,
                        column=match.start() + 1,
                        snippet=content.strip(),
                        explanation=f"A high-confidence cryptographic credential matching '{pattern.pattern}' was detected.",
                        fix_suggestion=fix,
                        standard_id="CWE-798",
                    )
                )

        # 2. Shannon Entropy threshold scanning (unstructured passwords / keys)
        for token_match in STRING_TOKEN_RE.finditer(content):
            token = token_match.group(1)
            if len(token) >= 20 and not is_entropy_whitelisted(token):
                entropy = calculate_shannon_entropy(token)
                if entropy >= 4.6:
                    findings.append(
                        Finding(
                            id="SEC-ENTROPY-001",
                            title=f"High-Entropy Unstructured Secret Detected (H={entropy:.2f})",
                            severity=Severity.HIGH,
                            file=staged_file.path,
                            line=line_num,
                            column=token_match.start() + 1,
                            snippet=content.strip(),
                            explanation=(
                                f"String literal with high Shannon entropy ({entropy:.2f} >= 4.6, length {len(token)}) "
                                f"likely represents an unstructured API key or database password."
                            ),
                            fix_suggestion="Extract this secret into a .env file or environment variable store.",
                            standard_id="CWE-798",
                        )
                    )

    return findings
