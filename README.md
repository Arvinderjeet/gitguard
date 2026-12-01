# GitGuard: Enterprise DevSecOps Pre-Commit & CI/CD Security Linter

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python: 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
[![Performance](https://img.shields.io/badge/Latency-69.5ms%20%2F%205000%20lines-brightgreen.svg)]()
[![SARIF: OASIS v2.1.0](https://img.shields.io/badge/SARIF-OASIS%20v2.1.0-brightgreen.svg)]()

**GitGuard** is an enterprise-grade, local-first DevSecOps pre-commit and CI/CD security linter built in Python 3.11+. It intercepts staged Git diffs directly on developer workstations, executing a comprehensive 4-vector scan in milliseconds before code leaves the machine.

By stopping credentials and vulnerabilities before they enter Git's Directed Acyclic Graph (DAG), GitGuard eliminates costly repository rewrites (`git filter-repo`, BFG) and prevents remote CI/CD security gate failures.

---

## Key Features

* **⚡ Blazing Fast Performance:** In-memory diff parsing and multi-threaded parallel scanning processes **5,000 modified lines in 69.5 ms** (well under the 500 ms pre-commit SLA).
* **🎯 4-Vector Scanning Engine:**
  1. **Secrets & Entropy:** High-fidelity signatures for AWS, GitHub, Stripe, OpenAI, Slack, SSH/RSA/EC private keys + Shannon Entropy calculation ($H \ge 4.6$, len $\ge 20$) with UUID/SHA false-positive whitelisting.
  2. **SAST (AST-Based):** AST parsing with differential line coordinate intersection detecting SQL Injection (CWE-89), OS Command Injection (CWE-78), and Hardcoded Credentials (CWE-798). Pre-existing technical debt outside the staged diff is never flagged.
  3. **Offline SCA (Dependency CVEs):** Air-gapped CVE scanner matching `requirements.txt` and `package-lock.json` against an embedded SQLite Google OSV database (`~/.gitguard/cve.db`) in $<10\text{ ms}$ with zero network calls.
  4. **IaC & Container Auditing:** Audits `Dockerfile` (root `USER`, unpinned `:latest`, exposed sensitive ports 22/3389/2375, plaintext `ENV` secrets) and Kubernetes manifests (`privileged: true`, host namespaces).
* **🖥️ Tactical Monolith Terminal UI:** Rich ASCII/ANSI diagnostic cards displaying file coordinates, highlighted offenses, root cause explanations, and exact remediation advice.
* **🛑 Gatekeeper Commit Blocking:** Exits with `1` to synchronously cancel the commit transaction when blocking vulnerabilities occur; exits with `0` on clean commits.
* **🛡️ Automated Remediation (`gitguard fix`):** Automatically unstages sensitive files (`.env`, `*.pem`), updates `.gitignore`, and stages the updated `.gitignore` atomically.
* **🔇 Noise Reduction & Inline Bypass:** Supports line-level suppression comments (`# gitguard:ignore[RULE-ID]` or `// gitguard:ignore[RULE-ID]`) and automatic test fixture suppression (`/tests/`, `test_*.py`, `mock_`).
* **📊 Dual-Mode OASIS SARIF v2.1.0:** Generates compliant SARIF reports for seamless integration into GitHub Code Scanning and GitLab Security dashboards.

---

## Installation

### From Source or Wheel
```bash
# Clone the repository
git clone https://github.com/your-org/gitguard.git
cd gitguard

# Install in editable mode
pip install -e .

# Or install from the built distribution wheel
pip install dist/gitguard-0.1.0-py3-none-any.whl
```

---

## Quick Start: One-Click Hook Setup

Install GitGuard into any local Git repository with a single command:

```bash
gitguard init
```

GitGuard automatically detects your Git environment, safely chains into any existing hooks (Husky, custom shell scripts), and generates a baseline `.gitguard.yaml` configuration file.

---

## CLI Usage Guide

### 1. Manual Scan
```bash
# Scan staged Git diff lines (default pre-commit mode)
gitguard scan

# Scan entire repository codebase
gitguard scan --all

# Set strict failure threshold (low, medium, high, critical)
gitguard scan --fail-on HIGH

# Export OASIS SARIF report for CI/CD pipelines
gitguard scan --format sarif --output results.sarif
```

### 2. Automated Remediation (`gitguard fix`)
If you accidentally stage a secret file like `.env` or an SSH private key:
```bash
# Preview safe remediations without touching index
gitguard fix --dry-run

# Automatically unstage sensitive files and patch .gitignore
gitguard fix
```

### 3. Verify Version & Environment
```bash
gitguard version
```

---

## Suppressing False Positives

To bypass a specific rule for a deliberate test or dummy credential, place an inline comment on the line or immediately above it:

```python
# gitguard:ignore[CWE-89]
cursor.execute("SELECT * FROM items WHERE id = " + str(clean_id))

# gitguard:ignore[SEC-ENTROPY-001]
MOCK_API_KEY = "k9#vL2$pQ8*mZ1@wX5!bN7"
```

Files located inside `/tests/`, `test_*.py`, or mock directories automatically have high-entropy token alerts demoted to prevent test fixture friction.

---

## Continuous Integration (GitHub Actions)

GitGuard includes a turnkey workflow template at `.github/workflows/gitguard.yml`:

```yaml
name: GitGuard DevSecOps Gatekeeper

on:
  push:
    branches: [ "main", "master" ]
  pull_request:
    branches: [ "main", "master" ]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write

    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"

      - run: pip install .
      - run: gitguard scan --format sarif --output gitguard-results.sarif --fail-on HIGH

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: gitguard-results.sarif
          category: gitguard-security-linter
```

---

## Benchmarks & Performance SLA

GitGuard was benchmarked with a synthetic 5,000 modified line commit across Python code, Dockerfile directives, and dependency lockfiles:

| Pipeline Stage | Actual Latency | SLA Budget | Margin |
| :--- | :--- | :--- | :--- |
| **Unified Diff Ingestion** | **2.93 ms** | $<50.00\text{ ms}$ | **47.07 ms faster** |
| **4-Vector Multi-Thread Scan** | **66.57 ms** | $<350.00\text{ ms}$ | **283.43 ms faster** |
| **Total Pre-Commit Latency** | **69.50 ms** | $<500.00\text{ ms}$ | **430.50 ms faster** |

Run the benchmark suite locally at any time:
```bash
python tests/benchmark_scan.py
```

---

## License

GitGuard is distributed under the [MIT License](LICENSE).
