# GitGuard: Technical Documentation & System Reference Manual
**Automated DevSecOps Pre-Commit & CI/CD Security Linter**  
*Document Version: 1.0.0 | Engine Target: Rust 1.78+ | Classification: Enterprise Systems Architecture*

---

## 1. Executive Summary & System Specification

### 1.1 Purpose & Problem Statement
Modern continuous integration (CI) pipelines defer vulnerability scanning to remote runners, introducing a 5-to-15 minute feedback delay. During this delay, secrets, vulnerable packages, and insecure coding patterns are committed to local Git trees. Once a commit is recorded in Git's directed acyclic graph (DAG), sensitive credentials remain in Git history even if scrubbed in subsequent commits, requiring costly key revocations, repository rewrites (`git filter-repo`), and operational disruption.

**GitGuard** is an ultra-low-latency, zero-dependency pre-commit and CI/CD security linter built in Rust. It intercepts staged Git diffs locally on developer workstations, executing a comprehensive 4-vector security scan in under $500\text{ ms}$ before code leaves the machine.

```
┌────────────────────────────────────────────────────────────────────────┐
│                        THE VULNERABILITY WINDOW                        │
└────────────────────────────────────────────────────────────────────────┘
 Developer Laptop                      Remote CI/CD Runner
┌─────────────────┐                   ┌───────────────────────────────┐
│ `git commit`    │                   │ `git push`                    │
│                 │                   │  └── Remote Security Scan     │
│ [VULNERABILITY] │─── Git History ──►│      └── Leaked Key Detected  │
│ [ENTERED HERE ] │    Contaminated   │          └── Fails at +10 min │
└─────────────────┘                   └───────────────────────────────┘
                                                       ▲
                                                       │
 ──────────────────────────────────────────────────────┴───────────────
 GitGuard Shifts Protection Left (Pre-Commit Gate):
 [Developer] ──► [GitGuard Hook Intercept] ──► Blocked in <500ms
                  └── Zero history contamination
```

### 1.2 Performance Budgets & Operational Targets
To prevent developer bypass (e.g., using `--no-verify`), GitGuard adheres to strict real-time execution constraints:

* **Staged Diff Ingestion:** $< 50\text{ ms}$ for diffs up to 5,000 modified lines.
* **4-Vector Scanning Latency:** $< 350\text{ ms}$ on 8-core workstations via data-parallel pipelines (`rayon`).
* **Offline Dependency Query:** $< 10\text{ ms}$ using an embedded read-only B-Tree database (`redb`).
* **Total Execution Budget:** $< 500\text{ ms}$ cold-start pre-commit overhead.
* **Resident Memory Footprint (RSS):** $< 30\text{ MB}$ peak allocation.
* **Network Dependency:** $0\text{ bytes}$ transferred during pre-commit scans (fully air-gapped/offline).

---

## 2. Core Architecture & Subsystem Decomposition

GitGuard is structured as an event-driven, multithreaded command-line engine with four distinct operational layers:

```
                      ┌──────────────────────────────┐
                      │    CLI Layer (`clap` v4)     │
                      │  init | scan | fix | tui     │
                      └──────────────┬───────────────┘
                                     │
                      ┌──────────────▼───────────────┐
                      │    Git Ingestion Subsystem   │
                      │  Direct Index Diff (`gix`)   │
                      └──────────────┬───────────────┘
                                     │ Parsed In-Memory Diffs
        ┌────────────────────────────┼───────────────────────────┐
        ▼                            ▼                           ▼
 ┌──────────────┐             ┌──────────────┐            ┌──────────────┐
 │   Vector 1   │             │   Vector 2   │            │   Vector 3   │
 │   Secrets    │             │  SAST / CWE  │            │  Dependency  │
 │ (DFA/Entropy)│             │(Tree-sitter) │            │  CVEs (redb) │
 └──────┬───────┘             └──────┬───────┘            └──────┬───────┘
        │                            │                           │
        └────────────────────────────┼───────────────────────────┘
                                     ▼
                       ┌───────────────────────────┐
                       │   Vector 4: IaC/Container │
                       │    (Dockerfile / K8s)     │
                       └─────────────┬─────────────┘
                                     │ Normalized Vulnerability Stream
                       ┌─────────────▼─────────────┐
                       │  Context & Filter Engine  │
                       │ (AST Mock/Scope Reducer)  │
                       └─────────────┬─────────────┘
                                     │ Actionable Findings
        ┌────────────────────────────┴───────────────────────────┐
        ▼                                                        ▼
┌───────────────┐                                        ┌───────────────┐
│ Terminal UI   │                                        │ CI/CD Output  │
│ Diagnostics   │                                        │ SARIF v2.1.0  │
│ (Exit 0 / 1)  │                                        │ JSON Artifact │
└───────────────┘                                        └───────────────┘
```

---

## 3. The 4-Vector Scanning Engine (Technical Deep Dive)

### 3.1 Vector 1: Secret & Credential Detection
Vector 1 analyzes staged lines to detect raw API tokens, asymmetric keys, and unformatted cryptographic secrets using a hybrid deterministic-probabilistic engine.

#### A. Aho-Corasick Deterministic Finite Automata (DFA)
High-confidence tokens match pre-compiled Aho-Corasick automaton trees and non-backtracking regular expressions (`regex-automata`):
* **AWS Access Key ID:** `AKIA[0-9A-Z]{16}`
* **GitHub Personal Access Token:** `gh[pousr]_[A-Za-z0-9_]{36,255}`
* **Stripe Secret API Key:** `sk_live_[0-9a-zA-Z]{24}`
* **Slack Incoming Webhook:** `https://hooks.slack.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+`
* **Private Key Headers:** `-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----`

#### B. SIMD-Accelerated Shannon Entropy Engine
Unstructured passwords and database connection secrets lack distinct prefixes. GitGuard applies vectorized Shannon Entropy calculations across string tokens exceeding 20 characters in length.

The Shannon Entropy $H(X)$ of a string $X$ composed of $N$ characters with character frequencies $c_i$ is computed as:

$$p_i = \frac{c_i}{N}$$

$$H(X) = -\sum_{i=1}^{K} p_i \log_2(p_i)$$

Where:
* $K$ is the count of distinct character classes occurring in the token.
* $N$ is the total token length ($N \ge 20$).
* $p_i$ is the empirical probability of character $i$.

**Detection Thresholds:**
* Base64 / Hex Strings: Flagged if $H(X) \ge 4.5$ and length $\ge 24$.
* Alphanumeric/Symbolic Passwords: Flagged if $H(X) \ge 4.8$ and length $\ge 20$.
* *Suppression Heuristic:* Strings containing high repetitive patterns (e.g., `0000000000`, `FFFFFFFFFFF`) or standard UUID format (`8-4-4-4-12`) are discounted automatically.

---

### 3.2 Vector 2: Static Analysis & CWE Engine (Tree-sitter AST)
Vector 2 shifts beyond simple string matching by parsing diff contents into syntax trees via `tree-sitter`. This enables grammatical inspection of programming logic across Python, JavaScript, TypeScript, Go, Java, and Rust.

#### Abstract Syntax Tree (AST) Query Architecture
Tree-sitter compiles source code into concrete syntax trees. GitGuard executes S-expression queries against the AST nodes intersecting the staged line ranges:

#### Supported Weaknesses:
* **CWE-89 (SQL Injection):** Identifies dynamic binary operations or format strings feeding into database query execution functions.
* **CWE-78 (OS Command Injection):** Identifies unescaped user-controlled parameters passed to `child_process.exec`, `os.system`, or `exec.Command`.
* **CWE-798 (Use of Hardcoded Credentials):** Identifies assignments where variable identifiers matching `(?i)(password|secret|apikey|token)` receive literal string assignments rather than environment lookups.

#### AST S-Expression Example (CWE-89 Python AST Pattern):
```scheme
(call
  function: (attribute
    object: (identifier) @obj
    attribute: (identifier) @method (#match? @method "^(execute|executemany|raw)$")
  )
  arguments: (argument_list
    (binary_operator
      left: (_)
      operator: "+"
      right: (_)
    ) @sql_injection_vuln
  )
)
```

---

### 3.3 Vector 3: Software Composition Analysis (Offline SCA / CVE Engine)
Vector 3 scans modified dependency manifests and lockfiles:
* Node.js: `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`
* Python: `requirements.txt`, `Pipfile.lock`, `poetry.lock`
* Go: `go.sum`
* Rust: `Cargo.lock`

#### Embedded Compressed Database (`redb`)
Rather than sending external HTTP requests during commits, GitGuard queries an embedded, read-only `redb` database located at `~/.gitguard/cve.redb`. 

* **Schema:** `key: [ecosystem_byte + package_name_hash(8-byte)]` $\rightarrow$ `value: [version_range_blob + cve_metadata]`.
* **Format:** Adheres to the Google Open Source Vulnerability (**OSV v1.6**) schema.
* **Query Latency:** $\approx 8\text{ ms}$ to evaluate 250 staged lockfile pins.
* **Offline Updates:** Updated asynchronously via CI workflow or manual `gitguard update` execution.

---

### 3.4 Vector 4: Container & IaC Auditor
Vector 4 intercepts declarative infrastructure configurations to halt cloud misconfigurations at the workstation:

| Target File | Insecure Pattern Checked | Standard ID | Severity |
| :--- | :--- | :--- | :--- |
| `Dockerfile` | Missing `USER` declaration (defaults to `root`) | CIS Docker 4.1 | HIGH |
| `Dockerfile` | Base image pinned to `:latest` | Best Practice | MEDIUM |
| `Dockerfile` | Hardcoded `ENV` secrets | CWE-798 | CRITICAL |
| `Dockerfile` | Exposed administrative ports (`22`, `3389`, `2375`) | CIS Docker 4.5 | HIGH |
| `*.yaml` (K8s) | `securityContext.privileged: true` | CIS K8s 5.2.1 | CRITICAL |
| `*.yaml` (K8s) | Missing CPU/Memory limit definitions | DOS Vector | LOW |

---

## 4. Execution Flow & Lifecycle Pipeline

### 4.1 Pre-Commit Hook Interception Lifecycle

```
[Developer executes: git commit -m "..."]
                      │
                      ▼
[POSIX .git/hooks/pre-commit triggers GitGuard binary]
                      │
                      ├── Inspect Git state via `gix` (Read .git/index)
                      ├── Extract modified diff hunks (`git diff --cached`)
                      │
                      ▼
        [Diff Empty or Merge Commit without Changes?]
                      ├── YES ──► Exit 0 (Return control to Git)
                      └── NO  ──► Continue
                      │
                      ▼
[Rayon Parallel Dispatch: Split Staged Hunks by Target Vector]
   ├── ThreadPool 1: Regex DFA + Shannon Entropy (Vector 1)
   ├── ThreadPool 2: Tree-sitter Grammar Query Parser (Vector 2)
   ├── ThreadPool 3: Lockfile Parser & redb CVE Query (Vector 3)
   └── ThreadPool 4: Dockerfile/IaC AST Tokenizer (Vector 4)
                      │
                      ▼
[Context Engine: Run False-Positive Eliminator]
   ├── Filter 1: Check if file matches test path (/tests/, *_test.go)
   ├── Filter 2: Check for inline suppression comment (`gitguard:ignore`)
   └── Filter 3: Check AST scope (mock fixtures, dummy parameters)
                      │
                      ▼
        [Any CRITICAL or HIGH Findings Remaining?]
                      │
       ┌──────────────┴──────────────┐
       ▼                             ▼
    [ NO ]                        [ YES ]
       │                             │
[Print Compact ANSI Badge]    [Render Tactical Diagnostic Cards]
"✔ GitGuard: 0 issues (0.14s)" [Block Commit: Exit Code 1]
Exit 0 ──► Git records commit.  Git halts commit. Working copy preserved.
```

---

## 5. Configuration Specification (`.gitguard.yaml`)

GitGuard is configured at the repository root via `.gitguard.yaml`. If missing, default enterprise policies are enforced.

```yaml
version: "1.0"

# Execution parameters
engine:
  max_execution_time_ms: 500
  fail_on_severity: "HIGH"     # Options: LOW, MEDIUM, HIGH, CRITICAL
  thread_concurrency: 0        # 0 = Auto-detect CPU cores

# Vector 1: Secrets & Entropy
secrets:
  enabled: true
  min_entropy: 4.6
  min_token_length: 20
  custom_regexes:
    - id: "CORP-AUTH-TOKEN"
      name: "Acme Corp Internal Auth Token"
      pattern: "acme_auth_[0-9a-fA-F]{32}"
      severity: "CRITICAL"
  whitelist_entropy_patterns:
    - "^[0-9a-fA-F-]{36}$"     # Standard UUIDs
    - "^[0-9a-fA-F]{64}$"      # SHA-256 integrity hashes

# Vector 2: Static Analysis (SAST)
sast:
  enabled: true
  languages:
    - python
    - javascript
    - typescript
    - go
    - rust
  rules:
    cwe_89_sqli: "CRITICAL"
    cwe_78_cmdi: "CRITICAL"
    cwe_798_creds: "HIGH"

# Vector 3: Dependency CVEs (SCA)
dependencies:
  enabled: true
  fail_on_cvss_score: 7.5
  offline_db_path: "~/.gitguard/cve.redb"

# Vector 4: IaC & Container Configurations
iac:
  enabled: true
  dockerfile:
    enforce_non_root: true
    disallow_latest_tag: true
    blocked_ports: [22, 23, 2375, 3389]

# Path suppressions
ignore:
  paths:
    - "tests/**"
    - "fixtures/**"
    - "target/**"
    - "vendor/**"
  findings:
    - rule: "cwe-89"
      path: "scripts/db_migration.py"
      rationale: "Trusted internal developer maintenance script."
```

---

## 6. Terminal UI Design & Diagnostic Cards

GitGuard uses an **Industrial Tactical Monolith** design language implemented with `crossterm` and ANSI 256-color palettes. 

### Diagnostic Card Output Example (Terminal Render)

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│  GITGUARD GATEKEEPER ── 2 VULNERABILITIES DETECTED [SCAN TIME: 0.18s]       │
└─────────────────────────────────────────────────────────────────────────────┘

 █ CRITICAL  CWE-89: SQL Injection | OWASP A03:2021 | CVSS 9.1
 ┌────────────────────────────────────────────────────────────────────────────┐
 │ File:      src/api/auth.py:64:18                                           │
 │ Staged:    lines 62-68                                                     │
 │ Offense:   db.cursor().execute("SELECT * FROM users WHERE user = '" + u)   │
 │                                                                            │
 │ Exploit:   Direct string concatenation inside SQL statements enables       │
 │            arbitrary remote query execution and authentication bypass.     │
 │                                                                            │
 │ Safe Fix:  Use parameterized query arguments:                              │
 │            db.cursor().execute("SELECT * FROM users WHERE user = %s", (u,))│
 └────────────────────────────────────────────────────────────────────────────┘

 █ HIGH      CVE-2023-45853: Buffer Overflow in zlib.js | CVSS 8.2
 ┌────────────────────────────────────────────────────────────────────────────┐
 │ File:      package-lock.json:284                                           │
 │ Package:   zlib.js (installed: 0.3.1)                                      │
 │ Required:  >= 0.3.3                                                        │
 │ Auto-Fix:  Run `gitguard fix` to invoke native package upgrade.            │
 └────────────────────────────────────────────────────────────────────────────┘

 [CRITICAL FINDINGS PRESENT] Git commit aborted.
 Fix the coordinates above or run `gitguard fix` to apply safe remediations.
```

---

## 7. Automated Remediation Engine (`gitguard fix`)

The `gitguard fix` subcommand provides non-destructive auto-remediation:

```
[Developer executes: gitguard fix]
                     │
                     ├── 1. Secret Containment:
                     │      Detects staged sensitive files (.env, id_rsa, *.pem)
                     │      Unstages them via `git reset HEAD <file>`
                     │      Appends patterns to `.gitignore`
                     │      Stages updated `.gitignore` via `git add .gitignore`
                     │
                     ├── 2. Safe Dependency Elevation:
                     │      Detects vulnerable package in lockfile
                     │      Determines package manager (npm, pip, cargo, go)
                     │      Executes upgrade to minimum secure version
                     │
                     └── 3. Safe Pattern Replacement:
                            Applies automated AST refactoring on supported safe fixes
```

---

## 8. CI/CD Integration & Standardized SARIF Exporter

In CI/CD environments, GitGuard runs in headless mode via `gitguard scan --format=sarif --output=gitguard-results.sarif`.

### 8.1 SARIF v2.1.0 JSON Schema Compliance
GitGuard produces standard OASIS SARIF output that renders natively in GitHub Code Scanning, GitLab Security Center, and SonarQube:

```json
{
  "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "GitGuard",
          "version": "1.0.0",
          "rules": [
            {
              "id": "CWE-89",
              "name": "SqlInjection",
              "shortDescription": { "text": "Improper Neutralization of Special Elements used in an SQL Command" },
              "defaultConfiguration": { "level": "error" }
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "CWE-89",
          "level": "error",
          "message": { "text": "Unsanitized dynamic string passed to database execute function." },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "src/api/auth.py" },
                "region": { "startLine": 64, "startColumn": 18 }
              }
            }
          ]
        }
      ]
    }
  ]
}
```

### 8.2 GitHub Actions Enterprise Workflow Template
File: `.github/workflows/gitguard.yml`

```yaml
name: "GitGuard Security CI Gate"

on:
  push:
    branches: [ "main", "develop" ]
  pull_request:
    branches: [ "main" ]

jobs:
  security-gate:
    name: "GitGuard 4-Vector Security Audit"
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read

    steps:
      - name: "Checkout Repository"
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: "Install GitGuard Native Binary"
        run: |
          curl -sSL https://raw.githubusercontent.com/gitguard/gitguard/main/install.sh | bash
          echo "$HOME/.gitguard/bin" >> $GITHUB_PATH

      - name: "Execute Headless Security Scan"
        run: |
          gitguard scan --format=sarif --output=results.sarif

      - name: "Publish SARIF to GitHub Security Hub"
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

---

## 9. Verification & Cryptographic Auditing

### Tamper-Proof Commit Merkle Logging
To satisfy SOC 2 and ISO 27001 audit obligations, GitGuard records every approved commit hash inside a local cryptographic audit ledger: `.gitguard/audit.log`.

* **Structure:** Each scan creates a SHA-256 Merkle leaf:
  
  $$\text{Leaf}_k = \text{SHA256}(\text{CommitHash} \,\|\, \text{Timestamp} \,\|\, \text{ScannerVersion} \,\|\, \text{ExitCode})$$

* Tampering with local hooks or forcing unverified commits leaves an invalid Merkle chain that is rejected during remote CI ingestion.

---

## 10. CLI Command Reference Summary

| Command | Arguments / Flags | Description |
| :--- | :--- | :--- |
| `gitguard init` | `--force`, `--husky` | Inspects Git repository and atomically installs `.git/hooks/pre-commit`. |
| `gitguard scan` | `--format=[text\|json\|sarif]`, `--diff-only` | Executes manual scan across staged diffs or full repo. |
| `gitguard fix` | `--dry-run`, `--all` | Interactively applies automated safe remediations and updates `.gitignore`. |
| `gitguard tui` | `--theme=[tactical\|dark]` | Launches interactive Ratatui terminal dashboard for AST exploration. |
| `gitguard update` | `--source=[osv\|ghsa]` | Syncs offline `cve.redb` database with latest Google OSV vulnerability feeds. |
| `gitguard version`| N/A | Prints compiled Rust binary version, SIMD capabilities, and grammar builds. |