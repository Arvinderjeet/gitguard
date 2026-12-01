# GitGuard — Complete Zero-to-Hero Project Guide, Usage Manual & Mentor Presentation Playbook

> **Purpose of this document:** Everything you need to understand **GitGuard** from scratch, use it from basic to advanced levels, test it with automated and live dummy/real code, and deliver a confident final presentation to your mentor (including tough Q&A prep and critical technical gotchas).

---

## Table of Contents

1. [What Is GitGuard? (Zero-Knowledge Explanation)](#1-what-is-gitguard-zero-knowledge-explanation)
2. [Why Does GitGuard Exist? (The Problem & Real-World Impact)](#2-why-does-gitguard-exist-the-problem--real-world-impact)
3. [How GitGuard Works Under the Hood (Architecture & Pipeline)](#3-how-gitguard-works-under-the-hood-architecture--pipeline)
4. [Deep-Dive Into All Features & The 4 Security Vectors](#4-deep-dive-into-all-features--the-4-security-vectors)
5. [Project Folder & File Map (What Every File Does)](#5-project-folder--file-map-what-every-file-does)
6. [How to Use GitGuard: From Basic to Advanced](#6-how-to-use-gitguard-from-basic-to-advanced)
7. [How to Test GitGuard (Automated Tests & Performance Benchmark)](#7-how-to-test-gitguard-automated-tests--performance-benchmark)
8. [Live Mentor Demo Playbook (Step-by-Step With Dummy Vulnerable & Clean Code)](#8-live-mentor-demo-playbook-step-by-step-with-dummy-vulnerable--clean-code)
9. [Final Presentation Structure (8–10 Minute Script)](#9-final-presentation-structure-810-minute-script)
10. [Mentor Q&A Preparation (Questions She Will Likely Ask & How to Answer)](#10-mentor-qa-preparation-questions-she-will-likely-ask--how-to-answer)
11. [Critical Things to Keep in Mind (Gotchas & Pre-Presentation Checklist)](#11-critical-things-to-keep-in-mind-gotchas--pre-presentation-checklist)

---

## 1. What Is GitGuard? (Zero-Knowledge Explanation)

**GitGuard** is a **local-first DevSecOps security linter and Git pre-commit gatekeeper** written in Python (3.11+ / 3.14).

In simple words:
* When a software developer writes code and runs `git commit`, GitGuard **automatically intercepts the staged changes** *before* the commit is saved into Git history.
* In **tens of milliseconds** (around 35–70 ms for 5,000 changed lines), it inspects only the modified lines across **4 security vectors**:
  1. **Leaked Secrets & High-Entropy Strings** (API keys, private keys, random passwords)
  2. **Insecure Code Patterns / SAST** (SQL Injection, Command Injection, Hardcoded Passwords)
  3. **Vulnerable Dependencies / Offline SCA** (Outdated packages with known CVEs)
  4. **Insecure Infrastructure / IaC** (Unsafe `Dockerfile` and Kubernetes YAML settings)
* If it finds a critical or high-severity issue, it **blocks the commit (`exit code 1`)**, prints clear color-coded diagnostic cards showing the exact file, line number, problem, and fix, and even offers an auto-remediation command (`gitguard fix`) to safely unstage leaked files like `.env` and add them to `.gitignore`.
* In CI/CD pipelines (like GitHub Actions), GitGuard can also export industry-standard **OASIS SARIF v2.1.0** reports for centralized security dashboards.

### Simple Analogy
Think of **CI/CD security scanners** (like scanners on GitHub after you push) as **customs inspection after a flight lands**—by then, the contraband has already left your machine and entered Git history.
**GitGuard is airport security at the departure gate**: it catches secrets and vulnerabilities *on your laptop* before `git commit` ever succeeds.

---

## 2. Why Does GitGuard Exist? (The Problem & Real-World Impact)

1. **Git Never Forgets:**
   If a developer accidentally commits an AWS key, OpenAI key, or `.env` file and pushes it—even if they delete it in the next commit—the secret stays forever inside Git's commit history (its Directed Acyclic Graph / DAG). Fixing it requires rewriting repository history (`git filter-repo` or BFG) and rotating every exposed credential.
2. **Slow CI/CD Feedback Loops:**
   Waiting 5–15 minutes for a remote CI pipeline to fail on a security check wastes developer time and breaks focus. GitGuard gives feedback in **< 0.1 seconds locally**.
3. **Legacy Repo Noise ("Alert Fatigue"):**
   Traditional linters scan the *entire* repository and throw hundreds of old warnings from legacy code, causing developers to ignore the tool. GitGuard scans **only the staged diff lines** (`git diff --cached`) and intersects AST findings with modified lines, so developers are only alerted on what *they* just wrote.
4. **Air-Gapped / Offline Speed:**
   Dependency checks don't call external APIs during commits. GitGuard uses a local **SQLite CVE database** (`~/.gitguard/cve.db`), making CVE lookups work completely offline in milliseconds.

---

## 3. How GitGuard Works Under the Hood (Architecture & Pipeline)

Here is the exact step-by-step lifecycle when a developer commits code or runs `gitguard scan`:

```text
Developer runs: git commit -m "feat: add auth"
        │
        ▼
[.git/hooks/pre-commit] executes: `gitguard scan --diff-only`
        │
        ├── 1. Locate Git repo root (`find_git_repo_root`)
        ├── 2. Extract staged diff (`git diff --cached --unified=0 --no-color --no-ext-diff`)
        └── 3. Parse unified diff in-memory (`parse_unified_diff`)
               -> Builds StagedFile objects with exact (line_number, code) pairs
        │
        ▼
   Any staged lines? ──(No)──► Exit 0 ("0 staged changes detected")
        │
       (Yes)
        ▼
[Parallel Orchestrator (`ThreadPoolExecutor`, up to 8 workers)]
  Runs 4 vectors concurrently across staged files:
   ├── Vector 1: Secrets & Shannon Entropy (`secrets.py`)
   ├── Vector 2: Python AST SAST (`sast.py`)
   ├── Vector 3: Offline SQLite CVE SCA (`dependencies.py`)
   └── Vector 4: Dockerfile & K8s IaC Auditor (`iac.py`)
        │
        ▼
[Deduplication & Noise Reduction Filter (`filter.py`)]
   ├── Deduplicates by (rule_id, file, line)
   ├── Suppresses test-path / mock-identifier false positives
   └── Applies 2-line scope `# gitguard:ignore[...]` / `// gitguard:ignore[...]`
        │
        ▼
[Severity Gatekeeper (`cli.py`)]
   ├── Renders Rich Tactical Cards (or JSON / OASIS SARIF v2.1.0)
   ├── Any finding >= `--fail-on` threshold (default: HIGH)?
   │      ├── YES ──► Prints "[COMMIT BLOCKED]" + Exit Code 1 (Git aborts commit)
   │      └── NO  ──► Prints "0 vulnerabilities" or Advisory + Exit Code 0 (Commit allowed)
```

---

## 4. Deep-Dive Into All Features & The 4 Security Vectors

### Vector 1: Secrets & Shannon Entropy (`src/gitguard/engine/secrets.py`)
Combines **high-precision regex pattern matching** with **information-theory math (Shannon Entropy)**.

| Rule ID | What It Detects | Severity | Standard |
| :--- | :--- | :--- | :--- |
| `SEC-AWS-001` | AWS Access Key IDs (`AKIA...`) | CRITICAL | CWE-798 |
| `SEC-GITHUB-001` | GitHub Tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`) | CRITICAL | CWE-798 |
| `SEC-STRIPE-001` | Stripe Live Secret Keys (`sk_live_...`) | CRITICAL | CWE-798 |
| `SEC-SLACK-001` | Slack Incoming Webhook URLs | HIGH | CWE-798 |
| `SEC-PRIVKEY-001` | RSA, EC, DSA, OPENSSH, PGP Private Key headers | CRITICAL | CWE-798 |
| `SEC-OPENAI-001` | OpenAI Secret Keys (`sk-...` 48 chars) | CRITICAL | CWE-798 |
| `SEC-ENTROPY-001` | Unknown unstructured secrets via Shannon Entropy | HIGH | CWE-798 |

* **How Shannon Entropy works:**
  $$H(X) = -\sum_{i} p_i \log_2(p_i)$$
  If a quoted string has length $\ge 20$ and entropy $H \ge 4.6$, it looks randomly generated (like a real password or API key) and triggers `SEC-ENTROPY-001`.
* **Built-in Whitelisting (Low False Positives):**
  Automatically ignores standard UUIDs (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`), 32–64 char hex hashes (MD5/SHA-256), and low-diversity repetitive strings (`<= 4` unique characters like `"00000000000000000000"`).

---

### Vector 2: SAST — Python AST Engine (`src/gitguard/engine/sast.py`)
Instead of fragile regex matching on source code, GitGuard parses valid Python files using Python's built-in `ast` (`ast.NodeVisitor`).

| Rule ID | Vulnerability | What AST Inspects | Severity |
| :--- | :--- | :--- | :--- |
| `CWE-89` | SQL Injection | Calls to `.execute()`, `.executemany()`, or `.raw()` whose first argument uses `+`, `%`, f-strings (`JoinedStr`), or `.format()` | CRITICAL |
| `CWE-78` | OS Command Injection | Calls to `os.system`, `os.popen`, `subprocess.run/Popen/call/check_output` with dynamic strings or `shell=True` | CRITICAL |
| `CWE-798` | Hardcoded Credentials | Assignments to variables matching `password`, `secret`, `api_key`, `apikey`, `token`, `access_key`, `auth_token` with hardcoded string literals (length $\ge 4$, ignoring `ENV_` / `DUMMY_` prefixes) | HIGH |

* **Smart Differential Line Intersection:**
  The AST parses the whole file for syntax context, **but only reports a finding if `node.lineno in staged_lines`**. Old vulnerabilities elsewhere in the file are ignored.

---

### Vector 3: Offline SCA — Dependency CVE Scanner (`src/gitguard/engine/dependencies.py`)
Scans staged dependency manifests (`requirements.txt`, `requirements-dev.txt`, `package-lock.json`) against a local indexed SQLite database at `~/.gitguard/cve.db` (modeled on the Google OSV schema).

* **Pre-seeded offline CVEs included out-of-the-box:**
  * PyPI: `requests < 2.31.0` (`CVE-2023-32681`, CVSS 6.1, MEDIUM)
  * PyPI: `urllib3 < 2.0.7` (`CVE-2023-45803`, CVSS 7.5, HIGH)
  * npm: `lodash < 4.17.21` (`CVE-2021-23337`, CVSS 7.2, HIGH)
  * npm: `semver < 7.5.2` (`CVE-2022-25883`, CVSS 7.5, HIGH)
  * crates.io: `smallvec < 1.6.1` (`CVE-2020-36317`, CVSS 7.8, HIGH)
* **Severity Mapping:** CVSS $\ge 9.0 \rightarrow$ `CRITICAL`, CVSS $\ge 7.0 \rightarrow$ `HIGH`, otherwise `MEDIUM`.

---

### Vector 4: Container & IaC Auditor (`src/gitguard/engine/iac.py`)
Audits `Dockerfile` (and `Dockerfile.*` / `*.dockerfile`) plus Kubernetes `.yaml`/`.yml` manifests.

| Rule ID | Target | What It Flags | Severity | Standard |
| :--- | :--- | :--- | :--- | :--- |
| `IAC-DOCKER-001` | Dockerfile | Missing `USER` directive (container runs as `root`) | HIGH | CIS-Docker-4.1 |
| `IAC-DOCKER-002` | Dockerfile | Unpinned base image (`FROM image:latest` or untagged) | MEDIUM | CIS-Docker-4.2 |
| `IAC-DOCKER-003` | Dockerfile | Exposing dangerous admin ports (`22`, `23`, `2375`, `3389`) | HIGH | CIS-Docker-4.5 |
| `IAC-DOCKER-004` | Dockerfile | Hardcoded plaintext `ENV` secrets (`PASSWORD`, `SECRET`, `KEY`, `TOKEN`) | CRITICAL | CWE-798 |
| `IAC-K8S-001` | Kubernetes YAML | `privileged: true` inside a Kubernetes resource (`kind:` present) | CRITICAL | CIS-K8s-5.2.1 |

---

### Additional Enterprise Features
1. **Non-Destructive Atomic Hook Installer (`src/gitguard/git/hook.py`):**
   * Writes via a PID-tagged temp file (`.tmp.<pid>`) and atomically replaces `.git/hooks/pre-commit`.
   * If a `pre-commit` hook already exists, it **chains** GitGuard rather than overwriting it.
   * Also detects `.husky/pre-commit` and nests into it if present.
   * Supports Git worktrees/submodules (where `.git` is a file pointing to `gitdir:`).
   * Generates a baseline `.gitguard.yaml` configuration file.
2. **Noise Reduction & Inline Bypass (`src/gitguard/engine/filter.py`):**
   * Supports `# gitguard:ignore[RULE-ID]`, `// gitguard:ignore[RULE-ID]`, multiple rules `[CWE-89,SEC-ENTROPY-001]`, or wildcard `# gitguard:ignore` on **either the offending line or the line immediately above it**.
   * Auto-suppresses `SEC-ENTROPY-001` and `CWE-798` inside test paths (`tests/`, `test_*.py`, `*.spec.*`, `fixtures/`, `mocks/`) or snippets containing `mock`, `dummy`, `fake`, `sample`, `test`, `example`.
3. **Automated Safe Remediation (`gitguard fix` in `src/gitguard/fix/engine.py`):**
   * Detects staged sensitive files (`.env`, `.env.*`, `id_rsa`, `id_ed25519`, `*.pem`, `*.key`, `*.pfx`, `credentials.json`, `service-account.json`) and any file flagged with `SEC-*`.
   * Unstages them from the Git index (`git restore --staged` / `git rm --cached`), appends them to `.gitignore`, and stages `.gitignore`.
   * Supports `--dry-run` to preview actions safely.
4. **Dual-Mode Reporters (`src/gitguard/reporter/`):**
   * **Rich Terminal Cards (`terminal.py`):** High-contrast panels showing severity badge, file/line/column coordinates, offending snippet, root cause, safe fix, and CWE/CIS standard.
   * **OASIS SARIF v2.1.0 (`sarif.py`):** Schema-compliant JSON for GitHub Code Scanning / GitLab Security tabs.

---

## 5. Project Folder & File Map (What Every File Does)

```text
x:\gitguard\
├── pyproject.toml                  # Python package config, dependencies (click, rich, pyyaml, pydantic) & CLI entrypoint
├── .gitguard.yaml                  # Default declarative configuration template
├── .github\workflows\gitguard.yml  # GitHub Actions CI workflow template
├── README.md                       # Public project overview & quick start
├── agent.md                        # Phase 0–5 milestone completion checklist
├── agent_context.md                # Global state & verified performance metrics
├── decisions.md                    # Architectural Decision Records (including Rust -> Python pivot)
├── Flow.md                         # ASCII execution lifecycle diagram
├── dist\gitguard-0.1.0-py3-none-any.whl  # Built Python wheel package
│
├── src\gitguard\                   # ★ ACTIVE PRODUCTION PYTHON CODEBASE ★
│   ├── __init__.py                 # Package version (0.1.0)
│   ├── cli.py                      # Click CLI: init, scan, fix, version
│   ├── git\
│   │   ├── diff.py                 # `git diff --cached` runner & in-memory unified diff hunk parser
│   │   └── hook.py                 # Atomic pre-commit hook installer, Husky chainer, .gitguard.yaml generator
│   ├── engine\
│   │   ├── models.py               # Pydantic Finding model & Severity enum (LOW < MEDIUM < HIGH < CRITICAL)
│   │   ├── orchestrator.py         # ThreadPoolExecutor parallel scanner + deduplication + filter + severity sort
│   │   ├── secrets.py              # Vector 1: Regex signatures + Shannon entropy + UUID/hash whitelists
│   │   ├── sast.py                 # Vector 2: Python AST visitor (CWE-89, CWE-78, CWE-798)
│   │   ├── dependencies.py         # Vector 3: Offline SQLite CVE scanner (requirements.txt, package-lock.json)
│   │   ├── iac.py                  # Vector 4: Dockerfile & Kubernetes YAML auditor
│   │   └── filter.py               # Inline `# gitguard:ignore` & test/mock false-positive filter
│   ├── fix\
│   │   └── engine.py               # `gitguard fix` secret containment & .gitignore auto-patcher
│   └── reporter\
│       ├── terminal.py             # Rich "Industrial Tactical Monolith" diagnostic cards
│       └── sarif.py                # OASIS SARIF v2.1.0 JSON exporter
│
├── tests\                          # Automated unit tests, synthetic matrix & benchmark
│   ├── test_phase1.py              # Diff parsing & hook lifecycle tests
│   ├── test_phase2.py              # All 4 vector scanning & orchestrator tests
│   ├── test_phase3.py              # Rich terminal, SARIF schema & exit gate tests
│   ├── test_phase4.py              # Inline suppressions, test filters & `gitguard fix` tests
│   ├── test_synthetic_suite.py     # End-to-end 100% detection / 0% false-positive matrix
│   └── benchmark_scan.py           # 5,000-line latency benchmark (<500ms SLA)
│
└── src\*.rs, Cargo.toml, target\   # Legacy early Rust prototype files (superseded by src\gitguard\)
```

---

## 6. How to Use GitGuard: From Basic to Advanced

> **Environment Note:** On this system, `gitguard` is already installed globally via Python 3.14 (`gitguard` or `python -m gitguard.cli`). If you ever install it on a fresh machine, run `pip install -e .` (from source) or `pip install dist/gitguard-0.1.0-py3-none-any.whl`.

### Level 1: Basic (Everyday Developer Workflow)

1. **Check installation & runtime:**
   ```powershell
   gitguard version
   ```
2. **Initialize GitGuard inside any Git repository:**
   ```powershell
   cd path\to\your-git-repo
   gitguard init
   ```
   * Installs `.git/hooks/pre-commit` (non-destructively chaining if a hook already exists).
   * Creates `.gitguard.yaml`.
   * Use `gitguard init --force` to overwrite an existing hook and regenerate `.gitguard.yaml`.
3. **Stage and commit normally:**
   ```powershell
   git add app.py
   git commit -m "feat: add user query"
   ```
   * Git automatically runs `gitguard scan --diff-only`.
   * Clean code $\rightarrow$ prints `✔ GitGuard Gatekeeper: 0 vulnerabilities found` and commits!
   * Vulnerable code $\rightarrow$ prints red/yellow diagnostic cards and **blocks the commit**.

4. **Run a manual scan before committing:**
   ```powershell
   gitguard scan
   ```

---

### Level 2: Intermediate (Controlling Thresholds, Auto-Fixing & Suppressing False Positives)

1. **Adjust the blocking severity threshold (`--fail-on`):**
   Default is `HIGH` (blocks `HIGH` and `CRITICAL`; allows `LOW`/`MEDIUM` as warnings).
   ```powershell
   # Strict mode: block even MEDIUM issues (e.g. unpinned Dockerfile :latest tag)
   gitguard scan --fail-on MEDIUM

   # Only block CRITICAL vulnerabilities (SQLi, Command Injection, leaked AWS/OpenAI/Private keys)
   gitguard scan --fail-on CRITICAL
   ```

2. **Preview & apply automated secret remediation (`gitguard fix`):**
   If you accidentally ran `git add .env` or `git add id_rsa` or staged a file with a `SEC-*` secret:
   ```powershell
   # Step 1: Preview safely without changing anything
   gitguard fix --dry-run

   # Step 2: Unstage the secret file(s), add them to .gitignore, and stage .gitignore
   gitguard fix
   ```

3. **Suppress an intentional false positive (`# gitguard:ignore`):**
   * **Specific rule on the same line:**
     ```python
     cursor.execute("SELECT * FROM items WHERE id = " + str(safe_id))  # gitguard:ignore[CWE-89]
     ```
   * **Specific rule on the line directly above (2-line scope):**
     ```python
     # gitguard:ignore[SEC-ENTROPY-001]
     TEST_SIGNATURE = "k9#vL2$pQ8*mZ1@wX5!bN7"
     ```
   * **Multiple rules at once:**
     ```python
     # gitguard:ignore[CWE-798, SEC-ENTROPY-001]
     ```
   * **Wildcard (suppress any rule on that line):**
     ```python
     # gitguard:ignore
     ```
   * **JS / Go / C-style comment syntax also supported:**
     ```javascript
     // gitguard:ignore[SEC-ENTROPY-001]
     ```

---

### Level 3: Advanced (JSON/SARIF Reporting, CI/CD & Offline CVE DB)

1. **Export machine-readable JSON for custom scripts:**
   ```powershell
   gitguard scan --format json
   gitguard scan --format json --output findings.json
   ```

2. **Export OASIS SARIF v2.1.0 for GitHub Code Scanning / GitLab Security:**
   ```powershell
   gitguard scan --format sarif --output gitguard-results.sarif --fail-on HIGH
   ```

3. **Inspect or extend the local offline CVE SQLite database (`~/.gitguard/cve.db`):**
   GitGuard automatically initializes `$HOME\.gitguard\cve.db` on its first dependency scan. You can query or add custom internal CVEs into the `cves` table (`id, ecosystem, package, vulnerable_range, cvss_score, summary, fixed_version`) with Python's built-in `sqlite3`—no internet required.

4. **CI/CD Integration (`.github/workflows/gitguard.yml`):**
   Upload the generated `gitguard-results.sarif` via `github/codeql-action/upload-sarif@v3` so security findings appear directly on Pull Requests under GitHub's **Security -> Code scanning** tab.

---

## 7. How to Test GitGuard (Automated Tests & Performance Benchmark)

Run these commands directly from `x:\gitguard` to prove correctness and speed to your mentor:

### 1. Run the Complete Automated Test Suite (36 Tests)
> Note: Use `python -m unittest` (the standard library runner used by all test files; `pytest` is not needed).

```powershell
cd x:\gitguard
python -m unittest discover -s tests -v
```
**What this proves:**
* `test_phase1.py` (5 tests): Unified diff hunk parsing, binary/deleted file handling, atomic hook install & non-destructive chaining.
* `test_phase2.py` (13 tests): AWS/GitHub/Private key detection, Shannon entropy math, UUID whitelisting, CWE-89/78/798 AST checks, offline SQLite CVE lookup, Dockerfile/K8s checks, and parallel orchestrator.
* `test_phase3.py` (4 tests): Rich terminal card rendering, SARIF v2.1.0 schema structure, and clean Exit 0 gatekeeper.
* `test_phase4.py` (9 tests): Test-path & mock suppression, inline `# gitguard:ignore[...]` (same-line & preceding-line), sensitive filename detection, `.gitignore` patching, and `gitguard fix`.
* `test_synthetic_suite.py` (5 tests):
  * 15/15 seeded secrets (10 known patterns + 5 high-entropy tokens) = **100% detection**
  * 3/3 vulnerable AST patterns (CWE-89, CWE-78, CWE-798)
  * 2/2 outdated PyPI packages (`requests==2.28.0`, `urllib3==1.26.5`)
  * 5/5 IaC issues (4 Dockerfile + 1 K8s `privileged: true`)
  * Clean codebase = **0 false positives**

### 2. Run the 5,000-Line Performance Benchmark
```powershell
python tests\benchmark_scan.py
```
**What this proves:**
* Simulates a massive **5,000+ modified-line commit** across Python code, Dockerfile, and `requirements.txt`.
* Measures unified diff parsing + 4-vector parallel scanning separately and checks against the **< 500 ms SLA** (typically finishes in **~35–70 ms**).

---

## 8. Live Mentor Demo Playbook (Step-by-Step With Dummy Vulnerable & Clean Code)

> **Pro Tip:** Run your live demo in a **fresh temporary folder** (e.g., `X:\gitguard-demo`) rather than inside `x:\gitguard`, so you can freely create dummy vulnerable files, stage them, block commits, run `gitguard fix`, and commit clean code without polluting your main project folder!

### Step 0: Create a Fresh Demo Repository
```powershell
mkdir X:\gitguard-demo
cd X:\gitguard-demo
git init
git config user.name "Demo Developer"
git config user.email "demo@example.com"
```

### Step 1: Show One-Click Setup (`gitguard init`)
```powershell
gitguard version
gitguard init
```
**Point out to your mentor:**
* `.git\hooks\pre-commit` was created atomically.
* `.gitguard.yaml` was generated automatically.

---

### Step 2: Create Dummy Vulnerable Files Covering ALL 4 Vectors + Auto-Fix
Create these 5 small dummy files in `X:\gitguard-demo`:

1. **`app.py`** (Covers **Vector 1 Secrets/Entropy** + **Vector 2 SAST AST** + **Differential Noise Control**):
   ```python
   import os

   # Vector 1: Known Secret Pattern + High-Entropy Password + Whitelisted UUID
   AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
   DB_PASS = "s#9!Kx@7$mPq&2*vLz0(aB5?c"
   REQUEST_UUID = "550e8400-e29b-41d4-a716-446655440000"  # Whitelisted UUID (ignored!)

   # Vector 2: SAST (CWE-89 SQLi, CWE-78 CMDi, CWE-798 Hardcoded Cred)
   def get_user(cursor, user_id):
       cursor.execute("SELECT * FROM users WHERE id = " + user_id)

   def ping_host(host):
       os.system("ping -c 1 " + host)

   def connect():
       api_token = "live_prod_secret_token_98765"
   ```

2. **`requirements.txt`** (Covers **Vector 3 Offline Dependency SCA**):
   ```text
   requests==2.28.0
   urllib3==1.26.5
   ```

3. **`Dockerfile`** (Covers **Vector 4 Container Security**):
   ```dockerfile
   FROM python:latest
   EXPOSE 22
   ENV DB_SECRET_KEY=super_plaintext_secret_123
   ```

4. **`k8s-pod.yaml`** (Covers **Vector 4 Kubernetes Security**):
   ```yaml
   apiVersion: v1
   kind: Pod
   metadata:
     name: insecure-pod
   spec:
     containers:
       - name: web
         image: nginx:1.25
         securityContext:
           privileged: true
   ```

5. **`.env`** (Covers **`gitguard fix` Secret Containment**):
   ```env
   STRIPE_LIVE_KEY=sk_live_1234567890abcdefghijklmn
   ```

---

### Step 3: Stage Everything and Trigger the Pre-Commit Gate!
```powershell
git add .
git commit -m "feat: add backend service and infra"
```
**What happens live on screen:**
1. Git automatically invokes `.git/hooks/pre-commit` -> `gitguard scan --diff-only`.
2. GitGuard prints **Rich Tactical Diagnostic Cards** sorted by severity (`CRITICAL` first, then `HIGH`, then `MEDIUM`) for:
   * `SEC-AWS-001`, `SEC-STRIPE-001`, `SEC-ENTROPY-001`
   * `CWE-89`, `CWE-78`, `CWE-798`
   * `CVE-2023-45803`, `CVE-2023-32681`
   * `IAC-DOCKER-001`, `IAC-DOCKER-002`, `IAC-DOCKER-003`, `IAC-DOCKER-004`, `IAC-K8S-001`
   * *Notice:* `REQUEST_UUID` is **not** flagged because UUID whitelisting works!
3. At the bottom, it prints **`✖ [COMMIT BLOCKED]`** and Git aborts the commit (`exit code 1`)!

---

### Step 4: Demo Automated Remediation (`gitguard fix`)
Tell your mentor: *"Notice `.env` was staged by mistake—instead of fixing Git index manually, watch `gitguard fix`:"*
```powershell
# Preview first (safe, makes no changes)
gitguard fix --dry-run

# Apply safe remediation
gitguard fix

# Verify .env was unstaged and .gitignore was created + staged!
git status
```
**Point out to your mentor:**
* `.env` was safely unstaged from Git's index without deleting the developer's local `.env` file!
* `.gitignore` was automatically updated with `.env` and staged so it never gets committed again.

---

### Step 5: Demo Noise Reduction (`# gitguard:ignore` & Test Scope Suppression)
Show your mentor how developers avoid false-positive frustration:
1. Create `tests\test_sample.py`:
   ```python
   # Inside tests/, high-entropy mock secrets & CWE-798 are automatically suppressed!
   DUMMY_TOKEN = "xP7$qW9!kL2@mR5&vN8*tB4^y"
   ```
   Stage it (`git add tests\test_sample.py`) and run `gitguard scan` — notice `test_sample.py` triggers **0 alerts**.
2. Show an inline suppression in `app.py` (only if demonstrating an intentional bypass):
   ```python
   # gitguard:ignore[CWE-89]
   cursor.execute("SELECT * FROM users WHERE id = " + user_id)
   ```

---

### Step 6: Fix the Code & Show a Clean Commit Passing (Exit Code 0)
Replace the vulnerable code with secure versions:

1. **`app.py`** (parameterized SQL, list-based `subprocess.run`, `os.getenv`):
   ```python
   import os
   import subprocess

   REQUEST_UUID = "550e8400-e29b-41d4-a716-446655440000"

   def get_user(cursor, user_id):
       cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))

   def ping_host(host):
       subprocess.run(["ping", "-c", "1", host], check=True)

   def connect():
       api_token = os.getenv("API_TOKEN")
   ```
2. **`requirements.txt`**:
   ```text
   requests==2.32.0
   urllib3==2.1.0
   ```
3. **`Dockerfile`**:
   ```dockerfile
   FROM python:3.11-slim
   USER 10001:10001
   EXPOSE 8000
   ```
4. **`k8s-pod.yaml`**:
   ```yaml
   apiVersion: v1
   kind: Pod
   metadata:
     name: secure-pod
   spec:
     containers:
       - name: web
         image: nginx:1.25
         securityContext:
           privileged: false
   ```

Now stage and commit:
```powershell
git add app.py requirements.txt Dockerfile k8s-pod.yaml
git commit -m "feat: secure backend service and infra"
```
**Result:**
`✔ GitGuard Gatekeeper: 0 vulnerabilities found (0.04s)` — **Commit succeeds!**

---

### Step 7: Demo CI/CD SARIF & JSON Export (Optional 30-Second Finale)
Before fixing `app.py` (or by re-staging one vulnerable line temporarily), run:
```powershell
gitguard scan --format sarif --output results.sarif
```
Open `results.sarif` briefly to show the OASIS SARIF v2.1.0 JSON structure (`$schema`, `version: "2.1.0"`, `runs[0].tool.driver.rules`, `runs[0].results`), explaining how GitHub Actions uploads this directly into the repository's **Security** tab.

*(Cleanup after presentation: delete `X:\gitguard-demo` whenever you're done.)*

---

## 9. Final Presentation Structure (8–10 Minute Script)

1. **Slide / Minute 1 — The Problem:** Why leaked secrets and late CI failures hurt engineering teams (Git DAG permanence, costly history rewrites, wasted CI wait time).
2. **Slide / Minute 2 — Solution Overview:** Introduce **GitGuard**, a local-first, 4-vector pre-commit & CI/CD security gatekeeper running in milliseconds.
3. **Slide / Minute 3 — System Architecture:** Walk through `Flow.md` (Hook $\rightarrow$ In-Memory Unified Diff Parser $\rightarrow$ `ThreadPoolExecutor` 4-Vector Engine $\rightarrow$ Contextual Filter $\rightarrow$ Exit Code Gate / SARIF).
4. **Slide / Minute 4–5 — The 4 Security Vectors:** Briefly explain Secrets/Shannon Entropy, Python AST SAST with differential line intersection, Offline SQLite OSV CVE scanning, and Docker/K8s IaC auditing.
5. **Slide / Minute 6–8 — Live Demo:** Run Steps 1–7 from Section 8 in `X:\gitguard-demo` (blocking a multi-vector bad commit $\rightarrow$ `gitguard fix` $\rightarrow$ passing a clean commit).
6. **Slide / Minute 9 — Verification & Performance:** Show `python -m unittest discover -s tests -v` (36/36 tests passing) and `python tests\benchmark_scan.py` (5,000 lines in ~35–70 ms vs 500 ms SLA).
7. **Slide / Minute 10 — Q&A & Future Roadmap:** Invite mentor questions.

---

## 10. Mentor Q&A Preparation (Questions She Will Likely Ask & How to Answer)

### Q1: "Why run security scanning locally in a pre-commit hook when GitHub Actions / CI already exists?"
**Answer:**
Because CI runs *after* `git commit` and `git push`—meaning leaked secrets are already permanently recorded in Git history and potentially exposed on remote servers. GitGuard shifts security all the way left to the developer's workstation, stopping bad commits in ~50 ms before history is polluted. Plus, GitGuard supports **both** local hooks and CI/CD SARIF export, giving defense-in-depth.

### Q2: "Wait—I see `Cargo.toml` and `.rs` files in `src/`, plus Python files in `src/gitguard/`. Which language is this project built in?"
**Answer:**
Great catch! As documented in `decisions.md`, the project started with an early Rust prototype (`src/*.rs`) to validate the hook/diff concept, and then made an intentional **architectural pivot to Python 3.11+**. Python gave us native `ast` module parsing, standard-library `sqlite3`, `rich` terminal UI cards, and much faster rule iteration—while still achieving **~35–70 ms** on 5,000 modified lines (over 7x faster than our 500 ms SLA). All active production code, tests, and the built `.whl` package live in `src/gitguard/` and `tests/`.

### Q3: "How do you prevent developers from getting flooded with hundreds of warnings from old legacy code?"
**Answer:**
Two mechanisms:
1. **Staged-Diff-Only Ingestion:** We parse `git diff --cached --unified=0` in memory so only newly added/modified lines are scanned.
2. **Differential Line Intersection in AST SAST:** Python's `ast` parses the whole file so syntax context is 100% accurate, *but* `SecurityASTVisitor` checks `if lineno in self.staged_lines` before emitting any finding. Pre-existing vulnerabilities in untouched lines are never blamed on the current commit.

### Q4: "Regex secret scanners have tons of false positives on random IDs like UUIDs or SHA hashes. How did you handle that?"
**Answer:**
Our Secrets engine (`secrets.py`) uses a two-layer approach:
1. High-confidence regex signatures for known token formats (`AKIA...`, `ghp_...`, `sk_live_...`, `sk-...`, PEM private keys).
2. **Shannon Entropy** ($H \ge 4.6$, length $\ge 20$) for unknown unstructured secrets, **paired with explicit whitelisting** for standard UUIDs (`UUID_RE`), 32–64 char hex hashes (`HEX_HASH_RE` like MD5/SHA-256), and repetitive strings (`len(set(token)) <= 4`). Additionally, `filter.py` auto-demotes entropy/credential alerts in test directories (`tests/`, `test_*.py`) and mock identifiers, and supports `# gitguard:ignore[RULE-ID]`.

### Q5: "How does dependency scanning work if the developer is offline or on a restricted corporate network?"
**Answer:**
Vector 3 (`dependencies.py`) is 100% air-gapped. It initializes and queries a local indexed SQLite database (`~/.gitguard/cve.db`) modeled on the Google OSV schema. Queries run via B-tree index (`idx_cves_pkg`) in single-digit milliseconds with zero network calls.

### Q6: "What if a project already uses Husky or has an existing `.git/hooks/pre-commit` script? Does `gitguard init` break it?"
**Answer:**
No. `gitguard init` writes atomically using a PID-tagged temporary file (`.tmp.<pid>`) and renames it. If a `pre-commit` hook already exists, it **non-destructively appends** the GitGuard gate check instead of overwriting, and it also detects `.husky/pre-commit` to nest into Husky setups. (Overwriting only happens if the user explicitly passes `--force`.)

### Q7: "What if a developer bypasses the local hook using `git commit --no-verify`?"
**Answer:**
In Git, local hooks are always client-side guardrails (developers *can* pass `--no-verify` in emergencies). That is exactly why GitGuard includes **CI/CD gatekeeper integration** (`.github/workflows/gitguard.yml`) and **OASIS SARIF v2.1.0 output**—if someone bypasses the local hook and pushes, the remote CI pipeline catches it and uploads the SARIF findings to GitHub Code Scanning before code can merge into `main`.

### Q8: "What happens if someone uses `subprocess.run(['ls', filename])` vs `os.system('ls ' + filename)`? How does your AST detector avoid flagging safe subprocess calls?"
**Answer:**
In `sast.py`, `visit_Call` checks two things on `os.system`/`os.popen` and `subprocess.run/Popen/call/check_output`: whether the first argument is a dynamic string (`BinOp` with `+`/`%`, f-string `JoinedStr`, or `.format()`), OR whether `shell=True` is passed. Safe list-based calls like `subprocess.run(["ls", "-la", filename], check=True)` pass cleanly with zero findings.

### Q9: "Why did you use `ThreadPoolExecutor` instead of `multiprocessing` in Python?"
**Answer:**
On Windows especially, `multiprocessing` uses `spawn`, which incurs heavy process-startup overhead (hundreds of milliseconds) that would blow our <500 ms pre-commit budget. `ThreadPoolExecutor` (capped at `min(len(staged_files), 8)`) avoids spawn overhead while concurrently executing C-level regex scanning, SQLite lookups, and YAML/AST parsing across multiple staged files.

### Q10: "What are the current limitations of v0.1.0, and what would you build next?"
**Answer (Shows strong engineering maturity!):**
1. **`--all` full-repo scan mode:** Currently `cli.py` focuses on `--diff-only` (the fast pre-commit path); `--all` is currently a placeholder returning empty findings and would be completed next for full baseline audits.
2. **Dynamic `.gitguard.yaml` rule loading:** `gitguard init` generates the `.gitguard.yaml` schema, while v0.1.0 enforces core thresholds in code + CLI flags (`--fail-on`); wiring a YAML config loader into `orchestrator.py` would enable per-repo custom regexes and thresholds without editing Python code.
3. **Multi-language AST SAST:** Right now `sast.py` parses Python (`.py`) using stdlib `ast`; integrating `tree-sitter` bindings would extend AST SAST to JavaScript, TypeScript, and Go.

---

## 11. Critical Things to Keep in Mind (Gotchas & Pre-Presentation Checklist)

Read these carefully so **nothing surprises you live in front of your mentor**:

1. **Use `python -m unittest`, NOT `pytest`:**
   `pytest` is not installed in the current Python 3.14 environment (`python -m unittest discover -s tests -v` runs all **36 tests** cleanly in ~0.7s).
2. **Demo `--diff-only` (staged changes), NOT `--all`:**
   As noted in `src/gitguard/cli.py`, `gitguard scan` defaults to `--diff-only` (which runs the full 4-vector scanner on staged files). The `--all` flag is currently a placeholder. **Always run `git add <file>` before running `gitguard scan` or `git commit`.**
3. **Use `--format sarif --output <file>` for SARIF demos:**
   Look at `cli.py`: the exact flags are `--format sarif --output results.sarif` (and `--fail-on HIGH`). *(Note: `.github/workflows/gitguard.yml` currently references `--ci --sarif`, whereas `README.md` and `cli.py` use `--format sarif --output`; rely on `cli.py`'s actual flags during your live terminal demo.)*
4. **Demo inside a separate temp folder (`X:\gitguard-demo`), not `x:\gitguard`:**
   `x:\gitguard` currently has no git commits (`No commits yet`), and if you run `gitguard scan` there with nothing staged, it prints `0 staged changes detected`. A dedicated temp repo lets you cleanly show `gitguard init`, blocking commits, `gitguard fix`, and passing commits.
5. **Know why `Cargo.toml` / `src/*.rs` exist:**
   Don't get caught off guard if your mentor browses the repo tree—immediately reference `decisions.md` and explain the Rust prototype $\rightarrow$ Python 3.11+ architectural pivot.
6. **Pre-Presentation 60-Second Checklist:**
   - [ ] Terminal open in `x:\gitguard`
   - [ ] Verify `gitguard version` works (`GitGuard v0.1.0 (Python Edition)`)
   - [ ] Verify `python -m unittest discover -s tests -v` passes all 36 tests
   - [ ] Verify `python tests\benchmark_scan.py` passes SLA (< 500 ms)
   - [ ] Prepare `X:\gitguard-demo` (or practice creating it live in 30 seconds)
   - [ ] Keep `Flow.md` and `decisions.md` open as visual references if she asks architecture questions
