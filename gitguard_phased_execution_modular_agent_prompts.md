# GitGuard: Phased Sub-Instructions & Execution Protocol

This framework decomposes the monolithic **GitGuard** build into isolated, incremental phases. Instead of instructing an AI coding agent (e.g., Cursor, Windsurf, Cline, or Claude Code) to build the entire system at once, feed each sub-prompt sequentially. 

Do not proceed to the subsequent phase until the current phase passes its **Terminal Verification Gate**.

---

## The Phased Execution Loop Protocol

Every sub-prompt enforces the **Stop-and-Verify Gatekeeper Rule**:
1. **Single-Phase Scope:** The agent is strictly forbidden from writing code for upcoming phases.
2. **Artifact Maintenance:** At the end of every sub-step, the agent must update:
   * `agent_context.md`: Current milestone, phase status, blockers.
   * `decisions.md`: Architectural decisions and rationales.
   * `Flow.md`: Execution sequence and data flow diagrams.
   * `agent.md`: Completed tasks and next micro-actions.
3. **Mandatory Stop Condition:** The agent must halt after completing the phase, output the exact manual terminal commands for you to run, and wait for your explicit confirmation: `"PROCEED TO NEXT PHASE"`.

---

```
┌────────────────────────────────────────────────────────────────────────┐
│                        PHASED EXECUTION PIPELINE                       │
└────────────────────────────────────────────────────────────────────────┘

  [Phase 0: Baseline & Docs] ──► Verify: Docs created & Cargo builds
              │
              ▼
  [Phase 1: CLI & Git Hook]  ──► Verify: Hook injected, diff parsed in <50ms
              │
              ▼
  [Phase 2: 4-Vector Engine] ──► Verify: Secrets, CWE, CVE, and IaC flagged
              │
              ▼
  [Phase 3: UI & CI Gates]   ──► Verify: Terminal cards render & SARIF valid
              │
              ▼
  [Phase 4: Auto-Fix Engine] ──► Verify: `gitguard fix` patches .gitignore
              │
              ▼
  [Phase 5: Perf & Hardening]──► Verify: <500ms budget verified via Criterion
```

---

## Phase 0: Baseline Architecture & Project Initialization

### Sub-Prompt 0 (Copy & Paste to Agent)

```markdown
You are the Lead Systems Architect initializing GitGuard. 

YOUR GOAL: Initialize the Rust workspace, configure essential dependencies in `Cargo.toml`, and generate the four required living documentation files. Do not implement scanner logic yet.

EXECUTION INSTRUCTIONS:
1. Initialize a modern Rust (2021 edition) project targeting Rust 1.78+.
2. Configure `Cargo.toml` with the production dependencies:
   - `clap` v4 (with derive features for CLI parsing)
   - `gix` (Gitoxide for native Git index diffing)
   - `rayon` (data-parallel execution)
   - `regex-automata` & `aho-corasick` (DFA regex matching)
   - `tree-sitter` (AST grammar queries)
   - `redb` (embedded B-Tree key-value database)
   - `crossterm` & `colored` (terminal formatting)
   - `serde` & `serde_json` (serialization & SARIF generation)
3. Create the four mandatory markdown tracking files in the project root:
   - `agent_context.md`: Project summary, current phase (Phase 0), active milestones.
   - `decisions.md`: Initial entry: choice of Rust over Go (zero GC pauses, sub-millisecond cold start).
   - `Flow.md`: High-level data flow diagram from Git hook trigger to SARIF output.
   - `agent.md`: Checklist of Phase 0 tasks marked [x] and Phase 1 tasks queued.
4. Establish the base directory structure:
   - `src/cli/`
   - `src/git/`
   - `src/engine/`
   - `src/reporter/`
   - `src/fix/`
5. Verify `cargo check` compiles cleanly with zero warnings.

STOP CONDITION:
Update all tracking markdown files, output the terminal command to verify compilation (`cargo check`), and wait for user approval before moving forward.
```

### Verification Gate 0
```bash
cargo check
ls -la agent_context.md decisions.md Flow.md agent.md
```

---

## Phase 1: Core CLI Foundation & Git Hook Lifecycle

### Sub-Prompt 1 (Copy & Paste to Agent)

```markdown
You are continuing development on GitGuard. Phase 0 is complete.

YOUR GOAL: Implement Phase 1: the `clap` CLI layer, the `.git/hooks/pre-commit` hook injector, and the sub-50ms staged diff ingestion subsystem.

EXECUTION INSTRUCTIONS:
1. In `src/cli/`, implement command routing for:
   - `gitguard init`: Inspects `.git/` directory and atomically installs an executable pre-commit hook pointing to `gitguard scan --diff-only`. Generates default `.gitguard.yaml` if not present.
   - `gitguard scan`: Base scanning command supporting `--diff-only`, `--format=[text|json|sarif]`, and `--config`.
   - `gitguard version`: Prints compiled binary version and SIMD feature detection.
2. In `src/git/`, implement staged diff extraction:
   - Connect directly to the repository index using `gix` or high-efficiency `git diff --cached` extraction.
   - Parse unified diff hunks (`@@ -start,len +start,len @@`) into in-memory structures:
     `StagedFile { path: PathBuf, hunks: Vec<DiffHunk>, staged_lines: Vec<(usize, String)> }`.
   - Ensure diff ingestion skips untracked and unstaged files.
   - Add unit tests verifying extraction of newly added and modified lines.
3. Validate that running `gitguard init` in a test Git repo correctly populates `.git/hooks/pre-commit` with executable permissions (`0755` on Unix).

RESTRICTION:
Do not write the 4-vector scanner rules or AST queries yet. Stub the scanning execution to return 0 findings.

STOP CONDITION:
Update `agent_context.md`, `decisions.md`, `Flow.md`, and `agent.md`. Provide exact CLI commands to test `gitguard init` inside a clean Git repository and verify diff ingestion. Wait for user confirmation.
```

### Verification Gate 1
```bash
cargo test
cargo run -- init
git status
cat .git/hooks/pre-commit
```

---

## Phase 2: The 4-Vector Scanning Engine

### Sub-Prompt 2 (Copy & Paste to Agent)

```markdown
You are continuing development on GitGuard. Phase 1 is complete.

YOUR GOAL: Build the core 4-Vector Scanning Engine capable of evaluating staged diff hunks in parallel using Rayon.

EXECUTION INSTRUCTIONS:
1. **Vector 1: Secrets & Entropy (`src/engine/secrets.rs`)**
   - Implement Aho-Corasick DFA regex matches for AWS keys (`AKIA[0-9A-Z]{16}`), GitHub tokens (`gh[pousr]_[A-Za-z0-9_]{36,255}`), Stripe keys (`sk_live_[0-9a-zA-Z]{24}`), and Slack webhooks.
   - Implement mathematical Shannon Entropy:
     $$H(X) = -\sum_{i=1}^{K} p_i \log_2(p_i)$$
   - Flag strings where length $\ge 20$ and $H(X) \ge 4.6$ (excluding UUIDs and standard SHA hashes).
2. **Vector 2: Static Analysis / CWE Engine (`src/engine/sast.rs`)**
   - Integrate `tree-sitter` queries for Python and JavaScript.
   - Implement rules for:
     * CWE-89 (SQL Injection): Raw dynamic string concatenation passed to `.execute()`.
     * CWE-78 (Command Injection): User input feeding into `os.system` or `child_process.exec`.
     * CWE-798 (Hardcoded Credentials): String assignments to variables matching `password|secret|api_key`.
3. **Vector 3: Offline SCA / CVE Engine (`src/engine/dependencies.rs`)**
   - Implement lockfile parsers for `package-lock.json`, `requirements.txt`, and `Cargo.lock`.
   - Create an embedded read-only `redb` lookup engine querying local mock CVE records matching vulnerable versions.
4. **Vector 4: Container & IaC Auditor (`src/engine/iac.rs`)**
   - Implement a Dockerfile tokenizer checking for: missing `USER` directive (runs as root), unpinned `:latest` tags, and exposed ports `22`, `3389`, or `2375`.
5. **Parallel Orchestration (`src/engine/mod.rs`):**
   - Use `rayon::join` or parallel iterators to dispatch the 4 vectors concurrently across available CPU threads.
   - Return a unified vector of `Finding { id, title, severity, file, line, snippet, fix_suggestion }`.

STOP CONDITION:
Update `agent_context.md`, `decisions.md`, `Flow.md`, and `agent.md`. Provide unit test instructions testing each of the 4 vectors with synthetic vulnerable diffs. Wait for user confirmation.
```

### Verification Gate 2
```bash
cargo test engine::secrets
cargo test engine::sast
cargo test engine::dependencies
cargo test engine::iac
```

---

## Phase 3: Terminal Diagnostics, Exit Gates & SARIF CI/CD

### Sub-Prompt 3 (Copy & Paste to Agent)

```markdown
You are continuing development on GitGuard. Phase 2 is complete.

YOUR GOAL: Implement Phase 3: tactical ANSI terminal diagnostic cards, Git commit exit gatekeeping (Exit 0 vs Exit 1), and standardized SARIF v2.1.0 output.

EXECUTION INSTRUCTIONS:
1. **Terminal UI Formatter (`src/reporter/terminal.rs`):**
   - Build the Industrial Tactical card renderer using `crossterm` and ANSI 256 colors.
   - Card specification:
     * Header badge with severity level: `[CRITICAL]`, `[HIGH]`, `[MEDIUM]`.
     * Standard ID & Taxonomy: CWE code, OWASP category, or CVE identifier.
     * File coordinates: `file:line:col`.
     * Staged code snippet with exact offending syntax highlighted in bold red.
     * Prescriptive remediation advice and recommended safe fix.
   - Clean state output: If 0 findings exist, print a compact badge: `✔ GitGuard: 0 vulnerabilities found (0.12s)`.
2. **Gatekeeper Exit Logic (`src/cli/scan.rs`):**
   - If any finding meets or exceeds the configured failure threshold (default: `HIGH` or `CRITICAL`):
     * Print diagnostic cards to `stderr`.
     * Terminate the process with **Exit Code 1**, preventing Git from completing the commit.
   - If findings are below the threshold or empty:
     * Terminate with **Exit Code 0**, allowing Git to write the commit.
3. **SARIF v2.1.0 Exporter (`src/reporter/sarif.rs`):**
   - Generate schema-compliant SARIF JSON containing tool metadata, driver rules, results, physical location mappings, and help markdown.
   - Ensure output is valid for GitHub Code Scanning and GitLab Security Hub.

STOP CONDITION:
Update `agent_context.md`, `decisions.md`, `Flow.md`, and `agent.md`. Provide a manual test case showing a simulated commit blocked with Exit Code 1, and output generated SARIF JSON. Wait for user confirmation.
```

### Verification Gate 3
```bash
# Verify non-zero exit on critical finding
cargo run -- scan --diff-only
echo "Exit status: $?"

# Verify SARIF generation
cargo run -- scan --format=sarif --output=test-results.sarif
cat test-results.sarif | jq .
```

---

## Phase 4: Automated Remediation Engine (`--fix`) & Noise Reduction

### Sub-Prompt 4 (Copy & Paste to Agent)

```markdown
You are continuing development on GitGuard. Phase 3 is complete.

YOUR GOAL: Implement Phase 4: the automated safe remediation engine (`gitguard fix`), inline suppression directives, and false-positive reduction filters.

EXECUTION INSTRUCTIONS:
1. **Remediation Subcommand (`src/fix/mod.rs`):**
   - Implement `gitguard fix`:
     * **Secret Containment:** When sensitive staged files (`.env`, `*.pem`, `id_rsa`) are flagged, automatically execute `git reset HEAD <file>` to un-stage them, append them to `.gitignore`, and stage the updated `.gitignore`.
     * **Safe Dependency Upgrade:** When an outdated lockfile pin matches a vulnerable CVE, invoke the native package manager command (e.g., `npm install <pkg>@<safe_version>`) to bump to the minimum secure version.
2. **Inline Suppression Engine (`src/engine/filter.rs`):**
   - Support inline developer bypass comments:
     * `// gitguard:ignore <rule-id>` or `# gitguard:ignore <rule-id>`
   - If present on the offending line or preceding line, suppress the alert.
3. **AST Context & False-Positive Filter:**
   - Automatically suppress or down-rank entropy warnings if:
     * File path resides in `/tests/`, `/fixtures/`, `/test/`, or ends in `_test.go`, `.spec.ts`.
     * Identifier name includes `mock`, `dummy`, `sample`, or `test`.
     * String value conforms to standard UUID format (`8-4-4-4-12`).

STOP CONDITION:
Update `agent_context.md`, `decisions.md`, `Flow.md`, and `agent.md`. Provide test scripts verifying that running `gitguard fix` safely un-stages a dummy `.env` file and updates `.gitignore`. Wait for user confirmation.
```

### Verification Gate 4
```bash
# Create dummy sensitive file, stage it, and test auto-fix
touch .env && echo "AWS_SECRET_KEY=AKIAIOSFODNN7EXAMPLEKEY" > .env
git add .env
cargo run -- fix
git status
cat .gitignore
```

---

## Phase 5: Performance Benchmarking, Hardening & Packaging

### Sub-Prompt 5 (Copy & Paste to Agent)

```markdown
You are in the final phase of building GitGuard. Phase 4 is complete.

YOUR GOAL: Implement Phase 5: micro-benchmarking using Criterion, building a synthetic vulnerability test matrix, and establishing release artifact builds.

EXECUTION INSTRUCTIONS:
1. **Performance Profiling (`benches/scan_benchmark.rs`):**
   - Set up `criterion` benchmarks measuring:
     * Staged diff parsing latency on a synthetic 5,000-line diff (Target: $< 50\text{ ms}$).
     * 4-Vector scanning execution across 8 Rayon worker threads (Target: $< 350\text{ ms}$).
     * Cold-start end-to-end binary execution (Target: $< 500\text{ ms}$).
2. **Synthetic Vulnerability Test Matrix (`tests/synthetic_suite.rs`):**
   - Write integration tests containing:
     * 10 known cloud secret patterns + 5 high-entropy random strings.
     * 3 vulnerable AST code snippets (SQLi in Python, Command Injection in Node.js).
     * 1 outdated lockfile with known CVE.
     * 1 root-privileged Dockerfile.
   - Assert $100\%$ detection rate across all seeded issues, and $0$ false-positive exit codes on clean codebases.
3. **Distribution & Cross-Compilation (`.github/workflows/release.yml`):**
   - Create a GitHub Actions workflow matrix to compile standalone, stripped release binaries for:
     * `x86_64-unknown-linux-gnu`
     * `aarch64-unknown-linux-gnu`
     * `x86_64-apple-darwin`
     * `aarch64-apple-darwin`
     * `x86_64-pc-windows-msvc`
4. **Final Delivery Polish:**
   - Finalize `agent_context.md`, `decisions.md`, `Flow.md`, and `agent.md` to indicate 100% completion of the v1.0.0 milestone.

STOP CONDITION:
Run all benchmarks and tests, output summary metrics, and present the final completion report.
```

### Verification Gate 5
```bash
cargo test --test synthetic_suite
cargo bench
cargo build --release
strip target/release/gitguard
ls -lh target/release/gitguard
```