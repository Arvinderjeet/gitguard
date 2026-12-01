# GitGuard: Phased Sub-Instructions & Execution Protocol (Python Edition)

This framework outlines the phased build of **GitGuard** in Python (3.11+).
Do not proceed to the subsequent phase until the current phase passes its **Terminal Verification Gate**.

---

```
┌────────────────────────────────────────────────────────────────────────┐
│                        PHASED EXECUTION PIPELINE                       │
└────────────────────────────────────────────────────────────────────────┘

  [Phase 0: Baseline & Docs] ──► Verify: pyproject.toml, package imports cleanly
              │
              ▼
  [Phase 1: CLI & Git Hook]  ──► Verify: Hook injected, diff parsed in-memory
              │
              ▼
  [Phase 2: 4-Vector Engine] ──► Verify: Secrets, CWE, CVE, and IaC flagged
              │
              ▼
  [Phase 3: UI & CI Gates]   ──► Verify: Rich cards render & SARIF valid JSON
              │
              ▼
  [Phase 4: Auto-Fix Engine] ──► Verify: `gitguard fix` patches .gitignore
              │
              ▼
  [Phase 5: Perf & Tests]    ──► Verify: pytest test suite passes 100%
```

---

## Phase 0: Baseline Architecture & Project Initialization
* Establish Python package layout (`pyproject.toml`, `requirements.txt`, `src/gitguard/`).
* Initialize living documentation suite: `agent_context.md`, `decisions.md`, `Flow.md`, `agent.md`.
* Verify package installation in editable mode (`pip install -e .`) and baseline imports.

## Phase 1: Core CLI Foundation & Git Hook Lifecycle
* Implement `click` CLI layer (`init`, `scan`, `fix`, `version`).
* Implement atomic `.git/hooks/pre-commit` hook injector with Husky nesting support.
* Implement default `.gitguard.yaml` configuration generator.
* Implement in-memory unified diff parser (`StagedFile`, `DiffHunk`) querying `git diff --cached --unified=0`.
* Unit tests verifying diff extraction and hook injection.

## Phase 2: The 4-Vector Scanning Engine
* Vector 1: Secrets & Shannon Entropy Engine (`gitguard/engine/secrets.py`)
* Vector 2: Static Analysis AST CWE Engine (`gitguard/engine/sast.py`)
* Vector 3: Offline SCA & Dependency CVE Matcher (`gitguard/engine/dependencies.py` via SQLite)
* Vector 4: Container & IaC Auditor (`gitguard/engine/iac.py` for Dockerfile & K8s)
* Parallel Orchestrator (`gitguard/engine/orchestrator.py` via `concurrent.futures`)

## Phase 3: Terminal Diagnostics, Commit Exit Gates & SARIF CI/CD
* Industrial Tactical Monolith diagnostic cards using `rich`.
* Gatekeeper exit code handling (Exit 0 vs Exit 1).
* OASIS SARIF v2.1.0 JSON exporter.

## Phase 4: Automated Remediation Engine (`--fix`) & Noise Reduction
* `gitguard fix` subcommand: un-stage sensitive files, patch `.gitignore`, bump vulnerable dependencies.
* Inline ignore directive parser (`# gitguard:ignore[rule]`).
* False positive AST test-scope filters.

## Phase 5: Performance Optimization, Synthetic Suite & Packaging
* Synthetic test suite (`pytest`) asserting 100% detection rate.
* Lazy-loading optimization for minimal cold-start overhead.
* Packaging into wheel / standalone executable.
