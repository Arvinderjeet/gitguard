# GitGuard: Execution Flow & Pipeline Architecture (Python Edition)

```
<b>
┌────────────────────────────────────────────────────────────────────────┐
│                   GITGUARD PRE-COMMIT EXECUTION LIFECYCLE              │
└────────────────────────────────────────────────────────────────────────┘

[Developer triggers: git commit -m "..."]
                   │
                   ▼
[POSIX .git/hooks/pre-commit executes gitguard CLI]
                   │
                   ├── Load configuration (.gitguard.yaml or built-in defaults)
                   ├── Inspect .git/index via `git diff --cached --unified=0`
                   └── Parse modified diff hunks directly in-memory
                   │
                   ▼
     [Is Staged Diff Empty or Pure Merge without Changes?]
                   │
         ┌─────────┴─────────┐
         ▼                   ▼
      [ YES ]              [ NO ]
         │                   │
      Exit 0                 ▼
 (Allow Commit)    [Hunk Pre-Filter & ThreadPool Dispatcher]
                             │
            ┌────────────────┼────────────────┬────────────────┐
            ▼                ▼                ▼                ▼
     ┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌──────────────┐
     │   Vector 1   │ │   Vector 2   │ │   Vector 3   │ │   Vector 4   │
     │   Secrets    │ │  SAST / CWE  │ │ Offline SCA  │ │  IaC / Infra │
     │  & Entropy   │ │ (Python AST) │ │ (SQLite CVE) │ │ (Docker/K8s) │
     └──────┬───────┘ └──────┬───────┘ └──────┬───────┘ └──────┬───────┘
            │                │                │                │
            └────────────────┼────────────────┴────────────────┘
                             │
                             ▼
               [Context & False-Positive Filter]
                 ├── Suppress test fixtures & mock paths (/tests/, test_*.py)
                 ├── Filter inline ignore annotations (`# gitguard:ignore[...]`)
                 └── Whitelist UUIDs and SHA hashes
                             │
                             ▼
               [Aggregation & Severity Evaluation]
                             │
             ┌───────────────┴───────────────┐
             ▼                               ▼
    [Findings >= FailThreshold?]    [Clean or Sub-Threshold]
             │                               │
             ▼                               ▼
    [Exit Code 1: BLOCK]            [Exit Code 0: PASS]
  Render Tactical Rich Diagnostic   Print Compact Emerald Badge
  Cards + Prescriptive Safe Fixes   "✔ GitGuard Gatekeeper: 0 vulnerabilities"
             │                               │
      Commit Aborted                  Commit Persisted
             │
             ▼
   [Developer runs: gitguard fix]
             ├── Unstage sensitive files (.env, *.pem) from index
             ├── Append sensitive patterns to .gitignore
             └── Stage updated .gitignore via `git add .gitignore`
</b>
```
