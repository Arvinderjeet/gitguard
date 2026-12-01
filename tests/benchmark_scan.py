"""Benchmark Suite for GitGuard v1.0.0.

Simulates a large git commit with 5,000+ modified lines across Python files,
Dockerfiles, Kubernetes manifests, and requirements lockfiles to benchmark
unified diff parsing and 4-vector parallel scanning against the <500ms SLA.
"""

from pathlib import Path
import sys
import tempfile
import time

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from gitguard.engine.orchestrator import scan_staged_files
from gitguard.git.diff import StagedFile, parse_unified_diff


def generate_synthetic_unified_diff(line_count: int = 5000) -> str:
    """Generates a realistic Git unified diff with the specified line count."""
    diff_chunks = []

    # File 1: Python service logic (3,500 lines)
    py_lines_count = int(line_count * 0.70)
    diff_chunks.append("diff --git a/src/service/api.py b/src/service/api.py")
    diff_chunks.append("new file mode 100644")
    diff_chunks.append("--- /dev/null")
    diff_chunks.append(f"+++ b/src/service/api.py")
    diff_chunks.append(f"@@ -0,0 +1,{py_lines_count} @@")

    for i in range(1, py_lines_count + 1):
        if i % 100 == 0:
            diff_chunks.append(f"+    # gitguard:ignore[CWE-89] Internal sanitized query")
            diff_chunks.append(f'+    cursor.execute("SELECT * FROM items WHERE id = " + str(clean_id))')
        elif i % 250 == 0:
            diff_chunks.append(f'+    logger.info("Processing transaction sequence {i}")')
        else:
            diff_chunks.append(f'+    val_{i} = compute_checksum({i}) * 42')

    # File 2: Dockerfile (500 lines)
    docker_lines_count = int(line_count * 0.10)
    diff_chunks.append("diff --git a/Dockerfile b/Dockerfile")
    diff_chunks.append("--- a/Dockerfile")
    diff_chunks.append("+++ b/Dockerfile")
    diff_chunks.append(f"@@ -1,5 +1,{docker_lines_count} @@")
    diff_chunks.append("+FROM python:3.11-slim")
    diff_chunks.append("+USER appuser")
    for i in range(3, docker_lines_count + 1):
        diff_chunks.append(f"+RUN echo 'layer {i}' > /dev/null")

    # File 3: Requirements.txt (1,000 lines)
    req_lines_count = line_count - py_lines_count - docker_lines_count
    diff_chunks.append("diff --git a/requirements.txt b/requirements.txt")
    diff_chunks.append("--- a/requirements.txt")
    diff_chunks.append("+++ b/requirements.txt")
    diff_chunks.append(f"@@ -1,5 +1,{req_lines_count} @@")
    for i in range(1, req_lines_count + 1):
        diff_chunks.append(f"+package-lib-{i}==1.0.{i % 10}")

    return "\n".join(diff_chunks) + "\n"


def run_benchmark():
    target_lines = 5000
    print(f"\n========================================================")
    print(f"  GITGUARD PERFORMANCE BENCHMARK (N={target_lines} modified lines)")
    print(f"========================================================\n")

    # 1. Generate Synthetic Diff
    raw_diff = generate_synthetic_unified_diff(target_lines)

    # 2. Benchmark Diff Parsing
    t0 = time.perf_counter()
    staged_files = parse_unified_diff(raw_diff)
    t1 = time.perf_counter()
    diff_ingestion_ms = (t1 - t0) * 1000

    total_staged_lines = sum(len(f.staged_lines) for f in staged_files)
    print(f"[1] Unified Diff Ingestion:")
    print(f"    - Files Parsed:       {len(staged_files)}")
    print(f"    - Lines Processed:    {total_staged_lines}")
    print(f"    - Ingestion Latency:  {diff_ingestion_ms:.2f} ms (Budget: < 50.00 ms)")

    # 3. Benchmark 4-Vector Parallel Scanning
    t2 = time.perf_counter()
    findings = scan_staged_files(staged_files)
    t3 = time.perf_counter()
    scan_ms = (t3 - t2) * 1000

    print(f"\n[2] 4-Vector Multi-Threaded Scanning:")
    print(f"    - Findings Detected:  {len(findings)}")
    print(f"    - Scanning Latency:   {scan_ms:.2f} ms (Budget: < 350.00 ms)")

    # 4. Total Pipeline Latency
    total_ms = diff_ingestion_ms + scan_ms
    print(f"\n[3] Total Execution Latency: {total_ms:.2f} ms (SLA Budget: < 500.00 ms)")

    print("-" * 56)
    if total_ms < 500.0:
        print(f"✔ SLA PASS: Completed 5,000 lines in {total_ms:.2f} ms (Margin: {500.0 - total_ms:.2f} ms faster than SLA)")
    else:
        print(f"✖ SLA FAIL: Exceeded 500ms budget!")
        raise RuntimeError(f"Benchmark failed SLA: {total_ms:.2f} ms >= 500 ms")


if __name__ == "__main__":
    run_benchmark()
