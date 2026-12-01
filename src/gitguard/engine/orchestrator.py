"""Parallel Orchestrator for the 4-Vector Scanning Engine."""

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Optional

from gitguard.engine.dependencies import scan_dependencies
from gitguard.engine.filter import filter_findings
from gitguard.engine.iac import scan_iac
from gitguard.engine.models import Finding
from gitguard.engine.sast import scan_sast
from gitguard.engine.secrets import scan_secrets
from gitguard.git.diff import StagedFile


def scan_file_vectors(staged_file: StagedFile) -> List[Finding]:
    """Runs all 4 security vectors against a single StagedFile."""
    findings: List[Finding] = []
    # Vector 1: Secrets & Entropy
    findings.extend(scan_secrets(staged_file))
    # Vector 2: AST SAST CWE
    findings.extend(scan_sast(staged_file))
    # Vector 3: Dependencies / SCA
    findings.extend(scan_dependencies(staged_file))
    # Vector 4: Container & IaC
    findings.extend(scan_iac(staged_file))
    return findings


def scan_staged_files(staged_files: List[StagedFile], max_workers: Optional[int] = None) -> List[Finding]:
    """Orchestrates parallel scanning across all staged files and returns sorted findings."""
    all_findings: List[Finding] = []

    if not staged_files:
        return all_findings

    workers = max_workers or min(len(staged_files), 8)
    if workers <= 1:
        for f in staged_files:
            all_findings.extend(scan_file_vectors(f))
    else:
        with ThreadPoolExecutor(max_workers=workers) as executor:
            future_to_file = {executor.submit(scan_file_vectors, f): f for f in staged_files}
            for future in as_completed(future_to_file):
                try:
                    results = future.result()
                    all_findings.extend(results)
                except Exception as exc:
                    file_obj = future_to_file[future]
                    print(f"Warning: Error scanning {file_obj.path}: {exc}")

    # Deduplicate findings by (id, file, line)
    seen = set()
    unique_findings: List[Finding] = []
    for finding in all_findings:
        key = (finding.id, str(finding.file), finding.line)
        if key not in seen:
            seen.add(key)
            unique_findings.append(finding)

    # Apply inline suppression directives & contextual false-positive filters
    filtered_findings = filter_findings(unique_findings, staged_files)

    # Sort findings by Severity descending (CRITICAL -> HIGH -> MEDIUM -> LOW)
    filtered_findings.sort(key=lambda x: x.severity.rank(), reverse=True)
    return filtered_findings
