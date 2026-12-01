"""Vector 3: Offline Software Composition Analysis (SCA / Dependency CVE Engine)."""

import json
from pathlib import Path
import re
import sqlite3
from typing import Dict, List, Optional, Tuple

from gitguard.engine.models import Finding, Severity
from gitguard.git.diff import StagedFile

DB_PATH = Path.home() / ".gitguard" / "cve.db"

# Seed CVEs for offline matching (Google OSV schema subset)
SEED_CVES = [
    (
        "CVE-2023-32681",
        "pypi",
        "requests",
        "<2.31.0",
        6.1,
        "Requests Unintended Leak of Proxy-Authorization Header",
        "2.31.0",
    ),
    (
        "CVE-2023-45803",
        "pypi",
        "urllib3",
        "<2.0.7",
        7.5,
        "urllib3 HTTP Request Smuggling Vulnerability",
        "2.0.7",
    ),
    (
        "CVE-2021-23337",
        "npm",
        "lodash",
        "<4.17.21",
        7.2,
        "Command Injection in lodash template",
        "4.17.21",
    ),
    (
        "CVE-2022-25883",
        "npm",
        "semver",
        "<7.5.2",
        7.5,
        "Regular Expression Denial of Service (ReDoS) in semver",
        "7.5.2",
    ),
    (
        "CVE-2020-36317",
        "crates.io",
        "smallvec",
        "<1.6.1",
        7.8,
        "Use-after-free vulnerability in smallvec",
        "1.6.1",
    ),
]


def init_cve_database(db_path: Optional[Path] = None) -> sqlite3.Connection:
    """Initializes or connects to the local offline SQLite CVE database."""
    target_path = db_path or DB_PATH
    target_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target_path))
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS cves (
            id TEXT PRIMARY KEY,
            ecosystem TEXT NOT NULL,
            package TEXT NOT NULL,
            vulnerable_range TEXT NOT NULL,
            cvss_score REAL NOT NULL,
            summary TEXT NOT NULL,
            fixed_version TEXT NOT NULL
        )
    """
    )
    cursor.execute(
        "CREATE INDEX IF NOT EXISTS idx_cves_pkg ON cves(ecosystem, package)"
    )

    # Seed initial vulnerability records if empty
    cursor.execute("SELECT COUNT(*) FROM cves")
    if cursor.fetchone()[0] == 0:
        cursor.executemany(
            """
            INSERT OR IGNORE INTO cves (id, ecosystem, package, vulnerable_range, cvss_score, summary, fixed_version)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
            SEED_CVES,
        )
        conn.commit()

    return conn


def parse_semver(v_str: str) -> Tuple[int, int, int]:
    """Extracts major, minor, patch integers from version string."""
    clean = re.sub(r"[^0-9.]", "", v_str)
    parts = clean.split(".")
    nums = []
    for p in parts[:3]:
        try:
            nums.append(int(p))
        except ValueError:
            nums.append(0)
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def is_version_vulnerable(installed_version: str, vulnerable_range: str) -> bool:
    """Evaluates if installed version satisfies '<fixed_version' condition."""
    if vulnerable_range.startswith("<"):
        fixed_v = vulnerable_range[1:]
        return parse_semver(installed_version) < parse_semver(fixed_v)
    return False


def parse_requirements_txt(staged_lines: List[Tuple[int, str]]) -> List[Tuple[int, str, str]]:
    """Extracts (line_no, package_name, version) from staged requirements.txt lines."""
    results = []
    req_re = re.compile(r"^([a-zA-Z0-9_\-\.]+)\s*==\s*([0-9a-zA-Z\.\-]+)")
    for line_no, content in staged_lines:
        line = content.strip()
        if not line or line.startswith("#"):
            continue
        m = req_re.match(line)
        if m:
            pkg_name = m.group(1).lower()
            version = m.group(2)
            results.append((line_no, pkg_name, version))
    return results


def parse_package_lock_json(staged_file: StagedFile) -> List[Tuple[int, str, str]]:
    """Extracts package dependencies from package-lock.json."""
    results = []
    # Try reading the file on disk if it exists
    if staged_file.path.exists():
        try:
            data = json.loads(staged_file.path.read_text(encoding="utf-8"))
            packages = data.get("packages", {})
            for pkg_key, meta in packages.items():
                if not pkg_key:
                    continue
                pkg_name = pkg_key.replace("node_modules/", "").lower()
                ver = meta.get("version", "")
                if ver:
                    results.append((1, pkg_name, ver))
        except Exception:
            pass
    return results


def scan_dependencies(staged_file: StagedFile, db_conn: Optional[sqlite3.Connection] = None) -> List[Finding]:
    """Scans staged dependency manifest files against offline SQLite CVE database."""
    if staged_file.is_binary or staged_file.is_deleted:
        return []

    file_name = staged_file.path.name.lower()
    ecosystem = None
    packages: List[Tuple[int, str, str]] = []

    if file_name in ("requirements.txt", "requirements-dev.txt"):
        ecosystem = "pypi"
        packages = parse_requirements_txt(staged_file.staged_lines)
    elif file_name == "package-lock.json":
        ecosystem = "npm"
        packages = parse_package_lock_json(staged_file)

    if not ecosystem or not packages:
        return []

    conn = db_conn or init_cve_database()
    cursor = conn.cursor()
    findings: List[Finding] = []

    for line_no, pkg_name, installed_ver in packages:
        cursor.execute(
            "SELECT id, vulnerable_range, cvss_score, summary, fixed_version FROM cves WHERE ecosystem = ? AND package = ?",
            (ecosystem, pkg_name),
        )
        rows = cursor.fetchall()
        for cve_id, vuln_range, cvss, summary, fixed_ver in rows:
            if is_version_vulnerable(installed_ver, vuln_range):
                severity = Severity.HIGH if cvss >= 7.0 else Severity.MEDIUM
                if cvss >= 9.0:
                    severity = Severity.CRITICAL

                findings.append(
                    Finding(
                        id=cve_id,
                        title=f"{cve_id}: Known Vulnerability in {pkg_name} ({installed_ver})",
                        severity=severity,
                        file=staged_file.path,
                        line=line_no,
                        column=1,
                        snippet=f"{pkg_name}=={installed_ver}",
                        explanation=f"{summary} (CVSS {cvss:.1f}). Vulnerable in range {vuln_range}.",
                        fix_suggestion=f"Upgrade {pkg_name} to safe version >= {fixed_ver}.",
                        standard_id=cve_id,
                    )
                )

    return findings
