//! 4-Vector Security Scanning Engine.
//!
//! Orchestrates parallel evaluation of staged diffs across:
//! 1. Vector 1: Secrets & Entropy
//! 2. Vector 2: Static Analysis (SAST / CWE)
//! 3. Vector 3: Offline Dependency CVEs (SCA)
//! 4. Vector 4: Container & IaC Auditor

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Finding severity classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

/// Normalized security finding emitted by any scan vector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub file: PathBuf,
    pub line: usize,
    pub column: usize,
    pub snippet: String,
    pub explanation: String,
    pub fix_suggestion: Option<String>,
    pub standard_id: Option<String>,
}
