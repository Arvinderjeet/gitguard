//! Git ingestion subsystem.
//! Handles Git repository inspection, pre-commit hook paths, and staged diff parsing.

pub mod diff;

pub use diff::{get_staged_diff, parse_unified_diff, DiffHunk, StagedFile};
