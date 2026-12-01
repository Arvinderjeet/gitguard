//! GitGuard: DevSecOps Pre-Commit & CI/CD Security Linter Core Engine.
//!
//! Ultra-low-latency, zero-dependency native security analysis framework.

pub mod cli;
pub mod engine;
pub mod fix;
pub mod git;
pub mod reporter;

/// GitGuard system version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
