//! CLI module for command parsing, routing, and dispatch.

pub mod init;

use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "gitguard",
    author = "GitGuard Authors",
    version,
    about = "Automated DevSecOps Pre-Commit & CI/CD Security Linter",
    long_about = "Ultra-low-latency, zero-dependency native security linter designed to prevent secrets, SAST weaknesses, vulnerable packages, and IaC flaws from entering Git repositories."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Inspect Git repository and atomically install or configure the pre-commit hook.
    Init {
        /// Force hook replacement if pre-commit already exists.
        #[arg(short, long)]
        force: bool,
    },

    /// Run the 4-vector security scanner against staged diffs or directory trees.
    Scan {
        /// Scan only staged Git diff lines (fast pre-commit mode).
        #[arg(long, default_value_t = true)]
        diff_only: bool,

        /// Output report format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,

        /// Custom path to .gitguard.yaml configuration.
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Path to write scan report artifact.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Automatically apply safe remediations (e.g. unstage secrets, patch .gitignore).
    Fix {
        /// Show changes without modifying workspace or Git index.
        #[arg(long)]
        dry_run: bool,
    },

    /// Print compiled binary version, SIMD capabilities, and grammar status.
    Version,
}

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Debug)]
pub enum OutputFormat {
    Text,
    Json,
    Sarif,
}
