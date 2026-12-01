//! Git staged diff ingestion and unified hunk parser.
//! Extracts modified lines from Git staged changes in-memory.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Represents a parsed hunk header from a unified diff (`@@ -start,len +start,len @@`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffHunk {
    pub old_start: usize,
    pub old_lines: usize,
    pub new_start: usize,
    pub new_lines: usize,
    pub header: String,
}

/// Represents a staged file extracted from the Git index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedFile {
    pub path: PathBuf,
    pub hunks: Vec<DiffHunk>,
    /// Staged added/modified lines: (1-based line number in new file, line content without leading '+')
    pub staged_lines: Vec<(usize, String)>,
    pub is_deleted: bool,
    pub is_binary: bool,
}

/// Ingests staged diffs directly from Git repository index using `git diff --cached`.
pub fn get_staged_diff(repo_root: &Path) -> Result<Vec<StagedFile>, String> {
    let output = Command::new("git")
        .args(["diff", "--cached", "--unified=0", "--no-color", "--no-ext-diff"])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("Failed to execute 'git diff --cached': {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git diff error (exit code {:?}): {}", output.status.code(), stderr));
    }

    let diff_text = String::from_utf8_lossy(&output.stdout);
    Ok(parse_unified_diff(&diff_text))
}

/// Pure in-memory parser for unified diff text.
pub fn parse_unified_diff(diff_text: &str) -> Vec<StagedFile> {
    let mut files: Vec<StagedFile> = Vec::new();
    let mut current_file: Option<StagedFile> = None;
    let mut current_new_line = 0usize;

    for line in diff_text.lines() {
        if line.starts_with("diff --git ") {
            if let Some(f) = current_file.take() {
                files.push(f);
            }

            // diff --git a/path/to/file b/path/to/file
            let parsed_path = parse_diff_git_header(line);
            current_file = Some(StagedFile {
                path: parsed_path,
                hunks: Vec::new(),
                staged_lines: Vec::new(),
                is_deleted: false,
                is_binary: false,
            });
            current_new_line = 0;
            continue;
        }

        if let Some(ref mut file) = current_file {
            if line.starts_with("deleted file mode ") {
                file.is_deleted = true;
                continue;
            }

            if line.starts_with("Binary files ") && line.ends_with(" differ") {
                file.is_binary = true;
                continue;
            }

            if line.starts_with("+++ ") {
                // +++ b/path/to/file or +++ /dev/null
                let target = &line[4..];
                if target == "/dev/null" {
                    file.is_deleted = true;
                } else if target.starts_with("b/") {
                    file.path = PathBuf::from(&target[2..]);
                }
                continue;
            }

            if line.starts_with("--- ") {
                continue;
            }

            if line.starts_with("@@ ") {
                if let Some(hunk) = parse_hunk_header(line) {
                    current_new_line = hunk.new_start;
                    file.hunks.push(hunk);
                }
                continue;
            }

            if line.starts_with('+') && !line.starts_with("+++") {
                let content = line[1..].to_string();
                file.staged_lines.push((current_new_line, content));
                current_new_line += 1;
                continue;
            }

            if line.starts_with(' ') {
                current_new_line += 1;
                continue;
            }
        }
    }

    if let Some(f) = current_file {
        files.push(f);
    }

    files
}

/// Parses the path from `diff --git a/path b/path`.
fn parse_diff_git_header(line: &str) -> PathBuf {
    // Expected format: diff --git a/foo/bar.rs b/foo/bar.rs
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() >= 4 {
        let b_part = parts[3];
        if let Some(stripped) = b_part.strip_prefix("b/") {
            return PathBuf::from(stripped);
        }
        return PathBuf::from(b_part);
    }
    PathBuf::from("unknown")
}

/// Parses hunk header `@@ -old_start[,old_lines] +new_start[,new_lines] @@ [optional text]`
fn parse_hunk_header(line: &str) -> Option<DiffHunk> {
    if !line.starts_with("@@ ") {
        return None;
    }

    let end_idx = line[3..].find(" @@")?;
    let header_content = &line[3..3 + end_idx];
    let parts: Vec<&str> = header_content.split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }

    let parse_range = |s: &str| -> Option<(usize, usize)> {
        let trimmed = s.trim_start_matches(['-', '+']);
        if let Some((start_str, len_str)) = trimmed.split_once(',') {
            let start = start_str.parse::<usize>().ok()?;
            let len = len_str.parse::<usize>().ok()?;
            Some((start, len))
        } else {
            let start = trimmed.parse::<usize>().ok()?;
            Some((start, 1))
        }
    };

    let (old_start, old_lines) = parse_range(parts[0])?;
    let (new_start, new_lines) = parse_range(parts[1])?;

    Some(DiffHunk {
        old_start,
        old_lines,
        new_start,
        new_lines,
        header: line.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_unified_diff_single_file() {
        let raw_diff = r#"diff --git a/src/main.rs b/src/main.rs
index e69de29..49e29a9 100644
--- a/src/main.rs
+++ b/src/main.rs
@@ -10,0 +11,2 @@
+const API_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
+println!("Hello world");
"#;

        let files = parse_unified_diff(raw_diff);
        assert_eq!(files.len(), 1);
        let f = &files[0];
        assert_eq!(f.path, PathBuf::from("src/main.rs"));
        assert!(!f.is_deleted);
        assert!(!f.is_binary);
        assert_eq!(f.hunks.len(), 1);
        assert_eq!(f.hunks[0].new_start, 11);
        assert_eq!(f.hunks[0].new_lines, 2);
        assert_eq!(f.staged_lines.len(), 2);
        assert_eq!(f.staged_lines[0], (11, "const API_KEY: &str = \"AKIAIOSFODNN7EXAMPLE\";".into()));
        assert_eq!(f.staged_lines[1], (12, "println!(\"Hello world\");".into()));
    }

    #[test]
    fn test_parse_unified_diff_multiple_files_with_binary_and_deletion() {
        let raw_diff = r#"diff --git a/old_script.py b/old_script.py
deleted file mode 100644
--- a/old_script.py
+++ /dev/null
@@ -1,3 +0,0 @@
-import os
-print("old")
diff --git a/logo.png b/logo.png
Binary files a/logo.png and b/logo.png differ
diff --git a/auth.py b/auth.py
new file mode 100644
--- /dev/null
+++ b/auth.py
@@ -0,0 +1,2 @@
+def login():
+    pass
"#;

        let files = parse_unified_diff(raw_diff);
        assert_eq!(files.len(), 3);

        assert!(files[0].is_deleted);
        assert_eq!(files[0].path, PathBuf::from("old_script.py"));

        assert!(files[1].is_binary);
        assert_eq!(files[1].path, PathBuf::from("logo.png"));

        assert!(!files[2].is_deleted);
        assert_eq!(files[2].path, PathBuf::from("auth.py"));
        assert_eq!(files[2].staged_lines.len(), 2);
        assert_eq!(files[2].staged_lines[0], (1, "def login():".into()));
        assert_eq!(files[2].staged_lines[1], (2, "    pass".into()));
    }

    #[test]
    fn test_parse_hunk_header_formats() {
        let hunk1 = parse_hunk_header("@@ -1,5 +1,10 @@ fn main()").unwrap();
        assert_eq!(hunk1.old_start, 1);
        assert_eq!(hunk1.old_lines, 5);
        assert_eq!(hunk1.new_start, 1);
        assert_eq!(hunk1.new_lines, 10);

        let hunk2 = parse_hunk_header("@@ -42 +42,3 @@").unwrap();
        assert_eq!(hunk2.old_start, 42);
        assert_eq!(hunk2.old_lines, 1);
        assert_eq!(hunk2.new_start, 42);
        assert_eq!(hunk2.new_lines, 3);
    }
}
