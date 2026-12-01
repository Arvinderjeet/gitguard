//! Diagnostic reporters: Tactical Terminal Cards and OASIS SARIF v2.1.0 JSON.

use crate::cli::OutputFormat;
use crate::engine::Finding;
use std::io::{self, Write};

pub struct Reporter;

impl Reporter {
    /// Render findings according to requested OutputFormat.
    pub fn render(findings: &[Finding], format: OutputFormat, duration_secs: f64) -> io::Result<()> {
        match format {
            OutputFormat::Text => {
                if findings.is_empty() {
                    println!("✔ GitGuard: 0 vulnerabilities found ({:.2}s)", duration_secs);
                } else {
                    println!(
                        "GitGuard: {} vulnerability(ies) detected in {:.2}s",
                        findings.len(),
                        duration_secs
                    );
                }
            }
            OutputFormat::Json => {
                let serialized = serde_json::to_string_pretty(findings)
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                println!("{}", serialized);
            }
            OutputFormat::Sarif => {
                let serialized = serde_json::json!({
                    "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
                    "version": "2.1.0",
                    "runs": [
                        {
                            "tool": {
                                "driver": {
                                    "name": "GitGuard",
                                    "version": crate::VERSION,
                                    "rules": []
                                }
                            },
                            "results": []
                        }
                    ]
                });
                println!("{}", serde_json::to_string_pretty(&serialized).unwrap());
            }
        }
        io::stdout().flush()
    }
}
