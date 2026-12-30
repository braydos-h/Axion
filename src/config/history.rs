//! Typed configuration for opt-in traffic history persistence.

use serde::{Deserialize, Serialize};

use super::ValidationIssue;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HistoryConfig {
    pub enabled: bool,
    /// Relative SQLite file name stored inside the service state directory.
    pub path: String,
    pub max_age_days: u64,
    pub max_bytes_mb: u64,
    pub channel_capacity: usize,
    pub batch_size: usize,
    /// Retain observed SNI/DNS hostnames explicitly. Disabled by default so
    /// sensitive hostnames are never persisted unless the operator opts in.
    pub retain_hostnames: bool,
}

impl Default for HistoryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: "traffic-history.sqlite3".to_string(),
            max_age_days: 30,
            max_bytes_mb: 256,
            channel_capacity: 8_192,
            batch_size: 128,
            retain_hostnames: false,
        }
    }
}

impl HistoryConfig {
    pub fn validate_into(&self, issues: &mut Vec<ValidationIssue>) {
        let push = |issues: &mut Vec<ValidationIssue>, field: &str, message: String| {
            issues.push(ValidationIssue {
                field: field.to_string(),
                message,
            });
        };
        let path = self.path.trim();
        if path.is_empty()
            || path.len() > 128
            || path.contains('/')
            || path.contains('\\')
            || path.contains("..")
            || !path
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            push(
                issues,
                "history.path",
                "must be a simple SQLite file name inside the service state directory".to_string(),
            );
        }
        if !(1..=3650).contains(&self.max_age_days) {
            push(
                issues,
                "history.max_age_days",
                "must be in [1, 3650]".to_string(),
            );
        }
        if !(1..=1_048_576).contains(&self.max_bytes_mb) {
            push(
                issues,
                "history.max_bytes_mb",
                "must be in [1, 1048576]".to_string(),
            );
        }
        if !(64..=1_000_000).contains(&self.channel_capacity) {
            push(
                issues,
                "history.channel_capacity",
                "must be in [64, 1000000]".to_string(),
            );
        }
        if !(1..=4096).contains(&self.batch_size) {
            push(
                issues,
                "history.batch_size",
                "must be in [1, 4096]".to_string(),
            );
        }
    }
}
