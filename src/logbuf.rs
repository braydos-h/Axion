//! Bounded in-process log ring used by the management API's log viewer.
//! Secrets passed as explicit fields are redacted before storage.

use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use serde::Serialize;
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

#[derive(Debug, Clone, Serialize)]
pub struct LogEntry {
    pub ts_ms: u64,
    pub level: String,
    pub target: String,
    pub message: String,
    pub fields: Vec<String>,
}

pub struct LogBuffer {
    entries: Mutex<VecDeque<LogEntry>>,
    capacity: usize,
}

impl LogBuffer {
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.clamp(32, 16_384);
        Self {
            entries: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity,
        }
    }

    pub fn push(&self, entry: LogEntry) {
        let mut entries = self.entries.lock();
        if entries.len() >= self.capacity {
            entries.pop_front();
        }
        entries.push_back(entry);
    }

    pub fn recent(&self, limit: usize, min_level: Option<&str>) -> Vec<LogEntry> {
        let min_rank = min_level.map(level_rank);
        let entries = self.entries.lock();
        entries
            .iter()
            .rev()
            .filter(|entry| {
                min_rank
                    .map(|min| level_rank(&entry.level) <= min)
                    .unwrap_or(true)
            })
            .take(limit.clamp(1, 5_000))
            .cloned()
            .collect()
    }

    pub fn len(&self) -> usize {
        self.entries.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn level_rank(level: &str) -> u8 {
    match level.to_ascii_uppercase().as_str() {
        "ERROR" => 1,
        "WARN" => 2,
        "INFO" => 3,
        "DEBUG" => 4,
        "TRACE" => 5,
        _ => 6,
    }
}

pub struct LogLayer {
    buffer: std::sync::Arc<LogBuffer>,
}

impl LogLayer {
    pub fn new(buffer: std::sync::Arc<LogBuffer>) -> Self {
        Self { buffer }
    }
}

impl<S> Layer<S> for LogLayer
where
    S: Subscriber,
{
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let metadata = event.metadata();
        let mut visitor = FieldVisitor::default();
        event.record(&mut visitor);
        let message = if visitor.message.is_empty() {
            visitor.fields.join(" ")
        } else {
            redact(&visitor.message)
        };
        self.buffer.push(LogEntry {
            ts_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            level: metadata.level().to_string(),
            target: metadata.target().to_string(),
            message,
            fields: visitor.fields,
        });
    }
}

#[derive(Default)]
struct FieldVisitor {
    message: String,
    fields: Vec<String>,
}

impl Visit for FieldVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.record(field, &format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.record(field, value);
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.record(field, &value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.record(field, &value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.record(field, &value.to_string());
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.record(field, &value.to_string());
    }
}

impl FieldVisitor {
    fn record(&mut self, field: &Field, value: &str) {
        let name = field.name();
        if name == "message" {
            self.message = value.to_string();
            return;
        }
        let sensitive = ["token", "password", "secret", "authorization", "cookie"]
            .iter()
            .any(|needle| name.to_ascii_lowercase().contains(needle));
        if sensitive {
            self.fields.push(format!("{name}=[redacted]"));
        } else {
            self.fields.push(format!("{name}={}", redact(value)));
        }
    }
}

/// Best-effort redaction for bearer tokens and credential-like key/value text.
fn redact(text: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut skip_next = 0usize;
    for word in text.split_whitespace() {
        if skip_next > 0 {
            skip_next -= 1;
            continue;
        }
        let lower = word.to_ascii_lowercase();
        let trimmed = lower.trim_matches(|ch: char| !ch.is_ascii_alphanumeric());
        let sensitive_word = matches!(
            trimmed,
            "bearer"
                | "token"
                | "password"
                | "secret"
                | "authorization"
                | "proxy-authorization"
                | "cookie"
                | "set-cookie"
                | "x-axion-token"
                | "api_token"
                | "api-token"
        );
        let contains_credential = lower.contains("token=")
            || lower.contains("token:")
            || lower.contains("password=")
            || lower.contains("password:")
            || lower.contains("secret=")
            || lower.contains("secret:")
            || lower.contains("authorization=")
            || lower.contains("authorization:")
            || lower.contains("x-axion-token:")
            || lower.contains("x-axion-token=");
        if sensitive_word {
            out.push("[redacted]".to_string());
            skip_next = if trimmed == "bearer"
                || trimmed == "token"
                || trimmed == "password"
                || trimmed == "secret"
                || trimmed == "x-axion-token"
                || trimmed == "api_token"
                || trimmed == "api-token"
            {
                1
            } else if lower.ends_with(':')
                || trimmed == "authorization"
                || trimmed == "proxy-authorization"
                || trimmed == "cookie"
                || trimmed == "set-cookie"
            {
                // Authorization: Basic ... / Bearer ... has two credential parts.
                2
            } else {
                1
            };
        } else if contains_credential {
            out.push("[redacted]".to_string());
            if lower.ends_with(':') || lower.ends_with('=') {
                skip_next = if lower.contains("authorization") {
                    2
                } else {
                    1
                };
            }
        } else {
            out.push(word.to_string());
        }
    }
    out.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_is_bounded_and_redacts_fields() {
        let buffer = std::sync::Arc::new(LogBuffer::new(32));
        let mut visitor = FieldVisitor::default();
        // Exercise the redaction helper directly (no global subscriber in tests).
        assert_eq!(redact("Bearer abc123"), "[redacted]");
        assert_eq!(redact("token abc123"), "[redacted]");
        assert_eq!(redact("password hunter2"), "[redacted]");
        assert_eq!(redact("Authorization: Basic dXNlcjpwYXNz"), "[redacted]");
        assert_eq!(redact("x-axion-token=abc123"), "[redacted]");
        assert_eq!(redact("normal log line"), "normal log line");
        let _ = &mut visitor;
        for i in 0..100u64 {
            buffer.push(LogEntry {
                ts_ms: i,
                level: "INFO".into(),
                target: "test".into(),
                message: "hello".into(),
                fields: vec![],
            });
        }
        assert_eq!(buffer.len(), 32);
        assert_eq!(buffer.recent(5, None)[0].ts_ms, 99);
        assert_eq!(buffer.recent(10, Some("ERROR")).len(), 0);
    }
}
