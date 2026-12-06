use chrono::Local;
use serde::Serialize;
use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context, Layer};
use tracing_subscriber::prelude::*;

const MAX_LOG_ENTRIES: usize = 2000;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub timestamp: String,
    pub level: String,
    pub target: String,
    pub message: String,
}

#[derive(Default)]
struct LogBuffer {
    entries: VecDeque<LogEntry>,
}

static LOG_BUFFER: OnceLock<Arc<Mutex<LogBuffer>>> = OnceLock::new();

fn buffer() -> &'static Arc<Mutex<LogBuffer>> {
    LOG_BUFFER.get_or_init(|| Arc::new(Mutex::new(LogBuffer::default())))
}

/// 遮蔽日志中的敏感信息（密码、私钥、Token、DPAPI 密文等）
pub fn redact_secrets(input: &str) -> String {
    let mut out = input.to_string();

    // 遮蔽 PEM 私钥块
    if let Some(start) = out.find("-----BEGIN") {
        if let Some(end_rel) = out[start..].find("-----END") {
            let end_line = out[start + end_rel..]
                .find('\n')
                .map(|i| start + end_rel + i)
                .unwrap_or(out.len());
            out.replace_range(start..end_line, "[REDACTED_PRIVATE_KEY]");
        }
    }

    // 遮蔽常见键值对中的敏感值
    for key in [
        "password=",
        "password:",
        "password_dpapi=",
        "passphrase=",
        "passphrase_dpapi=",
        "token=",
        "token:",
        "TunnelSecret",
        "private_key",
    ] {
        if let Some(idx) = out.find(key) {
            let after = idx + key.len();
            let end = out[after..]
                .find(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == '"' || c == '}')
                .map(|rel| after + rel)
                .unwrap_or(out.len());
            if end > after {
                out.replace_range(after..end, "***");
            }
        }
    }

    out
}

struct MessageVisitor {
    message: String,
    fields: Vec<String>,
}

impl MessageVisitor {
    fn new() -> Self {
        Self {
            message: String::new(),
            fields: Vec::new(),
        }
    }

    fn finish(self) -> String {
        let combined = if self.fields.is_empty() {
            self.message
        } else if self.message.is_empty() {
            self.fields.join(" ")
        } else {
            format!("{} {}", self.message, self.fields.join(" "))
        };
        redact_secrets(&combined)
    }
}

impl Visit for MessageVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_string();
        } else {
            self.fields.push(format!("{}={}", field.name(), value));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{:?}", value);
        } else {
            self.fields.push(format!("{}={:?}", field.name(), value));
        }
    }
}

struct MemoryLayer;

impl<S: Subscriber> Layer<S> for MemoryLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let mut visitor = MessageVisitor::new();
        event.record(&mut visitor);

        let entry = LogEntry {
            timestamp: Local::now().format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
            level: event.metadata().level().to_string(),
            target: event.metadata().target().to_string(),
            message: visitor.finish(),
        };

        if let Ok(mut guard) = buffer().lock() {
            if guard.entries.len() >= MAX_LOG_ENTRIES {
                guard.entries.pop_front();
            }
            guard.entries.push_back(entry);
        }
    }
}

pub fn init_logging() {
    let _ = tracing_subscriber::registry()
        .with(MemoryLayer)
        .try_init();
}

pub fn get_logs() -> Vec<LogEntry> {
    buffer()
        .lock()
        .map(|g| g.entries.iter().cloned().collect())
        .unwrap_or_default()
}

pub fn clear_logs() {
    if let Ok(mut g) = buffer().lock() {
        g.entries.clear();
    }
}

pub fn export_logs(path: &Path) -> Result<usize, std::io::Error> {
    let entries = get_logs();
    let count = entries.len();
    let mut content = String::new();
    for e in entries {
        content.push_str(&format!(
            "[{}] [{}] [{}] {}\n",
            e.timestamp, e.level, e.target, e.message
        ));
    }
    std::fs::write(path, content)?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::redact_secrets;

    #[test]
    fn redacts_passwords_and_private_keys() {
        let msg = "auth failed password=SuperSecret123 host=1.2.3.4";
        let clean = redact_secrets(msg);
        assert!(!clean.contains("SuperSecret123"));
        assert!(clean.contains("password=***"));

        let pem = "key: -----BEGIN OPENSSH PRIVATE KEY-----\nabcdef\n-----END OPENSSH PRIVATE KEY-----\ndone";
        let clean_pem = redact_secrets(pem);
        assert!(!clean_pem.contains("abcdef"));
        assert!(clean_pem.contains("[REDACTED_PRIVATE_KEY]"));
    }
}
