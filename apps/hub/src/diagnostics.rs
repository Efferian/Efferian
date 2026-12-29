//! Bounded, non-blocking stderr diagnostics for `efferian-hub serve`.
//!
//! Tokio worker threads never lock `stderr`: events are formatted into a
//! bounded line and enqueued with `try_send` to a dedicated writer thread,
//! dropping excess lines when the queue is full.

use std::fmt::{self, Write as _};
use std::io::Write as _;
use std::sync::{
    OnceLock,
    mpsc::{self, SyncSender},
};

use tracing::{
    Event, Level, Metadata, Subscriber,
    field::{Field, Visit},
    level_filters::LevelFilter,
    span::{Attributes, Id, Record},
};

const MAX_QUEUED_LINES: usize = 64;
const MAX_LOG_LINE_BYTES: usize = 512;

static INSTALLED: OnceLock<()> = OnceLock::new();

pub(crate) fn install() {
    INSTALLED.get_or_init(|| {
        let max_level = parse_level_filter(std::env::var("RUST_LOG").ok().as_deref());
        let (tx, rx) = mpsc::sync_channel::<String>(MAX_QUEUED_LINES);
        let spawned = std::thread::Builder::new()
            .name("efferian-hub-log".into())
            .spawn(move || {
                let mut stderr = std::io::stderr();
                while let Ok(line) = rx.recv() {
                    let _ = writeln!(stderr, "{line}");
                }
            });
        if spawned.is_ok() {
            let _ = tracing::subscriber::set_global_default(HubLogSubscriber { max_level, tx });
        }
    });
}

fn parse_level_filter(raw: Option<&str>) -> LevelFilter {
    let Some(raw) = raw else {
        return LevelFilter::WARN;
    };
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return LevelFilter::WARN;
    }
    let mut best = None;
    for part in lower.split(',') {
        let part = part.trim();
        let value = match part.split_once('=') {
            Some((target, level))
                if target.is_empty()
                    || target == "efferian_hub"
                    || target.starts_with("efferian_hub::") =>
            {
                level.trim()
            }
            Some(_) => continue,
            None => part,
        };
        let parsed = match value {
            "off" => Some(LevelFilter::OFF),
            "error" => Some(LevelFilter::ERROR),
            "warn" => Some(LevelFilter::WARN),
            "info" => Some(LevelFilter::INFO),
            "debug" => Some(LevelFilter::DEBUG),
            "trace" => Some(LevelFilter::TRACE),
            _ => None,
        };
        if let Some(level) = parsed {
            best = Some(match best {
                Some(prev) if prev > level => prev,
                _ => level,
            });
        }
    }
    best.unwrap_or(LevelFilter::WARN)
}

struct HubLogSubscriber {
    max_level: LevelFilter,
    tx: SyncSender<String>,
}

impl HubLogSubscriber {
    #[cfg(test)]
    fn new(max_level: LevelFilter, tx: SyncSender<String>) -> Self {
        Self { max_level, tx }
    }
}

impl Subscriber for HubLogSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        self.max_level
            .into_level()
            .is_some_and(|max| *metadata.level() <= max)
            && metadata.target().starts_with("efferian_hub")
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(self.max_level)
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        if !self.enabled(event.metadata()) {
            return;
        }
        let mut visitor = LineVisitor {
            fields: String::new(),
            message: None,
            truncated: false,
        };
        event.record(&mut visitor);
        let mut line = String::with_capacity(128);
        let level = match *event.metadata().level() {
            Level::ERROR => "ERROR",
            Level::WARN => "WARN",
            Level::INFO => "INFO",
            Level::DEBUG => "DEBUG",
            Level::TRACE => "TRACE",
        };
        push_bounded_sanitized(&mut line, level);
        push_bounded_sanitized(&mut line, " ");
        push_bounded_sanitized(&mut line, event.metadata().target());
        push_bounded_sanitized(&mut line, ":");
        if let Some(message) = visitor.message {
            push_bounded_sanitized(&mut line, " ");
            push_bounded_sanitized(&mut line, &message);
        }
        if !visitor.fields.is_empty() {
            push_bounded_sanitized(&mut line, &visitor.fields);
        }
        let _ = self.tx.try_send(line);
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

struct LineVisitor {
    fields: String,
    message: Option<String>,
    truncated: bool,
}

impl LineVisitor {
    fn append_field(&mut self, name: &str, value: &str) {
        if name == "message" {
            let mut msg = String::new();
            push_bounded_sanitized(&mut msg, value);
            self.message = Some(msg);
            return;
        }
        if self.truncated {
            return;
        }
        let before = self.fields.len();
        push_bounded_sanitized(&mut self.fields, " ");
        push_bounded_sanitized(&mut self.fields, name);
        push_bounded_sanitized(&mut self.fields, "=");
        push_bounded_sanitized(&mut self.fields, value);
        if self.fields.len() >= MAX_LOG_LINE_BYTES || self.fields.len() == before {
            self.truncated = true;
        }
    }
}

impl Visit for LineVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let mut raw = String::new();
        let _ = write!(raw, "{value:?}");
        self.append_field(field.name(), &raw);
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.append_field(field.name(), value);
    }
}

fn push_bounded_sanitized(out: &mut String, text: &str) {
    for ch in text.chars() {
        let safe = if ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}') {
            ' '
        } else {
            ch
        };
        if out.len() + safe.len_utf8() > MAX_LOG_LINE_BYTES {
            break;
        }
        out.push(safe);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscriber_formats_warn_fields_and_drops_without_blocking_when_full() {
        let (tx, rx) = mpsc::sync_channel(2);
        let subscriber = HubLogSubscriber::new(LevelFilter::WARN, tx);
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!("ignored below warn");
            tracing::warn!(
                node_id = "node-1",
                execution_id = "exec-1",
                "Node receipt for unowned or missing execution"
            );
            tracing::warn!(detail = "line\nbreak", "second");
            tracing::warn!("dropped when channel full");
        });
        let first = rx.try_recv().ok();
        let second = rx.try_recv().ok();
        let third = rx.try_recv().ok();
        assert!(
            first
                .as_deref()
                .is_some_and(|line| line.contains("WARN efferian_hub::diagnostics")
                    && line.contains("Node receipt for unowned or missing execution")
                    && line.contains("node_id=node-1")
                    && line.contains("execution_id=exec-1")),
            "unexpected first line: {first:?}"
        );
        assert!(
            second
                .as_deref()
                .is_some_and(|line| line.contains("second") && !line.contains('\n')),
            "unexpected second line: {second:?}"
        );
        assert!(third.is_none());
    }

    #[test]
    fn rust_log_parser_honors_default_and_target_filters() {
        assert_eq!(parse_level_filter(None), LevelFilter::WARN);
        assert_eq!(parse_level_filter(Some("debug")), LevelFilter::DEBUG);
        assert_eq!(
            parse_level_filter(Some("hyper=trace,efferian_hub=debug")),
            LevelFilter::DEBUG
        );
        assert_eq!(parse_level_filter(Some("hyper=trace")), LevelFilter::WARN);
        assert_eq!(parse_level_filter(Some("off")), LevelFilter::OFF);
    }
}
