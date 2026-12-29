//! Bounded, non-blocking stderr diagnostics for `efferian-hub serve`.
//!
//! Tokio worker threads never lock `stderr`: events and lifecycle notices are
//! formatted into a bounded line and enqueued with `try_send` to a dedicated
//! writer thread, dropping excess lines when the queue is full.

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
const ALLOWED_FIELDS: &[&str] = &["node_id", "execution_id", "error", "timeout"];

static INSTALLED: OnceLock<()> = OnceLock::new();
static LOG_TX: OnceLock<SyncSender<String>> = OnceLock::new();

pub(crate) fn install() {
    INSTALLED.get_or_init(|| {
        let filter = TargetFilter::parse(std::env::var("RUST_LOG").ok().as_deref());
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
            let _ = LOG_TX.set(tx.clone());
            let _ = tracing::subscriber::set_global_default(HubLogSubscriber { filter, tx });
        }
    });
}

/// Emit a lifecycle notice on stderr without blocking the caller or respecting
/// `RUST_LOG` filtering (used for startup address announcement and shutdown
/// warnings). Falls back to direct stderr only when `install()` was not called.
pub(crate) fn emit_raw(message: &str) {
    let mut line = String::with_capacity(message.len().min(MAX_LOG_LINE_BYTES));
    push_bounded_sanitized(&mut line, message);
    if let Some(tx) = LOG_TX.get() {
        let _ = tx.try_send(line);
    } else {
        eprintln!("{line}");
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TargetFilter {
    default: Option<LevelFilter>,
    directives: Vec<(String, LevelFilter)>,
    max_level: LevelFilter,
}

impl TargetFilter {
    fn parse(raw: Option<&str>) -> Self {
        let mut default = None;
        let mut directives: Vec<(String, LevelFilter)> = Vec::new();
        if let Some(raw) = raw {
            let lower = raw.trim().to_ascii_lowercase();
            for part in lower.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                let (target, value) = match part.split_once('=') {
                    Some((target, level)) => (Some(target.trim()), level.trim()),
                    None => (None, part),
                };
                let Some(level) = parse_level(value) else {
                    continue;
                };
                match target {
                    None | Some("") => default = Some(level),
                    Some(target) if is_hub_target(target) => {
                        if let Some((_, existing)) = directives
                            .iter_mut()
                            .find(|(existing_target, _)| existing_target == target)
                        {
                            *existing = level;
                        } else {
                            directives.push((target.to_owned(), level));
                        }
                    }
                    Some(_) => {}
                }
            }
        }
        let hub_root = directives
            .iter()
            .find(|(target, _)| target == "efferian_hub")
            .map(|(_, level)| *level);
        let fallback = hub_root.or(default).unwrap_or(LevelFilter::WARN);
        let max_level = directives
            .iter()
            .fold(fallback, |acc, (_, level)| acc.max(*level));
        Self {
            default,
            directives,
            max_level,
        }
    }

    fn level_for(&self, target: &str) -> LevelFilter {
        if !is_hub_target(target) {
            return LevelFilter::OFF;
        }
        let mut matched: Option<(usize, LevelFilter)> = None;
        for (dir_target, level) in &self.directives {
            if target_matches(target, dir_target)
                && matched.is_none_or(|(best_len, _)| dir_target.len() >= best_len)
            {
                matched = Some((dir_target.len(), *level));
            }
        }
        matched
            .map(|(_, level)| level)
            .or(self.default)
            .unwrap_or(LevelFilter::WARN)
    }

    fn enabled(&self, target: &str, level: Level) -> bool {
        self.level_for(target)
            .into_level()
            .is_some_and(|max| level <= max)
    }
}

fn parse_level(value: &str) -> Option<LevelFilter> {
    match value {
        "off" => Some(LevelFilter::OFF),
        "error" => Some(LevelFilter::ERROR),
        "warn" => Some(LevelFilter::WARN),
        "info" => Some(LevelFilter::INFO),
        "debug" => Some(LevelFilter::DEBUG),
        "trace" => Some(LevelFilter::TRACE),
        _ => None,
    }
}

fn is_hub_target(target: &str) -> bool {
    target_matches(target, "efferian_hub")
}

fn target_matches(target: &str, prefix: &str) -> bool {
    target == prefix
        || target
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with("::"))
}

struct HubLogSubscriber {
    filter: TargetFilter,
    tx: SyncSender<String>,
}

impl HubLogSubscriber {
    #[cfg(test)]
    fn new(filter: TargetFilter, tx: SyncSender<String>) -> Self {
        Self { filter, tx }
    }
}

impl Subscriber for HubLogSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        self.filter.enabled(metadata.target(), *metadata.level())
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(self.filter.max_level)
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

struct BoundedSanitizedWriter<'a> {
    out: &'a mut String,
    truncated: bool,
}

impl fmt::Write for BoundedSanitizedWriter<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for ch in text.chars() {
            let safe = if ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}') {
                ' '
            } else {
                ch
            };
            if self.out.len() + safe.len_utf8() > MAX_LOG_LINE_BYTES {
                self.truncated = true;
                return Err(fmt::Error);
            }
            self.out.push(safe);
        }
        Ok(())
    }
}

impl LineVisitor {
    fn allow_field(name: &str) -> bool {
        ALLOWED_FIELDS.contains(&name)
    }

    fn begin_field(&mut self, name: &str) -> bool {
        if self.truncated {
            return false;
        }
        let before = self.fields.len();
        push_bounded_sanitized(&mut self.fields, " ");
        push_bounded_sanitized(&mut self.fields, name);
        push_bounded_sanitized(&mut self.fields, "=");
        if self.fields.len() >= MAX_LOG_LINE_BYTES || self.fields.len() == before {
            self.truncated = true;
            return false;
        }
        true
    }
}

impl Visit for LineVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let name = field.name();
        if name == "message" {
            let mut msg = String::new();
            let mut writer = BoundedSanitizedWriter {
                out: &mut msg,
                truncated: false,
            };
            let _ = write!(writer, "{value:?}");
            self.message = Some(msg);
            return;
        }
        if !Self::allow_field(name) || !self.begin_field(name) {
            return;
        }
        let mut writer = BoundedSanitizedWriter {
            out: &mut self.fields,
            truncated: false,
        };
        let _ = write!(writer, "{value:?}");
        if writer.truncated || self.fields.len() >= MAX_LOG_LINE_BYTES {
            self.truncated = true;
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        let name = field.name();
        if name == "message" {
            let mut msg = String::new();
            push_bounded_sanitized(&mut msg, value);
            self.message = Some(msg);
            return;
        }
        if !Self::allow_field(name) || !self.begin_field(name) {
            return;
        }
        if push_bounded_sanitized(&mut self.fields, value)
            || self.fields.len() >= MAX_LOG_LINE_BYTES
        {
            self.truncated = true;
        }
    }
}

fn push_bounded_sanitized(out: &mut String, text: &str) -> bool {
    for ch in text.chars() {
        let safe = if ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}') {
            ' '
        } else {
            ch
        };
        if out.len() + safe.len_utf8() > MAX_LOG_LINE_BYTES {
            return true;
        }
        out.push(safe);
    }
    false
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    struct CountingDebug<'a> {
        chunks: &'a AtomicUsize,
    }

    impl fmt::Debug for CountingDebug<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            for _ in 0..1_000 {
                self.chunks.fetch_add(1, Ordering::Relaxed);
                f.write_str("0123456789abcdef")?;
            }
            Ok(())
        }
    }

    #[test]
    fn subscriber_formats_allowed_fields_drops_sensitive_and_bounds_debug() {
        let (tx, rx) = mpsc::sync_channel(2);
        let subscriber = HubLogSubscriber::new(TargetFilter::parse(Some("warn")), tx);
        let chunks = AtomicUsize::new(0);
        let secret_chunks = AtomicUsize::new(0);
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!("ignored below warn");
            tracing::warn!(
                node_id = "node-1",
                execution_id = "exec-1",
                token = "eff_tok_secret_canary",
                secret = ?CountingDebug { chunks: &secret_chunks },
                payload = "sensitive-body-canary",
                "Node receipt for unowned or missing execution"
            );
            tracing::warn!(
                error = ?CountingDebug { chunks: &chunks },
                "line\nbreak"
            );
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
                    && line.contains("execution_id=exec-1")
                    && !line.contains("eff_tok_secret_canary")
                    && !line.contains("sensitive-body-canary")
                    && !line.contains("token=")
                    && !line.contains("secret=")
                    && !line.contains("payload=")),
            "unexpected first line: {first:?}"
        );
        assert_eq!(
            secret_chunks.load(Ordering::Relaxed),
            0,
            "disallowed fields must be skipped before formatting"
        );
        assert!(
            second
                .as_deref()
                .is_some_and(|line| line.contains("line break")
                    && !line.contains('\n')
                    && line.len() <= MAX_LOG_LINE_BYTES),
            "unexpected second line: {second:?}"
        );
        assert!(
            chunks.load(Ordering::Relaxed) <= 35,
            "bounded Debug writer must stop at MAX_LOG_LINE_BYTES, wrote {} chunks",
            chunks.load(Ordering::Relaxed)
        );
        assert!(third.is_none());
    }

    #[test]
    fn rust_log_parser_honors_scoped_target_directives() {
        let default = TargetFilter::parse(None);
        assert_eq!(default.level_for("efferian_hub::cli"), LevelFilter::WARN);
        assert_eq!(default.level_for("hyper::proto"), LevelFilter::OFF);

        let scoped = TargetFilter::parse(Some("efferian_hub::node_bridge=debug"));
        assert_eq!(
            scoped.level_for("efferian_hub::node_bridge::live::session"),
            LevelFilter::DEBUG
        );
        assert_eq!(
            scoped.level_for("efferian_hub::http_transport"),
            LevelFilter::WARN
        );

        let module_boundary = TargetFilter::parse(Some("efferian_hub::http=debug"));
        assert_eq!(
            module_boundary.level_for("efferian_hub::http::tools"),
            LevelFilter::DEBUG
        );
        assert_eq!(
            module_boundary.level_for("efferian_hub::http_transport"),
            LevelFilter::WARN
        );

        let muted = TargetFilter::parse(Some("debug,efferian_hub::http_transport=off"));
        assert_eq!(
            muted.level_for("efferian_hub::http_transport"),
            LevelFilter::OFF
        );
        assert_eq!(
            muted.level_for("efferian_hub::node_bridge"),
            LevelFilter::DEBUG
        );

        let narrowed = TargetFilter::parse(Some("info,efferian_hub=warn"));
        assert_eq!(narrowed.level_for("efferian_hub::cli"), LevelFilter::WARN);

        let foreign_only = TargetFilter::parse(Some("hyper=trace"));
        assert_eq!(
            foreign_only.level_for("efferian_hub::cli"),
            LevelFilter::WARN
        );
        assert_eq!(foreign_only.level_for("hyper::proto"), LevelFilter::OFF);

        let off = TargetFilter::parse(Some("off"));
        assert_eq!(off.max_level, LevelFilter::OFF);
        assert_eq!(off.level_for("efferian_hub::cli"), LevelFilter::OFF);

        let hub_off = TargetFilter::parse(Some("efferian_hub=off"));
        assert_eq!(hub_off.max_level, LevelFilter::OFF);
        assert_eq!(hub_off.level_for("efferian_hub::cli"), LevelFilter::OFF);
    }
}
