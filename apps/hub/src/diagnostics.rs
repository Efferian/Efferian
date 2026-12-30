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
use std::time::Duration;

use tracing::{
    Event, Level, Metadata, Subscriber,
    field::{Field, Visit},
    level_filters::LevelFilter,
    span::{Attributes, Id, Record},
};

const MAX_QUEUED_LINES: usize = 64;
const MAX_LOG_LINE_BYTES: usize = 512;
const ALLOWED_FIELDS: &[&str] = &["node_id", "execution_id", "error", "timeout"];

struct LogItem {
    line: String,
    flushed: Option<SyncSender<()>>,
}

static INSTALLED: OnceLock<()> = OnceLock::new();
static PANIC_HOOK: OnceLock<()> = OnceLock::new();
static LOG_TX: OnceLock<SyncSender<LogItem>> = OnceLock::new();

pub(crate) fn install_panic_hook() {
    PANIC_HOOK.get_or_init(|| {
        std::panic::set_hook(Box::new(|info| {
            emit_raw_flushed(&format!("panic: {info}"), Duration::from_millis(100));
        }));
    });
}

pub(crate) fn install() {
    INSTALLED.get_or_init(|| {
        let filter = TargetFilter::parse(std::env::var("RUST_LOG").ok().as_deref());
        let (tx, rx) = mpsc::sync_channel::<LogItem>(MAX_QUEUED_LINES);
        let spawned = std::thread::Builder::new()
            .name("efferian-hub-log".into())
            .spawn(move || {
                let mut stderr = std::io::stderr();
                while let Ok(item) = rx.recv() {
                    let _ = writeln!(stderr, "{}", item.line);
                    if let Some(ack) = item.flushed {
                        let _ = stderr.flush();
                        let _ = ack.send(());
                    }
                }
            });
        if spawned.is_ok() {
            let _ = LOG_TX.set(tx.clone());
            let _ = tracing::subscriber::set_global_default(HubLogSubscriber { filter, tx });
        }
        install_panic_hook();
    });
}

/// Emit a lifecycle notice on stderr without blocking the caller or respecting
/// `RUST_LOG` filtering (used for startup address announcement). Falls back to
/// direct stderr only when `install()` was not called.
pub(crate) fn emit_raw(message: &str) {
    let mut line = String::with_capacity(message.len().min(MAX_LOG_LINE_BYTES));
    push_bounded_sanitized(&mut line, message);
    if let Some(tx) = LOG_TX.get() {
        let _ = tx.try_send(LogItem {
            line,
            flushed: None,
        });
    } else if INSTALLED.get().is_none() {
        let _ = writeln!(std::io::stderr(), "{line}");
    }
}

/// Emit a final shutdown or fatal notice on stderr and wait up to `timeout`
/// for the background writer thread to flush it before process exit, while
/// staying strictly bounded when stderr is blocked or thread spawning fails.
pub(crate) fn emit_raw_flushed(message: &str, timeout: Duration) {
    let mut line = String::with_capacity(message.len().min(MAX_LOG_LINE_BYTES));
    push_bounded_sanitized(&mut line, message);
    if let Some(tx) = LOG_TX.get() {
        send_flushed(tx, line, timeout);
        return;
    }
    if INSTALLED.get().is_some() {
        // `install()` already failed to spawn the background writer thread
        // (for example under `RLIMIT_NPROC`); never fall back to a blocking write.
        return;
    }
    let (ack_tx, ack_rx) = mpsc::sync_channel::<()>(1);
    if std::thread::Builder::new()
        .name("efferian-hub-err".into())
        .spawn(move || {
            let mut stderr = std::io::stderr();
            let _ = writeln!(stderr, "{line}");
            let _ = stderr.flush();
            let _ = ack_tx.send(());
        })
        .is_ok()
    {
        let _ = ack_rx.recv_timeout(timeout);
    }
}

fn send_flushed(tx: &SyncSender<LogItem>, line: String, timeout: Duration) {
    let deadline = std::time::Instant::now() + timeout;
    let (ack_tx, ack_rx) = mpsc::sync_channel(1);
    let mut item = LogItem {
        line,
        flushed: Some(ack_tx),
    };
    loop {
        match tx.try_send(item) {
            Ok(()) => {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                let _ = ack_rx.recv_timeout(remaining);
                return;
            }
            Err(mpsc::TrySendError::Full(unsent)) => {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    return;
                }
                std::thread::sleep(remaining.min(Duration::from_millis(1)));
                item = unsent;
            }
            Err(mpsc::TrySendError::Disconnected(_)) => return,
        }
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
    tx: SyncSender<LogItem>,
}

impl HubLogSubscriber {
    #[cfg(test)]
    fn new(filter: TargetFilter, tx: SyncSender<LogItem>) -> Self {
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
        let _ = self.tx.try_send(LogItem {
            line,
            flushed: None,
        });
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
        if self.truncated {
            return Err(fmt::Error);
        }
        if push_bounded_sanitized(self.out, text) {
            self.truncated = true;
            return Err(fmt::Error);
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
        let first = rx.try_recv().ok().map(|item| item.line);
        let second = rx.try_recv().ok().map(|item| item.line);
        let third = rx.try_recv().ok().map(|item| item.line);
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
                    && line.contains("error=0123456789abcdef")
                    && !line.contains('\n')
                    && line.len() <= MAX_LOG_LINE_BYTES),
            "unexpected second line: {second:?}"
        );
        assert!(
            (1..=35).contains(&chunks.load(Ordering::Relaxed)),
            "bounded Debug writer must write and stop at MAX_LOG_LINE_BYTES, wrote {} chunks",
            chunks.load(Ordering::Relaxed)
        );
        assert!(third.is_none());
    }

    #[test]
    fn send_flushed_waits_for_writer_ack_and_bounds_stalled_pipe() {
        let (tx, rx) = mpsc::sync_channel::<LogItem>(2);
        let drained = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let drained_worker = std::sync::Arc::clone(&drained);
        let worker = std::thread::spawn(move || {
            let Ok(item) = rx.recv() else {
                return;
            };
            assert_eq!(item.line, "final warning");
            let Some(ack) = item.flushed else {
                return;
            };
            // Start the delay strictly after receiving `item` so `started` is
            // always captured before the 20 ms wait begins.
            std::thread::sleep(Duration::from_millis(20));
            drained_worker.store(true, Ordering::Release);
            let _ = ack.send(());
        });
        let started = std::time::Instant::now();
        send_flushed(&tx, "final warning".into(), Duration::from_secs(5));
        let elapsed = started.elapsed();
        assert!(drained.load(Ordering::Acquire));
        assert!(
            elapsed >= Duration::from_millis(15) && elapsed < Duration::from_secs(1),
            "send_flushed must wait for writer ack and wake promptly on ack, elapsed={elapsed:?}"
        );
        assert!(worker.join().is_ok());

        // Transiently full queue on a healthy pipe must wait within `timeout`
        // for capacity instead of dropping the final notice immediately.
        let (burst_tx, burst_rx) = mpsc::sync_channel::<LogItem>(1);
        assert!(
            burst_tx
                .try_send(LogItem {
                    line: "prior burst".into(),
                    flushed: None,
                })
                .is_ok()
        );
        let burst_drained = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let burst_drained_worker = std::sync::Arc::clone(&burst_drained);
        let burst_worker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(15));
            let Ok(first) = burst_rx.recv() else {
                return;
            };
            assert_eq!(first.line, "prior burst");
            let Ok(second) = burst_rx.recv() else {
                return;
            };
            assert_eq!(second.line, "post-burst notice");
            burst_drained_worker.store(true, Ordering::Release);
            if let Some(ack) = second.flushed {
                let _ = ack.send(());
            }
        });
        let burst_started = std::time::Instant::now();
        send_flushed(
            &burst_tx,
            "post-burst notice".into(),
            Duration::from_secs(2),
        );
        assert!(burst_drained.load(Ordering::Acquire));
        assert!(burst_started.elapsed() < Duration::from_secs(1));
        assert!(burst_worker.join().is_ok());

        // When no writer drains the queue (simulating a blocked stderr pipe),
        // `send_flushed` returns promptly at the timeout bound even when full.
        let (stalled_tx, _stalled_rx) = mpsc::sync_channel::<LogItem>(1);
        assert!(
            stalled_tx
                .try_send(LogItem {
                    line: "fill".into(),
                    flushed: None,
                })
                .is_ok()
        );
        let started = std::time::Instant::now();
        send_flushed(&stalled_tx, "blocked".into(), Duration::from_millis(25));
        assert!(started.elapsed() < Duration::from_millis(250));

        // Truncated writer stays strictly monotonic even if a caller ignores `Err`.
        let mut out = "a".repeat(MAX_LOG_LINE_BYTES - 1);
        let mut writer = BoundedSanitizedWriter {
            out: &mut out,
            truncated: false,
        };
        assert!(writer.write_str("é").is_err());
        assert!(writer.truncated);
        assert!(writer.write_str("x").is_err());
        assert_eq!(out.len(), MAX_LOG_LINE_BYTES - 1);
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
