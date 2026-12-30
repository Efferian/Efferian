//! Bounded, non-blocking stderr diagnostics for `efferian-node`.
//!
//! Tokio worker and storage threads never lock `stderr`: diagnostic lines are
//! formatted into a bounded sanitized string and enqueued with `try_send` to a
//! dedicated writer thread, dropping excess lines when the queue is full.

use std::io::Write as _;
use std::sync::{
    OnceLock,
    mpsc::{self, SyncSender},
};
use std::time::Duration;

const MAX_QUEUED_LINES: usize = 64;
const MAX_LOG_LINE_BYTES: usize = 512;

struct LogItem {
    line: String,
    flushed: Option<SyncSender<()>>,
}

static INSTALLED: OnceLock<()> = OnceLock::new();
static LOG_TX: OnceLock<SyncSender<LogItem>> = OnceLock::new();

pub(crate) fn install() {
    INSTALLED.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<LogItem>(MAX_QUEUED_LINES);
        let spawned = std::thread::Builder::new()
            .name("efferian-node-log".into())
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
            let _ = LOG_TX.set(tx);
        }
        std::panic::set_hook(Box::new(|info| {
            emit_raw_flushed(&format!("panic: {info}"), Duration::from_millis(100));
        }));
    });
}

/// Emit a diagnostic line on stderr without blocking the caller. Falls back to
/// direct stderr only when `install()` was not called (for example in library
/// unit tests).
pub(crate) fn emit_raw(message: &str) {
    let line = sanitize_line(message);
    if let Some(tx) = LOG_TX.get() {
        let _ = tx.try_send(LogItem {
            line,
            flushed: None,
        });
    } else if INSTALLED.get().is_none() {
        let _ = writeln!(std::io::stderr(), "{line}");
    }
}

/// Emit a final fatal notice on stderr and wait up to `timeout` for flush
/// before process exit, while staying strictly bounded when stderr is blocked
/// or thread spawning fails.
pub(crate) fn emit_raw_flushed(message: &str, timeout: Duration) {
    let line = sanitize_line(message);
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
        .name("efferian-node-err".into())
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

fn sanitize_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(MAX_LOG_LINE_BYTES));
    for ch in text.chars() {
        let mapped = if ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}') {
            ' '
        } else {
            ch
        };
        let len = mapped.len_utf8();
        if out.len().saturating_add(len) > MAX_LOG_LINE_BYTES {
            break;
        }
        out.push(mapped);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_controls_and_bounds_length() {
        let long = format!("a\nb\rc\x1b\u{2028}d\u{2029}e{}", "x".repeat(600));
        let clean = sanitize_line(&long);
        assert_eq!(clean.len(), MAX_LOG_LINE_BYTES);
        assert!(clean.starts_with("a b c  d e"));
        assert!(
            !clean
                .chars()
                .any(|ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}'))
        );
    }

    #[test]
    fn send_flushed_waits_for_writer_ack_and_bounds_stalled_pipe()
    -> Result<(), Box<dyn std::error::Error>> {
        let (tx, rx) = mpsc::sync_channel::<LogItem>(1);
        let worker = std::thread::spawn(move || -> Result<(), String> {
            let item = rx.recv().map_err(|error| error.to_string())?;
            let ack = item
                .flushed
                .ok_or_else(|| "missing flush ack channel".to_owned())?;
            std::thread::sleep(Duration::from_millis(20));
            ack.send(()).map_err(|error| error.to_string())?;
            Ok(())
        });
        let started = std::time::Instant::now();
        send_flushed(&tx, "node-flush".to_owned(), Duration::from_millis(200));
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(15), "elapsed={elapsed:?}");
        assert!(
            elapsed < Duration::from_millis(120),
            "expected prompt ACK wakeup before timeout, elapsed={elapsed:?}"
        );
        worker
            .join()
            .map_err(|_| "worker panicked")?
            .map_err(std::io::Error::other)?;

        let (full_tx, _held_rx) = mpsc::sync_channel::<LogItem>(1);
        full_tx.try_send(LogItem {
            line: "blocker".to_owned(),
            flushed: None,
        })?;
        let stalled = std::time::Instant::now();
        send_flushed(&full_tx, "timed-out".to_owned(), Duration::from_millis(25));
        assert!(stalled.elapsed() < Duration::from_millis(150));
        Ok(())
    }
}
