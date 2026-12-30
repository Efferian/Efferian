//! Bounded, non-blocking stderr sink and panic hook shared across Efferian binaries.
//!
//! Runtime worker and storage threads never lock `stderr` directly: diagnostic
//! lines are formatted into a bounded sanitized string and sent with `try_send`
//! to a dedicated writer thread, dropping excess lines when the queue is full.
//! Final fatal notices and CLI messages wait up to a bounded timeout for flush
//! so a stalled `stderr` pipe never hangs process exit or holds exclusive locks.

use std::cell::Cell;
use std::io::Write as _;
use std::sync::{
    OnceLock,
    mpsc::{self, SyncSender},
};
use std::time::{Duration, Instant};

pub const MAX_QUEUED_LINES: usize = 64;
pub const MAX_LOG_LINE_BYTES: usize = 512;

struct LogItem {
    payload: String,
    flushed: Option<SyncSender<()>>,
}

static INSTALLED: OnceLock<()> = OnceLock::new();
static PANIC_HOOK: OnceLock<()> = OnceLock::new();
static LOG_TX: OnceLock<SyncSender<LogItem>> = OnceLock::new();

thread_local! {
    static EXIT_ON_PANIC: Cell<bool> = const { Cell::new(false) };
}

/// Install a bounded panic hook without spawning a background writer thread.
pub fn install_panic_hook() {
    PANIC_HOOK.get_or_init(|| {
        std::panic::set_hook(Box::new(|info| {
            emit_raw_flushed(&format!("panic: {info}"), Duration::from_millis(100));
            if EXIT_ON_PANIC.with(Cell::get) {
                #[allow(
                    clippy::exit,
                    reason = "avoid deadlocking inside Tokio BlockingPool::drop on partial worker startup"
                )]
                std::process::exit(1);
            }
        }));
    });
}

/// Run `f` so that if the current thread panics inside `f` (for example during
/// Tokio multi-thread worker startup where unwinding would deadlock in
/// `BlockingPool::drop`), the panic hook flushes a bounded notice and exits
/// cleanly with status 1 before unwinding begins.
pub fn exit_on_panic_during<T>(f: impl FnOnce() -> T) -> T {
    install_panic_hook();
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            EXIT_ON_PANIC.with(|flag| flag.set(false));
        }
    }
    EXIT_ON_PANIC.with(|flag| flag.set(true));
    let _guard = Guard;
    f()
}

/// Spawn the single bounded stderr writer thread and install the panic hook.
/// Returns `true` when the background writer thread is active.
pub fn install(thread_name: &'static str) -> bool {
    INSTALLED.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<LogItem>(MAX_QUEUED_LINES);
        let spawned = std::thread::Builder::new()
            .name(thread_name.into())
            .spawn(move || {
                let mut stderr = std::io::stderr();
                while let Ok(item) = rx.recv() {
                    let _ = stderr.write_all(item.payload.as_bytes());
                    if let Some(ack) = item.flushed {
                        let _ = stderr.flush();
                        let _ = ack.send(());
                    }
                }
            });
        if spawned.is_ok() {
            let _ = LOG_TX.set(tx);
        }
        install_panic_hook();
    });
    LOG_TX.get().is_some()
}

/// Append `text` into `out` while replacing control characters and Unicode line
/// separators (`U+2028`, `U+2029`) with ASCII space, stopping before exceeding
/// [`MAX_LOG_LINE_BYTES`]. Returns `true` if `text` was truncated.
pub fn push_bounded_sanitized(out: &mut String, text: &str) -> bool {
    for ch in text.chars() {
        let safe = if ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}') {
            ' '
        } else {
            ch
        };
        if out.len().saturating_add(safe.len_utf8()) > MAX_LOG_LINE_BYTES {
            return true;
        }
        out.push(safe);
    }
    false
}

/// Sanitize `text` into a single bounded line (<= [`MAX_LOG_LINE_BYTES`]).
pub fn sanitize_line(text: &str) -> String {
    let mut line = String::with_capacity(text.len().min(MAX_LOG_LINE_BYTES));
    push_bounded_sanitized(&mut line, text);
    line
}

/// Emit a sanitized diagnostic line on stderr without blocking the caller.
/// Falls back to direct stderr only when [`install`] was not called (for
/// example in library unit tests).
pub fn emit_raw(message: &str) {
    let mut payload = sanitize_line(message);
    payload.push('\n');
    emit_payload(payload);
}

/// Emit an already-sanitized single line on stderr without blocking the caller.
pub fn emit_raw_presanitized(mut line: String) {
    line.push('\n');
    emit_payload(line);
}

fn emit_payload(payload: String) {
    if let Some(tx) = LOG_TX.get() {
        let _ = tx.try_send(LogItem {
            payload,
            flushed: None,
        });
    } else if INSTALLED.get().is_none() {
        let _ = std::io::stderr().write_all(payload.as_bytes());
    }
}

/// Emit a final sanitized fatal or shutdown notice on stderr and wait up to
/// `timeout` for flush before process exit, while staying strictly bounded when
/// stderr is blocked or thread spawning fails.
pub fn emit_raw_flushed(message: &str, timeout: Duration) {
    let mut payload = sanitize_line(message);
    payload.push('\n');
    if let Some(tx) = LOG_TX.get() {
        send_flushed(tx, payload, timeout);
        return;
    }
    if INSTALLED.get().is_some() {
        // `install()` already failed to spawn the background writer thread
        // (for example under `RLIMIT_NPROC`); never fall back to a blocking write.
        return;
    }
    let (ack_tx, ack_rx) = mpsc::sync_channel::<()>(1);
    if std::thread::Builder::new()
        .name("eff-stderr-err".into())
        .spawn(move || {
            let mut stderr = std::io::stderr();
            let _ = stderr.write_all(payload.as_bytes());
            let _ = stderr.flush();
            let _ = ack_tx.send(());
        })
        .is_ok()
    {
        let _ = ack_rx.recv_timeout(timeout);
    }
}

/// Write raw UTF-8 text (preserving multi-line formatting for CLI help,
/// advisory notices, and errors) to stderr within `timeout` using the shared
/// bounded writer thread, lazily spawned on first stderr output.
pub fn write_stderr_bounded(text: &str, timeout: Duration) {
    if text.is_empty() {
        return;
    }
    let _ = install("eff-stderr");
    if let Some(tx) = LOG_TX.get() {
        send_flushed(tx, text.to_owned(), timeout);
    }
}

fn send_flushed(tx: &SyncSender<LogItem>, payload: String, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    let (ack_tx, ack_rx) = mpsc::sync_channel(1);
    let mut item = LogItem {
        payload,
        flushed: Some(ack_tx),
    };
    loop {
        match tx.try_send(item) {
            Ok(()) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let _ = ack_rx.recv_timeout(remaining);
                return;
            }
            Err(mpsc::TrySendError::Full(unsent)) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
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

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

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
        let (tx, rx) = mpsc::sync_channel::<LogItem>(2);
        let drained = Arc::new(AtomicBool::new(false));
        let drained_worker = Arc::clone(&drained);
        let worker = std::thread::spawn(move || -> Result<(), String> {
            let item = rx.recv().map_err(|error| error.to_string())?;
            if item.payload != "final warning\n" {
                return Err(format!("unexpected payload: {:?}", item.payload));
            }
            let ack = item
                .flushed
                .ok_or_else(|| "missing flush ack channel".to_owned())?;
            std::thread::sleep(Duration::from_millis(20));
            drained_worker.store(true, Ordering::Release);
            ack.send(()).map_err(|error| error.to_string())?;
            Ok(())
        });
        let started = Instant::now();
        send_flushed(&tx, "final warning\n".into(), Duration::from_secs(5));
        let elapsed = started.elapsed();
        assert!(drained.load(Ordering::Acquire));
        assert!(
            elapsed >= Duration::from_millis(15) && elapsed < Duration::from_secs(1),
            "send_flushed must wait for writer ack and wake promptly on ack, elapsed={elapsed:?}"
        );
        worker
            .join()
            .map_err(|_| "worker panicked")?
            .map_err(std::io::Error::other)?;

        // Transiently full queue on a healthy pipe must wait within `timeout`
        // for capacity instead of dropping the final notice immediately.
        let (burst_tx, burst_rx) = mpsc::sync_channel::<LogItem>(1);
        burst_tx.try_send(LogItem {
            payload: "prior burst\n".into(),
            flushed: None,
        })?;
        let burst_drained = Arc::new(AtomicBool::new(false));
        let burst_drained_worker = Arc::clone(&burst_drained);
        let burst_worker = std::thread::spawn(move || -> Result<(), String> {
            std::thread::sleep(Duration::from_millis(40));
            let first = burst_rx.recv().map_err(|error| error.to_string())?;
            if first.payload != "prior burst\n" {
                return Err(format!("unexpected first payload: {:?}", first.payload));
            }
            let second = burst_rx.recv().map_err(|error| error.to_string())?;
            if second.payload != "post-burst notice\n" {
                return Err(format!("unexpected second payload: {:?}", second.payload));
            }
            let ack = second
                .flushed
                .ok_or_else(|| "missing burst flush ack".to_owned())?;
            burst_drained_worker.store(true, Ordering::Release);
            ack.send(()).map_err(|error| error.to_string())?;
            Ok(())
        });
        let burst_started = Instant::now();
        send_flushed(
            &burst_tx,
            "post-burst notice\n".into(),
            Duration::from_secs(2),
        );
        assert!(burst_drained.load(Ordering::Acquire));
        assert!(burst_started.elapsed() < Duration::from_secs(1));
        burst_worker
            .join()
            .map_err(|_| "burst worker panicked")?
            .map_err(std::io::Error::other)?;

        // When no writer drains the queue (simulating a blocked stderr pipe),
        // `send_flushed` waits up to its timeout budget and returns bounded.
        let (stalled_tx, _stalled_rx) = mpsc::sync_channel::<LogItem>(1);
        stalled_tx.try_send(LogItem {
            payload: "fill\n".into(),
            flushed: None,
        })?;
        let stalled = Instant::now();
        send_flushed(&stalled_tx, "blocked\n".into(), Duration::from_millis(25));
        let stalled_elapsed = stalled.elapsed();
        assert!(
            stalled_elapsed >= Duration::from_millis(20)
                && stalled_elapsed < Duration::from_millis(500),
            "stalled send_flushed outside expected timeout window: {stalled_elapsed:?}",
        );
        Ok(())
    }
}
