//! Bounded, non-blocking stderr diagnostics for `efferian-node`.
//!
//! Delegates to [`efferian_platform::stderr`] so `efferian-node` shares the
//! exact non-blocking sink, bounded flush, and sanitization guarantees across
//! `enroll`, `serve`, and panic handling.

use std::time::Duration;

pub(crate) fn install_panic_hook() {
    efferian_platform::stderr::install_panic_hook();
}

pub(crate) fn install() {
    let _ = efferian_platform::stderr::install("eff-node-log");
}

pub(crate) fn emit_raw(message: &str) {
    efferian_platform::stderr::emit_raw(message);
}

pub(crate) fn emit_raw_flushed(message: &str, timeout: Duration) {
    efferian_platform::stderr::emit_raw_flushed(message, timeout);
}
