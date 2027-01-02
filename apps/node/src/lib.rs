//! The Node operator commands and local state.
// Losing the diagnostic stream must not interrupt cleanup or reconnection.
macro_rules! diagnostic {
    ($($arg:tt)*) => {{
        crate::diagnostics::emit_raw(&format!($($arg)*));
    }};
}

mod config;
mod daemon;
mod diagnostics;
mod executor;
mod hub;
mod local;
pub mod storage;

use std::{
    io::{self, Read},
    path::Path,
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use clap::{Parser, error::ErrorKind};
use efferian_platform::{PrivateFs, open_private_file_0600};
use zeroize::Zeroizing;

pub use config::Cli;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Invalid(&'static str),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Platform(#[from] efferian_platform::PlatformError),
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error("Hub request failed (HTTP {0})")]
    HubStatus(u16),
    #[error("Hub connection failed")]
    HubConnection,
    #[error("{0}")]
    Fatal(&'static str),
    #[error("Hub revoked or rotated this Node credential")]
    Revoked,
}

pub fn run_cli() -> ExitCode {
    diagnostics::install_panic_hook();
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            return if error.print().is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
        Err(error) => {
            efferian_platform::stderr::write_stderr_bounded(
                &error.to_string(),
                Duration::from_millis(100),
            );
            return ExitCode::from(2);
        }
    };
    diagnostics::install();
    if rustls::crypto::ring::default_provider()
        .install_default()
        .is_err()
    {
        diagnostics::emit_raw_flushed(
            "efferian-node: a TLS provider was already installed at startup",
            Duration::from_millis(100),
        );
        return ExitCode::FAILURE;
    }
    let runtime = match efferian_platform::stderr::exit_on_panic_during(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
    }) {
        Ok(runtime) => runtime,
        Err(error) => {
            diagnostics::emit_raw_flushed(
                &format!("efferian-node: {error}"),
                Duration::from_millis(100),
            );
            return ExitCode::FAILURE;
        }
    };
    run_bounded_runtime(runtime, async move {
        match run(cli).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                diagnostics::emit_raw_flushed(
                    &format!("efferian-node: {error}"),
                    Duration::from_millis(100),
                );
                ExitCode::FAILURE
            }
        }
    })
}

fn run_bounded_runtime<T>(
    runtime: tokio::runtime::Runtime,
    work: impl std::future::Future<Output = T>,
) -> T {
    let result = runtime.block_on(work);
    // Bound runtime teardown once storage and sidecar locks are released so a
    // stalled read-only blocking task cannot keep the process alive.
    runtime.shutdown_timeout(Duration::from_secs(1));
    result
}

pub async fn run(cli: Cli) -> Result<(), Error> {
    let launch = match (cli.local_root, cli.launch_id) {
        (None, None) => None,
        (Some(root), Some(id)) => Some((root, id)),
        _ => return Err(local::CONFLICT),
    };
    let _hangup = if launch.is_some() {
        if std::env::vars_os().any(|(key, _)| key.as_encoded_bytes().starts_with(b"EFFERIAN_NODE_"))
        {
            return Err(Error::Invalid("managed Node must use a clean environment"));
        }
        Some(tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::hangup(),
        )?)
    } else {
        None
    };
    match cli.command {
        config::Command::Enroll(args) => hub::enroll(args, launch).await,
        config::Command::Serve(args) => daemon::serve(args, launch).await,
    }
}

fn read_token<Id: std::str::FromStr>(
    path: Option<&Path>,
) -> Result<(Id, Zeroizing<Vec<u8>>), Error> {
    const LIMIT: u64 = 1024;
    let mut bytes = Zeroizing::new(Vec::with_capacity((LIMIT + 2) as usize));
    match path {
        Some(path) => {
            let file = PrivateFs::open_private_file(path)?;
            file.take(LIMIT + 1).read_to_end(&mut bytes)?;
        }
        None => {
            io::stdin().lock().take(LIMIT + 1).read_to_end(&mut bytes)?;
        }
    }
    finish_token(bytes, LIMIT)
}

fn read_token_0600<Id: std::str::FromStr>(path: &Path) -> Result<(Id, Zeroizing<Vec<u8>>), Error> {
    const LIMIT: u64 = 1024;
    let file = open_private_file_0600(path)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity((LIMIT + 2) as usize));
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    finish_token(bytes, LIMIT)
}

fn finish_token<Id: std::str::FromStr>(
    mut bytes: Zeroizing<Vec<u8>>,
    limit: u64,
) -> Result<(Id, Zeroizing<Vec<u8>>), Error> {
    if bytes.len() as u64 > limit {
        return Err(Error::Invalid("token exceeds the byte limit"));
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    Ok((parse_token_id(&bytes)?, bytes))
}

fn parse_token_id<Id: std::str::FromStr>(bytes: &[u8]) -> Result<Id, Error> {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|token| token.strip_prefix("eff_")?.split_once('.'))
        .filter(|(_, key)| {
            key.len() == 64
                && key
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .and_then(|(id, _)| id.parse().ok())
        .ok_or(Error::Invalid("invalid Efferian token"))
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_runtime_shutdown_returns_despite_stalled_blocking_task()
    -> Result<(), Box<dyn std::error::Error>> {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .max_blocking_threads(2)
                .enable_all()
                .build()
            else {
                return;
            };
            let entered = run_bounded_runtime(runtime, async move {
                drop(tokio::task::spawn_blocking(move || {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv();
                }));
                tokio::time::timeout(Duration::from_secs(2), entered_rx)
                    .await
                    .is_ok_and(|res| res.is_ok())
            });
            let _ = done_tx.send(entered);
        });
        let returned = done_rx.recv_timeout(Duration::from_secs(3));
        let _ = release_tx.send(());
        let _ = worker.join();
        assert!(returned?);
        Ok(())
    }
}
