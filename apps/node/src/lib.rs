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
pub mod storage;

use std::{
    io::{self, Read},
    path::Path,
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use clap::{Parser, error::ErrorKind};
use efferian_platform::PrivateFs;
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
            diagnostics::emit_raw_flushed(&error.to_string(), Duration::from_millis(100));
            return ExitCode::from(2);
        }
    };
    if matches!(cli.command, config::Command::Serve(_)) {
        diagnostics::install();
    } else {
        diagnostics::install_panic_hook();
    }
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
    let runtime = match std::panic::catch_unwind(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
    }) {
        Ok(Ok(runtime)) => runtime,
        Ok(Err(error)) => {
            diagnostics::emit_raw_flushed(
                &format!("efferian-node: {error}"),
                Duration::from_millis(100),
            );
            return ExitCode::FAILURE;
        }
        Err(_) => {
            diagnostics::emit_raw_flushed(
                "efferian-node: failed to start Node async runtime",
                Duration::from_millis(100),
            );
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            diagnostics::emit_raw_flushed(
                &format!("efferian-node: {error}"),
                Duration::from_millis(100),
            );
            ExitCode::FAILURE
        }
    }
}

pub async fn run(cli: Cli) -> Result<(), Error> {
    match cli.command {
        config::Command::Enroll(args) => hub::enroll(args).await,
        config::Command::Serve(args) => daemon::serve(config::Settings::load(args)?).await,
    }
}

fn read_token<Id: std::str::FromStr>(
    path: Option<&Path>,
) -> Result<(Id, Zeroizing<Vec<u8>>), Error> {
    const LIMIT: u64 = 1024;
    let mut bytes = match path {
        Some(path) => Zeroizing::new(PrivateFs::read_private_file(path, LIMIT)?),
        None => {
            let mut value = Zeroizing::new(Vec::new());
            io::stdin().lock().take(LIMIT + 1).read_to_end(&mut value)?;
            value
        }
    };
    if bytes.len() as u64 > LIMIT {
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
