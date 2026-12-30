use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, error::ErrorKind};
use efferian_protocol::HubMode;
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::oneshot;

use crate::config::{self, Authority, Config, CsvList, Origin, Overrides};
use crate::http::{self, AppState};
use crate::http_transport;
use crate::node_bridge::LiveNodeBridge;
use crate::operations;
use crate::storage::{
    OpenMode, ShutdownReport, StorageClock, StorageError, StorageRuntime, SystemStorageClock,
    WriteError, WriteTxError,
};

pub(crate) const HUB_MAX_BLOCKING_THREADS: usize = 64;

#[derive(Parser)]
#[command(version, about = "Run and administer an Efferian Hub")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Initialize a new Hub and issue the first administrator token.
    Init {
        #[arg(long, value_name = "DIR")]
        state_dir: Option<PathBuf>,
        #[arg(long, default_value = "admin")]
        admin_name: String,
        /// Write the token to a new private file, or use - for stdout.
        #[arg(long, default_value = "-", value_name = "PATH|-")]
        admin_token_out: PathBuf,
    },
    /// Serve the Hub over HTTP/1.
    Serve {
        #[command(flatten)]
        settings: Settings,
        #[arg(long, value_name = "ADDR")]
        listen: Option<std::net::SocketAddr>,
        /// Allow these exact Host authorities (comma-separated).
        #[arg(long, value_name = "LIST")]
        allowed_hosts: Option<CsvList<Authority>>,
        /// Allow these HTTP or HTTPS origins (comma-separated).
        #[arg(long, value_name = "LIST")]
        allowed_origins: Option<CsvList<Origin>>,
    },
    /// Recover access to a stopped Hub.
    Admin {
        #[command(subcommand)]
        command: Admin,
    },
    /// Restore a snapshot into a new state directory with work admission closed.
    Restore {
        #[command(flatten)]
        settings: Settings,
        #[arg(long, value_name = "PATH")]
        snapshot: PathBuf,
        #[arg(long, value_name = "PATH")]
        master_key: PathBuf,
        #[arg(long, default_value = "recovery-admin", value_name = "NAME")]
        recovery_admin_name: String,
        /// Write the recovery token to a new private file, or use - for stdout.
        #[arg(long, default_value = "-", value_name = "PATH|-")]
        admin_token_out: PathBuf,
    },
    /// Back up the live SQLite database to a new file.
    SqliteSnapshot {
        #[arg(long, value_name = "DIR")]
        state_dir: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        out: PathBuf,
    },
}

#[derive(Args)]
struct Settings {
    #[arg(long, value_name = "DIR")]
    state_dir: Option<PathBuf>,
    /// Read settings from this TOML file.
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
    #[arg(long, value_name = "N")]
    max_active_tokens_per_principal: Option<usize>,
}

impl Settings {
    fn load(self) -> Result<Config, config::ConfigError> {
        Config::load(
            self.config.as_deref(),
            Overrides {
                state_dir: self.state_dir,
                max_active_tokens_per_principal: self.max_active_tokens_per_principal,
                ..Overrides::default()
            },
        )
    }
}

#[derive(Subcommand)]
enum Admin {
    /// Issue an unrestricted token for an active global administrator.
    CreateToken {
        #[command(flatten)]
        settings: Settings,
        #[arg(long, value_name = "NAME")]
        principal: String,
        /// Write the token to a new private file, or use - for stdout.
        #[arg(long, default_value = "-", value_name = "PATH|-")]
        out: PathBuf,
        #[arg(long, default_value = "offline-admin")]
        label: String,
    },
}

type CommandResult = Result<(), Box<dyn std::error::Error>>;

pub fn run_cli() -> ExitCode {
    crate::diagnostics::install_panic_hook();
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
        Err(_) => {
            crate::diagnostics::emit_raw_flushed(
                "error: invalid command line. See efferian-hub --help or the subcommand's --help.",
                Duration::from_millis(100),
            );
            return ExitCode::from(2);
        }
    };
    if rustls::crypto::ring::default_provider()
        .install_default()
        .is_err()
    {
        crate::diagnostics::emit_raw_flushed(
            "error: a TLS provider was already installed at startup",
            Duration::from_millis(100),
        );
        return ExitCode::FAILURE;
    }
    match run(cli.command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            crate::diagnostics::emit_raw_flushed(
                &format!("error: {error}"),
                Duration::from_millis(100),
            );
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> CommandResult {
    match command {
        Command::Init {
            state_dir,
            admin_name,
            admin_token_out,
        } => {
            let config = Config::load(
                None,
                Overrides {
                    state_dir,
                    ..Overrides::default()
                },
            )?;
            operations::init(
                config.state_dir()?,
                &admin_name,
                &admin_token_out,
                &config.storage_config(),
            )?;
        }
        Command::Serve {
            settings,
            listen,
            allowed_hosts,
            allowed_origins,
        } => {
            crate::diagnostics::install();
            let config = Config::load(
                settings.config.as_deref(),
                Overrides {
                    state_dir: settings.state_dir,
                    listen,
                    allowed_hosts: allowed_hosts.map(|list| list.0),
                    allowed_origins: allowed_origins.map(|list| list.0),
                    max_active_tokens_per_principal: settings.max_active_tokens_per_principal,
                },
            )?;
            config.validate_listen()?;
            let runtime = std::panic::catch_unwind(|| {
                tokio::runtime::Builder::new_multi_thread()
                    .max_blocking_threads(HUB_MAX_BLOCKING_THREADS)
                    .enable_all()
                    .build()
            })
            .map_err(|_| "failed to start Hub async runtime")??;
            runtime.block_on(serve(config))?;
        }
        Command::Admin {
            command:
                Admin::CreateToken {
                    settings,
                    principal,
                    out,
                    label,
                },
        } => {
            let config = settings.load()?;
            operations::create_token(
                config.state_dir()?,
                &principal,
                &out,
                &label,
                &config.storage_config(),
                config.max_active_tokens_per_principal,
            )?;
        }
        Command::Restore {
            settings,
            snapshot,
            master_key,
            recovery_admin_name,
            admin_token_out,
        } => {
            let config = settings.load()?;
            operations::restore(
                operations::Restore {
                    snapshot: &snapshot,
                    master_key: &master_key,
                    state_dir: config.state_dir()?,
                    recovery_admin_name: &recovery_admin_name,
                    admin_token_out: &admin_token_out,
                },
                &config.storage_config(),
                config.max_active_tokens_per_principal,
            )?;
        }
        Command::SqliteSnapshot { state_dir, out } => {
            operations::snapshot(&config::state_dir(state_dir)?, &out)?;
        }
    }
    Ok(())
}

async fn serve(config: Config) -> CommandResult {
    let interrupt = signal(SignalKind::interrupt())?;
    let terminate = signal(SignalKind::terminate())?;
    let state_dir = config.state_dir()?.to_path_buf();
    let storage_config = config.storage_config();
    let clock: Arc<dyn StorageClock> = Arc::new(SystemStorageClock::new()?);
    let startup_clock = Arc::clone(&clock);
    let (opened, vault) = tokio::task::spawn_blocking(move || {
        operations::open_existing(&state_dir, OpenMode::Serve, &storage_config, startup_clock)
    })
    .await??;
    if opened.hub_mode() == HubMode::Recovery && !config.listen.ip().is_loopback() {
        return Err("recovery requires a loopback listen address".into());
    }
    let (storage, runtime) = tokio::task::spawn_blocking(move || opened.start_runtime()).await??;
    let bridge = Arc::new(LiveNodeBridge::new(
        storage.clone(),
        Arc::clone(&vault),
        config.max_node_concurrent_executions,
    ));
    let app = AppState::new(storage, vault, clock, Arc::new(config), bridge);
    let server_result = serve_running(app, &runtime, interrupt, terminate).await;
    match runtime.shutdown().await {
        ShutdownReport::Complete => {}
        ShutdownReport::WalCheckpointIncomplete {
            busy,
            log,
            checkpointed,
        } => {
            crate::diagnostics::emit_raw_flushed(
                &format!(
                    "warning: Hub stopped with an incomplete WAL checkpoint (busy={busy}, log={log}, checkpointed={checkpointed})"
                ),
                Duration::from_millis(100),
            );
        }
        ShutdownReport::Failed(error) => return Err(error.into()),
    }
    server_result
}

async fn serve_running(
    app: AppState,
    runtime: &StorageRuntime,
    mut interrupt: tokio::signal::unix::Signal,
    mut terminate: tokio::signal::unix::Signal,
) -> CommandResult {
    let listener = TcpListener::bind(app.config.listen).await?;
    let bound = listener.local_addr()?;
    let router = http::router(app.clone(), bound.port())?;
    let (stop_http, http_stop) = oneshot::channel();
    let server = http_transport::serve(listener, router, app.config.max_tcp_connections, async {
        let _ = http_stop.await;
    });
    tokio::pin!(server);
    crate::diagnostics::emit_raw(&format!("Hub listening on {bound}"));

    let (writer_healthy, already_stopped) = tokio::select! {
        biased;
        _ = runtime.wait_stopped() => (false, None),
        _ = interrupt.recv() => (true, None),
        _ = terminate.recv() => (true, None),
        result = &mut server => (true, Some(result)),
        () = sweep_deadlines(&app), if app.storage.hub_mode() == HubMode::Live => (false, None),
    };
    app.stop();
    app.bridge.begin_shutdown();
    let _ = stop_http.send(());

    let (server_result, cleanup_result) = tokio::join!(
        async {
            match already_stopped {
                Some(result) => result,
                None => server.await,
            }
        },
        drain_bridge(&app, writer_healthy),
    );
    if !writer_healthy {
        return Err("Hub database writer stopped unexpectedly".into());
    }
    server_result?;
    cleanup_result?;
    Ok(())
}

// The first tick handles missed deadlines after a restart. Each chunk returns
// the writer to its normal scheduling loop, even with a large overdue backlog.
async fn sweep_deadlines(app: &AppState) {
    const BATCH: usize = 32;
    let mut timer = tokio::time::interval(Duration::from_secs(10));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        timer.tick().await;
        while app.storage.has_active_executions() {
            let stopping = app.shutdown_receiver();
            let result = app
                .storage
                .execute_work(0, move |tx| {
                    if *stopping.borrow() {
                        return Ok(0);
                    }
                    tx.expire_deadlines(BATCH)
                        .map_err(WriteTxError::<std::convert::Infallible>::from)
                })
                .await;
            match result {
                Ok(BATCH) => {}
                Ok(_) => break,
                Err(WriteError::Storage(
                    StorageError::ActorStopped | StorageError::ShuttingDown,
                )) => return,
                // A short burst filling the work lane should not cost another
                // entire ten-second interval. Keep the priority lane free.
                Err(WriteError::Storage(StorageError::Overloaded)) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(error) => {
                    tracing::warn!(%error, "Could not settle expired executions");
                    break;
                }
            }
        }
    }
}

async fn drain_bridge(app: &AppState, writer_healthy: bool) -> CommandResult {
    let barrier = if writer_healthy {
        app.storage.work_barrier().await
    } else {
        Ok(())
    };
    let can_flush_receipts = writer_healthy && barrier.is_ok();
    if tokio::time::timeout(
        Duration::from_secs(2),
        app.bridge.shutdown_graceful(can_flush_receipts),
    )
    .await
    .is_err()
    {
        tracing::warn!("Bridge shutdown deadline elapsed");
    }
    barrier?;
    Ok(())
}

#[cfg(test)]
mod tests {
    mod shutdown;

    use super::*;

    #[test]
    fn restore_requires_both_source_paths_and_accepts_settings() -> CommandResult {
        for flag in ["--snapshot", "--master-key"] {
            assert!(matches!(
                Cli::try_parse_from(["efferian-hub", "restore", flag, "source"]),
                Err(error) if error.kind() == ErrorKind::MissingRequiredArgument
            ));
        }
        let parsed = Cli::try_parse_from([
            "efferian-hub",
            "restore",
            "--snapshot",
            "backup",
            "--master-key",
            "key",
            "--config",
            "config.toml",
            "--max-active-tokens-per-principal",
            "5",
        ])?;
        let Command::Restore {
            settings,
            snapshot,
            master_key,
            recovery_admin_name,
            admin_token_out,
        } = parsed.command
        else {
            return Err("expected restore subcommand".into());
        };
        assert_eq!(snapshot, PathBuf::from("backup"));
        assert_eq!(master_key, PathBuf::from("key"));
        assert_eq!(settings.config, Some(PathBuf::from("config.toml")));
        assert_eq!(settings.max_active_tokens_per_principal, Some(5));
        assert_eq!(recovery_admin_name, "recovery-admin");
        assert_eq!(admin_token_out, PathBuf::from("-"));
        Ok(())
    }

    #[test]
    fn serve_parses_csv_allowed_hosts_and_allowed_origins_without_panicking()
    -> Result<(), Box<dyn std::error::Error>> {
        let parsed = Cli::try_parse_from([
            "efferian-hub",
            "serve",
            "--state-dir",
            "/tmp/state",
            "--listen",
            "0.0.0.0:8080",
            "--allowed-hosts",
            "hub.example:443,[::1]:8080",
            "--allowed-origins",
            "https://console.example:443,http://app.example:80",
        ])?;
        let Command::Serve {
            allowed_hosts,
            allowed_origins,
            ..
        } = parsed.command
        else {
            return Err("expected serve subcommand".into());
        };
        assert_eq!(
            allowed_hosts.map(|list| list.0),
            Some(vec!["hub.example:443".parse()?, "[::1]:8080".parse()?,])
        );
        assert_eq!(
            allowed_origins.map(|list| list.0),
            Some(vec![
                "https://console.example".parse()?,
                "http://app.example".parse()?,
            ])
        );

        let single = Cli::try_parse_from([
            "efferian-hub",
            "serve",
            "--allowed-hosts",
            "hub.example:443",
            "--allowed-origins",
            "https://console.example",
        ])?;
        assert!(matches!(
            single.command,
            Command::Serve {
                allowed_hosts: Some(_),
                allowed_origins: Some(_),
                ..
            }
        ));

        for bad in [
            [
                "efferian-hub",
                "serve",
                "--allowed-hosts",
                "hub.example:0443",
            ],
            ["efferian-hub", "serve", "--allowed-hosts", "hub.example,"],
            [
                "efferian-hub",
                "serve",
                "--allowed-origins",
                "https://console.example/",
            ],
        ] {
            assert!(Cli::try_parse_from(bad).is_err(), "{bad:?}");
        }
        Ok(())
    }
}
