use std::{io, path::PathBuf, process::ExitCode};

use clap::{Parser, Subcommand, error::ErrorKind};
use efferian_client::{ClientError, HubClient};
use efferian_platform::PlatformError;

mod config;
mod events;
mod local;
mod operator;
mod source;
mod support;
mod tools;

use config::{Context, ContextStore};
use support::Output;

type Result<T> = std::result::Result<T, CliError>;

#[derive(Debug, thiserror::Error)]
enum CliError {
    #[error("{0}")]
    Usage(&'static str),
    #[error("local operation failed")]
    Reported,
    #[error("{0}")]
    Message(String),
    #[error("{prefix}{}", if *include_detail { .source.diagnostic() } else { .source.to_string() })]
    Scoped {
        prefix: String,
        #[source]
        source: Box<CliError>,
        include_detail: bool,
    },
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error(transparent)]
    Platform(#[from] PlatformError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("could not encode command output")]
    Output(#[from] serde_json::Error),
}

impl CliError {
    fn message(message: impl Into<String>) -> Self {
        Self::Message(message.into())
    }

    fn scoped(prefix: impl Into<String>, source: Self) -> Self {
        Self::Scoped {
            prefix: prefix.into(),
            source: Box::new(source),
            include_detail: true,
        }
    }

    fn scoped_redacted(prefix: impl Into<String>, source: Self) -> Self {
        Self::Scoped {
            prefix: prefix.into(),
            source: Box::new(source),
            include_detail: false,
        }
    }

    fn diagnostic(&self) -> String {
        match self {
            Self::Client(client) => support::format_client_error(client),
            Self::Scoped {
                prefix,
                source,
                include_detail: true,
            } => format!("{prefix}{}", source.diagnostic()),
            Self::Scoped {
                prefix,
                source,
                include_detail: false,
            } => format!("{prefix}{source}"),
            _ => self.to_string(),
        }
    }

    fn client_error(&self) -> Option<&ClientError> {
        match self {
            Self::Client(client) => Some(client),
            Self::Scoped { source, .. } => source.client_error(),
            _ => None,
        }
    }
}

#[derive(Parser)]
#[command(name = "efferian", version, about = "Operate an Efferian Hub")]
struct Cli {
    /// Select a named context for this command (not used with `local`).
    #[arg(long, global = true)]
    context: Option<String>,
    /// Use the private local Hub instead of a named context (network commands only; not used with `local`, `auth`, `context`, or `check`).
    #[arg(long, global = true, conflicts_with = "context")]
    local: bool,
    /// Override the configuration directory.
    #[arg(long, global = true, value_name = "PATH")]
    config_dir: Option<PathBuf>,
    /// Select human-readable text or machine-readable JSON (credentials always print raw; events always print JSON/NDJSON).
    #[arg(short = 'o', long, global = true, value_enum, default_value = "text")]
    output: Output,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Manage a private loopback Hub and optional Node (does not use `--context` or `--local`).
    #[command(subcommand)]
    Local(local::Command),
    /// Authenticate and save a Hub context.
    #[command(subcommand)]
    Auth(config::AuthCommand),
    /// Manage named Hub contexts.
    #[command(subcommand)]
    Context(config::ContextCommand),
    /// Show your identity and available Hub status.
    Status,
    /// Enroll and manage nodes.
    #[command(subcommand)]
    Node(operator::NodeCommand),
    /// Manage principals.
    #[command(subcommand)]
    Principal(operator::PrincipalCommand),
    /// Issue and manage API tokens.
    #[command(subcommand)]
    Token(operator::TokenCommand),
    /// Validate an entire deployment offline, without opening a Hub context.
    Check {
        #[arg(short = 'f', long, value_name = "DEPLOYMENT")]
        file: PathBuf,
    },
    /// Resolve deployment targets and preview revisions without writing to the Hub.
    Plan(tools::PlanArgs),
    /// Stage revisions from a reviewed plan without executing or publishing them.
    Stage(tools::StageArgs),
    /// Run one prepared example on an exact node. This can have external effects.
    Test(tools::TestArgs),
    /// Review, inspect or disable one profile.
    #[command(subcommand)]
    Profile(tools::ProfileCommand),
    /// Publish exactly the edition reviewed with profile plan.
    Publish(tools::PublishArgs),
    /// Register an upstream or explicitly discover its tools.
    #[command(subcommand)]
    Upstream(tools::UpstreamCommand),
    /// Manage shared tool accounts.
    #[command(subcommand)]
    Account(tools::AccountCommand),
    /// Read the result of a tool test.
    #[command(subcommand)]
    Execution(tools::ExecutionCommand),
    /// Read or follow events.
    Events(events::EventsArgs),
}

struct Runtime {
    client: HubClient,
    context: Context,
    output: Output,
    local: bool,
    local_config_dir: Option<PathBuf>,
}

impl Cli {
    fn validate_usage(&self) -> Result<()> {
        if self.local
            && (self.context.is_some()
                || matches!(
                    self.command,
                    Command::Local(_)
                        | Command::Auth(_)
                        | Command::Context(_)
                        | Command::Check { .. }
                ))
        {
            return Err(CliError::Usage(
                "--local requires a network command without --context",
            ));
        }
        if matches!(self.command, Command::Local(_)) && self.context.is_some() {
            return Err(CliError::Usage("local management does not use --context"));
        }
        Ok(())
    }

    async fn run(self) -> Result<()> {
        self.validate_usage()?;
        let selected = self.context.as_deref();
        let store = || ContextStore::locate(self.config_dir.clone());
        let output = self.output;
        let connect = async || -> Result<Runtime> {
            if self.local {
                return local::connect(store()?.directory(), output).await;
            }
            let (context, client) = store()?.connect(selected)?;
            Ok(Runtime {
                client,
                context,
                output,
                local: false,
                local_config_dir: None,
            })
        };
        match self.command {
            Command::Local(command) => command.run(store(), output).await,
            Command::Check { file } => source::check(&file, output),
            Command::Auth(command) => store()?.auth(command, selected, output).await,
            Command::Context(command) => store()?.context(command, selected, output).await,
            Command::Status => operator::status(&connect().await?).await,
            Command::Node(command) => command.run(&connect().await?).await,
            Command::Principal(command) => command.run(&connect().await?).await,
            Command::Token(command) => command.run(&connect().await?).await,
            Command::Account(command) => command.run(&connect().await?).await,
            Command::Plan(args) => args.run(&connect().await?).await,
            Command::Stage(args) => args.run(&connect().await?).await,
            Command::Test(args) => args.run(&connect().await?).await,
            Command::Profile(command) => command.run(&connect().await?).await,
            Command::Publish(args) => args.run(&connect().await?).await,
            Command::Upstream(command) => command.run(&connect().await?).await,
            Command::Execution(command) => command.run(&connect().await?).await,
            Command::Events(args) => args.run(&connect().await?.client).await,
        }
    }
}

fn main() -> ExitCode {
    efferian_platform::stderr::install_panic_hook();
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
            support::write_stderr_safe(&error.to_string());
            return ExitCode::from(2);
        }
    };
    if let Err(CliError::Usage(reason)) = cli.validate_usage() {
        support::write_stderr_safe(&format!("error: {reason}\n"));
        return ExitCode::from(2);
    }
    if let Command::Check { file } = cli.command {
        return match source::check(&file, cli.output) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                support::write_stderr_safe(&format!("error: {error}\n"));
                ExitCode::FAILURE
            }
        };
    }
    if rustls::crypto::ring::default_provider()
        .install_default()
        .is_err()
    {
        support::write_stderr_safe("error: a TLS provider was already installed at startup\n");
        return ExitCode::FAILURE;
    }
    let runtime = match std::panic::catch_unwind(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    }) {
        Ok(Ok(runtime)) => runtime,
        Ok(Err(error)) => {
            support::write_stderr_safe(&format!("error: {error}\n"));
            return ExitCode::FAILURE;
        }
        Err(_) => {
            support::write_stderr_safe("error: failed to start CLI async runtime\n");
            return ExitCode::FAILURE;
        }
    };

    match runtime.block_on(cli.run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::Reported) => ExitCode::FAILURE,
        Err(CliError::Usage(reason)) => {
            support::write_stderr_safe(&format!("error: {reason}\n"));
            ExitCode::from(2)
        }
        Err(error) => {
            support::write_stderr_safe(&format!("error: {error}\n"));
            ExitCode::FAILURE
        }
    }
}
