use std::{io, path::PathBuf, process::ExitCode, time::Duration};

use clap::{Parser, Subcommand, error::ErrorKind};
use efferian_client::{ClientError, HubClient};
use efferian_platform::PlatformError;

mod config;
mod events;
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
    Message(String),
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
}

#[derive(Parser)]
#[command(name = "efferian", version, about = "Operate an Efferian Hub")]
struct Cli {
    /// Select a named context for this command.
    #[arg(long, global = true)]
    context: Option<String>,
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
}

impl Cli {
    async fn run(self) -> Result<()> {
        let selected = self.context.as_deref();
        let store = || ContextStore::locate(self.config_dir.clone());
        let connect = || -> Result<Runtime> {
            let (context, client) = store()?.connect(selected)?;
            Ok(Runtime {
                client,
                context,
                output: self.output,
            })
        };
        match self.command {
            Command::Check { file } => source::check(&file, self.output),
            Command::Auth(command) => store()?.auth(command, selected, self.output).await,
            Command::Context(command) => store()?.context(command, selected, self.output).await,
            Command::Status => operator::status(&connect()?).await,
            Command::Node(command) => command.run(&connect()?).await,
            Command::Principal(command) => command.run(&connect()?).await,
            Command::Token(command) => command.run(&connect()?).await,
            Command::Account(command) => command.run(&connect()?).await,
            Command::Plan(args) => args.run(&connect()?).await,
            Command::Stage(args) => args.run(&connect()?).await,
            Command::Test(args) => args.run(&connect()?).await,
            Command::Profile(command) => command.run(&connect()?).await,
            Command::Publish(args) => args.run(&connect()?).await,
            Command::Upstream(command) => command.run(&connect()?).await,
            Command::Execution(command) => command.run(&connect()?).await,
            Command::Events(args) => args.run(&connect()?.client).await,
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
            efferian_platform::stderr::write_stderr_bounded(
                &error.to_string(),
                Duration::from_millis(100),
            );
            return ExitCode::from(2);
        }
    };
    if let Command::Check { file } = cli.command {
        return match source::check(&file, cli.output) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                efferian_platform::stderr::write_stderr_bounded(
                    &format!("error: {error}\n"),
                    Duration::from_millis(100),
                );
                ExitCode::FAILURE
            }
        };
    }
    if rustls::crypto::ring::default_provider()
        .install_default()
        .is_err()
    {
        efferian_platform::stderr::write_stderr_bounded(
            "error: a TLS provider was already installed at startup\n",
            Duration::from_millis(100),
        );
        return ExitCode::FAILURE;
    }
    let runtime = match std::panic::catch_unwind(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    }) {
        Ok(Ok(runtime)) => runtime,
        Ok(Err(error)) => {
            efferian_platform::stderr::write_stderr_bounded(
                &format!("error: {error}\n"),
                Duration::from_millis(100),
            );
            return ExitCode::FAILURE;
        }
        Err(_) => {
            efferian_platform::stderr::write_stderr_bounded(
                "error: failed to start CLI async runtime\n",
                Duration::from_millis(100),
            );
            return ExitCode::FAILURE;
        }
    };

    match runtime.block_on(cli.run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            efferian_platform::stderr::write_stderr_bounded(
                &format!("error: {error}\n"),
                Duration::from_millis(100),
            );
            ExitCode::FAILURE
        }
    }
}
