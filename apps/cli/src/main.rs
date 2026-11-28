use std::{io, path::PathBuf, process::ExitCode};

use clap::{Parser, Subcommand};
use efferian_client::{ClientError, HubClient};
use efferian_platform::PlatformError;

mod apply;
mod config;
mod execute;
mod operator;
mod support;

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
    /// Select human-readable text or machine-readable JSON.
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
    /// Manage external upstreams.
    #[command(subcommand)]
    Upstream(operator::UpstreamCommand),
    /// Manage account credentials and bindings.
    #[command(subcommand)]
    Account(operator::AccountCommand),
    /// Manage tool definitions.
    #[command(subcommand)]
    Tool(operator::ToolCommand),
    /// Manage tool profiles and editions.
    #[command(subcommand)]
    Profile(operator::ProfileCommand),
    /// Manage principals.
    #[command(subcommand)]
    Principal(operator::PrincipalCommand),
    /// Issue and manage API tokens.
    #[command(subcommand)]
    Token(operator::TokenCommand),
    /// Manage authorization grants.
    #[command(subcommand)]
    Grant(operator::GrantCommand),
    /// Apply a declarative YAML manifest.
    Apply(apply::ApplyArgs),
    /// Discover published tools in a profile.
    Tools(execute::ToolsArgs),
    /// Invoke a published tool.
    Call(execute::CallArgs),
    /// Inspect and cancel executions.
    #[command(subcommand)]
    Execution(execute::ExecutionCommand),
    /// Read or follow events.
    Events(execute::EventsArgs),
}

struct Runtime {
    client: HubClient,
    context: Context,
    output: Output,
}

impl Runtime {
    fn profile<'a>(&'a self, explicit: Option<&'a str>) -> Result<&'a str> {
        explicit
            .or(self.context.default_profile.as_deref())
            .ok_or_else(|| {
                CliError::message("select a profile with --profile or context set-profile")
            })
    }
}

impl Cli {
    async fn run(self) -> Result<()> {
        let store = ContextStore::locate(self.config_dir)?;
        match self.command {
            Command::Auth(command) => {
                store
                    .auth(command, self.context.as_deref(), self.output)
                    .await
            }
            Command::Context(command) => {
                store
                    .context(command, self.context.as_deref(), self.output)
                    .await
            }
            command => {
                let (context, client) = store.connect(self.context.as_deref())?;
                let runtime = Runtime {
                    client,
                    context,
                    output: self.output,
                };
                command.run_connected(&runtime).await
            }
        }
    }
}

impl Command {
    async fn run_connected(self, runtime: &Runtime) -> Result<()> {
        match self {
            Self::Status => operator::status(runtime).await,
            Self::Node(command) => command.run(runtime).await,
            Self::Upstream(command) => command.run(runtime).await,
            Self::Account(command) => command.run(runtime).await,
            Self::Tool(command) => command.run(runtime).await,
            Self::Profile(command) => command.run(runtime).await,
            Self::Principal(command) => command.run(runtime).await,
            Self::Token(command) => command.run(runtime).await,
            Self::Grant(command) => command.run(runtime).await,
            Self::Apply(args) => apply::run(args, runtime).await,
            Self::Tools(args) => execute::tools(runtime, args).await,
            Self::Call(args) => execute::call(runtime, args).await,
            Self::Execution(command) => execute::execution(runtime, command).await,
            Self::Events(args) => execute::events(runtime, args).await,
            Self::Auth(_) | Self::Context(_) => {
                Err(CliError::message("expected a connected command"))
            }
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    if rustls::crypto::ring::default_provider()
        .install_default()
        .is_err()
    {
        eprintln!("error: a TLS provider was already installed at startup");
        return ExitCode::FAILURE;
    }

    match Cli::parse().run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
