use std::process::ExitCode;

use clap::Parser;
use efferian_node::Cli;

#[tokio::main]
async fn main() -> ExitCode {
    if rustls::crypto::ring::default_provider()
        .install_default()
        .is_err()
    {
        eprintln!("a TLS provider was already installed at startup");
        return ExitCode::FAILURE;
    }
    match efferian_node::run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("efferian-node: {error}");
            ExitCode::FAILURE
        }
    }
}
