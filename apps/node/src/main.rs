use std::{
    io::{self, Write},
    process::ExitCode,
};

use clap::Parser;
use efferian_node::Cli;

#[tokio::main]
async fn main() -> ExitCode {
    if rustls::crypto::ring::default_provider()
        .install_default()
        .is_err()
    {
        let _ = writeln!(
            io::stderr().lock(),
            "a TLS provider was already installed at startup"
        );
        return ExitCode::FAILURE;
    }
    match efferian_node::run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "efferian-node: {error}");
            ExitCode::FAILURE
        }
    }
}
