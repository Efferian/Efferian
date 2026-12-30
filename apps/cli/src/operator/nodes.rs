use clap::Subcommand;
use efferian_client::{HubClient, MintEnrollment, MintReenrollment};
use efferian_protocol::{NodeId, validate::shell_quote};

use crate::{
    CliError, Result, Runtime,
    config::Context,
    support::{Pagination, duration_ms, write_token},
};

#[derive(Subcommand)]
pub(crate) enum NodeCommand {
    /// List visible nodes.
    List {
        #[command(flatten)]
        page: Pagination,
    },
    /// Show a node by ID.
    Get { id: NodeId },
    /// Issue a ticket to enroll a new node.
    Enroll {
        name: String,
        #[arg(long)]
        tag: Vec<String>,
        /// Ticket lifetime, with a unit such as 15m.
        #[arg(long, value_parser = duration_ms)]
        ttl: Option<i64>,
    },
    /// Issue a replacement ticket for an existing node.
    Reenroll {
        name_or_id: String,
        /// Ticket lifetime, with a unit such as 15m.
        #[arg(long, value_parser = duration_ms)]
        ttl: Option<i64>,
    },
    /// Revoke a node's credential.
    Revoke { id: NodeId },
    /// Permanently remove a revoked node.
    Rm { id: NodeId },
}

impl NodeCommand {
    pub(crate) async fn run(self, runtime: &Runtime) -> Result<()> {
        let client = &runtime.client;
        match self {
            Self::List { page } => {
                let nodes = page
                    .collect(async |query| client.list_nodes(&query).await)
                    .await?;
                runtime.output.print(&nodes)
            }
            Self::Get { id } => runtime.output.print(&client.get_node(id).await?),
            Self::Enroll { name, tag, ttl } => {
                let issued = client
                    .mint_enrollment(&MintEnrollment {
                        target_node_name: name,
                        tags: (!tag.is_empty()).then_some(tag),
                        ttl_ms: ttl,
                    })
                    .await?;
                write_token(issued.enrollment_token.expose_secret())?;
                enrollment_instructions(&runtime.context, false);
                Ok(())
            }
            Self::Reenroll { name_or_id, ttl } => {
                let id = node_id(client, &name_or_id).await?;
                let issued = client
                    .mint_reenrollment(id, &MintReenrollment { ttl_ms: ttl })
                    .await?;
                write_token(issued.enrollment_token.expose_secret())?;
                enrollment_instructions(&runtime.context, true);
                Ok(())
            }
            Self::Revoke { id } => {
                client.revoke_node(id).await?;
                runtime.output.done()
            }
            Self::Rm { id } => {
                client.delete_node(id).await?;
                runtime.output.done()
            }
        }
    }
}

async fn node_id(client: &HubClient, name_or_id: &str) -> Result<NodeId> {
    if let Ok(id) = name_or_id.parse() {
        return Ok(id);
    }
    let all_pages = Pagination {
        all: true,
        ..Pagination::default()
    };
    let nodes = all_pages
        .collect(async |query| client.list_nodes(&query).await)
        .await?;
    let mut matches = nodes.items.iter().filter(|node| node.name == name_or_id);
    match (matches.next(), matches.next()) {
        (Some(node), None) => Ok(node.node_id),
        (None, _) => Err(CliError::message(format!(
            "node {name_or_id:?} was not found"
        ))),
        (Some(_), Some(_)) => Err(CliError::message(format!(
            "more than one node is named {name_or_id:?}. Retry with a node ID",
        ))),
    }
}

fn enrollment_instructions(context: &Context, replace: bool) {
    let mut command = format!(
        "efferian-node enroll --state-dir ./node-state --hub {} --hub-id {} --history-id {} --token-stdin",
        shell_quote(&context.hub_url),
        shell_quote(&context.hub_id.to_string()),
        shell_quote(&context.history_id.to_string()),
    );
    if replace {
        command.push_str(" --replace");
    }
    if context.allow_insecure_http {
        command.push_str(" --allow-insecure-http");
    }
    use std::io::Write as _;
    let mut stderr = std::io::stderr();
    let _ = writeln!(
        stderr,
        "On the target host, run the following command and supply the ticket on stdin."
    );
    let _ = writeln!(stderr, "{command}");
    if context.ca_cert_pem.is_some() {
        let _ = writeln!(
            stderr,
            "Include --ca-cert PATH to the CA bundle on the target host."
        );
    }
}
