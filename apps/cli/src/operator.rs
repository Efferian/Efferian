mod accounts;
mod catalog;
mod identity;
mod nodes;

pub(crate) use accounts::AccountCommand;
pub(crate) use catalog::{ProfileCommand, ToolCommand, UpstreamCommand};
pub(crate) use identity::{GrantCommand, PrincipalCommand, TokenCommand};
pub(crate) use nodes::NodeCommand;

use efferian_client::{AdminStatus, OwnIdentity};
use efferian_protocol::{PrincipalKind, problem::error_codes};
use serde::Serialize;

use crate::{Result, Runtime};

#[derive(Serialize)]
struct Status {
    identity: OwnIdentity,
    #[serde(skip_serializing_if = "Option::is_none")]
    admin_status: Option<AdminStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    admin_status_restriction: Option<String>,
}

pub(crate) async fn status(runtime: &Runtime) -> Result<()> {
    let identity = runtime.client.me().await?;
    let mut status = Status {
        identity,
        admin_status: None,
        admin_status_restriction: None,
    };
    if status.identity.principal.kind == PrincipalKind::Admin {
        match runtime.client.admin_status().await {
            Ok(admin) => status.admin_status = Some(admin),
            Err(error) => {
                let restriction = error.problem().filter(|problem| {
                    error.status().is_some_and(|status| status.as_u16() == 403)
                        && matches!(
                            problem.code.as_str(),
                            error_codes::TOKEN_NARROWED | error_codes::FORBIDDEN
                        )
                });
                match restriction {
                    Some(problem) => status.admin_status_restriction = Some(problem.code.clone()),
                    None => return Err(error.into()),
                }
            }
        }
    }
    runtime.output.print(&status)
}
