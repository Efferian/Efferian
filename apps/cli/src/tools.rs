mod accounts;
mod artifacts;
mod preparation;
mod profiles;
mod test;
mod upstreams;
mod verification;

pub(crate) use accounts::AccountCommand;
pub(crate) use preparation::{PlanArgs, StageArgs};
pub(crate) use profiles::{ProfileCommand, PublishArgs};
pub(crate) use test::{ExecutionCommand, TestArgs};
pub(crate) use upstreams::UpstreamCommand;

use efferian_protocol::{MAX_API_BODY_BYTES, json_fits_byte_limit};

use crate::{CliError, Result};

fn check_body(slug: &str, action: &str, body: &impl serde::Serialize) -> Result<()> {
    if !json_fits_byte_limit(body, MAX_API_BODY_BYTES) {
        return Err(CliError::message(format!(
            "{slug}: {action} request exceeds the {MAX_API_BODY_BYTES}-byte limit"
        )));
    }
    Ok(())
}
