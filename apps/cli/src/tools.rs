mod accounts;
mod artifacts;
mod preparation;
mod test;

pub(crate) use accounts::AccountCommand;
pub(crate) use preparation::{PlanArgs, StageArgs};
pub(crate) use test::{ExecutionCommand, TestArgs};

use efferian_protocol::{
    MAX_API_BODY_BYTES, NodeId, TargetSelector, ToolDefinition, ToolPins, canonical_json_sha256,
    json_fits_byte_limit,
};

use crate::{CliError, Result};

fn check_body(slug: &str, action: &str, body: &impl serde::Serialize) -> Result<()> {
    if !json_fits_byte_limit(body, MAX_API_BODY_BYTES) {
        return Err(CliError::message(format!(
            "{slug}: {action} request exceeds the {MAX_API_BODY_BYTES}-byte limit"
        )));
    }
    Ok(())
}

// The Hub expands tags during planning. The frozen definition must still obey
// all local restrictions, including any narrower deployment-level selection.
fn fixed_digest(
    definition: &ToolDefinition,
    explicit: Option<&[NodeId]>,
    pins: &ToolPins,
) -> Result<String> {
    let invalid = || CliError::message("invalid target selection");
    let nodes = pins.node_ids.as_slice();
    let selector = TargetSelector::Fixed {
        node_ids: pins.node_ids.clone(),
    };
    selector.validate().map_err(|_| invalid())?;
    if !nodes.is_sorted() || explicit.is_some_and(|ids| ids != nodes) {
        return Err(invalid());
    }
    if let TargetSelector::Fixed { node_ids } =
        definition.spec.target_selector().ok_or_else(invalid)?
        && (nodes.iter().any(|id| !node_ids.contains(id))
            || (explicit.is_none() && nodes.len() != node_ids.len()))
    {
        return Err(invalid());
    }

    let mut fixed = definition.clone();
    fixed
        .spec
        .set_target_selector(selector)
        .map_err(|_| invalid())?;
    fixed
        .spec
        .set_account_id(pins.account.map(|pin| pin.account_id))
        .map_err(|_| invalid())?;
    canonical_json_sha256(&serde_json::to_value(fixed)?)
        .map_err(|_| CliError::message("could not hash the selected definition"))
}
