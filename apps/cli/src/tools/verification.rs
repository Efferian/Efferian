//! Every consumer of a prepared file checks the same local snapshot. Current
//! Hub state is checked only for the revisions actually used by the command.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use efferian_protocol::{
    AccountId, AccountPin, AccountTarget, ToolId, ToolPins, UpstreamId, is_sha256_hex,
};

use super::artifacts::{Document, Prepared, Verified, managed_review_digest};
use crate::{
    CliError, Context, Result,
    source::{self, ManagedSource, Operation, OperationBody, SourceSummary},
};

impl Document<Prepared> {
    pub fn verify(path: &Path, context: &Context) -> Result<Verified> {
        Self::verify_and_visit(path, context, |_, _| {})
    }

    pub fn select_test(
        path: &Path,
        context: &Context,
        slug: &str,
    ) -> Result<(Prepared, ManagedSource)> {
        let mut selected = None;
        let mut verified = Self::verify_and_visit(path, context, |index, op| {
            if op.slug == slug {
                selected = Some((index, op.body));
            }
        })?;
        match selected {
            Some((index, OperationBody::Managed(source))) => {
                Ok((verified.entries.swap_remove(index), *source))
            }
            Some((_, OperationBody::Upstream(_))) => {
                Err(CliError::message("test requires a managed operation"))
            }
            None => Err(CliError::message(
                "tool is absent from the prepared deployment",
            )),
        }
    }

    fn verify_and_visit(
        path: &Path,
        context: &Context,
        mut visit: impl FnMut(usize, Operation),
    ) -> Result<Verified> {
        let (document, deployment) = Self::load_header(path, context, None)?;
        let fingerprint = document.fingerprint.clone();
        let verified = document.checked()?;
        let mut links = Links::default();
        let mut matches = true;
        let mut count = 0;
        let current = source::visit_operations(&deployment, |operation| {
            let index = count;
            count += 1;
            matches &= verified
                .entries
                .get(index)
                .is_some_and(|entry| links.matches(entry, &operation));
            if matches {
                visit(index, operation);
            }
            Ok(())
        })?;
        if current != fingerprint {
            return Err(CliError::message(
                "deployment changed. Run plan and stage again",
            ));
        }
        if !matches || count != verified.entries.len() {
            return Err(CliError::message(
                "prepared revision does not match the deployment",
            ));
        }
        Ok(verified)
    }
}

/// A slug resolves to exactly one ID within a deployment and vice versa.
/// Different methods on one upstream may have different contract digests.
#[derive(Default)]
struct Links<'a> {
    tools: BTreeSet<ToolId>,
    definitions: BTreeMap<&'a str, (&'a ToolPins, &'a str)>,
    accounts: BTreeMap<&'a str, (AccountPin, AccountTarget)>,
    account_slugs: BTreeMap<AccountId, &'a str>,
    upstreams: BTreeMap<&'a str, UpstreamId>,
    upstream_slugs: BTreeMap<UpstreamId, &'a str>,
    contracts: BTreeMap<(UpstreamId, &'a str), &'a str>,
    methods: BTreeMap<&'a str, &'a str>,
}

impl<'a> Links<'a> {
    fn matches(&mut self, entry: &'a Prepared, op: &Operation) -> bool {
        if entry.slug != op.slug
            || entry.account != op.account
            || entry.summary != op.summary
            || !is_sha256_hex(&entry.definition_digest)
            || !is_sha256_hex(&entry.review_digest)
            || !self.tools.insert(entry.tool_id)
            || self
                .definitions
                .insert(
                    &entry.definition_digest,
                    (&entry.pins, &entry.review_digest),
                )
                .is_some_and(|(pins, digest)| pins != &entry.pins || digest != entry.review_digest)
        {
            return false;
        }
        let target = match (&op.body, &entry.summary, &entry.pins) {
            (
                OperationBody::Managed(source),
                SourceSummary::Managed { .. },
                ToolPins::Managed { .. },
            ) => {
                if entry.example_digest.as_ref() != Some(&source.example_digest)
                    || !managed_review_digest(&source.definition)
                        .is_ok_and(|digest| digest == entry.review_digest)
                    || !entry
                        .pins
                        .fixed_digest(&source.definition, source.pinned_node_ids.as_deref())
                        .is_ok_and(|digest| digest == entry.definition_digest)
                {
                    return false;
                }
                AccountTarget::Managed {}
            }
            (
                OperationBody::Upstream(_),
                SourceSummary::Upstream {
                    upstream,
                    tool_name,
                    ..
                },
                ToolPins::Upstream {
                    upstream_id,
                    contract_digest,
                    ..
                },
            ) => {
                // The selected schema and annotations were hashed at stage.
                // Looking up today's catalog would change that evidence.
                if entry.example_digest.is_some()
                    || !is_sha256_hex(contract_digest)
                    || self
                        .upstreams
                        .insert(upstream, *upstream_id)
                        .is_some_and(|id| id != *upstream_id)
                    || self
                        .upstream_slugs
                        .insert(*upstream_id, upstream)
                        .is_some_and(|slug| slug != upstream)
                    || self
                        .contracts
                        .insert((*upstream_id, tool_name), contract_digest)
                        .is_some_and(|digest| digest != contract_digest)
                    || self
                        .methods
                        .insert(contract_digest, tool_name)
                        .is_some_and(|method| method != tool_name)
                {
                    return false;
                }
                AccountTarget::Upstream {
                    upstream_id: *upstream_id,
                }
            }
            _ => return false,
        };
        match (&entry.account, entry.pins.account()) {
            (Some(slug), Some(pin)) => {
                let binding = (pin, target);
                Some(pin.kind) == op.body.account_kind()
                    && self
                        .accounts
                        .insert(slug, binding)
                        .is_none_or(|old| old == binding)
                    && self
                        .account_slugs
                        .insert(pin.account_id, slug)
                        .is_none_or(|old| old == slug)
            }
            (None, None) => true,
            _ => false,
        }
    }
}
