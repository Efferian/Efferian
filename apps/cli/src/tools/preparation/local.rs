//! Additional restrictions for local preparation. Planning, revision writes
//! and the prepared file all use the same path as an explicit plan and stage.

use std::{
    ffi::OsStr,
    fs, io,
    num::NonZeroU64,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

use efferian_protocol::{NodeId, TargetSelector, ToolId, ToolPins};
use serde::Serialize;

use super::{Destination, Failure, Snapshot, plan, stage};
use crate::{
    CliError, Result, Runtime,
    source::{self, Operation, OperationBody},
    support::{read_private_bounded_with_id, read_single_link_regular_file_with_id},
    tools::artifacts::absolute_name,
};

pub(crate) struct LocalPreparation {
    file: PathBuf,
    out: Destination,
    config_dir: PathBuf,
    snapshot: Snapshot,
}

#[derive(Serialize)]
pub(crate) struct LocalStage {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prepared: Option<PathBuf>,
    pub entries: Vec<Reference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failed_position: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failed_slug: Option<String>,
    #[serde(skip)]
    pub(crate) failure: Option<CliError>,
}

#[derive(Serialize)]
pub(crate) struct Reference {
    slug: String,
    tool_id: ToolId,
    tool_version: NonZeroU64,
    definition_digest: String,
    pins: ToolPins,
}

impl LocalStage {
    pub fn is_success(&self) -> bool {
        self.error.is_none()
    }
}

impl LocalPreparation {
    /// Validate the complete deployment before creating an installation or
    /// asking the Hub for an enrollment ticket. No target ID is invented here.
    pub fn check(file: &Path, out: &Path, config_dir: &Path, node: Option<NodeId>) -> Result<Self> {
        let file = local_name(file, config_dir)?;
        let _ = local_name(out, config_dir)?;
        let own = |ids: &[NodeId]| node.is_some_and(|id| ids == [id]);
        let snapshot = load(&file, config_dir, |operation| {
            let OperationBody::Managed(source) = &operation.body else {
                return Err(CliError::message(
                    "use the local tag or the single enrolled local node",
                ));
            };
            let allowed = match source.definition.spec.target_selector() {
                Some(TargetSelector::Tag { tag }) => tag == "local",
                Some(TargetSelector::Fixed { node_ids }) => own(node_ids),
                None => false,
            };
            if !allowed
                || source
                    .pinned_node_ids
                    .as_deref()
                    .is_some_and(|ids| !own(ids))
            {
                return Err(CliError::message(
                    "use the local tag or the single enrolled local node",
                ));
            }
            Ok(())
        })?;
        Ok(Self {
            file,
            out: reserve_local_out(out, config_dir)?,
            config_dir: config_dir.to_owned(),
            snapshot,
        })
    }

    /// Re-verify reserved deployment and output paths once `config_dir` exists
    /// on disk so filesystem-level canonical equivalence (such as NFC/NFD
    /// normalization on casefold filesystems) fails before creating `local/` or
    /// starting services.
    pub fn recheck_config_dir(&self, config_dir: &Path) -> Result<()> {
        check_path(&self.file, config_dir)?;
        check_path(self.out.target(), config_dir)?;
        self.out.check_available()
    }

    pub async fn stage(self, runtime: &Runtime, node: NodeId) -> Result<LocalStage> {
        let planned = plan(runtime, &self.file, &self.out, self.snapshot).await?;
        if planned
            .entries
            .iter()
            .any(|entry| !matches!(&entry.pins, ToolPins::Managed { node_ids, .. } if node_ids == &[node]))
        {
            return Err(CliError::message(
                "every operation must resolve to the single local node",
            ));
        }
        // The shared stage preflight compares every pin again before any PUT.
        // The SDK also checks the receipt against these same immutable pins.
        let snapshot = load(&self.file, &self.config_dir, |_| Ok(()))?;
        planned.verify_snapshot(&snapshot)?;
        let target = self.out.target().to_owned();
        let staged = stage(runtime, &self.file, self.out, planned, snapshot).await?;
        let (error, failed_position, failed_slug, failure) = match staged.failure {
            Some(Failure::Write {
                position,
                slug,
                error,
            }) => (
                Some("stage_failed"),
                Some(position),
                Some(slug),
                Some(error),
            ),
            Some(Failure::DuplicateToolId {
                position,
                slug,
                tool_id,
            }) => (
                Some("stage_failed"),
                Some(position),
                Some(slug),
                Some(CliError::message(format!(
                    "Hub returned duplicate tool_id {tool_id}"
                ))),
            ),
            Some(Failure::Publish(error)) => (Some("publish_failed"), None, None, Some(error)),
            None => (None, None, None, None),
        };
        Ok(LocalStage {
            prepared: error.is_none().then_some(target),
            entries: staged
                .document
                .entries
                .into_iter()
                .map(|entry| Reference {
                    slug: entry.slug,
                    tool_id: entry.tool_id,
                    tool_version: entry.tool_version,
                    definition_digest: entry.definition_digest,
                    pins: entry.pins,
                })
                .collect(),
            error,
            failed_position,
            failed_slug,
            failure,
        })
    }
}

pub(in crate::tools) fn check_local_path(path: &Path, config_dir: &Path) -> Result<PathBuf> {
    local_name(path, config_dir)
}

fn read_local_file(
    input: &Path,
    config_dir: &Path,
    read: impl FnOnce(&Path) -> Result<(efferian_protocol::ZeroizingBytes, (u64, u64))>,
) -> Result<(efferian_protocol::ZeroizingBytes, (u64, u64))> {
    read_local_file_with_hooks(input, config_dir, read, || Ok(()), || Ok(()))
}

fn read_local_file_with_hooks(
    input: &Path,
    config_dir: &Path,
    read: impl FnOnce(&Path) -> Result<(efferian_protocol::ZeroizingBytes, (u64, u64))>,
    after_pre: impl FnOnce() -> io::Result<()>,
    after_read: impl FnOnce() -> io::Result<()>,
) -> Result<(efferian_protocol::ZeroizingBytes, (u64, u64))> {
    let pre = fs::symlink_metadata(input)?;
    if !pre.file_type().is_file() {
        return Err(CliError::message("expected a regular file"));
    }
    let pre_id = (pre.dev(), pre.ino());
    after_pre()?;
    let path = fs::canonicalize(input)?;
    if dir_id(&path)? != Some(pre_id) {
        return Err(CliError::message(
            "deployment paths conflict with configuration",
        ));
    }
    check_path(&path, config_dir)?;
    let (bytes, id) = read(&path)?;
    after_read()?;
    let post = fs::symlink_metadata(input)?;
    if !post.file_type().is_file() {
        return Err(CliError::message("expected a regular file"));
    }
    if post.nlink() != 1
        || id != pre_id
        || (post.dev(), post.ino()) != id
        || fs::canonicalize(input)? != path
        || dir_id(&path)? != Some(id)
    {
        return Err(CliError::message(
            "deployment paths conflict with configuration",
        ));
    }
    check_path(&path, config_dir)?;
    Ok((bytes, id))
}

pub(in crate::tools) fn read_local_input(
    input: &Path,
    config_dir: &Path,
    limit: u64,
) -> Result<(efferian_protocol::ZeroizingBytes, (u64, u64))> {
    read_local_file(input, config_dir, |path| {
        read_single_link_regular_file_with_id(path, limit)
    })
}

pub(in crate::tools) fn read_local_private_input(
    input: &Path,
    config_dir: &Path,
    limit: u64,
) -> Result<efferian_protocol::ZeroizingBytes> {
    check_local_path(input, config_dir)?;
    read_local_file(input, config_dir, |path| {
        read_private_bounded_with_id(path, limit)
    })
    .map(|(bytes, _)| bytes)
}

pub(in crate::tools) fn reserve_local_out(out: &Path, config_dir: &Path) -> Result<Destination> {
    let checked = local_name(out, config_dir)?;
    let reserved = Destination::reserve(&checked)?;
    check_path(reserved.target(), config_dir)?;
    reserved.check_available()?;
    Ok(reserved)
}

pub(super) fn load_local_snapshot(file: &Path, config_dir: &Path) -> Result<Snapshot> {
    load(file, config_dir, |_| Ok(()))
}

fn local_name(path: &Path, config_dir: &Path) -> Result<PathBuf> {
    let path = absolute_name(path)?;
    if path.to_str().is_none() {
        return Err(CliError::message("expected a UTF-8 path"));
    }
    check_path(&path, config_dir)?;
    Ok(path)
}

fn dir_id(path: &Path) -> io::Result<Option<(u64, u64)>> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(Some((metadata.dev(), metadata.ino()))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn check_path_once(path: &Path, config_dir: &Path) -> io::Result<bool> {
    // Direct lexical check closes exact-spelling races even if `config_dir` is
    // concurrently deleted and recreated between stat calls.
    if config_dir.starts_with(path) || path.starts_with(config_dir) {
        return Ok(true);
    }

    // Resolve the deepest existing ancestor of `config_dir` and its remaining
    // tail so casefold/APFS aliases that preserve alternate spelling still
    // match by (dev, ino) rather than lexical prefix alone.
    let mut cfg_missing_rev = Vec::new();
    let mut cfg_anchor = None;
    for ancestor in config_dir.ancestors() {
        if let Some(id) = dir_id(ancestor)? {
            cfg_anchor = Some((ancestor, id));
            break;
        }
        if let Some(name) = ancestor.file_name() {
            cfg_missing_rev.push(name);
        }
    }
    let Some((cfg_anchor, cfg_anchor_id)) = cfg_anchor else {
        return Ok(true);
    };
    cfg_missing_rev.reverse();
    let cfg_missing = cfg_missing_rev;

    let mut cfg_ancestors = Vec::new();
    for ancestor in cfg_anchor.ancestors() {
        let metadata = fs::metadata(ancestor)?;
        cfg_ancestors.push((metadata.dev(), metadata.ino()));
    }
    let local_id = if cfg_missing.is_empty() {
        dir_id(&config_dir.join("local"))?
    } else {
        None
    };

    if let Some(path_id) = dir_id(path)?
        && (cfg_ancestors.contains(&path_id) || local_id == Some(path_id))
    {
        return Ok(true);
    }

    for ancestor in path.ancestors() {
        let Some(anc_id) = dir_id(ancestor)? else {
            continue;
        };
        if local_id == Some(anc_id) {
            return Ok(true);
        }
        if anc_id != cfg_anchor_id {
            continue;
        }
        if cfg_missing.is_empty() {
            // `config_dir` already exists and `ancestor` is `config_dir`
            // itself: reject every path inside it regardless of filename
            // casing or Unicode casefold ligatures.
            return Ok(true);
        }
        let Ok(rel) = path.strip_prefix(ancestor) else {
            continue;
        };
        let rel_parts: Vec<&OsStr> = rel
            .components()
            .filter_map(|component| match component {
                Component::Normal(part) => Some(part),
                _ => None,
            })
            .collect();
        let overlap_len = rel_parts.len().min(cfg_missing.len());
        if rel_parts[..overlap_len] == cfg_missing[..overlap_len] {
            return Ok(true);
        }
    }

    // Confirm the anchor did not disappear, change inode, or get created while
    // scanning `path`'s ancestors; otherwise retry via `check_path`.
    if dir_id(cfg_anchor)? != Some(cfg_anchor_id)
        || (!cfg_missing.is_empty() && dir_id(&cfg_anchor.join(cfg_missing[0]))?.is_some())
        || (cfg_missing.is_empty() && dir_id(&config_dir.join("local"))? != local_id)
    {
        return Err(io::Error::from(io::ErrorKind::NotFound));
    }
    Ok(false)
}

fn check_path(path: &Path, config_dir: &Path) -> Result<()> {
    const RETRIES: u8 = 32;
    let mut attempt = 0u8;
    loop {
        match check_path_once(path, config_dir) {
            Ok(true) => {
                return Err(CliError::message(
                    "deployment paths conflict with configuration",
                ));
            }
            Ok(false) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound && attempt < RETRIES => {
                attempt += 1;
            }
            Err(_) => {
                return Err(CliError::message(
                    "deployment paths conflict with configuration",
                ));
            }
        }
    }
}

fn load(
    file: &Path,
    config_dir: &Path,
    check_operation: impl FnMut(&Operation) -> Result<()>,
) -> Result<Snapshot> {
    // A Script reads arbitrary text as code. Reject symlinks, check every
    // resolved reference against private config, and enforce single-link
    // regular files on the open O_NOFOLLOW descriptor.
    source::load_snapshot_with(
        file,
        &|input, limit| read_local_input(input, config_dir, limit),
        check_operation,
    )
}

#[cfg(test)]
mod tests;
