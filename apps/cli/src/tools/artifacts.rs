use std::{
    fs::{self, File, OpenOptions, Permissions},
    io::{self, BufWriter, Write},
    num::NonZeroU64,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use efferian_protocol::{
    API_CONTRACT_VERSION, HistoryId, HubId, Outcome, ToolExpected, ToolId, ToolPins,
    deserialize_object, json_fits_byte_limit,
};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use uuid::Uuid;

use crate::{
    CliError, Context, Result,
    source::{MAX_DEPLOYMENT_BYTES, MAX_DEPLOYMENT_OPERATIONS, Source, SourceSummary},
    support::{present, read_regular_file},
};

pub(super) trait Entry {
    const KIND: &'static str;
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, bound(deserialize = "T: Deserialize<'de>"))]
pub(super) struct Document<T> {
    kind: String,
    contract_version: u32,
    hub_id: HubId,
    history_id: HistoryId,
    deployment: PathBuf,
    fingerprint: String,
    #[serde(deserialize_with = "read_entries")]
    pub entries: Vec<T>,
}

// Require named fields even where Serde would accept a positional array.
fn read_entries<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<T>, D::Error> {
    #[derive(Deserialize)]
    #[serde(transparent, bound(deserialize = "T: Deserialize<'de>"))]
    struct Object<T>(#[serde(deserialize_with = "deserialize_object")] T);

    let entries = Vec::<Object<T>>::deserialize(d)?;
    if !(1..=MAX_DEPLOYMENT_OPERATIONS).contains(&entries.len()) {
        return Err(serde::de::Error::custom("invalid number of entries"));
    }
    Ok(entries.into_iter().map(|object| object.0).collect())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Planned {
    pub slug: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub account: Option<String>,
    pub example_digest: String,
    #[serde(deserialize_with = "deserialize_object")]
    pub summary: SourceSummary,
    pub definition_digest: String,
    pub pins: ToolPins,
    pub expected: ToolExpected,
    pub change: Outcome,
    #[serde(deserialize_with = "efferian_protocol::deserialize_version")]
    pub proposed_version: NonZeroU64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    pub slug: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub account: Option<String>,
    pub example_digest: String,
    #[serde(deserialize_with = "deserialize_object")]
    pub summary: SourceSummary,
    pub definition_digest: String,
    pub pins: ToolPins,
    pub tool_id: ToolId,
    #[serde(deserialize_with = "efferian_protocol::deserialize_version")]
    pub tool_version: NonZeroU64,
}

impl Entry for Planned {
    const KIND: &'static str = "plan";
}

impl Entry for Prepared {
    const KIND: &'static str = "prepared";
}

impl<T: Entry> Document<T> {
    pub fn new(
        context: &Context,
        deployment: &Path,
        fingerprint: String,
        entries: Vec<T>,
        out: &Destination,
    ) -> Result<Self> {
        let deployment = absolute_name(deployment)?;
        let shared = deployment
            .components()
            .zip(out.dir.components())
            .take_while(|(a, b)| a == b)
            .count();
        let mut relative = PathBuf::new();
        for _ in out.dir.components().skip(shared) {
            relative.push("..");
        }
        relative.extend(deployment.components().skip(shared));
        Ok(Self {
            kind: T::KIND.to_owned(),
            contract_version: API_CONTRACT_VERSION,
            hub_id: context.hub_id,
            history_id: context.history_id,
            deployment: relative,
            fingerprint,
            entries,
        })
    }

    pub fn load(path: &Path, context: &Context, requested: Option<&Path>) -> Result<(Self, Source)>
    where
        T: DeserializeOwned,
    {
        let bytes = read_regular_file(path, MAX_DEPLOYMENT_BYTES as u64)?;
        let mut decoder = serde_json::Deserializer::from_slice(&bytes);
        let document: Self = deserialize_object(&mut decoder)
            .and_then(|value| decoder.end().map(|()| value))
            .map_err(|_| CliError::message("invalid plan or prepared file"))?;
        if document.kind != T::KIND
            || document.contract_version != API_CONTRACT_VERSION
            || document.hub_id != context.hub_id
            || document.history_id != context.history_id
            || !document.deployment.is_relative()
        {
            return Err(CliError::message(
                "file kind, contract, Hub, history or deployment path mismatch",
            ));
        }
        let deployment =
            crate::source::resolve_relative(parent(path), &document.deployment, "/deployment")?;
        if let Some(requested) = requested
            && absolute_name(requested)? != absolute_name(&deployment)?
        {
            return Err(CliError::message(
                "the plan points to a different deployment",
            ));
        }
        let source = crate::source::load(&deployment)?;
        if document.fingerprint != source.fingerprint
            || document.entries.len() != source.operations.len()
        {
            return Err(CliError::message(
                "deployment changed. Run plan and stage again",
            ));
        }
        Ok((document, source))
    }

    pub fn check_size(&self) -> Result<()>
    where
        T: Serialize,
    {
        if !json_fits_byte_limit(self, MAX_DEPLOYMENT_BYTES) {
            return Err(CliError::message("cannot encode the file within 16 MiB"));
        }
        Ok(())
    }
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

// Resolve the parent directory so relative paths compare the same deployment file.
fn absolute_name(path: &Path) -> Result<PathBuf> {
    if !crate::source::is_file_path_syntax(path) {
        return Err(CliError::message("expected a file name"));
    }
    let name = path
        .file_name()
        .ok_or_else(|| CliError::message("expected a file name"))?;
    Ok(fs::canonicalize(parent(path))?.join(name))
}

pub(super) struct Destination {
    dir: PathBuf,
    dir_file: Option<File>,
    target: PathBuf,
    temp: PathBuf,
    file: File,
}

impl Destination {
    // Surface common output failures before any mutation. The final link still
    // refuses replacement if another writer claims the name in the meantime.
    pub fn reserve(path: &Path) -> Result<Self> {
        let target = absolute_name(path)?;
        match fs::symlink_metadata(&target) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
            Ok(_) => {
                return Err(CliError::message(
                    "output path already exists. Choose a new --out path",
                ));
            }
        }
        let dir = parent(&target).to_path_buf();
        let dir_file = File::open(&dir)?;
        let temp = dir.join(format!(".efferian-{}.tmp", Uuid::now_v7()));
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temp)?;
        let output = Self {
            dir,
            dir_file: Some(dir_file),
            target,
            temp,
            file,
        };
        output.file.set_permissions(Permissions::from_mode(0o600))?;
        Ok(output)
    }

    pub fn publish(mut self, document: &Document<impl Entry + Serialize>) -> Result<()> {
        document.check_size()?;
        {
            let mut writer = BufWriter::new(&mut self.file);
            serde_json::to_writer(&mut writer, document)?;
            writer.flush()?;
        }
        self.file.sync_all()?;
        fs::hard_link(&self.temp, &self.target)?;
        let dir = self.dir_file.take();
        drop(self);
        if let Some(dir) = dir {
            dir.sync_all()?;
        }
        Ok(())
    }
}

impl Drop for Destination {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.temp);
    }
}
