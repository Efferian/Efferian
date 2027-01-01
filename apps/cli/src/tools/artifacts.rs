use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions, Permissions},
    io::{self, BufWriter, Write},
    num::NonZeroU64,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use efferian_protocol::{
    API_CONTRACT_VERSION, HistoryId, HubId, Outcome, RevisionDetails, RevisionFields,
    ToolDefinition, ToolExpected, ToolId, ToolPins, canonical_json_sha256,
    compute_input_schema_sha256, deserialize_object, json_fits_byte_limit,
};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use uuid::Uuid;

use crate::{
    CliError, Context, Result,
    source::{MAX_DEPLOYMENT_BYTES, MAX_DEPLOYMENT_OPERATIONS, SourceSummary},
    support::{present, read_regular_file},
};

pub(super) trait Entry {
    const KIND: &'static str;
    const SEALED: bool;
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, bound(deserialize = "T: Deserialize<'de>"))]
pub(super) struct Document<T> {
    kind: String,
    contract_version: u32,
    hub_id: HubId,
    history_id: HistoryId,
    deployment: PathBuf,
    pub fingerprint: String,
    #[serde(deserialize_with = "read_entries")]
    pub entries: Vec<T>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    prepared_digest: Option<String>,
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
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub example_digest: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub context_approved: Option<bool>,
    #[serde(deserialize_with = "deserialize_object")]
    pub summary: SourceSummary,
    pub definition_digest: String,
    pub review_digest: String,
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
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub example_digest: Option<String>,
    #[serde(deserialize_with = "deserialize_object")]
    pub summary: SourceSummary,
    pub definition_digest: String,
    pub review_digest: String,
    pub pins: ToolPins,
    pub tool_id: ToolId,
    #[serde(deserialize_with = "efferian_protocol::deserialize_version")]
    pub tool_version: NonZeroU64,
}

// A definition digest covers private authoring data that the Hub omits from
// profile reports. Seal the public fields separately while the exact method
// is still available. Assigned IDs and target pins are checked directly.
pub(super) fn review_digest(
    input_schema_sha256: &str,
    runtime_ms: u64,
    max_output_bytes: Option<u32>,
    details: &RevisionDetails,
    field_digests: &BTreeMap<String, String>,
) -> Result<String> {
    let fields = serde_json::to_value((
        input_schema_sha256,
        runtime_ms,
        max_output_bytes,
        details,
        field_digests,
    ))?;
    canonical_json_sha256(&fields).map_err(|_| CliError::message("invalid review fields"))
}

pub(super) fn managed_review_digest(definition: &ToolDefinition) -> Result<String> {
    let invalid = || CliError::message("invalid managed review fields");
    let schema = definition.input_schema.as_ref().ok_or_else(invalid)?;
    let inputs = compute_input_schema_sha256(schema).map_err(|_| invalid())?;
    let fields = RevisionFields::project_managed(definition).map_err(|_| invalid())?;
    review_digest(
        &inputs,
        definition.spec.runtime_ms(),
        definition.spec.max_output_bytes(),
        &fields.details,
        &fields.field_digests,
    )
}

impl Entry for Planned {
    const KIND: &'static str = "plan";
    const SEALED: bool = false;
}

impl Entry for Prepared {
    const KIND: &'static str = "prepared";
    const SEALED: bool = true;
}

/// A checked reference list, without any of the executable inputs.
pub(super) struct Verified {
    pub entries: Vec<Prepared>,
    pub prepared_digest: String,
}

impl<T: Entry> Document<T> {
    pub fn new(
        context: &Context,
        deployment: &Path,
        fingerprint: String,
        entries: Vec<T>,
        out: &Destination,
    ) -> Result<Self> {
        Ok(Self {
            kind: T::KIND.to_owned(),
            contract_version: API_CONTRACT_VERSION,
            hub_id: context.hub_id,
            history_id: context.history_id,
            deployment: out.relative_path(deployment)?,
            fingerprint,
            entries,
            // The preview must charge the final digest before the first PUT.
            prepared_digest: T::SEALED.then(|| "0".repeat(64)),
        })
    }

    pub fn load_header(
        path: &Path,
        context: &Context,
        requested: Option<&Path>,
    ) -> Result<(Self, PathBuf)>
    where
        T: DeserializeOwned,
    {
        let document: Self = read_document(path, "invalid plan or prepared file")?;
        if document.kind != T::KIND
            || document.prepared_digest.is_some() != T::SEALED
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
        Ok((document, deployment))
    }

    pub fn check_size(&self) -> Result<()>
    where
        T: Serialize,
    {
        check_size(self)
    }
}

impl Document<Prepared> {
    fn compute_digest(&self) -> Result<String> {
        let mut value = serde_json::to_value(self)?;
        let object = value
            .as_object_mut()
            .ok_or_else(|| CliError::message("invalid prepared file"))?;
        object.remove("prepared_digest");
        canonical_json_sha256(&value)
            .map_err(|_| CliError::message("could not hash the prepared file"))
    }

    pub fn seal(&mut self) -> Result<()> {
        self.prepared_digest = Some(self.compute_digest()?);
        Ok(())
    }

    pub fn prepared_digest(&self) -> Option<&str> {
        self.prepared_digest.as_deref()
    }

    pub fn checked(self) -> Result<Verified> {
        let digest = self.compute_digest()?;
        if self.prepared_digest.as_deref() != Some(&digest) {
            return Err(CliError::message(
                "prepared digest mismatch. Run plan and stage again",
            ));
        }
        Ok(Verified {
            entries: self.entries,
            prepared_digest: digest,
        })
    }
}

pub(super) fn read_document<T: DeserializeOwned>(path: &Path, invalid: &'static str) -> Result<T> {
    let bytes = read_regular_file(path, MAX_DEPLOYMENT_BYTES as u64)?;
    let mut decoder = serde_json::Deserializer::from_slice(&bytes);
    deserialize_object(&mut decoder)
        .and_then(|value| decoder.end().map(|()| value))
        .map_err(|_| CliError::message(invalid))
}

fn check_size(document: &impl Serialize) -> Result<()> {
    if !json_fits_byte_limit(document, MAX_DEPLOYMENT_BYTES) {
        return Err(CliError::message("cannot encode the file within 16 MiB"));
    }
    Ok(())
}

pub(super) fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

// Resolve the parent directory so relative paths compare the same deployment file.
pub(super) fn absolute_name(path: &Path) -> Result<PathBuf> {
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

    pub fn relative_path(&self, path: &Path) -> Result<PathBuf> {
        let path = absolute_name(path)?;
        let shared = path
            .components()
            .zip(self.dir.components())
            .take_while(|(a, b)| a == b)
            .count();
        let mut relative = PathBuf::new();
        for _ in self.dir.components().skip(shared) {
            relative.push("..");
        }
        relative.extend(path.components().skip(shared));
        Ok(relative)
    }

    pub fn publish(mut self, document: &impl Serialize) -> Result<()> {
        check_size(document)?;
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
