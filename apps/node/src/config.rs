use std::{
    env, fs,
    io::Read as _,
    path::{Path, PathBuf},
};

use clap::{Args, Parser, Subcommand};
use efferian_platform::{PlatformError, PrivateFs};
use efferian_protocol::{
    EgressPolicy, HistoryId, HubId, LocalId, MAX_NODE_CONCURRENT_EXECUTIONS, MAX_RUNTIME_MS,
    PlatformOs, RosterSyncPayload,
};
use serde::Deserialize;

use crate::{
    Error,
    storage::{DEFAULT_MAX_PAGE_COUNT, MAX_PAGE_COUNT},
};

#[derive(Parser)]
#[command(version, about)]
pub struct Cli {
    #[arg(long, global = true, hide = true, requires = "launch_id")]
    pub(crate) local_root: Option<PathBuf>,
    #[arg(long, global = true, hide = true, requires = "local_root")]
    pub(crate) launch_id: Option<LocalId>,
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    Enroll(Enroll),
    Serve(Serve),
}

#[derive(Args)]
pub(crate) struct Enroll {
    #[arg(long, env = "EFFERIAN_NODE_STATE_DIR")]
    pub state_dir: PathBuf,
    #[arg(long)]
    pub hub: String,
    #[arg(long)]
    pub hub_id: HubId,
    #[arg(long)]
    pub history_id: HistoryId,
    #[arg(
        long,
        required_unless_present = "token_file",
        conflicts_with = "token_file"
    )]
    pub token_stdin: bool,
    #[arg(long)]
    pub token_file: Option<PathBuf>,
    #[arg(long, env = "EFFERIAN_NODE_CA_CERT")]
    pub ca_cert: Option<PathBuf>,
    #[arg(long)]
    pub allow_insecure_http: bool,
    #[arg(long)]
    pub replace: bool,
    #[arg(long, requires = "replace")]
    pub allow_hub_url_change: bool,
}

#[derive(Args)]
pub(crate) struct Serve {
    #[arg(long)]
    state_dir: Option<PathBuf>,
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    ca_cert: Option<PathBuf>,
    #[arg(long)]
    allow_insecure_http: bool,
    #[arg(long)]
    allowed_cwd_root: Vec<PathBuf>,
    #[arg(long)]
    allowed_ssh_root: Vec<PathBuf>,
    #[arg(long)]
    forbidden_root: Vec<PathBuf>,
    #[arg(long)]
    ephemeral_dir: Option<PathBuf>,
}

impl Serve {
    pub fn managed(self, owner: &crate::local::Owner) -> Result<Settings, Error> {
        let state = owner.dir.root().join("node");
        if self
            .state_dir
            .as_ref()
            .is_none_or(|path| path.as_os_str() != state.as_os_str())
            || self.config.is_some()
            || self.ca_cert.is_some()
            || self.allow_insecure_http
            || !self.allowed_cwd_root.is_empty()
            || !self.allowed_ssh_root.is_empty()
            || !self.forbidden_root.is_empty()
            || self.ephemeral_dir.is_some()
        {
            return Err(Error::Invalid("invalid managed Node options"));
        }
        Settings::managed(
            state,
            owner.work_root.clone(),
            owner.config_dir()?.to_owned(),
        )
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsFile {
    state_dir: Option<PathBuf>,
    ephemeral_dir: Option<PathBuf>,
    ca_cert: Option<PathBuf>,
    allow_insecure_http: Option<bool>,
    allowed_cwd_roots: Option<Vec<PathBuf>>,
    allowed_ssh_roots: Option<Vec<PathBuf>>,
    forbidden_roots: Option<Vec<PathBuf>>,
    max_concurrent_executions: Option<u32>,
    max_runtime_ms: Option<u64>,
    max_page_count: Option<u32>,
    allow_identity_file: Option<bool>,
    allowed_egress_cidrs: Option<Vec<String>>,
    allow_insecure_http_egress: Option<bool>,
}

pub(crate) struct Settings {
    pub state_dir: PathBuf,
    pub ephemeral_dir: PathBuf,
    pub ca_cert: Option<PathBuf>,
    pub allow_insecure_http: bool,
    pub allowed_cwd_roots: Vec<PathBuf>,
    pub allowed_ssh_roots: Vec<PathBuf>,
    pub forbidden_roots: Vec<PathBuf>,
    pub max_concurrent: u32,
    pub max_runtime_ms: u64,
    pub max_page_count: u32,
    pub allow_identity_file: bool,
    pub egress: EgressPolicy,
    pub roster: RosterSyncPayload,
}

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

fn read_config_file(path: &Path) -> Result<String, Error> {
    let file = PrivateFs::open_regular_file_nonblocking(path).map_err(|error| match error {
        PlatformError::UnexpectedFileType { .. } => {
            Error::Invalid("Node configuration path must be a regular file")
        }
        other => Error::from(other),
    })?;
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(Error::Invalid(
            "Node configuration file exceeds the 1 MiB byte limit",
        ));
    }
    String::from_utf8(bytes).map_err(|_| Error::Invalid("invalid Node configuration file"))
}

impl Settings {
    fn managed(state_dir: PathBuf, work_root: PathBuf, config_dir: PathBuf) -> Result<Self, Error> {
        let ephemeral_dir = state_dir.join("ephemeral");
        let allowed_cwd_roots = canonical_roots(vec![work_root])?;
        let forbidden_roots = canonical_roots(vec![config_dir])?;
        let max_concurrent = 4;
        let max_runtime_ms = 300_000;
        let max_page_count = DEFAULT_MAX_PAGE_COUNT;
        let (egress, roster) = finalize_runtime(
            &allowed_cwd_roots,
            max_concurrent,
            max_runtime_ms,
            max_page_count,
            &[],
            false,
        )?;
        Ok(Self {
            state_dir,
            ephemeral_dir,
            ca_cert: None,
            allow_insecure_http: false,
            allowed_cwd_roots,
            allowed_ssh_roots: Vec::new(),
            forbidden_roots,
            max_concurrent,
            max_runtime_ms,
            max_page_count,
            allow_identity_file: false,
            egress,
            roster,
        })
    }

    pub fn load(args: Serve) -> Result<Self, Error> {
        let config = args.config.or_else(|| path_env("EFFERIAN_NODE_CONFIG"));
        let file: SettingsFile = match config {
            Some(path) => toml::from_str(&read_config_file(&path)?)
                .map_err(|_| Error::Invalid("invalid Node configuration file"))?,
            None => SettingsFile::default(),
        };
        let state_dir = required_path(
            args.state_dir
                .or_else(|| path_env("EFFERIAN_NODE_STATE_DIR"))
                .or(file.state_dir),
        )?;
        let ephemeral_dir = required_path(Some(
            args.ephemeral_dir
                .or_else(|| path_env("EFFERIAN_NODE_EPHEMERAL_DIR"))
                .or(file.ephemeral_dir)
                .unwrap_or_else(|| state_dir.join("ephemeral")),
        ))?;
        let ca_cert = args
            .ca_cert
            .or_else(|| path_env("EFFERIAN_NODE_CA_CERT"))
            .or(file.ca_cert);
        if let Some(path) = &ca_cert
            && path.as_os_str().is_empty()
        {
            return Err(Error::Invalid("empty CA certificate path"));
        }
        let allow_insecure_http =
            allow_plaintext(args.allow_insecure_http, file.allow_insecure_http)?;
        let allowed_cwd_roots = roots(
            args.allowed_cwd_root,
            "EFFERIAN_NODE_ALLOWED_CWD_ROOTS",
            file.allowed_cwd_roots,
        )?;
        let allowed_ssh_roots = roots(
            args.allowed_ssh_root,
            "EFFERIAN_NODE_ALLOWED_SSH_ROOTS",
            file.allowed_ssh_roots,
        )?;
        let forbidden_roots = roots(
            args.forbidden_root,
            "EFFERIAN_NODE_FORBIDDEN_ROOTS",
            file.forbidden_roots,
        )?;
        let max_concurrent = setting(
            "EFFERIAN_NODE_MAX_CONCURRENT_EXECUTIONS",
            file.max_concurrent_executions,
            4,
        )?;
        let max_runtime_ms = setting("EFFERIAN_NODE_MAX_RUNTIME_MS", file.max_runtime_ms, 300_000)?;
        let max_page_count = setting(
            "EFFERIAN_NODE_MAX_PAGE_COUNT",
            file.max_page_count,
            DEFAULT_MAX_PAGE_COUNT,
        )?;
        let allow_identity_file = setting(
            "EFFERIAN_NODE_ALLOW_IDENTITY_FILE",
            file.allow_identity_file,
            false,
        )?;
        let cidrs: Vec<String> = match env::var("EFFERIAN_NODE_ALLOWED_EGRESS_CIDRS") {
            Ok(value) => value.split(',').map(str::to_owned).collect(),
            Err(env::VarError::NotPresent) => file.allowed_egress_cidrs.unwrap_or_default(),
            Err(_) => return Err(Error::Invalid("invalid Node egress CIDRs")),
        };
        let insecure_egress = setting(
            "EFFERIAN_NODE_ALLOW_INSECURE_HTTP_EGRESS",
            file.allow_insecure_http_egress,
            false,
        )?;
        let (egress, roster) = finalize_runtime(
            &allowed_cwd_roots,
            max_concurrent,
            max_runtime_ms,
            max_page_count,
            &cidrs,
            insecure_egress,
        )?;
        Ok(Self {
            state_dir,
            ephemeral_dir,
            ca_cert,
            allow_insecure_http,
            allowed_cwd_roots,
            allowed_ssh_roots,
            forbidden_roots,
            max_concurrent,
            max_runtime_ms,
            max_page_count,
            allow_identity_file,
            egress,
            roster,
        })
    }
}

fn finalize_runtime(
    allowed_cwd_roots: &[PathBuf],
    max_concurrent: u32,
    max_runtime_ms: u64,
    max_page_count: u32,
    cidrs: &[String],
    insecure_egress: bool,
) -> Result<(EgressPolicy, RosterSyncPayload), Error> {
    if !(1..=MAX_NODE_CONCURRENT_EXECUTIONS).contains(&max_concurrent)
        || !(1..=MAX_RUNTIME_MS).contains(&max_runtime_ms)
        || !(64..=MAX_PAGE_COUNT).contains(&max_page_count)
    {
        return Err(Error::Invalid(
            "invalid Node capacity, runtime, or page limit",
        ));
    }
    let egress = EgressPolicy::from_cidrs(
        &cidrs.iter().map(String::as_str).collect::<Vec<_>>(),
        insecure_egress,
    )
    .map_err(|_| Error::Invalid("invalid Node egress policy"))?;
    let roster = RosterSyncPayload {
        platform_os: if cfg!(target_os = "macos") {
            PlatformOs::Macos
        } else {
            PlatformOs::Linux
        },
        platform_arch: env::consts::ARCH.to_owned(),
        allowed_cwd_roots: allowed_cwd_roots
            .iter()
            .map(|path| {
                path.to_str()
                    .map(str::to_owned)
                    .ok_or(Error::Invalid("cwd roots must use UTF-8"))
            })
            .collect::<Result<_, _>>()?,
        max_concurrent_executions: max_concurrent,
        active_execution_ids: Vec::new(),
        pending_receipt_count: 0,
    };
    roster
        .validate_wire()
        .map_err(|_| Error::Invalid("cwd roots exceed roster limits"))?;
    Ok((egress, roster))
}

pub(crate) fn allow_plaintext(cli: bool, file: Option<bool>) -> Result<bool, Error> {
    if cli {
        return Ok(true);
    }
    setting("EFFERIAN_NODE_ALLOW_INSECURE_HTTP", file, false)
}

fn path_env(name: &str) -> Option<PathBuf> {
    env::var_os(name).map(PathBuf::from)
}

fn setting<T: std::str::FromStr>(
    name: &'static str,
    file: Option<T>,
    default: T,
) -> Result<T, Error> {
    match env::var(name) {
        Ok(value) => value.parse().map_err(|_| Error::Invalid(name)),
        Err(env::VarError::NotPresent) => Ok(file.unwrap_or(default)),
        Err(_) => Err(Error::Invalid(name)),
    }
}

fn required_path(path: Option<PathBuf>) -> Result<PathBuf, Error> {
    path.filter(|path| !path.as_os_str().is_empty())
        .ok_or(Error::Invalid("missing or empty Node path"))
}

fn roots(cli: Vec<PathBuf>, key: &str, file: Option<Vec<PathBuf>>) -> Result<Vec<PathBuf>, Error> {
    let roots = if !cli.is_empty() {
        cli
    } else if let Some(value) = env::var_os(key) {
        env::split_paths(&value).collect()
    } else {
        file.unwrap_or_default()
    };
    canonical_roots(roots)
}

fn canonical_roots(roots: Vec<PathBuf>) -> Result<Vec<PathBuf>, Error> {
    let mut canonical = Vec::new();
    for root in roots {
        let path = fs::canonicalize(required_path(Some(root))?)?;
        if !path.is_dir() {
            return Err(Error::Invalid("Node root must be a directory"));
        }
        if !canonical.contains(&path) {
            canonical.push(path);
        }
    }
    Ok(canonical)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_rejects_fifo_and_oversize_files_without_blocking()
    -> Result<(), Box<dyn std::error::Error>> {
        struct TempDir(PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let dir = TempDir(std::env::temp_dir().join(format!(
            "efferian-node-config-guards-{}",
            efferian_protocol::NodeId::new()
        )));
        fs::create_dir_all(&dir.0)?;
        let fifo = dir.0.join("config.fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()?
                .success()
        );
        assert!(read_config_file(&fifo).is_err());

        let huge = dir.0.join("oversize.toml");
        fs::write(&huge, vec![b' '; (MAX_CONFIG_BYTES + 1) as usize])?;
        assert!(read_config_file(&huge).is_err());
        Ok(())
    }
}
