use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use clap::{Args, Subcommand};
use efferian_client::{ApiToken, HubClient};
use efferian_platform::{FileLock, PlatformError, PrivateFs};
use efferian_protocol::{HistoryId, HubId, validate::validate_slug};
use serde::{Deserialize, Serialize};
use uuid::{Uuid, Variant, Version};

use crate::{
    CliError, Result,
    support::{MAX_BEARER_BYTES, Output, not_found, parse_bearer, read_bearer, read_file},
};

const CONFIG_FILE: &str = "config.toml";
const CONFIG_FORMAT_VERSION: u32 = 2;
const LOCK_FILE: &str = "config.lock";
const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
const MAX_CA_BYTES: u64 = 1024 * 1024;
const CONFIG_LOCK_WAIT: Duration = Duration::from_secs(2);
const TOKEN_READ_ATTEMPTS: usize = 3;

#[derive(Subcommand)]
pub(crate) enum AuthCommand {
    /// Verify a credential and save the context.
    Login(LoginArgs),
}

#[derive(Args)]
pub(crate) struct LoginArgs {
    /// Hub base URL, optionally with a reverse proxy path prefix.
    #[arg(long)]
    hub: String,
    #[command(flatten)]
    token: LoginToken,
    /// Trust the certificates in this PEM bundle, in addition to public roots.
    #[arg(long, conflicts_with = "clear_ca_cert")]
    ca_cert: Option<PathBuf>,
    /// Discard the saved private CA bundle.
    #[arg(long)]
    clear_ca_cert: bool,
    /// Explicitly allow plain HTTP outside loopback or a downgrade from HTTPS.
    #[arg(long)]
    allow_insecure_http: bool,
    /// Accept a verified history change on the same Hub.
    #[arg(long)]
    accept_history_change: bool,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct LoginToken {
    /// Read the API token from stdin.
    #[arg(long)]
    token_stdin: bool,
    /// Read the API token from an owned private file.
    #[arg(long)]
    token_file: Option<PathBuf>,
}

#[derive(Subcommand)]
pub(crate) enum ContextCommand {
    /// List saved contexts.
    List,
    /// Select the default context for subsequent commands.
    Use { name: String },
    /// Save the default profile slug in the selected context.
    SetProfile { slug: String },
    /// Remove a context and its saved credential.
    Rm { name: String },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Context {
    pub(crate) hub_url: String,
    pub(crate) hub_id: HubId,
    pub(crate) history_id: HistoryId,
    token_file: String,
    default_profile: Option<String>,
    pub(crate) ca_cert_pem: Option<String>,
    #[serde(default)]
    pub(crate) allow_insecure_http: bool,
}

impl Context {
    pub(crate) fn local(hub_url: String, pins: efferian_protocol::local::HubPins) -> Self {
        Self {
            hub_url,
            hub_id: pins.hub_id,
            history_id: pins.history_id,
            token_file: "owner.token".into(),
            default_profile: None,
            ca_cert_pem: None,
            allow_insecure_http: false,
        }
    }

    fn trust_matches(&self, other: &Self) -> bool {
        self.hub_id == other.hub_id
            && self.history_id == other.history_id
            && self.hub_url == other.hub_url
            && self.ca_cert_pem == other.ca_cert_pem
            && self.allow_insecure_http == other.allow_insecure_http
    }

    fn client(&self, token: ApiToken) -> Result<HubClient> {
        let mut builder = HubClient::builder(&self.hub_url)
            .allow_insecure_http(self.allow_insecure_http)
            .hub_id(self.hub_id)
            .history_id(self.history_id);
        if let Some(pem) = &self.ca_cert_pem {
            builder = builder.ca_cert_pem(pem.as_bytes());
        }
        Ok(builder.build()?.with_api_token(token))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u32,
    current_context: Option<String>,
    #[serde(default, deserialize_with = "context_tables")]
    contexts: BTreeMap<String, Context>,
}

// Serde's default struct decoder also accepts arrays in field declaration order.
// Each stored context must name its Hub and history explicitly.
fn context_tables<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<BTreeMap<String, Context>, D::Error> {
    #[derive(Deserialize)]
    #[serde(transparent)]
    struct Table(#[serde(deserialize_with = "efferian_protocol::deserialize_object")] Context);

    let tables = BTreeMap::<String, Table>::deserialize(input)?;
    Ok(tables
        .into_iter()
        .map(|(name, Table(context))| (name, context))
        .collect())
}

impl Config {
    fn name<'a>(&'a self, explicit: Option<&'a str>) -> Result<&'a str> {
        explicit
            .or(self.current_context.as_deref())
            .ok_or_else(|| CliError::message("no active context. Run auth login or context use"))
    }

    fn summary(&self, name: &str) -> Result<ContextSummary<'_>> {
        let (name, context) = self
            .contexts
            .get_key_value(name)
            .ok_or_else(|| missing_context(name))?;
        Ok(ContextSummary {
            name,
            hub_url: &context.hub_url,
            hub_id: context.hub_id,
            history_id: context.history_id,
            active: self.current_context.as_deref() == Some(name),
            default_profile: context.default_profile.as_deref(),
            custom_ca: context.ca_cert_pem.is_some(),
            allow_insecure_http: context.allow_insecure_http,
        })
    }
}

#[derive(Serialize)]
struct ContextSummary<'a> {
    name: &'a str,
    hub_url: &'a str,
    hub_id: HubId,
    history_id: HistoryId,
    active: bool,
    default_profile: Option<&'a str>,
    custom_ca: bool,
    allow_insecure_http: bool,
}

pub(crate) struct ContextStore {
    directory: PathBuf,
}

impl ContextStore {
    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }

    pub(crate) fn locate(explicit: Option<PathBuf>) -> Result<Self> {
        let directory = explicit
            .or_else(|| nonempty_env_path("EFFERIAN_CONFIG_DIR"))
            .or_else(|| {
                nonempty_env_path("XDG_CONFIG_HOME")
                    .filter(|path| path.is_absolute())
                    .map(|path| path.join("efferian"))
            })
            .or_else(|| nonempty_env_path("HOME").map(|path| path.join(".config/efferian")))
            .ok_or_else(|| CliError::message("cannot locate config directory. Use --config-dir"))?;
        Ok(Self { directory })
    }

    pub(crate) async fn auth(
        &self,
        command: AuthCommand,
        name: Option<&str>,
        output: Output,
    ) -> Result<()> {
        match command {
            AuthCommand::Login(args) => self.login(args, name, output).await,
        }
    }

    async fn login(&self, args: LoginArgs, name: Option<&str>, output: Output) -> Result<()> {
        let before = self.read()?;
        let path = match (args.token.token_stdin, args.token.token_file.as_deref()) {
            (true, None) => None,
            (false, Some(path)) => Some(path),
            _ => return Err(CliError::message("select one API token input")),
        };
        let token = read_bearer(path)?;
        let name = name
            .or(before.current_context.as_deref())
            .unwrap_or("default");
        check_slug(name, "context name")?;
        let old_context = before.contexts.get(name);

        let plain_http = args
            .hub
            .split_once("://")
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("http"));
        if plain_http
            && old_context.is_some_and(|ctx| {
                ctx.hub_url
                    .split_once("://")
                    .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("https"))
            })
            && !args.allow_insecure_http
        {
            return Err(CliError::message(
                "switching this context from HTTPS to HTTP requires --allow-insecure-http",
            ));
        }
        let allow_insecure_http = plain_http && args.allow_insecure_http;
        let ca_cert_pem = match (args.ca_cert, args.clear_ca_cert) {
            (Some(path), _) => Some(
                std::str::from_utf8(&read_file(&path, MAX_CA_BYTES)?)
                    .map(str::to_owned)
                    .map_err(|_| CliError::message("CA bundle must contain UTF-8 PEM text"))?,
            ),
            (None, true) => None,
            (None, false) => old_context.and_then(|ctx| ctx.ca_cert_pem.clone()),
        };

        let mut builder = HubClient::builder(&args.hub).allow_insecure_http(allow_insecure_http);
        if let Some(pem) = &ca_cert_pem {
            builder = builder.ca_cert_pem(pem.as_bytes());
        }
        let info = builder.build()?.info().await?;
        if old_context.is_some_and(|ctx| ctx.hub_id != info.hub_id) {
            return Err(CliError::message(
                "Hub identity changed. Use a different context or remove the saved context first",
            ));
        }
        if let Some(old) = old_context
            && old.history_id != info.history_id
            && !args.accept_history_change
        {
            return Err(CliError::message(format!(
                "Hub history changed from {} to {}. Verify the installation and retry with --accept-history-change",
                old.history_id, info.history_id
            )));
        }

        let mut context = Context {
            hub_url: args.hub,
            hub_id: info.hub_id,
            history_id: info.history_id,
            token_file: format!("tok-{}.secret", Uuid::now_v7()),
            default_profile: None,
            ca_cert_pem,
            allow_insecure_http,
        };
        let api_token = ApiToken::new(token.expose_secret())?;
        context.client(api_token)?.me().await?;

        let directory = PrivateFs::ensure_private_dir(&self.directory)?;
        let lock = writer_lock(&directory).await?;
        let mut current = self.read()?;
        let latest = current.contexts.get(name);
        let conflicts = match (old_context, latest) {
            (Some(old), Some(latest)) => {
                !old.trust_matches(latest) || old.token_file != latest.token_file
            }
            (None, Some(_)) | (Some(_), None) => true,
            (None, None) => false,
        };
        if conflicts {
            return Err(CliError::message(
                "context trust changed during login. Review the saved context and retry",
            ));
        }
        context.default_profile = latest.and_then(|latest| latest.default_profile.clone());
        let token_file = context.token_file.clone();
        current.contexts.insert(name.to_owned(), context);
        current.current_context = Some(name.to_owned());

        // Encode first so a full config cannot leave a newly written credential behind.
        let bytes = encode_config(&current)?;
        if let Err(error) = PrivateFs::write_private_file_atomic(
            &directory,
            &token_file,
            token.expose_secret().as_bytes(),
        ) {
            if published(&error) {
                let _ = fs::remove_file(directory.join(&token_file));
            }
            return Err(error.into());
        }
        if let Err(error) = write_config(&directory, &current, &bytes) {
            if !published(&error) {
                let _ = fs::remove_file(directory.join(&token_file));
            }
            return Err(config_write_error(error));
        }
        drop(lock);
        output.print(&current.summary(name)?)
    }

    pub(crate) async fn context(
        &self,
        command: ContextCommand,
        selected: Option<&str>,
        output: Output,
    ) -> Result<()> {
        // Validate the on-disk format before creating a writer lock.
        let config = self.read()?;
        if matches!(command, ContextCommand::List) {
            let summaries = config
                .contexts
                .keys()
                .map(|name| config.summary(name))
                .collect::<Result<Vec<_>>>()?;
            return output.print(&summaries);
        }

        drop(config);
        let directory = PrivateFs::ensure_private_dir(&self.directory)?;
        let lock = writer_lock(&directory).await?;
        let mut config = self.read()?;
        let name = match command {
            ContextCommand::Use { name } => {
                if !config.contexts.contains_key(&name) {
                    return Err(missing_context(&name));
                }
                config.current_context = Some(name.clone());
                Some(name)
            }
            ContextCommand::SetProfile { slug } => {
                check_slug(&slug, "profile slug")?;
                let name = config.name(selected)?.to_owned();
                let context = config
                    .contexts
                    .get_mut(&name)
                    .ok_or_else(|| missing_context(&name))?;
                context.default_profile = Some(slug);
                Some(name)
            }
            ContextCommand::Rm { name } => {
                if config.contexts.remove(&name).is_none() {
                    return Err(missing_context(&name));
                }
                if config.current_context.as_deref() == Some(&name) {
                    config.current_context = None;
                }
                None
            }
            ContextCommand::List => return Err(CliError::message("expected a context change")),
        };

        let bytes = encode_config(&config)?;
        write_config(&directory, &config, &bytes).map_err(config_write_error)?;
        drop(lock);
        match name {
            Some(name) => output.print(&config.summary(&name)?),
            None => output.done(),
        }
    }

    pub(crate) fn connect(&self, selected: Option<&str>) -> Result<(Context, HubClient)> {
        for attempt in 0..TOKEN_READ_ATTEMPTS {
            let mut config = self.read()?;
            let name = config.name(selected)?.to_owned();
            let context = config
                .contexts
                .remove(&name)
                .ok_or_else(|| missing_context(&name))?;
            let path = self.directory.join(&context.token_file);
            let file = match crate::support::open_private_following_replace(&path) {
                Ok(file) => file,
                Err(error) if not_found(&error) && attempt + 1 < TOKEN_READ_ATTEMPTS => continue,
                Err(error) => return Err(error.into()),
            };
            let metadata = file.metadata()?;
            if metadata.len() > MAX_BEARER_BYTES + 2 {
                return Err(CliError::message(format!(
                    "{path:?} exceeds the {}-byte limit",
                    MAX_BEARER_BYTES + 2
                )));
            }
            let initial = usize::try_from(metadata.len()).unwrap_or(0);
            let bytes = crate::support::read_bounded(file, MAX_BEARER_BYTES + 2, initial)?;
            let token = parse_bearer(&bytes)?;
            let client = context.client(ApiToken::new(token.expose_secret())?)?;
            return Ok((context, client));
        }
        Err(CliError::message("could not read a consistent context"))
    }

    fn read(&self) -> Result<Config> {
        let bytes =
            match PrivateFs::read_private_file(&self.directory.join(CONFIG_FILE), MAX_CONFIG_BYTES)
            {
                Ok(bytes) => bytes,
                Err(error) if not_found(&error) => {
                    return Ok(Config {
                        version: CONFIG_FORMAT_VERSION,
                        current_context: None,
                        contexts: BTreeMap::new(),
                    });
                }
                Err(error) => return Err(error.into()),
            };
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| CliError::message("config.toml must contain UTF-8 text"))?;
        let config: Config = toml::from_str(text).map_err(|error| {
            let location = error.span().map(|span| format!(" at byte {}", span.start)).unwrap_or_default();
            CliError::message(format!(
                "invalid config.toml{location}. Expected version = {CONFIG_FORMAT_VERSION} with hub_id and history_id in every context"
            ))
        })?;
        if config.version != CONFIG_FORMAT_VERSION {
            return Err(CliError::message(format!(
                "unsupported config.toml version {}. Expected version = {CONFIG_FORMAT_VERSION}",
                config.version
            )));
        }
        if let Some(name) = &config.current_context
            && !config.contexts.contains_key(name)
        {
            return Err(CliError::message("config.toml selects a missing context"));
        }
        for (name, context) in &config.contexts {
            check_slug(name, "saved context name")?;
            if !is_managed_token_name(&context.token_file) {
                return Err(CliError::message(
                    "invalid managed token filename in config.toml",
                ));
            }
            if let Some(profile) = &context.default_profile {
                check_slug(profile, "saved profile slug")?;
            }
        }
        Ok(config)
    }
}

fn write_config(
    directory: &Path,
    config: &Config,
    bytes: &[u8],
) -> std::result::Result<(), PlatformError> {
    PrivateFs::write_private_file_atomic(directory, CONFIG_FILE, bytes)?;
    cleanup_tokens(directory, config);
    Ok(())
}

fn cleanup_tokens(directory: &Path, config: &Config) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    let referenced: BTreeSet<&str> = config
        .contexts
        .values()
        .map(|context| context.token_file.as_str())
        .collect();
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(name) = name.to_str()
            && is_managed_token_name(name)
            && !referenced.contains(name)
        {
            let _ = fs::remove_file(directory.join(name));
        }
    }
}

fn is_managed_token_name(name: &str) -> bool {
    let Some(id) = name
        .strip_prefix("tok-")
        .and_then(|s| s.strip_suffix(".secret"))
    else {
        return false;
    };
    Uuid::parse_str(id).is_ok_and(|uuid| {
        uuid.get_version() == Some(Version::SortRand)
            && uuid.get_variant() == Variant::RFC4122
            && uuid.hyphenated().to_string() == id
    })
}

fn encode_config(config: &Config) -> Result<Vec<u8>> {
    let bytes = toml::to_string(config)
        .map_err(|_| CliError::message("could not encode config.toml"))?
        .into_bytes();
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(CliError::message(
            "config.toml exceeds the configuration size limit",
        ));
    }
    Ok(bytes)
}

fn published(error: &PlatformError) -> bool {
    matches!(
        error,
        PlatformError::Io {
            operation: "sync_published_parent",
            ..
        }
    )
}

fn config_write_error(error: PlatformError) -> CliError {
    if published(&error) {
        CliError::message(format!(
            "config update is visible, but its durability is uncertain. Prior credentials were kept. {error}"
        ))
    } else {
        error.into()
    }
}

async fn writer_lock(directory: &Path) -> Result<FileLock> {
    let path = directory.join(LOCK_FILE);
    let deadline = Instant::now() + CONFIG_LOCK_WAIT;
    let mut backoff = Duration::from_millis(10);
    loop {
        match FileLock::acquire_exclusive(&path) {
            Ok(lock) => return Ok(lock),
            Err(PlatformError::LockContended { .. }) if Instant::now() < deadline => {
                let jitter = Duration::from_millis(u64::from(std::process::id() % 7));
                tokio::time::sleep(
                    (backoff + jitter).min(deadline.saturating_duration_since(Instant::now())),
                )
                .await;
                backoff = (backoff * 2).min(Duration::from_millis(160));
            }
            Err(PlatformError::LockContended { .. }) => {
                return Err(CliError::message(
                    "another command is updating the configuration. Retry shortly",
                ));
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn nonempty_env_path(key: &str) -> Option<PathBuf> {
    env::var_os(key)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn missing_context(name: &str) -> CliError {
    CliError::message(format!("context {name:?} does not exist"))
}

fn check_slug(value: &str, field: &'static str) -> Result<()> {
    validate_slug(value).map_err(|_| CliError::message(format!("invalid {field}")))
}
