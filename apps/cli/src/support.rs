use std::{
    fs::OpenOptions,
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use clap::{Args, ValueEnum};
use efferian_client::{ClientError, Page, PageQuery};
use efferian_platform::{PlatformError, PrivateFs};
use efferian_protocol::SecretString;
use serde::{Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

use crate::{CliError, Result};

pub(crate) const MAX_INPUT_BYTES: u64 = 256 * 1024;
pub(crate) const MAX_BEARER_BYTES: u64 = 512;

pub(crate) fn mutation_outcome_unknown(error: &ClientError) -> bool {
    error.is_transport()
        || error
            .status()
            .is_some_and(|status| status.is_success() || status.is_server_error())
        || matches!(
            error,
            ClientError::InvalidJson { .. }
                | ClientError::ResponseTooLarge { .. }
                | ClientError::UnexpectedHttpStatus(_)
        )
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Output {
    Text,
    Json,
}

impl Output {
    pub(crate) fn print(&self, value: &impl Serialize) -> Result<()> {
        match self {
            Self::Text => {
                let text = serde_saphyr::to_string(value)
                    .map_err(|_| CliError::message("could not encode command output"))?;
                io::stdout().lock().write_all(text.as_bytes())?;
            }
            Self::Json => {
                let mut stdout = io::stdout().lock();
                serde_json::to_writer_pretty(&mut stdout, value)?;
                writeln!(stdout)?;
            }
        }
        Ok(())
    }

    pub(crate) fn done(self) -> Result<()> {
        self.print(&serde_json::json!({ "status": "ok" }))
    }
}

#[derive(Args, Debug, Default)]
pub(crate) struct Pagination {
    /// Maximum items per page.
    #[arg(long)]
    pub(crate) limit: Option<u16>,
    /// Start at a cursor returned by a previous list.
    #[arg(long)]
    pub(crate) cursor: Option<String>,
    /// Follow cursors and return all remaining pages.
    #[arg(long)]
    pub(crate) all: bool,
}

impl Pagination {
    pub(crate) fn query(&self) -> PageQuery {
        PageQuery {
            limit: self.limit,
            cursor: self.cursor.clone(),
        }
    }

    pub(crate) async fn collect<T>(
        &self,
        mut fetch: impl AsyncFnMut(PageQuery) -> std::result::Result<Page<T>, ClientError>,
    ) -> Result<Page<T>> {
        let mut query = self.query();
        let mut result = fetch(query.clone()).await?;
        if !self.all {
            return Ok(result);
        }

        let mut cursors = std::collections::HashSet::new();
        cursors.extend(query.cursor.take());
        while let Some(cursor) = result.next_cursor.take() {
            if !cursors.insert(cursor.clone()) {
                return Err(CliError::message(
                    "Hub returned a repeated pagination cursor",
                ));
            }
            query.cursor = Some(cursor);
            let page = fetch(query.clone()).await?;
            result.items.extend(page.items);
            result.next_cursor = page.next_cursor;
        }
        Ok(result)
    }
}

pub(crate) fn read_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| CliError::message(format!("could not open {path:?}: {error}")))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(CliError::message(format!(
            "expected a regular file at {path:?}"
        )));
    }
    if metadata.len() > max_bytes {
        return Err(CliError::message(format!(
            "{path:?} exceeds the {max_bytes}-byte limit"
        )));
    }
    read_bounded(file, max_bytes)
}

fn read_bounded(reader: impl Read, max_bytes: u64) -> Result<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::new());
    reader.take(max_bytes + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(CliError::message(format!(
            "input exceeds the {max_bytes}-byte limit"
        )));
    }
    Ok(std::mem::take(&mut *bytes))
}

pub(crate) fn read_input(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    if path == Path::new("-") {
        read_bounded(io::stdin().lock(), max_bytes)
    } else {
        read_file(path, max_bytes)
    }
}

pub(crate) fn json_input<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = Zeroizing::new(read_input(path, MAX_INPUT_BYTES)?);
    decode_json_input(&bytes)
}

pub(crate) fn decode_json_input<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|error| {
        CliError::message(format!(
            "invalid JSON input at line {}, column {}",
            error.line(),
            error.column(),
        ))
    })
}

pub(crate) fn read_private_input(
    path: Option<&Path>,
    max_bytes: u64,
) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = match path {
        Some(path) => PrivateFs::read_private_file(path, max_bytes)?,
        None => read_bounded(io::stdin().lock(), max_bytes)?,
    };
    Ok(Zeroizing::new(bytes))
}

pub(crate) fn read_bearer(path: Option<&Path>) -> Result<SecretString> {
    read_bearer_with_limit(path, MAX_BEARER_BYTES)
}

pub(crate) fn read_bearer_with_limit(path: Option<&Path>, max_bytes: u64) -> Result<SecretString> {
    let bytes = read_private_input(path, max_bytes + 2)?;
    parse_bearer_with_limit(&bytes, max_bytes)
}

pub(crate) fn parse_bearer(bytes: &[u8]) -> Result<SecretString> {
    parse_bearer_with_limit(bytes, MAX_BEARER_BYTES)
}

fn parse_bearer_with_limit(bytes: &[u8], max_bytes: u64) -> Result<SecretString> {
    let bytes = bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        .unwrap_or(bytes);
    if bytes.is_empty() || bytes.len() as u64 > max_bytes || !bytes.iter().all(u8::is_ascii_graphic)
    {
        return Err(CliError::message(format!(
            "token must contain 1 to {max_bytes} printable ASCII bytes without whitespace"
        )));
    }
    let token =
        std::str::from_utf8(bytes).map_err(|_| CliError::message("invalid token encoding"))?;
    Ok(SecretString::new(token))
}

pub(crate) fn write_token(token: &str) -> Result<()> {
    // Issued credentials are validated by the SDK. A single line is suitable for a pipe.
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{token}")?;
    stdout.flush()?;
    Ok(())
}

pub(crate) fn duration_ms(value: &str) -> std::result::Result<i64, &'static str> {
    const INVALID: &str = "expected a positive duration with ms, s, m, h or d suffix";
    let split = value.bytes().take_while(u8::is_ascii_digit).count();
    let (amount, unit) = value.split_at(split);
    let repeat = match unit {
        "ms" => 1,
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return Err(INVALID),
    };
    amount
        .parse::<i64>()
        .ok()
        .and_then(|amount| amount.checked_mul(repeat))
        .filter(|&millis| millis > 0)
        .ok_or(INVALID)
}

pub(crate) fn not_found(error: &PlatformError) -> bool {
    matches!(error, PlatformError::Io { source, .. } if source.kind() == io::ErrorKind::NotFound)
}
