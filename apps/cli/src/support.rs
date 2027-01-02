use std::{
    fs::OpenOptions,
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use clap::{Args, ValueEnum};
use efferian_client::{ClientError, Page, PageQuery};
use efferian_platform::{PlatformError, PrivateFs};
use efferian_protocol::{SecretString, ZeroizingBytes, deserialize_object, error_codes};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

use crate::{CliError, Result};

const MAX_INPUT_BYTES: u64 = 256 * 1024;
pub(crate) const MAX_BEARER_BYTES: u64 = 512;

// Optional fields in deployment files may be omitted. An explicit null is invalid.
pub(crate) fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Output {
    Text,
    Json,
}

fn terminal_control(ch: char) -> bool {
    ch.is_control()
        || matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

pub(crate) fn write_terminal_safe(out: &mut impl Write, text: &str) -> io::Result<()> {
    let mut start = 0;
    for (index, ch) in text.char_indices() {
        if ch != '\n' && terminal_control(ch) {
            out.write_all(&text.as_bytes()[start..index])?;
            write!(out, "\\u{:04x}", ch as u32)?;
            start = index + ch.len_utf8();
        }
    }
    out.write_all(&text.as_bytes()[start..])
}

pub(crate) fn write_stderr_safe(text: &str) {
    let mut safe = Zeroizing::new(Vec::with_capacity(text.len()));
    let _ = write_terminal_safe(&mut *safe, text);
    if let Ok(escaped) = std::str::from_utf8(&safe) {
        efferian_platform::stderr::write_stderr_bounded(
            escaped,
            std::time::Duration::from_millis(100),
        );
    }
}

#[cfg(test)]
mod terminal_tests {
    use super::write_terminal_safe;

    #[test]
    fn write_terminal_safe_escapes_c0_del_c1_bidi_and_line_separators()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut out = Vec::new();
        write_terminal_safe(
            &mut out,
            "ok\n\x1b\x07\x7f\u{009b}\u{202e}\u{2028}\u{2029}end",
        )?;
        assert_eq!(
            String::from_utf8(out)?,
            "ok\n\\u001b\\u0007\\u007f\\u009b\\u202e\\u2028\\u2029end"
        );
        Ok(())
    }
}

impl Output {
    // Escape terminal controls and direction overrides in both text and JSON
    // output even when the serializer permits them as literal Unicode. Keep
    // JSON reversible for downstream tools.
    pub(crate) fn print(&self, value: &impl Serialize) -> Result<()> {
        let text = match self {
            Self::Text => Zeroizing::new(
                serde_saphyr::to_string_with_options(
                    value,
                    serde_saphyr::ser_options! { prefer_block_scalars: false },
                )
                .map_err(|_| CliError::message("could not encode command output"))?,
            ),
            Self::Json => Zeroizing::new(serde_json::to_string_pretty(value)?),
        };
        let mut out = io::stdout().lock();
        write_terminal_safe(&mut out, &text)?;
        if !text.ends_with('\n') {
            writeln!(out)?;
        }
        out.flush()?;
        Ok(())
    }

    pub(crate) fn done(self) -> Result<()> {
        self.print(&serde_json::json!({ "status": "ok" }))
    }
}

pub(crate) fn parse_positive_i64(value: &str) -> std::result::Result<std::num::NonZeroU64, String> {
    let parsed: u64 = value
        .parse()
        .map_err(|_| format!("invalid version: expected an integer in 1..={}", i64::MAX))?;
    if !(1..=i64::MAX as u64).contains(&parsed) {
        return Err(format!("version must be in 1..={}", i64::MAX));
    }
    std::num::NonZeroU64::new(parsed).ok_or_else(|| format!("version must be in 1..={}", i64::MAX))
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
    fn query(&self) -> PageQuery {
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

pub(crate) fn read_file(path: &Path, max_bytes: u64) -> Result<ZeroizingBytes> {
    read_file_with_flags(path, max_bytes, libc::O_NONBLOCK | libc::O_CLOEXEC, false)
        .map(|(bytes, _)| bytes)
}

pub(crate) fn read_regular_file(path: &Path, max_bytes: u64) -> Result<ZeroizingBytes> {
    read_regular_file_with_id(path, max_bytes).map(|(bytes, _)| bytes)
}

pub(crate) fn read_regular_file_with_id(
    path: &Path,
    max_bytes: u64,
) -> Result<(ZeroizingBytes, (u64, u64))> {
    read_file_with_flags(
        path,
        max_bytes,
        libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        false,
    )
}

pub(crate) fn read_single_link_regular_file_with_id(
    path: &Path,
    max_bytes: u64,
) -> Result<(ZeroizingBytes, (u64, u64))> {
    read_file_with_flags(
        path,
        max_bytes,
        libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        true,
    )
}

fn read_file_with_flags(
    path: &Path,
    max_bytes: u64,
    flags: libc::c_int,
    require_single_link: bool,
) -> Result<(ZeroizingBytes, (u64, u64))> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .map_err(|error| {
            if (flags & libc::O_NOFOLLOW) != 0 && error.raw_os_error() == Some(libc::ELOOP) {
                CliError::message(format!("expected a regular file at {path:?}"))
            } else {
                CliError::message(format!("could not open {path:?}: {error}"))
            }
        })?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(CliError::message(format!(
            "expected a regular file at {path:?}"
        )));
    }
    if require_single_link && metadata.nlink() != 1 {
        return Err(CliError::message("expected a single-link source file"));
    }
    if metadata.len() > max_bytes {
        return Err(CliError::message(format!(
            "{path:?} exceeds the {max_bytes}-byte limit"
        )));
    }
    let id = (metadata.dev(), metadata.ino());
    let initial = usize::try_from(metadata.len()).unwrap_or(0);
    Ok((read_bounded(file, max_bytes, initial)?, id))
}

pub(crate) fn read_bounded(
    mut reader: impl Read,
    max_bytes: u64,
    initial_cap: usize,
) -> Result<ZeroizingBytes> {
    let limit = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    let mut bytes = ZeroizingBytes::with_capacity(initial_cap.min(limit));
    let mut chunk = Zeroizing::new([0u8; 4096]);
    loop {
        match reader.read(&mut chunk[..]) {
            Ok(0) => return Ok(bytes),
            Ok(n) => {
                if !bytes.append_capped(&chunk[..n], limit, limit) {
                    return Err(CliError::message(format!(
                        "input exceeds the {max_bytes}-byte limit"
                    )));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

/// Open an owned, single-link private regular file (mode 0400 or 0600),
/// retrying briefly when a concurrent atomic replacement or unlink drops the
/// opened inode's hard-link count to 0 between `open` and `fstat`.
pub(crate) fn open_private_following_replace(
    path: &Path,
) -> std::result::Result<std::fs::File, efferian_platform::PlatformError> {
    for _ in 0..16 {
        match PrivateFs::open_private_file(path) {
            Err(efferian_platform::PlatformError::InvalidHardLinkCount { nlink: 0, .. }) => {
                std::thread::yield_now();
                continue;
            }
            other => return other,
        }
    }
    PrivateFs::open_private_file(path)
}

/// Read an owned, single-link private regular file (mode 0400 or 0600)
/// directly into a zeroizing buffer without unzeroized intermediate Vec growth,
/// returning its `(dev, ino)` identity from the opened file descriptor.
pub(crate) fn read_private_bounded_with_id(
    path: &Path,
    max_bytes: u64,
) -> Result<(ZeroizingBytes, (u64, u64))> {
    let file = open_private_following_replace(path)?;
    let metadata = file.metadata()?;
    if metadata.len() > max_bytes {
        return Err(CliError::message(format!(
            "{path:?} exceeds the {max_bytes}-byte limit"
        )));
    }
    let id = (metadata.dev(), metadata.ino());
    let initial = usize::try_from(metadata.len()).unwrap_or(0);
    Ok((read_bounded(file, max_bytes, initial)?, id))
}

/// Read an owned, single-link private regular file (mode 0400 or 0600)
/// directly into a zeroizing buffer without unzeroized intermediate Vec growth.
pub(crate) fn read_private_bounded(path: &Path, max_bytes: u64) -> Result<ZeroizingBytes> {
    read_private_bounded_with_id(path, max_bytes).map(|(bytes, _)| bytes)
}

fn read_input(path: &Path, max_bytes: u64) -> Result<ZeroizingBytes> {
    if path == Path::new("-") {
        read_bounded(io::stdin().lock(), max_bytes, 0)
    } else {
        read_file(path, max_bytes)
    }
}

pub(crate) fn json_input<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = read_input(path, MAX_INPUT_BYTES)?;
    let mut input = serde_json::Deserializer::from_slice(&bytes);
    deserialize_object(&mut input)
        .and_then(|value| input.end().map(|()| value))
        .map_err(|error| {
            CliError::message(format!(
                "invalid JSON input at line {}, column {}",
                error.line(),
                error.column(),
            ))
        })
}

pub(crate) fn read_bearer(path: Option<&Path>) -> Result<SecretString> {
    let bytes = match path {
        Some(path) => read_private_bounded(path, MAX_BEARER_BYTES + 2)?,
        None => read_bounded(io::stdin().lock(), MAX_BEARER_BYTES + 2, 0)?,
    };
    parse_bearer(&bytes)
}

pub(crate) fn parse_bearer(bytes: &[u8]) -> Result<SecretString> {
    let bytes = bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        .unwrap_or(bytes);
    if bytes.is_empty()
        || bytes.len() as u64 > MAX_BEARER_BYTES
        || !bytes.iter().all(u8::is_ascii_graphic)
    {
        return Err(CliError::message(format!(
            "token must contain 1 to {MAX_BEARER_BYTES} printable ASCII bytes without whitespace"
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

const MAX_PROBLEM_TEXT_BYTES: usize = 256;

pub(crate) fn sanitize_problem_text(raw: &str) -> String {
    let mut clean = String::with_capacity(raw.len().min(MAX_PROBLEM_TEXT_BYTES));
    for ch in raw.chars() {
        if terminal_control(ch) {
            let escaped_len: usize = ch.escape_default().map(char::len_utf8).sum();
            if clean.len() + escaped_len > MAX_PROBLEM_TEXT_BYTES {
                return clean;
            }
            clean.extend(ch.escape_default());
        } else {
            if clean.len() + ch.len_utf8() > MAX_PROBLEM_TEXT_BYTES {
                return clean;
            }
            clean.push(ch);
        }
    }
    clean
}

/// Format a Hub client error with any safe single-line `extensions.path` and
/// `detail` carried by a 400 validation `ProblemDetails` body.
pub(crate) fn format_client_error(error: &ClientError) -> String {
    let base = error.to_string();
    match (error.status(), error.problem()) {
        (Some(status), Some(problem)) => format_problem_error(&base, status.as_u16(), problem),
        _ => base,
    }
}

fn format_problem_error(
    base: &str,
    http_status: u16,
    problem: &efferian_protocol::ProblemDetails,
) -> String {
    if http_status != 400
        || problem.status != 400
        || !matches!(
            problem.code.as_str(),
            error_codes::INVALID_INPUT | error_codes::INVALID_ARGUMENTS
        )
    {
        return base.to_owned();
    }
    let path = problem
        .extensions
        .get("path")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .map(sanitize_problem_text);
    let detail = problem
        .detail
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(sanitize_problem_text);
    match (path, detail) {
        (Some(path), Some(detail)) => format!("{base}: {path}: {detail}"),
        (Some(path), None) => format!("{base}: {path}"),
        (None, Some(detail)) => format!("{base}: {detail}"),
        (None, None) => base.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use efferian_protocol::{ProblemDetails, TraceId};
    use serde_json::json;

    #[test]
    fn format_client_error_surfaces_sanitized_path_and_detail() {
        let mut problem =
            ProblemDetails::new(400, "invalid_input", "Bad Request", false, TraceId::new())
                .with_detail("invalid runtime limit\x1b[31m\u{2028}line2\u{2029}line3\u{202e}");
        problem.extensions.insert(
            "path".into(),
            json!("/candidate/definition/spec/runtime_ms"),
        );
        let formatted = format_problem_error(
            "Hub returned HTTP 400 Bad Request: invalid_input (trace req_1)",
            400,
            &problem,
        );
        assert!(formatted.contains("invalid_input"), "{formatted}");
        assert!(
            formatted.contains("/candidate/definition/spec/runtime_ms"),
            "{formatted}"
        );
        assert!(formatted.contains("invalid runtime limit"), "{formatted}");
        assert!(!formatted.contains('\x1b'), "{formatted}");
        assert!(!formatted.contains('\u{2028}'), "{formatted}");
        assert!(!formatted.contains('\u{2029}'), "{formatted}");
        assert!(!formatted.contains('\u{202e}'), "{formatted}");
        assert!(formatted.contains("\\u{202e}"), "{formatted}");
        assert!(formatted.contains("\\u{2028}"), "{formatted}");
        assert!(formatted.contains("\\u{2029}"), "{formatted}");

        // 400 `invalid_arguments` also surfaces sanitized path and detail.
        let mut bad_args = ProblemDetails::new(
            400,
            "invalid_arguments",
            "Bad Request",
            false,
            TraceId::new(),
        )
        .with_detail("invalid process argument");
        bad_args
            .extensions
            .insert("path".into(), json!("/candidate/definition/spec/args/0"));
        let args_formatted = format_problem_error(
            "Hub returned HTTP 400 Bad Request: invalid_arguments (trace req_args)",
            400,
            &bad_args,
        );
        assert!(
            args_formatted.contains("/candidate/definition/spec/args/0: invalid process argument"),
            "{args_formatted}"
        );

        // Atomic truncation never splits an escape sequence across the 256-byte cap.
        let boundary = format!("{}\x1b", "a".repeat(MAX_PROBLEM_TEXT_BYTES - 2));
        assert_eq!(
            sanitize_problem_text(&boundary),
            "a".repeat(MAX_PROBLEM_TEXT_BYTES - 2)
        );

        // Non-400 wire status, mismatched status, or non-validation 400 codes
        // keep only the base error summary.
        let base_409 = "Hub returned HTTP 409 Conflict: revision_conflict (trace req_2)";
        let mut conflict =
            ProblemDetails::new(409, "revision_conflict", "Conflict", false, TraceId::new())
                .with_detail("spoofed server hint");
        conflict.extensions.insert("path".into(), json!("/spoofed"));
        assert_eq!(format_problem_error(base_409, 409, &conflict), base_409);

        let base_500 = "Hub returned HTTP 500 Internal Server Error: invalid_input (trace req_3)";
        assert_eq!(format_problem_error(base_500, 500, &problem), base_500);

        let mut other_400 = ProblemDetails::new(
            400,
            "request_id_expired",
            "Bad Request",
            false,
            TraceId::new(),
        )
        .with_detail("spoofed expired hint");
        other_400
            .extensions
            .insert("path".into(), json!("/spoofed_expired"));
        let base_other_400 = "Hub returned HTTP 400 Bad Request: request_id_expired (trace req_4)";
        assert_eq!(
            format_problem_error(base_other_400, 400, &other_400),
            base_other_400
        );
    }

    #[test]
    fn read_private_bounded_handles_concurrent_atomic_replace_and_rejects_hardlinks() -> Result<()>
    {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
            mpsc,
        };

        struct TempDirGuard(std::path::PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let dir = std::env::temp_dir().join(format!("efferian-cli-priv-{}", uuid::Uuid::now_v7()));
        let dir = PrivateFs::ensure_private_dir(&dir)?;
        let _dir_guard = TempDirGuard(dir.clone());
        let path = dir.join("secret.json");
        PrivateFs::write_private_file_atomic(&dir, "secret.json", b"v0")?;

        let stop = Arc::new(AtomicBool::new(false));
        let (first_tx, first_rx) = mpsc::channel();
        let writer_stop = Arc::clone(&stop);
        let writer_dir = dir.clone();
        let writer = std::thread::spawn(move || -> std::result::Result<(), String> {
            let mut n = 1usize;
            while !writer_stop.load(Ordering::Relaxed) {
                let payload = format!("v{n}");
                PrivateFs::write_private_file_atomic(
                    &writer_dir,
                    "secret.json",
                    payload.as_bytes(),
                )
                .map_err(|error| error.to_string())?;
                if n == 1 {
                    let _ = first_tx.send(());
                }
                n = n.wrapping_add(1);
            }
            Ok(())
        });

        let read_result: Result<()> = (|| {
            first_rx
                .recv_timeout(std::time::Duration::from_secs(3))
                .map_err(|_| CliError::message("writer did not publish initial replacement"))?;
            let mut saw_updated = false;
            for _ in 0..200 {
                let data = read_private_bounded(&path, 1024)?;
                let text = std::str::from_utf8(&data)
                    .map_err(|_| CliError::message("replacement bytes must stay valid UTF-8"))?;
                let suffix = text
                    .strip_prefix('v')
                    .ok_or_else(|| CliError::message("missing replacement prefix"))?;
                let version: usize = suffix
                    .parse()
                    .map_err(|_| CliError::message("invalid replacement version"))?;
                if version >= 1 {
                    saw_updated = true;
                }
            }
            if !saw_updated {
                return Err(CliError::message(
                    "expected to observe at least one replaced file",
                ));
            }
            Ok(())
        })();
        stop.store(true, Ordering::Relaxed);
        let writer_result = writer
            .join()
            .map_err(|_| CliError::message("writer thread panicked"))?
            .map_err(CliError::message);
        read_result?;
        writer_result?;

        // Multi-link files (`nlink >= 2`) must still be rejected immediately.
        let link = dir.join("extra-link");
        std::fs::hard_link(&path, &link)?;
        assert!(read_private_bounded(&path, 1024).is_err());

        Ok(())
    }
}
