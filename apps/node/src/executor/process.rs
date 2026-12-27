use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use efferian_platform::{
    EphemeralDir, EphemeralSecretFile, PlatformError, PrivateFs, ProcessHandle, safe_path,
};
use efferian_protocol::{
    ExecuteReqPayload, ResolvedAction, TerminalExecutionState, build_ssh_remote_command,
    error_codes, validate_ssh_path,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
    sync::watch,
};
use zeroize::{Zeroize, Zeroizing};

use super::{
    Capture, Completed, ExecutionIdentity, Executor, MonotonicClock, RunContext, Stop, deadline,
    stopped,
};

const GRACE: Duration = Duration::from_secs(5);
const POST_REAP_FLUSH: Duration = Duration::from_millis(300);

pub(super) struct PreparedProcess {
    command: Command,
    // Drop the file before its enclosing directory.
    _file: Option<EphemeralSecretFile>,
    _directory: Option<EphemeralDir>,
}

pub(super) fn prepare(
    executor: &Executor,
    request: ExecuteReqPayload,
) -> Result<PreparedProcess, &'static str> {
    let mut file = None;
    let mut directory = None;
    let mut command = match request.action {
        ResolvedAction::Command {
            program,
            args,
            cwd,
            env,
        } => {
            let cwd = local_cwd(executor, &cwd)?;
            let mut command = command(program);
            command.current_dir(cwd).args(args).envs(env);
            command
        }
        ResolvedAction::Script {
            interpreter,
            mut code,
            args,
            cwd,
            env,
        } => {
            let code = Zeroizing::new(std::mem::take(&mut code));
            let cwd = local_cwd(executor, &cwd)?;
            let dir = PrivateFs::create_ephemeral_dir(
                &executor.scripts,
                &request.execution_id.to_string(),
            )
            .map_err(|_| error_codes::NODE_POLICY_DENIED)?;
            let script =
                PrivateFs::create_ephemeral_secret_file(dir.path(), "script", code.as_bytes())
                    .map_err(|_| error_codes::NODE_POLICY_DENIED)?;
            let mut command = command(interpreter);
            command
                .current_dir(cwd)
                .arg(script.path())
                .args(args)
                .envs(env)
                .env("PYTHONSAFEPATH", "1");
            file = Some(script);
            directory = Some(dir);
            command
        }
        ResolvedAction::Ssh {
            host,
            port,
            user,
            command: remote,
            args,
            known_hosts_file,
            identity_file,
        } => {
            let known_hosts = local_ssh(executor, &known_hosts_file)?;
            let key = match identity_file {
                Some(path) if executor.settings.allow_identity_file => local_ssh(executor, &path)?,
                Some(_) => return Err(error_codes::NODE_POLICY_DENIED),
                None => {
                    let source = request
                        .ssh_key_pem
                        .as_ref()
                        .ok_or(error_codes::NODE_INVALID_REQUEST)?;
                    let mut pem = Zeroizing::new(Vec::new());
                    for line in source.expose_secret().trim().lines() {
                        pem.extend_from_slice(line.as_bytes());
                        pem.push(b'\n');
                    }
                    let secret =
                        PrivateFs::create_ephemeral_secret_file(&executor.ssh, "key", &pem)
                            .map_err(|_| error_codes::NODE_POLICY_DENIED)?;
                    ssh_literal(secret.path())?;
                    let path = secret.path().to_path_buf();
                    file = Some(secret);
                    path
                }
            };
            let remote = build_ssh_remote_command(&remote, &args)
                .map_err(|_| error_codes::NODE_INVALID_REQUEST)?;
            let mut command = command("/usr/bin/ssh");
            command.current_dir("/").args([
                "-F",
                "/dev/null",
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "GlobalKnownHostsFile=/dev/null",
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "IdentityAgent=none",
                "-o",
                "ClearAllForwardings=yes",
                "-o",
                "PermitLocalCommand=no",
                "-o",
                "ForwardAgent=no",
                "-o",
                "ForwardX11=no",
                "-o",
                "ControlMaster=no",
                "-o",
                "ControlPath=none",
                "-o",
                "ProxyCommand=none",
                "-o",
                "ProxyJump=none",
                "-o",
                "PreferredAuthentications=publickey",
                "-o",
                "PasswordAuthentication=no",
                "-o",
                "KbdInteractiveAuthentication=no",
                "-o",
                "GSSAPIAuthentication=no",
                "-o",
                "PKCS11Provider=none",
                "-o",
                "RequestTTY=no",
                "-o",
                "ConnectTimeout=10",
                "-o",
                "ServerAliveInterval=15",
                "-p",
                &port.to_string(),
                "-o",
                &format!("UserKnownHostsFile={}", ssh_literal(&known_hosts)?),
                "-o",
                &format!("IdentityFile={}", ssh_literal(&key)?),
                "-l",
                &user,
                "--",
                &host,
                &remote,
            ]);
            command
        }
        ResolvedAction::Http { .. } => return Err(error_codes::NODE_INVALID_REQUEST),
    };
    for (name, value) in request.env_secrets {
        command.env(name, value.expose_secret());
    }
    Ok(PreparedProcess {
        command,
        _file: file,
        _directory: directory,
    })
}

fn command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", safe_path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn local_cwd(executor: &Executor, path: &str) -> Result<PathBuf, &'static str> {
    PrivateFs::validate_path_within_roots(
        Path::new(path),
        &executor.settings.allowed_cwd_roots,
        &executor.settings.forbidden_roots,
        true,
    )
    .map_err(|_| error_codes::NODE_POLICY_DENIED)
}

fn local_ssh(executor: &Executor, path: &str) -> Result<PathBuf, &'static str> {
    let canonical = PrivateFs::validate_path_within_roots(
        Path::new(path),
        &executor.settings.allowed_ssh_roots,
        &executor.settings.forbidden_roots,
        false,
    )
    .map_err(|_| error_codes::NODE_POLICY_DENIED)?;
    ssh_literal(&canonical)?;
    Ok(canonical)
}

fn ssh_literal(path: &Path) -> Result<&str, &'static str> {
    let path = path.to_str().ok_or(error_codes::NODE_POLICY_DENIED)?;
    validate_ssh_path(path).map_err(|_| error_codes::NODE_POLICY_DENIED)?;
    Ok(path)
}

pub(super) async fn run(mut prepared: PreparedProcess, ctx: RunContext) -> Completed {
    let RunContext {
        execution,
        runtime,
        output_limit,
        mut stop,
        mut control,
        started,
    } = ctx;
    if *control.borrow() != Stop::Running {
        return Completed::stopped_before_start(execution, *control.borrow());
    }
    if *stop.borrow() != Stop::Running {
        return Completed::stopped_before_start(execution, *stop.borrow());
    }
    let Ok(start) = MonotonicClock::now() else {
        return Completed::failure(execution, error_codes::NODE_SPAWN_FAILED, false);
    };
    let mut handle = match ProcessHandle::spawn_isolated_group(&mut prepared.command) {
        Ok(handle) => handle,
        Err(error) => return spawn_failure(execution, &error),
    };
    let _ = started.send(());
    drop(prepared.command);
    let stdout = handle.take_stdout();
    let stderr = handle.take_stderr();
    let mut capture = Capture::new(output_limit);
    let (mut result, drained) = {
        let lifecycle = async {
            tokio::select! {
                biased;
                signal = stopped(&mut stop, &mut control) => {
                    let grace = if signal == Stop::Revoked { Duration::ZERO } else { GRACE };
                    terminate(&mut handle, grace, &mut control).await;
                    Completed::stopped(execution, signal)
                }
                () = deadline(start, runtime) => {
                    terminate(&mut handle, GRACE, &mut control).await;
                    Completed::timed_out(execution)
                }
                status = handle.wait_and_cleanup() => {
                    match status {
                        Ok(status) => exit_result(execution, status.code()),
                        Err(_) => {
                            terminate(&mut handle, Duration::ZERO, &mut control).await;
                            Completed::new(execution, TerminalExecutionState::Unknown, true, Some(error_codes::NODE_SPAWN_FAILED))
                        }
                    }
                }
            }
        };
        let drain = drain_streams(stdout, stderr, &mut capture);
        tokio::pin!(lifecycle, drain);
        tokio::select! {
            drained = &mut drain => (lifecycle.await, drained),
            result = &mut lifecycle => (result, tokio::time::timeout(POST_REAP_FLUSH, drain).await.unwrap_or(false)),
        }
    };
    capture.truncated |= !drained;
    result.capture(capture);
    result
}

async fn terminate(handle: &mut ProcessHandle, grace: Duration, stop: &mut watch::Receiver<Stop>) {
    let result = tokio::select! {
        biased;
        () = revoked(stop) => handle.terminate_group(Duration::ZERO).await,
        status = handle.terminate_group(grace) => status,
    };
    if result.is_err() && handle.terminate_group(Duration::ZERO).await.is_err() {
        diagnostic!("Could not confirm process-group cleanup");
    }
}

async fn revoked(stop: &mut watch::Receiver<Stop>) {
    let _ = stop.wait_for(|signal| *signal == Stop::Revoked).await;
}

fn spawn_failure(execution: ExecutionIdentity, error: &PlatformError) -> Completed {
    let code = error_codes::NODE_SPAWN_FAILED;
    match error {
        PlatformError::Io {
            operation: "subscribe_child_exit" | "check_child_signal" | "spawn_process_group",
            ..
        } => Completed::failure(execution, code, false),
        PlatformError::Io {
            operation: "register_process_pipes_after_spawn",
            ..
        } => Completed::failure(execution, code, true),
        _ => Completed::new(execution, TerminalExecutionState::Unknown, true, Some(code)),
    }
}

fn exit_result(execution: ExecutionIdentity, exit_code: Option<i32>) -> Completed {
    let mut result = match exit_code {
        Some(0) => Completed::new(execution, TerminalExecutionState::Succeeded, true, None),
        Some(_) => Completed::new(execution, TerminalExecutionState::Failed, true, None),
        None => Completed::failure(execution, error_codes::NODE_PROCESS_SIGNALED, true),
    };
    result.metadata.exit_code = exit_code;
    result
}

async fn drain_streams(
    mut stdout: Option<impl AsyncRead + Unpin>,
    mut stderr: Option<impl AsyncRead + Unpin>,
    capture: &mut Capture,
) -> bool {
    let mut out = Zeroizing::new([0; 8192]);
    let mut err = Zeroizing::new([0; 8192]);
    let mut complete = true;
    while stdout.is_some() || stderr.is_some() {
        let (is_stderr, read) = tokio::select! {
            value = read(&mut stdout, &mut out[..]) => (false, value),
            value = read(&mut stderr, &mut err[..]) => (true, value),
        };
        match read {
            Ok(0) | Err(_) => {
                complete &= read.is_ok();
                if is_stderr {
                    stderr = None;
                } else {
                    stdout = None;
                }
            }
            Ok(n) => {
                let bytes = if is_stderr {
                    &mut err[..n]
                } else {
                    &mut out[..n]
                };
                capture.append(is_stderr, bytes);
                bytes.zeroize();
            }
        }
    }
    complete
}

async fn read(
    pipe: &mut Option<impl AsyncRead + Unpin>,
    buffer: &mut [u8],
) -> std::io::Result<usize> {
    match pipe {
        Some(pipe) => pipe.read(buffer).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt, path::PathBuf};

    use efferian_protocol::{
        EgressPolicy, ExecutionId, HistoryId, NodeId, PlatformOs, RosterSyncPayload,
    };

    use super::*;
    use crate::config::Settings;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct Directory(PathBuf);

    impl Directory {
        fn new() -> Result<Self, Box<dyn std::error::Error>> {
            let path =
                std::env::temp_dir().join(format!("efferian-process-test-{}", NodeId::new()));
            Ok(Self(PrivateFs::ensure_private_dir(&path)?))
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn settings(state: &Path, ephemeral: &Path, root: &Path) -> Settings {
        Settings {
            state_dir: state.to_path_buf(),
            ephemeral_dir: ephemeral.to_path_buf(),
            ca_cert: None,
            allow_insecure_http: false,
            allowed_cwd_roots: vec![],
            allowed_ssh_roots: vec![root.to_path_buf()],
            forbidden_roots: vec![],
            max_concurrent: 4,
            max_runtime_ms: 30_000,
            max_page_count: 64,
            allow_identity_file: true,
            egress: EgressPolicy::default(),
            roster: RosterSyncPayload {
                platform_os: PlatformOs::Linux,
                platform_arch: std::env::consts::ARCH.into(),
                allowed_cwd_roots: vec![],
                max_concurrent_executions: 4,
                active_execution_ids: vec![],
                pending_receipt_count: 0,
            },
        }
    }

    #[test]
    fn ssh_exec_options_use_literal_identity_without_default_key_fallback() -> TestResult {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let fixture = Directory::new()?;
        let state = PrivateFs::ensure_private_dir(&fixture.0.join("state"))?;
        let ssh = PrivateFs::ensure_private_dir(&fixture.0.join("ssh"))?;
        let known = ssh.join("known-hosts");
        let key = ssh.join("é-key=known");
        fs::write(&known, b"test public host identity")?;
        fs::write(&key, b"test key file")?;
        for file in [&known, &key] {
            fs::set_permissions(file, fs::Permissions::from_mode(0o600))?;
        }
        let executor = Executor::new(settings(&state, &state.join("ephemeral"), &ssh), &state)?;
        let req = ExecuteReqPayload {
            execution_id: ExecutionId::new(),
            request_key: crate::executor::fixture_key(HistoryId::new()),
            action: ResolvedAction::Ssh {
                host: "localhost".into(),
                port: 2222,
                user: "runner".into(),
                command: "/bin/printf".into(),
                args: vec!["a b's".into()],
                known_hosts_file: known.to_str().ok_or("invalid fixture path")?.into(),
                identity_file: Some(key.to_str().ok_or("invalid fixture path")?.into()),
            },
            env_secrets: BTreeMap::new(),
            http_auth_headers: vec![],
            ssh_key_pem: None,
            runtime_ms: 3000,
            max_output_bytes: 1024,
        };
        executor.validate(&req)?;
        let command = prepare(&executor, req)?.command;
        fs::remove_file(&key)?;
        let args: Vec<_> = command.as_std().get_args().collect();
        let identity = format!("IdentityFile={}", key.display());
        let known_hosts = format!("UserKnownHostsFile={}", known.display());
        for required in [
            &*identity,
            &*known_hosts,
            "IdentityAgent=none",
            "IdentitiesOnly=yes",
        ] {
            assert!(
                args.windows(2)
                    .any(|pair| pair[0] == "-o" && pair[1] == required),
                "missing {required}"
            );
        }
        assert!(!args.contains(&std::ffi::OsStr::new("-i")));
        Ok(())
    }

    #[test]
    fn another_node_cannot_wipe_ephemeral_files_under_the_first_nodes_lock() -> TestResult {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let fixture = Directory::new()?;
        let a = PrivateFs::ensure_private_dir(&fixture.0.join("state-a"))?;
        let b = PrivateFs::ensure_private_dir(&fixture.0.join("state-b"))?;
        let shared = fixture.0.join("ephemeral");
        let one = Executor::new(settings(&a, &shared, &fixture.0), &a)?;
        let path = shared.join("scripts/active");
        fs::write(&path, b"active fixture script")?;
        assert!(Executor::new(settings(&b, &shared, &fixture.0), &b).is_err());
        assert!(path.exists());
        drop(one);
        let _two = Executor::new(settings(&b, &shared, &fixture.0), &b)?;
        assert!(!path.exists());
        Ok(())
    }
}
