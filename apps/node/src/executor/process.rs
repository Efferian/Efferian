use std::{
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    time::Duration,
};

use efferian_platform::{
    EphemeralDir, EphemeralSecretFile, PlatformError, PrivateFs, ProcessHandle, safe_path,
};
use efferian_protocol::{
    ExecuteReqPayload, ProcessInput, ResolvedAction, SecretString, TerminalExecutionState,
    ZeroizingBytes, build_ssh_remote_command, error_codes, validate_ssh_path, validate_strict_json,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::{ChildStdin, Command},
    sync::watch,
};
use zeroize::{Zeroize, Zeroizing};

use super::{
    Capture, Completed, ExecutionIdentity, Executor, MonotonicClock, RunContext, Stop, deadline,
    stopped,
};

const GRACE: Duration = Duration::from_secs(5);
const POST_REAP_FLUSH: Duration = Duration::from_millis(300);
// Bounded wait for `SIGCHLD` after stdin delivery fails (`EPIPE`): lets a
// fast-exiting child finish reaping in milliseconds instead of sleeping the
// full 5s `GRACE` window, while still escalating live children to `SIGTERM`.
const DELIVERY_EXIT_GRACE: Duration = Duration::from_millis(100);

pub(super) struct PreparedProcess {
    command: Command,
    stdin_json: Option<SecretString>,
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
    let mut stdin_json = None;
    let mut command = match request.action {
        ResolvedAction::Command {
            program,
            io,
            cwd,
            env,
        } => {
            let cwd = local_cwd(executor, &cwd)?;
            let mut command = command(program);
            command.current_dir(cwd).envs(env);
            stdin_json = configure_input(&mut command, io);
            command
        }
        ResolvedAction::Script {
            interpreter,
            mut code,
            io,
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
                .envs(env)
                .env("PYTHONSAFEPATH", "1");
            stdin_json = configure_input(&mut command, io);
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
                Some(path) if executor.settings.allow_identity_file => {
                    local_ssh_private_key(executor, &path)?
                }
                Some(_) => return Err(error_codes::NODE_POLICY_DENIED),
                None => {
                    let source = request
                        .ssh_key_pem
                        .as_ref()
                        .ok_or(error_codes::NODE_INVALID_REQUEST)?;
                    let mut pem = ZeroizingBytes::with_capacity(source.len().saturating_add(1));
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
        stdin_json,
        _file: file,
        _directory: directory,
    })
}

fn configure_input(command: &mut Command, io: ProcessInput) -> Option<SecretString> {
    match io {
        ProcessInput::Text { args } => {
            command.args(args);
            None
        }
        ProcessInput::Json { stdin_json } => {
            command.stdin(Stdio::piped());
            Some(stdin_json)
        }
    }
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

fn local_ssh_private_key(executor: &Executor, path: &str) -> Result<PathBuf, &'static str> {
    let canonical = local_ssh(executor, path)?;
    PrivateFs::verify_private_file(&canonical).map_err(|_| error_codes::NODE_POLICY_DENIED)?;
    Ok(canonical)
}

fn ssh_literal(path: &Path) -> Result<&str, &'static str> {
    let path = path.to_str().ok_or(error_codes::NODE_POLICY_DENIED)?;
    validate_ssh_path(path).map_err(|_| error_codes::NODE_POLICY_DENIED)?;
    Ok(path)
}

enum Interrupted {
    Stop(Stop),
    Timeout,
    Delivery,
    Wait,
}

enum FinalStatus {
    Exited(ExitStatus),
    PostReapStop(Stop, ExitStatus),
    PostReapTimeout(ExitStatus),
    Interrupted(Interrupted, Option<ExitStatus>),
}

pub(super) async fn run(mut prepared: PreparedProcess, ctx: RunContext) -> Completed {
    let RunContext {
        execution,
        runtime,
        budget,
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
    let json = prepared.stdin_json.is_some();
    let mut delivered = !json;
    let mut stdout = Capture::new(budget.stdout_bytes);
    let mut stderr = Capture::new(budget.stderr_bytes);
    // Keep stdout/stderr drains alive across termination so buffered stderr
    // diagnostics are preserved on input_delivery_failed, Timeout, and Cancel,
    // while ChildStdin is still dropped in an inner scope before terminate().
    let outcome = {
        let out = handle.take_stdout();
        let err = handle.take_stderr();
        let mut drained = false;
        let drains = async {
            tokio::join!(drain(out, &mut stdout), drain(err, &mut stderr));
        };
        tokio::pin!(drains);

        enum LoopEnd {
            Exited(ExitStatus),
            PostReapStop(Stop, ExitStatus),
            PostReapTimeout(ExitStatus),
            Interrupted(Interrupted),
        }

        let ended = {
            let input = deliver(handle.take_stdin(), prepared.stdin_json);
            let signal = stopped(&mut stop, &mut control);
            let expired = deadline(start, runtime);
            let wait = handle.wait_and_cleanup();
            let delivery_wait = tokio::time::sleep(Duration::MAX);
            let mut delivery_failed = false;
            tokio::pin!(signal, expired, wait, input, delivery_wait);
            loop {
                tokio::select! {
                    biased;
                    reason = &mut signal => break LoopEnd::Interrupted(Interrupted::Stop(reason)),
                    () = &mut expired => break LoopEnd::Interrupted(Interrupted::Timeout),
                    status = &mut wait => {
                        let Ok(status) = status else {
                            break LoopEnd::Interrupted(Interrupted::Wait);
                        };
                        if !drained {
                            // An escaped descendant can retain a pipe indefinitely.
                            let elapsed = start.elapsed().unwrap_or(runtime);
                            let cap_flush = elapsed.saturating_add(POST_REAP_FLUSH);
                            let flush = runtime.min(cap_flush);
                            let flush_hit_runtime = flush < cap_flush || elapsed >= runtime;
                            enum FlushStop {
                                Drained,
                                FlushBudget,
                                Runtime,
                                Signal(Stop),
                            }
                            let stop_reason = tokio::select! {
                                biased;
                                () = &mut drains => {
                                    drained = true;
                                    FlushStop::Drained
                                }
                                reason = &mut signal => FlushStop::Signal(reason),
                                () = deadline(start, flush) => {
                                    if flush_hit_runtime {
                                        FlushStop::Runtime
                                    } else {
                                        FlushStop::FlushBudget
                                    }
                                }
                            };
                            match stop_reason {
                                FlushStop::Drained | FlushStop::FlushBudget => {}
                                FlushStop::Signal(reason) => {
                                    break LoopEnd::PostReapStop(reason, status);
                                }
                                FlushStop::Runtime => {
                                    break LoopEnd::PostReapTimeout(status);
                                }
                            }
                        }
                        break LoopEnd::Exited(status);
                    }
                    () = &mut delivery_wait, if delivery_failed => {
                        break LoopEnd::Interrupted(Interrupted::Delivery);
                    }
                    written = &mut input, if !delivered && !delivery_failed => {
                        if written.is_err() {
                            delivery_failed = true;
                            delivery_wait
                                .as_mut()
                                .reset(tokio::time::Instant::now() + DELIVERY_EXIT_GRACE);
                        } else {
                            delivered = true;
                        }
                    }
                    () = &mut drains, if !drained => drained = true,
                }
            }
        };

        match ended {
            LoopEnd::Exited(status) => FinalStatus::Exited(status),
            LoopEnd::PostReapStop(reason, status) => FinalStatus::PostReapStop(reason, status),
            LoopEnd::PostReapTimeout(status) => FinalStatus::PostReapTimeout(status),
            LoopEnd::Interrupted(reason) => {
                let grace = match reason {
                    Interrupted::Stop(Stop::Revoked) | Interrupted::Wait => Duration::ZERO,
                    _ => GRACE,
                };
                let status = if drained {
                    terminate(&mut handle, grace, &mut control).await
                } else {
                    let term = terminate(&mut handle, grace, &mut control);
                    tokio::pin!(term);
                    loop {
                        tokio::select! {
                            biased;
                            status = &mut term => break status,
                            () = &mut drains, if !drained => drained = true,
                        }
                    }
                };
                if !drained && !matches!(reason, Interrupted::Stop(Stop::Revoked | Stop::Shutdown))
                {
                    tokio::select! {
                        biased;
                        () = &mut drains => {},
                        () = revoked(&mut control) => {},
                        () = tokio::time::sleep(POST_REAP_FLUSH) => {},
                    }
                }
                FinalStatus::Interrupted(reason, status)
            }
        }
    };
    let mut result = match outcome {
        FinalStatus::Interrupted(reason, status) => interrupted(execution, reason, status),
        FinalStatus::PostReapStop(reason, status) if json && !stdout.eof => {
            interrupted(execution, Interrupted::Stop(reason), Some(status))
        }
        FinalStatus::PostReapTimeout(status) if json && !stdout.eof => {
            interrupted(execution, Interrupted::Timeout, Some(status))
        }
        FinalStatus::Exited(status)
        | FinalStatus::PostReapStop(_, status)
        | FinalStatus::PostReapTimeout(status) => {
            if delivered {
                exit_result(execution, status.code())
            } else {
                interrupted(execution, Interrupted::Delivery, Some(status))
            }
        }
    };
    if json {
        finish_json(&mut result, &mut stdout);
    }
    result.capture(stdout, Some(stderr));
    result
}

async fn deliver(pipe: Option<ChildStdin>, input: Option<SecretString>) -> std::io::Result<()> {
    let (Some(mut pipe), Some(input)) = (pipe, input) else {
        return Err(std::io::ErrorKind::BrokenPipe.into());
    };
    pipe.write_all(input.expose_secret().as_bytes()).await?;
    // Dropping the sole write end delivers EOF without a trailing delimiter.
    pipe.shutdown().await
}

fn finish_json(result: &mut Completed, stdout: &mut Capture) {
    if result.metadata.state == TerminalExecutionState::Succeeded {
        let code = if stdout.overflow {
            error_codes::OUTPUT_TOO_LARGE
        } else if !stdout.eof || validate_strict_json(&stdout.bytes).is_err() {
            error_codes::INVALID_OUTPUT
        } else {
            return;
        };
        result.metadata.state = TerminalExecutionState::Failed;
        result.metadata.error_code = Some(code.into());
    }
    // Never expose partial JSON, or a plausible value from a failed action.
    stdout.bytes.zeroize();
}

fn interrupted(
    execution: ExecutionIdentity,
    reason: Interrupted,
    status: Option<ExitStatus>,
) -> Completed {
    let mut result = match (reason, status) {
        (_, None) | (Interrupted::Wait, _) => Completed::new(
            execution,
            TerminalExecutionState::Unknown,
            true,
            Some(error_codes::NODE_PROCESS_CLEANUP_FAILED),
        ),
        (Interrupted::Stop(signal), _) => Completed::stopped(execution, signal),
        (Interrupted::Timeout, _) => Completed::timed_out(execution),
        (Interrupted::Delivery, _) => {
            Completed::failure(execution, error_codes::INPUT_DELIVERY_FAILED, true)
        }
    };
    result.metadata.exit_code = status.and_then(|status| status.code());
    result
}

async fn terminate(
    handle: &mut ProcessHandle,
    grace: Duration,
    stop: &mut watch::Receiver<Stop>,
) -> Option<ExitStatus> {
    let result = tokio::select! {
        biased;
        () = revoked(stop) => handle.terminate_group(Duration::ZERO).await,
        status = handle.terminate_group(grace) => status,
    };
    if result.is_err() && handle.terminate_group(Duration::ZERO).await.is_err() {
        diagnostic!("Could not confirm process-group cleanup");
        return None;
    }
    // terminate_group has already reaped the leader. Read its cached status.
    handle.wait_and_cleanup().await.ok()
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
        _ => Completed::new(
            execution,
            TerminalExecutionState::Unknown,
            true,
            Some(error_codes::NODE_PROCESS_CLEANUP_FAILED),
        ),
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

async fn drain(pipe: Option<impl AsyncRead + Unpin>, capture: &mut Capture) {
    let Some(mut pipe) = pipe else { return };
    let mut buffer = Zeroizing::new([0; 8192]);
    loop {
        match pipe.read(&mut buffer[..]).await {
            Ok(0) => {
                capture.eof = true;
                return;
            }
            Ok(n) => {
                capture.append(&buffer[..n]);
                buffer[..n].zeroize();
            }
            Err(_) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt, path::PathBuf};

    use efferian_protocol::{
        BridgeMessage, BridgeReceiver, EgressPolicy, ExecutionId, HistoryId, NodeId, PlatformOs,
        RosterSyncPayload, decode_bridge_frame,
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
    fn unconfirmed_cleanup_never_claims_a_definitive_result() {
        let execution = ExecutionIdentity {
            id: ExecutionId::new(),
            key: crate::executor::fixture_key(HistoryId::new()),
        };
        for reason in [
            Interrupted::Stop(Stop::Cancel),
            Interrupted::Timeout,
            Interrupted::Delivery,
            Interrupted::Wait,
        ] {
            let result = interrupted(execution, reason, None);
            assert_eq!(result.metadata.state, TerminalExecutionState::Unknown);
            assert_eq!(
                result.metadata.error_code.as_deref(),
                Some(error_codes::NODE_PROCESS_CLEANUP_FAILED)
            );
            assert!(result.metadata.effect_may_have_occurred);
        }
    }

    #[tokio::test]
    async fn cat_receives_exact_json_and_eof_while_writing_to_stdout() -> TestResult {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let fixture = Directory::new()?;
        let state = PrivateFs::ensure_private_dir(&fixture.0.join("state"))?;
        let work = PrivateFs::ensure_private_dir(&fixture.0.join("work"))?;
        let mut settings = settings(&state, &state.join("ephemeral"), &fixture.0);
        settings.allowed_cwd_roots.push(work.clone());
        let executor = Executor::new(settings, &state)?;
        let input = format!(r#"{{"data":"{}"}}"#, "é".repeat(65_536));
        let request = ExecuteReqPayload {
            execution_id: ExecutionId::new(),
            request_key: crate::executor::fixture_key(HistoryId::new()),
            action: ResolvedAction::Command {
                program: "/bin/cat".into(),
                io: ProcessInput::Json {
                    stdin_json: SecretString::new(&input),
                },
                cwd: work.to_str().ok_or("invalid fixture path")?.into(),
                env: BTreeMap::new(),
            },
            env_secrets: BTreeMap::new(),
            http_auth_headers: vec![],
            ssh_key_pem: None,
            runtime_ms: 3000,
            max_output_bytes: 256 * 1024,
        };
        executor.validate(&request)?;
        let prepared = executor.prepare(request)?;
        let (_stop, stop) = watch::channel(Stop::Running);
        let (started, _) = tokio::sync::oneshot::channel();
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            prepared.run(stop.clone(), stop, started),
        )
        .await?;
        assert_eq!(result.metadata.state, TerminalExecutionState::Succeeded);
        assert!(!result.metadata.truncated);
        let frame = decode_bridge_frame(&result.encode_frame(1)?, BridgeReceiver::Hub)?;
        let BridgeMessage::ExecuteRes(receipt) = frame.message else {
            return Err("expected ExecuteRes".into());
        };
        let output = receipt.decode_and_validate_output(256 * 1024)?;
        assert_eq!(output.stdout.as_slice(), input.as_bytes());
        assert!(output.stderr.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn stderr_diagnostics_survive_timeout_and_cancel_without_leaking_json_stdout()
    -> TestResult {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let fixture = Directory::new()?;
        let state = PrivateFs::ensure_private_dir(&fixture.0.join("state"))?;
        let work = PrivateFs::ensure_private_dir(&fixture.0.join("work"))?;
        let mut settings = settings(&state, &state.join("ephemeral"), &fixture.0);
        settings.allowed_cwd_roots.push(work.clone());
        let executor = Executor::new(settings, &state)?;
        let make_req = |code: String,
                        runtime_ms: u64|
         -> Result<ExecuteReqPayload, Box<dyn std::error::Error>> {
            Ok(ExecuteReqPayload {
                execution_id: ExecutionId::new(),
                request_key: crate::executor::fixture_key(HistoryId::new()),
                action: ResolvedAction::Script {
                    interpreter: "/bin/sh".into(),
                    code,
                    io: ProcessInput::Json {
                        stdin_json: SecretString::new("{}"),
                    },
                    cwd: work.to_str().ok_or("invalid fixture path")?.into(),
                    env: BTreeMap::new(),
                },
                env_secrets: BTreeMap::new(),
                http_auth_headers: vec![],
                ssh_key_pem: None,
                runtime_ms,
                max_output_bytes: 4096,
            })
        };

        // 1. Timeout path preserves pre-signal and SIGTERM-trap stderr while
        //    withholding partial JSON stdout.
        let timeout_code = "trap 'echo shutting-down >&2; exit 0' TERM; printf 'null'; echo started >&2; sleep 30 & wait $!".into();
        let request = make_req(timeout_code, 1000)?;
        executor.validate(&request)?;
        let prepared = executor.prepare(request)?;
        let (_stop, stop) = watch::channel(Stop::Running);
        let (started, _) = tokio::sync::oneshot::channel();
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            prepared.run(stop.clone(), stop, started),
        )
        .await?;
        assert_eq!(result.metadata.state, TerminalExecutionState::TimedOut);
        assert_eq!(
            result.metadata.error_code.as_deref(),
            Some(error_codes::DEADLINE_EXCEEDED)
        );
        let frame = decode_bridge_frame(&result.encode_frame(1)?, BridgeReceiver::Hub)?;
        let BridgeMessage::ExecuteRes(receipt) = frame.message else {
            return Err("expected ExecuteRes".into());
        };
        assert!(receipt.stdout_b64.is_none());
        let stderr = receipt.decode_and_validate_output(4096)?.stderr;
        let stderr_text = String::from_utf8_lossy(&stderr);
        assert!(stderr_text.contains("started"), "{stderr_text}");
        assert!(stderr_text.contains("shutting-down"), "{stderr_text}");

        // 2. Cancel path synchronized via marker file preserves both stderr
        //    messages and withholds JSON stdout.
        let marker = work.join("ready.marker");
        let cancel_code = "trap 'echo shutting-down >&2; exit 0' TERM; printf 'null'; echo started >&2; : > ready.marker; sleep 30 & wait $!".into();
        let request = make_req(cancel_code, 10_000)?;
        executor.validate(&request)?;
        let prepared = executor.prepare(request)?;
        let (cancel_tx, cancel_rx) = watch::channel(Stop::Running);
        let (_control_tx, control_rx) = watch::channel(Stop::Running);
        let (started, _) = tokio::sync::oneshot::channel();
        let run = tokio::spawn(prepared.run(cancel_rx, control_rx, started));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !marker.exists() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "cancel script did not reach ready marker"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _ = cancel_tx.send(Stop::Cancel);
        let result = tokio::time::timeout(Duration::from_secs(10), run).await??;
        assert_eq!(result.metadata.state, TerminalExecutionState::Cancelled);
        assert!(result.metadata.error_code.is_none());
        let frame = decode_bridge_frame(&result.encode_frame(2)?, BridgeReceiver::Hub)?;
        let BridgeMessage::ExecuteRes(receipt) = frame.message else {
            return Err("expected ExecuteRes".into());
        };
        assert!(receipt.stdout_b64.is_none());
        let stderr = receipt.decode_and_validate_output(4096)?.stderr;
        let stderr_text = String::from_utf8_lossy(&stderr);
        assert!(stderr_text.contains("started"), "{stderr_text}");
        assert!(stderr_text.contains("shutting-down"), "{stderr_text}");
        Ok(())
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

        // An owner-only read-only (0400) private key is accepted, whereas a
        // world-readable (0644) or group-readable (0640) identity_file is
        // rejected pre-start with `node_policy_denied`.
        fs::write(&key, b"test key file")?;
        for (mode, allowed) in [(0o400, true), (0o644, false), (0o640, false)] {
            fs::set_permissions(&key, fs::Permissions::from_mode(mode))?;
            let req = ExecuteReqPayload {
                execution_id: ExecutionId::new(),
                request_key: crate::executor::fixture_key(HistoryId::new()),
                action: ResolvedAction::Ssh {
                    host: "localhost".into(),
                    port: 2222,
                    user: "runner".into(),
                    command: "/bin/printf".into(),
                    args: vec!["ok".into()],
                    known_hosts_file: known.to_str().ok_or("invalid fixture path")?.into(),
                    identity_file: Some(key.to_str().ok_or("invalid fixture path")?.into()),
                },
                env_secrets: BTreeMap::new(),
                http_auth_headers: vec![],
                ssh_key_pem: None,
                runtime_ms: 3000,
                max_output_bytes: 1024,
            };
            if allowed {
                prepare(&executor, req)?;
            } else {
                assert_eq!(
                    prepare(&executor, req).err(),
                    Some(error_codes::NODE_POLICY_DENIED)
                );
            }
        }
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600))?;
        // A multi-hard-link private key is also rejected pre-start.
        let alias = ssh.join("key-hardlink");
        fs::hard_link(&key, &alias)?;
        let linked_req = ExecuteReqPayload {
            execution_id: ExecutionId::new(),
            request_key: crate::executor::fixture_key(HistoryId::new()),
            action: ResolvedAction::Ssh {
                host: "localhost".into(),
                port: 2222,
                user: "runner".into(),
                command: "/bin/printf".into(),
                args: vec!["ok".into()],
                known_hosts_file: known.to_str().ok_or("invalid fixture path")?.into(),
                identity_file: Some(key.to_str().ok_or("invalid fixture path")?.into()),
            },
            env_secrets: BTreeMap::new(),
            http_auth_headers: vec![],
            ssh_key_pem: None,
            runtime_ms: 3000,
            max_output_bytes: 1024,
        };
        assert_eq!(
            prepare(&executor, linked_req).err(),
            Some(error_codes::NODE_POLICY_DENIED)
        );
        fs::remove_file(&alias)?;
        fs::remove_file(&key)?;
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

    #[tokio::test]
    async fn broken_stdin_on_fast_exiting_child_reaps_without_waiting_full_grace() -> TestResult {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let fixture = Directory::new()?;
        let state = PrivateFs::ensure_private_dir(&fixture.0.join("state"))?;
        let shared = fixture.0.join("ephemeral");
        let work = fixture.0.join("work");
        fs::create_dir_all(&work)?;
        let mut cfg = settings(&state, &shared, &work);
        cfg.allowed_cwd_roots.push(work.clone());
        let executor = Executor::new(cfg, &state)?;
        let big_payload = format!("{{\"data\":\"{}\"}}", "x".repeat(200 * 1024));
        let execution_id = ExecutionId::new();
        let request_key = crate::executor::fixture_key(HistoryId::new());
        let req = ExecuteReqPayload {
            execution_id,
            request_key,
            action: ResolvedAction::Script {
                interpreter: "/bin/sh".into(),
                code: "exec <&-; echo early-stderr >&2; sleep 0.02; exit 0".into(),
                io: ProcessInput::Json {
                    stdin_json: SecretString::new(big_payload),
                },
                cwd: work.to_str().ok_or("invalid work dir")?.into(),
                env: BTreeMap::new(),
            },
            env_secrets: BTreeMap::new(),
            http_auth_headers: vec![],
            ssh_key_pem: None,
            runtime_ms: 4_000,
            max_output_bytes: 4_096,
        };
        req.validate_resolved(60_000, &efferian_protocol::EgressPolicy::default())?;
        let budget = req.action.output_budget(req.max_output_bytes);
        let mut prepared =
            prepare(&executor, req).map_err(|code| format!("prepare failed: {code}"))?;
        // Force a deterministic BrokenPipe on stdin delivery regardless of OS
        // pipe buffer capacity (e.g. 256 KiB / 1 MiB pipes on ARM64 Linux).
        prepared.command.stdin(Stdio::null());
        let (_stop_tx, stop) = watch::channel(Stop::Running);
        let (_control_tx, control) = watch::channel(Stop::Running);
        let (started, _rx) = tokio::sync::oneshot::channel();
        let ctx = RunContext {
            execution: ExecutionIdentity {
                id: execution_id,
                key: request_key,
            },
            runtime: Duration::from_secs(4),
            budget,
            stop,
            control,
            started,
        };
        let started_at = std::time::Instant::now();
        let completed = run(prepared, ctx).await;
        let elapsed = started_at.elapsed();
        assert_eq!(completed.metadata.state, TerminalExecutionState::Failed);
        assert_eq!(
            completed.metadata.error_code.as_deref(),
            Some(error_codes::INPUT_DELIVERY_FAILED)
        );
        assert_eq!(completed.metadata.exit_code, Some(0));
        assert!(
            elapsed < Duration::from_secs(2),
            "broken stdin on fast-exiting child took {elapsed:?} (should not sleep 5s GRACE)"
        );
        Ok(())
    }
}
