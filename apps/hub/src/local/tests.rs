use std::{fs, path::PathBuf, sync::Arc, time::Duration};

use efferian_platform::{FileLock, LocalDir, PlatformError, PrivateFs};
use efferian_protocol::{
    API_CONTRACT_VERSION, HEADER_CONTRACT_VERSION, HEADER_HISTORY_ID, HEADER_HUB_ID, HistoryId,
    local::{
        Admission, CONTROL_LIMIT, Control, ControlReply, ControlRequest, Installation, LocalId,
        Phase, Reason, Service,
    },
};
use reqwest::StatusCode;
use tokio::{net::TcpListener, sync::oneshot, time::timeout};

use super::{Controller, Launch};
use crate::{
    config::Config,
    http::{self, AppState},
    http_transport,
    node_bridge::LiveNodeBridge,
    operations::{self, OperationError},
    storage::{
        OpenMode, ShutdownReport, StorageClock, StorageConfig, StorageRuntime, SystemStorageClock,
    },
    test_support::{TestDir, TestResult},
};

struct Fixture {
    _tmp: TestDir,
    root: PathBuf,
    initial: Installation,
}

impl Fixture {
    fn new(port: u16) -> TestResult<Self> {
        let tmp = TestDir::new("local")?;
        let root = PrivateFs::create_exclusive_private_dir(&tmp.join("local"))?;
        let initial = Installation {
            version: API_CONTRACT_VERSION,
            installation_id: LocalId::new(),
            root: root.clone(),
            endpoint: format!("http://127.0.0.1:{port}"),
            hub: None,
            hub_launch_id: LocalId::new(),
            node: None,
            phase: Phase::Initializing,
            last_failure: None,
        };
        for path in ["local.lock", "state.lock"] {
            drop(FileLock::acquire_exclusive(&root.join(path))?);
        }
        for service in ["hub", "node"] {
            let dir = PrivateFs::create_exclusive_private_dir(&root.join(service))?;
            drop(FileLock::acquire_exclusive(
                &dir.join(format!("{service}.lock")),
            )?);
            PrivateFs::write_private_file_atomic(
                &dir,
                "managed",
                initial.installation_id.to_string().as_bytes(),
            )?;
        }
        PrivateFs::write_private_file_atomic(&root, "local.json", &initial.encode()?)?;
        Ok(Self {
            _tmp: tmp,
            root,
            initial,
        })
    }

    fn state(&self) -> TestResult<Installation> {
        Ok(Installation::decode(
            &LocalDir::open(&self.root)?.read()?,
            &self.root,
        )?)
    }

    fn save(&self, state: &Installation) -> TestResult {
        LocalDir::open(&self.root)?
            .lock()?
            .write(&state.encode()?)?;
        Ok(())
    }

    fn checking(&self) -> TestResult<Installation> {
        let mut state = self.state()?;
        state.phase = Phase::Checking {
            attempt_id: LocalId::new(),
        };
        self.save(&state)?;
        Ok(state)
    }

    fn launch(&self) -> TestResult<Launch> {
        Ok(Launch::new(
            &self.root,
            self.state()?.hub_launch_id,
            &self.root.join("hub"),
        )?)
    }

    fn init(&self) -> TestResult {
        operations::init_managed(
            self.launch()?,
            "admin",
            &self.root.join("owner.token"),
            &StorageConfig::default(),
        )?;
        Ok(())
    }

    fn start(&self) -> TestResult<(Arc<Controller>, StorageRuntime)> {
        let launch = Arc::new(self.launch()?);
        let config = Config::local(
            self.root.join("hub"),
            ([127, 0, 0, 1], launch.initial.port()?).into(),
        );
        let clock: Arc<dyn StorageClock> = Arc::new(SystemStorageClock::new()?);
        let (opened, vault) =
            operations::open_managed(&launch, &config.storage_config(), Arc::clone(&clock))?;
        let (storage, runtime) = opened.start_runtime()?;
        let bridge = Arc::new(LiveNodeBridge::new(storage.clone(), vault.clone(), 4));
        let app = AppState::new(storage, vault, clock, Arc::new(config), bridge.clone());
        Ok((Controller::new(launch, app, bridge)?, runtime))
    }
}

fn request(state: &Installation, command: Control) -> TestResult<ControlRequest> {
    Ok(ControlRequest {
        identity: state.identity(Service::Hub)?,
        command,
    })
}

async fn execute(hub: &Arc<Controller>, request: ControlRequest) -> TestResult<ControlReply> {
    hub.execute(request)
        .await
        .map_err(|reason| format!("unexpected control refusal: {reason:?}").into())
}

#[test]
fn managed_init_revalidates_under_the_sidecar_and_only_recovers_its_own_seed() -> TestResult {
    let fixture = Fixture::new(8080)?;
    let delayed = fixture.launch()?;
    let token = fixture.root.join("owner.token");
    let mut pending = fixture.initial.clone();
    pending.hub_launch_id = LocalId::new();
    fixture.save(&pending)?;
    let config = StorageConfig::default();
    assert!(matches!(
        operations::init_managed(delayed, "admin", &token, &config),
        Err(OperationError::ManagedState)
    ));
    assert!(!token.exists());
    assert!(!fixture.root.join("hub/identity.json").exists());
    assert!(matches!(
        operations::init(&fixture.root.join("hub"), "admin", &token, &config),
        Err(OperationError::ManagedDirectory)
    ));

    fixture.init()?;
    let complete = fixture.state()?;
    let original = fs::read(&token)?;
    // Reproduce a helper that published all files but lost its final CAS.
    fixture.save(&pending)?;
    let other = Fixture::new(8081)?;
    other.init()?;
    fs::copy(other.root.join("owner.token"), &token)?;
    assert!(fixture.init().is_err());
    assert_eq!(fixture.state()?, pending);
    fs::write(&token, &original)?;
    fixture.init()?;
    assert_eq!(fixture.state()?, complete);
    assert!(original == fs::read(&token)?);
    assert!(matches!(
        operations::open_existing(
            &fixture.root.join("hub"),
            OpenMode::Serve,
            &config,
            Arc::new(SystemStorageClock::new()?)
        ),
        Err(OperationError::ManagedDirectory)
    ));

    let mut swapped = complete.clone();
    swapped.hub.as_mut().ok_or("missing Hub pins")?.history_id = HistoryId::new();
    fixture.save(&swapped)?;
    assert!(fixture.start().is_err());
    fixture.save(&complete)?;
    fs::remove_file(&token)?;
    fixture.save(&pending)?;
    assert!(fixture.init().is_err());
    assert_eq!(fixture.state()?, pending);
    let sidecar = fixture.root.join("hub/hub.lock");
    fs::remove_file(&sidecar)?;
    assert!(matches!(
        operations::init(&fixture.root.join("hub"), "admin", &token, &config),
        Err(OperationError::ManagedDirectory)
    ));
    assert!(matches!(
        operations::open_existing(
            &fixture.root.join("hub"),
            OpenMode::Serve,
            &config,
            Arc::new(SystemStorageClock::new()?)
        ),
        Err(OperationError::ManagedDirectory)
    ));
    assert!(!sidecar.exists());
    Ok(())
}

#[tokio::test]
async fn both_listeners_share_v1_but_only_private_requests_can_change_admission() -> TestResult {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let port = tcp.local_addr()?.port();
    let fixture = Fixture::new(port)?;
    fixture.init()?;
    let (hub, runtime) = fixture.start()?;
    let router = http::router(hub.app.clone(), port)?;
    let private = hub.bind(&router)?;
    let (stop, stopped) = oneshot::channel::<()>();
    let server = tokio::spawn(http_transport::serve(
        tcp,
        router,
        Some(private),
        32,
        async {
            let _ = stopped.await;
        },
    ));

    let client = || {
        reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
    };
    let tcp = client().build()?;
    let local = client()
        .unix_socket(fixture.root.join("hub.sock"))
        .build()?;
    let url = &fixture.initial.endpoint;
    for client in [&tcp, &local] {
        let info = client
            .get(format!("{url}/v1/info"))
            .send()
            .await?
            .error_for_status()?
            .json::<serde_json::Value>()
            .await?;
        assert_eq!(info["hub_id"], hub.app.storage.hub_id().to_string());
    }

    let state = fixture.checking()?;
    let freeze = request(
        &state,
        Control::Freeze {
            expected: state.phase,
        },
    )?;
    let endpoint = format!("{url}/_local/freeze");
    let token = fs::read_to_string(fixture.root.join("owner.token"))?;
    let response = tcp
        .post(&endpoint)
        .header(HEADER_CONTRACT_VERSION, API_CONTRACT_VERSION)
        .header(HEADER_HUB_ID, freeze.identity.hub.hub_id.to_string())
        .header(
            HEADER_HISTORY_ID,
            freeze.identity.hub.history_id.to_string(),
        )
        .bearer_auth(token.trim())
        .json(&freeze)
        .send()
        .await?;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert!(!String::from_utf8_lossy(&http::openapi_bytes()?).contains("/_local/"));
    let mut stale = freeze;
    stale.identity.launch_id = LocalId::new();
    for (request, expected) in [
        (local.post(&endpoint).json(&stale), StatusCode::CONFLICT),
        (
            local.post(&endpoint).header("origin", url).json(&freeze),
            StatusCode::BAD_REQUEST,
        ),
        (
            local
                .post(&endpoint)
                .header("host", "localhost")
                .json(&freeze),
            StatusCode::BAD_REQUEST,
        ),
        (
            local.post(format!("{url}/_local/inspect")).json(&freeze),
            StatusCode::BAD_REQUEST,
        ),
        (
            local
                .post(&endpoint)
                .header("content-type", "application/json")
                .body(vec![b' '; CONTROL_LIMIT + 1]),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        assert_eq!(request.send().await?.status(), expected);
        assert!(hub.app.storage.admission_open());
        assert_eq!(fixture.state()?, state);
    }

    let get_bad_origin = local
        .get(format!("{url}/_local/inspect"))
        .header("origin", url)
        .send()
        .await?;
    assert_eq!(get_bad_origin.status(), StatusCode::BAD_REQUEST);
    assert_eq!(get_bad_origin.headers()["cache-control"], "no-store");
    assert_eq!(get_bad_origin.headers()["connection"], "close");
    let get_valid_host = local.get(format!("{url}/_local/inspect")).send().await?;
    assert_eq!(get_valid_host.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(get_valid_host.headers()["cache-control"], "no-store");
    assert_eq!(get_valid_host.headers()["connection"], "close");

    let frozen = local
        .post(&endpoint)
        .json(&freeze)
        .send()
        .await?
        .error_for_status()?
        .json::<ControlReply>()
        .await?;
    assert!(matches!(frozen.phase, Phase::Frozen { session: None, .. }));
    assert_eq!(frozen.admission, Admission::Closed);
    assert!(frozen.error.is_none());
    let abort = request(
        &state,
        Control::AbortCheck {
            expected: frozen.phase,
            reason: Reason::ReceiptsPending,
        },
    )?;
    let opened = local
        .post(format!("{url}/_local/resume"))
        .json(&abort)
        .send()
        .await?
        .error_for_status()?
        .json::<ControlReply>()
        .await?;
    assert_eq!(
        (opened.phase, opened.admission),
        (Phase::Open, Admission::Open)
    );
    assert!(opened.error.is_none());
    assert_eq!(fixture.state()?.last_failure, Some(Reason::ReceiptsPending));

    drop(stop);
    server.await??;
    hub.settle().await;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn stalled_controls_have_bounded_slots_and_expire_without_mutations() -> TestResult {
    use axum::{Router, body::Body, http::Request};
    use tower_service::Service;

    let fixture = Fixture::new(8080)?;
    fixture.init()?;
    let (hub, runtime) = fixture.start()?;
    let (_socket, mut router) = hub.bind(&Router::new())?;
    let checking = fixture.checking()?;
    let stalled = |path: &'static str| {
        let body = futures_util::stream::pending::<Result<bytes::Bytes, std::io::Error>>();
        Request::post(path)
            .header("host", "127.0.0.1:8080")
            .header("content-type", "application/json")
            .body(Body::from_stream(body))
    };
    let mut in_flight = Vec::new();
    // 3 stalled /_local/inspect requests saturate the inspect budget, yet the
    // dedicated mutation slot remains available (total concurrent handlers = 4).
    for _ in 0..3 {
        let mut response = Box::pin(router.call(stalled("/_local/inspect")?));
        assert!(futures_util::poll!(response.as_mut()).is_pending());
        in_flight.push(response);
    }
    let rejected_inspect = router.call(stalled("/_local/inspect")?).await?;
    assert_eq!(rejected_inspect.status(), StatusCode::SERVICE_UNAVAILABLE);
    let mut stalled_freeze = Box::pin(router.call(stalled("/_local/freeze")?));
    assert!(futures_util::poll!(stalled_freeze.as_mut()).is_pending());
    in_flight.push(stalled_freeze);
    let rejected_freeze = router.call(stalled("/_local/freeze")?).await?;
    assert_eq!(rejected_freeze.status(), StatusCode::SERVICE_UNAVAILABLE);
    tokio::time::advance(Duration::from_secs(2)).await;
    for response in in_flight {
        assert_eq!(response.await?.status(), StatusCode::REQUEST_TIMEOUT);
    }
    assert_eq!(hub.inspect_handlers.available_permits(), 3);
    assert_eq!(hub.mutation_handlers.available_permits(), 1);
    assert_eq!(fixture.state()?, checking);
    assert!(hub.app.storage.admission_open());
    hub.settle().await;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn refusal_rolls_back_but_an_unverified_node_is_never_treated_as_hub_only() -> TestResult {
    use efferian_protocol::{
        NodeId,
        local::{LocalNode, Registration},
    };
    let fixture = Fixture::new(8080)?;
    fixture.init()?;
    let (hub, runtime) = fixture.start()?;
    let _hub_sock = hub.bind_hub_socket()?;
    let mut state = fixture.checking()?;
    state.node = Some(LocalNode {
        launch_id: LocalId::new(),
        work_root: "/workspace-local-root".into(),
        registration: Registration::Enrolled {
            node_id: NodeId::new(),
        },
    });
    fixture.save(&state)?;
    let reply = execute(
        &hub,
        request(
            &state,
            Control::Freeze {
                expected: state.phase,
            },
        )?,
    )
    .await?;
    assert_eq!(reply.error, Some(Reason::NodeUnavailable));
    assert_eq!(
        (reply.phase, reply.admission),
        (Phase::Open, Admission::Open)
    );
    let current = fixture.state()?;
    assert_eq!(current.last_failure, reply.error);
    assert_eq!(current.node, state.node);
    assert!(hub.app.storage.admission_open());
    assert!(hub.app.is_accepting());
    hub.settle().await;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn reopening_precedes_listeners_and_rejects_stale_finish() -> TestResult {
    let fixture = Fixture::new(8080)?;
    fixture.init()?;
    let mut state = fixture.state()?;
    state.phase = Phase::Reopening {
        attempt_id: LocalId::new(),
    };
    fixture.save(&state)?;
    let (hub, runtime) = fixture.start()?;
    let _hub_sock = hub.bind_hub_socket()?;
    assert!(!hub.app.storage.admission_open());
    let late = Control::Finish {
        expected: Phase::Frozen {
            attempt_id: LocalId::new(),
            session: None,
            expires_ns: u64::MAX,
        },
    };
    let reply = execute(&hub, request(&state, late)?).await?;
    assert_eq!(reply.error, Some(Reason::IdentityConflict));
    assert_eq!(reply.admission, Admission::Closed);
    assert_eq!(fixture.state()?, state);
    let replaced = Control::CompleteReopen {
        node_launch: Some(LocalId::new()),
        node_pins: None,
        expected: state.phase,
        epoch: None,
    };
    let reply = execute(&hub, request(&state, replaced)?).await?;
    assert_eq!(reply.error, Some(Reason::IdentityConflict));
    assert_eq!(reply.admission, Admission::Closed);
    let valid = Control::CompleteReopen {
        node_launch: None,
        node_pins: None,
        expected: state.phase,
        epoch: None,
    };
    let reply = execute(&hub, request(&state, valid)?).await?;
    assert_eq!(
        (reply.phase, reply.admission),
        (Phase::Open, Admission::Open)
    );
    assert!(reply.error.is_none());
    hub.settle().await;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn stale_attempts_cannot_reopen_after_the_decision_or_stop_the_next_generation() -> TestResult
{
    let fixture = Fixture::new(8080)?;
    fixture.init()?;
    let (hub, runtime) = fixture.start()?;
    let _hub_sock = hub.bind_hub_socket()?;
    let missed = fixture.checking()?;
    let canceled = execute(
        &hub,
        request(
            &missed,
            Control::AbortCheck {
                expected: missed.phase,
                reason: Reason::Interrupted,
            },
        )?,
    )
    .await?;
    assert_eq!(
        (canceled.phase, canceled.admission),
        (Phase::Open, Admission::Open)
    );
    let delayed = execute(
        &hub,
        request(
            &missed,
            Control::Freeze {
                expected: missed.phase,
            },
        )?,
    )
    .await?;
    assert_eq!(delayed.error, Some(Reason::IdentityConflict));
    let first = fixture.checking()?;
    let frozen = execute(
        &hub,
        request(
            &first,
            Control::Freeze {
                expected: first.phase,
            },
        )?,
    )
    .await?;
    let obsolete = request(
        &first,
        Control::Finish {
            expected: frozen.phase,
        },
    )?;
    let canceled = execute(
        &hub,
        request(
            &first,
            Control::AbortCheck {
                expected: frozen.phase,
                reason: Reason::Interrupted,
            },
        )?,
    )
    .await?;
    assert_eq!(canceled.admission, Admission::Open);
    let second = fixture.checking()?;
    let frozen = execute(
        &hub,
        request(
            &second,
            Control::Freeze {
                expected: second.phase,
            },
        )?,
    )
    .await?;
    let delayed = execute(&hub, obsolete).await?;
    assert_eq!(delayed.error, Some(Reason::IdentityConflict));
    assert_eq!(delayed.phase, frozen.phase);
    assert!(!hub.app.storage.admission_open());
    let finish = execute(
        &hub,
        request(
            &second,
            Control::Finish {
                expected: frozen.phase,
            },
        )?,
    )
    .await?;
    assert!(matches!(finish.phase, Phase::StoppingHub { .. }));
    assert_eq!(finish.phase.attempt(), frozen.phase.attempt());
    assert_eq!(finish.admission, Admission::Closed);
    assert!(!hub.app.is_accepting());
    assert_eq!(
        hub.execute(request(
            &second,
            Control::AbortCheck {
                expected: frozen.phase,
                reason: Reason::Interrupted,
            }
        )?)
        .await,
        Err(Reason::Unavailable)
    );
    hub.settle().await;

    let sidecar = fixture.root.join("hub/hub.lock");
    let held = sidecar.clone();
    let report = runtime
        .shutdown_with(move |report| {
            assert!(matches!(
                FileLock::acquire_existing(&held),
                Err(PlatformError::LockContended { .. })
            ));
            hub.before_unlock(report)
        })
        .await;
    assert!(matches!(report, ShutdownReport::Complete));
    drop(FileLock::acquire_existing(&sidecar)?);
    let stopped = fixture.state()?;
    assert!(matches!(stopped.phase, Phase::Stopped { .. }));
    assert_eq!(stopped.phase.attempt(), frozen.phase.attempt());
    Ok(())
}

#[tokio::test]
async fn uncertain_publication_requires_the_exact_record_before_sync() -> TestResult {
    let fixture = Fixture::new(8080)?;
    fixture.init()?;
    let (hub, runtime) = fixture.start()?;
    let _hub_sock = hub.bind_hub_socket()?;
    let expected = fixture.state()?;
    let next = fixture.checking()?;
    assert_eq!(
        hub.confirm_publication(&expected),
        Err(Reason::IdentityConflict)
    );
    assert_eq!(fixture.state()?, next);
    assert!(hub.confirm_publication(&next).is_ok());
    hub.settle().await;
    assert_eq!(hub.confirm_publication(&next), Err(Reason::Unavailable));
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn lease_expiry_is_owned_by_the_hub_even_without_a_coordinator() -> TestResult {
    let fixture = Fixture::new(8080)?;
    fixture.init()?;
    let (hub, runtime) = fixture.start()?;
    let _hub_sock = hub.bind_hub_socket()?;
    let checking = fixture.checking()?;
    let frozen = execute(
        &hub,
        request(
            &checking,
            Control::Freeze {
                expected: checking.phase,
            },
        )?,
    )
    .await?;
    assert_eq!(frozen.admission, Admission::Closed);
    // Expire immediately while a competing state transition holds the lock.
    // Wait for the first failed abort rather than guessing how long it takes.
    let held = hub.launch.dir.lock()?;
    *hub.mutation.lock().await = Some(hub.watch(fixture.state()?, 1));
    timeout(Duration::from_secs(3), async {
        while hub.mutation.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }
        let _attempt = hub.mutation.lock().await;
        assert!(!hub.app.storage.admission_open());
    })
    .await?;
    assert_eq!(fixture.state()?.phase, frozen.phase);
    drop(held);
    timeout(Duration::from_secs(3), async {
        while !hub.app.storage.admission_open() {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    let state = fixture.state()?;
    assert_eq!(state.phase, Phase::Open);
    assert_eq!(state.last_failure, Some(Reason::Timeout));
    let stale = execute(
        &hub,
        request(
            &checking,
            Control::Finish {
                expected: frozen.phase,
            },
        )?,
    )
    .await?;
    assert_eq!(stale.error, Some(Reason::IdentityConflict));
    assert_eq!(stale.admission, Admission::Open);
    hub.settle().await;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn expired_hub_only_finish_reports_timeout_and_write_error_before_rename_reopens()
-> TestResult {
    use axum::{Router, body::Body, http::Request};
    use std::os::unix::fs::PermissionsExt;
    use tower_service::Service;

    let fixture = Fixture::new(8080)?;
    fixture.init()?;
    let (hub, runtime) = fixture.start()?;
    let (_socket, mut router) = hub.bind(&Router::new())?;
    let checking = fixture.checking()?;
    let frozen = execute(
        &hub,
        request(
            &checking,
            Control::Freeze {
                expected: checking.phase,
            },
        )?,
    )
    .await?;
    let attempt_id = frozen.phase.attempt().ok_or("missing attempt")?;
    let mut expired = fixture.state()?;
    expired.phase = Phase::Frozen {
        attempt_id,
        expires_ns: 1,
        session: None,
    };
    fixture.save(&expired)?;
    *hub.mutation.lock().await = Some(super::control::Permit::reopening(expired.clone()));
    let reply = execute(
        &hub,
        request(
            &expired,
            Control::Finish {
                expected: expired.phase,
            },
        )?,
    )
    .await?;
    assert_eq!(reply.error, Some(Reason::Timeout));
    assert_eq!(
        (reply.phase, reply.admission),
        (Phase::Open, Admission::Open)
    );
    assert_eq!(fixture.state()?.last_failure, Some(Reason::Timeout));
    assert!(hub.app.storage.admission_open());

    // Simulate a write failure before rename by making R read-only while Freeze
    // attempts to publish Phase::Frozen. The failed write must not leave the
    // Hub wedged once directory permissions are restored.
    let next_checking = fixture.checking()?;
    // Write failure before rename AFTER freeze_admission has closed admission:
    // pause the writer so freeze closes admission first, then make root 0500
    // before the publish step runs; verify admission stayed closed until
    // AbortCheck reopens it.
    let (release_writer, writer_task) = crate::test_support::pause_writer(&hub.app.storage).await?;
    let hub_for_freeze = Arc::clone(&hub);
    let freeze_req = request(
        &next_checking,
        Control::Freeze {
            expected: next_checking.phase,
        },
    )?;
    let freeze_task = tokio::spawn(async move { hub_for_freeze.execute(freeze_req).await });
    let closed_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while hub.app.storage.admission_open() {
        assert!(
            tokio::time::Instant::now() < closed_deadline,
            "freeze never closed admission"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    fs::set_permissions(&fixture.root, fs::Permissions::from_mode(0o500))?;
    let _ = release_writer.send(());
    writer_task.await?;
    let failed = freeze_task.await?;
    assert!(failed.is_err());
    assert!(
        !hub.app.storage.admission_open(),
        "admission must remain closed while publish failed and rollback could not write"
    );
    fs::set_permissions(&fixture.root, fs::Permissions::from_mode(0o700))?;
    let recovered = execute(
        &hub,
        request(
            &next_checking,
            Control::AbortCheck {
                expected: next_checking.phase,
                reason: Reason::VerificationFailed,
            },
        )?,
    )
    .await?;
    assert_eq!(
        (recovered.phase, recovered.admission),
        (Phase::Open, Admission::Open)
    );
    assert!(hub.app.storage.admission_open());

    // After app.stop(), mutating control requests return HTTP 503 (not 409).
    hub.app.stop();
    let req_bytes = serde_json::to_vec(&request(
        &next_checking,
        Control::AbortCheck {
            expected: Phase::Open,
            reason: Reason::Interrupted,
        },
    )?)?;
    let response = router
        .call(
            Request::post("/_local/resume")
                .header("host", "127.0.0.1:8080")
                .header("content-type", "application/json")
                .body(Body::from(req_bytes))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    hub.settle().await;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn freeze_times_out_when_writer_queue_is_saturated_and_restores_admission() -> TestResult {
    let fixture = Fixture::new(8080)?;
    fixture.init()?;
    let (hub, runtime) = fixture.start()?;
    let _hub_sock = hub.bind_hub_socket()?;
    let checking = fixture.checking()?;
    let (release_writer, writer_task) = crate::test_support::pause_writer(&hub.app.storage).await?;

    // Saturate the bounded work queue so verify_quiescent retries Overloaded
    // until VERIFY_TIMEOUT elapses.
    let mut queued = Vec::new();
    for _ in 0..256 {
        let storage = hub.app.storage.clone();
        queued.push(tokio::spawn(async move {
            let _ = storage
                .execute_work(0, |_| {
                    Ok::<_, crate::storage::WriteTxError<std::convert::Infallible>>(())
                })
                .await;
        }));
    }
    crate::test_support::wait_for_queue(&hub.app.storage, 256).await?;

    let hub_clone = Arc::clone(&hub);
    let req = request(
        &checking,
        Control::Freeze {
            expected: checking.phase,
        },
    )?;
    let freeze_task = tokio::spawn(async move { execute(&hub_clone, req).await });
    let closed_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while hub.app.storage.admission_open() {
        assert!(
            tokio::time::Instant::now() < closed_deadline,
            "freeze never closed admission"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Let verify_session complete and verify_quiescent enter its retry loop
    // against the saturated queue, then verify it keeps retrying past a partial
    // timeout budget before timing out cleanly at VERIFY_TIMEOUT.
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(
        !freeze_task.is_finished(),
        "freeze must retry Overloaded inside verify_quiescent instead of failing immediately"
    );
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert!(
        !freeze_task.is_finished(),
        "freeze must still be waiting on verify_quiescent before VERIFY_TIMEOUT"
    );
    tokio::time::advance(super::VERIFY_TIMEOUT).await;
    tokio::time::resume();
    let _ = release_writer.send(());
    writer_task.await?;
    let reply = freeze_task.await??;
    assert_eq!(reply.error, Some(Reason::Timeout));
    assert_eq!(
        (reply.phase, reply.admission),
        (Phase::Open, Admission::Open)
    );
    assert!(hub.app.storage.admission_open());
    for task in queued {
        let _ = task.await;
    }
    hub.settle().await;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn nonfatal_writer_batch_abort_invalidates_quiescence_but_allows_reopen() -> TestResult {
    let fixture = Fixture::new(8080)?;
    fixture.init()?;
    let attempt = LocalId::new();
    let mut reopening = fixture.state()?;
    reopening.phase = Phase::Reopening {
        attempt_id: attempt,
    };
    fixture.save(&reopening)?;
    let (hub, runtime) = fixture.start()?;
    let _hub_sock = hub.bind_hub_socket()?;
    assert!(!hub.app.storage.admission_open());
    assert!(hub.app.storage.is_frozen(attempt));

    // Trigger a nonfatal writer batch rollback (SQLITE_ERROR) while frozen.
    assert!(hub.app.storage.can_verify_freeze(attempt));
    let err = hub
        .app
        .storage
        .execute_work(0, |tx| {
            tx.conn()
                .execute_batch("INSERT INTO nonexistent_table VALUES (1)")
                .map_err(crate::storage::WriteTxError::<std::convert::Infallible>::Sqlite)
        })
        .await;
    assert!(err.is_err());
    // Quiescence proof for Finish must fail, yet is_frozen and CompleteReopen
    // must still recover the live Hub back to Phase::Open.
    assert!(!hub.app.storage.verified_freeze(attempt));
    assert!(!hub.app.storage.can_verify_freeze(attempt));
    assert!(hub.app.storage.verify_quiescent(attempt).await.is_err());
    assert!(hub.app.storage.is_frozen(attempt));
    let opened = execute(
        &hub,
        request(
            &reopening,
            Control::CompleteReopen {
                expected: reopening.phase,
                node_launch: None,
                node_pins: None,
                epoch: None,
            },
        )?,
    )
    .await?;
    assert_eq!(opened.error, None);
    assert_eq!(
        (opened.phase, opened.admission),
        (Phase::Open, Admission::Open)
    );
    assert!(hub.app.storage.admission_open());
    hub.settle().await;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn live_bridge_session_loss_reopens_frozen_and_visible_frozen_keeps_permit() -> TestResult {
    use crate::node_bridge::NodeDispatcher;
    use efferian_client::{ApiToken, HubClient, MintEnrollment, NodeToken};
    use efferian_protocol::{
        BridgeEnvelope, BridgeMessage, BridgeReceiver, ExchangeEnrollment, RosterSyncPayload,
        SyncCompletePayload, decode_bridge_frame, encode_bridge_frame,
        local::{LocalNode, Registration},
    };
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let _ = rustls::crypto::ring::default_provider().install_default();
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let port = tcp.local_addr()?.port();
    let fixture = Fixture::new(port)?;
    fixture.init()?;
    let (hub, runtime) = fixture.start()?;
    let router = http::router(hub.app.clone(), port)?;
    let private = hub.bind(&router)?;
    let (stop, stopped) = oneshot::channel::<()>();
    let server = tokio::spawn(http_transport::serve(
        tcp,
        router,
        Some(private),
        32,
        async {
            let _ = stopped.await;
        },
    ));

    let pins = fixture.state()?.hub.ok_or("missing pins")?;
    let admin = ApiToken::new(fs::read_to_string(fixture.root.join("owner.token"))?.trim())?;
    let client = HubClient::builder(&fixture.initial.endpoint)
        .unix_socket(fixture.root.join("hub.sock"))
        .hub_id(pins.hub_id)
        .history_id(pins.history_id)
        .build()?
        .with_api_token(admin);
    let ticket = client
        .mint_enrollment(&MintEnrollment {
            target_node_name: "local".into(),
            tags: Some(vec!["local".into()]),
            ttl_ms: Some(900_000),
        })
        .await?;
    let exchanged = client
        .exchange_enrollment(&ticket.enrollment_token, &ExchangeEnrollment::New)
        .await?;
    let node_id = exchanged.node_id;
    let node_token = NodeToken::new(exchanged.node_token.expose_secret())?;

    let connect_ready = async |client: &HubClient, token: &NodeToken| -> TestResult<_> {
        let mut ws = client.bridge_connect(token).await?;
        let ack = match ws.next().await {
            Some(Ok(Message::Text(text))) => {
                decode_bridge_frame(text.as_bytes(), BridgeReceiver::Node)?
            }
            other => return Err(format!("expected HelloAck, got {other:?}").into()),
        };
        let roster = BridgeEnvelope {
            epoch: ack.epoch,
            message: BridgeMessage::RosterSync(RosterSyncPayload {
                platform_os: efferian_protocol::PlatformOs::Linux,
                platform_arch: "x86_64".into(),
                allowed_cwd_roots: vec!["/workspace-local-root".into()],
                max_concurrent_executions: 2,
                active_execution_ids: vec![],
                pending_receipt_count: 0,
            }),
        };
        ws.send(Message::Text(
            String::from_utf8(encode_bridge_frame(&roster)?.to_vec())?.into(),
        ))
        .await?;
        let sync = BridgeEnvelope {
            epoch: ack.epoch,
            message: BridgeMessage::SyncComplete(SyncCompletePayload {}),
        };
        ws.send(Message::Text(
            String::from_utf8(encode_bridge_frame(&sync)?.to_vec())?.into(),
        ))
        .await?;
        timeout(Duration::from_secs(3), async {
            while hub.bridge.ready_node(node_id).is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        Ok((ws, ack.epoch))
    };

    let mut state = fixture.state()?;
    state.node = Some(LocalNode {
        launch_id: LocalId::new(),
        work_root: "/workspace-local-root".into(),
        registration: Registration::Enrolled { node_id },
    });
    fixture.save(&state)?;

    // 1) Disconnect during Frozen wakes Controller::watch via session_lost and
    //    reopens admission with last_failure = NodeUnavailable.
    let (mut ws, epoch1) = connect_ready(&client, &node_token).await?;
    let checking = fixture.checking()?;
    let frozen = execute(
        &hub,
        request(
            &checking,
            Control::Freeze {
                expected: checking.phase,
            },
        )?,
    )
    .await?;
    assert_eq!(frozen.admission, Admission::Closed);
    assert_eq!(frozen.epoch, Some(epoch1));
    let _ = ws.close(None).await;
    drop(ws);
    timeout(Duration::from_secs(3), async {
        while !hub.app.storage.admission_open() {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    let reopened = fixture.state()?;
    assert_eq!(reopened.phase, Phase::Open);
    assert_eq!(reopened.last_failure, Some(Reason::NodeUnavailable));

    // 2) If a concurrent Node commits StoppingNode after a visible Frozen
    //    rename whose publish returned an error, Freeze preserves the Frozen
    //    permit so subsequent Finish still succeeds instead of deadlocking.
    let (mut ws2, epoch2) = connect_ready(&client, &node_token).await?;
    assert!(epoch2 > epoch1);
    let checking2 = fixture.checking()?;
    let attempt2 = checking2.phase.attempt().ok_or("missing attempt2")?;
    let paused = crate::test_support::pause_writer(&hub.app.storage).await?;
    let hub_clone = Arc::clone(&hub);
    let freeze_req = request(
        &checking2,
        Control::Freeze {
            expected: checking2.phase,
        },
    )?;
    let freeze_task = tokio::spawn(async move { execute(&hub_clone, freeze_req).await });
    timeout(Duration::from_secs(3), async {
        while hub.app.storage.admission_open() {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    // Move disk state to StoppingNode before publish runs so publish fails
    // while observed.phase is already StoppingNode for this same attempt.
    let mut stopping = checking2.clone();
    stopping.phase = Phase::StoppingNode {
        attempt_id: attempt2,
    };
    fixture.save(&stopping)?;
    drop(paused);
    let failed = freeze_task.await??;
    assert_eq!(failed.error, Some(Reason::VerificationFailed));
    assert!(!hub.app.storage.admission_open());

    let mut node_stopped = stopping;
    node_stopped.phase = Phase::NodeStopped {
        attempt_id: attempt2,
    };
    fixture.save(&node_stopped)?;
    let _ = ws2.close(None).await;
    drop(ws2);
    let finished = execute(
        &hub,
        request(
            &node_stopped,
            Control::Finish {
                expected: node_stopped.phase,
            },
        )?,
    )
    .await?;
    assert_eq!(finished.error, None);
    assert_eq!(
        finished.phase,
        Phase::StoppingHub {
            attempt_id: attempt2
        }
    );

    drop(stop);
    server.await??;
    hub.settle().await;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn freeze_distinguishes_stop_and_deadline_from_conflict_and_verify_session_separates_epoch()
-> TestResult {
    use efferian_client::{ApiToken, HubClient, MintEnrollment};
    use efferian_protocol::ExchangeEnrollment;

    let _ = rustls::crypto::ring::default_provider().install_default();
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let port = tcp.local_addr()?.port();
    let fixture = Fixture::new(port)?;
    fixture.init()?;
    let (hub, runtime) = fixture.start()?;
    let router = http::router(hub.app.clone(), port)?;
    let private = hub.bind(&router)?;
    let (stop, stopped) = oneshot::channel::<()>();
    let server = tokio::spawn(http_transport::serve(
        tcp,
        router,
        Some(private),
        32,
        async {
            let _ = stopped.await;
        },
    ));

    // Enroll a local Node so verify_session has an active row in `nodes`.
    let pins = fixture.state()?.hub.ok_or("missing pins")?;
    let admin = ApiToken::new(fs::read_to_string(fixture.root.join("owner.token"))?.trim())?;
    let client = HubClient::builder(&fixture.initial.endpoint)
        .unix_socket(fixture.root.join("hub.sock"))
        .hub_id(pins.hub_id)
        .history_id(pins.history_id)
        .build()?
        .with_api_token(admin);
    let ticket = client
        .mint_enrollment(&MintEnrollment {
            target_node_name: "local".into(),
            tags: Some(vec!["local".into()]),
            ttl_ms: Some(900_000),
        })
        .await?;
    let exchanged = client
        .exchange_enrollment(&ticket.enrollment_token, &ExchangeEnrollment::New)
        .await?;
    let node_id = exchanged.node_id;

    // 1) verify_session accepts matching epoch, returns NodeUnavailable on epoch
    //    drift, and returns IdentityConflict on unknown or revoked Nodes.
    assert_eq!(hub.verify_session(Some((node_id, 0))).await, Ok(()));
    assert_eq!(
        hub.verify_session(Some((node_id, 99))).await,
        Err(Reason::NodeUnavailable)
    );
    assert_eq!(
        hub.verify_session(Some((efferian_protocol::NodeId::new(), 0)))
            .await,
        Err(Reason::IdentityConflict)
    );
    client.revoke_node(node_id).await?;
    assert_eq!(
        hub.verify_session(Some((node_id, 0))).await,
        Err(Reason::IdentityConflict)
    );

    // 2) Controller::freeze deterministically distinguishes expired deadline
    //    (Timeout), stale on-disk snapshot (IdentityConflict), and stopped Hub
    //    (Unavailable) without closing admission.
    let checking = fixture.checking()?;
    let mut permit = None;
    assert_eq!(
        hub.freeze(&mut permit, &checking, tokio::time::Instant::now())
            .await,
        Err(Reason::Timeout)
    );
    assert!(hub.app.storage.admission_open());

    let mut open = checking.clone();
    open.phase = Phase::Open;
    fixture.save(&open)?;
    assert_eq!(
        hub.freeze(
            &mut permit,
            &checking,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await,
        Err(Reason::IdentityConflict)
    );
    assert!(hub.app.storage.admission_open());

    fixture.save(&checking)?;
    hub.app.stop();
    assert_eq!(
        hub.freeze(
            &mut permit,
            &checking,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await,
        Err(Reason::Unavailable)
    );
    assert!(hub.app.storage.admission_open());

    drop(stop);
    server.await??;
    hub.settle().await;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn writer_failure_during_frozen_revokes_permit_before_node_decision() -> TestResult {
    let fixture = Fixture::new(8080)?;
    fixture.init()?;
    let (hub, runtime) = fixture.start()?;
    let _hub_sock = hub.bind_hub_socket()?;
    let checking = fixture.checking()?;
    let frozen = execute(
        &hub,
        request(
            &checking,
            Control::Freeze {
                expected: checking.phase,
            },
        )?,
    )
    .await?;
    assert_eq!(frozen.error, None);
    assert!(matches!(frozen.phase, Phase::Frozen { .. }));
    assert!(!hub.app.storage.admission_open());

    // A nonfatal writer batch rollback invalidates the frozen attempt's proof.
    // Watchdog must revoke the preliminary permit and reopen admission before
    // any late stop decision can strand the installation in reopen_required.
    let err = hub
        .app
        .storage
        .execute_work(0, |tx| {
            tx.conn()
                .execute_batch("INSERT INTO nonexistent_table VALUES (1)")
                .map_err(crate::storage::WriteTxError::<std::convert::Infallible>::Sqlite)
        })
        .await;
    assert!(err.is_err());

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let current = fixture.state()?;
        if current.phase == Phase::Open && hub.app.storage.admission_open() {
            assert_eq!(current.last_failure, Some(Reason::VerificationFailed));
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "watchdog did not revoke invalidated Frozen permit: {:?}",
            current.phase
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    hub.settle().await;
    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn complete_reopen_rejects_node_ownership_conflicts_for_hub_only_and_paired() -> TestResult {
    use std::os::unix::{fs::PermissionsExt, net::UnixListener as StdUnixListener};

    use crate::node_bridge::NodeDispatcher;
    use efferian_client::{ApiToken, HubClient, MintEnrollment, NodeToken};
    use efferian_protocol::{
        BridgeEnvelope, BridgeMessage, BridgeReceiver, ExchangeEnrollment, RosterSyncPayload,
        SyncCompletePayload, decode_bridge_frame, encode_bridge_frame,
        local::{LocalNode, Registration},
    };
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let _ = rustls::crypto::ring::default_provider().install_default();

    let pause_before_publish = |hub: &Arc<Controller>| {
        let (entered_tx, entered_rx) = oneshot::channel();
        let (proceed_tx, proceed_rx) = oneshot::channel();
        hub.set_before_publish(move || {
            let _ = entered_tx.send(());
            let _ = proceed_rx.blocking_recv();
        });
        (entered_rx, proceed_tx)
    };

    // 1) Hub-only Reopening must reject occupied node.lock, node.sock, or .n.sock.
    {
        let fixture = Fixture::new(8080)?;
        fixture.init()?;
        let mut reopening = fixture.state()?;
        reopening.phase = Phase::Reopening {
            attempt_id: LocalId::new(),
        };
        fixture.save(&reopening)?;
        let (hub, runtime) = fixture.start()?;
        let _hub_sock = hub.bind_hub_socket()?;
        assert!(!hub.app.storage.admission_open());
        let cmd = Control::CompleteReopen {
            node_launch: None,
            node_pins: None,
            expected: reopening.phase,
            epoch: None,
        };

        // Occupied .h.sock (HTTP 409 IdentityConflict)
        let hub_stage = fixture.root.join(".h.sock");
        let bound = StdUnixListener::bind(&hub_stage)?;
        fs::set_permissions(&hub_stage, fs::Permissions::from_mode(0o600))?;
        assert_eq!(
            hub.execute(request(&reopening, cmd)?).await,
            Err(Reason::IdentityConflict)
        );
        assert_eq!(fixture.state()?.phase, reopening.phase);
        assert!(!hub.app.storage.admission_open());
        drop(bound);
        fs::remove_file(&hub_stage)?;

        // Altered hub.sock permissions (0640), missing hub.sock, and substituted
        // 0600 hub.sock inode (HTTP 409 IdentityConflict)
        let hub_sock_path = fixture.root.join("hub.sock");
        fs::set_permissions(&hub_sock_path, fs::Permissions::from_mode(0o640))?;
        assert_eq!(
            hub.execute(request(&reopening, cmd)?).await,
            Err(Reason::IdentityConflict)
        );
        assert_eq!(fixture.state()?.phase, reopening.phase);
        assert!(!hub.app.storage.admission_open());
        fs::set_permissions(&hub_sock_path, fs::Permissions::from_mode(0o600))?;
        let hidden_hub_sock = fixture.root.join("hub.sock.old");
        fs::rename(&hub_sock_path, &hidden_hub_sock)?;
        assert_eq!(
            hub.execute(request(&reopening, cmd)?).await,
            Err(Reason::IdentityConflict)
        );
        assert_eq!(fixture.state()?.phase, reopening.phase);
        assert!(!hub.app.storage.admission_open());
        // Substituting hub.sock with a different active 0600 UDS inode while
        // keeping the original inode allocated must also fail with IdentityConflict.
        let foreign_hub_sock = StdUnixListener::bind(&hub_sock_path)?;
        fs::set_permissions(&hub_sock_path, fs::Permissions::from_mode(0o600))?;
        assert_eq!(
            hub.execute(request(&reopening, cmd)?).await,
            Err(Reason::IdentityConflict)
        );
        assert_eq!(fixture.state()?.phase, reopening.phase);
        assert!(!hub.app.storage.admission_open());
        drop(foreign_hub_sock);
        fs::remove_file(&hub_sock_path)?;
        fs::rename(&hidden_hub_sock, &hub_sock_path)?;

        // Substituting hub.sock mid-flight (after current_in, right before
        // state.lock in publish_with) must also reject CompleteReopen without
        // opening admission.
        let (entered, proceed) = pause_before_publish(&hub);
        let hub_for_race = Arc::clone(&hub);
        let req_for_race = request(&reopening, cmd)?;
        let pending = tokio::spawn(async move { hub_for_race.execute(req_for_race).await });
        timeout(Duration::from_secs(3), entered).await??;
        fs::rename(&hub_sock_path, &hidden_hub_sock)?;
        let foreign_hub_sock = StdUnixListener::bind(&hub_sock_path)?;
        fs::set_permissions(&hub_sock_path, fs::Permissions::from_mode(0o600))?;
        let _ = proceed.send(());
        assert_eq!(pending.await?, Err(Reason::IdentityConflict));
        assert_eq!(fixture.state()?.phase, reopening.phase);
        assert!(!hub.app.storage.admission_open());
        drop(foreign_hub_sock);
        fs::remove_file(&hub_sock_path)?;
        fs::rename(&hidden_hub_sock, &hub_sock_path)?;

        // Occupied node.lock
        let held = FileLock::acquire_exclusive(&fixture.root.join("node/node.lock"))?;
        let reply = execute(&hub, request(&reopening, cmd)?).await?;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert_eq!(fixture.state()?.phase, reopening.phase);
        assert!(!hub.app.storage.admission_open());
        drop(held);

        // Occupied node.sock
        let node_sock = fixture.root.join("node.sock");
        let bound = StdUnixListener::bind(&node_sock)?;
        fs::set_permissions(&node_sock, fs::Permissions::from_mode(0o600))?;
        let reply = execute(&hub, request(&reopening, cmd)?).await?;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert_eq!(fixture.state()?.phase, reopening.phase);
        assert!(!hub.app.storage.admission_open());
        drop(bound);
        fs::remove_file(&node_sock)?;

        // Occupied .n.sock
        let stage_sock = fixture.root.join(".n.sock");
        let bound = StdUnixListener::bind(&stage_sock)?;
        fs::set_permissions(&stage_sock, fs::Permissions::from_mode(0o600))?;
        let reply = execute(&hub, request(&reopening, cmd)?).await?;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert_eq!(fixture.state()?.phase, reopening.phase);
        assert!(!hub.app.storage.admission_open());
        drop(bound);
        fs::remove_file(&stage_sock)?;

        // Deterministic pause right after Hub acquires LOCK_SH on node.lock and
        // right before replace_with acquires state.lock:
        // (a) LOCK_EX on node.lock must be rejected (proving Hub holds a lock),
        //     while concurrent LOCK_SH succeeds (proving status/CLI retries do
        //     not see a false conflict), and .n.sock bound in this window is
        //     caught under state.lock.
        let node_lock_path = fixture.root.join("node/node.lock");
        let (entered, proceed) = pause_before_publish(&hub);
        let hub_for_race = Arc::clone(&hub);
        let req_for_race = request(&reopening, cmd)?;
        let pending = tokio::spawn(async move { execute(&hub_for_race, req_for_race).await });
        timeout(Duration::from_secs(3), entered).await??;
        assert!(matches!(
            FileLock::acquire_existing(&node_lock_path),
            Err(PlatformError::LockContended { .. })
        ));
        let shared = FileLock::probe_shared_existing(&node_lock_path)?;
        drop(shared);
        let stage_sock = fixture.root.join(".n.sock");
        let bound = StdUnixListener::bind(&stage_sock)?;
        fs::set_permissions(&stage_sock, fs::Permissions::from_mode(0o600))?;
        let _ = proceed.send(());
        let reply = pending.await??;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert_eq!(fixture.state()?.phase, reopening.phase);
        assert!(!hub.app.storage.admission_open());
        drop(bound);
        fs::remove_file(&stage_sock)?;

        // (b) Replacing node.lock with a new 0600 inode held under LOCK_EX in
        //     this window must also be caught under state.lock.
        let (entered, proceed) = pause_before_publish(&hub);
        let hub_for_race = Arc::clone(&hub);
        let req_for_race = request(&reopening, cmd)?;
        let pending = tokio::spawn(async move { execute(&hub_for_race, req_for_race).await });
        timeout(Duration::from_secs(3), entered).await??;
        fs::remove_file(&node_lock_path)?;
        let replaced_lock = FileLock::acquire_exclusive(&node_lock_path)?;
        let _ = proceed.send(());
        let reply = pending.await??;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert_eq!(fixture.state()?.phase, reopening.phase);
        assert!(!hub.app.storage.admission_open());
        drop(replaced_lock);

        // Once conflicts are gone, Hub-only CompleteReopen succeeds.
        let reply = execute(&hub, request(&reopening, cmd)?).await?;
        assert_eq!(reply.error, None);
        assert_eq!(
            (reply.phase, reply.admission),
            (Phase::Open, Admission::Open)
        );
        assert!(hub.app.storage.admission_open());

        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    }

    // 1b) Replacing hub/hub.lock with a fresh free or locked 0600 inode under
    //     pause_before_publish must reject CompleteReopen with IdentityConflict
    //     and keep admission closed.
    {
        let fixture = Fixture::new(8080)?;
        fixture.init()?;
        let mut reopening = fixture.state()?;
        reopening.phase = Phase::Reopening {
            attempt_id: LocalId::new(),
        };
        fixture.save(&reopening)?;
        let (hub, runtime) = fixture.start()?;
        let _hub_sock = hub.bind_hub_socket()?;
        let cmd = Control::CompleteReopen {
            node_launch: None,
            node_pins: None,
            expected: reopening.phase,
            epoch: None,
        };
        let hub_lock_path = fixture.root.join("hub/hub.lock");

        // (a) Unlinked and replaced by an unlocked 0600 regular file.
        let (entered, proceed) = pause_before_publish(&hub);
        let hub_for_race = Arc::clone(&hub);
        let req_for_race = request(&reopening, cmd)?;
        let pending = tokio::spawn(async move { hub_for_race.execute(req_for_race).await });
        timeout(Duration::from_secs(3), entered).await??;
        fs::remove_file(&hub_lock_path)?;
        drop(FileLock::acquire_exclusive(&hub_lock_path)?);
        let _ = proceed.send(());
        assert_eq!(pending.await?, Err(Reason::IdentityConflict));
        assert_eq!(fixture.state()?.phase, reopening.phase);
        assert!(!hub.app.storage.admission_open());

        // (b) Replaced by a foreign-locked 0600 inode (different (dev, ino)).
        let foreign_hub_lock = FileLock::acquire_exclusive(&hub_lock_path)?;
        assert_eq!(
            hub.execute(request(&reopening, cmd)?).await,
            Err(Reason::IdentityConflict)
        );
        assert_eq!(fixture.state()?.phase, reopening.phase);
        assert!(!hub.app.storage.admission_open());
        drop(foreign_hub_lock);

        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    }

    // 2) Paired Reopening with live Ready Node must still reject occupied .n.sock.
    {
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let port = tcp.local_addr()?.port();
        let fixture = Fixture::new(port)?;
        fixture.init()?;
        let (hub, runtime) = fixture.start()?;
        let router = http::router(hub.app.clone(), port)?;
        let private = hub.bind(&router)?;
        let (stop, stopped) = oneshot::channel::<()>();
        let server = tokio::spawn(http_transport::serve(
            tcp,
            router,
            Some(private),
            32,
            async {
                let _ = stopped.await;
            },
        ));

        let pins = fixture.state()?.hub.ok_or("missing pins")?;
        let admin = ApiToken::new(fs::read_to_string(fixture.root.join("owner.token"))?.trim())?;
        let client = HubClient::builder(&fixture.initial.endpoint)
            .unix_socket(fixture.root.join("hub.sock"))
            .hub_id(pins.hub_id)
            .history_id(pins.history_id)
            .build()?
            .with_api_token(admin);
        let minted = client
            .mint_enrollment(&MintEnrollment {
                target_node_name: "local".into(),
                tags: Some(vec!["local".into()]),
                ttl_ms: Some(300_000),
            })
            .await?;
        let exchanged = client
            .exchange_enrollment(&minted.enrollment_token, &ExchangeEnrollment::New)
            .await?;
        let node_id = exchanged.node_id;
        let node_token = NodeToken::new(exchanged.node_token.expose_secret())?;

        // Restart Hub in Phase::Reopening with this enrolled Node.
        drop(stop);
        server.await??;
        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));

        let mut reopening = fixture.state()?;
        let node_launch = LocalId::new();
        reopening.node = Some(LocalNode {
            launch_id: node_launch,
            work_root: "/workspace-local-root".into(),
            registration: Registration::Enrolled { node_id },
        });
        reopening.phase = Phase::Reopening {
            attempt_id: LocalId::new(),
        };
        fixture.save(&reopening)?;

        let tcp = TcpListener::bind(format!("127.0.0.1:{port}")).await?;
        let (hub, runtime) = fixture.start()?;
        let router = http::router(hub.app.clone(), port)?;
        let private = hub.bind(&router)?;
        let (stop, stopped) = oneshot::channel::<()>();
        let server = tokio::spawn(http_transport::serve(
            tcp,
            router,
            Some(private),
            32,
            async {
                let _ = stopped.await;
            },
        ));

        let node_lock_path = fixture.root.join("node/node.lock");
        let node_lock = FileLock::acquire_exclusive(&node_lock_path)?;
        let (node_dev, node_ino) = node_lock.inode()?;
        let node_sock = fixture.root.join("node.sock");
        let node_listener = StdUnixListener::bind(&node_sock)?;
        fs::set_permissions(&node_sock, fs::Permissions::from_mode(0o600))?;
        let (_, (node_sock_dev, node_sock_ino)) =
            hub.launch.dir.verify_socket_with_inode("node.sock")?;
        let node_pins = efferian_protocol::local::NodePins {
            lock: efferian_protocol::local::FileInode {
                dev: node_dev,
                ino: node_ino,
            },
            socket: efferian_protocol::local::FileInode {
                dev: node_sock_dev,
                ino: node_sock_ino,
            },
        };
        let mut ws = client.bridge_connect(&node_token).await?;
        let ack = match ws.next().await {
            Some(Ok(Message::Text(text))) => {
                decode_bridge_frame(text.as_bytes(), BridgeReceiver::Node)?
            }
            other => return Err(format!("expected HelloAck, got {other:?}").into()),
        };
        let roster = BridgeEnvelope {
            epoch: ack.epoch,
            message: BridgeMessage::RosterSync(RosterSyncPayload {
                platform_os: efferian_protocol::PlatformOs::Linux,
                platform_arch: "x86_64".into(),
                allowed_cwd_roots: vec!["/workspace-local-root".into()],
                max_concurrent_executions: 2,
                active_execution_ids: vec![],
                pending_receipt_count: 0,
            }),
        };
        ws.send(Message::Text(
            String::from_utf8(encode_bridge_frame(&roster)?.to_vec())?.into(),
        ))
        .await?;
        let sync = BridgeEnvelope {
            epoch: ack.epoch,
            message: BridgeMessage::SyncComplete(SyncCompletePayload {}),
        };
        ws.send(Message::Text(
            String::from_utf8(encode_bridge_frame(&sync)?.to_vec())?.into(),
        ))
        .await?;
        timeout(Duration::from_secs(3), async {
            while hub.bridge.ready_node(node_id).is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await?;

        let cmd = Control::CompleteReopen {
            node_launch: Some(node_launch),
            node_pins: Some(node_pins),
            expected: reopening.phase,
            epoch: Some(ack.epoch),
        };
        let stage_sock = fixture.root.join(".n.sock");
        let bound = StdUnixListener::bind(&stage_sock)?;
        fs::set_permissions(&stage_sock, fs::Permissions::from_mode(0o600))?;
        let reply = execute(&hub, request(&reopening, cmd)?).await?;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert_eq!(fixture.state()?.phase, reopening.phase);
        assert!(!hub.app.storage.admission_open());
        drop(bound);
        fs::remove_file(&stage_sock)?;

        // Deterministic pause right before replace_with acquires state.lock:
        // (a) .n.sock bound after request began -> IdentityConflict.
        let (entered, proceed) = pause_before_publish(&hub);
        let hub_for_race = Arc::clone(&hub);
        let req_for_race = request(&reopening, cmd)?;
        let pending = tokio::spawn(async move { execute(&hub_for_race, req_for_race).await });
        timeout(Duration::from_secs(3), entered).await??;
        let bound = StdUnixListener::bind(&stage_sock)?;
        fs::set_permissions(&stage_sock, fs::Permissions::from_mode(0o600))?;
        let _ = proceed.send(());
        let reply = pending.await??;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert_eq!(fixture.state()?.phase, reopening.phase);
        assert!(!hub.app.storage.admission_open());
        drop(bound);
        fs::remove_file(&stage_sock)?;

        // (b) node.sock mode tampered to 0640 or removed -> IdentityConflict.
        let (entered, proceed) = pause_before_publish(&hub);
        let hub_for_race = Arc::clone(&hub);
        let req_for_race = request(&reopening, cmd)?;
        let pending = tokio::spawn(async move { execute(&hub_for_race, req_for_race).await });
        timeout(Duration::from_secs(3), entered).await??;
        fs::set_permissions(&node_sock, fs::Permissions::from_mode(0o640))?;
        let _ = proceed.send(());
        let reply = pending.await??;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert_eq!(fixture.state()?.phase, reopening.phase);
        assert!(!hub.app.storage.admission_open());
        fs::set_permissions(&node_sock, fs::Permissions::from_mode(0o600))?;

        // (b2) Missing node.sock and substituted 0600 node.sock inode -> IdentityConflict.
        let backup_node_sock = fixture.root.join("node.sock.old");
        let (entered, proceed) = pause_before_publish(&hub);
        let hub_for_race = Arc::clone(&hub);
        let req_for_race = request(&reopening, cmd)?;
        let pending = tokio::spawn(async move { execute(&hub_for_race, req_for_race).await });
        timeout(Duration::from_secs(3), entered).await??;
        fs::rename(&node_sock, &backup_node_sock)?;
        let _ = proceed.send(());
        let reply = pending.await??;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert_eq!(fixture.state()?.phase, reopening.phase);
        assert!(!hub.app.storage.admission_open());

        let (entered, proceed) = pause_before_publish(&hub);
        let hub_for_race = Arc::clone(&hub);
        let req_for_race = request(&reopening, cmd)?;
        let pending = tokio::spawn(async move { execute(&hub_for_race, req_for_race).await });
        timeout(Duration::from_secs(3), entered).await??;
        let foreign_node_sock = StdUnixListener::bind(&node_sock)?;
        fs::set_permissions(&node_sock, fs::Permissions::from_mode(0o600))?;
        let _ = proceed.send(());
        let reply = pending.await??;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert_eq!(fixture.state()?.phase, reopening.phase);
        assert!(!hub.app.storage.admission_open());
        drop(foreign_node_sock);
        fs::remove_file(&node_sock)?;
        fs::rename(&backup_node_sock, &node_sock)?;

        // (c) node.lock released before state.lock: while node.sock still has a
        //     live listener -> IdentityConflict; once node.sock is closed
        //     (stale ECONNREFUSED, matching a cleanly stopped Node) -> NodeUnavailable.
        let (entered, proceed) = pause_before_publish(&hub);
        let hub_for_race = Arc::clone(&hub);
        let req_for_race = request(&reopening, cmd)?;
        let pending = tokio::spawn(async move { execute(&hub_for_race, req_for_race).await });
        timeout(Duration::from_secs(3), entered).await??;
        drop(node_lock);
        let _ = proceed.send(());
        let reply = pending.await??;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert_eq!(fixture.state()?.phase, reopening.phase);
        assert!(!hub.app.storage.admission_open());

        drop(node_listener);
        let reply = execute(&hub, request(&reopening, cmd)?).await?;
        assert_eq!(reply.error, Some(Reason::NodeUnavailable));
        assert_eq!(fixture.state()?.phase, reopening.phase);
        assert!(!hub.app.storage.admission_open());
        let node_lock = FileLock::acquire_existing(&node_lock_path)?;

        // (d) Replacing node.lock with a foreign LOCK_EX inode during
        //     pause_before_publish while keeping the live WS session and
        //     node.sock must reject paired CompleteReopen with IdentityConflict.
        let (entered, proceed) = pause_before_publish(&hub);
        let hub_for_race = Arc::clone(&hub);
        let req_for_race = request(&reopening, cmd)?;
        let pending = tokio::spawn(async move { execute(&hub_for_race, req_for_race).await });
        timeout(Duration::from_secs(3), entered).await??;
        let backup_node_lock = fixture.root.join("node/.node.lock.bak");
        fs::rename(&node_lock_path, &backup_node_lock)?;
        let foreign_node_lock = FileLock::acquire_exclusive(&node_lock_path)?;
        let _ = proceed.send(());
        let reply = pending.await??;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert_eq!(fixture.state()?.phase, reopening.phase);
        assert!(!hub.app.storage.admission_open());
        drop(foreign_node_lock);
        fs::remove_file(&node_lock_path)?;
        fs::rename(&backup_node_lock, &node_lock_path)?;

        // (d2) Changing only node.work_root in local.json during Reopening must
        //      be rejected against the saved Reopening permit before publishing Open.
        let alt_work_root = fixture
            .root
            .parent()
            .and_then(|p| p.parent())
            .ok_or("parent")?
            .join("work-alt");
        fs::create_dir_all(&alt_work_root)?;
        let mut altered_reopening = reopening.clone();
        altered_reopening.node.as_mut().ok_or("node")?.work_root = alt_work_root;
        fixture.save(&altered_reopening)?;
        let reply = execute(&hub, request(&altered_reopening, cmd)?).await?;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert_eq!(fixture.state()?.phase, reopening.phase);
        assert!(!hub.app.storage.admission_open());
        fixture.save(&reopening)?;

        let reply = execute(&hub, request(&reopening, cmd)?).await?;
        assert_eq!(reply.error, None);
        assert_eq!(
            (reply.phase, reply.admission),
            (Phase::Open, Admission::Open)
        );
        assert!(hub.app.storage.admission_open());

        // (e) confirm_publication_for rejects paired CompleteReopen if node.lock
        //     is replaced by a foreign LOCK_EX inode before sync confirms.
        let mut open_state = reopening.clone();
        open_state.phase = Phase::Open;
        fs::rename(&node_lock_path, &backup_node_lock)?;
        let foreign_node_lock = FileLock::acquire_exclusive(&node_lock_path)?;
        let mut ran = false;
        assert_eq!(
            hub.confirm_publication_for(
                &reopening,
                &open_state,
                Some(node_pins),
                |_| true,
                |_| ran = true,
            ),
            Err(Reason::IdentityConflict)
        );
        assert!(!ran);
        assert!(!hub.app.is_accepting());
        drop(foreign_node_lock);
        fs::remove_file(&node_lock_path)?;
        fs::rename(&backup_node_lock, &node_lock_path)?;

        let _ = ws.close(None).await;
        drop(ws);
        let _ = fs::remove_file(&node_sock);
        drop(node_lock);
        drop(stop);
        server.await??;
        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    }

    Ok(())
}

#[tokio::test]
async fn controller_bounds_blocking_fs_and_isolates_inspect_from_mutation() -> TestResult {
    let fixture = Fixture::new(8091)?;
    fixture.init()?;
    let (hub, runtime) = fixture.start()?;
    let _hub_sock = hub.bind_hub_socket()?;

    // 1) Start a real blocking Inspect read, pause it inside spawn_blocking,
    //    and confirm that timing out current_in does NOT release its inspect_fs
    //    permit until the worker finishes.
    let (entered_inspect, wait_inspect_entered) = oneshot::channel();
    let (release_inspect, wait_inspect_release) = oneshot::channel();
    hub.set_before_current(move || {
        let _ = entered_inspect.send(());
        let _ = wait_inspect_release.blocking_recv();
    });
    assert_eq!(
        hub.current_in(
            &hub.inspect_fs,
            tokio::time::Instant::now() + Duration::from_millis(50),
        )
        .await,
        Err(Reason::Timeout)
    );
    timeout(Duration::from_secs(3), wait_inspect_entered).await??;
    assert_eq!(hub.inspect_fs.available_permits(), 2);

    // Exhaust the remaining 2 inspect slots; another Inspect read times out
    // without spawning a blocking worker while mutations stay unstarved.
    let inspect_held = hub.inspect_fs.acquire_many(2).await?;
    assert_eq!(hub.inspect_fs.available_permits(), 0);
    assert_eq!(
        hub.current_in(
            &hub.inspect_fs,
            tokio::time::Instant::now() + Duration::from_millis(50),
        )
        .await,
        Err(Reason::Timeout)
    );
    let checking = fixture.checking()?;
    let frozen = execute(
        &hub,
        request(
            &checking,
            Control::Freeze {
                expected: checking.phase,
            },
        )?,
    )
    .await?;
    assert_eq!(frozen.error, None);
    assert!(matches!(frozen.phase, Phase::Frozen { .. }));
    drop(inspect_held);
    let _ = release_inspect.send(());
    timeout(Duration::from_secs(3), async {
        while hub.inspect_fs.available_permits() != 3 {
            tokio::task::yield_now().await;
        }
    })
    .await?;

    // 2) Start a real blocking mutation read, pause it inside spawn_blocking,
    //    and confirm that timing out current_in retains the single mutation_fs
    //    permit while Inspect remains unaffected.
    let (entered_mut, wait_mut_entered) = oneshot::channel();
    let (release_mut, wait_mut_release) = oneshot::channel();
    hub.set_before_current(move || {
        let _ = entered_mut.send(());
        let _ = wait_mut_release.blocking_recv();
    });
    assert_eq!(
        hub.current_in(
            &hub.mutation_fs,
            tokio::time::Instant::now() + Duration::from_millis(50),
        )
        .await,
        Err(Reason::Timeout)
    );
    timeout(Duration::from_secs(3), wait_mut_entered).await??;
    assert_eq!(hub.mutation_fs.available_permits(), 0);
    assert_eq!(
        hub.current_in(
            &hub.mutation_fs,
            tokio::time::Instant::now() + Duration::from_millis(50),
        )
        .await,
        Err(Reason::Timeout)
    );
    let current = fixture.state()?;
    let inspected = execute(&hub, request(&current, Control::Inspect)?).await?;
    assert_eq!(inspected.error, None);
    assert_eq!(inspected.phase, current.phase);
    let _ = release_mut.send(());
    timeout(Duration::from_secs(3), async {
        while hub.mutation_fs.available_permits() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await?;

    // 3) Accepted Finish must not re-read disk under the mutation lock after
    //    publishing StoppingHub and calling app.stop(), and a stalled Inspect
    //    worker must not block Finish, settle(), shutdown, or bounded runtime
    //    teardown.
    let (entered_stalled, wait_stalled_entered) = oneshot::channel();
    let (release_stalled, wait_stalled_release) = oneshot::channel();
    hub.set_before_current(move || {
        let _ = entered_stalled.send(());
        let _ = wait_stalled_release.blocking_recv();
    });
    assert_eq!(
        hub.current_in(
            &hub.inspect_fs,
            tokio::time::Instant::now() + Duration::from_millis(50),
        )
        .await,
        Err(Reason::Timeout)
    );
    timeout(Duration::from_secs(3), wait_stalled_entered).await??;
    assert_eq!(hub.inspect_fs.available_permits(), 2);

    let reread = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reread_flag = Arc::clone(&reread);
    let hub_for_hook = Arc::clone(&hub);
    hub.set_before_publish(move || {
        hub_for_hook.set_before_current(move || {
            reread_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        });
    });
    let finished = execute(
        &hub,
        request(
            &current,
            Control::Finish {
                expected: current.phase,
            },
        )?,
    )
    .await?;
    assert_eq!(finished.error, None);
    assert!(matches!(finished.phase, Phase::StoppingHub { .. }));
    // Keep before_current armed through settle() to prove neither execute() nor
    // the watchdog re-reads disk after accepted Finish.
    timeout(Duration::from_secs(3), hub.settle()).await?;
    assert!(!reread.load(std::sync::atomic::Ordering::SeqCst));
    assert!(hub.take_before_current().is_some());
    assert_eq!(hub.mutation_fs.available_permits(), 1);
    let hub_for_shutdown = Arc::clone(&hub);
    let report = runtime
        .shutdown_with(move |report| hub_for_shutdown.before_unlock(report))
        .await;
    assert!(matches!(report, ShutdownReport::Complete));
    assert!(matches!(fixture.state()?.phase, Phase::Stopped { .. }));

    let _ = release_stalled.send(());
    timeout(Duration::from_secs(3), async {
        while hub.inspect_fs.available_permits() != 3 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn queued_watchdog_and_late_mutation_skip_disk_reread_after_stop() -> TestResult {
    let fixture = Fixture::new(8092)?;
    fixture.init()?;
    let (hub, runtime) = fixture.start()?;
    let _hub_sock = hub.bind_hub_socket()?;

    let checking = fixture.checking()?;
    let reply = execute(
        &hub,
        request(
            &checking,
            Control::Freeze {
                expected: checking.phase,
            },
        )?,
    )
    .await?;
    assert_eq!(reply.error, None);
    let frozen = fixture.state()?;
    assert!(matches!(frozen.phase, Phase::Frozen { .. }));

    // Hold the mutation lock and spawn a watchdog with an already-expired
    // deadline (`expires_ns = 0`). Wait on `watchdog_waiting` to prove the
    // watchdog has passed `select!` (cannot exit via `stopped.changed()`)
    // and is entering `hub.mutation.lock().await` before `app.stop()`.
    let waiting = hub.watchdog_waiting.notified();
    let exited = hub.watchdog_exited.notified();
    tokio::pin!(waiting);
    tokio::pin!(exited);
    waiting.as_mut().enable();
    exited.as_mut().enable();

    let guard = hub.mutation.lock().await;
    let _watchdog = hub.watch(frozen.clone(), 0);
    timeout(Duration::from_secs(3), waiting).await?;

    let reread = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reread_flag = Arc::clone(&reread);
    hub.set_before_current(move || {
        reread_flag.store(true, std::sync::atomic::Ordering::SeqCst);
    });

    // Stop admission (as accepted Finish / SIGTERM does) and release the
    // mutation lock: the queued watchdog must hit `!app.is_accepting()` and
    // signal `watchdog_exited` without calling `current()`.
    hub.app.stop();
    drop(guard);
    timeout(Duration::from_secs(3), exited).await?;
    timeout(Duration::from_secs(3), hub.settle()).await?;
    assert!(!reread.load(std::sync::atomic::Ordering::SeqCst));
    assert!(hub.take_before_current().is_some());

    // A late mutation arriving after `app.stop()` must also return Unavailable
    // immediately after acquiring `mutation` without calling `current_in()`.
    let late_reread = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let late_flag = Arc::clone(&late_reread);
    hub.set_before_current(move || {
        late_flag.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    let late = hub
        .execute(request(
            &frozen,
            Control::AbortCheck {
                expected: frozen.phase,
                reason: Reason::Interrupted,
            },
        )?)
        .await;
    assert_eq!(late, Err(Reason::Unavailable));
    assert!(!late_reread.load(std::sync::atomic::Ordering::SeqCst));
    assert!(hub.take_before_current().is_some());

    assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    Ok(())
}

#[tokio::test]
async fn hub_ownership_conflicts_reject_freeze_abort_finish_and_before_unlock_fail_closed()
-> TestResult {
    use std::os::unix::{fs::PermissionsExt, net::UnixListener as StdUnixListener};

    let pause_before_publish = |hub: &Arc<Controller>| {
        let (entered_tx, entered_rx) = oneshot::channel();
        let (proceed_tx, proceed_rx) = oneshot::channel();
        hub.set_before_publish(move || {
            let _ = entered_tx.send(());
            let _ = proceed_rx.blocking_recv();
        });
        (entered_rx, proceed_tx)
    };

    // 1) Stray .h.sock rejects Inspect and Freeze before closing admission,
    //    rejects AbortCheck without reopening admission, and rejects Hub-only
    //    Finish with HTTP 409 IdentityConflict without calling abort (even when
    //    the lease expires while blocked).
    {
        let fixture = Fixture::new(8093)?;
        fixture.init()?;
        let (hub, runtime) = fixture.start()?;
        let _hub_sock = hub.bind_hub_socket()?;

        let checking = fixture.checking()?;
        let hub_stage = fixture.root.join(".h.sock");
        let bound = StdUnixListener::bind(&hub_stage)?;
        fs::set_permissions(&hub_stage, fs::Permissions::from_mode(0o600))?;
        assert_eq!(
            hub.execute(request(&checking, Control::Inspect)?).await,
            Err(Reason::IdentityConflict)
        );
        assert_eq!(
            hub.execute(request(
                &checking,
                Control::Freeze {
                    expected: checking.phase,
                },
            )?)
            .await,
            Err(Reason::IdentityConflict)
        );
        assert_eq!(fixture.state()?.phase, checking.phase);
        assert!(
            hub.app.storage.admission_open(),
            "Freeze must reject .h.sock before freezing admission"
        );
        drop(bound);
        fs::remove_file(&hub_stage)?;

        // Freeze succeeds once .h.sock is gone.
        let frozen = execute(
            &hub,
            request(
                &checking,
                Control::Freeze {
                    expected: checking.phase,
                },
            )?,
        )
        .await?;
        assert_eq!(frozen.error, None);
        assert!(matches!(frozen.phase, Phase::Frozen { session: None, .. }));
        assert!(!hub.app.storage.admission_open());
        let frozen_state = fixture.state()?;

        // AbortCheck and Hub-only Finish under stray .h.sock must return
        // Err(IdentityConflict) (HTTP 409) without reopening admission.
        let bound = StdUnixListener::bind(&hub_stage)?;
        fs::set_permissions(&hub_stage, fs::Permissions::from_mode(0o600))?;
        assert_eq!(
            hub.execute(request(
                &frozen_state,
                Control::AbortCheck {
                    expected: frozen_state.phase,
                    reason: Reason::Interrupted,
                },
            )?)
            .await,
            Err(Reason::IdentityConflict)
        );
        assert_eq!(fixture.state()?.phase, frozen_state.phase);
        assert!(!hub.app.storage.admission_open());

        assert_eq!(
            hub.execute(request(
                &frozen_state,
                Control::Finish {
                    expected: frozen_state.phase,
                },
            )?)
            .await,
            Err(Reason::IdentityConflict)
        );
        assert_eq!(fixture.state()?.phase, frozen_state.phase);
        assert!(!hub.app.storage.admission_open());
        assert!(hub.app.is_accepting());
        drop(bound);
        fs::remove_file(&hub_stage)?;

        // Race: bind .h.sock right before Finish takes state.lock AND let the
        // lease expire while blocked — IdentityConflict must NOT be masked as
        // Timeout or trigger abort.
        let attempt_id = frozen_state.phase.attempt().ok_or("missing attempt")?;
        let mut short_lived = frozen_state.clone();
        let soon_ns = efferian_platform::MonotonicClock::now()?
            .checked_add(Duration::from_millis(400))
            .ok_or("clock overflow")?
            .as_nanos();
        short_lived.phase = Phase::Frozen {
            attempt_id,
            expires_ns: soon_ns,
            session: None,
        };
        fixture.save(&short_lived)?;
        *hub.mutation.lock().await = Some(super::control::Permit::reopening(short_lived.clone()));

        let (entered, proceed) = pause_before_publish(&hub);
        let hub_for_race = Arc::clone(&hub);
        let finish_req = request(
            &short_lived,
            Control::Finish {
                expected: short_lived.phase,
            },
        )?;
        let pending = tokio::spawn(async move { hub_for_race.execute(finish_req).await });
        timeout(Duration::from_secs(3), entered).await??;
        // Arm a second before_publish hook so any mistaken fallback to abort()
        // is detected even if abort itself would later fail on .h.sock.
        let abort_entered = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let abort_flag = Arc::clone(&abort_entered);
        hub.set_before_publish(move || {
            abort_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        let bound = StdUnixListener::bind(&hub_stage)?;
        fs::set_permissions(&hub_stage, fs::Permissions::from_mode(0o600))?;
        while efferian_platform::MonotonicClock::now()?.as_nanos() < soon_ns {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _ = proceed.send(());
        assert_eq!(pending.await?, Err(Reason::IdentityConflict));
        assert!(
            !abort_entered.load(std::sync::atomic::Ordering::SeqCst),
            "IdentityConflict during Finish must not enter abort()"
        );
        assert!(hub.take_before_publish().is_some());
        assert_eq!(fixture.state()?.phase, short_lived.phase);
        assert!(!hub.app.storage.admission_open());
        drop(bound);
        fs::remove_file(&hub_stage)?;

        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    }

    // 2) Replacing hub/hub.lock (unlocked or foreign-locked) rejects Inspect,
    //    Freeze (before closing admission), AbortCheck, and Hub-only Finish
    //    (without abort/reopen).
    {
        let fixture = Fixture::new(8094)?;
        fixture.init()?;
        let (hub, runtime) = fixture.start()?;
        let _hub_sock = hub.bind_hub_socket()?;
        let checking = fixture.checking()?;
        let frozen = execute(
            &hub,
            request(
                &checking,
                Control::Freeze {
                    expected: checking.phase,
                },
            )?,
        )
        .await?;
        assert_eq!(frozen.error, None);
        let frozen_state = fixture.state()?;
        assert!(!hub.app.storage.admission_open());

        let hub_lock_path = fixture.root.join("hub/hub.lock");
        let (entered, proceed) = pause_before_publish(&hub);
        let hub_for_race = Arc::clone(&hub);
        let finish_req = request(
            &frozen_state,
            Control::Finish {
                expected: frozen_state.phase,
            },
        )?;
        let pending = tokio::spawn(async move { hub_for_race.execute(finish_req).await });
        timeout(Duration::from_secs(3), entered).await??;
        let abort_entered = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let abort_flag = Arc::clone(&abort_entered);
        hub.set_before_publish(move || {
            abort_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        fs::remove_file(&hub_lock_path)?;
        let foreign_hub_lock = FileLock::acquire_exclusive(&hub_lock_path)?;
        let _ = proceed.send(());
        assert_eq!(pending.await?, Err(Reason::IdentityConflict));
        assert!(
            !abort_entered.load(std::sync::atomic::Ordering::SeqCst),
            "foreign hub.lock during Finish must not enter abort()"
        );
        assert!(hub.take_before_publish().is_some());
        assert_eq!(fixture.state()?.phase, frozen_state.phase);
        assert!(!hub.app.storage.admission_open());

        // Inspect and AbortCheck also fail closed with IdentityConflict while
        // the foreign hub.lock is in place.
        assert_eq!(
            hub.execute(request(&frozen_state, Control::Inspect)?).await,
            Err(Reason::IdentityConflict)
        );
        assert_eq!(
            hub.execute(request(
                &frozen_state,
                Control::AbortCheck {
                    expected: frozen_state.phase,
                    reason: Reason::Interrupted,
                },
            )?)
            .await,
            Err(Reason::IdentityConflict)
        );
        assert_eq!(fixture.state()?.phase, frozen_state.phase);
        assert!(!hub.app.storage.admission_open());
        drop(foreign_hub_lock);

        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    }

    // 2b) Replacing hub/hub.lock before Freeze rejects before closing admission.
    {
        let fixture = Fixture::new(8096)?;
        fixture.init()?;
        let (hub, runtime) = fixture.start()?;
        let _hub_sock = hub.bind_hub_socket()?;
        let checking = fixture.checking()?;
        let hub_lock_path = fixture.root.join("hub/hub.lock");
        fs::remove_file(&hub_lock_path)?;
        let foreign_hub_lock = FileLock::acquire_exclusive(&hub_lock_path)?;
        assert_eq!(
            hub.execute(request(
                &checking,
                Control::Freeze {
                    expected: checking.phase,
                },
            )?)
            .await,
            Err(Reason::IdentityConflict)
        );
        assert_eq!(fixture.state()?.phase, checking.phase);
        assert!(
            hub.app.storage.admission_open(),
            "Freeze must reject foreign hub.lock before freezing admission"
        );
        drop(foreign_hub_lock);
        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    }

    // 3) Replacing hub/hub.lock before before_unlock refuses to publish
    //    Phase::Stopped and fails with StorageError::IdentityMismatch.
    {
        let fixture = Fixture::new(8095)?;
        fixture.init()?;
        let (hub, runtime) = fixture.start()?;
        let _hub_sock = hub.bind_hub_socket()?;
        let checking = fixture.checking()?;
        let frozen = execute(
            &hub,
            request(
                &checking,
                Control::Freeze {
                    expected: checking.phase,
                },
            )?,
        )
        .await?;
        assert_eq!(frozen.error, None);
        let finished = execute(
            &hub,
            request(
                &checking,
                Control::Finish {
                    expected: frozen.phase,
                },
            )?,
        )
        .await?;
        assert_eq!(finished.error, None);
        assert!(matches!(finished.phase, Phase::StoppingHub { .. }));
        hub.settle().await;

        let hub_lock_path = fixture.root.join("hub/hub.lock");
        fs::remove_file(&hub_lock_path)?;
        let foreign_hub_lock = FileLock::acquire_exclusive(&hub_lock_path)?;
        let hub_for_shutdown = Arc::clone(&hub);
        let report = runtime
            .shutdown_with(move |report| hub_for_shutdown.before_unlock(report))
            .await;
        assert!(matches!(
            report,
            ShutdownReport::Failed(crate::storage::StorageError::IdentityMismatch)
        ));
        assert!(matches!(fixture.state()?.phase, Phase::StoppingHub { .. }));
        drop(foreign_hub_lock);
    }

    // 3b) Tampering hub/hub.lock permissions (0644) before before_unlock also
    //     reports StorageError::IdentityMismatch (never QuiescenceUnknown).
    {
        let fixture = Fixture::new(8097)?;
        fixture.init()?;
        let (hub, runtime) = fixture.start()?;
        let _hub_sock = hub.bind_hub_socket()?;
        let checking = fixture.checking()?;
        let frozen = execute(
            &hub,
            request(
                &checking,
                Control::Freeze {
                    expected: checking.phase,
                },
            )?,
        )
        .await?;
        let finished = execute(
            &hub,
            request(
                &checking,
                Control::Finish {
                    expected: frozen.phase,
                },
            )?,
        )
        .await?;
        assert_eq!(finished.error, None);
        hub.settle().await;

        let hub_lock_path = fixture.root.join("hub/hub.lock");
        fs::set_permissions(&hub_lock_path, fs::Permissions::from_mode(0o644))?;
        let hub_for_shutdown = Arc::clone(&hub);
        let report = runtime
            .shutdown_with(move |report| hub_for_shutdown.before_unlock(report))
            .await;
        assert!(matches!(
            report,
            ShutdownReport::Failed(crate::storage::StorageError::IdentityMismatch)
        ));
        assert!(matches!(fixture.state()?.phase, Phase::StoppingHub { .. }));
    }

    // 4) Controller::bind rejects replaced hub/hub.lock without binding hub.sock.
    {
        let fixture = Fixture::new(8098)?;
        fixture.init()?;
        let (hub, runtime) = fixture.start()?;
        let hub_lock_path = fixture.root.join("hub/hub.lock");
        fs::remove_file(&hub_lock_path)?;
        let foreign_hub_lock = FileLock::acquire_exclusive(&hub_lock_path)?;
        assert!(hub.bind(&axum::Router::new()).is_err());
        assert!(!fixture.root.join("hub.sock").exists());
        drop(foreign_hub_lock);
        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    }

    // 5a) confirm_publication_with: rejects .h.sock on CompleteReopen before
    //     opening admission and stops Hub so it never stays in split-brain.
    {
        let fixture = Fixture::new(8099)?;
        fixture.init()?;
        let attempt_id = LocalId::new();
        let mut reopening = fixture.state()?;
        reopening.phase = Phase::Reopening { attempt_id };
        fixture.save(&reopening)?;
        let (hub, runtime) = fixture.start()?;
        let _hub_sock = hub.bind_hub_socket()?;
        let mut open_state = reopening.clone();
        open_state.phase = Phase::Open;
        fixture.save(&open_state)?;

        let mut ran = false;
        let hub_stage = fixture.root.join(".h.sock");
        let bound = StdUnixListener::bind(&hub_stage)?;
        fs::set_permissions(&hub_stage, fs::Permissions::from_mode(0o600))?;
        assert_eq!(
            hub.confirm_publication_for(&reopening, &open_state, None, |_| true, |_| ran = true),
            Err(Reason::IdentityConflict)
        );
        assert!(!ran);
        assert!(!hub.app.is_accepting());
        drop(bound);
        fs::remove_file(&hub_stage)?;

        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    }

    // 5b) confirm_publication_with: chmod 0000 on hub/hub.lock (PermissionDenied)
    //     fails promptly instead of looping as transient I/O and stops Hub.
    {
        let fixture = Fixture::new(8101)?;
        fixture.init()?;
        let attempt_id = LocalId::new();
        let mut reopening = fixture.state()?;
        reopening.phase = Phase::Reopening { attempt_id };
        fixture.save(&reopening)?;
        let (hub, runtime) = fixture.start()?;
        let _hub_sock = hub.bind_hub_socket()?;
        let mut open_state = reopening.clone();
        open_state.phase = Phase::Open;
        fixture.save(&open_state)?;

        let hub_lock_path = fixture.root.join("hub/hub.lock");
        fs::set_permissions(&hub_lock_path, fs::Permissions::from_mode(0o000))?;
        let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ran_flag = Arc::clone(&ran);
        let hub_for_confirm = Arc::clone(&hub);
        let reopening_clone = reopening.clone();
        let open_clone = open_state.clone();
        let task = tokio::task::spawn_blocking(move || {
            hub_for_confirm.confirm_publication_for(
                &reopening_clone,
                &open_clone,
                None,
                |_| true,
                |_| {
                    ran_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                },
            )
        });
        let outcome = timeout(Duration::from_millis(500), task).await;
        if outcome.is_err() {
            hub.app.stop();
        }
        fs::set_permissions(&hub_lock_path, fs::Permissions::from_mode(0o600))?;
        let result = outcome
            .map_err(|_| "chmod 0000 hung in confirm_publication_with retry loop")?
            .map_err(|e| format!("join error: {e}"))?;
        assert_eq!(result, Err(Reason::IdentityConflict));
        assert!(!ran.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!hub.app.is_accepting());

        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    }

    // 5c) confirm_publication_with: lost CompleteReopen precondition (e.g.
    //     Node Ready lost) blocks on_durable and stops Hub so a fresh Hub
    //     restart cleanly recovers Phase::Open with Admission::Open.
    {
        let fixture = Fixture::new(8102)?;
        fixture.init()?;
        let attempt_id = LocalId::new();
        let mut reopening = fixture.state()?;
        reopening.phase = Phase::Reopening { attempt_id };
        fixture.save(&reopening)?;
        let (hub, runtime) = fixture.start()?;
        let hub_sock = hub.bind_hub_socket()?;
        let mut open_state = reopening.clone();
        open_state.phase = Phase::Open;
        fixture.save(&open_state)?;

        let mut ran = false;
        assert_eq!(
            hub.confirm_publication_for(&reopening, &open_state, None, |_| false, |_| ran = true),
            Err(Reason::NodeUnavailable)
        );
        assert!(!ran);
        assert!(!hub.app.is_accepting());
        assert!(!hub.app.storage.admission_open());

        drop(hub_sock);
        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));

        let (fresh_hub, fresh_runtime) = fixture.start()?;
        let _fresh_sock = fresh_hub.bind_hub_socket()?;
        let reply = execute(&fresh_hub, request(&open_state, Control::Inspect)?).await?;
        assert_eq!(reply.error, None);
        assert_eq!(reply.phase, Phase::Open);
        assert!(reply.ready);
        assert_eq!(reply.admission, Admission::Open);
        fresh_hub.settle().await;
        assert!(matches!(
            fresh_runtime.shutdown().await,
            ShutdownReport::Complete
        ));
    }

    // 5c2) confirm_publication_with: paired CompleteReopen rejects a stale
    //      Phase::Open record carrying an older node.launch_id instead of
    //      opening admission for the live N2 session.
    {
        use efferian_protocol::{
            NodeId,
            local::{FileInode, LocalNode, NodePins, Registration},
        };

        let fixture = Fixture::new(8106)?;
        fixture.init()?;
        let attempt_id = LocalId::new();
        let node_id = NodeId::new();
        let old_launch = LocalId::new();
        let new_launch = LocalId::new();
        let work_root = fixture
            .root
            .parent()
            .and_then(|p| p.parent())
            .ok_or("parent")?
            .join("work");
        fs::create_dir_all(&work_root)?;
        let mut reopening = fixture.state()?;
        reopening.phase = Phase::Reopening { attempt_id };
        reopening.node = Some(LocalNode {
            work_root: work_root.clone(),
            launch_id: new_launch,
            registration: Registration::Enrolled { node_id },
        });
        fixture.save(&reopening)?;
        let (hub, runtime) = fixture.start()?;
        let _hub_sock = hub.bind_hub_socket()?;

        let node_lock_path = fixture.root.join("node/node.lock");
        let node_lock = FileLock::acquire_existing(&node_lock_path)?;
        let node_lock_inode = node_lock.inode()?;
        let dir = efferian_platform::LocalDir::open(&fixture.root)?;
        let (node_listener, node_sock_inode) = dir.bind_socket("node.sock")?;
        let node_pins = NodePins {
            lock: FileInode {
                dev: node_lock_inode.0,
                ino: node_lock_inode.1,
            },
            socket: FileInode {
                dev: node_sock_inode.0,
                ino: node_sock_inode.1,
            },
        };

        let mut open_state = reopening.clone();
        open_state.phase = Phase::Open;
        let mut stale_open = open_state.clone();
        stale_open.node.as_mut().ok_or("node")?.launch_id = old_launch;
        fixture.save(&stale_open)?;

        let mut ran = false;
        assert_eq!(
            hub.confirm_publication_for(
                &reopening,
                &open_state,
                Some(node_pins),
                |_| true,
                |_| ran = true,
            ),
            Err(Reason::IdentityConflict)
        );
        assert!(!ran);
        assert!(!hub.app.is_accepting());
        assert!(!hub.app.storage.admission_open());

        drop(node_listener);
        let _ = fs::remove_file(fixture.root.join("node.sock"));
        drop(node_lock);
        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    }

    // 5c3) confirm_publication_with: Frozen -> Open and frozen Checking -> Open
    //      require exact current == *proposed and stop Hub on divergence;
    //      BeginReopen rejects node.launch_id rollback; CompleteReopen checks
    //      node ownership before reverify so conflicts beat NodeUnavailable.
    {
        use efferian_protocol::{
            NodeId,
            local::{FileInode, LocalNode, NodePins, Registration},
        };

        // (a) Frozen -> Open with mismatched last_failure stops Hub.
        let fixture = Fixture::new(8107)?;
        fixture.init()?;
        let (hub, runtime) = fixture.start()?;
        let _hub_sock = hub.bind_hub_socket()?;
        let checking = fixture.checking()?;
        let frozen = execute(
            &hub,
            request(
                &checking,
                Control::Freeze {
                    expected: checking.phase,
                },
            )?,
        )
        .await?;
        assert_eq!(frozen.error, None);
        let frozen_state = fixture.state()?;
        let mut proposed_open = frozen_state.clone();
        proposed_open.phase = Phase::Open;
        proposed_open.last_failure = Some(Reason::Interrupted);
        let mut diverged_open = proposed_open.clone();
        diverged_open.last_failure = None;
        fixture.save(&diverged_open)?;
        let mut ran = false;
        assert_eq!(
            hub.confirm_publication_for(
                &frozen_state,
                &proposed_open,
                None,
                |_| true,
                |_| ran = true,
            ),
            Err(Reason::IdentityConflict)
        );
        assert!(!ran);
        assert!(!hub.app.is_accepting());
        assert!(!hub.app.storage.admission_open());
        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));

        // (b) Frozen Checking -> Open rejects stale node.launch_id and stops Hub.
        let fixture = Fixture::new(8108)?;
        fixture.init()?;
        let attempt_id = LocalId::new();
        let node_id = NodeId::new();
        let old_launch = LocalId::new();
        let new_launch = LocalId::new();
        let work_root = fixture
            .root
            .parent()
            .and_then(|p| p.parent())
            .ok_or("parent")?
            .join("work");
        fs::create_dir_all(&work_root)?;
        let mut base = fixture.state()?;
        base.node = Some(LocalNode {
            work_root: work_root.clone(),
            launch_id: new_launch,
            registration: Registration::Enrolled { node_id },
        });
        fixture.save(&base)?;
        let (hub, runtime) = fixture.start()?;
        let _hub_sock = hub.bind_hub_socket()?;
        let mut checking_state = base.clone();
        checking_state.phase = Phase::Checking { attempt_id };
        fixture.save(&checking_state)?;
        hub.app.storage.freeze_admission(attempt_id)?;
        assert!(!hub.app.storage.admission_open());
        let mut proposed_open = checking_state.clone();
        proposed_open.phase = Phase::Open;
        proposed_open.last_failure = Some(Reason::Busy);
        let mut stale_open = proposed_open.clone();
        stale_open.node.as_mut().ok_or("node")?.launch_id = old_launch;
        fixture.save(&stale_open)?;
        let mut ran = false;
        assert_eq!(
            hub.confirm_publication_for(
                &checking_state,
                &proposed_open,
                None,
                |_| true,
                |_| ran = true,
            ),
            Err(Reason::IdentityConflict)
        );
        assert!(!ran);
        assert!(!hub.app.is_accepting());
        assert!(!hub.app.storage.admission_open());
        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));

        // (b2) Trailing-slash spelling drift on node.work_root (/work -> /work/)
        //      is rejected by Installation::decode during confirm_publication_with
        //      and stops Hub instead of opening admission while Node rejects it.
        let fixture = Fixture::new(8111)?;
        fixture.init()?;
        let work_root = fixture
            .root
            .parent()
            .and_then(|p| p.parent())
            .ok_or("parent")?
            .join("work");
        fs::create_dir_all(&work_root)?;
        let mut base = fixture.state()?;
        base.node = Some(LocalNode {
            work_root: work_root.clone(),
            launch_id: new_launch,
            registration: Registration::Enrolled { node_id },
        });
        fixture.save(&base)?;
        let (hub, runtime) = fixture.start()?;
        let _hub_sock = hub.bind_hub_socket()?;
        let mut checking_state = base.clone();
        checking_state.phase = Phase::Checking { attempt_id };
        fixture.save(&checking_state)?;
        hub.app.storage.freeze_admission(attempt_id)?;
        let mut proposed_open = checking_state.clone();
        proposed_open.phase = Phase::Open;
        proposed_open.last_failure = Some(Reason::Busy);
        let raw_open = String::from_utf8(proposed_open.encode()?)?;
        let work_str = work_root.to_str().ok_or("work_root")?;
        let trailing_slash_open =
            raw_open.replacen(&format!("\"{work_str}\""), &format!("\"{work_str}/\""), 1);
        assert_ne!(trailing_slash_open, raw_open);
        efferian_platform::PrivateFs::write_private_file_atomic(
            &fixture.root,
            "local.json",
            trailing_slash_open.as_bytes(),
        )?;
        let mut ran = false;
        assert_eq!(
            hub.confirm_publication_for(
                &checking_state,
                &proposed_open,
                None,
                |_| true,
                |_| ran = true,
            ),
            Err(Reason::IdentityConflict)
        );
        assert!(!ran);
        assert!(!hub.app.is_accepting());
        assert!(!hub.app.storage.admission_open());
        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));

        // (c) BeginReopen rejects rollback to before.node.launch_id and stops Hub.
        let fixture = Fixture::new(8109)?;
        fixture.init()?;
        let attempt_id = LocalId::new();
        let new_attempt = LocalId::new();
        let work_root = fixture
            .root
            .parent()
            .and_then(|p| p.parent())
            .ok_or("parent")?
            .join("work");
        fs::create_dir_all(&work_root)?;
        let mut base = fixture.state()?;
        base.node = Some(LocalNode {
            work_root: work_root.clone(),
            launch_id: old_launch,
            registration: Registration::Enrolled { node_id },
        });
        fixture.save(&base)?;
        let (hub, runtime) = fixture.start()?;
        let _hub_sock = hub.bind_hub_socket()?;
        hub.app.storage.freeze_admission(attempt_id)?;
        let mut stopped_node = base.clone();
        stopped_node.phase = Phase::NodeStopped { attempt_id };
        let mut proposed_reopening = stopped_node.clone();
        proposed_reopening.phase = Phase::Reopening {
            attempt_id: new_attempt,
        };
        proposed_reopening.node.as_mut().ok_or("node")?.launch_id = new_launch;
        let mut rolled_back = proposed_reopening.clone();
        rolled_back.node.as_mut().ok_or("node")?.launch_id = old_launch;
        fixture.save(&rolled_back)?;
        let mut ran = false;
        assert_eq!(
            hub.confirm_publication_for(
                &stopped_node,
                &proposed_reopening,
                None,
                |_| true,
                |_| ran = true,
            ),
            Err(Reason::IdentityConflict)
        );
        assert!(!ran);
        assert!(!hub.app.is_accepting());
        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));

        // (d) CompleteReopen checks verify_reopen_node_ownership before reverify
        //     so a tampered node.lock returns IdentityConflict even when reverify is false.
        let fixture = Fixture::new(8110)?;
        fixture.init()?;
        let work_root = fixture
            .root
            .parent()
            .and_then(|p| p.parent())
            .ok_or("parent")?
            .join("work");
        fs::create_dir_all(&work_root)?;
        let mut reopening = fixture.state()?;
        reopening.phase = Phase::Reopening { attempt_id };
        reopening.node = Some(LocalNode {
            work_root,
            launch_id: new_launch,
            registration: Registration::Enrolled { node_id },
        });
        fixture.save(&reopening)?;
        let (hub, runtime) = fixture.start()?;
        let _hub_sock = hub.bind_hub_socket()?;
        let node_lock_path = fixture.root.join("node/node.lock");
        let node_lock = FileLock::acquire_existing(&node_lock_path)?;
        let orig_inode = node_lock.inode()?;
        let dir = efferian_platform::LocalDir::open(&fixture.root)?;
        let (node_listener, sock_inode) = dir.bind_socket("node.sock")?;
        let node_pins = NodePins {
            lock: FileInode {
                dev: orig_inode.0,
                ino: orig_inode.1,
            },
            socket: FileInode {
                dev: sock_inode.0,
                ino: sock_inode.1,
            },
        };
        let mut open_state = reopening.clone();
        open_state.phase = Phase::Open;
        fixture.save(&open_state)?;
        let retained_lock = fixture.root.join("node/node.lock.old");
        drop(node_lock);
        fs::rename(&node_lock_path, &retained_lock)?;
        let foreign_lock = FileLock::acquire_exclusive(&node_lock_path)?;
        let mut ran = false;
        assert_eq!(
            hub.confirm_publication_for(
                &reopening,
                &open_state,
                Some(node_pins),
                |_| false,
                |_| ran = true,
            ),
            Err(Reason::IdentityConflict)
        );
        assert!(!ran);
        assert!(!hub.app.is_accepting());
        drop(foreign_lock);
        drop(node_listener);
        let _ = fs::remove_file(fixture.root.join("node.sock"));
        let _ = fs::remove_file(&retained_lock);
        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    }

    // 5d) confirm_publication_with: StoppingHub tolerates .h.sock to finish
    //     sync while stopping Hub on permanent hub.lock loss; execute preserves
    //     IdentityConflict even when app.stop() fires alongside the conflict.
    {
        let fixture = Fixture::new(8103)?;
        fixture.init()?;
        let attempt_id = LocalId::new();
        let (hub, runtime) = fixture.start()?;
        let _hub_sock = hub.bind_hub_socket()?;
        let open_state = fixture.state()?;

        let mut ran = false;
        let hub_stage = fixture.root.join(".h.sock");
        let mut stopping_state = open_state.clone();
        stopping_state.phase = Phase::StoppingHub { attempt_id };
        fixture.save(&stopping_state)?;
        let bound = StdUnixListener::bind(&hub_stage)?;
        fs::set_permissions(&hub_stage, fs::Permissions::from_mode(0o600))?;
        assert_eq!(
            hub.confirm_publication_for(
                &open_state,
                &stopping_state,
                None,
                |_| true,
                |_| ran = true,
            ),
            Ok(())
        );
        assert!(ran);
        assert!(hub.app.is_accepting());
        drop(bound);
        fs::remove_file(&hub_stage)?;

        // StoppingHub with permanent hub.lock replacement stops Hub without wedging.
        let hub_lock_path = fixture.root.join("hub/hub.lock");
        fs::remove_file(&hub_lock_path)?;
        let foreign_hub_lock = FileLock::acquire_exclusive(&hub_lock_path)?;
        assert_eq!(
            hub.confirm_publication_for(&open_state, &stopping_state, None, |_| true, |_| {}),
            Err(Reason::IdentityConflict)
        );
        assert!(!hub.app.is_accepting());
        drop(foreign_hub_lock);

        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    }

    // 5e) Controller::execute preserves Err(IdentityConflict) (HTTP 409) when
    //     app.stop() happens concurrently with an ownership conflict during Finish.
    {
        let fixture = Fixture::new(8104)?;
        fixture.init()?;
        let (hub, runtime) = fixture.start()?;
        let _hub_sock = hub.bind_hub_socket()?;
        let checking = fixture.checking()?;
        let frozen = execute(
            &hub,
            request(
                &checking,
                Control::Freeze {
                    expected: checking.phase,
                },
            )?,
        )
        .await?;
        assert_eq!(frozen.error, None);
        let frozen_state = fixture.state()?;

        let (entered, proceed) = pause_before_publish(&hub);
        let hub_for_race = Arc::clone(&hub);
        let req = request(
            &frozen_state,
            Control::Finish {
                expected: frozen_state.phase,
            },
        )?;
        let pending = tokio::spawn(async move { hub_for_race.execute(req).await });
        timeout(Duration::from_secs(3), entered).await??;
        let hub_lock_path = fixture.root.join("hub/hub.lock");
        fs::remove_file(&hub_lock_path)?;
        let foreign_hub_lock = FileLock::acquire_exclusive(&hub_lock_path)?;
        hub.app.stop();
        let _ = proceed.send(());
        assert_eq!(pending.await?, Err(Reason::IdentityConflict));
        assert_eq!(fixture.state()?.phase, frozen_state.phase);
        drop(foreign_hub_lock);

        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    }

    // 5f) Hub-only Finish rejects occupied node/node.lock and stray .n.sock
    //     with IdentityConflict without transitioning to StoppingHub or aborting.
    {
        let fixture = Fixture::new(8105)?;
        fixture.init()?;
        let (hub, runtime) = fixture.start()?;
        let _hub_sock = hub.bind_hub_socket()?;
        let checking = fixture.checking()?;
        let frozen = execute(
            &hub,
            request(
                &checking,
                Control::Freeze {
                    expected: checking.phase,
                },
            )?,
        )
        .await?;
        assert_eq!(frozen.error, None);
        let frozen_state = fixture.state()?;
        assert!(frozen_state.node.is_none());

        let finish_req = request(
            &frozen_state,
            Control::Finish {
                expected: frozen_state.phase,
            },
        )?;

        // (a) Occupied node/node.lock rejects Hub-only Finish before state.lock.
        let node_lock_path = fixture.root.join("node/node.lock");
        let foreign_node_lock = FileLock::acquire_existing(&node_lock_path)?;
        let reply = execute(&hub, finish_req).await?;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert_eq!(fixture.state()?.phase, frozen_state.phase);
        assert!(!hub.app.storage.admission_open());
        assert!(hub.app.is_accepting());
        drop(foreign_node_lock);

        // (b) Stray .n.sock rejects Hub-only Finish under state.lock without abort.
        let node_stage = fixture.root.join(".n.sock");
        let bound = StdUnixListener::bind(&node_stage)?;
        fs::set_permissions(&node_stage, fs::Permissions::from_mode(0o600))?;
        let reply = execute(&hub, finish_req).await?;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert_eq!(fixture.state()?.phase, frozen_state.phase);
        assert!(!hub.app.storage.admission_open());
        assert!(hub.app.is_accepting());
        drop(bound);
        fs::remove_file(&node_stage)?;

        // (c) Replacing node/node.lock with a foreign LOCK_EX during pause_before_publish
        //     rejects Hub-only Finish under state.lock without entering abort().
        let (entered, proceed) = pause_before_publish(&hub);
        let hub_for_race = Arc::clone(&hub);
        let pending = tokio::spawn(async move { execute(&hub_for_race, finish_req).await });
        timeout(Duration::from_secs(3), entered).await??;
        let abort_entered = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let abort_flag = Arc::clone(&abort_entered);
        hub.set_before_publish(move || {
            abort_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        fs::remove_file(&node_lock_path)?;
        let foreign_node_lock = FileLock::acquire_exclusive(&node_lock_path)?;
        let _ = proceed.send(());
        let reply = pending.await??;
        assert_eq!(reply.error, Some(Reason::IdentityConflict));
        assert!(!abort_entered.load(std::sync::atomic::Ordering::SeqCst));
        assert!(hub.take_before_publish().is_some());
        assert_eq!(fixture.state()?.phase, frozen_state.phase);
        assert!(!hub.app.storage.admission_open());
        assert!(hub.app.is_accepting());
        drop(foreign_node_lock);

        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    }

    // 6) Paired stopping transitions (BeginReopen and Finish from NodeStopped)
    //    must reject stray .n.sock and replaced node/node.lock under state.lock.
    {
        use efferian_client::{ApiToken, HubClient, MintEnrollment};
        use efferian_protocol::{
            ExchangeEnrollment,
            local::{LocalNode, Registration, SessionProof},
        };

        let _ = rustls::crypto::ring::default_provider().install_default();
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let port = tcp.local_addr()?.port();
        let fixture = Fixture::new(port)?;
        fixture.init()?;
        let (hub, runtime) = fixture.start()?;
        let router = http::router(hub.app.clone(), port)?;
        let private = hub.bind(&router)?;
        let (stop, stopped) = oneshot::channel::<()>();
        let server = tokio::spawn(http_transport::serve(
            tcp,
            router,
            Some(private),
            32,
            async {
                let _ = stopped.await;
            },
        ));

        let pins = fixture.state()?.hub.ok_or("missing pins")?;
        let admin = ApiToken::new(fs::read_to_string(fixture.root.join("owner.token"))?.trim())?;
        let client = HubClient::builder(&fixture.initial.endpoint)
            .unix_socket(fixture.root.join("hub.sock"))
            .hub_id(pins.hub_id)
            .history_id(pins.history_id)
            .build()?
            .with_api_token(admin);
        let minted = client
            .mint_enrollment(&MintEnrollment {
                target_node_name: "local".into(),
                tags: Some(vec!["local".into()]),
                ttl_ms: Some(300_000),
            })
            .await?;
        let exchanged = client
            .exchange_enrollment(&minted.enrollment_token, &ExchangeEnrollment::New)
            .await?;
        let node_id = exchanged.node_id;

        let attempt_id = LocalId::new();
        let mut frozen_snapshot = fixture.state()?;
        frozen_snapshot.node = Some(LocalNode {
            launch_id: LocalId::new(),
            work_root: "/workspace-local-root".into(),
            registration: Registration::Enrolled { node_id },
        });
        frozen_snapshot.phase = Phase::Frozen {
            attempt_id,
            expires_ns: u64::MAX,
            session: Some(SessionProof {
                epoch: 0,
                enqueued: 0,
            }),
        };
        let mut node_stopped = frozen_snapshot.clone();
        node_stopped.phase = Phase::NodeStopped { attempt_id };
        fixture.save(&node_stopped)?;
        hub.app.storage.freeze_admission(attempt_id)?;
        assert!(hub.app.storage.verify_quiescent(attempt_id).await?);
        hub.bridge
            .freeze(None)
            .map_err(|r| format!("bridge freeze failed: {r:?}"))?;
        *hub.mutation.lock().await = Some(super::control::Permit::reopening(frozen_snapshot));

        let begin_cmd = Control::BeginReopen {
            expected: node_stopped.phase,
            new_attempt: LocalId::new(),
            new_launch: LocalId::new(),
        };
        let finish_cmd = Control::Finish {
            expected: node_stopped.phase,
        };

        // (a) Stray .n.sock rejects both BeginReopen and paired Finish.
        let node_stage = fixture.root.join(".n.sock");
        let bound = StdUnixListener::bind(&node_stage)?;
        fs::set_permissions(&node_stage, fs::Permissions::from_mode(0o600))?;
        for cmd in [begin_cmd, finish_cmd] {
            let reply = execute(&hub, request(&node_stopped, cmd)?).await?;
            assert_eq!(reply.error, Some(Reason::IdentityConflict));
            assert_eq!(fixture.state()?.phase, node_stopped.phase);
            assert!(hub.app.is_accepting());
        }
        drop(bound);
        fs::remove_file(&node_stage)?;

        // (b) Replacing node/node.lock with a foreign-locked inode during
        //     pause_before_publish rejects both BeginReopen and paired Finish.
        let node_lock_path = fixture.root.join("node/node.lock");
        for cmd in [begin_cmd, finish_cmd] {
            let (entered, proceed) = pause_before_publish(&hub);
            let hub_for_race = Arc::clone(&hub);
            let req = request(&node_stopped, cmd)?;
            let pending = tokio::spawn(async move { execute(&hub_for_race, req).await });
            timeout(Duration::from_secs(3), entered).await??;
            fs::remove_file(&node_lock_path)?;
            let foreign_node_lock = FileLock::acquire_exclusive(&node_lock_path)?;
            let _ = proceed.send(());
            let reply = pending.await??;
            assert_eq!(reply.error, Some(Reason::IdentityConflict));
            assert_eq!(fixture.state()?.phase, node_stopped.phase);
            assert!(hub.app.is_accepting());
            drop(foreign_node_lock);
        }

        drop(stop);
        server.await??;
        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    }

    // 7) Non-Finish mutation finishing after app.stop() returns Unavailable
    //    without triggering a post-mutation disk reread under self.mutation.
    {
        let fixture = Fixture::new(8100)?;
        fixture.init()?;
        let (hub, runtime) = fixture.start()?;
        let _hub_sock = hub.bind_hub_socket()?;
        let checking = fixture.checking()?;
        let frozen = execute(
            &hub,
            request(
                &checking,
                Control::Freeze {
                    expected: checking.phase,
                },
            )?,
        )
        .await?;
        assert_eq!(frozen.error, None);
        let frozen_state = fixture.state()?;

        let reread = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reread_flag = Arc::clone(&reread);
        let (entered, proceed) = pause_before_publish(&hub);
        let hub_for_race = Arc::clone(&hub);
        let req = request(
            &frozen_state,
            Control::AbortCheck {
                expected: frozen_state.phase,
                reason: Reason::Interrupted,
            },
        )?;
        let pending = tokio::spawn(async move { hub_for_race.execute(req).await });
        timeout(Duration::from_secs(3), entered).await??;
        hub.set_before_current(move || {
            reread_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        hub.app.stop();
        let _ = proceed.send(());
        assert_eq!(pending.await?, Err(Reason::Unavailable));
        assert!(!reread.load(std::sync::atomic::Ordering::SeqCst));
        assert!(hub.take_before_current().is_some());

        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    }

    // 7b) Freeze stopped during pause_before_publish returns Unavailable
    //     immediately without calling self.current().await or abort().
    {
        let fixture = Fixture::new(8106)?;
        fixture.init()?;
        let (hub, runtime) = fixture.start()?;
        let _hub_sock = hub.bind_hub_socket()?;
        let checking = fixture.checking()?;

        let reread = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reread_flag = Arc::clone(&reread);
        let (entered, proceed) = pause_before_publish(&hub);
        let hub_for_race = Arc::clone(&hub);
        let req = request(
            &checking,
            Control::Freeze {
                expected: checking.phase,
            },
        )?;
        let pending = tokio::spawn(async move { hub_for_race.execute(req).await });
        timeout(Duration::from_secs(3), entered).await??;
        hub.set_before_current(move || {
            reread_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        hub.app.stop();
        let _ = proceed.send(());
        assert_eq!(pending.await?, Err(Reason::Unavailable));
        assert!(!reread.load(std::sync::atomic::Ordering::SeqCst));
        assert!(hub.take_before_current().is_some());

        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    }

    // 7c) Freeze hitting IdentityConflict during publish and then stopped
    //     during recovery current().await must NOT enter abort() and must
    //     preserve Err(Reason::IdentityConflict).
    {
        let fixture = Fixture::new(8107)?;
        fixture.init()?;
        let (hub, runtime) = fixture.start()?;
        let _hub_sock = hub.bind_hub_socket()?;
        let checking = fixture.checking()?;

        let (entered, proceed) = pause_before_publish(&hub);
        let hub_for_race = Arc::clone(&hub);
        let req = request(
            &checking,
            Control::Freeze {
                expected: checking.phase,
            },
        )?;
        let pending = tokio::spawn(async move { hub_for_race.execute(req).await });
        timeout(Duration::from_secs(3), entered).await??;

        let hub_stage = fixture.root.join(".h.sock");
        let bound = StdUnixListener::bind(&hub_stage)?;
        fs::set_permissions(&hub_stage, fs::Permissions::from_mode(0o600))?;

        let abort_entered = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let abort_flag = Arc::clone(&abort_entered);
        hub.set_before_publish(move || {
            abort_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        });

        let hub_for_current = Arc::clone(&hub);
        let stage_for_current = hub_stage.clone();
        hub.set_before_current(move || {
            drop(bound);
            let _ = fs::remove_file(&stage_for_current);
            hub_for_current.app.stop();
        });

        let _ = proceed.send(());
        assert_eq!(pending.await?, Err(Reason::IdentityConflict));
        assert!(
            !abort_entered.load(std::sync::atomic::Ordering::SeqCst),
            "Freeze stopped during recovery current() must not enter abort()"
        );
        assert!(hub.take_before_publish().is_some());

        hub.settle().await;
        assert!(matches!(runtime.shutdown().await, ShutdownReport::Complete));
    }

    // 7d) Platform transient I/O classification separates transient OS errors
    //     from permanent ownership/socket conflicts.
    {
        let eintr = PlatformError::Io {
            operation: "read_file",
            path: Some(PathBuf::from("/tmp/local.json")),
            source: std::io::Error::from(std::io::ErrorKind::Interrupted),
        };
        assert!(eintr.is_transient_io());
        assert_eq!(
            super::control::classify_platform(&eintr),
            Reason::VerificationFailed
        );
        assert_eq!(
            super::control::classify_current(&OperationError::Platform(eintr)),
            Reason::VerificationFailed
        );

        let eacces = PlatformError::Io {
            operation: "open_lock",
            path: Some(PathBuf::from("/tmp/hub.lock")),
            source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        };
        assert!(!eacces.is_transient_io());
        assert_eq!(
            super::control::classify_platform(&eacces),
            Reason::IdentityConflict
        );

        let probe_would_block = PlatformError::Io {
            operation: "probe_socket",
            path: Some(PathBuf::from("/tmp/.h.sock")),
            source: std::io::Error::from(std::io::ErrorKind::WouldBlock),
        };
        assert!(!probe_would_block.is_transient_io());
        assert_eq!(
            super::control::classify_platform(&probe_would_block),
            Reason::IdentityConflict
        );
        assert_eq!(
            super::control::classify_current(&OperationError::ManagedState),
            Reason::IdentityConflict
        );
    }

    Ok(())
}
