use efferian_protocol::{API_CONTRACT_VERSION, HistoryId, HubId, NodeId, local::*};
use serde_json::{Value, json};
use std::path::Path;

fn installation() -> Installation {
    Installation {
        version: API_CONTRACT_VERSION,
        installation_id: LocalId::new(),
        root: "/config/local".into(),
        endpoint: "http://127.0.0.1:8080".into(),
        hub: Some(HubPins {
            hub_id: HubId::new(),
            history_id: HistoryId::new(),
        }),
        hub_launch_id: LocalId::new(),
        node: None,
        phase: Phase::Open,
        last_failure: None,
    }
}

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn local_state_rejects_relocation_and_ambiguous_intent() -> TestResult {
    let mut state = installation();
    let data = state.encode()?;
    assert_eq!(Installation::decode(&data, &state.root)?, state);
    assert!(Installation::decode(&data, Path::new("/moved/local")).is_err());
    let mut doc: Value = serde_json::from_slice(&data)?;
    doc["phase"]["attempt_id"] = json!(LocalId::new());
    assert!(Installation::decode(&serde_json::to_vec(&doc)?, &state.root).is_err());
    doc["phase"] = json!({"state":"open"});
    doc.as_object_mut().ok_or("state")?.remove("node");
    assert!(Installation::decode(&serde_json::to_vec(&doc)?, &state.root).is_err());
    let attempt_id = LocalId::new();
    state.phase = Phase::NodeStopped { attempt_id };
    assert!(state.encode().is_err());
    state.node = Some(LocalNode {
        launch_id: LocalId::new(),
        work_root: "/work".into(),
        registration: Registration::Exchanging,
    });
    assert!(state.encode().is_err());
    state.phase = Phase::Open;
    assert!(state.identity(Service::Node).is_err());
    state.node.as_mut().ok_or("node")?.registration = Registration::Enrolled {
        node_id: NodeId::new(),
    };
    state.phase = Phase::Frozen {
        attempt_id,
        expires_ns: 1,
        session: None,
    };
    assert!(state.encode().is_err());
    state.phase = Phase::Frozen {
        attempt_id,
        expires_ns: 1,
        session: Some(SessionProof {
            epoch: 3,
            enqueued: 0,
        }),
    };
    assert_eq!(Installation::decode(&state.encode()?, &state.root)?, state);
    for endpoint in [
        "https://127.0.0.1:80",
        "http://localhost:80",
        "http://127.0.0.1:0",
        "http://127.0.0.1:080",
        "http://127.0.0.1:80/",
    ] {
        state.endpoint = endpoint.into();
        assert!(state.encode().is_err());
    }
    Ok(())
}

#[test]
fn local_commands_require_exact_named_fields() -> TestResult {
    let request = ControlRequest {
        identity: installation().identity(Service::Hub)?,
        command: Control::Inspect,
    };
    let text = serde_json::to_string(&request)?;
    assert_eq!(ControlRequest::decode(text.as_bytes())?, request);
    for invalid in [
        text.replace(
            r#""operation":"inspect""#,
            r#""operation":"inspect","expected":{}"#,
        ),
        text.replace(r#""version":2"#, r#""version":2,"version":2"#),
        text.replace(r#","node_id":null"#, ""),
        text.replace(r#""inspect""#, "0"),
        format!(
            "[{},{}]",
            serde_json::to_string(&request.identity)?,
            serde_json::to_string(&request.command)?
        ),
        format!("{text}{}", " ".repeat(CONTROL_LIMIT)),
    ] {
        assert!(ControlRequest::decode(invalid.as_bytes()).is_err());
    }
    let attempt_id = LocalId::new();
    let abort = ControlRequest {
        identity: request.identity,
        command: Control::AbortCheck {
            expected: Phase::Checking { attempt_id },
            reason: Reason::ReceiptsPending,
        },
    };
    let encoded_abort = serde_json::to_vec(&abort)?;
    assert_eq!(ControlRequest::decode(&encoded_abort)?, abort);
    assert_eq!(Control::Inspect.path(), Some("/_local/inspect"));
    assert_eq!(
        Control::StopIfIdle {
            expected: Phase::Checking { attempt_id }
        }
        .path(),
        None
    );

    // Float 0.0 / -0.0 must be rejected on integer DTO fields.
    let frozen_stop = ControlRequest {
        identity: request.identity,
        command: Control::StopIfIdle {
            expected: Phase::Frozen {
                attempt_id,
                expires_ns: 1,
                session: Some(SessionProof {
                    epoch: 1,
                    enqueued: 0,
                }),
            },
        },
    };
    let frozen_text = serde_json::to_string(&frozen_stop)?;
    assert_eq!(ControlRequest::decode(frozen_text.as_bytes())?, frozen_stop);
    for bad_zero in ["0.0", "-0.0"] {
        let bad = frozen_text.replace(r#""enqueued":0"#, &format!(r#""enqueued":{bad_zero}"#));
        assert!(
            ControlRequest::decode(bad.as_bytes()).is_err(),
            "float {bad_zero} must not decode into u64 enqueued"
        );
    }
    let state = installation();
    let state_text = String::from_utf8(state.encode()?)?;
    for bad_zero in ["0.0", "-0.0"] {
        let bad = state_text.replace(r#""version":2"#, &format!(r#""version":{bad_zero}"#));
        assert!(
            Installation::decode(bad.as_bytes(), &state.root).is_err(),
            "float {bad_zero} must not decode into u32 version"
        );
    }

    // CompleteReopen carries strict NodePins (lock + socket inodes) when paired.
    let reopen = ControlRequest {
        identity: request.identity,
        command: Control::CompleteReopen {
            node_launch: Some(LocalId::new()),
            node_pins: Some(NodePins {
                lock: FileInode { dev: 7, ino: 42 },
                socket: FileInode { dev: 7, ino: 99 },
            }),
            expected: Phase::Reopening { attempt_id },
            epoch: Some(3),
        },
    };
    let reopen_text = serde_json::to_string(&reopen)?;
    assert_eq!(ControlRequest::decode(reopen_text.as_bytes())?, reopen);
    assert!(
        ControlRequest::decode(
            reopen_text
                .replace(r#""ino":42"#, r#""ino":42,"extra":1"#)
                .as_bytes()
        )
        .is_err()
    );
    assert!(
        ControlRequest::decode(
            reopen_text
                .replace(r#""ino":99"#, r#""ino":0.0"#)
                .as_bytes()
        )
        .is_err()
    );
    assert!(
        ControlRequest::decode(
            reopen_text
                .replace(r#","socket":{"dev":7,"ino":99}"#, "")
                .as_bytes()
        )
        .is_err()
    );

    // Canonical path spelling: trailing slashes, redundant separators, and
    // parent-dir components must be rejected by both validate_work_root and
    // Installation::encode/decode so PathBuf::eq and OsStr::eq never diverge.
    let config = Path::new("/config");
    let canonical_root = config.join("local");
    assert!(validate_work_root(Path::new("/work"), config).is_ok());
    for bad_work in ["/work/", "//work", "/work/.", "/a/../work"] {
        assert!(validate_work_root(Path::new(bad_work), config).is_err());
    }
    for bad_config in [
        "/config/",
        "//config",
        "/config/.",
        "/a/../config",
        "config",
    ] {
        assert!(validate_work_root(Path::new("/work"), Path::new(bad_config)).is_err());
    }
    let mut paired = installation();
    paired.node = Some(LocalNode {
        launch_id: LocalId::new(),
        work_root: "/work".into(),
        registration: Registration::Enrolled {
            node_id: NodeId::new(),
        },
    });
    let encoded_inst = String::from_utf8(paired.encode()?)?;
    assert!(encoded_inst.contains(r#""/work""#));
    assert!(encoded_inst.contains(r#""/config/local""#));
    for bad_work in ["/work/", "//work", "/work/.", "/a/../work"] {
        assert!(
            Installation::decode(
                encoded_inst
                    .replace(r#""/work""#, &format!(r#""{bad_work}""#))
                    .as_bytes(),
                &canonical_root
            )
            .is_err()
        );
    }
    // Pass matching non-canonical roots to decode() and encode() so
    // Installation::validate's is_canonical_path(&self.root) check is exercised
    // directly rather than failing earlier on root mismatch.
    for bad_root in [
        "/config/local/",
        "//config/local",
        "/config/local/.",
        "/a/../config/local",
    ] {
        let mut bad_inst = paired.clone();
        bad_inst.root = bad_root.into();
        assert!(bad_inst.encode().is_err());
        assert!(
            Installation::decode(
                encoded_inst
                    .replace(r#""/config/local""#, &format!(r#""{bad_root}""#))
                    .as_bytes(),
                Path::new(bad_root)
            )
            .is_err()
        );
    }
    Ok(())
}
