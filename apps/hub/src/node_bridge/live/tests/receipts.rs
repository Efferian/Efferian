use crate::{storage::WriteError, test_support::send_json, vault::ExecutionAad};
use efferian_protocol::{MAX_OUTPUT_BYTES, OutputLossReason};

use super::*;

#[tokio::test]
async fn only_the_current_open_session_can_queue_an_ack() -> TestResult {
    let f = Fixture::start().await?;
    let shared = &f.live.shared;
    let node = NodeId::new();
    let id = ExecutionId::new();
    let (io, mut receiver, _watch) = session_queue();
    shared.registry().nodes.insert(
        node,
        Session {
            epoch: 2,
            enqueued: 0,
            socket: io.clone(),
            ready: None,
        },
    );
    let ack = |node, epoch| {
        shared
            .registry()
            .acknowledge(node, epoch, id, ReceiptInFlight::new(shared))
    };
    assert_eq!(ack(NodeId::new(), 2), Err(NodeSendError::Closed));
    assert_eq!(ack(node, 1), Err(NodeSendError::Closed));
    assert!(receiver.is_empty());
    assert_eq!(ack(node, 2), Ok(()));
    let frame = decode_bridge_frame(&receiver.try_recv()?.frame, BridgeReceiver::Node)?;
    assert_eq!(frame.epoch, 2);
    assert!(matches!(frame.message, BridgeMessage::ReceiptAck(ack) if ack.execution_ids == [id]));
    signal_close(&io.close, BRIDGE_CLOSE_SUPERSEDED);
    assert_eq!(ack(node, 2), Err(NodeSendError::Closed));
    assert!(receiver.is_empty());
    assert_eq!(shared.receipt_count.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn hub_rejects_stale_and_foreign_receipts_without_ack() -> TestResult {
    let f = Fixture::start().await?;
    let (node, token) = f.enrollment("owner").await?;
    let (other, other_token) = f.enrollment("other").await?;
    let tool = f.tool(node).await?;
    let other_tool = f.tool(other).await?;
    let (mut socket, epoch) = f.ready_socket(node, &token).await?;
    let (mut foreign, other_epoch) = f.ready_socket(other, &other_token).await?;
    let job = f.dispatch(&tool, epoch).await?;
    job.dispatched(&mut socket, epoch).await?;

    // A valid receipt on the same connection provides a processing barrier.
    // The first ACK must be for that receipt, never for a preceding mismatch.
    for terminal in [false, true] {
        let before = f.state(job).await?;
        assert_eq!(
            before.state,
            if terminal { "succeeded" } else { "accepted" }
        );
        let sentinel = f.dispatch(&tool, epoch).await?;
        sentinel.dispatched(&mut socket, epoch).await?;
        let wrong_principal = RequestKey {
            caller_principal_id: PrincipalId::new_user(),
            ..job.key
        };
        for wrong in [
            Job {
                key: f.key(),
                ..job
            },
            Job {
                key: wrong_principal,
                ..job
            },
            Job {
                id: ExecutionId::new(),
                ..job
            },
        ] {
            send(&mut socket, epoch, wrong.terminal()).await?;
        }
        send(&mut socket, epoch, sentinel.terminal()).await?;
        sentinel.acknowledged(&mut socket, epoch).await?;

        let own = f.dispatch(&other_tool, other_epoch).await?;
        own.dispatched(&mut foreign, other_epoch).await?;
        send(&mut foreign, other_epoch, job.terminal()).await?;
        send(&mut foreign, other_epoch, own.terminal()).await?;
        own.acknowledged(&mut foreign, other_epoch).await?;
        assert_eq!(f.state(job).await?, before);

        if !terminal {
            send(&mut socket, epoch, job.terminal()).await?;
            job.acknowledged(&mut socket, epoch).await?;
        }
    }

    let before = f.state(job).await?;
    let mut stale = job.result();
    stale.request_key.origin_history_id = HistoryId::new();
    send(&mut socket, epoch, BridgeMessage::ExecuteRes(stale)).await?;
    assert_eq!(close_code(&mut socket).await?, BRIDGE_CLOSE_HISTORY_CHANGED);
    let (mut current, next_epoch) = f.ready_socket(node, &token).await?;
    assert!(next_epoch > epoch);
    send(&mut current, epoch, job.terminal()).await?;
    assert_eq!(close_code(&mut current).await?, BRIDGE_CLOSE_EPOCH_MISMATCH);
    assert_eq!(f.state(job).await?, before);

    // The same old epoch paired with a foreign history is fatal.
    let (mut current, _) = f.ready_socket(node, &token).await?;
    let mut stale = job.result();
    stale.request_key.origin_history_id = HistoryId::new();
    send(&mut current, epoch, BridgeMessage::ExecuteRes(stale)).await?;
    assert_eq!(
        close_code(&mut current).await?,
        BRIDGE_CLOSE_HISTORY_CHANGED
    );
    assert_eq!(f.state(job).await?, before);

    // Neither a stale key nor an obsolete frame may finalize a live job.
    let active = f.dispatch(&other_tool, other_epoch).await?;
    active.dispatched(&mut foreign, other_epoch).await?;
    let before = f.state(active).await?;
    let mut stale = active.result();
    stale.request_key.origin_history_id = HistoryId::new();
    send(&mut foreign, other_epoch, BridgeMessage::ExecuteRes(stale)).await?;
    assert_eq!(
        close_code(&mut foreign).await?,
        BRIDGE_CLOSE_HISTORY_CHANGED
    );
    assert_eq!(f.state(active).await?, before);

    let mut replay = f.connect(&other_token).await?;
    let epoch = hello(&mut replay).await?.session_epoch;
    roster_with_cap(&mut replay, epoch, vec![], 4, 1).await?;
    replay
        .send(Message::text(
            json!({
                "v":1,"epoch":epoch,"kind":"execute_res","payload":active.result(),
            })
            .to_string(),
        ))
        .await?;
    assert_eq!(
        close_code(&mut replay).await?,
        BRIDGE_CLOSE_INCOMPATIBLE_PROTOCOL
    );
    assert_eq!(f.state(active).await?, before);
    assert_eq!(f.epoch(other).await?, epoch);
    Ok(())
}

async fn reject_oversized_output(socket: &mut Socket, epoch: u64, job: Job) -> TestResult {
    let mut oversized = job.result();
    oversized.stdout_b64 = Some("AAAA".repeat(MAX_OUTPUT_BYTES as usize / 3 + 1));
    let frame = json!({"v":2,"epoch":epoch,"kind":"execute_res","payload":oversized});
    let text = frame.to_string();
    assert!(text.len() < MAX_BRIDGE_FRAME_BYTES);
    socket.send(Message::text(text)).await?;
    assert_eq!(close_code(socket).await?, 1002);
    Ok(())
}

#[tokio::test]
async fn receipt_limit_for_terminal() -> TestResult {
    let f = Fixture::start().await?;
    let (node, token) = f.enrollment("retired-revision").await?;
    let tool = f.tool(node).await?;
    let (mut original, original_epoch) = f.ready_socket(node, &token).await?;
    let active = f.dispatch(&tool, original_epoch).await?;
    active.dispatched(&mut original, original_epoch).await?;
    reject_oversized_output(&mut original, original_epoch, active).await?;
    assert_eq!(f.state(active).await?.state, "accepted");

    let (mut socket, epoch) = f.ready_socket(node, &token).await?;
    let job = f.dispatch(&tool, epoch).await?;
    job.dispatched(&mut socket, epoch).await?;

    // A newer revision with a larger budget must not relax the one pinned
    // when the Hub accepted this execution.
    let mut revision = serde_json::to_value(&tool.definition)?;
    revision["spec"]["max_output_bytes"] = json!(16);
    let digest = canonical_json_sha256(&revision)?;
    f.hub
        .write(move |conn| {
            conn.execute(
                "UPDATE tools SET last_version=2 WHERE tool_id=?1",
                [tool.id.to_string()],
            )?;
            conn.execute(
                "INSERT INTO tool_revisions(tool_id,version,definition_digest,input_schema_sha256,
                     created_at_ms,stage_expires_at_ms,definition_json)
             SELECT tool_id,2,?2,input_schema_sha256,2,stage_expires_at_ms,?3
             FROM tool_revisions WHERE tool_id=?1 AND version=1",
                params![tool.id.to_string(), digest, revision.to_string()],
            )?;
            Ok(())
        })
        .await?;
    let mut oversized = job.result();
    oversized.stdout_b64 = Some("YWJjZGVmZ2g=".to_owned()); // 8 total bytes fit but stdout is limited to 4
    send(
        &mut socket,
        epoch,
        BridgeMessage::ExecuteRes(oversized.clone()),
    )
    .await?;
    assert_eq!(close_code(&mut socket).await?, 1002);
    assert_eq!(f.state(job).await?.state, "accepted");

    // An empty roster in a new epoch settles the orphan as unknown.
    let (mut current, current_epoch) = f.ready_socket(node, &token).await?;
    let mut settled = f.state(job).await?;
    assert_eq!(settled.state, "unknown");
    assert_eq!(
        (settled.revision, settled.finished, settled.late),
        (2, 1, 0)
    );
    // A terminal ACK must not even decode the linked revision.
    f.hub
        .write(move |conn| {
            conn.execute(
                "UPDATE tool_revisions SET definition_json='invalid' WHERE tool_id=?1",
                [tool.id.to_string()],
            )?;
            Ok(())
        })
        .await?;
    settled.revision += 1;
    settled.late = 1;
    for _ in 0..2 {
        send(
            &mut current,
            current_epoch,
            BridgeMessage::ExecuteRes(oversized.clone()),
        )
        .await?;
        job.acknowledged(&mut current, current_epoch).await?;
        assert_eq!(f.state(job).await?, settled);
    }

    // Global output limits still apply even though the revision limit does not.
    reject_oversized_output(&mut current, current_epoch, job).await?;
    assert_eq!(f.state(job).await?, settled);
    Ok(())
}

#[tokio::test]
async fn receipt_summary_excludes_diagnostics_and_distinguishes_lost_output() -> TestResult {
    let fixture = Fixture::start().await?;
    let (node, token) = fixture.enrollment("summary").await?;
    let tool = fixture.tool(node).await?;
    let (mut socket, epoch) = fixture.ready_socket(node, &token).await?;
    for (state, code, loss, truncated, status) in [
        (
            TerminalExecutionState::Succeeded,
            None,
            None,
            false,
            "available",
        ),
        (
            TerminalExecutionState::Succeeded,
            None,
            None,
            true,
            "available",
        ),
        (
            TerminalExecutionState::Failed,
            Some("node_busy"),
            None,
            false,
            "none",
        ),
        (
            TerminalExecutionState::Succeeded,
            None,
            Some(OutputLossReason::RamCap),
            true,
            "lost",
        ),
        (
            TerminalExecutionState::Unknown,
            Some("node_restarted"),
            Some(OutputLossReason::NodeRestarted),
            true,
            "lost",
        ),
    ] {
        let job = fixture.dispatch(&tool, epoch).await?;
        job.dispatched(&mut socket, epoch).await?;
        let mut result = job.result();
        result.state = state;
        result.error_code = code.map(str::to_owned);
        result.loss_reason = loss;
        result.truncated = truncated;
        result.stdout_truncated = truncated && loss.is_none();
        if state != TerminalExecutionState::Succeeded {
            result.exit_code = None;
            result.error_message = Some("private diagnostic".to_owned());
        }
        if status != "available" {
            result.stdout_b64 = None;
        }
        result.effect_may_have_occurred = status != "none";
        for _ in 0..2 {
            send(
                &mut socket,
                epoch,
                BridgeMessage::ExecuteRes(result.clone()),
            )
            .await?;
            job.acknowledged(&mut socket, epoch).await?;
            let saved = fixture.state(job).await?;
            assert_eq!(json!(state), saved.state);
            assert_eq!(saved.result_status, status);
            assert_eq!(saved.blob.is_some(), status == "available");
            if let Some(blob) = &saved.blob {
                let aad = ExecutionAad {
                    execution_id: job.id,
                    caller_principal_id: job.key.caller_principal_id,
                };
                let plaintext = fixture.hub.state.vault.open_execution(&aad, blob)?;
                // Text streams v2, stdout "abcd", empty stderr.
                assert_eq!(plaintext.as_slice(), b"\x02T\0\0\0\0\x04abcd\0\0\0\0");
            }
            assert_eq!((saved.revision, saved.finished, saved.late), (2, 1, 0));
            assert_eq!(saved.summary["loss_reason"], json!(loss));
            assert_eq!(saved.summary["truncated"], truncated);
            assert_eq!(saved.summary["stdout_truncated"], result.stdout_truncated);
            assert_eq!(saved.summary["stderr_truncated"], false);
            assert_eq!(saved.summary["error_code"], json!(code));
            assert_eq!(
                saved.summary["effect_may_have_occurred"],
                result.effect_may_have_occurred
            );
            assert!(!saved.summary.to_string().contains("private diagnostic"));
            assert!(saved.summary.get("error_message").is_none());
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    Register,
    Rotate,
}

#[tokio::test]
async fn ordered_receipt_and_epoch_change() -> TestResult {
    for change in [Change::Register, Change::Rotate] {
        for receipt_first in [false, true] {
            for rollback in [false, true] {
                ordered_pair(change, receipt_first, rollback).await?;
            }
        }
    }
    Ok(())
}

async fn ordered_pair(change: Change, receipt_first: bool, rollback: bool) -> TestResult {
    let fixture = Fixture::start().await?;
    let (node, token) = fixture.enrollment("ordered").await?;
    let tool = fixture.tool(node).await?;
    let (mut old, epoch) = fixture.ready_socket(node, &token).await?;
    let job = fixture.dispatch(&tool, epoch).await?;
    job.dispatched(&mut old, epoch).await?;
    let initial = fixture.state(job).await?;
    let storage = &fixture.hub.state.storage;
    let ticket = if change == Change::Rotate {
        let (status, issued) = fixture
            .hub
            .request_admin(
                Method::POST,
                &format!("/v1/nodes/{node}/reenroll-tokens"),
                Some(json!({})),
            )
            .await?;
        assert_eq!(status, StatusCode::CREATED);
        let token = issued["enrollment_token"]
            .as_str()
            .ok_or("missing rotation token")?;
        let (status, refusal) = fixture
            .hub
            .request(
                Method::POST,
                "/v1/enrollment/exchange",
                token,
                Some(json!({"kind":"rotate","expected_node_id":NodeId::new()})),
            )
            .await?;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(refusal["code"], "enrollment_target_mismatch");
        assert_eq!(fixture.epoch(node).await?, epoch);
        assert_eq!(fixture.live.live_status(node), NodeLiveStatus::Ready);
        Some(token.to_owned())
    } else {
        None
    };

    // Hold the preceding transaction until both real commands have entered
    // the same work batch in the requested order, independent of OS timing.
    let (release, writer) = pause_writer(storage).await?;
    if receipt_first {
        send(&mut old, epoch, job.terminal()).await?;
        wait_for_queue(storage, 1).await?;
    }
    let mut next = None;
    let mut rotation = None;
    if let Some(ticket) = ticket {
        let router = fixture.hub.router.clone();
        let state = fixture.hub.state.clone();
        rotation = Some(tokio::spawn(async move {
            send_json(
                &state,
                &router,
                Method::POST,
                "/v1/enrollment/exchange",
                &ticket,
                Some(json!({"kind":"rotate","expected_node_id":node})),
            )
            .await
        }));
    } else {
        next = Some(fixture.connect(&token).await?);
    }
    if !receipt_first {
        wait_for_queue(storage, 1).await?;
        send(&mut old, epoch, job.terminal()).await?;
    }
    wait_for_queue(storage, 2).await?;
    let mut abort = std::pin::pin!(storage.execute_work(0, |tx| {
        tx.conn()
            .execute_batch("INSERT INTO missing_table VALUES(1)")?;
        Ok::<_, WriteTxError<Infallible>>(())
    }));
    if rollback {
        assert!(poll!(abort.as_mut()).is_pending());
        wait_for_queue(storage, 3).await?;
    }
    release.send(()).map_err(|_| "writer stopped")?;
    writer.await?;

    if rollback {
        assert!(matches!(abort.await, Err(WriteError::PreCommitAborted)));
        if let Some(mut pending) = next {
            assert_eq!(close_code(&mut pending).await?, CLOSE_OVERLOAD);
        }
        if let Some(req) = rotation {
            assert_eq!(req.await??.0, StatusCode::INTERNAL_SERVER_ERROR);
        }
        assert_eq!(close_code(&mut old).await?, CLOSE_OVERLOAD);
        assert_eq!(fixture.epoch(node).await?, epoch);
        assert_eq!(fixture.state(job).await?, initial);
        return Ok(());
    }

    assert_eq!(close_code(&mut old).await?, BRIDGE_CLOSE_SUPERSEDED);
    assert_eq!(fixture.epoch(node).await?, epoch + 1);
    let at_commit = fixture.state(job).await?;
    if receipt_first {
        assert_eq!(at_commit.state, "succeeded");
        assert_eq!((at_commit.revision, at_commit.finished), (2, 1));
    } else {
        assert_eq!(at_commit, initial);
    }

    let mut current = if let Some(req) = rotation {
        let (status, issued) = req.await??;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(fixture.live.live_status(node), NodeLiveStatus::Offline);
        let rotated = issued["node_token"].as_str().ok_or("missing node token")?;
        fixture.connect(rotated).await?
    } else {
        next.ok_or("missing registration socket")?
    };
    let delivery = hello(&mut current).await?.session_epoch;
    assert_eq!(
        delivery,
        if change == Change::Rotate {
            epoch + 2
        } else {
            epoch + 1
        }
    );
    assert_eq!(fixture.live.live_status(node), NodeLiveStatus::Syncing);
    roster_with_cap(&mut current, delivery, vec![], 4, 1).await?;
    send(&mut current, delivery, job.terminal()).await?;
    job.acknowledged(&mut current, delivery).await?;
    complete(&mut current, delivery).await?;
    fixture.ready(node, delivery).await?;
    let final_state = fixture.state(job).await?;
    assert_eq!(final_state.state, "succeeded");
    assert_eq!(
        (final_state.revision, final_state.finished, final_state.late),
        (2, 1, 0)
    );
    if receipt_first {
        assert_eq!(final_state, at_commit);
    }
    Ok(())
}
