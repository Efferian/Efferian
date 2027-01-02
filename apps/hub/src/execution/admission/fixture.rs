//! Exercise the real HTTP and storage paths while retaining dispatched frames
//! for inspection and controlling the timing of receipts.

use std::sync::{
    Arc, Mutex, MutexGuard, PoisonError,
    atomic::{AtomicBool, Ordering},
};

use efferian_protocol::{AccountPutResponse, NodeId, RequestId, ToolPutResponse, ToolTestRequest};
use http::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::sync::oneshot;

use crate::{
    config::Config,
    node_bridge::{
        BridgeCloseReason, ExecuteFrame, NodeDispatcher, NodeLiveStatus, NodeSendError, ReadyNode,
    },
    test_support::{TestHub, TestResult},
};

pub(crate) struct Fixture {
    pub(crate) hub: TestHub,
    pub(crate) request: ToolTestRequest,
    pub(super) bridge: Arc<Bridge>,
}

impl Fixture {
    pub(crate) async fn start(hub_limit: usize, roster_limit: usize) -> TestResult<Self> {
        let mut config = Config::default();
        config.max_node_concurrent_executions = hub_limit;
        Self::start_with(config, roster_limit).await
    }

    pub(crate) async fn start_with(config: Config, roster_limit: usize) -> TestResult<Self> {
        let request_id = RequestId::new();
        let mut hub = TestHub::start("admission", config, request_id.timestamp_ms()).await?;
        let node_id = NodeId::new();
        let bridge = Arc::new(Bridge {
            node_id,
            ready: AtomicBool::new(true),
            roster_limit,
            frames: Mutex::default(),
            pause: Mutex::default(),
        });
        hub.state.bridge = bridge.clone();
        hub.router = crate::http::router(hub.state.clone(), 8080)?;
        hub.write(move |conn| {
            conn.execute(
                "INSERT INTO nodes(node_id, history_id, session_epoch, name, credential_hmac,
                     allowed_cwd_roots_json, max_concurrent_executions, created_at_ms, updated_at_ms)
                 SELECT ?1, history_id, 1, 'node', 'verifier', json_array('/work'), ?2, 0, 0 FROM hub_meta",
                rusqlite::params![node_id.to_string(), roster_limit],
            )?;
            Ok(())
        }).await?;

        let (status, account) = hub
            .request_admin(
                Method::PUT,
                "/v1/accounts/reader?visibility=shared",
                Some(json!({
                    "expected":{"kind":"absent"},
                    "target":{"kind":"managed"},
                    "secret":{"kind":"secret_kv","entries":{"token":"private-value"}}
                })),
            )
            .await?;
        assert_eq!(status, StatusCode::CREATED, "{account}");
        let account = serde_json::from_value::<AccountPutResponse>(account)?
            .account
            .pin();
        let arguments = json!({"sku":"A1"});
        let (status, tool) = hub.request_admin(
            Method::PUT, "/v1/tools/example",
            Some(json!({
                "candidate":{
                    "kind":"managed",
                    "definition":{
                        "description":"Inspect input",
                        "input_schema":{"type":"object","properties":{"sku":{"type":"string"}},"required":["sku"]},
                        "spec":{
                            "kind":"command","io":"json","program":"/bin/cat","cwd":"/work","args":[],
                            "env":{"TOKEN":{"kind":"secret","key":"token"}},
                            "account_id":account.account_id,
                            "target_selector":{"kind":"fixed","node_ids":[node_id]},
                            "runtime_ms":30000,"max_output_bytes":4096
                        }
                    },
                    "account":account,
                    "example":arguments
                },
                "expected":{"kind":"absent"},
                "proposed_version":1,"pins":{"kind":"managed","node_ids":[node_id],"account":account}
            })),
        ).await?;
        assert_eq!(status, StatusCode::CREATED, "{tool}");
        let tool: ToolPutResponse = serde_json::from_value(tool)?;
        let request = ToolTestRequest {
            hub_id: *hub.state.storage.hub_id(),
            history_id: *hub.state.storage.history_id(),
            caller_principal_id: hub.admin_id,
            request_id,
            tool_id: tool.tool_id,
            tool_version: tool.tool_version,
            definition_digest: tool.definition_digest,
            node_id,
            account: Some(account),
            arguments: serde_json::from_value(arguments)?,
            wait_ms: None,
        };
        Ok(Self {
            hub,
            request,
            bridge,
        })
    }

    pub(crate) async fn post(&self, request: &ToolTestRequest) -> TestResult<(StatusCode, Value)> {
        self.hub
            .request_admin(
                Method::POST,
                "/v1/tools/example/test",
                Some(serde_json::to_value(request)?),
            )
            .await
    }
}

pub(super) struct Bridge {
    node_id: NodeId,
    roster_limit: usize,
    pub(super) ready: AtomicBool,
    frames: Mutex<Vec<ExecuteFrame>>,
    pause: Mutex<Option<Pause>>,
}

struct Pause {
    notify: oneshot::Sender<()>,
    resume: oneshot::Receiver<()>,
    offline: bool,
}

impl Bridge {
    pub(super) fn frames(&self) -> MutexGuard<'_, Vec<ExecuteFrame>> {
        self.frames.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Delay exactly one readiness observation on the blocking reader.
    pub(super) fn pause_readiness(
        &self,
        offline: bool,
    ) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (notify, paused) = oneshot::channel();
        let (release, resume) = oneshot::channel();
        *self.pause.lock().unwrap_or_else(PoisonError::into_inner) = Some(Pause {
            notify,
            resume,
            offline,
        });
        (paused, release)
    }
}

impl NodeDispatcher for Bridge {
    fn live_status(&self, node: NodeId) -> NodeLiveStatus {
        if self.ready_node(node).is_some() {
            NodeLiveStatus::Ready
        } else {
            NodeLiveStatus::Offline
        }
    }

    fn online_nodes_count(&self) -> usize {
        usize::from(self.ready.load(Ordering::SeqCst))
    }

    fn ready_node(&self, node: NodeId) -> Option<ReadyNode> {
        let pause = self
            .pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(pause) = pause {
            let _ = pause.notify.send(());
            let _ = pause.resume.blocking_recv();
            if pause.offline {
                return None;
            }
        }
        (node == self.node_id && self.ready.load(Ordering::SeqCst)).then_some(ReadyNode {
            epoch: 1,
            max_concurrent_executions: self.roster_limit,
        })
    }

    fn try_send_execute(&self, frame: ExecuteFrame) -> Result<(), NodeSendError> {
        self.frames().push(frame);
        Ok(())
    }

    fn close_session(&self, _: NodeId, _: u64, _: BridgeCloseReason) {
        self.ready.store(false, Ordering::SeqCst);
    }
}
