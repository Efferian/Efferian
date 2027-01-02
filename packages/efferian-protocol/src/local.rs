//! Private installation records and local control messages. These are never
//! served by the public Hub router or sent over the Node bridge.

pub use crate::LocalId;
use crate::{HistoryId, HubId, NodeId};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const CONTROL_LIMIT: usize = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Installation {
    pub version: u32,
    pub installation_id: LocalId,
    pub root: PathBuf,
    pub endpoint: String,
    pub hub: Option<HubPins>,
    pub hub_launch_id: LocalId,
    pub node: Option<LocalNode>,
    pub phase: Phase,
    pub last_failure: Option<Reason>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubPins {
    pub hub_id: HubId,
    pub history_id: HistoryId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalNode {
    pub launch_id: LocalId,
    pub work_root: PathBuf,
    pub registration: Registration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state", deny_unknown_fields)]
pub enum Registration {
    Enrolling,
    Exchanging,
    Enrolled { node_id: NodeId },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state", deny_unknown_fields)]
pub enum Phase {
    Initializing,
    Open,
    Checking {
        attempt_id: LocalId,
    },
    Frozen {
        attempt_id: LocalId,
        expires_ns: u64,
        session: Option<SessionProof>,
    },
    StoppingNode {
        attempt_id: LocalId,
    },
    NodeStopped {
        attempt_id: LocalId,
    },
    StoppingHub {
        attempt_id: LocalId,
    },
    Stopped {
        attempt_id: LocalId,
    },
    Reopening {
        attempt_id: LocalId,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionProof {
    pub epoch: u64,
    pub enqueued: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Service {
    Hub,
    Node,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub version: u32,
    pub installation_id: LocalId,
    pub service: Service,
    pub launch_id: LocalId,
    pub hub: HubPins,
    pub node_id: Option<NodeId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlRequest {
    pub identity: Identity,
    pub command: Control,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileInode {
    pub dev: u64,
    pub ino: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodePins {
    pub lock: FileInode,
    pub socket: FileInode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "operation", deny_unknown_fields)]
pub enum Control {
    Inspect,
    Freeze {
        expected: Phase,
    },
    AbortCheck {
        expected: Phase,
        reason: Reason,
    },
    BeginReopen {
        expected: Phase,
        new_attempt: LocalId,
        new_launch: LocalId,
    },
    CompleteReopen {
        node_launch: Option<LocalId>,
        node_pins: Option<NodePins>,
        expected: Phase,
        epoch: Option<u64>,
    },
    Finish {
        expected: Phase,
    },
    StopIfIdle {
        expected: Phase,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlReply {
    pub identity: Identity,
    pub endpoint: String,
    pub phase: Phase,
    pub admission: Admission,
    /// The Hub lost the writer proof after the Node committed to stopping.
    pub reopen_required: bool,
    pub ready: bool,
    pub epoch: Option<u64>,
    pub error: Option<Reason>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Admission {
    Open,
    Closed,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Reason {
    Busy,
    DispatchPending,
    ReceiptsPending,
    NodeUnavailable,
    IdentityConflict,
    VerificationFailed,
    Interrupted,
    EnrollmentUncertain,
    AddressInUse,
    IncompleteInit,
    Timeout,
    Unavailable,
    InvalidRoot,
    SocketPathTooLong,
    PreparationFailed,
    InitRequired,
    AlreadyInitialized,
    CheckpointIncomplete,
    OwnerUnavailable,
}

#[derive(Debug, thiserror::Error)]
#[error("invalid local service record")]
pub struct InvalidState;

// The control plane has one small, exact format. Reject positional structs,
// implicit nulls and ignored fields in tagged unit variants as well as duplicate
// keys. Compare JSON values independently of key order and whitespace.
fn decode<T: serde::de::DeserializeOwned + Serialize>(
    bytes: &[u8],
    limit: usize,
) -> Result<T, InvalidState> {
    if bytes.len() > limit {
        return Err(InvalidState);
    }
    let input = crate::strict_json::parse_strict_json_preserving_float_zero(bytes)
        .map_err(|_| InvalidState)?;
    let parsed = T::deserialize(&input).map_err(|_| InvalidState)?;
    if serde_json::to_value(&parsed).map_err(|_| InvalidState)? != input {
        return Err(InvalidState);
    }
    Ok(parsed)
}

impl ControlRequest {
    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidState> {
        decode(bytes, CONTROL_LIMIT)
    }
}

impl ControlReply {
    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidState> {
        decode(bytes, CONTROL_LIMIT)
    }
}

impl Control {
    pub fn path(self) -> Option<&'static str> {
        match self {
            Self::Inspect => Some("/_local/inspect"),
            Self::Freeze { .. } => Some("/_local/freeze"),
            Self::AbortCheck { .. } | Self::BeginReopen { .. } | Self::CompleteReopen { .. } => {
                Some("/_local/resume")
            }
            Self::Finish { .. } => Some("/_local/finish"),
            Self::StopIfIdle { .. } => None,
        }
    }
}

impl Phase {
    pub fn attempt(self) -> Option<LocalId> {
        match self {
            Self::Initializing | Self::Open => None,
            Self::Checking { attempt_id }
            | Self::Frozen { attempt_id, .. }
            | Self::StoppingNode { attempt_id }
            | Self::NodeStopped { attempt_id }
            | Self::StoppingHub { attempt_id }
            | Self::Stopped { attempt_id }
            | Self::Reopening { attempt_id } => Some(attempt_id),
        }
    }
}

impl Installation {
    pub fn decode(bytes: &[u8], root: &Path) -> Result<Self, InvalidState> {
        let state: Self = decode(bytes, 64 * 1024)?;
        if state.root.as_os_str() != root.as_os_str() {
            return Err(InvalidState);
        }
        state.validate()?;
        Ok(state)
    }

    pub fn encode(&self) -> Result<Vec<u8>, InvalidState> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| InvalidState)?;
        if bytes.len() > 64 * 1024 {
            return Err(InvalidState);
        }
        Ok(bytes)
    }

    pub fn node_id(&self) -> Option<NodeId> {
        match self.node.as_ref()?.registration {
            Registration::Enrolled { node_id } => Some(node_id),
            _ => None,
        }
    }

    pub fn identity(&self, service: Service) -> Result<Identity, InvalidState> {
        let launch_id = match service {
            Service::Hub => self.hub_launch_id,
            Service::Node if self.node_id().is_some() => {
                self.node.as_ref().ok_or(InvalidState)?.launch_id
            }
            _ => return Err(InvalidState),
        };
        Ok(Identity {
            version: self.version,
            installation_id: self.installation_id,
            service,
            launch_id,
            hub: self.hub.ok_or(InvalidState)?,
            node_id: self.node_id(),
        })
    }

    pub fn port(&self) -> Result<u16, InvalidState> {
        let port = self
            .endpoint
            .strip_prefix("http://127.0.0.1:")
            .ok_or(InvalidState)?;
        let value = port.parse::<u16>().map_err(|_| InvalidState)?;
        if value == 0 || value.to_string() != port {
            return Err(InvalidState);
        }
        Ok(value)
    }

    fn validate(&self) -> Result<(), InvalidState> {
        self.port()?;
        if self.version != crate::API_CONTRACT_VERSION
            || !self.root.is_absolute()
            || !is_canonical_path(&self.root)
            || self.root.file_name() != Some("local".as_ref())
            || self.hub.is_none() != (self.phase == Phase::Initializing)
            || self.hub_launch_id == self.installation_id
        {
            return Err(InvalidState);
        }
        if let Some(node) = &self.node {
            if self.hub.is_none()
                || (self.node_id().is_none() && self.phase != Phase::Open)
                || node.launch_id == self.hub_launch_id
                || node.launch_id == self.installation_id
            {
                return Err(InvalidState);
            }
            validate_work_root(&node.work_root, self.root.parent().ok_or(InvalidState)?)?;
        }
        match self.phase {
            Phase::StoppingNode { .. } | Phase::NodeStopped { .. } if self.node_id().is_none() => {
                Err(InvalidState)
            }
            Phase::Frozen {
                session,
                expires_ns,
                ..
            } if session.is_some() != self.node_id().is_some()
                || expires_ns == 0
                || session.is_some_and(|s| s.epoch == 0) =>
            {
                Err(InvalidState)
            }
            _ => Ok(()),
        }
    }
}

fn is_canonical_path(path: &Path) -> bool {
    !path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
        && PathBuf::from_iter(path.components()).as_os_str() == path.as_os_str()
}

/// Validate the same single-root advertisement before any bootstrap effects.
/// Callers still check the actual directory and its aliases on the filesystem.
pub fn validate_work_root(root: &Path, config: &Path) -> Result<(), InvalidState> {
    if !root.is_absolute()
        || !is_canonical_path(root)
        || !config.is_absolute()
        || !is_canonical_path(config)
        || root.starts_with(config)
        || config.starts_with(root)
    {
        return Err(InvalidState);
    }
    crate::RosterSyncPayload {
        platform_os: if cfg!(target_os = "macos") {
            crate::PlatformOs::Macos
        } else {
            crate::PlatformOs::Linux
        },
        platform_arch: std::env::consts::ARCH.to_owned(),
        allowed_cwd_roots: vec![root.to_str().ok_or(InvalidState)?.to_owned()],
        max_concurrent_executions: 4,
        active_execution_ids: Vec::new(),
        pending_receipt_count: 0,
    }
    .validate_wire()
    .map_err(|_| InvalidState)
}
