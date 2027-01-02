use std::collections::{HashMap, VecDeque};

use efferian_protocol::{ExecuteResPayload, ExecutionId, RequestKey};

use crate::executor::Completed;

// Reserve the remaining two MiB for one serialized frame. Link holds that
// slot through the actual send, independently of the receipt ACK window.
const MAX_OUTPUT_BYTES: usize = 32 * 1024 * 1024 - efferian_protocol::MAX_BRIDGE_FRAME_BYTES;
const REJECTION_LIMIT: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Backing {
    // The local reservation is still running until the Hub accepts the outcome.
    Running,
    // An admitted execution whose pre-start failure is already persisted on disk.
    // Counts against reserved capacity (`pending_limit`), not `REJECTION_LIMIT`.
    Settled,
    // A pre-admission refusal or recovered terminal is already replayable on disk.
    Terminal,
    // Storage pressure or a failed write leaves only this in-memory receipt.
    Volatile,
}

impl Backing {
    pub(super) const fn is_reserved(self) -> bool {
        matches!(self, Self::Running | Self::Settled)
    }

    pub(super) const fn is_disk_terminal(self) -> bool {
        matches!(self, Self::Settled | Self::Terminal)
    }

    pub(super) const fn is_durable(self) -> bool {
        !matches!(self, Self::Volatile)
    }
}

#[derive(Default)]
pub(super) struct PendingAckMap {
    entries: HashMap<ExecutionId, Receipt>,
    order: VecDeque<ExecutionId>,
    raw_output_bytes: usize,
    reserved: usize,
    by_request: HashMap<RequestKey, ExecutionId>,
}

pub(super) struct Receipt {
    pub result: Completed,
    pub backing: Backing,
    expires_at_ms: i64,
}

impl Receipt {
    pub fn is_expired(&self, now: i64) -> bool {
        self.expires_at_ms <= now
    }
}

impl PendingAckMap {
    pub fn insert(&mut self, result: Completed, backing: Backing, expires_at_ms: i64) -> bool {
        let id = result.metadata.execution_id;
        if self.entries.contains_key(&id)
            || self.by_request.contains_key(&result.metadata.request_key)
            || (!backing.is_reserved() && self.entries.len() - self.reserved >= REJECTION_LIMIT)
        {
            return false;
        }
        self.raw_output_bytes += result.output_size();
        self.reserved += usize::from(backing.is_reserved());
        self.by_request.insert(result.metadata.request_key, id);
        self.entries.insert(
            id,
            Receipt {
                result,
                backing,
                expires_at_ms,
            },
        );
        self.order.push_back(id);
        if self.raw_output_bytes > MAX_OUTPUT_BYTES {
            for id in &self.order {
                if let Some(receipt) = self.entries.get_mut(id) {
                    let bytes = receipt.result.output_size();
                    if bytes > 0 {
                        receipt.result.discard_output();
                        self.raw_output_bytes -= bytes;
                    }
                    if self.raw_output_bytes <= MAX_OUTPUT_BYTES {
                        break;
                    }
                }
            }
        }
        true
    }

    pub fn get(&self, id: ExecutionId) -> Option<&Receipt> {
        self.entries.get(&id)
    }

    pub fn contains_request(&self, key: RequestKey) -> bool {
        self.by_request.contains_key(&key)
    }

    pub fn mark_settled(&mut self, id: ExecutionId) {
        if let Some(receipt) = self.entries.get_mut(&id)
            && receipt.backing == Backing::Running
        {
            // Both Running and Settled count toward `reserved`.
            receipt.backing = Backing::Settled;
        }
    }

    pub fn remove(&mut self, id: ExecutionId) {
        if let Some(receipt) = self.entries.remove(&id) {
            self.raw_output_bytes -= receipt.result.output_size();
            self.reserved -= usize::from(receipt.backing.is_reserved());
            self.by_request.remove(&receipt.result.metadata.request_key);
            self.order.retain(|&stored| stored != id);
        }
    }

    pub fn ids(&self) -> impl Iterator<Item = ExecutionId> + '_ {
        self.order.iter().copied()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    // Exclude cached disk terminals: the recovery scan is their only
    // source during synchronization, even when they are also in RAM.
    pub fn replay_ids(&self) -> VecDeque<ExecutionId> {
        self.ids()
            .filter(|id| !self.entries[id].backing.is_disk_terminal())
            .collect()
    }

    pub fn expired(&self, now: i64) -> Vec<(ExecutionId, bool)> {
        self.entries
            .iter()
            .filter_map(|(&id, receipt)| {
                receipt
                    .is_expired(now)
                    .then_some((id, receipt.backing.is_durable()))
            })
            .collect()
    }

    pub fn disk_terminal_ids(&self) -> impl Iterator<Item = ExecutionId> + '_ {
        self.entries
            .iter()
            .filter_map(|(&id, receipt)| receipt.backing.is_disk_terminal().then_some(id))
    }

    pub fn running_metadata(&self) -> impl Iterator<Item = (ExecutionId, &ExecuteResPayload)> + '_ {
        self.entries.iter().filter_map(|(&id, receipt)| {
            (receipt.backing == Backing::Running).then_some((id, &receipt.result.metadata))
        })
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn reserved_len(&self) -> usize {
        self.reserved
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "check an inserted fixture")]
    use super::*;
    use crate::executor::fixture_key;
    use efferian_protocol::{
        BodyTruncationReason, BridgeMessage, BridgeReceiver, HistoryId, OutputLossReason,
        TerminalExecutionState, decode_bridge_frame, error_codes,
    };

    fn fixture(id: ExecutionId, len: usize) -> Completed {
        Completed::with_fixture_stdout(id, fixture_key(HistoryId::new()), len)
    }

    #[test]
    fn output_eviction_keeps_outcomes_and_skips_empty_receipts() {
        let mut pending = PendingAckMap::default();
        let empty = ExecutionId::new();
        let oldest = ExecutionId::new();
        assert!(pending.insert(fixture(empty, 0), Backing::Running, i64::MAX));
        assert!(pending.insert(fixture(oldest, 1024 * 1024), Backing::Running, i64::MAX));
        for _ in 0..30 {
            assert!(pending.insert(
                fixture(ExecutionId::new(), 1024 * 1024),
                Backing::Running,
                i64::MAX
            ));
        }
        assert_eq!(pending.raw_output_bytes, MAX_OUTPUT_BYTES);
        assert_eq!(pending.reserved_len(), 32);
        assert!(!pending.get(empty).unwrap().result.metadata.truncated);
        let cached = &pending.get(oldest).unwrap().result;
        let result = &cached.metadata;
        assert_eq!(result.loss_reason, Some(OutputLossReason::RamCap));
        assert!(!result.stdout_truncated && !result.stderr_truncated);
        assert_eq!(result.state, TerminalExecutionState::TimedOut);
        assert_eq!(
            result.error_code.as_deref(),
            Some(error_codes::DEADLINE_EXCEEDED)
        );
        assert_eq!(result.exit_code, Some(42));
        assert!(result.http_status.is_none());
        assert!(result.truncated && result.stdout_b64.is_none() && result.stderr_b64.is_none());
        assert!(result.decode_and_validate_output(1024 * 1024).is_ok());
        let encoded = cached.encode_frame(1).unwrap();
        assert_eq!(
            decode_bridge_frame(&encoded, BridgeReceiver::Hub)
                .unwrap()
                .message,
            BridgeMessage::ExecuteRes(result.clone())
        );
        pending.remove(oldest);
        assert_eq!(pending.raw_output_bytes, MAX_OUTPUT_BYTES);
        let next = pending.ids().nth(1).unwrap();
        pending.remove(next);
        assert_eq!(pending.raw_output_bytes, MAX_OUTPUT_BYTES - 1024 * 1024);
    }

    #[test]
    fn discarding_a_partial_http_body_preserves_status_and_reason() {
        let mut completed = fixture(ExecutionId::new(), 16);
        let meta = &mut completed.metadata;
        meta.state = TerminalExecutionState::Succeeded;
        meta.error_code = None;
        meta.exit_code = None;
        meta.http_status = Some(200);
        meta.stdout_truncated = true;
        meta.truncated = true;
        meta.body_truncation_reason = Some(BodyTruncationReason::BodyReadFailed);
        let mut expected = meta.clone();
        expected.loss_reason = Some(OutputLossReason::RamCap);

        completed.discard_output();
        assert_eq!(completed.output_size(), 0);
        let bytes = completed.encode_frame(42).unwrap();
        let frame = decode_bridge_frame(&bytes, BridgeReceiver::Hub).unwrap();
        assert_eq!(frame.message, BridgeMessage::ExecuteRes(expected));
    }

    #[test]
    fn volatile_rejections_have_separate_credit() {
        let mut pending = PendingAckMap::default();
        let first = ExecutionId::new();
        assert!(pending.insert(fixture(first, 0), Backing::Volatile, i64::MAX));
        for _ in 1..REJECTION_LIMIT {
            assert!(pending.insert(fixture(ExecutionId::new(), 0), Backing::Volatile, i64::MAX));
        }
        assert!(!pending.insert(fixture(ExecutionId::new(), 0), Backing::Volatile, i64::MAX));
        assert!(pending.insert(fixture(ExecutionId::new(), 0), Backing::Running, i64::MAX));
        pending.remove(first);
        assert!(pending.insert(fixture(ExecutionId::new(), 0), Backing::Volatile, i64::MAX));
        assert_eq!(pending.reserved_len(), 1);
        assert_eq!(pending.len(), REJECTION_LIMIT + 1);
    }

    #[test]
    fn settled_admitted_entries_count_as_reserved_and_bypass_rejection_limit() {
        let mut pending = PendingAckMap::default();
        for _ in 0..REJECTION_LIMIT {
            assert!(pending.insert(fixture(ExecutionId::new(), 0), Backing::Volatile, i64::MAX));
        }
        // Admitted jobs that settle on disk must not consume REJECTION_LIMIT,
        // must still count toward reserved_len(), and must be excluded from replay_ids().
        let mut settled_ids = Vec::new();
        for _ in 0..(REJECTION_LIMIT + 10) {
            let id = ExecutionId::new();
            assert!(pending.insert(fixture(id, 0), Backing::Running, i64::MAX));
            pending.mark_settled(id);
            settled_ids.push(id);
        }
        assert_eq!(pending.reserved_len(), REJECTION_LIMIT + 10);
        assert_eq!(pending.replay_ids().len(), REJECTION_LIMIT);
        for id in settled_ids {
            assert!(!pending.replay_ids().contains(&id));
            pending.remove(id);
        }
        assert_eq!(pending.reserved_len(), 0);
    }
}
