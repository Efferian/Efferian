use std::collections::{HashMap, VecDeque};

use efferian_protocol::{ExecuteResPayload, ExecutionId, RequestKey};

use crate::executor::Completed;

const MAX_OUTPUT_BYTES: usize = 30 * 1024 * 1024;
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
        BridgeEnvelope, BridgeMessage, BridgeReceiver, HistoryId, OutputLossReason,
        decode_bridge_frame, encode_bridge_frame, error_codes,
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
        let result = pending.get(oldest).unwrap().result.payload();
        assert_eq!(result.loss_reason, Some(OutputLossReason::RamCap));
        assert_eq!(
            result.error_code.as_deref(),
            Some(error_codes::NODE_HTTP_REQUEST_FAILED)
        );
        assert_eq!(result.exit_code, Some(42));
        assert_eq!(result.http_status, Some(503));
        assert!(result.truncated && result.stdout_b64.is_none() && result.stderr_b64.is_none());
        assert!(result.decode_and_validate_output(1024 * 1024).is_ok());
        let frame = BridgeEnvelope {
            epoch: 1,
            message: BridgeMessage::ExecuteRes(result),
        };
        let encoded = encode_bridge_frame(&frame).unwrap();
        assert_eq!(
            decode_bridge_frame(&encoded, BridgeReceiver::Hub).unwrap(),
            frame
        );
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
