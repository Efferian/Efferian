use std::collections::{HashMap, VecDeque};

use efferian_protocol::ExecutionId;

use crate::executor::Completed;

const MAX_OUTPUT_BYTES: usize = 30 * 1024 * 1024;
const VOLATILE_LIMIT: usize = 64;

#[derive(Default)]
pub(super) struct PendingAckMap {
    entries: HashMap<ExecutionId, Receipt>,
    order: VecDeque<ExecutionId>,
    raw_output_bytes: usize,
    durable: usize,
}

pub(super) struct Receipt {
    pub result: Completed,
    pub durable: bool,
    expires_at_ms: i64,
}

impl PendingAckMap {
    pub fn insert(&mut self, result: Completed, durable: bool, expires_at_ms: i64) -> bool {
        let id = result.metadata.execution_id;
        if self.entries.contains_key(&id)
            || (!durable && self.entries.len() - self.durable >= VOLATILE_LIMIT)
        {
            return false;
        }
        self.raw_output_bytes += result.output_size();
        self.durable += usize::from(durable);
        self.entries.insert(
            id,
            Receipt {
                result,
                durable,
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

    pub fn remove(&mut self, id: ExecutionId) {
        if let Some(receipt) = self.entries.remove(&id) {
            self.raw_output_bytes -= receipt.result.output_size();
            self.durable -= usize::from(receipt.durable);
            self.order.retain(|&stored| stored != id);
        }
    }

    pub fn ids(&self) -> impl Iterator<Item = ExecutionId> + '_ {
        self.order.iter().copied()
    }

    pub fn expired(&self, now: i64) -> Vec<(ExecutionId, bool)> {
        self.entries
            .iter()
            .filter_map(|(&id, receipt)| {
                (receipt.expires_at_ms <= now).then_some((id, receipt.durable))
            })
            .collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn durable_len(&self) -> usize {
        self.durable
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "check an inserted fixture")]
    use super::*;
    use efferian_protocol::{OutputDiscardedReason, error_codes};

    #[test]
    fn output_eviction_keeps_outcomes_and_skips_empty_receipts() {
        let mut pending = PendingAckMap::default();
        let empty = ExecutionId::new();
        let oldest = ExecutionId::new();
        assert!(pending.insert(Completed::with_fixture_stdout(empty, 0), true, i64::MAX));
        assert!(pending.insert(
            Completed::with_fixture_stdout(oldest, 1024 * 1024),
            true,
            i64::MAX
        ));
        for _ in 0..30 {
            assert!(pending.insert(
                Completed::with_fixture_stdout(ExecutionId::new(), 1024 * 1024),
                true,
                i64::MAX
            ));
        }
        assert_eq!(pending.raw_output_bytes, MAX_OUTPUT_BYTES);
        assert_eq!(pending.durable_len(), 32);
        assert!(!pending.get(empty).unwrap().result.metadata.truncated);
        let result = pending.get(oldest).unwrap().result.payload();
        assert_eq!(
            result.output_discarded_reason,
            Some(OutputDiscardedReason::RamCap)
        );
        assert_eq!(
            result.error_code.as_deref(),
            Some(error_codes::NODE_HTTP_REQUEST_FAILED)
        );
        assert_eq!(result.exit_code, Some(42));
        assert_eq!(result.http_status, Some(503));
        assert!(result.truncated && result.stdout_b64.is_none() && result.stderr_b64.is_none());
        assert!(result.decode_and_validate_output(1024 * 1024).is_ok());
    }

    #[test]
    fn volatile_rejections_have_separate_credit() {
        let mut pending = PendingAckMap::default();
        let first = ExecutionId::new();
        assert!(pending.insert(Completed::with_fixture_stdout(first, 0), false, i64::MAX));
        for _ in 1..VOLATILE_LIMIT {
            assert!(pending.insert(
                Completed::with_fixture_stdout(ExecutionId::new(), 0),
                false,
                i64::MAX
            ));
        }
        assert!(!pending.insert(
            Completed::with_fixture_stdout(ExecutionId::new(), 0),
            false,
            i64::MAX
        ));
        assert!(pending.insert(
            Completed::with_fixture_stdout(ExecutionId::new(), 0),
            true,
            i64::MAX
        ));
        pending.remove(first);
        assert!(pending.insert(
            Completed::with_fixture_stdout(ExecutionId::new(), 0),
            false,
            i64::MAX
        ));
        assert_eq!(pending.durable_len(), 1);
        assert_eq!(pending.len(), VOLATILE_LIMIT + 1);
    }
}
