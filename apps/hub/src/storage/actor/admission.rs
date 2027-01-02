//! The mailbox mutex orders local freeze against insertion into the work FIFO.
//! Neither SQL nor waiting for the writer runs under that mutex.

use std::{convert::Infallible, time::Duration};

use efferian_protocol::local::LocalId;
use tokio::sync::oneshot;

use super::{
    CommandKind, Mailbox, MailboxState, StorageError, StorageHandle, WriteError, WriteTx,
    WriteTxError,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct AdmissionGeneration(u64);

/// Only an invocation that entered the FIFO can borrow a permit. The writer
/// consumes it on the first new insertion, never on a lookup or a replay.
pub(crate) struct InsertPermit(bool);

impl InsertPermit {
    pub(in crate::storage) fn consume(&mut self) -> bool {
        std::mem::take(&mut self.0)
    }
}

#[derive(Default)]
pub(super) struct Admission {
    generation: u64,
    failures: u64,
    frozen: Option<Frozen>,
}

struct Frozen {
    attempt: LocalId,
    failures: u64,
    verified: bool,
}

impl Admission {
    pub(super) fn generation(&self) -> Option<AdmissionGeneration> {
        self.frozen
            .is_none()
            .then_some(AdmissionGeneration(self.generation))
    }

    pub(super) fn record_failure(&mut self) -> u64 {
        self.failures = self.failures.saturating_add(1);
        self.failures
    }

    fn owned(&mut self, attempt: LocalId) -> Result<&mut Frozen, StorageError> {
        self.frozen
            .as_mut()
            .filter(|f| f.attempt == attempt)
            .ok_or(StorageError::QuiescenceUnknown)
    }
}

impl MailboxState {
    pub(super) fn ensure_running(&self) -> Result<(), StorageError> {
        if self.shutting_down {
            return Err(StorageError::ShuttingDown);
        }
        if self.stopped {
            return Err(StorageError::ActorStopped);
        }
        Ok(())
    }

    fn check_frozen(&mut self, attempt: LocalId) -> Result<&mut Frozen, StorageError> {
        self.ensure_running()?;
        let failures = self.admission.failures;
        let frozen = self.admission.owned(attempt)?;
        if frozen.failures != failures || failures == u64::MAX {
            return Err(StorageError::QuiescenceUnknown);
        }
        Ok(frozen)
    }
}

pub(super) struct Barrier {
    attempt: LocalId,
    confirmed: oneshot::Sender<()>,
}

impl Barrier {
    pub(super) fn confirm(self, mailbox: &Mailbox) {
        if mailbox.state().check_frozen(self.attempt).is_ok() {
            let _ = self.confirmed.send(());
        }
    }
}

impl StorageHandle {
    pub(crate) fn admission_generation(&self) -> Option<AdmissionGeneration> {
        let state = self.mailbox.state();
        state.ensure_running().ok()?;
        state.admission.generation()
    }

    pub(crate) fn admission_open(&self) -> bool {
        self.admission_generation().is_some()
    }

    pub(crate) fn is_frozen(&self, attempt: LocalId) -> bool {
        let mut state = self.mailbox.state();
        state.ensure_running().is_ok() && state.admission.owned(attempt).is_ok()
    }

    /// A failed batch invalidates this attempt even after the writer recovers.
    /// A new barrier in flight clears verified but does not invalidate the attempt.
    pub(crate) fn can_verify_freeze(&self, attempt: LocalId) -> bool {
        self.mailbox.state().check_frozen(attempt).is_ok()
    }

    /// Resolves once the frozen attempt can no longer be verified because a
    /// writer failure occurred or the freeze/actor ended.
    pub(crate) async fn freeze_invalidated(&self, attempt: LocalId) {
        let mut rx = self.mailbox.subscribe_failures();
        loop {
            if !self.can_verify_freeze(attempt) {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    /// Recheck a prior successful `verify_quiescent` at the local decision.
    /// This does not replace the barrier or its fresh database snapshot.
    pub(crate) fn verified_freeze(&self, attempt: LocalId) -> bool {
        self.mailbox
            .state()
            .check_frozen(attempt)
            .is_ok_and(|f| f.verified)
    }

    pub(crate) async fn execute_invocation<T, E, F>(
        &self,
        generation: AdmissionGeneration,
        payload_bytes: usize,
        op: F,
    ) -> Result<T, WriteError<E>>
    where
        T: Send + 'static,
        E: Send + 'static,
        F: FnOnce(&mut WriteTx<'_>, &mut InsertPermit) -> Result<T, WriteTxError<E>>
            + Send
            + 'static,
    {
        let bytes = payload_bytes.saturating_add(size_of::<F>());
        self.execute(CommandKind::Invocation(bytes, generation), move |tx| {
            op(tx, &mut InsertPermit(true))
        })
        .await
    }

    pub(crate) async fn execute_exchange<T, E, F>(
        &self,
        bytes: usize,
        op: F,
    ) -> Result<T, WriteError<E>>
    where
        T: Send + 'static,
        E: Send + 'static,
        F: FnOnce(&mut WriteTx<'_>) -> Result<T, WriteTxError<E>> + Send + 'static,
    {
        self.execute(CommandKind::Exchange(bytes), op).await
    }

    pub(crate) fn freeze_admission(&self, attempt: LocalId) -> Result<(), StorageError> {
        let mut state = self.mailbox.state();
        state.ensure_running()?;
        let admission = &mut state.admission;
        if admission.frozen.is_some()
            || admission.failures == u64::MAX
            || admission.generation == u64::MAX
        {
            return Err(StorageError::QuiescenceUnknown);
        }
        admission.frozen = Some(Frozen {
            attempt,
            failures: admission.failures,
            verified: false,
        });
        Ok(())
    }

    pub(crate) fn refreeze_admission(
        &self,
        old: LocalId,
        new: LocalId,
    ) -> Result<(), StorageError> {
        let mut state = self.mailbox.state();
        state.ensure_running()?;
        let frozen = state.admission.owned(old)?;
        frozen.attempt = new;
        frozen.verified = false;
        Ok(())
    }

    pub(crate) fn resume_admission(&self, attempt: LocalId) -> Result<(), StorageError> {
        let mut state = self.mailbox.state();
        state.ensure_running()?;
        let admission = &mut state.admission;
        admission.owned(attempt)?;
        admission.generation = admission
            .generation
            .checked_add(1)
            .ok_or(StorageError::QuiescenceUnknown)?;
        admission.frozen = None;
        Ok(())
    }

    /// Only a queue-capacity refusal is safe to retry. The caller bounds this
    /// whole operation, including the control read, by its freeze deadline.
    pub(crate) async fn verify_quiescent(&self, attempt: LocalId) -> Result<bool, StorageError> {
        loop {
            self.mailbox.state().check_frozen(attempt)?.verified = false;
            let (confirmed, proof) = oneshot::channel();
            let command = self.execute_work(0, move |tx| {
                tx.effects.barriers.push(Barrier { attempt, confirmed });
                Ok::<_, WriteTxError<Infallible>>(())
            });
            match command.await {
                Ok(()) => {
                    // This signal is distinct from the ordinary command reply.
                    proof.await.map_err(|_| StorageError::QuiescenceUnknown)?;
                    break;
                }
                Err(WriteError::Storage(StorageError::Overloaded)) => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(_) => return Err(StorageError::QuiescenceUnknown),
            }
        }
        let idle = self
            .read_control_snapshot(|conn| {
                conn.query_row(
                    "SELECT NOT EXISTS(
                        SELECT 1 FROM executions INDEXED BY idx_executions_active_deadline
                        WHERE state IN ('accepted', 'running')
                     )",
                    [],
                    |row| row.get::<_, bool>(0),
                )
                .map_err(StorageError::from)
            })
            .await?;
        self.mailbox.state().check_frozen(attempt)?.verified = idle;
        Ok(idle)
    }
}
