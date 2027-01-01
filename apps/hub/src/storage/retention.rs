//! One live-server consumer of coalesced maintenance ticks. The writer never
//! waits for a read snapshot and only sees bounded lists of exact keys.

use std::{convert::Infallible, sync::atomic::Ordering};

use efferian_protocol::HubMode;

use super::{StorageError, StorageHandle, WriteError, WriteTx};

mod archives;
mod revisions;
pub(super) use revisions::RevisionPass;

#[cfg(test)]
mod tests;

type SweepResult<T> = Result<T, WriteError<Infallible>>;

impl StorageHandle {
    pub(crate) async fn run_catalog_gc(&self) {
        let mut wake = self.catalog_wake.clone();
        while wake.changed().await.is_ok() {
            let now = *wake.borrow_and_update();
            if self.collect_catalog(now).await.is_err() {
                self.gc_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub(crate) async fn collect_catalog(&self, cutoff: i64) -> SweepResult<()> {
        if self.hub_mode() != HubMode::Live {
            return Ok(());
        }
        let archives = self.collect_archives(cutoff).await;
        // A bad token filter must not stop reclamation of unrelated stages.
        // Every remaining edition still protects its revisions.
        archives.and(self.collect_revisions(cutoff).await)
    }

    async fn gc_work<T: Send + 'static>(
        &self,
        bytes: usize,
        work: impl FnOnce(&mut WriteTx<'_>) -> Result<T, StorageError> + Send + 'static,
    ) -> SweepResult<T> {
        self.execute_work(bytes, move |tx| Ok(work(tx)?)).await
    }
}
