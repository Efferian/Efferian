use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use efferian_protocol::{ExecutionId, ExecutionState, HistoryId, HubId, HubMode};
use rusqlite::{Connection, ErrorCode, Savepoint, Transaction, TransactionBehavior};
use tokio::sync::{broadcast, oneshot, watch};

use super::catalog::CatalogUsage;
use super::events::{RevocationSignal, RevocationWatch, StoredEvent};
use super::lifecycle::{
    LockedStateDir, OpenedDb, WalCheckpointOutcome, close_writer, database_path,
    truncate_checkpoint,
};
use super::maintenance::{Maintenance, StoragePressure};
use super::readers::ReadPool;
use super::retention::RevisionPass;
use super::{OpenMode, StorageConfig, StorageError, WriteError};

mod admission;
use admission::{Admission, Barrier};
pub(crate) use admission::{AdmissionGeneration, InsertPermit};

const PRIORITY_CAPACITY: usize = 128;
const WORK_CAPACITY: usize = 256;
const MAX_QUEUED_WORK_BYTES: usize = 128 * 1024 * 1024;
const MIN_SUBSCRIPTION_CAPACITY: usize = 512;
const MAX_COMMANDS: usize = 32;
const PRIORITY_BURST: usize = 16;
pub(crate) const MAX_WORK_BYTES: usize = 4 * 1024 * 1024;
const EVENTS_CAPACITY: usize = 1024;
const REVOCATIONS_CAPACITY: usize = 128;
const MAX_BARRIER_RETRIES: u8 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutionSnapshot {
    pub state: ExecutionState,
    pub finished_at_ms: Option<i64>,
}

type Waiters = HashMap<ExecutionId, watch::Sender<ExecutionSnapshot>>;
type SubscribeReply = oneshot::Sender<Option<watch::Receiver<ExecutionSnapshot>>>;

#[derive(Clone)]
pub struct StorageHandle {
    hub_id: HubId,
    history_id: HistoryId,
    hub_mode: HubMode,
    max_page_count: u32,
    lock_inode: (u64, u64),
    pub(super) active_waiters: Arc<AtomicUsize>,
    pub(super) gc_errors: Arc<AtomicU64>,
    pub(super) catalog_wake: watch::Receiver<i64>,
    mailbox: Arc<Mailbox>,
    readers: Arc<ReadPool>,
    events: broadcast::WeakSender<Arc<StoredEvent>>,
    revocations: broadcast::WeakSender<Arc<RevocationSignal>>,
}

pub struct StorageRuntime {
    mailbox: Arc<Mailbox>,
    readers: Arc<ReadPool>,
    stopped: watch::Receiver<bool>,
    done: Option<oneshot::Receiver<(ShutdownReport, LockedStateDir)>>,
    thread: Option<JoinHandle<()>>,
}

#[derive(Debug)]
pub enum ShutdownReport {
    Complete,
    WalCheckpointIncomplete {
        busy: i32,
        log: i32,
        checkpointed: i32,
    },
    Failed(StorageError),
}

impl StorageRuntime {
    /// Resolves when the writer stops accepting commands. Reader drain and
    /// SQLite close can still be in progress until `shutdown` joins the thread.
    pub async fn wait_stopped(&self) {
        let mut rx = self.stopped.clone();
        let _ = rx.wait_for(|&stopped| stopped).await;
    }

    pub async fn shutdown(self) -> ShutdownReport {
        self.shutdown_with(|_| Ok(())).await
    }

    /// Record the outcome after SQLite closes, while the sidecar still excludes
    /// any successor. Joining and recording survive cancellation of this future.
    pub(crate) async fn shutdown_with(
        mut self,
        before_unlock: impl FnOnce(&ShutdownReport) -> Result<(), StorageError> + Send + 'static,
    ) -> ShutdownReport {
        self.begin_shutdown();
        let (Some(done), Some(thread)) = (self.done.take(), self.thread.take()) else {
            return ShutdownReport::Failed(StorageError::ActorStopped);
        };
        tokio::spawn(async move {
            match done.await {
                Ok((report, lock)) => {
                    let _ = thread.join();
                    tokio::task::spawn_blocking(move || {
                        let _lock = lock;
                        match before_unlock(&report) {
                            Ok(()) => report,
                            Err(error) => ShutdownReport::Failed(error),
                        }
                    })
                    .await
                    .unwrap_or_else(|error| ShutdownReport::Failed(error.into()))
                }
                Err(_) => {
                    let _ = thread.join();
                    ShutdownReport::Failed(StorageError::ActorStopped)
                }
            }
        })
        .await
        .unwrap_or_else(|error| ShutdownReport::Failed(error.into()))
    }

    fn begin_shutdown(&self) {
        self.mailbox.shutdown();
        self.readers.begin_close();
    }
}

impl Drop for StorageRuntime {
    fn drop(&mut self) {
        // The writer finishes draining and releases `hub.lock` after closing
        // SQLite even when an owner drops the runtime or cancels shutdown.
        self.begin_shutdown();
    }
}

impl StorageHandle {
    pub(crate) fn lock_inode(&self) -> (u64, u64) {
        self.lock_inode
    }
    pub fn hub_id(&self) -> &HubId {
        &self.hub_id
    }

    pub fn history_id(&self) -> &HistoryId {
        &self.history_id
    }

    pub fn hub_mode(&self) -> HubMode {
        self.hub_mode
    }

    /// One sender per active execution, including restored rows with no HTTP observers.
    pub(crate) fn has_active_executions(&self) -> bool {
        self.active_waiters.load(Ordering::Acquire) != 0
    }

    #[cfg(test)]
    pub(crate) fn queued_work_count(&self) -> usize {
        self.mailbox.state().work.len()
    }

    #[cfg(test)]
    pub(crate) fn queued_priority_count(&self) -> usize {
        self.mailbox.state().priority.len()
    }

    pub(super) fn max_page_count(&self) -> u32 {
        self.max_page_count
    }

    pub fn gc_error_count(&self) -> u64 {
        self.gc_errors.load(Ordering::Relaxed)
    }

    pub fn subscribe_events(&self) -> Result<broadcast::Receiver<Arc<StoredEvent>>, StorageError> {
        self.events
            .upgrade()
            .map(|events| events.subscribe())
            .ok_or_else(|| self.mailbox.closed_error())
    }

    /// A lagged or closed revocation receiver must invalidate cached authorization.
    pub fn subscribe_revocations(&self) -> Result<RevocationWatch, StorageError> {
        self.revocations
            .upgrade()
            .map(|revocations| RevocationWatch::new(revocations.subscribe()))
            .ok_or_else(|| self.mailbox.closed_error())
    }

    pub async fn subscribe_waiter(
        &self,
        execution_id: ExecutionId,
    ) -> Result<Option<watch::Receiver<ExecutionSnapshot>>, StorageError> {
        let (send, recv) = oneshot::channel();
        self.mailbox.subscribe(execution_id, send)?;
        recv.await.map_err(|_| self.mailbox.closed_error())
    }

    pub async fn read_snapshot<T, E>(
        &self,
        read: impl FnOnce(&Connection) -> Result<T, E> + Send + 'static,
    ) -> Result<T, E>
    where
        T: Send + 'static,
        E: From<StorageError> + Send + 'static,
    {
        self.readers.snapshot(read).await
    }

    pub(crate) async fn read_auth_snapshot<T, E>(
        &self,
        read: impl FnOnce(&Connection) -> Result<T, E> + Send + 'static,
    ) -> Result<T, E>
    where
        T: Send + 'static,
        E: From<StorageError> + Send + 'static,
    {
        self.readers.auth_snapshot(read).await
    }

    pub(crate) async fn read_stream_snapshot<T, E>(
        &self,
        read: impl FnOnce(&Connection) -> Result<T, E> + Send + 'static,
    ) -> Result<T, E>
    where
        T: Send + 'static,
        E: From<StorageError> + Send + 'static,
    {
        self.readers.stream_snapshot(read).await
    }

    pub(crate) async fn read_control_snapshot<T, E>(
        &self,
        read: impl FnOnce(&Connection) -> Result<T, E> + Send + 'static,
    ) -> Result<T, E>
    where
        T: Send + 'static,
        E: From<StorageError> + Send + 'static,
    {
        self.readers.control_snapshot(read).await
    }

    pub(crate) async fn execute_work<T, E, F>(
        &self,
        bytes: usize,
        op: F,
    ) -> Result<T, WriteError<E>>
    where
        T: Send + 'static,
        E: Send + 'static,
        F: FnOnce(&mut WriteTx<'_>) -> Result<T, WriteTxError<E>> + Send + 'static,
    {
        self.execute(CommandKind::Work(bytes), op).await
    }

    pub(crate) async fn execute_priority<T, E, F>(
        &self,
        _kind: PriorityKind,
        op: F,
    ) -> Result<T, WriteError<E>>
    where
        T: Send + 'static,
        E: Send + 'static,
        F: FnOnce(&mut WriteTx<'_>) -> Result<T, WriteTxError<E>> + Send + 'static,
    {
        self.execute(CommandKind::Priority, op).await
    }

    pub(crate) async fn work_barrier(&self) -> Result<(), WriteError<std::convert::Infallible>> {
        let mut commit_retries = 0;
        loop {
            match self.execute_work(0, |_| Ok(())).await {
                Err(WriteError::Storage(StorageError::Overloaded)) => {}
                Err(WriteError::PreCommitAborted | WriteError::CommitOutcomeUnknown)
                    if commit_retries < MAX_BARRIER_RETRIES =>
                {
                    commit_retries += 1;
                }
                result => return result,
            }
            // A neighboring command can roll back the barrier's entire batch.
            // Re-enqueuing an empty barrier remains safe after an unknown commit.
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn execute<T, E, F>(&self, kind: CommandKind, op: F) -> Result<T, WriteError<E>>
    where
        T: Send + 'static,
        E: Send + 'static,
        F: FnOnce(&mut WriteTx<'_>) -> Result<T, WriteTxError<E>> + Send + 'static,
    {
        let (reply, response) = oneshot::channel();
        let command = Box::new(Operation {
            op: Some(op),
            reply,
            result: None,
        });
        self.mailbox.enqueue(kind, command)?;
        response.await.map_err(|_| self.mailbox.closed_error())?
    }
}

impl OpenedDb {
    /// Run startup on a blocking worker when calling from an async application.
    pub fn start_runtime(self) -> Result<(StorageHandle, StorageRuntime), StorageError> {
        if self.mode != OpenMode::Serve {
            return Err(StorageError::InvalidConfig("runtime requires serve mode"));
        }

        let readers = ReadPool::open(database_path(&self.lock))?;
        let (failures, _) = watch::channel(0u64);
        let mailbox = Arc::new(Mailbox {
            subscription_capacity: MIN_SUBSCRIPTION_CAPACITY
                .max(self.config.max_concurrent_waiters),
            state: Mutex::default(),
            wake: Condvar::new(),
            failures,
        });
        let (events, _) = broadcast::channel(EVENTS_CAPACITY);
        let (revocations, _) = broadcast::channel(REVOCATIONS_CAPACITY);
        let (stopped_tx, stopped_rx) = watch::channel(false);
        let waiters = restore_waiters(&self.conn, self.history_id)?;
        let active_waiters = Arc::new(AtomicUsize::new(waiters.len()));
        let gc_errors = Arc::new(AtomicU64::new(0));
        let maintenance = Maintenance::new(&self, active_waiters.clone(), gc_errors.clone())?;
        let lock_inode = self.lock.lock_inode()?;
        let handle = StorageHandle {
            hub_id: self.hub_id,
            history_id: self.history_id,
            hub_mode: self.hub_mode,
            max_page_count: self.config.max_page_count,
            lock_inode,
            active_waiters: Arc::clone(&active_waiters),
            gc_errors,
            catalog_wake: maintenance.catalog_wake.subscribe(),
            mailbox: Arc::clone(&mailbox),
            readers: Arc::clone(&readers),
            events: events.downgrade(),
            revocations: revocations.downgrade(),
        };
        let mut actor = DbActor {
            revisions: RevisionPass::default(),
            waiters,
            active_waiters,
            maintenance,
            events,
            revocations,
        };
        let writer_mailbox = Arc::clone(&mailbox);
        let writer_readers = Arc::clone(&readers);
        let (done_tx, done_rx) = oneshot::channel();
        let thread = thread::Builder::new()
            .name("hub-sqlite".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    actor.run(&self, &writer_mailbox)
                }))
                .unwrap_or(Err(StorageError::ActorStopped));
                let failed = result.is_err();
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    writer_mailbox.stop(failed);
                }));
                // End live streams promptly if the writer can no longer publish.
                drop(actor);
                writer_readers.stop(failed);
                stopped_tx.send_replace(true);
                writer_readers.wait_drained();
                let (report, lock) = finish_writer(self, result);
                let _ = done_tx.send((report, lock));
            })?;
        Ok((
            handle,
            StorageRuntime {
                mailbox,
                readers,
                stopped: stopped_rx,
                done: Some(done_rx),
                thread: Some(thread),
            },
        ))
    }
}

fn finish_writer(
    db: OpenedDb,
    result: Result<(), StorageError>,
) -> (ShutdownReport, LockedStateDir) {
    let checkpoint =
        result.and_then(|()| truncate_checkpoint(&db.conn, db.config.shutdown_checkpoint_timeout));
    let OpenedDb { conn, lock, .. } = db;
    let close = close_writer(conn);
    let report = match checkpoint.and_then(|outcome| close.map(|()| outcome)) {
        Ok(WalCheckpointOutcome::Truncated) => ShutdownReport::Complete,
        Ok(WalCheckpointOutcome::Incomplete {
            busy,
            log,
            checkpointed,
        }) => ShutdownReport::WalCheckpointIncomplete {
            busy,
            log,
            checkpointed,
        },
        Ok(WalCheckpointOutcome::Failed(error)) | Err(error) => ShutdownReport::Failed(error),
    };
    (report, lock)
}

struct DbActor {
    revisions: RevisionPass,
    waiters: Waiters,
    active_waiters: Arc<AtomicUsize>,
    maintenance: Maintenance,
    events: broadcast::Sender<Arc<StoredEvent>>,
    revocations: broadcast::Sender<Arc<RevocationSignal>>,
}

impl DbActor {
    fn run(&mut self, db: &OpenedDb, mailbox: &Mailbox) -> Result<(), StorageError> {
        let mut timeout = Duration::ZERO;
        loop {
            let Some(turn) = mailbox.next(timeout, self.maintenance.defer_work()) else {
                return Ok(());
            };
            for (execution_id, reply) in turn.subscriptions {
                let result = self
                    .waiters
                    .get(&execution_id)
                    .map(watch::Sender::subscribe);
                let _ = reply.send(result);
            }
            let wrote_wal = if turn.commands.is_empty() {
                false
            } else {
                self.execute_batch(db, mailbox, turn.commands, turn.bytes)?
            };
            if !mailbox.is_shutting_down() {
                let now = db.clock.monotonic_now()?;
                if !mailbox.is_shutting_down() {
                    self.maintenance.tick(db, now, wrote_wal)?;
                    timeout = self.maintenance.wait_for(db, now);
                }
            }
        }
    }

    fn execute_batch(
        &mut self,
        db: &OpenedDb,
        mailbox: &Mailbox,
        mut commands: Vec<Box<dyn Command>>,
        bytes: usize,
    ) -> Result<bool, StorageError> {
        let mut effects = Effects::default();
        let mut probe = PressureProbe {
            cached: self.maintenance.level(),
            changed: false,
            catalog: self.maintenance.catalog,
            revisions: self.revisions.clone(),
            catalog_pressure: false,
            hard_pressure_projected: false,
        };
        let (outcome, mut wrote_wal, fatal_commit) =
            run_transaction(db, &mut commands, &mut effects, &self.waiters, &mut probe);
        let barriers = std::mem::take(&mut effects.barriers);
        let mut appended = effects.events.len();
        let wrote_result_blob = effects.wrote_result_blob;
        let reclaimed = effects.reclaimed;
        let committed = matches!(outcome, BatchOutcome::Committed);
        if committed {
            self.maintenance.catalog = probe.catalog;
            self.revisions = probe.revisions.clone();
            if reclaimed {
                self.maintenance.catalog_reclaimed();
            }
        }
        let result = match (outcome, fatal_commit) {
            (BatchOutcome::Committed, _) => {
                // Session registration and revocation hooks must have taken effect
                // before testing the final destination of any accepted request.
                let dispatches = std::mem::take(&mut effects.dispatches);
                let published = self.publish(effects);
                let sent = self.dispatch(db, dispatches, &mut probe).map(|extra| {
                    appended += extra;
                    if extra > 0 {
                        wrote_wal = true;
                    }
                });
                published.and(sent)
            }
            (_, Some(error)) => Err(error),
            _ if db.conn.is_autocommit() => Ok(()),
            _ => db
                .conn
                .execute_batch("ROLLBACK")
                .map_err(StorageError::from),
        };
        // A normal reply proves the transaction outcome only. Record a failure
        // before any such reply can trigger a competing verification.
        if !committed || result.is_err() || !db.conn.is_autocommit() {
            mailbox.record_failure();
        }
        for command in commands {
            command.reply(outcome);
        }
        result?;
        if !db.conn.is_autocommit() {
            return Err(StorageError::InvalidDatabase(
                "writer transaction could not be cleared",
            ));
        }
        self.maintenance.after_write(
            db,
            wrote_wal,
            bytes,
            wrote_result_blob,
            appended,
            probe.changed || probe.catalog_pressure || probe.hard_pressure_projected || reclaimed,
        )?;
        if probe.hard_pressure_projected {
            self.maintenance.request_hard_reclamation();
        }
        if probe.catalog_pressure {
            self.maintenance.request_reclamation();
        }
        if committed {
            for barrier in barriers {
                barrier.confirm(mailbox);
            }
        }
        Ok(wrote_wal)
    }

    /// Run once, only on a proven commit, before any reply or next writer turn.
    /// The callbacks only inspect committed state and try a nonblocking enqueue.
    fn dispatch(
        &mut self,
        db: &OpenedDb,
        dispatches: Vec<Dispatch>,
        probe: &mut PressureProbe,
    ) -> Result<usize, StorageError> {
        let mut rejected = Vec::new();
        for (id, send) in dispatches {
            if let Some(reason) = send(&db.conn, db.clock.wall_now_ms())? {
                rejected.push((id, reason));
            }
        }
        if rejected.is_empty() {
            return Ok(0);
        }

        // We still own the proof of non-delivery. Persist those failures together
        // on this connection, without scheduling or waiting on our own mailbox.
        let mut transaction = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)?;
        let empty = Effects::default();
        let mut tx = WriteTx::begin(db, &mut transaction, &empty, &self.waiters, probe)?;
        for (id, reason) in rejected {
            tx.finish_undispatched(id, reason)?;
        }
        let settled = tx.commit()?;
        transaction.commit()?;
        let events = settled.events.len();
        self.publish(settled)?;
        Ok(events)
    }

    fn publish(&mut self, effects: Effects) -> Result<(), StorageError> {
        for signal in effects.revocations {
            let _ = self.revocations.send(Arc::new(signal));
        }
        self.waiters.extend(effects.registered);
        for (id, snapshot) in effects.updated {
            if let Some(sender) = self.waiters.get(&id) {
                sender.send_replace(snapshot);
            }
        }
        for (id, snapshot) in effects.finished {
            if let Some(sender) = self.waiters.remove(&id) {
                sender.send_replace(snapshot);
            }
        }
        self.active_waiters
            .store(self.waiters.len(), Ordering::Release);
        for event in effects.events {
            let _ = self.events.send(Arc::new(event));
        }
        // A failed post-commit hook cannot roll back the committed batch or
        // suppress a sibling's effect. Stop the writer once all hooks ran.
        let mut result = Ok(());
        for hook in effects.hooks {
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(hook)).is_err() {
                result = Err(StorageError::ActorStopped);
            }
        }
        result
    }
}

fn run_transaction(
    db: &OpenedDb,
    commands: &mut [Box<dyn Command>],
    effects: &mut Effects,
    waiters: &Waiters,
    probe: &mut PressureProbe,
) -> (BatchOutcome, bool, Option<StorageError>) {
    let Ok(mut tx) = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate) else {
        return (BatchOutcome::Aborted, false, None);
    };
    let mut committed_writes = false;
    for command in commands {
        if tx.is_autocommit() {
            return (BatchOutcome::Aborted, false, None);
        }
        let before_changes = tx.total_changes();
        match run_command(db, &mut tx, command.as_mut(), effects, waiters, probe) {
            Ok(true) if tx.total_changes() != before_changes => committed_writes = true,
            Ok(_) => {}
            Err(()) => {
                let error = if tx.is_autocommit() {
                    None
                } else {
                    tx.rollback().err().map(StorageError::from)
                };
                return (BatchOutcome::Aborted, false, error);
            }
        }
    }
    if !committed_writes {
        // Every command in the batch either left the database untouched or
        // rolled back its savepoint on a local error (e.g. storage pressure).
        // Roll back the outer transaction so SQLite does not flush restored
        // dirty pages to the WAL or bump `PRAGMA data_version`.
        return match tx.rollback() {
            Ok(()) => (BatchOutcome::Committed, false, None),
            Err(error) => (BatchOutcome::Aborted, false, Some(error.into())),
        };
    }
    match tx.execute_batch("COMMIT") {
        Ok(()) => (BatchOutcome::Committed, true, None),
        // A connection that has already left the transaction cannot prove it
        // rolled back. Stop publication and require a fresh database snapshot.
        Err(error) if tx.is_autocommit() => (BatchOutcome::Unknown, false, Some(error.into())),
        Err(_) => (
            BatchOutcome::Unknown,
            false,
            tx.rollback().err().map(StorageError::from),
        ),
    }
}

fn run_command(
    db: &OpenedDb,
    tx: &mut Transaction<'_>,
    command: &mut dyn Command,
    effects: &mut Effects,
    waiters: &Waiters,
    probe: &mut PressureProbe,
) -> Result<bool, ()> {
    let mut write = WriteTx::begin(db, tx, effects, waiters, probe).map_err(|_| ())?;
    let succeeded = command.run(&mut write);
    if write.conn().is_autocommit() {
        return Err(());
    }
    let committed = matches!(succeeded, CommandResult::Success);
    if let Some(staged) = write.finish(succeeded)? {
        effects.extend(staged);
    }
    if tx.is_autocommit() {
        Err(())
    } else {
        Ok(committed)
    }
}

// Most rows share one origin. Scan only active executions at startup.
pub(super) const RESTORE_WAITERS: &str = "SELECT execution_id, state, finished_at_ms
     FROM executions INDEXED BY idx_executions_active_deadline
     WHERE origin_history_id = ?1 AND state IN ('accepted', 'running')";

fn restore_waiters(conn: &Connection, history_id: HistoryId) -> Result<Waiters, StorageError> {
    let mut stmt = conn.prepare(RESTORE_WAITERS)?;
    let rows = stmt.query_map([history_id.to_string()], |row| {
        let state = if row.get_ref(1)?.as_str()? == "accepted" {
            ExecutionState::Accepted
        } else {
            ExecutionState::Running
        };
        Ok((
            row.get::<_, String>(0)?,
            ExecutionSnapshot {
                state,
                finished_at_ms: row.get(2)?,
            },
        ))
    })?;
    let mut waiters = Waiters::new();
    for row in rows {
        let (id, snapshot) = row?;
        let id = ExecutionId::parse(&id)
            .map_err(|_| StorageError::InvalidDatabase("invalid execution ID"))?;
        waiters.insert(id, watch::Sender::new(snapshot));
    }
    Ok(waiters)
}

// Returning a reason proves the frame never reached the session queue.
type Dispatch = (
    ExecutionId,
    Box<dyn FnOnce(&Connection, i64) -> Result<Option<&'static str>, StorageError> + Send>,
);

#[derive(Default)]
struct Effects {
    events: Vec<StoredEvent>,
    revocations: Vec<RevocationSignal>,
    registered: Waiters,
    updated: Vec<(ExecutionId, ExecutionSnapshot)>,
    finished: Vec<(ExecutionId, ExecutionSnapshot)>,
    hooks: Vec<Box<dyn FnOnce() + Send>>,
    dispatches: Vec<Dispatch>,
    barriers: Vec<Barrier>,
    wrote_result_blob: bool,
    reclaimed: bool,
}

impl Effects {
    fn extend(&mut self, other: Self) {
        self.events.extend(other.events);
        self.revocations.extend(other.revocations);
        self.registered.extend(other.registered);
        self.updated.extend(other.updated);
        self.finished.extend(other.finished);
        self.hooks.extend(other.hooks);
        self.dispatches.extend(other.dispatches);
        self.barriers.extend(other.barriers);
        self.wrote_result_blob |= other.wrote_result_blob;
        self.reclaimed |= other.reclaimed;
    }
}

struct PressureProbe {
    cached: StoragePressure,
    changed: bool,
    catalog: CatalogUsage,
    revisions: RevisionPass,
    catalog_pressure: bool,
    hard_pressure_projected: bool,
}

pub(crate) struct WriteTx<'a> {
    savepoint: Savepoint<'a>,
    pub(super) config: &'a StorageConfig,
    pub(super) catalog: CatalogUsage,
    pub(super) revisions: RevisionPass,
    pub(crate) hub_id: HubId,
    pub(crate) history_id: HistoryId,
    pub(crate) hub_mode: HubMode,
    now_ms: i64,
    effects: Effects,
    batch_waiters: &'a Waiters,
    batch_finished: usize,
    batch_dispatches: &'a [Dispatch],
    waiters: &'a Waiters,
    probe: &'a mut PressureProbe,
}

#[allow(dead_code, reason = "write transaction seams for hub modules")]
impl<'a> WriteTx<'a> {
    fn begin(
        db: &'a OpenedDb,
        transaction: &'a mut Transaction<'_>,
        batch: &'a Effects,
        waiters: &'a Waiters,
        probe: &'a mut PressureProbe,
    ) -> rusqlite::Result<Self> {
        Ok(Self {
            savepoint: transaction.savepoint()?,
            config: &db.config,
            hub_id: db.hub_id,
            history_id: db.history_id,
            hub_mode: db.hub_mode,
            now_ms: db.clock.wall_now_ms(),
            catalog: probe.catalog,
            revisions: probe.revisions.clone(),
            effects: Effects::default(),
            batch_waiters: &batch.registered,
            batch_finished: batch.finished.len(),
            batch_dispatches: &batch.dispatches,
            waiters,
            probe,
        })
    }

    fn commit(mut self) -> rusqlite::Result<Effects> {
        self.savepoint.commit()?;
        self.probe.revisions = self.revisions;
        self.effects.reclaimed |= self.catalog.bytes < self.probe.catalog.bytes;
        self.probe.catalog = self.catalog;
        Ok(self.effects)
    }

    fn finish(self, result: CommandResult) -> Result<Option<Effects>, ()> {
        match result {
            CommandResult::Success => self.commit().map(Some).map_err(|_| ()),
            CommandResult::LocalError => {
                self.savepoint.finish().map_err(|_| ())?;
                Ok(None)
            }
            CommandResult::FatalError => Err(()),
        }
    }

    pub(crate) fn conn(&self) -> &Connection {
        &self.savepoint
    }

    pub(super) fn savepoint(&mut self) -> rusqlite::Result<Savepoint<'_>> {
        self.savepoint.savepoint()
    }

    pub(crate) fn now_ms(&self) -> i64 {
        self.now_ms
    }

    pub(super) fn note_pressure_observation(&mut self, level: StoragePressure) {
        self.probe.changed |= level != self.probe.cached;
    }

    pub(super) fn note_catalog_pressure(&mut self) {
        self.probe.catalog_pressure = true;
    }

    pub(super) fn note_reclamation(&mut self) {
        self.effects.reclaimed = true;
    }

    pub(super) fn note_hard_pressure_projected(&mut self) {
        self.probe.hard_pressure_projected = true;
    }

    pub(crate) fn note_result_blob_written(&mut self) {
        self.effects.wrote_result_blob = true;
    }

    pub(super) fn stage_event(&mut self, event: StoredEvent) {
        self.effects.events.push(event);
    }

    pub(crate) fn stage_revocation(&mut self, signal: RevocationSignal) {
        self.effects.revocations.push(signal);
    }

    pub(crate) fn stage_dispatch(
        &mut self,
        id: ExecutionId,
        send: impl FnOnce(&Connection, i64) -> Result<Option<&'static str>, StorageError>
        + Send
        + 'static,
    ) {
        self.effects.dispatches.push((id, Box::new(send)));
    }

    /// The proof only covers this command and earlier successful savepoints.
    pub(crate) fn dispatch_pending(&self, id: ExecutionId) -> bool {
        self.batch_dispatches
            .iter()
            .chain(&self.effects.dispatches)
            .any(|(pending, _)| *pending == id)
    }

    pub(crate) fn stage_waiter_register(
        &mut self,
        execution_id: ExecutionId,
        snapshot: ExecutionSnapshot,
    ) -> watch::Receiver<ExecutionSnapshot> {
        let (send, recv) = watch::channel(snapshot);
        self.effects.registered.insert(execution_id, send);
        recv
    }

    pub(crate) fn waiter(
        &self,
        execution_id: ExecutionId,
    ) -> Option<watch::Receiver<ExecutionSnapshot>> {
        self.effects
            .registered
            .get(&execution_id)
            .or_else(|| self.batch_waiters.get(&execution_id))
            .or_else(|| self.waiters.get(&execution_id))
            .map(watch::Sender::subscribe)
    }

    /// Update an active waiter in place (e.g., `Accepted -> Running`) after commit.
    pub(crate) fn stage_waiter_update(
        &mut self,
        execution_id: ExecutionId,
        snapshot: ExecutionSnapshot,
    ) {
        self.effects.updated.push((execution_id, snapshot));
    }

    pub(crate) fn stage_waiter_finish(
        &mut self,
        execution_id: ExecutionId,
        snapshot: ExecutionSnapshot,
    ) {
        self.effects.finished.push((execution_id, snapshot));
    }

    /// Exact active execution count including committed rows and earlier
    /// successful savepoints in the current writer batch.
    pub(super) fn active_execution_count(&self) -> usize {
        self.waiters
            .len()
            .saturating_add(self.batch_waiters.len())
            .saturating_add(self.effects.registered.len())
            .saturating_sub(self.batch_finished)
            .saturating_sub(self.effects.finished.len())
    }

    /// Runs on the writer thread after event publication and must return promptly.
    pub(crate) fn on_commit(&mut self, hook: impl FnOnce() + Send + 'static) {
        self.effects.hooks.push(Box::new(hook));
    }
}

#[derive(Debug)]
#[allow(dead_code, reason = "write transaction error variants for hub modules")]
pub(crate) enum WriteTxError<E> {
    Domain(E),
    StoragePressure,
    LastAdmin,
    InvalidDatabase(&'static str),
    Sqlite(rusqlite::Error),
}

impl<E> From<rusqlite::Error> for WriteTxError<E> {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

impl<E> From<StorageError> for WriteTxError<E> {
    fn from(error: StorageError) -> Self {
        match error {
            StorageError::StoragePressure => Self::StoragePressure,
            StorageError::LastAdmin => Self::LastAdmin,
            StorageError::InvalidDatabase(msg) => Self::InvalidDatabase(msg),
            StorageError::Sqlite(error) => Self::Sqlite(error),
            other => Self::Sqlite(rusqlite::Error::ToSqlConversionFailure(Box::new(other))),
        }
    }
}

fn is_local_sqlite_error(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::QueryReturnedNoRows
            | rusqlite::Error::FromSqlConversionFailure(..)
            | rusqlite::Error::ToSqlConversionFailure(..)
            | rusqlite::Error::InvalidColumnType(..)
            | rusqlite::Error::IntegralValueOutOfRange(..)
    ) || error.sqlite_error_code() == Some(ErrorCode::ConstraintViolation)
}

impl<E> WriteTxError<E> {
    fn into_local_error(self) -> Option<WriteError<E>> {
        match self {
            Self::Domain(error) => Some(WriteError::Domain(error)),
            Self::StoragePressure => Some(StorageError::StoragePressure.into()),
            Self::LastAdmin => Some(StorageError::LastAdmin.into()),
            Self::InvalidDatabase(msg) => Some(StorageError::InvalidDatabase(msg).into()),
            Self::Sqlite(error) if is_local_sqlite_error(&error) => {
                Some(StorageError::from(error).into())
            }
            Self::Sqlite(_) => None,
        }
    }
}

#[derive(Clone, Copy)]
#[allow(dead_code, reason = "priority lane categories for hub modules")]
pub(crate) enum PriorityKind {
    RevokeToken,
    DisablePrincipal,
    DisableProfile,
    RevokeNode,
    RevokeGrant,
    CancelExecution,
}

#[derive(Clone, Copy)]
enum BatchOutcome {
    Committed,
    Aborted,
    Unknown,
}

enum CommandResult {
    Success,
    LocalError,
    FatalError,
}

trait Command: Send {
    fn run(&mut self, tx: &mut WriteTx<'_>) -> CommandResult;
    fn reply(self: Box<Self>, outcome: BatchOutcome);
}

struct Operation<T, E, F> {
    op: Option<F>,
    reply: oneshot::Sender<Result<T, WriteError<E>>>,
    result: Option<Result<T, WriteError<E>>>,
}

impl<T, E, F> Command for Operation<T, E, F>
where
    T: Send,
    E: Send,
    F: FnOnce(&mut WriteTx<'_>) -> Result<T, WriteTxError<E>> + Send,
{
    fn run(&mut self, tx: &mut WriteTx<'_>) -> CommandResult {
        let Some(op) = self.op.take() else {
            return CommandResult::FatalError;
        };
        match op(tx) {
            Ok(value) => {
                self.result = Some(Ok(value));
                CommandResult::Success
            }
            Err(error) => {
                // SQLite can roll back the outer transaction on statement errors.
                if tx.conn().is_autocommit() {
                    return CommandResult::FatalError;
                }
                match error.into_local_error() {
                    Some(error) => {
                        self.result = Some(Err(error));
                        CommandResult::LocalError
                    }
                    None => CommandResult::FatalError,
                }
            }
        }
    }

    fn reply(self: Box<Self>, outcome: BatchOutcome) {
        let response = match outcome {
            BatchOutcome::Committed => self
                .result
                .unwrap_or(Err(StorageError::ActorStopped.into())),
            BatchOutcome::Aborted => Err(WriteError::PreCommitAborted),
            BatchOutcome::Unknown => Err(WriteError::CommitOutcomeUnknown),
        };
        let _ = self.reply.send(response);
    }
}

struct Work {
    bytes: usize,
    command: Box<dyn Command>,
}

/// Only priority has its own queue. Invocations and enrollment exchanges
/// share the ordinary work FIFO with receipts and barriers.
enum CommandKind {
    Priority,
    Work(usize),
    Invocation(usize, AdmissionGeneration),
    Exchange(usize),
}

struct Mailbox {
    subscription_capacity: usize,
    state: Mutex<MailboxState>,
    wake: Condvar,
    failures: watch::Sender<u64>,
}

#[derive(Default)]
struct MailboxState {
    admission: Admission,
    priority: VecDeque<Box<dyn Command>>,
    work: VecDeque<Work>,
    queued_work_bytes: usize,
    subscriptions: VecDeque<(ExecutionId, SubscribeReply)>,
    shutting_down: bool,
    stopped: bool,
    priority_streak: usize,
}

#[derive(Default)]
struct Turn {
    bytes: usize,
    commands: Vec<Box<dyn Command>>,
    subscriptions: VecDeque<(ExecutionId, SubscribeReply)>,
}

impl Mailbox {
    fn state(&self) -> MutexGuard<'_, MailboxState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn record_failure(&self) {
        let count = {
            let mut state = self.state();
            state.admission.record_failure()
        };
        let _ = self.failures.send_replace(count);
    }

    pub(super) fn subscribe_failures(&self) -> watch::Receiver<u64> {
        self.failures.subscribe()
    }

    fn is_shutting_down(&self) -> bool {
        self.state().shutting_down
    }

    fn closed_error(&self) -> StorageError {
        if self.state().shutting_down {
            StorageError::ShuttingDown
        } else {
            StorageError::ActorStopped
        }
    }

    fn subscribe(&self, id: ExecutionId, reply: SubscribeReply) -> Result<(), StorageError> {
        let mut state = self.state();
        state.ensure_running()?;
        if state.subscriptions.len() >= self.subscription_capacity {
            return Err(StorageError::Overloaded);
        }
        state.subscriptions.push_back((id, reply));
        self.wake.notify_one();
        Ok(())
    }

    /// The lock covers both the gate and the enqueue. Rejected closures and
    /// their captured frames are dropped only after the lock is released.
    fn enqueue(&self, kind: CommandKind, command: Box<dyn Command>) -> Result<(), StorageError> {
        let mut state = self.state();
        state.ensure_running()?;
        match kind {
            CommandKind::Priority => {
                if state.priority.len() == PRIORITY_CAPACITY {
                    return Err(StorageError::Overloaded);
                }
                state.priority.push_back(command);
            }
            CommandKind::Invocation(_, generation)
                if state.admission.generation() != Some(generation) =>
            {
                return Err(StorageError::AdmissionClosed);
            }
            CommandKind::Exchange(_) if state.admission.generation().is_none() => {
                return Err(StorageError::Overloaded);
            }
            CommandKind::Work(bytes)
            | CommandKind::Invocation(bytes, _)
            | CommandKind::Exchange(bytes) => {
                if bytes > MAX_WORK_BYTES {
                    return Err(StorageError::PayloadTooLarge);
                }
                if state.work.len() == WORK_CAPACITY
                    || state.queued_work_bytes.saturating_add(bytes) > MAX_QUEUED_WORK_BYTES
                {
                    return Err(StorageError::Overloaded);
                }
                state.queued_work_bytes += bytes;
                state.work.push_back(Work { bytes, command });
            }
        }
        self.wake.notify_one();
        Ok(())
    }

    fn shutdown(&self) {
        self.state().shutting_down = true;
        self.wake.notify_one();
    }

    fn stop(&self, failed: bool) {
        // Move queued closures out of the mutex before running their Drop impls.
        let (priority, work, subscriptions) = {
            let mut state = self.state();
            if failed {
                state.stopped = true;
            } else {
                state.shutting_down = true;
            }
            state.queued_work_bytes = 0;
            (
                std::mem::take(&mut state.priority),
                std::mem::take(&mut state.work),
                std::mem::take(&mut state.subscriptions),
            )
        };
        drop((priority, work, subscriptions));
    }

    fn next(&self, timeout: Duration, defer_work: bool) -> Option<Turn> {
        let (mut state, _) = self
            .wake
            .wait_timeout_while(self.state(), timeout, |state| {
                state.priority.is_empty()
                    && (defer_work || state.work.is_empty())
                    && state.subscriptions.is_empty()
                    && !state.shutting_down
                    && !state.stopped
            })
            .unwrap_or_else(PoisonError::into_inner);

        if state.stopped {
            return None;
        }
        let mut turn = Turn {
            subscriptions: std::mem::take(&mut state.subscriptions),
            ..Turn::default()
        };
        let work_waiting = !state.work.is_empty();
        let work_ready = work_waiting && (!defer_work || state.shutting_down);
        if !state.priority.is_empty() && (!work_ready || state.priority_streak < PRIORITY_BURST) {
            state.priority_streak = if work_waiting {
                (state.priority_streak + 1).min(PRIORITY_BURST)
            } else {
                0
            };
            turn.commands.extend(state.priority.pop_front());
        } else if work_ready {
            state.priority_streak = 0;
            let mut remaining = MAX_WORK_BYTES;
            while turn.commands.len() < MAX_COMMANDS
                && state
                    .work
                    .front()
                    .is_some_and(|next| next.bytes <= remaining)
            {
                let next = state.work.pop_front()?;
                state.queued_work_bytes = state.queued_work_bytes.saturating_sub(next.bytes);
                remaining -= next.bytes;
                turn.bytes += next.bytes;
                turn.commands.push(next.command);
            }
        }
        (!state.shutting_down || !turn.commands.is_empty() || !turn.subscriptions.is_empty())
            .then_some(turn)
    }
}
