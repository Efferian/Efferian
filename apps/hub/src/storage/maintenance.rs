use std::collections::VecDeque;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use efferian_protocol::{
    DEFAULT_REQUEST_ID_MAX_AGE_MS, DEFAULT_REQUEST_ID_MAX_FUTURE_SKEW_MS, HistoryId, HubId,
    HubMode, RequestId,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Serialize;
use tokio::sync::watch;
use utoipa::ToSchema;

use super::access::bump_access_revision;
use super::actor::{MAX_WORK_BYTES, WriteTx, WriteTxError};
use super::catalog::{CatalogUsage, grant_bytes};
use super::lifecycle::{OpenedDb, WAL_FILE, WalCheckpointOutcome, truncate_checkpoint};
use super::next_revision;
use super::{PAGE_SIZE, StorageConfig, StorageError, StorageHandle};

pub(super) const GC_ROWS: usize = 32;
const PRUNE_EVENTS_LIMIT: usize = GC_ROWS - 1;
const REACTIVE_VACUUM_MIN_FREE_PAGES: u32 = 64;
const SAMPLE_COMMITS: usize = 100;
const SHORT_CHECKPOINT: Duration = Duration::from_millis(50);
/// Reserve one 4 KiB page per in-flight execution so settling active work
/// (started/finished events + execution update + B-tree split headroom) and
/// emergency node revocation never exhaust the 15% reserve above 85%.
pub(super) const ACTIVE_EXECUTION_RESERVE_PAGES: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StoragePressure {
    Normal,
    Soft,
    Hard,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
pub struct StorageStatus {
    pub hub_id: HubId,
    pub history_id: HistoryId,
    pub mode: HubMode,
    pub access_revision: u64,
    pub history_floor_seq: i64,
    pub page_count: u32,
    pub freelist_count: u32,
    pub max_page_count: u32,
    pub used_percent: u32,
    pub storage_pressure: StoragePressure,
    pub events_head_seq: i64,
    pub events_pruned_through_seq: i64,
    pub active_waiters_count: usize,
}

#[derive(Clone, Copy)]
struct Pages {
    count: u32,
    free: u32,
}

impl Pages {
    fn read(conn: &Connection) -> rusqlite::Result<Self> {
        let mut stmt = conn.prepare_cached(
            "SELECT (SELECT * FROM pragma_page_count), (SELECT * FROM pragma_freelist_count)",
        )?;
        stmt.query_row([], |row| {
            Ok(Self {
                count: row.get(0)?,
                free: row.get(1)?,
            })
        })
    }

    fn percent(self, cap: u32) -> u32 {
        self.projected_percent(cap, 0)
    }

    fn projected_percent(self, cap: u32, extra_pages: u64) -> u32 {
        let used = u64::from(self.count.saturating_sub(self.free));
        let ratio = used.saturating_add(extra_pages).saturating_mul(100) / u64::from(cap);
        u32::try_from(ratio).unwrap_or(u32::MAX)
    }
}

fn pressure(percent: u32) -> StoragePressure {
    match percent {
        85.. => StoragePressure::Hard,
        75..=84 => StoragePressure::Soft,
        _ => StoragePressure::Normal,
    }
}

pub(crate) fn storage_pressure(conn: &Connection, cap: u32) -> rusqlite::Result<StoragePressure> {
    Ok(pressure(Pages::read(conn)?.percent(cap)))
}

pub(super) fn storage_pressure_with_reserve(
    conn: &Connection,
    cap: u32,
    reserve_pages: u64,
) -> rusqlite::Result<(StoragePressure, StoragePressure)> {
    let pages = Pages::read(conn)?;
    Ok((
        pressure(pages.percent(cap)),
        pressure(pages.projected_percent(cap, reserve_pages)),
    ))
}

impl StorageConfig {
    /// Keep a replay key through its last admissible millisecond and allow a
    /// full day of receipt delivery after the execution deadline, plus skew.
    /// Compute once at acceptance so retention can use the expiry index.
    pub(super) fn execution_expiry(&self, now: i64, deadline: i64, request_id: RequestId) -> i64 {
        let key = request_id
            .timestamp_ms()
            .saturating_add(DEFAULT_REQUEST_ID_MAX_AGE_MS + 1);
        let receipt = deadline.saturating_add(
            efferian_protocol::RECEIPT_DELIVERY_MS + DEFAULT_REQUEST_ID_MAX_FUTURE_SKEW_MS,
        );
        now.saturating_add(self.execution_ttl_ms)
            .max(key)
            .max(receipt)
    }
}

impl StorageHandle {
    pub async fn status_snapshot(&self) -> Result<StorageStatus, StorageError> {
        self.status_snapshot_with(|_| Ok(()))
            .await
            .map(|(status, ())| status)
    }

    pub(crate) async fn status_snapshot_with<T, E>(
        &self,
        read: impl FnOnce(&Connection) -> Result<T, E> + Send + 'static,
    ) -> Result<(StorageStatus, T), E>
    where
        T: Send + 'static,
        E: From<StorageError> + Send + 'static,
    {
        let cap = self.max_page_count();
        let hub_id = *self.hub_id();
        let history_id = *self.history_id();
        let mode = self.hub_mode();
        let waiters = Arc::clone(&self.active_waiters);
        self.read_snapshot(move |conn| {
            let details = read(conn)?;
            let pages = Pages::read(conn).map_err(StorageError::from)?;
            let mut meta = conn
                .prepare_cached(
                    "SELECT events_head_seq, events_pruned_through_seq, history_floor_seq, access_revision
                     FROM hub_meta WHERE id = 1",
                )
                .map_err(StorageError::from)?;
            let (events_head_seq, events_pruned_through_seq, history_floor_seq, access_revision) = meta
                .query_row([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)))
                .map_err(StorageError::from)?;
            let used_percent = pages.percent(cap);
            let status = StorageStatus {
                hub_id,
                history_id,
                mode,
                access_revision,
                history_floor_seq,
                page_count: pages.count,
                freelist_count: pages.free,
                max_page_count: cap,
                used_percent,
                storage_pressure: pressure(used_percent),
                events_head_seq,
                events_pruned_through_seq,
                active_waiters_count: waiters.load(Ordering::Acquire),
            };
            Ok((status, details))
        })
        .await
    }
}

impl WriteTx<'_> {
    pub(super) fn active_execution_reserve_pages(&self) -> u64 {
        (self.active_execution_count() as u64).saturating_mul(ACTIVE_EXECUTION_RESERVE_PAGES)
    }

    pub(super) fn remaining_active_reserve_pages(&self) -> u64 {
        (self.active_execution_count().saturating_sub(1) as u64)
            .saturating_mul(ACTIVE_EXECUTION_RESERVE_PAGES)
    }

    /// Check whether current page usage, settlement reserve for other active
    /// executions, or writing `extra_bytes` of overflow payload would reach the
    /// 85% hard reserve threshold.
    pub(super) fn would_hit_hard_pressure(
        &mut self,
        extra_bytes: usize,
    ) -> Result<bool, StorageError> {
        let cap = self.config.max_page_count;
        let pages = Pages::read(self.conn())?;
        let current = pressure(pages.percent(cap));
        self.note_pressure_observation(current);
        if current == StoragePressure::Hard {
            return Ok(true);
        }
        // Each SQLite overflow page stores PAGE_SIZE - 4 payload bytes (4-byte next pointer).
        let extra_pages = (extra_bytes as u64)
            .div_ceil(u64::from(PAGE_SIZE - 4))
            .saturating_add(self.remaining_active_reserve_pages());
        Ok(pressure(pages.projected_percent(cap, extra_pages)) == StoragePressure::Hard)
    }

    pub(super) fn check_catalog_pressure(&mut self, extra_pages: u64) -> Result<(), StorageError> {
        let cap = self.config.max_page_count;
        let pages = Pages::read(self.conn())?;
        self.note_pressure_observation(pressure(pages.percent(cap)));
        let projected = extra_pages.saturating_add(self.active_execution_reserve_pages());
        if pressure(pages.projected_percent(cap, projected)) != StoragePressure::Normal {
            self.note_catalog_pressure();
            return Err(StorageError::StoragePressure);
        }
        Ok(())
    }

    /// Allow a Node that owns active executions to reconnect and deliver
    /// receipts even after `ExecuteAck`/`NodeDisconnected` pushed the full
    /// admission reserve past 85%, while still enforcing the 85% actual floor
    /// and a 90% flapping cap over half the active-execution reserve.
    pub(crate) fn check_active_node_reconnect_pressure<E>(
        &mut self,
    ) -> Result<(), WriteTxError<E>> {
        let cap = self.config.max_page_count;
        let pages = Pages::read(self.conn())?;
        let actual = pressure(pages.percent(cap));
        self.note_pressure_observation(actual);
        let reconnect_reserve = self.active_execution_count().div_ceil(2) as u64;
        if actual == StoragePressure::Hard || pages.projected_percent(cap, reconnect_reserve) >= 90
        {
            self.note_hard_pressure_projected();
            return Err(WriteTxError::StoragePressure);
        }
        Ok(())
    }

    /// Read the current transaction's page usage plus active-execution reserve.
    pub(crate) fn check_hard_storage_pressure<E>(&mut self) -> Result<(), WriteTxError<E>> {
        self.check_hard_storage_pressure_with(0)
    }

    pub(super) fn check_hard_storage_pressure_with<E>(
        &mut self,
        extra_pages: u64,
    ) -> Result<(), WriteTxError<E>> {
        let cap = self.config.max_page_count;
        let pages = Pages::read(self.conn())?;
        let actual = pressure(pages.percent(cap));
        self.note_pressure_observation(actual);
        let projected = self
            .active_execution_reserve_pages()
            .saturating_add(extra_pages);
        if actual == StoragePressure::Hard
            || pressure(pages.projected_percent(cap, projected)) == StoragePressure::Hard
        {
            // Always signal hard reclamation, even when uncommitted writes inside
            // this savepoint pushed `actual >= 85%` (which will roll back below
            // 85% after returning `StoragePressure`).
            self.note_hard_pressure_projected();
            return Err(WriteTxError::StoragePressure);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SoftState {
    Idle,
    Active {
        defer_next_work: bool,
        force_hard: bool,
    },
    Exhausted {
        at_hard: bool,
    },
}

pub(super) struct Maintenance {
    pub(super) catalog: CatalogUsage,
    pub(super) catalog_wake: watch::Sender<i64>,
    catalog_pending: bool,
    catalog_pressure_seen: bool,
    wal_path: PathBuf,
    next_wal_truncate: Option<Duration>,
    next_gc: Duration,
    scheduled_steps: VecDeque<GcStep>,
    held_lanes: [bool; GcLane::COUNT],
    purge_pending: bool,
    reactive_vacuum_pending: bool,
    periodic_vacuum_pending: bool,
    soft: SoftState,
    used_percent: u32,
    live_events_count: usize,
    event_write_debt: usize,
    next_lane: usize,
    unsampled_commits: usize,
    active_waiters: Arc<AtomicUsize>,
    gc_errors: Arc<AtomicU64>,
}

impl Maintenance {
    pub(super) fn new(
        db: &OpenedDb,
        active_waiters: Arc<AtomicUsize>,
        gc_errors: Arc<AtomicU64>,
    ) -> Result<Self, StorageError> {
        let live_events_count = db
            .conn
            .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))?;
        let used_percent = Pages::read(&db.conn)?.percent(db.config.max_page_count);
        let purge_pending = purging_principal(&db.conn)?.is_some();
        let catalog_pending = db.hub_mode == HubMode::Live
            && db.conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM profile_editions WHERE archive_expires_at_ms <= ?1)
                 OR EXISTS(SELECT 1 FROM tool_revisions WHERE stage_expires_at_ms <= ?1)",
                [db.clock.wall_now_ms()],
                |row| row.get::<_, bool>(0),
            )?;
        let soft = if used_percent >= 75 {
            SoftState::Active {
                defer_next_work: true,
                force_hard: false,
            }
        } else {
            SoftState::Idle
        };
        Ok(Self {
            catalog: CatalogUsage::read(&db.conn)?,
            catalog_wake: watch::channel(0).0,
            catalog_pending,
            catalog_pressure_seen: false,
            wal_path: db.lock.path().join(WAL_FILE),
            next_wal_truncate: None,
            next_gc: db
                .clock
                .monotonic_now()?
                .saturating_add(db.config.gc_interval),
            scheduled_steps: if catalog_pending {
                VecDeque::from([GcStep::Executions])
            } else {
                VecDeque::new()
            },
            held_lanes: [false; GcLane::COUNT],
            purge_pending,
            reactive_vacuum_pending: false,
            periodic_vacuum_pending: false,
            soft,
            used_percent,
            live_events_count,
            event_write_debt: 0,
            next_lane: 0,
            unsampled_commits: 0,
            active_waiters,
            gc_errors,
        })
    }

    pub(super) fn level(&self) -> StoragePressure {
        pressure(self.used_percent)
    }

    fn enqueue_scheduled(&mut self) {
        for step in GcStep::SCHEDULED {
            if step == GcStep::Agent && self.purge_pending {
                continue;
            }
            if !self.scheduled_steps.contains(&step) {
                self.scheduled_steps.push_back(step);
            }
        }
    }

    /// A rejected forecast can leave actual usage below the soft watermark.
    /// Recover expired data promptly via indexed scheduled sweeps, while
    /// keeping an already-exhausted soft pass asleep until the periodic GC
    /// interval elapses or actual usage crosses >= 85% so repeated catalog
    /// rejections cannot force full-index soft scans on every writer turn.
    pub(super) fn request_reclamation(&mut self) {
        // A succession of rejected writes must not continually rescan every
        // binding or re-queue all scheduled GC steps. A periodic tick or an
        // actual release rearms this signal.
        if !self.catalog_pressure_seen {
            self.catalog_pending = true;
            self.catalog_pressure_seen = true;
            self.enqueue_scheduled();
        }
    }

    pub(super) fn catalog_reclaimed(&mut self) {
        self.reactive_vacuum_pending = true;
        self.catalog_pressure_seen = false;
    }

    /// A projected hard-pressure rejection (`actual < 85%`, `projected >= 85%`
    /// via active-execution reserve) must wake result reclamation once with
    /// recency grace bypassed so fresh blobs are evicted instead of wedging
    /// execution admission for up to `soft_pressure_grace_ms`. If the pass
    /// finds nothing to reclaim (`changed == 0`), it latches
    /// `SoftState::Exhausted { at_hard: true }` so subsequent 503s do not spin.
    pub(super) fn request_hard_reclamation(&mut self) {
        match self.soft {
            SoftState::Idle | SoftState::Exhausted { at_hard: false } => {
                self.request_reclamation();
                self.enqueue_scheduled();
                self.soft = SoftState::Active {
                    defer_next_work: true,
                    force_hard: true,
                };
            }
            SoftState::Active { force_hard, .. } => {
                if !force_hard {
                    self.request_reclamation();
                    self.enqueue_scheduled();
                }
                self.soft = SoftState::Active {
                    defer_next_work: true,
                    force_hard: true,
                };
            }
            SoftState::Exhausted { at_hard: true } => {}
        }
    }

    /// Give retention and soft reclamation time to recover capacity between
    /// work batches. Priority and shutdown drain stay available.
    pub(super) fn defer_work(&self) -> bool {
        let defer_retention =
            !self.held_lanes[GcLane::Retention as usize] && self.event_write_debt != 0;
        let defer_soft = !self.held_lanes[GcLane::Soft as usize]
            && matches!(
                self.soft,
                SoftState::Active {
                    defer_next_work: true,
                    ..
                }
            );
        defer_retention || defer_soft
    }

    pub(super) fn after_write(
        &mut self,
        db: &OpenedDb,
        committed: bool,
        bytes: usize,
        wrote_result_blob: bool,
        appended_events: usize,
        resample: bool,
    ) -> Result<(), StorageError> {
        if committed {
            self.live_events_count += appended_events;
            let excess = self
                .live_events_count
                .saturating_sub(db.config.max_events_rows);
            if appended_events != 0 && excess != 0 {
                // Charge actual committed outbox rows. An extra slot when
                // already over cap lets a sustained stream pay down old rows.
                self.event_write_debt = self
                    .event_write_debt
                    .saturating_add(appended_events.min(excess).saturating_add(1));
            }
            self.unsampled_commits += 1;
        }
        // Sample after result blobs or multi-page writes so even small databases
        // detect a soft/hard transition (or a drop back below 75% from Exhausted)
        // before deciding whether to wake soft reclamation.
        if !committed
            || resample
            || wrote_result_blob
            || bytes >= PAGE_SIZE as usize
            || self.unsampled_commits >= SAMPLE_COMMITS
        {
            self.sample(db)?;
        }
        if committed && wrote_result_blob {
            self.soft = match self.soft {
                SoftState::Idle => SoftState::Idle,
                SoftState::Exhausted { at_hard: false } => SoftState::Exhausted { at_hard: false },
                SoftState::Active { force_hard, .. } => SoftState::Active {
                    defer_next_work: true,
                    force_hard,
                },
                SoftState::Exhausted { at_hard: true } => {
                    if self.used_percent >= 75 {
                        SoftState::Active {
                            defer_next_work: true,
                            force_hard: false,
                        }
                    } else {
                        SoftState::Idle
                    }
                }
            };
        }
        Ok(())
    }

    fn sample(&mut self, db: &OpenedDb) -> rusqlite::Result<Pages> {
        let pages = Pages::read(&db.conn)?;
        let previous = self.used_percent;
        self.used_percent = pages.percent(db.config.max_page_count);
        let crossed = (previous < 75 && self.used_percent >= 75)
            || (previous < 85 && self.used_percent >= 85);
        if db.hub_mode == HubMode::Live && crossed {
            // A result write may cross a watermark without a catalog request.
            self.catalog_pending = true;
            self.catalog_pressure_seen = true;
            if !self.scheduled_steps.contains(&GcStep::Executions) {
                self.scheduled_steps.push_back(GcStep::Executions);
            }
        }
        if (self.used_percent < 65
            && !matches!(
                self.soft,
                SoftState::Exhausted { at_hard: true }
                    | SoftState::Active {
                        force_hard: true,
                        ..
                    }
            ))
            || (self.used_percent < 75
                && matches!(self.soft, SoftState::Exhausted { at_hard: false }))
        {
            self.soft = SoftState::Idle;
        } else if self.used_percent >= 85 {
            match self.soft {
                SoftState::Idle | SoftState::Exhausted { at_hard: false } => {
                    self.soft = SoftState::Active {
                        defer_next_work: true,
                        force_hard: false,
                    };
                }
                SoftState::Active { .. } | SoftState::Exhausted { at_hard: true } => {}
            }
        } else if self.used_percent >= 75 && matches!(self.soft, SoftState::Idle) {
            self.soft = SoftState::Active {
                defer_next_work: true,
                force_hard: false,
            };
        }
        self.unsampled_commits = 0;
        Ok(pages)
    }

    pub(super) fn wait_for(&self, db: &OpenedDb, now: Duration) -> Duration {
        if self.ready_lane(db).is_some() {
            return Duration::ZERO;
        }
        self.next_gc
            .min(self.next_wal_truncate.unwrap_or(Duration::MAX))
            .saturating_sub(now)
    }

    /// Run one mini-transaction between mailbox turns.
    pub(super) fn tick(
        &mut self,
        db: &OpenedDb,
        now: Duration,
        wrote_wal: bool,
    ) -> Result<(), StorageError> {
        let periodic_due = now >= self.next_gc;
        if periodic_due {
            self.next_gc = now.saturating_add(db.config.gc_interval);
            self.catalog_pending = true;
            self.catalog_pressure_seen = false;
            self.held_lanes = [false; GcLane::COUNT];
            self.purge_pending = purging_principal(&db.conn)?.is_some();
            self.enqueue_scheduled();
            self.periodic_vacuum_pending = true;
            self.sample(db)?;
            if matches!(self.soft, SoftState::Exhausted { .. }) {
                self.soft = if self.used_percent >= 75 {
                    SoftState::Active {
                        defer_next_work: false,
                        force_hard: false,
                    }
                } else {
                    SoftState::Idle
                };
            }
        }
        let mut wrote_wal = wrote_wal;
        if let Some((index, lane)) = self.ready_lane(db) {
            self.next_lane = (index + 1) % GcLane::COUNT;
            match self.run_lane(db, lane) {
                Ok(()) => wrote_wal = true,
                Err(error) => {
                    // FULL and failed FK checks must leave priority admission and
                    // unrelated GC lanes intact.
                    if !db.conn.is_autocommit() {
                        return Err(error.into());
                    }
                    self.gc_errors.fetch_add(1, Ordering::Relaxed);
                    self.held_lanes[index] = true;
                }
            }
        }
        // Let terminal metadata expire before inspecting archives and stages.
        // Do not wait for a reader on the SQLite thread. A watch channel
        // coalesces all intervening ticks while the previous scan runs.
        if self.catalog_pending
            && (!self.scheduled_steps.contains(&GcStep::Executions)
                || self.held_lanes[GcLane::Scheduled as usize])
        {
            self.catalog_pending = false;
            if db.hub_mode == HubMode::Live {
                self.catalog_wake.send_replace(db.clock.wall_now_ms());
            }
        }
        if wrote_wal || periodic_due || self.next_wal_truncate.is_some_and(|retry| now >= retry) {
            self.checkpoint_wal(db, now)?;
        }
        Ok(())
    }

    fn ready_lane(&self, db: &OpenedDb) -> Option<(usize, GcLane)> {
        let lanes = GcLane::ORDER;
        (0..lanes.len()).find_map(|offset| {
            let index = (self.next_lane + offset) % lanes.len();
            if self.held_lanes[index] {
                return None;
            }
            let lane = lanes[index];
            let ready = match lane {
                GcLane::Purge => self.purge_pending,
                GcLane::Retention => self.live_events_count > db.config.max_events_rows,
                GcLane::Soft => matches!(self.soft, SoftState::Active { .. }),
                GcLane::Scheduled => !self.scheduled_steps.is_empty(),
                GcLane::Vacuum => {
                    (self.reactive_vacuum_pending || self.periodic_vacuum_pending)
                        && (self.scheduled_steps.is_empty()
                            || self.held_lanes[GcLane::Scheduled as usize])
                }
            };
            ready.then_some((index, lane))
        })
    }

    fn run_lane(&mut self, db: &OpenedDb, lane: GcLane) -> rusqlite::Result<()> {
        let conn = &db.conn;
        let now = db.clock.wall_now_ms();
        match lane {
            GcLane::Purge => {
                let mut catalog = self.catalog;
                self.purge_pending =
                    gc_transaction(conn, |tx| purge_agent_children(tx, now, &mut catalog))?;
                if catalog.bytes < self.catalog.bytes {
                    self.catalog_pressure_seen = false;
                    self.catalog_pending = true;
                }
                self.catalog = catalog;
                self.reactive_vacuum_pending = true;
                self.sample(db)?;
            }
            GcLane::Retention => {
                let excess = self
                    .live_events_count
                    .saturating_sub(db.config.max_events_rows);
                let deleted = gc_transaction(conn, |tx| prune_events(tx, now, excess))?;
                if deleted == 0 {
                    self.live_events_count = 0;
                    self.event_write_debt = 0;
                } else {
                    self.record_prune(db, deleted);
                    self.sample(db)?;
                }
            }
            GcLane::Soft => {
                let force_hard = matches!(
                    self.soft,
                    SoftState::Active {
                        force_hard: true,
                        ..
                    }
                );
                let at_hard = self.used_percent >= 85 || force_hard;
                let grace_ms = db.config.soft_pressure_grace_ms;
                let finished_before = if at_hard || grace_ms == 0 {
                    i64::MAX
                } else {
                    now.saturating_sub(grace_ms)
                };
                let changed = gc_transaction(conn, |tx| {
                    expire_results_with_grace(tx, now, finished_before)
                })?;
                if changed != 0 {
                    self.reactive_vacuum_pending = true;
                }
                let pages = self.sample(db)?;
                let still_projected_hard = force_hard && {
                    let active = self.active_waiters.load(Ordering::Acquire) as u64;
                    let reserve = active
                        .saturating_add(1)
                        .saturating_mul(ACTIVE_EXECUTION_RESERVE_PAGES);
                    pressure(pages.projected_percent(db.config.max_page_count, reserve))
                        == StoragePressure::Hard
                };
                if changed == 0 {
                    // If usage has already returned to Normal (< 75%) and this
                    // was not a projected-hard sweep, clear the hysteresis latch
                    // so future normal-pressure results are never evicted on
                    // commit. When `force_hard` found zero reclaimable blobs
                    // (including after a rolled-back savepoint B-tree split),
                    // latch `Exhausted { at_hard: true }` so repeated 503s do
                    // not spin GC or defer work. If an unsampled write crossed
                    // >= 85% while this pass used the soft recency grace, stay
                    // active so the next turn runs with grace bypassed.
                    self.soft = if self.used_percent < 75 && !force_hard {
                        SoftState::Idle
                    } else if !at_hard && self.used_percent >= 85 {
                        SoftState::Active {
                            defer_next_work: true,
                            force_hard: false,
                        }
                    } else {
                        SoftState::Exhausted { at_hard }
                    };
                } else if force_hard {
                    self.soft = if still_projected_hard {
                        SoftState::Active {
                            defer_next_work: false,
                            force_hard: true,
                        }
                    } else if self.used_percent >= 75 {
                        SoftState::Active {
                            defer_next_work: false,
                            force_hard: false,
                        }
                    } else {
                        SoftState::Idle
                    };
                } else if matches!(self.soft, SoftState::Active { .. }) {
                    self.soft = SoftState::Active {
                        defer_next_work: false,
                        force_hard: false,
                    };
                }
            }
            GcLane::Scheduled => self.periodic_step(db, now)?,
            GcLane::Vacuum => self.vacuum(db)?,
        }
        Ok(())
    }

    fn periodic_step(&mut self, db: &OpenedDb, now: i64) -> rusqlite::Result<()> {
        let Some(step) = self.scheduled_steps.pop_front() else {
            return Ok(());
        };
        if step == GcStep::Agent && self.purge_pending {
            return Ok(());
        }
        let grace_cutoff = now.saturating_sub(db.config.token_gc_grace_ms);
        let changed = gc_transaction(&db.conn, |tx| match step {
            GcStep::Results => expire_results(tx, now),
            GcStep::Executions => expire_executions(tx, now),
            GcStep::Events => prune_events(tx, now, 0),
            GcStep::Tokens => {
                let mut stmt = tx.prepare_cached(
                    "DELETE FROM auth_tokens WHERE token_id IN (
                        SELECT token_id FROM auth_tokens WHERE expires_at_ms <= ?1 ORDER BY expires_at_ms LIMIT 32)",
                )?;
                stmt.execute([grace_cutoff])
            }
            GcStep::RevokedTokens => {
                let mut stmt = tx.prepare_cached(
                    "DELETE FROM auth_tokens WHERE token_id IN (
                        SELECT token_id FROM auth_tokens WHERE revoked_at_ms <= ?1 ORDER BY revoked_at_ms LIMIT 32)",
                )?;
                stmt.execute([grace_cutoff])
            }
            GcStep::Enrollments => {
                let mut stmt = tx.prepare_cached(
                    "DELETE FROM node_enrollments WHERE enrollment_id IN (
                        SELECT enrollment_id FROM node_enrollments WHERE expires_at_ms <= ?1 ORDER BY expires_at_ms LIMIT 32)",
                )?;
                stmt.execute([grace_cutoff])
            }
            GcStep::Agent => {
                claim_agent(tx, now, now.saturating_sub(db.config.agent_gc_age_ms)).map(usize::from)
            }
        })?;
        if step == GcStep::Events {
            self.record_prune(db, changed);
        }
        if step == GcStep::Agent {
            self.purge_pending = changed != 0;
        }
        if changed != 0 {
            // Even after a pressure pass found nothing, physical removal of
            // terminal metadata or result blobs can free capacity or make an
            // archive/stage eligible.
            if matches!(step, GcStep::Results | GcStep::Executions) {
                self.catalog_pressure_seen = false;
            }
            if step == GcStep::Executions {
                self.catalog_pending = true;
            }
            if step != GcStep::Agent {
                self.scheduled_steps.push_back(step);
            }
            self.reactive_vacuum_pending = true;
            self.sample(db)?;
        }
        Ok(())
    }

    fn vacuum(&mut self, db: &OpenedDb) -> rusqlite::Result<()> {
        let periodic = self.periodic_vacuum_pending;
        self.periodic_vacuum_pending = false;
        self.reactive_vacuum_pending = false;
        let free = Pages::read(&db.conn)?.free;
        if free != 0 && (periodic || free >= REACTIVE_VACUUM_MIN_FREE_PAGES) {
            incremental_vacuum(&db.conn)?;
            self.sample(db)?;
        }
        Ok(())
    }

    fn record_prune(&mut self, db: &OpenedDb, deleted: usize) {
        self.live_events_count = self.live_events_count.saturating_sub(deleted);
        self.event_write_debt = if self.live_events_count <= db.config.max_events_rows {
            0
        } else {
            self.event_write_debt.saturating_sub(deleted)
        };
        self.reactive_vacuum_pending |= deleted != 0;
    }

    fn checkpoint_wal(&mut self, db: &OpenedDb, now: Duration) -> Result<(), StorageError> {
        let threshold = u64::try_from(db.config.journal_size_limit_bytes)
            .unwrap_or(u64::MAX)
            .saturating_mul(2);
        if wal_bytes(&self.wal_path)? <= threshold {
            self.next_wal_truncate = None;
            return Ok(());
        }

        db.conn
            .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()))?;
        if wal_bytes(&self.wal_path)? <= threshold {
            self.next_wal_truncate = None;
            return Ok(());
        }
        if self.next_wal_truncate.is_some_and(|retry| now < retry) {
            return Ok(());
        }
        match truncate_checkpoint(&db.conn, SHORT_CHECKPOINT)? {
            WalCheckpointOutcome::Truncated => {
                self.next_wal_truncate = None;
            }
            WalCheckpointOutcome::Incomplete { .. } | WalCheckpointOutcome::Failed(_) => {
                self.next_wal_truncate = Some(now.saturating_add(db.config.wal_escalate_cooldown));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
#[repr(usize)]
enum GcLane {
    Purge = 0,
    Retention = 1,
    Soft = 2,
    Scheduled = 3,
    Vacuum = 4,
}

impl GcLane {
    const COUNT: usize = 5;
    const ORDER: [Self; Self::COUNT] = [
        Self::Purge,
        Self::Retention,
        Self::Soft,
        Self::Scheduled,
        Self::Vacuum,
    ];
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GcStep {
    Results,
    Executions,
    Events,
    Tokens,
    RevokedTokens,
    Enrollments,
    Agent,
}

impl GcStep {
    const SCHEDULED: [Self; 7] = [
        Self::Results,
        Self::Executions,
        Self::Events,
        Self::Tokens,
        Self::RevokedTokens,
        Self::Enrollments,
        Self::Agent,
    ];
}

fn gc_transaction<T>(
    conn: &Connection,
    op: impl FnOnce(&Connection) -> rusqlite::Result<T>,
) -> rusqlite::Result<T> {
    let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let value = op(&tx)?;
    tx.commit()?;
    Ok(value)
}

// Finish scanning before writing to the same table. All selected row IDs and
// checked revisions belong to this transaction, and no blob leaves SQLite.
fn bounded_rows<T>(
    mut rows: rusqlite::Rows<'_>,
    read: impl Fn(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> rusqlite::Result<Vec<T>> {
    let mut batch = Vec::new();
    let mut remaining = MAX_WORK_BYTES as u64;
    while let Some(row) = rows.next()? {
        let bytes: u64 = row.get(0)?;
        // Always process one anomalously large row to make progress.
        if !batch.is_empty() && bytes > remaining {
            break;
        }
        batch.push(read(row)?);
        remaining = remaining.saturating_sub(bytes);
    }
    Ok(batch)
}

const SELECT_RESULT_BYTES: &str = "SELECT result_bytes, rowid, revision FROM executions
    WHERE sealed_result_blob IS NOT NULL AND result_expires_at_ms <= ?1
    ORDER BY result_expires_at_ms, execution_id LIMIT ?2";

const SELECT_RESULT_BYTES_GRACE: &str = "SELECT result_bytes, rowid, revision FROM executions
    WHERE sealed_result_blob IS NOT NULL
      AND (result_expires_at_ms <= ?1 OR finished_at_ms IS NULL OR finished_at_ms <= ?2)
    ORDER BY result_expires_at_ms, execution_id LIMIT ?3";

const SELECT_EXECUTION_BYTES: &str = "SELECT result_bytes, rowid FROM executions
    WHERE expires_at_ms <= ?1 AND state NOT IN ('accepted', 'running')
    ORDER BY expires_at_ms, rowid LIMIT ?2";

fn expire_results(conn: &Connection, now: i64) -> rusqlite::Result<usize> {
    let mut stmt = conn.prepare_cached(SELECT_RESULT_BYTES)?;
    release_results(conn, now, stmt.query(params![now, GC_ROWS])?)
}

fn expire_results_with_grace(
    conn: &Connection,
    now: i64,
    finished_before: i64,
) -> rusqlite::Result<usize> {
    let mut stmt = conn.prepare_cached(SELECT_RESULT_BYTES_GRACE)?;
    release_results(
        conn,
        now,
        stmt.query(params![now, finished_before, GC_ROWS])?,
    )
}

fn release_results(
    conn: &Connection,
    now: i64,
    rows: rusqlite::Rows<'_>,
) -> rusqlite::Result<usize> {
    let batch = bounded_rows(rows, |row| {
        Ok((row.get::<_, i64>(1)?, next_revision(row.get(2)?)?))
    })?;
    if batch.is_empty() {
        return Ok(0);
    }
    // A pressure pass can contain both expired and unexpired results. The
    // eligibility cutoff never changes the actual expiry time of a result.
    let mut update = conn.prepare_cached(
        "UPDATE executions SET sealed_result_blob = NULL, result_bytes = 0, revision = ?2,
          result_status = CASE WHEN result_expires_at_ms <= ?1 THEN 'expired' ELSE 'lost' END,
          summary_json = CASE WHEN result_expires_at_ms <= ?1 THEN summary_json
                         ELSE json_set(summary_json, '$.loss_reason', 'storage_pressure',
                                       '$.truncated', json('true')) END
         WHERE rowid = ?3",
    )?;
    for (rowid, revision) in &batch {
        update.execute(params![now, revision, rowid])?;
    }
    Ok(batch.len())
}

fn expire_executions(conn: &Connection, cutoff: i64) -> rusqlite::Result<usize> {
    let mut stmt = conn.prepare_cached(SELECT_EXECUTION_BYTES)?;
    let batch = bounded_rows(stmt.query(params![cutoff, GC_ROWS])?, |row| {
        row.get::<_, i64>(1)
    })?;
    if batch.is_empty() {
        return Ok(0);
    }
    let mut delete = conn.prepare_cached("DELETE FROM executions WHERE rowid = ?1")?;
    for rowid in &batch {
        delete.execute([rowid])?;
    }
    Ok(batch.len())
}

fn prune_events(conn: &Connection, now: i64, excess: usize) -> rusqlite::Result<usize> {
    let last = {
        let mut stmt =
            conn.prepare_cached("SELECT seq, expires_at_ms FROM events ORDER BY seq LIMIT ?1")?;
        let mut rows = stmt.query([PRUNE_EVENTS_LIMIT])?;
        let mut count = 0;
        let mut last = None;
        while let Some(row) = rows.next()? {
            if count >= excess && row.get::<_, i64>(1)? > now {
                break;
            }
            last = Some(row.get::<_, i64>(0)?);
            count += 1;
        }
        last
    };
    let Some(last) = last else { return Ok(0) };
    let deleted = {
        let mut stmt = conn.prepare_cached("DELETE FROM events WHERE seq <= ?1")?;
        stmt.execute([last])?
    };
    let mut update =
        conn.prepare_cached("UPDATE hub_meta SET events_pruned_through_seq = ?1 WHERE id = 1")?;
    update.execute([last])?;
    Ok(deleted)
}

fn purging_principal(conn: &Connection) -> rusqlite::Result<Option<String>> {
    let mut stmt =
        conn.prepare_cached("SELECT gc_purging_principal_id FROM hub_meta WHERE id = 1")?;
    stmt.query_row([], |row| row.get(0))
}

const CLAIM_AGENT: &str = "SELECT p.principal_id FROM principals p
    WHERE p.kind = 'agent' AND p.managed_by_principal_id IS NOT NULL AND p.disabled_at_ms <= ?1
      AND NOT EXISTS (SELECT 1 FROM executions e WHERE e.caller_principal_id = p.principal_id)
      AND NOT EXISTS (SELECT 1 FROM executions e WHERE e.owner_at_accept = p.principal_id)
      AND NOT EXISTS (SELECT 1 FROM auth_tokens t
                      WHERE t.created_by = p.principal_id AND t.principal_id != p.principal_id)
      AND NOT EXISTS (SELECT 1 FROM accounts a WHERE a.owner_principal_id = p.principal_id)
      AND NOT EXISTS (SELECT 1 FROM grants g
                      WHERE g.created_by = p.principal_id AND g.principal_id != p.principal_id)
      AND NOT EXISTS (SELECT 1 FROM node_enrollments ne WHERE ne.created_by = p.principal_id)
      AND NOT EXISTS (SELECT 1 FROM node_enrollments ne WHERE ne.managed_by_principal_id = p.principal_id)
      AND NOT EXISTS (SELECT 1 FROM nodes n WHERE n.managed_by_principal_id = p.principal_id)
      AND NOT EXISTS (SELECT 1 FROM principals c WHERE c.owner_principal_id = p.principal_id)
      AND NOT EXISTS (SELECT 1 FROM principals c WHERE c.managed_by_principal_id = p.principal_id)
      AND NOT EXISTS (SELECT 1 FROM profile_editions pe WHERE pe.published_by = p.principal_id)
      AND NOT EXISTS (SELECT 1 FROM tools t WHERE t.created_by = p.principal_id)
    ORDER BY p.disabled_at_ms, p.principal_id LIMIT 1";

fn claim_agent(conn: &Connection, now: i64, cutoff: i64) -> rusqlite::Result<bool> {
    let candidate = {
        let mut stmt = conn.prepare_cached(CLAIM_AGENT)?;
        stmt.query_row([cutoff], |row| row.get::<_, String>(0))
            .optional()?
    };
    let Some(principal) = candidate else {
        return Ok(false);
    };
    let claimed = {
        let mut stmt = conn.prepare_cached(
            "UPDATE hub_meta SET gc_purging_principal_id = ?1 WHERE id = 1 AND gc_purging_principal_id IS NULL",
        )?;
        stmt.execute([&principal])?
    };
    if claimed == 0 {
        return Ok(false);
    }
    let mut rename = conn.prepare_cached(
        "UPDATE principals SET name = '~purging:' || principal_id WHERE principal_id = ?1",
    )?;
    rename.execute([&principal])?;
    bump_access_revision(conn, now)?;
    Ok(true)
}

fn purge_agent_children(
    conn: &Connection,
    now: i64,
    catalog: &mut CatalogUsage,
) -> rusqlite::Result<bool> {
    let Some(principal) = purging_principal(conn)? else {
        return Ok(false);
    };
    let mut tokens = conn.prepare_cached(
        "DELETE FROM auth_tokens WHERE token_id IN (
             SELECT token_id FROM auth_tokens WHERE principal_id = ?1 LIMIT ?2)",
    )?;
    if tokens.execute(params![principal, GC_ROWS])? != 0 {
        return Ok(true);
    }
    // Reserve one row for the revision. Empty batches don't change access.
    let mut grants = conn.prepare_cached(concat!(
        "DELETE FROM grants WHERE grant_id IN (
             SELECT grant_id FROM grants WHERE principal_id = ?1 LIMIT ?2)
         RETURNING ",
        grant_bytes!()
    ))?;
    let mut removed = false;
    for bytes in grants.query_map(params![principal, GC_ROWS - 1], |row| row.get::<_, u64>(0))? {
        catalog.release(bytes?)?;
        removed = true;
    }
    if removed
        || conn
            .prepare_cached(
                "DELETE FROM account_bindings WHERE rowid IN (
             SELECT rowid FROM account_bindings WHERE principal_id = ?1 LIMIT ?2)",
            )?
            .execute(params![principal, GC_ROWS - 1])?
            != 0
    {
        bump_access_revision(conn, now)?;
        return Ok(true);
    }
    let mut delete = conn.prepare_cached("DELETE FROM principals WHERE principal_id = ?1")?;
    if delete.execute([&principal])? != 0 {
        bump_access_revision(conn, now)?;
    }
    Ok(false)
}

fn incremental_vacuum(conn: &Connection) -> rusqlite::Result<()> {
    conn.pragma(None, "incremental_vacuum", 64, |_| Ok(()))
}

fn wal_bytes(path: &Path) -> io::Result<u64> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(metadata.len()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
#[path = "maintenance_tests.rs"]
mod tests;
