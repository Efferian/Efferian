mod lifecycle;

use std::{collections::HashSet, thread};

use efferian_protocol::{
    ExecuteResPayload, ExecutionId, HistoryId, HubId, NodeId, OutputLossReason, RequestKey,
    TerminalExecutionState, error_codes,
};
use rusqlite::{Connection, Row, params};
use tokio::sync::{mpsc, oneshot};
use url::Url;

use crate::{Error, now_ms};

pub(crate) use lifecycle::checkpoint;
pub(crate) use lifecycle::open_validated_writer;
pub(crate) use lifecycle::verify_writer_path;
pub use lifecycle::{LockedState, create_staged, inspect, open_existing};

pub(crate) use efferian_protocol::RECEIPT_DELIVERY_MS as UNACKED_TTL_MS;
const ACKED_TTL_MS: i64 = 3_600_000;
const INVALID_RECEIPT: &str = "invalid stored receipt metadata";
pub const DEFAULT_MAX_PAGE_COUNT: u32 = 65_536;
pub(crate) const MAX_PAGE_COUNT: u32 = 1_073_741_822;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub node_id: NodeId,
    pub hub_id: HubId,
    pub history_id: HistoryId,
    pub hub_url: Url,
}

type Operation = Box<dyn FnOnce(&mut Connection) + Send>;

pub(crate) struct Store {
    queue: mpsc::Sender<Operation>,
    done: oneshot::Receiver<Result<(), Error>>,
    thread: thread::JoinHandle<()>,
}

impl Store {
    pub async fn start(mut conn: Connection) -> Result<Self, Error> {
        let (queue, mut commands) = mpsc::channel::<Operation>(16);
        let (ready, initialized) = oneshot::channel();
        let (done_tx, done) = oneshot::channel();
        let thread = thread::Builder::new()
            .name("node-storage".into())
            .spawn(move || {
                let init = (|| -> Result<(), Error> {
                    conn.execute(
                        "UPDATE execution_receipts
                         SET state='unknown', error_code=?1, loss_reason='node_restarted',
                             effect_may_have_occurred=1, finished_at_ms=?2
                         WHERE acked_by_hub=0 AND state='running'",
                        params![error_codes::NODE_RESTARTED, now_ms()],
                    )?;
                    collect(&mut conn, &[])
                })();
                let result = match init {
                    Ok(()) => {
                        let _ = ready.send(());
                        while let Some(operation) = commands.blocking_recv() {
                            operation(&mut conn);
                        }
                        let checkpoint = lifecycle::checkpoint(&conn);
                        let closed = conn.close().map_err(|(_, error)| Error::Sqlite(error));
                        checkpoint.and(closed)
                    }
                    Err(error) => {
                        drop(conn);
                        Err(error)
                    }
                };
                let _ = done_tx.send(result);
            })?;
        let store = Self {
            queue,
            done,
            thread,
        };
        if initialized.await.is_err() {
            store.close().await?;
            return Err(Error::Invalid("Node database worker failed to initialize"));
        }
        Ok(store)
    }

    pub fn try_enqueue(&self, operation: impl FnOnce(&mut Connection) + Send + 'static) -> bool {
        self.queue.try_send(Box::new(operation)).is_ok()
    }

    #[cfg(test)]
    pub fn queued_ops(&self) -> usize {
        self.queue.max_capacity() - self.queue.capacity()
    }

    pub async fn reserve(&self) -> Result<StorePermit<'_>, Error> {
        let permit = self
            .queue
            .reserve()
            .await
            .map_err(|_| Error::Invalid("Node database worker stopped"))?;
        Ok(StorePermit { permit })
    }

    pub async fn call<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut Connection) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        self.reserve()
            .await?
            .send(operation)
            .await
            .map_err(|_| Error::Invalid("Node database worker stopped"))?
    }

    pub async fn close(self) -> Result<(), Error> {
        drop(self.queue);
        let result = self.done.await;
        let _ = self.thread.join();
        result.map_err(|_| Error::Invalid("Node database worker panicked"))?
    }
}

pub(crate) struct StorePermit<'a> {
    permit: mpsc::Permit<'a, Operation>,
}

impl StorePermit<'_> {
    pub fn send<T: Send + 'static>(
        self,
        operation: impl FnOnce(&mut Connection) -> Result<T, Error> + Send + 'static,
    ) -> oneshot::Receiver<Result<T, Error>> {
        let (reply, result) = oneshot::channel();
        self.permit.send(Box::new(move |conn| {
            let _ = reply.send(operation(conn));
        }));
        result
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Lookup {
    Missing,
    Collision,
    /// An exact reservation with no receipt to replay from disk.
    Known,
    Pending(ExecuteResPayload, i64),
}

// Each side of the OR is unique. An exact match cannot coexist with
// a collision, and if the two keys name different rows either suffices.
const LOOKUP_RECEIPT: &str = "
    SELECT *, execution_id=?1 AND origin_history_id=?2
              AND caller_principal_id=?3 AND request_id=?4 AS exact
    FROM execution_receipts
    WHERE execution_id=?1
       OR (origin_history_id=?2 AND caller_principal_id=?3 AND request_id=?4)
    LIMIT 1";

pub(crate) fn lookup(
    conn: &Connection,
    id: ExecutionId,
    key: RequestKey,
    now: i64,
) -> Result<Lookup, Error> {
    let mut statement = conn.prepare_cached(LOOKUP_RECEIPT)?;
    let mut rows = statement.query(receipt_ids(id, key))?;
    let Some(row) = rows.next()? else {
        return Ok(Lookup::Missing);
    };
    if !row.get::<_, bool>("exact")? {
        return Ok(Lookup::Collision);
    }
    let expires = row.get("expires_at_ms")?;
    if row.get::<_, bool>("acked_by_hub")?
        || expires <= now
        || row.get::<_, String>("state")? == "running"
    {
        return Ok(Lookup::Known);
    }
    Ok(Lookup::Pending(read_receipt(row)?, expires))
}

fn receipt_ids(id: ExecutionId, key: RequestKey) -> [String; 4] {
    [
        id.to_string(),
        key.origin_history_id.to_string(),
        key.caller_principal_id.to_string(),
        key.request_id.to_string(),
    ]
}

pub(crate) fn has_receipt_capacity(
    conn: &mut Connection,
    protected: &[ExecutionId],
) -> Result<bool, Error> {
    if pressure(conn, 75)? {
        collect(conn, protected)?;
        return Ok(!pressure(conn, 85)?);
    }
    Ok(true)
}

// The runtime serializes admission and insertion for each new execution.
// Return the exact persisted deadline for RAM replay, including the time
// allowed for the action itself, cleanup and one full day for delivery.
pub(crate) fn insert_running(
    conn: &Connection,
    id: ExecutionId,
    key: RequestKey,
    started: i64,
    runtime_ms: u64,
) -> Result<i64, Error> {
    let expires = efferian_protocol::execution_deadline_ms(started, runtime_ms)
        .saturating_add(UNACKED_TTL_MS);
    reserve(conn, id, key, started, expires, None)
}

pub(crate) fn reject(conn: &Connection, result: &ExecuteResPayload) -> Result<i64, Error> {
    reserve(
        conn,
        result.execution_id,
        result.request_key,
        result.finished_at_ms,
        result.finished_at_ms.saturating_add(UNACKED_TTL_MS),
        Some(rejection_code(result)?),
    )
}

fn reserve(
    conn: &Connection,
    id: ExecutionId,
    key: RequestKey,
    started: i64,
    expires: i64,
    rejection: Option<&str>,
) -> Result<i64, Error> {
    let [id, history, caller, request] = receipt_ids(id, key);
    let (state, effect, finished) = match rejection {
        None => ("running", None, None),
        Some(_) => ("failed", Some(false), Some(started)),
    };
    let inserted = conn
        .prepare_cached(
            "INSERT INTO execution_receipts(
                 execution_id,origin_history_id,caller_principal_id,request_id,
                 state,error_code,effect_may_have_occurred,started_at_ms,finished_at_ms,expires_at_ms)
             SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10 FROM node_meta
             WHERE id=1 AND history_id=?2",
        )?
        .execute(params![
            id,
            history,
            caller,
            request,
            state,
            rejection,
            effect,
            started,
            finished,
            expires
        ])?;
    if inserted != 1 {
        return Err(Error::Invalid(
            "receipt history does not match Node registration",
        ));
    }
    maintain_after_commit(conn);
    Ok(expires)
}

fn rejection_code(result: &ExecuteResPayload) -> Result<&str, Error> {
    if result.state != TerminalExecutionState::Failed || result.effect_may_have_occurred {
        return Err(Error::Invalid("invalid pre-start rejection"));
    }
    result
        .error_code
        .as_deref()
        .ok_or(Error::Invalid("missing rejection reason"))
}

pub(crate) fn reject_running(conn: &Connection, result: &ExecuteResPayload) -> Result<(), Error> {
    let [id, history, caller, request] = receipt_ids(result.execution_id, result.request_key);
    let changed = conn
        .prepare_cached(
            "UPDATE execution_receipts
             SET state='failed', error_code=?5, effect_may_have_occurred=0, finished_at_ms=?6
             WHERE execution_id=?1 AND origin_history_id=?2 AND caller_principal_id=?3
                 AND request_id=?4 AND state='running'",
        )?
        .execute(params![
            id,
            history,
            caller,
            request,
            rejection_code(result)?,
            result.finished_at_ms
        ])?;
    if changed != 1 {
        return Err(Error::Invalid("no matching running reservation"));
    }
    maintain_after_commit(conn);
    Ok(())
}

/// Persist a batch of pre-start failures in one SQLite transaction, skipping
/// rows that were already settled earlier without aborting the batch.
pub(crate) fn reject_running_batch(
    conn: &mut Connection,
    receipts: &[ExecuteResPayload],
) -> Result<(), Error> {
    if receipts.is_empty() {
        return Ok(());
    }
    let tx = conn.transaction()?;
    let mut updated = 0usize;
    {
        let mut statement = tx.prepare_cached(
            "UPDATE execution_receipts
             SET state='failed', error_code=?5, effect_may_have_occurred=0, finished_at_ms=?6
             WHERE execution_id=?1 AND origin_history_id=?2 AND caller_principal_id=?3
                 AND request_id=?4 AND state='running'",
        )?;
        for result in receipts {
            let [id, history, caller, request] =
                receipt_ids(result.execution_id, result.request_key);
            updated += statement.execute(params![
                id,
                history,
                caller,
                request,
                rejection_code(result)?,
                result.finished_at_ms
            ])?;
        }
    }
    tx.commit()?;
    if updated > 0 {
        maintain_after_commit(conn);
    }
    Ok(())
}

pub(crate) fn acknowledge(
    conn: &mut Connection,
    receipts: &[ExecuteResPayload],
) -> Result<(), Error> {
    let tx = conn.transaction()?;
    {
        let mut update = tx.prepare_cached(
            "UPDATE execution_receipts
             SET state=?5, exit_code=?6, http_status=?7, error_code=?8, loss_reason=?9,
                 effect_may_have_occurred=?10, finished_at_ms=?11, acked_by_hub=1,
                 expires_at_ms=min(expires_at_ms,?12)
             WHERE execution_id=?1 AND origin_history_id=?2 AND caller_principal_id=?3
                 AND request_id=?4 AND acked_by_hub=0",
        )?;
        let expiry = now_ms().saturating_add(ACKED_TTL_MS);
        for result in receipts {
            let [id, history, caller, request] =
                receipt_ids(result.execution_id, result.request_key);
            let changed = update.execute(params![
                id,
                history,
                caller,
                request,
                terminal_name(result.state),
                result.exit_code,
                result.http_status,
                result.error_code,
                result.loss_reason.map(|reason| match reason {
                    OutputLossReason::RamCap => "ram_cap",
                    OutputLossReason::NodeRestarted => "node_restarted",
                }),
                result.effect_may_have_occurred,
                result.finished_at_ms,
                expiry
            ])?;
            if changed != 1 {
                return Err(Error::Invalid("no matching receipt for acknowledgement"));
            }
        }
    }
    tx.commit()?;
    maintain_after_commit(conn);
    Ok(())
}

// A local stop must also account for reservations and expired rows that
// the bounded replay snapshot deliberately omits.
pub(crate) fn has_unacknowledged(conn: &mut Connection) -> Result<bool, Error> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM execution_receipts WHERE acked_by_hub=0)",
        [],
        |row| row.get(0),
    )?)
}

pub(crate) fn recovered_count(conn: &Connection, now: i64) -> Result<u32, Error> {
    Ok(conn.query_row(
        "SELECT count(*) FROM execution_receipts
         WHERE acked_by_hub=0 AND state!='running' AND expires_at_ms>?1",
        [now],
        |row| row.get(0),
    )?)
}

const NEXT_RECEIPT: &str = "
    SELECT rowid,execution_id,origin_history_id,caller_principal_id,request_id,
           state,exit_code,http_status,error_code,loss_reason,effect_may_have_occurred,
           started_at_ms,finished_at_ms
    FROM execution_receipts
    WHERE acked_by_hub=0 AND state!='running' AND rowid>?1 AND expires_at_ms>?2
    ORDER BY rowid LIMIT 1";

pub(crate) fn recovered_after(
    conn: &Connection,
    cursor: i64,
    now: i64,
) -> Result<Option<(i64, ExecuteResPayload)>, Error> {
    let mut statement = conn.prepare_cached(NEXT_RECEIPT)?;
    let mut rows = statement.query([cursor, now])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    // A fresh connection would fail on the same malformed receipt.
    let receipt = read_receipt(row).map_err(|_| Error::Fatal(INVALID_RECEIPT))?;
    Ok(Some((row.get(0)?, receipt)))
}

fn read_receipt(row: &Row<'_>) -> Result<ExecuteResPayload, Error> {
    fn parse<T: serde::de::DeserializeOwned>(value: &str) -> Result<T, Error> {
        T::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(value))
            .map_err(|_| Error::Invalid(INVALID_RECEIPT))
    }
    fn parse_canonical<T>(value: String) -> Result<T, Error>
    where
        T: serde::de::DeserializeOwned + std::fmt::Display,
    {
        let parsed: T = parse(&value)?;
        if parsed.to_string() != value {
            return Err(Error::Invalid(INVALID_RECEIPT));
        }
        Ok(parsed)
    }
    let loss_reason = row
        .get::<_, Option<String>>("loss_reason")?
        .as_deref()
        .map(parse)
        .transpose()?;
    let receipt = ExecuteResPayload {
        execution_id: parse_canonical(row.get("execution_id")?)?,
        request_key: RequestKey {
            origin_history_id: parse_canonical(row.get("origin_history_id")?)?,
            caller_principal_id: parse_canonical(row.get("caller_principal_id")?)?,
            request_id: parse_canonical(row.get("request_id")?)?,
        },
        state: parse(&row.get::<_, String>("state")?)?,
        effect_may_have_occurred: row.get("effect_may_have_occurred")?,
        exit_code: row.get("exit_code")?,
        http_status: row.get("http_status")?,
        error_code: row.get("error_code")?,
        error_message: None,
        finished_at_ms: row.get("finished_at_ms")?,
        // Only pre-start refusals and interrupted reservations replay from
        // disk. Neither can vouch for a captured stream after a restart.
        stdout_truncated: false,
        stderr_truncated: false,
        body_truncation_reason: None,
        truncated: loss_reason.is_some(),
        loss_reason,
        stdout_b64: None,
        stderr_b64: None,
    };
    receipt
        .decode_and_validate_output(0)
        .map_err(|_| Error::Invalid(INVALID_RECEIPT))?;
    Ok(receipt)
}

pub(crate) fn expire_completed(
    conn: &mut Connection,
    ids: &[ExecutionId],
    now: i64,
) -> Result<(), Error> {
    let tx = conn.transaction()?;
    {
        let mut settle = tx.prepare_cached(
            "UPDATE execution_receipts SET state='unknown', finished_at_ms=?2, effect_may_have_occurred=1
             WHERE execution_id=?1 AND expires_at_ms<=?2 AND state='running' AND acked_by_hub=0",
        )?;
        let mut delete = tx.prepare_cached(
            "DELETE FROM execution_receipts WHERE execution_id=?1 AND expires_at_ms<=?2 AND state!='running'",
        )?;
        // Only IDs in the runtime's completed set may leave running here.
        // Ordinary GC never removes a running reservation.
        for id in ids {
            let id = id.to_string();
            settle.execute(params![id, now])?;
            delete.execute(params![id, now])?;
        }
    }
    tx.commit()?;
    Ok(())
}

fn pressure(conn: &Connection, percent: u64) -> Result<bool, Error> {
    let pages: u64 = conn.pragma_query_value(None, "page_count", |row| row.get(0))?;
    let free: u64 = conn.pragma_query_value(None, "freelist_count", |row| row.get(0))?;
    let cap: u64 = conn.pragma_query_value(None, "max_page_count", |row| row.get(0))?;
    Ok(pages.saturating_sub(free) * 100 >= cap * percent)
}

fn maintain_after_commit(conn: &Connection) {
    if let Err(error) = (|| -> Result<(), Error> {
        // ACKs may arrive during replay. Keep the unacknowledged snapshot
        // intact and skip unacknowledged rows via the expiry index.
        if pressure(conn, 75)? {
            purge_acknowledged(conn, now_ms().saturating_add(ACKED_TTL_MS))?;
        }
        Ok(())
    })() {
        diagnostic!("Node receipt maintenance failed: {error}");
    }
}

pub(crate) fn collect(conn: &mut Connection, protected: &[ExecutionId]) -> Result<(), Error> {
    let now = now_ms();
    if protected.is_empty() {
        conn.prepare_cached(
            "DELETE FROM execution_receipts WHERE execution_id IN (
                SELECT execution_id FROM execution_receipts
                WHERE expires_at_ms<=?1 AND state!='running'
                ORDER BY expires_at_ms LIMIT 500)",
        )?
        .execute([now])?;
    } else {
        // Keep expired terminal rows that currently hold wire credit, a
        // pending ACK write, or an unsent RAM terminal entry.
        let limit = 500usize.saturating_add(protected.len());
        let candidates: Vec<String> = {
            let mut select = conn.prepare_cached(
                "SELECT execution_id FROM execution_receipts
                 WHERE expires_at_ms<=?1 AND state!='running'
                 ORDER BY expires_at_ms LIMIT ?2",
            )?;
            select
                .query_map(
                    params![now, i64::try_from(limit).unwrap_or(i64::MAX)],
                    |row| row.get(0),
                )?
                .collect::<rusqlite::Result<_>>()?
        };
        let protected_ids: HashSet<String> = protected.iter().map(ToString::to_string).collect();
        let victims: Vec<String> = candidates
            .into_iter()
            .filter(|id| !protected_ids.contains(id))
            .take(500)
            .collect();
        if !victims.is_empty() {
            let tx = conn.transaction()?;
            {
                let mut delete = tx.prepare_cached(
                    "DELETE FROM execution_receipts WHERE execution_id=?1 AND state!='running'",
                )?;
                for id in victims {
                    delete.execute([id])?;
                }
            }
            tx.commit()?;
        }
    }
    if pressure(conn, 75)? {
        // Include older ACKs even if the wall clock moved backwards.
        purge_acknowledged(conn, i64::MAX)?;
    }
    conn.prepare("PRAGMA incremental_vacuum(32)")?
        .query([])?
        .mapped(|_| Ok(()))
        .try_for_each(|row| row)?;
    Ok(())
}

const PURGE_ACKNOWLEDGED: &str = "
    DELETE FROM execution_receipts WHERE execution_id IN (
        SELECT execution_id FROM execution_receipts WHERE acked_by_hub=1 AND expires_at_ms<=?1
        ORDER BY expires_at_ms LIMIT 500)";

fn purge_acknowledged(conn: &Connection, until: i64) -> Result<(), Error> {
    conn.prepare_cached(PURGE_ACKNOWLEDGED)?.execute([until])?;
    Ok(())
}

fn terminal_name(state: TerminalExecutionState) -> &'static str {
    match state {
        TerminalExecutionState::Succeeded => "succeeded",
        TerminalExecutionState::Failed => "failed",
        TerminalExecutionState::Cancelled => "cancelled",
        TerminalExecutionState::TimedOut => "timed_out",
        TerminalExecutionState::Unknown => "unknown",
    }
}

#[cfg(test)]
mod tests;
