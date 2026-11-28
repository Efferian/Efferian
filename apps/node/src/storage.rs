mod lifecycle;

use std::thread;

use efferian_protocol::{
    ExecuteResPayload, ExecutionId, HubId, NodeId, TerminalExecutionState, error_codes,
};
use rusqlite::{Connection, OptionalExtension, params};
use tokio::sync::{mpsc, oneshot};
use url::Url;

use crate::{Error, now_ms};

pub(crate) use lifecycle::checkpoint;
pub(crate) use lifecycle::open_validated_writer;
pub use lifecycle::{LockedState, create_staged, inspect, open_existing};

pub(crate) const UNACKED_TTL_MS: i64 = 86_400_000;
const ACKED_TTL_MS: i64 = 3_600_000;
pub const DEFAULT_MAX_PAGE_COUNT: u32 = 65_536;
pub(crate) const MAX_PAGE_COUNT: u32 = 1_073_741_822;

#[derive(Clone, Debug)]
pub struct Identity {
    pub node_id: NodeId,
    pub hub_id: HubId,
    pub hub_url: Url,
}

type Operation = Box<dyn FnOnce(&mut Connection) + Send>;

pub(crate) struct Store {
    queue: mpsc::Sender<Operation>,
    thread: thread::JoinHandle<Result<(), Error>>,
}

#[derive(PartialEq, Eq)]
pub(crate) enum Reservation {
    Reserved,
    Pressure,
}

impl Store {
    pub fn start(mut conn: Connection) -> Result<Self, Error> {
        let (queue, mut commands) = mpsc::channel::<Operation>(16);
        let thread = thread::Builder::new().name("node-storage".into()).spawn(move || {
            let result = (|| {
                conn.execute(
                    "UPDATE execution_receipts
                     SET state='unknown', error_code=?1, error_message='node restarted before receipt acknowledgement',
                         finished_at_ms=?2 WHERE state='running'",
                    params![error_codes::NODE_RESTARTED, now_ms()],
                )?;
                collect(&conn)?;
                while let Some(operation) = commands.blocking_recv() {
                    operation(&mut conn);
                }
                Ok(())
            })();
            result.and(lifecycle::checkpoint(&conn))
        })?;
        Ok(Self { queue, thread })
    }

    pub async fn call<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut Connection) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        let (reply, result) = oneshot::channel();
        self.queue
            .send(Box::new(move |conn| {
                let _ = reply.send(operation(conn));
            }))
            .await
            .map_err(|_| Error::Invalid("Node database worker stopped"))?;
        result
            .await
            .map_err(|_| Error::Invalid("Node database worker stopped"))?
    }

    pub async fn close(self) -> Result<(), Error> {
        drop(self.queue);
        tokio::task::spawn_blocking(move || self.thread.join())
            .await
            .map_err(|_| Error::Invalid("cannot join Node database worker"))?
            .map_err(|_| Error::Invalid("Node database worker panicked"))?
    }
}

pub(crate) fn contains(conn: &Connection, execution_id: ExecutionId) -> Result<bool, Error> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM execution_receipts WHERE execution_id=?1)",
        [execution_id.to_string()],
        |row| row.get(0),
    )?)
}

pub(crate) fn reserve(
    conn: &mut Connection,
    id: ExecutionId,
    started: i64,
) -> Result<Reservation, Error> {
    if pressure(conn, 75)? {
        collect(conn)?;
    }
    if pressure(conn, 85)? {
        return Ok(Reservation::Pressure);
    }
    conn.execute(
        "INSERT INTO execution_receipts(execution_id,state,started_at_ms,expires_at_ms)
         VALUES (?1,'running',?2,?3)",
        params![
            id.to_string(),
            started,
            started.saturating_add(UNACKED_TTL_MS)
        ],
    )?;
    maintain_after_commit(conn);
    Ok(Reservation::Reserved)
}

pub(crate) fn acknowledge(
    conn: &mut Connection,
    receipts: &[ExecuteResPayload],
) -> Result<(), Error> {
    let tx = conn.transaction()?;
    {
        let mut update = tx.prepare(
            "UPDATE execution_receipts SET state=?2, exit_code=?3, error_code=?4, error_message=?5,
                 truncated=?6, acked_by_hub=1, finished_at_ms=?7, expires_at_ms=min(expires_at_ms,?8)
             WHERE execution_id=?1 AND acked_by_hub=0",
        )?;
        let expiry = now_ms().saturating_add(ACKED_TTL_MS);
        for result in receipts {
            update.execute(params![
                result.execution_id.to_string(),
                terminal_name(result.state),
                result.exit_code,
                result.error_code,
                result.error_message,
                result.truncated,
                result.finished_at_ms,
                expiry
            ])?;
        }
    }
    tx.commit()?;
    maintain_after_commit(conn);
    Ok(())
}

pub(crate) fn recovered_count(conn: &Connection) -> Result<u32, Error> {
    Ok(conn.query_row(
        "SELECT count(*) FROM execution_receipts WHERE acked_by_hub=0 AND state!='running' AND expires_at_ms>?1",
        [now_ms()],
        |row| row.get(0),
    )?)
}

pub(crate) fn recovered_after(
    conn: &Connection,
    cursor: i64,
) -> Result<Option<(i64, ExecuteResPayload)>, Error> {
    conn.query_row(
        "SELECT rowid,execution_id,state,exit_code,error_code,error_message,truncated,finished_at_ms
         FROM execution_receipts WHERE acked_by_hub=0 AND state!='running' AND rowid>?1
             AND expires_at_ms>?2 ORDER BY rowid LIMIT 1",
        params![cursor, now_ms()], |row| Ok((
            row.get::<_, i64>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?,
            row.get(3)?, row.get(4)?, row.get(5)?, row.get(6)?, row.get(7)?,
        )),
    ).optional()?.map(|(rowid, id, state, exit_code, error_code, error_message, truncated, finished_at_ms)| {
        Ok((rowid, ExecuteResPayload {
            execution_id: id.parse().map_err(|_| Error::Invalid("invalid execution ID on disk"))?,
            state: serde::Deserialize::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(&state)).map_err(|_| Error::Invalid("invalid receipt state on disk"))?,
            effect_may_have_occurred: true,
            exit_code, error_code, error_message, truncated, finished_at_ms,
            http_status: None, stdout_b64: None, stderr_b64: None, output_discarded_reason: None,
        }))
    }).transpose()
}

pub(crate) fn expire_completed(
    conn: &mut Connection,
    ids: &[ExecutionId],
    now: i64,
) -> Result<(), Error> {
    let tx = conn.transaction()?;
    {
        let mut settle = tx.prepare_cached(
            "UPDATE execution_receipts SET state='unknown', finished_at_ms=?2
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
        if pressure(conn, 75)? {
            collect(conn)?;
        }
        Ok(())
    })() {
        eprintln!("Node receipt maintenance failed: {error}");
    }
}

pub(crate) fn collect(conn: &Connection) -> Result<(), Error> {
    conn.execute(
        "DELETE FROM execution_receipts WHERE execution_id IN (
            SELECT execution_id FROM execution_receipts WHERE expires_at_ms<=?1 AND state!='running'
            ORDER BY expires_at_ms LIMIT 500)",
        [now_ms()],
    )?;
    if pressure(conn, 75)? {
        conn.execute(
            "DELETE FROM execution_receipts WHERE execution_id IN (
                SELECT execution_id FROM execution_receipts WHERE acked_by_hub=1 AND state!='running'
                ORDER BY expires_at_ms LIMIT 500)", [],
        )?;
    }
    conn.prepare("PRAGMA incremental_vacuum(32)")?
        .query([])?
        .mapped(|_| Ok(()))
        .try_for_each(|row| row)?;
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
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct Dir(PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn reserve_protects_ack_writes_and_pressure_cleanup_never_evicts_running() -> TestResult {
        let temp = Dir(std::env::temp_dir().join(format!("efferian-pressure-{}", NodeId::new())));
        let state = LockedState::acquire(&temp.0, true)?;
        let id = Identity {
            node_id: NodeId::new(),
            hub_id: HubId::new(),
            hub_url: efferian_protocol::parse_hub_base_url("http://localhost:8080", false)?,
        };
        create_staged(&state, &id, 64)?;
        let (mut conn, _) = open_existing(&state, 64)?;
        let running = ExecutionId::new();
        assert!(matches!(
            reserve(&mut conn, running, 0)?,
            Reservation::Reserved
        ));
        let finished = ExecutionId::new();
        assert!(matches!(
            reserve(&mut conn, finished, now_ms())?,
            Reservation::Reserved
        ));
        let deadline = now_ms().saturating_add(UNACKED_TTL_MS);
        while !pressure(&conn, 85)? {
            conn.execute(
                "INSERT INTO execution_receipts(execution_id,state,error_message,started_at_ms,expires_at_ms)
                VALUES (?1,'unknown',?2,1,?3)",
                params![ExecutionId::new().to_string(), "x".repeat(512), deadline],
            )?;
        }
        assert!(matches!(
            reserve(&mut conn, ExecutionId::new(), now_ms())?,
            Reservation::Pressure
        ));
        assert!(contains(&conn, running)?);
        conn.execute(
            "UPDATE execution_receipts SET acked_by_hub=1 WHERE state='unknown'",
            [],
        )?;
        let acked = crate::executor::Completed::with_fixture_stdout(finished, 0).metadata;
        acknowledge(&mut conn, &[acked])?;
        assert!(contains(&conn, running)?);
        assert!(!contains(&conn, finished)?);
        assert!(!pressure(&conn, 75)?);
        assert!(matches!(
            reserve(&mut conn, ExecutionId::new(), now_ms())?,
            Reservation::Reserved
        ));
        Ok(())
    }
}
