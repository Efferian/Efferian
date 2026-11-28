use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

use efferian_protocol::{ExecutionId, PrincipalId};
use futures_util::{StreamExt, stream::FuturesUnordered};
use http::{HeaderName, HeaderValue};
use rmcp::model::{CancelledNotificationParam, RequestId};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

use crate::execution::invoke::recheck_upstream;
use crate::storage::{StorageClock, StorageHandle};

use super::pool::{ClientPeer, PoolLease, lock};
use super::{
    InvokePermit, PolicyEpoch, UpstreamCancellation, UpstreamCredential,
    UpstreamDispatchError as Failure, UpstreamKey,
};

pub(super) struct PolicyWatch {
    pub storage: StorageHandle,
    pub clock: Arc<dyn StorageClock>,
    pub invalidations: AtomicU64,
}

impl PolicyWatch {
    pub fn epoch(&self) -> PolicyEpoch {
        (
            self.storage.revocation_epoch(),
            self.invalidations.load(Ordering::Acquire),
        )
    }

    fn live(&self, expires_at: Option<i64>) -> bool {
        expires_at.is_none_or(|expiry| self.clock.wall_now_ms() < expiry)
    }

    async fn revalidate_invoke(
        &self,
        permit: Arc<InvokePermit>,
        key: UpstreamKey,
    ) -> Result<(), Failure> {
        let clock = Arc::clone(&self.clock);
        self.storage
            .read_snapshot(move |conn| recheck_upstream(conn, &permit, key, clock.wall_now_ms()))
            .await
            .map_err(|_| Failure::Unavailable)
    }
}

pub(super) struct ConnectionSpec {
    pub key: UpstreamKey,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub auth: Option<UpstreamCredential>,
    pub dependent: Option<PrincipalId>,
    pub authorization: BootstrapAuthorization,
}

#[derive(Clone)]
pub(super) enum BootstrapAuthorization {
    Invoke(Arc<InvokePermit>),
    Discover(DiscoveryPermit),
}

impl BootstrapAuthorization {
    pub fn discovery(&self) -> Option<DiscoveryPermit> {
        match self {
            Self::Invoke(_) => None,
            Self::Discover(permit) => Some(*permit),
        }
    }

    pub fn epoch(&self) -> PolicyEpoch {
        match self {
            Self::Invoke(permit) => permit.epoch,
            Self::Discover(permit) => permit.epoch,
        }
    }

    pub fn is_current(&self, policy: &PolicyWatch, checked: PolicyEpoch) -> bool {
        let expiry = match self {
            Self::Invoke(permit) => permit.token_expires_at_ms,
            Self::Discover(permit) => permit.token_expires_at_ms,
        };
        policy.epoch() == checked && policy.live(expiry)
    }

    pub async fn recheck(
        &self,
        policy: &PolicyWatch,
        key: UpstreamKey,
    ) -> Result<PolicyEpoch, Failure> {
        let epoch = policy.epoch();
        match self {
            Self::Invoke(permit) => policy.revalidate_invoke(Arc::clone(permit), key).await?,
            Self::Discover(permit) => permit.check(policy)?,
        }
        Ok(epoch)
    }

    pub fn changed(&self) -> Failure {
        match self {
            Self::Invoke(_) => Failure::Unavailable,
            Self::Discover(_) => Failure::PolicyChanged,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct DiscoveryPermit {
    pub epoch: PolicyEpoch,
    pub token_expires_at_ms: Option<i64>,
}

impl DiscoveryPermit {
    pub fn check(self, policy: &PolicyWatch) -> Result<(), Failure> {
        if policy.epoch() != self.epoch || !policy.live(self.token_expires_at_ms) {
            return Err(Failure::PolicyChanged);
        }
        Ok(())
    }
}

pub(super) struct RequestTracker {
    id: ExecutionId,
    lease: Arc<PoolLease>,
    peer: ClientPeer,
    in_flight: Arc<InFlight>,
    invoke: Option<(Arc<InvokePermit>, UpstreamCancellation)>,
    pub params: Vec<(HeaderName, HeaderValue)>,
    pub(super) resume: super::bounded_http::ResumeRegistration,
    stopped: Arc<AtomicBool>,
    handed_off: Arc<AtomicBool>,
    terminal: AtomicBool,
    response_bytes: AtomicUsize,
    resumes: AtomicUsize,
    failure: Mutex<Option<Failure>>,
    stream_rejected: CancellationToken,
}

impl RequestTracker {
    pub fn new(
        id: ExecutionId,
        lease: Arc<PoolLease>,
        peer: ClientPeer,
        in_flight: Arc<InFlight>,
        invoke: Option<(Arc<InvokePermit>, UpstreamCancellation)>,
        params: Vec<(HeaderName, HeaderValue)>,
    ) -> Arc<Self> {
        let handed_off = invoke
            .as_ref()
            .map_or_else(Arc::default, |(_, cancellation)| {
                Arc::clone(&cancellation.handed_off)
            });
        Arc::new(Self {
            id,
            lease,
            peer,
            in_flight,
            invoke,
            params,
            resume: Default::default(),
            stopped: Arc::default(),
            handed_off,
            terminal: AtomicBool::new(false),
            response_bytes: AtomicUsize::new(0),
            resumes: AtomicUsize::new(0),
            failure: Mutex::new(None),
            stream_rejected: CancellationToken::new(),
        })
    }

    pub fn record(&self, failure: Failure) {
        lock(&self.failure).get_or_insert(failure);
    }

    pub fn resume_key(&self) -> ExecutionId {
        self.id
    }

    pub fn stream_rejection(&self) -> &CancellationToken {
        &self.stream_rejected
    }

    pub fn reject_stream(&self) {
        if self.completed() {
            return;
        }
        self.record(Failure::InvalidResponse);
        self.stop_resume();
        self.stream_rejected.cancel();
    }

    pub fn stop_resume(&self) {
        self.stopped.store(true, Ordering::Release);
        self.resume.clear(self);
    }

    pub fn received(&self, bytes: usize) {
        self.response_bytes.store(bytes, Ordering::Release);
        self.terminal.store(true, Ordering::Release);
        self.stop_resume();
    }

    #[cfg(test)]
    pub async fn pause_after_wire_reply(&self) {
        if let Some((_, cancellation)) = &self.invoke {
            cancellation.after_wire_reply.wait_if_armed().await;
        }
    }

    pub fn response_bytes(&self) -> usize {
        self.response_bytes.load(Ordering::Acquire)
    }

    pub fn try_resume(&self) -> bool {
        self.can_resume() && self.resumes.fetch_add(1, Ordering::Relaxed) < 2
    }

    pub fn recorded_failure(&self) -> Option<Failure> {
        *lock(&self.failure)
    }

    pub fn can_resume(&self) -> bool {
        !self.stopped.load(Ordering::Acquire) && lock(&self.failure).is_none()
    }

    pub fn completed(&self) -> bool {
        self.terminal.load(Ordering::Acquire)
    }

    pub fn failure(&self) -> Failure {
        (*lock(&self.failure)).unwrap_or_else(|| {
            if self.handed_off.load(Ordering::Acquire) {
                Failure::Disconnected
            } else {
                Failure::Unavailable
            }
        })
    }

    pub async fn handoff(
        &self,
        policy: &PolicyWatch,
        key: UpstreamKey,
        id: &RequestId,
    ) -> Result<(), Failure> {
        let Some((permit, cancellation)) = self.invoke.as_ref() else {
            return self
                .register(id, || {
                    if self.lease.generation().is_retired() {
                        return Err(Failure::PolicyChanged);
                    }
                    Ok(true)
                })?
                .then_some(())
                .ok_or(Failure::PolicyChanged);
        };
        let mut checked_epoch = permit.epoch;
        for attempt in 0..=2 {
            let epoch = policy.epoch();
            if epoch != checked_epoch || !policy.live(permit.token_expires_at_ms) {
                if attempt == 2 {
                    return Err(Failure::Unavailable);
                }
                policy.revalidate_invoke(Arc::clone(permit), key).await?;
                checked_epoch = epoch;
            }
            if self.register(id, || {
                if cancellation.is_cancelled()
                    || self.lease.generation().is_retired()
                    || !policy.live(permit.token_expires_at_ms)
                {
                    return Err(Failure::Unavailable);
                }
                Ok(policy.epoch() == checked_epoch)
            })? {
                return Ok(());
            }
        }
        Err(Failure::Unavailable)
    }

    fn register(
        &self,
        id: &RequestId,
        authorize: impl FnOnce() -> Result<bool, Failure>,
    ) -> Result<bool, Failure> {
        let mut state = lock(&self.in_flight.state);
        if self.stopped.load(Ordering::Acquire) || self.in_flight.stopped.is_cancelled() {
            return Err(Failure::Unavailable);
        }
        if !authorize()? {
            return Ok(false);
        }
        let capacity = Arc::clone(&self.in_flight.capacity)
            .try_acquire_owned()
            .map_err(|_| Failure::Unavailable)?;
        if self.handed_off.swap(true, Ordering::AcqRel) {
            return Err(Failure::Unavailable);
        }
        state.requests.insert(
            self.id,
            InFlightEntry {
                _capacity: capacity,
                _lease: Arc::clone(&self.lease),
                stopped: Arc::clone(&self.stopped),
                peer: self.peer.clone(),
                sdk_id: id.clone(),
            },
        );
        Ok(true)
    }

    pub fn guard(self: &Arc<Self>) -> RequestGuard {
        RequestGuard(Some(Arc::clone(self)))
    }
}

impl Drop for RequestTracker {
    fn drop(&mut self) {
        self.resume.clear(self);
    }
}

pub(super) struct RequestGuard(Option<Arc<RequestTracker>>);

impl RequestGuard {
    pub fn finish(mut self) {
        if let Some(tracker) = self.0.take() {
            tracker.stop_resume();
            lock(&tracker.in_flight.state).requests.remove(&tracker.id);
        }
    }
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        let Some(tracker) = self.0.take() else { return };
        // Fence a late SDK handoff before looking for its registered request.
        tracker.stop_resume();
        if tracker.completed()
            || tracker.invoke.as_ref().is_some_and(|(_, cancellation)| {
                cancellation.is_cancelled() && !cancellation.is_execution_cancelled()
            })
        {
            lock(&tracker.in_flight.state).requests.remove(&tracker.id);
        } else {
            tracker.in_flight.cancel_once(tracker.id);
        }
    }
}

#[derive(Default)]
struct InFlightState {
    requests: HashMap<ExecutionId, InFlightEntry>,
    pending: VecDeque<InFlightEntry>,
}

pub(super) struct InFlight {
    state: Mutex<InFlightState>,
    changed: Notify,
    stopped: CancellationToken,
    capacity: Arc<Semaphore>,
}

struct InFlightEntry {
    _capacity: OwnedSemaphorePermit,
    _lease: Arc<PoolLease>,
    stopped: Arc<AtomicBool>,
    peer: ClientPeer,
    sdk_id: RequestId,
}

impl InFlight {
    pub fn new(capacity: usize) -> Arc<Self> {
        let requests = Arc::new(Self {
            state: Mutex::default(),
            changed: Notify::new(),
            stopped: CancellationToken::new(),
            capacity: Arc::new(Semaphore::new(capacity)),
        });
        tokio::spawn(Arc::clone(&requests).send_cancellations());
        requests
    }

    pub fn cancel_once(&self, id: ExecutionId) {
        let mut state = lock(&self.state);
        if let Some(entry) = state.requests.remove(&id) {
            entry.stopped.store(true, Ordering::Release);
            if !self.stopped.is_cancelled() {
                state.pending.push_back(entry);
                self.changed.notify_one();
            }
        }
    }

    pub fn stop(&self) {
        self.stopped.cancel();
        let mut state = lock(&self.state);
        state.requests.clear();
        state.pending.clear();
    }

    async fn send_cancellations(self: Arc<Self>) {
        let mut sends = FuturesUnordered::new();
        loop {
            let changed = self.changed.notified();
            let queued = std::mem::take(&mut lock(&self.state).pending);
            for entry in queued {
                sends.push(async move {
                    let _ = entry
                        .peer
                        .notify_cancelled(CancelledNotificationParam::new(
                            Some(entry.sdk_id.clone()),
                            Some("execution cancelled".to_owned()),
                        ))
                        .await;
                    drop(entry);
                });
            }
            tokio::select! {
                biased;
                () = self.stopped.cancelled() => return,
                () = changed => {}
                _ = sends.next(), if !sends.is_empty() => {}
            }
        }
    }
}
