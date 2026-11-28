use std::collections::{HashMap, HashSet};
use std::sync::{
    Arc, Mutex, MutexGuard, PoisonError, Weak,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use efferian_protocol::PrincipalId;
use rmcp::model::ProtocolVersion;
use rmcp::service::{
    ClientCacheConfig, ClientLifecycleMode, Peer, RoleClient, serve_client_with_lifecycle_and_ct,
};
use rmcp::transport::common::client_side_sse::ExponentialBackoff;
use rmcp::transport::streamable_http_client::{
    StreamableHttpClientTransport, StreamableHttpClientTransportConfig,
};
use tokio::sync::{Notify, watch};
use tokio_util::sync::CancellationToken;

use crate::egress::EgressClient;

use super::bounded_http::{BootstrapError, BoundedHttpClient};
use super::request::{BootstrapAuthorization, ConnectionSpec, PolicyWatch};
use super::{PolicyEpoch, UpstreamDispatchError as Failure, UpstreamInvalidation, UpstreamKey};

const IDLE_TTL: Duration = Duration::from_secs(600);
const REAP_PERIOD: Duration = Duration::from_secs(30);
const INIT_DEADLINE: Duration = Duration::from_secs(20);
const MAX_DEPENDENTS: usize = 64;
pub(super) const CONTROL_TIMEOUT: Duration = Duration::from_secs(1);

pub(super) type ClientPeer = Peer<RoleClient>;

pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(super) struct UpstreamPool(Arc<PoolInner>);

struct PoolInner {
    config: PoolConfig,
    policy: Arc<PolicyWatch>,
    egress: EgressClient,
    state: Mutex<State>,
    changed: Notify,
    stopped: CancellationToken,
}

pub(super) struct PoolConfig {
    pub max_connections: usize,
    pub max_requests: usize,
}

#[derive(Default)]
struct State {
    next_id: u64,
    keyed: HashMap<UpstreamKey, u64>,
    generations: HashMap<u64, Entry>,
    physical: HashMap<u64, Physical>,
    reserved_drains: HashSet<u64>,
}

struct Physical {
    control: Arc<Generation>,
    draining: bool,
}

struct Entry {
    generation: Arc<Generation>,
    users: usize,
    idle_since: Duration,
    pooled: bool,
    ready: bool,
    dependents: HashSet<PrincipalId>,
    overflow_dependents: bool,
}

pub(super) struct Generation {
    id: u64,
    pool: Weak<PoolInner>,
    key: UpstreamKey,
    pub io_ct: CancellationToken,
    pub delete_ct: CancellationToken,
    retired: AtomicBool,
    result: watch::Sender<Option<Result<ClientPeer, Failure>>>,
}

impl Generation {
    pub fn is_retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    pub fn retire(&self) {
        if let Some(pool) = self.pool.upgrade() {
            lock(&pool.state).retire(self.id);
        }
    }

    pub fn retire_ready(&self) {
        if let Some(pool) = self.pool.upgrade() {
            let mut state = lock(&pool.state);
            if state
                .generations
                .get(&self.id)
                .is_some_and(|entry| entry.ready)
            {
                state.retire(self.id);
            }
        }
    }
}

pub(super) struct PhysicalSlot {
    pool: Weak<PoolInner>,
    id: u64,
}

impl Drop for PhysicalSlot {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.upgrade() {
            let mut state = lock(&pool.state);
            if let Some(slot) = state.physical.remove(&self.id)
                && state
                    .generations
                    .get(&self.id)
                    .is_some_and(|entry| entry.ready)
            {
                slot.control.io_ct.cancel();
                state.retire(self.id);
            }
            pool.changed.notify_waiters();
        }
    }
}

struct DrainReservation {
    pool: Weak<PoolInner>,
    id: u64,
}

impl Drop for DrainReservation {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.upgrade() {
            lock(&pool.state).reserved_drains.remove(&self.id);
            pool.changed.notify_waiters();
        }
    }
}

enum StartSlot {
    Occupied(Arc<PhysicalSlot>),
    AwaitDrain(DrainReservation),
}

pub(super) struct PoolLease(Arc<Generation>);

impl PoolLease {
    pub fn generation(&self) -> &Arc<Generation> {
        &self.0
    }

    pub async fn peer(&self) -> Result<ClientPeer, Failure> {
        let mut rx = self.0.result.subscribe();
        let result = rx
            .wait_for(Option::is_some)
            .await
            .map_err(|_| Failure::Unavailable)?;
        result.clone().ok_or(Failure::Unavailable)?
    }
}

impl Drop for PoolLease {
    fn drop(&mut self) {
        let Some(pool) = self.0.pool.upgrade() else {
            return;
        };
        let mut state = lock(&pool.state);
        let Some(entry) = state.generations.get_mut(&self.0.id) else {
            return;
        };
        entry.users -= 1;
        if entry.users == 0 {
            if !entry.ready || !entry.pooled || self.0.is_retired() {
                state.retire(self.0.id);
            } else if let Ok(now) = pool.policy.clock.monotonic_now() {
                entry.idle_since = now;
            } else {
                state.retire(self.0.id);
            }
        }
    }
}

impl State {
    fn retire(&mut self, id: u64) {
        let Some(entry) = self.generations.get(&id) else {
            return;
        };
        entry.generation.retired.store(true, Ordering::Release);
        let key = entry.generation.key;
        if self.keyed.get(&key) == Some(&id) {
            self.keyed.remove(&key);
        }
        if !entry.ready || entry.users == 0 {
            entry.generation.io_ct.cancel();
            if let Some(physical) = self.physical.get_mut(&id) {
                physical.draining = true;
            }
            self.generations.remove(&id);
        }
    }

    fn occupy(&mut self, generation: &Arc<Generation>) -> Arc<PhysicalSlot> {
        self.physical.insert(
            generation.id,
            Physical {
                control: Arc::clone(generation),
                draining: false,
            },
        );
        Arc::new(PhysicalSlot {
            pool: generation.pool.clone(),
            id: generation.id,
        })
    }

    fn free_capacity(&self, cap: usize) -> bool {
        let reserved = self
            .reserved_drains
            .iter()
            .filter(|id| !self.physical.contains_key(id))
            .count();
        self.physical.len() + reserved < cap
    }

    fn idle_lru(&self) -> Option<u64> {
        self.generations
            .values()
            .filter(|entry| entry.ready && entry.users == 0)
            .min_by_key(|entry| (entry.idle_since, entry.generation.id))
            .map(|entry| entry.generation.id)
    }

    fn reap(&mut self, now: Duration) {
        let expired: Vec<_> = self
            .generations
            .values()
            .filter(|entry| {
                entry.ready && entry.users == 0 && now.saturating_sub(entry.idle_since) >= IDLE_TTL
            })
            .map(|entry| entry.generation.id)
            .collect();
        for id in expired {
            self.retire(id);
        }
    }
}

impl Entry {
    fn depend_on(&mut self, principal: Option<PrincipalId>) {
        if let Some(principal) = principal {
            if self.dependents.len() < MAX_DEPENDENTS {
                self.dependents.insert(principal);
            } else if !self.dependents.contains(&principal) {
                self.overflow_dependents = true;
            }
        }
    }

    fn depends_on(&self, principal: PrincipalId) -> bool {
        self.overflow_dependents || self.dependents.contains(&principal)
    }

    fn affected(&self, change: UpstreamInvalidation) -> bool {
        let key = self.generation.key;
        match change {
            UpstreamInvalidation::Upstream(id) => key.upstream_id == id,
            UpstreamInvalidation::Account(id) => {
                key.account.is_some_and(|(account, _)| account == id)
            }
            UpstreamInvalidation::Binding {
                principal_id,
                upstream_id,
            } => key.upstream_id == upstream_id && self.depends_on(principal_id),
            UpstreamInvalidation::Principal(principal) => self.depends_on(principal),
        }
    }
}

impl UpstreamPool {
    pub fn new(config: PoolConfig, policy: Arc<PolicyWatch>, egress: EgressClient) -> Self {
        let pool = Arc::new(PoolInner {
            config,
            policy,
            egress,
            state: Mutex::default(),
            changed: Notify::new(),
            stopped: CancellationToken::new(),
        });
        tokio::spawn(reap(Arc::downgrade(&pool), pool.stopped.clone()));
        Self(pool)
    }

    // Register the generation before spawning bootstrap. All waiters for the
    // key, including the first one, own the same kind of lease.
    pub fn lease(&self, spec: ConnectionSpec) -> Result<Arc<PoolLease>, Failure> {
        let pool = &self.0;
        let mut state = lock(&pool.state);
        if pool.stopped.is_cancelled() {
            return Err(Failure::Unavailable);
        }
        let now = pool
            .policy
            .clock
            .monotonic_now()
            .map_err(|_| Failure::Unavailable)?;
        state.reap(now);
        let pooled = spec.authorization.discovery().is_none();
        if pooled
            && let Some(id) = state.keyed.get(&spec.key).copied()
            && let Some(entry) = state.generations.get_mut(&id)
        {
            entry.users += 1;
            entry.depend_on(spec.dependent);
            return Ok(Arc::new(PoolLease(Arc::clone(&entry.generation))));
        }
        let id = state.next_id;
        state.next_id = id.checked_add(1).ok_or(Failure::Unavailable)?;
        let generation = Arc::new(Generation {
            id,
            pool: Arc::downgrade(pool),
            key: spec.key,
            io_ct: CancellationToken::new(),
            delete_ct: CancellationToken::new(),
            retired: AtomicBool::new(false),
            result: watch::channel(None).0,
        });
        let slot = if state.free_capacity(pool.config.max_connections) {
            StartSlot::Occupied(state.occupy(&generation))
        } else {
            let draining = state
                .idle_lru()
                .or_else(|| {
                    state
                        .physical
                        .iter()
                        .find(|(id, slot)| slot.draining && !state.reserved_drains.contains(id))
                        .map(|(&id, _)| id)
                })
                .ok_or(Failure::Unavailable)?;
            state.retire(draining);
            state.reserved_drains.insert(draining);
            StartSlot::AwaitDrain(DrainReservation {
                pool: generation.pool.clone(),
                id: draining,
            })
        };
        let mut entry = Entry {
            generation: Arc::clone(&generation),
            pooled,
            ready: false,
            users: 1,
            idle_since: now,
            dependents: HashSet::new(),
            overflow_dependents: false,
        };
        entry.depend_on(spec.dependent);
        state.generations.insert(id, entry);
        if pooled {
            state.keyed.insert(spec.key, id);
        }
        drop(state);
        tokio::spawn(open_generation(Arc::clone(&generation), spec, slot));
        Ok(Arc::new(PoolLease(generation)))
    }

    pub fn invalidate(&self, change: UpstreamInvalidation) {
        let mut state = lock(&self.0.state);
        let affected: Vec<_> = state
            .generations
            .values()
            .filter(|entry| entry.affected(change))
            .map(|entry| entry.generation.id)
            .collect();
        for id in affected {
            state.retire(id);
        }
    }

    pub fn connections(&self) -> usize {
        lock(&self.0.state).physical.len()
    }

    pub async fn shutdown(&self) {
        self.0.stop();
        let wait_drained = async {
            loop {
                let changed = self.0.changed.notified();
                if self.connections() == 0 {
                    return;
                }
                changed.await;
            }
        };
        if tokio::time::timeout(CONTROL_TIMEOUT, wait_drained)
            .await
            .is_err()
        {
            for physical in lock(&self.0.state).physical.values() {
                physical.control.delete_ct.cancel();
            }
            let _ = tokio::time::timeout(Duration::from_millis(750), async {
                loop {
                    let changed = self.0.changed.notified();
                    if self.connections() == 0 {
                        break;
                    }
                    changed.await;
                }
            })
            .await;
        }
    }
}

impl PoolInner {
    fn stop(&self) {
        let mut state = lock(&self.state);
        self.stopped.cancel();
        for entry in state.generations.values_mut() {
            entry.generation.retired.store(true, Ordering::Release);
            entry.generation.io_ct.cancel();
        }
        for physical in state.physical.values_mut() {
            physical.control.io_ct.cancel();
            physical.draining = true;
        }
        state.keyed.clear();
        state.generations.clear();
    }
}

impl Drop for UpstreamPool {
    fn drop(&mut self) {
        self.0.stop();
    }
}

async fn reap(pool: Weak<PoolInner>, stopped: CancellationToken) {
    loop {
        tokio::select! {
            () = stopped.cancelled() => return,
            () = tokio::time::sleep(REAP_PERIOD) => {}
        }
        let Some(pool) = pool.upgrade() else { return };
        if let Ok(now) = pool.policy.clock.monotonic_now() {
            lock(&pool.state).reap(now);
        }
    }
}

async fn await_slot(
    generation: &Arc<Generation>,
    slot: StartSlot,
) -> Result<Arc<PhysicalSlot>, Failure> {
    let reservation = match slot {
        StartSlot::Occupied(slot) => return Ok(slot),
        StartSlot::AwaitDrain(reservation) => reservation,
    };
    let pool = generation.pool.upgrade().ok_or(Failure::Unavailable)?;
    loop {
        let changed = pool.changed.notified();
        {
            let mut state = lock(&pool.state);
            if generation.io_ct.is_cancelled() {
                return Err(Failure::Unavailable);
            }
            if !state.physical.contains_key(&reservation.id) {
                state.reserved_drains.remove(&reservation.id);
                return Ok(state.occupy(generation));
            }
        }
        changed.await;
    }
}

async fn open_generation(generation: Arc<Generation>, spec: ConnectionSpec, slot: StartSlot) {
    let startup = tokio::time::timeout(INIT_DEADLINE, start(&generation, spec, slot));
    let result = tokio::select! {
        biased;
        () = generation.io_ct.cancelled() => Err(Failure::Unavailable),
        result = startup => result.unwrap_or(Err(Failure::TimedOut)),
    };
    match result {
        Ok(mut service) => {
            generation.io_ct.cancelled().await;
            let _ = service.close().await;
        }
        Err(error) => {
            generation.retire();
            generation.result.send_replace(Some(Err(error)));
        }
    }
    generation.retire();
    generation.io_ct.cancel();
}

async fn start(
    generation: &Arc<Generation>,
    spec: ConnectionSpec,
    slot: StartSlot,
) -> Result<rmcp::service::RunningService<RoleClient, ()>, Failure> {
    let slot = await_slot(generation, slot).await?;
    let pool = generation.pool.upgrade().ok_or(Failure::Unavailable)?;
    let max_requests = pool.config.max_requests;
    let policy = Arc::clone(&pool.policy);
    let authorization = spec.authorization.clone();
    let mut checked = authorization.epoch();
    if !authorization.is_current(&policy, checked) {
        checked = authorization.recheck(&policy, spec.key).await?;
    }
    if !authorization.is_current(&policy, checked) || generation.is_retired() {
        return Err(authorization.changed());
    }
    let egress = pool
        .egress
        .for_upstream_generation()
        .map_err(|_| Failure::Unavailable)?;
    drop(pool);
    let mut config = StreamableHttpClientTransportConfig::with_uri(spec.url.as_str())
        .reinit_on_expired_session(false)
        .control_request_timeout(CONTROL_TIMEOUT)
        .max_concurrent_requests(max_requests);
    config.channel_buffer_capacity = max_requests;
    let mut retry = ExponentialBackoff::default();
    retry.max_times = Some(2);
    retry.base_duration = Duration::from_millis(200);
    retry.max_delay = Some(CONTROL_TIMEOUT);
    config.retry_config = Arc::new(retry);
    let client = BoundedHttpClient::new(
        egress,
        Arc::clone(&policy),
        spec,
        Arc::clone(generation),
        slot,
        max_requests,
    )?;
    let transport = StreamableHttpClientTransport::with_client(client, config);
    let mode = ClientLifecycleMode::Auto {
        preferred_versions: vec![ProtocolVersion::V_2026_07_28, ProtocolVersion::V_2025_11_25],
        legacy_version: Some(ProtocolVersion::V_2025_11_25),
    };
    let service = serve_client_with_lifecycle_and_ct((), transport, mode, CancellationToken::new())
        .await
        .map_err(BootstrapError::classify)?;
    service
        .set_response_cache_config(ClientCacheConfig::disabled())
        .await;
    publish_ready(generation, &authorization, checked, service.peer()).await?;
    Ok(service)
}

async fn publish_ready(
    generation: &Generation,
    authorization: &BootstrapAuthorization,
    mut checked: PolicyEpoch,
    peer: &ClientPeer,
) -> Result<(), Failure> {
    let pool = generation.pool.upgrade().ok_or(Failure::Unavailable)?;
    for attempt in 0..=2 {
        {
            let mut state = lock(&pool.state);
            if generation.is_retired() || !state.physical.contains_key(&generation.id) {
                return Err(authorization.changed());
            }
            if authorization.is_current(&pool.policy, checked) {
                let entry = state
                    .generations
                    .get_mut(&generation.id)
                    .ok_or(Failure::Unavailable)?;
                entry.ready = true;
                generation.result.send_replace(Some(Ok(peer.clone())));
                return Ok(());
            }
        }
        if attempt < 2 {
            checked = authorization.recheck(&pool.policy, generation.key).await?;
        }
    }
    Err(authorization.changed())
}
