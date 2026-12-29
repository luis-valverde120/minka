use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use domain::policy::SignedPolicyDocument;
use domain::refs_and_proposals::{Proposal, ProposalVote, SignedRefUpdate};
use futures::StreamExt;
use libp2p::kad::store::{MemoryStore, RecordStore};
use libp2p::request_response::{
    self, OutboundFailure, OutboundRequestId, ProtocolSupport, ResponseChannel,
};
use libp2p::swarm::dial_opts::DialOpts;
use libp2p::swarm::{ConnectionId, DialError, SwarmEvent};
use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder, connection_limits, identify, kad,
    noise, tcp, yamux,
};
use ports::{
    P2pTransport, PeerDiscovery, PortError, ProviderDiscoveryOutcome, ProviderRecord,
    TransportProfile,
};
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

use crate::behaviour::{P2pGitBehaviour, P2pGitBehaviourEvent};
use crate::codec::{
    GOVERNANCE_PROTOCOL_NAME, GovernanceCodec, GovernanceRequest, GovernanceResponse,
    OBJECTS_PROTOCOL_NAME, ObjectCodec, ObjectRequest, ObjectResponse,
};
use crate::config::P2pConfig;
use crate::dht::{
    DHT_PROVIDER_ENTRY_KEY_PREFIX, DHT_PROVIDER_KEY_PREFIX, DhtProviderEntry,
    decode_and_validate_provider_entry, encode_provider_entry, provider_entry_key_bytes,
    provider_record_key_bytes, strip_matching_p2p_suffix, validate_repo_id,
};
use crate::transfer::{
    ObjectChunk, ObjectManifest, ObjectReadSource, ObjectStaging, retry_with_backoff,
    validate_object_manifest,
};

/// Reloj inyectable para validar frescura y cooldowns DHT de forma determinista.
pub trait P2pClock: Send + Sync {
    fn now_unix_secs(&self) -> u64;
}

/// Implementación de reloj de sistema por defecto.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemP2pClock;

impl P2pClock for SystemP2pClock {
    fn now_unix_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

#[derive(Debug, Clone, Copy)]
struct CooldownEntry {
    #[cfg(test)]
    strikes: u32,
    blocked_until_unix_secs: u64,
    #[cfg(test)]
    last_updated_unix_secs: u64,
}

/// Cooldown local acotado por `PeerId` ante firmas o anuncios inválidos.
/// Nunca bloquea peers nuevos, aplica backoff exponencial acotado y redime al recibir firma válida.
/// Intencionalmente no se activa por registros DHT inválidos (pueden ser almacenados o retransmitidos).
struct InvalidSignatureCooldown {
    #[cfg(test)]
    max_entries: usize,
    #[cfg(test)]
    base_secs: u64,
    #[cfg(test)]
    max_secs: u64,
    entries: HashMap<PeerId, CooldownEntry>,
}

impl InvalidSignatureCooldown {
    fn new(_max_entries: usize, _base: Duration, _max: Duration) -> Self {
        Self {
            #[cfg(test)]
            max_entries: _max_entries.max(1),
            #[cfg(test)]
            base_secs: _base.as_secs().max(1),
            #[cfg(test)]
            max_secs: _max.as_secs().max(_base.as_secs().max(1)),
            entries: HashMap::new(),
        }
    }

    fn is_in_cooldown(&self, peer: &PeerId, now_unix_secs: u64) -> bool {
        self.entries
            .get(peer)
            .is_some_and(|e| now_unix_secs < e.blocked_until_unix_secs)
    }

    #[cfg(test)]
    fn compute_backoff_secs(&self, strikes: u32) -> u64 {
        let shift = strikes.saturating_sub(1).min(30);
        let factor = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
        self.base_secs
            .saturating_mul(factor)
            .clamp(1, self.max_secs)
    }

    /// Reservado para eventos de sesión directamente atribuibles; intencionalmente
    /// no se invoca ante registros DHT no autenticados o retransmitidos.
    #[cfg(test)]
    fn record_invalid_signature(&mut self, peer: PeerId, now_unix_secs: u64) {
        if !self.entries.contains_key(&peer) && self.entries.len() >= self.max_entries {
            self.entries
                .retain(|_, e| now_unix_secs < e.blocked_until_unix_secs);
            if self.entries.len() >= self.max_entries
                && let Some(oldest_peer) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.last_updated_unix_secs)
                    .map(|(p, _)| *p)
            {
                self.entries.remove(&oldest_peer);
            }
        }

        let strikes = self
            .entries
            .get(&peer)
            .map(|e| e.strikes.saturating_add(1))
            .unwrap_or(1);
        let backoff = self.compute_backoff_secs(strikes);
        self.entries.insert(
            peer,
            CooldownEntry {
                strikes,
                blocked_until_unix_secs: now_unix_secs.saturating_add(backoff),
                last_updated_unix_secs: now_unix_secs,
            },
        );
    }

    fn record_valid_signature(&mut self, peer: &PeerId) {
        self.entries.remove(peer);
    }
}

fn ensure_profile_supported(profile: TransportProfile) -> Result<(), PortError> {
    match profile {
        TransportProfile::StandardP2p => Ok(()),
        TransportProfile::RestrictedTor => Err(PortError::Network(
            "RestrictedTor profile is not supported by StandardP2p adapter (fail-closed)".into(),
        )),
    }
}

fn parse_peer_id(peer_id: &str) -> Result<PeerId, PortError> {
    PeerId::from_str(peer_id)
        .map_err(|_| PortError::InvalidInput("invalid peer identifier format".into()))
}

fn parse_provider_entry_key(key: &[u8]) -> Option<(&str, &str)> {
    let key_str = std::str::from_utf8(key).ok()?;
    let rest = key_str.strip_prefix(DHT_PROVIDER_ENTRY_KEY_PREFIX)?;
    let (repo_id, peer_id) = rest.split_once('/')?;
    if validate_repo_id(repo_id).is_err() || PeerId::from_str(peer_id).is_err() {
        return None;
    }
    Some((repo_id, peer_id))
}

fn is_valid_provider_index_key(key: &[u8]) -> bool {
    let Ok(key_str) = std::str::from_utf8(key) else {
        return false;
    };
    let Some(repo_id) = key_str.strip_prefix(DHT_PROVIDER_KEY_PREFIX) else {
        return false;
    };
    validate_repo_id(repo_id).is_ok()
}

fn parse_multiaddr(addr: &str) -> Result<Multiaddr, PortError> {
    Multiaddr::from_str(addr)
        .map_err(|_| PortError::InvalidInput("invalid multiaddr format".into()))
}

struct DhtProviderCandidate {
    peer_id: PeerId,
    is_connected: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DhtProviderStreamTerminal {
    Completed { truncated_by_backpressure: bool },
    TimedOut { truncated_by_backpressure: bool },
    Cancelled { truncated_by_backpressure: bool },
}

impl DhtProviderStreamTerminal {
    fn implies_budget_exhausted(self) -> bool {
        match self {
            Self::Completed {
                truncated_by_backpressure,
            } => truncated_by_backpressure,
            Self::TimedOut { .. } | Self::Cancelled { .. } => true,
        }
    }
}

/// Barrera opcional para pausar la emisión de candidatos tras `pause_after` envíos (pruebas).
pub struct ProviderEmitGate {
    pause_after: usize,
    paused: Arc<AtomicBool>,
    paused_notify: Notify,
    cancelled: Arc<AtomicBool>,
    cancelled_notify: Notify,
    resumed: Arc<AtomicBool>,
}

impl ProviderEmitGate {
    pub fn new(pause_after: usize) -> Self {
        Self {
            pause_after,
            paused: Arc::new(AtomicBool::new(false)),
            paused_notify: Notify::new(),
            cancelled: Arc::new(AtomicBool::new(false)),
            cancelled_notify: Notify::new(),
            resumed: Arc::new(AtomicBool::new(false)),
        }
    }

    pub async fn wait_paused(&self, timeout: Duration) -> Result<(), PortError> {
        tokio::time::timeout(timeout, async {
            loop {
                let notified = self.paused_notify.notified();
                if self.paused.load(Ordering::Acquire) {
                    return;
                }
                notified.await;
            }
        })
        .await
        .map_err(|_| PortError::Timeout)
    }

    pub async fn wait_cancelled(&self, timeout: Duration) -> Result<(), PortError> {
        tokio::time::timeout(timeout, async {
            loop {
                let notified = self.cancelled_notify.notified();
                if self.cancelled.load(Ordering::Acquire) {
                    return;
                }
                notified.await;
            }
        })
        .await
        .map_err(|_| PortError::Timeout)
    }

    fn mark_paused(&self) {
        self.paused.store(true, Ordering::Release);
        self.paused_notify.notify_waiters();
    }

    fn mark_cancelled(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.cancelled_notify.notify_waiters();
    }

    fn is_paused(&self, emitted_count: usize) -> bool {
        !self.resumed.load(Ordering::Acquire) && emitted_count >= self.pause_after
    }

    fn resume(&self) {
        self.resumed.store(true, Ordering::Release);
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd)]
struct RankedCandidate {
    disconnected_flag: bool,
    rank: [u8; 32],
    peer_id: PeerId,
}

fn diversity_rank(repo_id: &str, peer_id: &PeerId) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(repo_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(peer_id.to_bytes());
    hasher.finalize().into()
}

/// Fuente de solo lectura para responder consultas entrantes de gobernanza y referencias.
///
/// El adaptador P2P nunca persiste ni aplica cambios de gobernanza por sí mismo.
#[async_trait]
pub trait GovernanceReadSource: Send + Sync {
    async fn latest_policy(&self, repo_id: &str) -> Result<Option<SignedPolicyDocument>, PortError>;

    async fn policy(
        &self,
        repo_id: &str,
        version: u64,
    ) -> Result<Option<SignedPolicyDocument>, PortError>;

    async fn ref_update(
        &self,
        repo_id: &str,
        ref_name: &str,
    ) -> Result<Option<SignedRefUpdate>, PortError>;
}

/// Implementación en memoria de `GovernanceReadSource` (útil para composición y pruebas).
#[derive(Clone, Default)]
pub struct InMemoryGovernanceSource {
    policies: Arc<Mutex<HashMap<String, HashMap<u64, SignedPolicyDocument>>>>,
    ref_updates: Arc<Mutex<HashMap<(String, String), SignedRefUpdate>>>,
    response_delay: Arc<Mutex<Option<Duration>>>,
}

impl InMemoryGovernanceSource {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_policy(&self, policy: SignedPolicyDocument) {
        if let Ok(mut map) = self.policies.lock() {
            map.entry(policy.payload.repo_id.clone())
                .or_default()
                .insert(policy.payload.version, policy);
        }
    }

    pub fn insert_ref_update(&self, update: SignedRefUpdate) {
        if let Ok(mut map) = self.ref_updates.lock() {
            map.insert(
                (update.payload.repo_id.clone(), update.payload.ref_name.clone()),
                update,
            );
        }
    }

    pub fn set_response_delay(&self, delay: Option<Duration>) {
        if let Ok(mut d) = self.response_delay.lock() {
            *d = delay;
        }
    }
}

#[async_trait]
impl GovernanceReadSource for InMemoryGovernanceSource {
    async fn latest_policy(&self, repo_id: &str) -> Result<Option<SignedPolicyDocument>, PortError> {
        let delay = self
            .response_delay
            .lock()
            .map_err(|_| PortError::Network("governance source lock poisoned".into()))?
            .to_owned();
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        let map = self
            .policies
            .lock()
            .map_err(|_| PortError::Network("governance source lock poisoned".into()))?;
        Ok(map
            .get(repo_id)
            .and_then(|versions| versions.iter().max_by_key(|(v, _)| *v).map(|(_, p)| p.clone())))
    }

    async fn policy(
        &self,
        repo_id: &str,
        version: u64,
    ) -> Result<Option<SignedPolicyDocument>, PortError> {
        let delay = self
            .response_delay
            .lock()
            .map_err(|_| PortError::Network("governance source lock poisoned".into()))?
            .to_owned();
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        let map = self
            .policies
            .lock()
            .map_err(|_| PortError::Network("governance source lock poisoned".into()))?;
        Ok(map
            .get(repo_id)
            .and_then(|versions| versions.get(&version).cloned()))
    }

    async fn ref_update(
        &self,
        repo_id: &str,
        ref_name: &str,
    ) -> Result<Option<SignedRefUpdate>, PortError> {
        let delay = self
            .response_delay
            .lock()
            .map_err(|_| PortError::Network("governance source lock poisoned".into()))?
            .to_owned();
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        let map = self
            .ref_updates
            .lock()
            .map_err(|_| PortError::Network("governance source lock poisoned".into()))?;
        Ok(map
            .get(&(repo_id.to_string(), ref_name.to_string()))
            .cloned())
    }
}

/// Mensaje no confiable recibido por red que debe validarse en `application`/`domain`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundGovernanceMessage {
    Policy(Box<SignedPolicyDocument>),
    Proposal(Box<Proposal>),
    ProposalVote(Box<ProposalVote>),
    RefUpdate(Box<SignedRefUpdate>),
}

struct BoundedDedup {
    max_entries: usize,
    seen: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
}

impl BoundedDedup {
    fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            seen: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    fn compute_digest(tag: &str, bytes: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(tag.as_bytes());
        hasher.update([0u8]);
        hasher.update(bytes);
        hasher.finalize().into()
    }

    fn contains(&self, digest: &[u8; 32]) -> bool {
        self.seen.contains(digest)
    }

    fn insert(&mut self, digest: [u8; 32]) {
        if self.seen.contains(&digest) {
            return;
        }
        if self.seen.len() >= self.max_entries
            && let Some(oldest) = self.order.pop_front()
        {
            self.seen.remove(&oldest);
        }
        self.seen.insert(digest);
        self.order.push_back(digest);
    }
}

enum SwarmCommand {
    ListenOn {
        addr: Multiaddr,
        reply: oneshot::Sender<Result<(), PortError>>,
    },
    GetListenAddrs {
        reply: oneshot::Sender<Vec<String>>,
    },
    AddPeerAddress {
        peer_id: PeerId,
        addr: Multiaddr,
        reply: oneshot::Sender<()>,
    },
    DialAddr {
        addr: Multiaddr,
        reply: oneshot::Sender<Result<(), PortError>>,
    },
    ConnectedPeers {
        reply: oneshot::Sender<Vec<String>>,
    },
    DisconnectPeer {
        peer_id: PeerId,
        reply: oneshot::Sender<()>,
    },
    DhtPutRaw {
        key: kad::RecordKey,
        value: Vec<u8>,
        reply: oneshot::Sender<Result<(), PortError>>,
    },
    DhtStartProviding {
        key: kad::RecordKey,
        reply: oneshot::Sender<Result<(), PortError>>,
    },
    DhtGetProviders {
        key: kad::RecordKey,
        candidate_tx: mpsc::Sender<DhtProviderCandidate>,
        control_tx: oneshot::Sender<DhtProviderStreamTerminal>,
        started_reply: oneshot::Sender<Option<kad::QueryId>>,
    },
    CancelDhtGetProviders {
        query_id: kad::QueryId,
    },
    SetProviderEmitGate {
        gate: Option<Arc<ProviderEmitGate>>,
        reply: oneshot::Sender<()>,
    },
    ResumeProviderEmitGate {
        reply: oneshot::Sender<()>,
    },
    DhtGetVerifiedProviderEntry {
        repo_id: String,
        expected_peer_id: String,
        key: kad::RecordKey,
        reply: oneshot::Sender<Result<Option<ProviderRecord>, PortError>>,
    },
    RegisterAnnouncedRepo {
        repo_id: String,
        reply: oneshot::Sender<Result<(), PortError>>,
    },
    RegisterProviderAddresses {
        providers: Vec<ProviderRecord>,
        reply: oneshot::Sender<Vec<ProviderRecord>>,
    },
    CancelExpiredDhtQueries,
    ActiveDhtQueryCount {
        reply: oneshot::Sender<usize>,
    },
    GovernanceRequest {
        peer_id: PeerId,
        request: GovernanceRequest,
        reply: oneshot::Sender<Result<GovernanceResponse, PortError>>,
    },
    ObjectRequest {
        peer_id: PeerId,
        request: ObjectRequest,
        reply: oneshot::Sender<Result<ObjectResponse, PortError>>,
    },
    BroadcastGovernance {
        request: GovernanceRequest,
        reply: oneshot::Sender<Result<(), PortError>>,
    },
    Shutdown,
}

enum InternalEvent {
    GovernanceReply {
        channel: ResponseChannel<GovernanceResponse>,
        response: GovernanceResponse,
    },
    ObjectReply {
        channel: ResponseChannel<ObjectResponse>,
        response: ObjectResponse,
    },
}

/// Handle `Clone + Send + Sync` de un nodo P2P `libp2p` con Kademlia DHT y dos planos de protocolo.
#[derive(Clone)]
pub struct Libp2pNode {
    local_peer_id: String,
    local_keypair: Arc<libp2p::identity::Keypair>,
    config: P2pConfig,
    clock: Arc<dyn P2pClock>,
    cooldown: Arc<Mutex<InvalidSignatureCooldown>>,
    cmd_tx: mpsc::Sender<SwarmCommand>,
    reannounce_count: Arc<AtomicU64>,
    reannounce_notify: Arc<Notify>,
    connection_notify: Arc<Notify>,
    shutdown_notify: Arc<Notify>,
    stopped: Arc<AtomicBool>,
    broadcast_completions: Arc<AtomicU64>,
    broadcast_notify: Arc<Notify>,
    dht_invalid_before_valid_count: Arc<AtomicU64>,
}

impl Libp2pNode {
    /// Arranca un nuevo nodo `libp2p` usando el reloj del sistema.
    pub async fn start<G, O>(
        listen_addr: &str,
        config: P2pConfig,
        governance_source: Arc<G>,
        object_source: Arc<O>,
    ) -> Result<(Self, mpsc::Receiver<InboundGovernanceMessage>), PortError>
    where
        G: GovernanceReadSource + 'static,
        O: ObjectReadSource + 'static,
    {
        Self::start_with_clock(
            listen_addr,
            config,
            governance_source,
            object_source,
            Arc::new(SystemP2pClock),
        )
        .await
    }

    /// Arranca un nuevo nodo `libp2p` con un reloj inyectable (útil para pruebas deterministas).
    pub async fn start_with_clock<G, O>(
        listen_addr: &str,
        config: P2pConfig,
        governance_source: Arc<G>,
        object_source: Arc<O>,
        clock: Arc<dyn P2pClock>,
    ) -> Result<(Self, mpsc::Receiver<InboundGovernanceMessage>), PortError>
    where
        G: GovernanceReadSource + 'static,
        O: ObjectReadSource + 'static,
    {
        config.validate()?;
        let addr = parse_multiaddr(listen_addr)?;
        let local_keypair = libp2p::identity::Keypair::generate_ed25519();

        let mut swarm = SwarmBuilder::with_existing_identity(local_keypair.clone())
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )
            .map_err(|e| PortError::Network(format!("failed to build TCP transport: {e}")))?
            .with_behaviour(|key| {
                let peer_id = key.public().to_peer_id();
                let conn_limits = connection_limits::ConnectionLimits::default()
                    .with_max_established(Some(config.limits.max_established_connections))
                    .with_max_established_per_peer(Some(config.limits.max_established_per_peer))
                    .with_max_pending_incoming(Some(config.limits.max_pending_incoming_connections))
                    .with_max_pending_outgoing(Some(config.limits.max_pending_outgoing_connections));
                let connection_limits = connection_limits::Behaviour::new(conn_limits);

                let store = MemoryStore::new(peer_id);
                let mut kad_config = kad::Config::new(StreamProtocol::new("/p2p-git/kad/1.0.0"));
                kad_config.set_query_timeout(config.timeouts.dht_query_timeout);
                let ttl = Duration::from_secs(config.dht_record_ttl_secs);
                kad_config.set_provider_record_ttl(Some(ttl));
                kad_config.set_record_ttl(Some(ttl));
                kad_config.set_record_filtering(kad::StoreInserts::FilterBoth);
                let mut kad = kad::Behaviour::with_config(peer_id, store, kad_config);
                kad.set_mode(Some(kad::Mode::Server));

                let gov_proto = StreamProtocol::new(GOVERNANCE_PROTOCOL_NAME);
                let gov_cfg = request_response::Config::default()
                    .with_request_timeout(config.timeouts.request_response_timeout);
                let governance = request_response::Behaviour::with_codec(
                    GovernanceCodec::new(config.limits.max_governance_frame_bytes),
                    [(gov_proto, ProtocolSupport::Full)],
                    gov_cfg,
                );

                let obj_proto = StreamProtocol::new(OBJECTS_PROTOCOL_NAME);
                let obj_cfg = request_response::Config::default()
                    .with_request_timeout(config.timeouts.request_response_timeout);
                let objects = request_response::Behaviour::with_codec(
                    ObjectCodec::new(config.limits.max_object_frame_bytes),
                    [(obj_proto, ProtocolSupport::Full)],
                    obj_cfg,
                );

                let identify = identify::Behaviour::new(identify::Config::new(
                    "/p2p-git/identify/1.0.0".into(),
                    key.public(),
                ));

                Ok(P2pGitBehaviour {
                    connection_limits,
                    kad,
                    governance,
                    objects,
                    identify,
                })
            })
            .map_err(|e| PortError::Network(format!("failed to initialize P2P behaviour: {e}")))?
            .with_swarm_config(|cfg| {
                cfg.with_idle_connection_timeout(config.timeouts.idle_connection_timeout)
            })
            .build();

        let local_peer_id = swarm.local_peer_id().to_string();
        let local_keypair = Arc::new(local_keypair);
        let reannounce_count = Arc::new(AtomicU64::new(0));
        let reannounce_notify = Arc::new(Notify::new());
        let connection_notify = Arc::new(Notify::new());
        let shutdown_notify = Arc::new(Notify::new());
        let stopped = Arc::new(AtomicBool::new(false));
        let broadcast_completions = Arc::new(AtomicU64::new(0));
        let broadcast_notify = Arc::new(Notify::new());
        let dht_invalid_before_valid_count = Arc::new(AtomicU64::new(0));
        let (cmd_tx, cmd_rx) = mpsc::channel(256);
        let (inbound_tx, inbound_rx) = mpsc::channel(config.inbound_channel_capacity);
        let (internal_tx, internal_rx) = mpsc::channel(256);

        swarm
            .listen_on(addr)
            .map_err(|e| PortError::Network(format!("failed to listen on address: {e}")))?;

        let cfg_clone = config.clone();
        let kp_clone = local_keypair.clone();
        let clock_clone = clock.clone();
        let count_clone = reannounce_count.clone();
        let notify_clone = reannounce_notify.clone();
        let conn_notify_clone = connection_notify.clone();
        let shutdown_notify_clone = shutdown_notify.clone();
        let stopped_clone = stopped.clone();
        let bcast_count_clone = broadcast_completions.clone();
        let bcast_notify_clone = broadcast_notify.clone();
        let invalid_before_valid_clone = dht_invalid_before_valid_count.clone();
        tokio::spawn(async move {
            run_swarm_loop(
                swarm,
                cfg_clone,
                kp_clone,
                clock_clone,
                count_clone,
                notify_clone,
                conn_notify_clone,
                shutdown_notify_clone,
                stopped_clone,
                bcast_count_clone,
                bcast_notify_clone,
                invalid_before_valid_clone,
                cmd_rx,
                internal_tx,
                internal_rx,
                inbound_tx,
                governance_source,
                object_source,
            )
            .await;
        });

        let cooldown = Arc::new(Mutex::new(InvalidSignatureCooldown::new(
            config.limits.max_invalid_sig_cooldown_entries,
            config.timeouts.invalid_sig_cooldown_base,
            config.timeouts.invalid_sig_cooldown_max,
        )));

        let node = Self {
            local_peer_id,
            local_keypair,
            config,
            clock,
            cooldown,
            cmd_tx,
            reannounce_count,
            reannounce_notify,
            connection_notify,
            shutdown_notify,
            stopped,
            broadcast_completions,
            broadcast_notify,
            dht_invalid_before_valid_count,
        };

        // Esperar brevemente a que el socket TCP publique su dirección real (útil con puerto 0).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if !node.listen_addrs().await?.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        Ok((node, inbound_rx))
    }

    pub fn local_peer_id(&self) -> &str {
        &self.local_peer_id
    }

    pub async fn listen_addrs(&self) -> Result<Vec<String>, PortError> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(SwarmCommand::GetListenAddrs { reply })
            .await
            .map_err(|_| PortError::Network("P2P node event loop stopped".into()))?;
        rx.await
            .map_err(|_| PortError::Network("P2P node event loop dropped reply".into()))
    }

    pub async fn listen_on(&self, addr: &str) -> Result<(), PortError> {
        let parsed = parse_multiaddr(addr)?;
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(SwarmCommand::ListenOn {
                addr: parsed,
                reply,
            })
            .await
            .map_err(|_| PortError::Network("P2P node event loop stopped".into()))?;
        rx.await
            .map_err(|_| PortError::Network("P2P node event loop dropped reply".into()))?
    }

    pub async fn add_peer_address(&self, peer_id: &str, addr: &str) -> Result<(), PortError> {
        let peer = parse_peer_id(peer_id)?;
        let multiaddr = parse_multiaddr(addr)?;
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(SwarmCommand::AddPeerAddress {
                peer_id: peer,
                addr: multiaddr,
                reply,
            })
            .await
            .map_err(|_| PortError::Network("P2P node event loop stopped".into()))?;
        rx.await
            .map_err(|_| PortError::Network("P2P node event loop dropped reply".into()))
    }

    pub async fn dial_addr(&self, addr: &str) -> Result<(), PortError> {
        let multiaddr = parse_multiaddr(addr)?;
        let (reply, rx) = oneshot::channel();
        tokio::time::timeout(self.config.timeouts.dial_timeout, async {
            self.cmd_tx
                .send(SwarmCommand::DialAddr {
                    addr: multiaddr,
                    reply,
                })
                .await
                .map_err(|_| PortError::Network("P2P node event loop stopped".into()))?;
            rx.await
                .map_err(|_| PortError::Network("P2P node event loop dropped reply".into()))?
        })
        .await
        .map_err(|_| PortError::Timeout)?
    }

    pub async fn connected_peers(&self) -> Result<Vec<String>, PortError> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(SwarmCommand::ConnectedPeers { reply })
            .await
            .map_err(|_| PortError::Network("P2P node event loop stopped".into()))?;
        rx.await
            .map_err(|_| PortError::Network("P2P node event loop dropped reply".into()))
    }

    pub async fn disconnect_peer(&self, peer_id: &str) -> Result<(), PortError> {
        let peer = parse_peer_id(peer_id)?;
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(SwarmCommand::DisconnectPeer {
                peer_id: peer,
                reply,
            })
            .await
            .map_err(|_| PortError::Network("P2P node event loop stopped".into()))?;
        rx.await
            .map_err(|_| PortError::Network("P2P node event loop dropped reply".into()))
    }

    /// Publica bytes crudos de anuncio por `(repo_id, peer_id)` en la DHT (útil para validar
    /// rechazo de registros envenenados o suplantados en pruebas).
    pub async fn put_raw_provider_entry(
        &self,
        repo_id: &str,
        peer_id: &str,
        raw_bytes: Vec<u8>,
    ) -> Result<(), PortError> {
        let key_bytes = provider_entry_key_bytes(repo_id, peer_id)?;
        self.dht_put_raw(kad::RecordKey::new(&key_bytes), raw_bytes)
            .await
    }

    /// Publica únicamente el índice nativo `start_providing` para `repo_id` (útil en pruebas).
    pub async fn start_providing_raw(&self, repo_id: &str) -> Result<(), PortError> {
        let key_bytes = provider_record_key_bytes(repo_id)?;
        self.dht_start_providing(kad::RecordKey::new(&key_bytes))
            .await
    }

    /// Devuelve el número de consultas Kademlia activas tras cancelar las vencidas.
    pub async fn active_dht_query_count(&self) -> Result<usize, PortError> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(SwarmCommand::ActiveDhtQueryCount { reply })
            .await
            .map_err(|_| PortError::Network("P2P node event loop stopped".into()))?;
        rx.await
            .map_err(|_| PortError::Network("P2P node event loop dropped reply".into()))
    }

    /// Número de ciclos periódicos de reanuncio DHT completados por el nodo.
    pub fn reannounce_count(&self) -> u64 {
        self.reannounce_count.load(Ordering::Acquire)
    }

    /// Espera determinista (basada en `Notify`) a que se complete al menos `min_count` reanuncios.
    pub async fn wait_for_reannounce(
        &self,
        min_count: u64,
        timeout: Duration,
    ) -> Result<u64, PortError> {
        tokio::time::timeout(timeout, async {
            loop {
                let notified = self.reannounce_notify.notified();
                let current = self.reannounce_count.load(Ordering::Acquire);
                if current >= min_count {
                    return current;
                }
                notified.await;
            }
        })
        .await
        .map_err(|_| PortError::Timeout)
    }

    pub async fn shutdown(&self) {
        let _ = self.cmd_tx.send(SwarmCommand::Shutdown).await;
    }

    async fn dht_put_raw(&self, key: kad::RecordKey, value: Vec<u8>) -> Result<(), PortError> {
        let (reply, rx) = oneshot::channel();
        let res = tokio::time::timeout(self.config.timeouts.dht_query_timeout, async {
            self.cmd_tx
                .send(SwarmCommand::DhtPutRaw { key, value, reply })
                .await
                .map_err(|_| PortError::Network("P2P node event loop stopped".into()))?;
            rx.await
                .map_err(|_| PortError::Network("P2P node event loop dropped reply".into()))?
        })
        .await;
        match res {
            Ok(inner) => inner,
            Err(_) => {
                let _ = self.cmd_tx.try_send(SwarmCommand::CancelExpiredDhtQueries);
                Err(PortError::Timeout)
            }
        }
    }

    async fn dht_start_providing(&self, key: kad::RecordKey) -> Result<(), PortError> {
        let (reply, rx) = oneshot::channel();
        let res = tokio::time::timeout(self.config.timeouts.dht_query_timeout, async {
            self.cmd_tx
                .send(SwarmCommand::DhtStartProviding { key, reply })
                .await
                .map_err(|_| PortError::Network("P2P node event loop stopped".into()))?;
            rx.await
                .map_err(|_| PortError::Network("P2P node event loop dropped reply".into()))?
        })
        .await;
        match res {
            Ok(inner) => inner,
            Err(_) => {
                let _ = self.cmd_tx.try_send(SwarmCommand::CancelExpiredDhtQueries);
                Err(PortError::Timeout)
            }
        }
    }

    /// Espera de forma determinista (vía `Notify`) a que el peer indicado esté conectado.
    pub async fn wait_for_peer_connected(
        &self,
        peer_id: &str,
        timeout: Duration,
    ) -> Result<(), PortError> {
        tokio::time::timeout(timeout, async {
            loop {
                let notified = self.connection_notify.notified();
                if self
                    .connected_peers()
                    .await?
                    .iter()
                    .any(|p| p == peer_id)
                {
                    return Ok(());
                }
                notified.await;
            }
        })
        .await
        .map_err(|_| PortError::Timeout)?
    }

    /// Espera de forma determinista (vía `Notify`) a que el peer indicado se desconecte.
    pub async fn wait_for_peer_disconnected(
        &self,
        peer_id: &str,
        timeout: Duration,
    ) -> Result<(), PortError> {
        tokio::time::timeout(timeout, async {
            loop {
                let notified = self.connection_notify.notified();
                if !self
                    .connected_peers()
                    .await?
                    .iter()
                    .any(|p| p == peer_id)
                {
                    return Ok(());
                }
                notified.await;
            }
        })
        .await
        .map_err(|_| PortError::Timeout)?
    }

    /// Espera de forma determinista a que el bucle de eventos del nodo haya finalizado.
    pub async fn wait_until_stopped(&self, timeout: Duration) -> Result<(), PortError> {
        tokio::time::timeout(timeout, async {
            loop {
                let notified = self.shutdown_notify.notified();
                if self.stopped.load(Ordering::Acquire) {
                    return;
                }
                notified.await;
            }
        })
        .await
        .map_err(|_| PortError::Timeout)
    }

    /// Espera de forma determinista a que se completen al menos `min_count` broadcasts salientes.
    pub async fn wait_for_broadcast_completions(
        &self,
        min_count: u64,
        timeout: Duration,
    ) -> Result<u64, PortError> {
        tokio::time::timeout(timeout, async {
            loop {
                let notified = self.broadcast_notify.notified();
                let current = self.broadcast_completions.load(Ordering::Acquire);
                if current >= min_count {
                    return current;
                }
                notified.await;
            }
        })
        .await
        .map_err(|_| PortError::Timeout)
    }

    /// Número de consultas `get_record` que descartaron una copia inválida y luego
    /// aceptaron una copia válida dentro del mismo `QueryId`.
    pub fn dht_invalid_before_valid_count(&self) -> u64 {
        self.dht_invalid_before_valid_count.load(Ordering::Acquire)
    }

    /// Indica si un `PeerId` se encuentra actualmente en cooldown por firmas inválidas.
    pub fn is_peer_in_cooldown(&self, peer_id: &str) -> bool {
        let Ok(peer) = PeerId::from_str(peer_id) else {
            return false;
        };
        let now = self.clock.now_unix_secs();
        self.cooldown
            .lock()
            .map(|c| c.is_in_cooldown(&peer, now))
            .unwrap_or(false)
    }

    /// Instala o limpia una barrera de pausa en el productor de candidatos DHT (útil en pruebas).
    pub async fn set_provider_emit_gate(
        &self,
        gate: Option<Arc<ProviderEmitGate>>,
    ) -> Result<(), PortError> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(SwarmCommand::SetProviderEmitGate { gate, reply })
            .await
            .map_err(|_| PortError::Network("P2P node event loop stopped".into()))?;
        rx.await
            .map_err(|_| PortError::Network("P2P node event loop dropped reply".into()))
    }

    /// Reanuda la emisión de candidatos diferidos por `ProviderEmitGate`.
    pub async fn resume_provider_emit_gate(&self) -> Result<(), PortError> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(SwarmCommand::ResumeProviderEmitGate { reply })
            .await
            .map_err(|_| PortError::Network("P2P node event loop stopped".into()))?;
        rx.await
            .map_err(|_| PortError::Network("P2P node event loop dropped reply".into()))
    }

    async fn dht_get_providers_stream(
        &self,
        key: kad::RecordKey,
    ) -> Result<
        (
            Option<kad::QueryId>,
            mpsc::Receiver<DhtProviderCandidate>,
            oneshot::Receiver<DhtProviderStreamTerminal>,
        ),
        PortError,
    > {
        let capacity = self.config.limits.dht_provider_candidate_channel_capacity;
        let (candidate_tx, candidate_rx) = mpsc::channel(capacity);
        let (control_tx, control_rx) = oneshot::channel();
        let (started_reply, started_rx) = oneshot::channel();
        self.cmd_tx
            .send(SwarmCommand::DhtGetProviders {
                key,
                candidate_tx,
                control_tx,
                started_reply,
            })
            .await
            .map_err(|_| PortError::Network("P2P node event loop stopped".into()))?;
        let query_id = started_rx
            .await
            .map_err(|_| PortError::Network("P2P node event loop dropped reply".into()))?;
        Ok((query_id, candidate_rx, control_rx))
    }

    async fn dht_get_verified_provider_entry(
        &self,
        repo_id: &str,
        expected_peer_id: &str,
        key: kad::RecordKey,
    ) -> Result<Option<ProviderRecord>, PortError> {
        let (reply, rx) = oneshot::channel();
        let res = tokio::time::timeout(self.config.timeouts.dht_query_timeout, async {
            self.cmd_tx
                .send(SwarmCommand::DhtGetVerifiedProviderEntry {
                    repo_id: repo_id.to_string(),
                    expected_peer_id: expected_peer_id.to_string(),
                    key,
                    reply,
                })
                .await
                .map_err(|_| PortError::Network("P2P node event loop stopped".into()))?;
            rx.await
                .map_err(|_| PortError::Network("P2P node event loop dropped reply".into()))?
        })
        .await;
        match res {
            Ok(inner) => inner,
            Err(_) => {
                let _ = self.cmd_tx.try_send(SwarmCommand::CancelExpiredDhtQueries);
                Err(PortError::Timeout)
            }
        }
    }

    async fn register_announced_repo(&self, repo_id: &str) -> Result<(), PortError> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(SwarmCommand::RegisterAnnouncedRepo {
                repo_id: repo_id.to_string(),
                reply,
            })
            .await
            .map_err(|_| PortError::Network("P2P node event loop stopped".into()))?;
        rx.await
            .map_err(|_| PortError::Network("P2P node event loop dropped reply".into()))?
    }

    async fn register_provider_addresses(
        &self,
        providers: Vec<ProviderRecord>,
    ) -> Result<Vec<ProviderRecord>, PortError> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(SwarmCommand::RegisterProviderAddresses { providers, reply })
            .await
            .map_err(|_| PortError::Network("P2P node event loop stopped".into()))?;
        rx.await
            .map_err(|_| PortError::Network("P2P node event loop dropped reply".into()))
    }

    async fn send_governance_request(
        &self,
        peer_id: &str,
        request: GovernanceRequest,
    ) -> Result<GovernanceResponse, PortError> {
        let peer = parse_peer_id(peer_id)?;
        let (reply, rx) = oneshot::channel();
        tokio::time::timeout(self.config.timeouts.request_response_timeout, async {
            self.cmd_tx
                .send(SwarmCommand::GovernanceRequest {
                    peer_id: peer,
                    request,
                    reply,
                })
                .await
                .map_err(|_| PortError::Network("P2P node event loop stopped".into()))?;
            rx.await
                .map_err(|_| PortError::Network("P2P node event loop dropped reply".into()))?
        })
        .await
        .map_err(|_| PortError::Timeout)?
    }

    async fn send_object_request(
        &self,
        peer_id: &str,
        request: ObjectRequest,
    ) -> Result<ObjectResponse, PortError> {
        let peer = parse_peer_id(peer_id)?;
        let (reply, rx) = oneshot::channel();
        tokio::time::timeout(self.config.timeouts.request_response_timeout, async {
            self.cmd_tx
                .send(SwarmCommand::ObjectRequest {
                    peer_id: peer,
                    request,
                    reply,
                })
                .await
                .map_err(|_| PortError::Network("P2P node event loop stopped".into()))?;
            rx.await
                .map_err(|_| PortError::Network("P2P node event loop dropped reply".into()))?
        })
        .await
        .map_err(|_| PortError::Timeout)?
    }

    async fn broadcast_governance(&self, request: GovernanceRequest) -> Result<(), PortError> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(SwarmCommand::BroadcastGovernance { request, reply })
            .await
            .map_err(|_| PortError::Network("P2P node event loop stopped".into()))?;
        rx.await
            .map_err(|_| PortError::Network("P2P node event loop dropped reply".into()))?
    }

    /// Descarga un objeto/pack Git por chunks sobre `/p2p-git/objects/1.0.0` con ventana
    /// acotada por semáforo, presupuesto global (`sync_budget`), reintentos con backoff/jitter
    /// y staging temporal verificable por SHA-256.
    pub async fn fetch_object_chunked(
        &self,
        peer_id: &str,
        repo_id: &str,
        object_id: &str,
        profile: TransportProfile,
        staging_dir: &Path,
    ) -> Result<PathBuf, PortError> {
        ensure_profile_supported(profile)?;
        validate_repo_id(repo_id)?;
        let _ = parse_peer_id(peer_id)?;

        let transfer = async {
            let manifest_opt = retry_with_backoff(&self.config.retry, || async {
                match self
                    .send_object_request(
                        peer_id,
                        ObjectRequest::GetManifest {
                            repo_id: repo_id.to_string(),
                            object_id: object_id.to_string(),
                        },
                    )
                    .await?
                {
                    ObjectResponse::Manifest(m) => Ok(m),
                    ObjectResponse::Rejected(reason) => Err(PortError::Network(reason)),
                    other => Err(PortError::Network(format!(
                        "unexpected object manifest response: {other:?}"
                    ))),
                }
            })
            .await?;

            let manifest: ObjectManifest = manifest_opt
                .ok_or_else(|| PortError::NotFound(format!("remote object {object_id} not found")))?;

            validate_object_manifest(object_id, &manifest, &self.config.limits)?;

            let mut staging = ObjectStaging::create_with_limit(
                staging_dir,
                object_id,
                manifest.total_size,
                manifest.total_chunks,
                manifest.chunk_size,
                self.config.limits.max_chunks_per_object,
            )
            .await?;

            let max_in_flight = self.config.limits.max_in_flight_chunks.max(1);
            let mut join_set = tokio::task::JoinSet::new();
            let mut next_chunk: u32 = 0;

            while next_chunk < manifest.total_chunks || !join_set.is_empty() {
                while join_set.len() < max_in_flight && next_chunk < manifest.total_chunks {
                    let chunk_index = next_chunk;
                    next_chunk += 1;
                    let node = self.clone();
                    let peer = peer_id.to_string();
                    let repo = repo_id.to_string();
                    let obj = object_id.to_string();
                    let expected_total = manifest.total_chunks;
                    let max_chunk = self.config.limits.max_chunk_bytes;
                    let retry_policy = self.config.retry.clone();

                    join_set.spawn(async move {
                        retry_with_backoff(&retry_policy, || async {
                            match node
                                .send_object_request(
                                    &peer,
                                    ObjectRequest::GetChunk {
                                        repo_id: repo.clone(),
                                        object_id: obj.clone(),
                                        chunk_index,
                                    },
                                )
                                .await?
                            {
                                ObjectResponse::Chunk(Some(chunk)) => {
                                    if chunk.object_id != obj
                                        || chunk.chunk_index != chunk_index
                                        || chunk.total_chunks != expected_total
                                        || chunk.data.len() > max_chunk
                                    {
                                        return Err(PortError::Network(
                                            "received invalid object chunk metadata or size".into(),
                                        ));
                                    }
                                    Ok(chunk)
                                }
                                ObjectResponse::Chunk(None) => Err(PortError::NotFound(format!(
                                    "remote chunk {chunk_index} missing"
                                ))),
                                ObjectResponse::Rejected(reason) => Err(PortError::Network(reason)),
                                other => Err(PortError::Network(format!(
                                    "unexpected object chunk response: {other:?}"
                                ))),
                            }
                        })
                        .await
                    });
                }

                if let Some(res) = join_set.join_next().await {
                    let chunk: ObjectChunk = match res {
                        Ok(Ok(chunk)) => chunk,
                        Ok(Err(err)) => {
                            join_set.abort_all();
                            return Err(err);
                        }
                        Err(err) => {
                            join_set.abort_all();
                            return Err(PortError::Network(format!("chunk task failed: {err}")));
                        }
                    };
                    if let Err(err) = staging.write_chunk(chunk.chunk_index, &chunk.data).await {
                        join_set.abort_all();
                        return Err(err);
                    }
                }
            }

            staging.finalize_and_verify(&manifest.sha256_hex).await
        };

        tokio::time::timeout(self.config.timeouts.sync_budget, transfer)
            .await
            .map_err(|_| PortError::Timeout)?
    }
}

#[async_trait]
impl PeerDiscovery for Libp2pNode {
    async fn announce_provider(
        &self,
        repo_id: &str,
        profile: TransportProfile,
    ) -> Result<(), PortError> {
        ensure_profile_supported(profile)?;
        validate_repo_id(repo_id)?;

        let addresses = self.listen_addrs().await?;
        if addresses.is_empty() {
            return Err(PortError::Network(
                "cannot announce provider without listening addresses".into(),
            ));
        }

        let entry = DhtProviderEntry::sign(
            &self.local_keypair,
            repo_id,
            addresses,
            self.clock.now_unix_secs(),
            self.config.dht_record_ttl_secs,
            &self.config.limits,
        )?;
        let encoded = encode_provider_entry(&entry, &self.config.limits)?;

        self.register_announced_repo(repo_id).await?;

        let provider_key = kad::RecordKey::new(&provider_record_key_bytes(repo_id)?);
        let entry_key = kad::RecordKey::new(&provider_entry_key_bytes(repo_id, &self.local_peer_id)?);

        self.dht_start_providing(provider_key).await?;
        self.dht_put_raw(entry_key, encoded).await
    }

    async fn find_providers(
        &self,
        repo_id: &str,
        profile: TransportProfile,
    ) -> Result<ProviderDiscoveryOutcome, PortError> {
        ensure_profile_supported(profile)?;
        validate_repo_id(repo_id)?;

        let deadline = tokio::time::Instant::now() + self.config.timeouts.dht_discovery_budget;
        let provider_key = kad::RecordKey::new(&provider_record_key_bytes(repo_id)?);
        let max_inspect = self.config.limits.max_provider_candidates_to_inspect;
        let max_valid = self.config.limits.max_provider_records;
        let max_in_flight = self
            .config
            .limits
            .max_provider_verification_concurrency
            .min(self.config.limits.max_concurrent_dht_queries)
            .max(1);

        if deadline <= tokio::time::Instant::now() {
            return Ok(ProviderDiscoveryOutcome {
                providers: Vec::new(),
                budget_exhausted: true,
                candidates_inspected: 0,
            });
        }

        let (query_id_opt, mut cand_rx, control_rx) =
            self.dht_get_providers_stream(provider_key).await?;
        let mut control_rx = Some(control_rx);
        let mut seen_peers: HashSet<PeerId> = HashSet::new();
        let mut pending_queue: BinaryHeap<Reverse<RankedCandidate>> = BinaryHeap::new();
        let mut verified = Vec::new();
        let mut candidates_inspected = 0usize;
        let mut budget_exhausted = false;
        let mut cand_stream_closed = false;
        let mut control_done = false;
        let mut join_set = tokio::task::JoinSet::new();

        loop {
            let now_secs = self.clock.now_unix_secs();
            while join_set.len() < max_in_flight
                && verified.len() < max_valid
                && candidates_inspected < max_inspect
            {
                if tokio::time::Instant::now() >= deadline {
                    budget_exhausted = true;
                    break;
                }
                let Some(Reverse(candidate)) = pending_queue.pop() else {
                    break;
                };
                let peer = candidate.peer_id;
                let in_cooldown = self
                    .cooldown
                    .lock()
                    .map(|c| c.is_in_cooldown(&peer, now_secs))
                    .unwrap_or(false);
                if in_cooldown {
                    continue;
                }
                let peer_str = peer.to_string();
                let entry_key_bytes = match provider_entry_key_bytes(repo_id, &peer_str) {
                    Ok(b) => b,
                    Err(_) => continue,
                };
                let entry_key = kad::RecordKey::new(&entry_key_bytes);
                let node = self.clone();
                let repo = repo_id.to_string();
                candidates_inspected += 1;

                join_set.spawn(async move {
                    let res = node
                        .dht_get_verified_provider_entry(&repo, &peer_str, entry_key)
                        .await;
                    (peer, res)
                });
            }

            if verified.len() >= max_valid {
                budget_exhausted = true;
                break;
            }
            if control_done && cand_stream_closed && pending_queue.is_empty() && join_set.is_empty() {
                break;
            }
            if candidates_inspected >= max_inspect && join_set.is_empty() {
                if !pending_queue.is_empty() || !control_done || !cand_stream_closed {
                    budget_exhausted = true;
                }
                break;
            }

            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                budget_exhausted = true;
                break;
            }

            tokio::select! {
                _ = tokio::time::sleep(rem) => {
                    budget_exhausted = true;
                    break;
                }
                ctrl = async {
                    match control_rx.as_mut() {
                        Some(rx) => rx.await,
                        None => std::future::pending().await,
                    }
                }, if !control_done => {
                    control_rx = None;
                    control_done = true;
                    match ctrl {
                        Ok(terminal) => {
                            if terminal.implies_budget_exhausted() {
                                budget_exhausted = true;
                            }
                        }
                        Err(_) => {
                            budget_exhausted = true;
                        }
                    }
                }
                ev = cand_rx.recv(), if !cand_stream_closed => {
                    match ev {
                        Some(candidate) => {
                            if seen_peers.insert(candidate.peer_id) {
                                pending_queue.push(Reverse(RankedCandidate {
                                    disconnected_flag: !candidate.is_connected,
                                    rank: diversity_rank(repo_id, &candidate.peer_id),
                                    peer_id: candidate.peer_id,
                                }));
                            }
                        }
                        None => {
                            cand_stream_closed = true;
                        }
                    }
                }
                res = join_set.join_next(), if !join_set.is_empty() => {
                    match res {
                        Some(Ok((peer, Ok(Some(record))))) => {
                            if let Ok(mut c) = self.cooldown.lock() {
                                c.record_valid_signature(&peer);
                            }
                            verified.push(record);
                        }
                        Some(Ok((_peer, Ok(None)))) => {
                            // Registros DHT inválidos o ausentes nunca penalizan en cooldown a ningún PeerId.
                        }
                        Some(Ok((_peer, Err(PortError::Timeout)))) => {
                            budget_exhausted = true;
                        }
                        Some(Ok((_peer, Err(PortError::Network(msg)))))
                            if msg.contains("concurrent DHT query limit") =>
                        {
                            budget_exhausted = true;
                        }
                        Some(_) => {}
                        None => {}
                    }
                }
            }
        }

        // Secuencia de cierre determinista por QueryId:
        // 1. Solicitar cancelación explícita de esta consulta concreta si aún no terminó.
        if !control_done
            && let Some(query_id) = query_id_opt
        {
            let cancel_cmd = SwarmCommand::CancelDhtGetProviders { query_id };
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if !rem.is_zero() {
                let _ = tokio::time::timeout(rem, self.cmd_tx.send(cancel_cmd)).await;
            } else {
                let _ = self.cmd_tx.try_send(cancel_cmd);
            }
        }

        // 2. Esperar el estado terminal enviado por el swarm dentro del plazo global.
        if let Some(rx) = control_rx.take() {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                budget_exhausted = true;
            } else {
                match tokio::time::timeout(rem, rx).await {
                    Ok(Ok(terminal)) => {
                        if terminal.implies_budget_exhausted() {
                            budget_exhausted = true;
                        }
                        control_done = true;
                    }
                    Ok(Err(_)) | Err(_) => {
                        budget_exhausted = true;
                    }
                }
            }
        }

        if !control_done || !pending_queue.is_empty() {
            budget_exhausted = true;
        }

        drop(cand_rx);
        join_set.abort_all();

        let providers = if verified.is_empty() {
            Vec::new()
        } else {
            self.register_provider_addresses(verified).await?
        };

        Ok(ProviderDiscoveryOutcome {
            providers,
            budget_exhausted,
            candidates_inspected,
        })
    }
}

#[async_trait]
impl P2pTransport for Libp2pNode {
    async fn fetch_latest_policy(
        &self,
        peer_id: &str,
        repo_id: &str,
        profile: TransportProfile,
    ) -> Result<Option<SignedPolicyDocument>, PortError> {
        ensure_profile_supported(profile)?;
        validate_repo_id(repo_id)?;
        let _ = parse_peer_id(peer_id)?;

        retry_with_backoff(&self.config.retry, || async {
            match self
                .send_governance_request(
                    peer_id,
                    GovernanceRequest::FetchLatestPolicy {
                        repo_id: repo_id.to_string(),
                    },
                )
                .await?
            {
                GovernanceResponse::LatestPolicy(policy) => Ok(policy),
                GovernanceResponse::Rejected(reason) => Err(PortError::Network(reason)),
                other => Err(PortError::Network(format!(
                    "unexpected latest policy response: {other:?}"
                ))),
            }
        })
        .await
    }

    async fn fetch_policy(
        &self,
        peer_id: &str,
        repo_id: &str,
        version: u64,
        profile: TransportProfile,
    ) -> Result<Option<SignedPolicyDocument>, PortError> {
        ensure_profile_supported(profile)?;
        validate_repo_id(repo_id)?;
        let _ = parse_peer_id(peer_id)?;

        retry_with_backoff(&self.config.retry, || async {
            match self
                .send_governance_request(
                    peer_id,
                    GovernanceRequest::FetchPolicy {
                        repo_id: repo_id.to_string(),
                        version,
                    },
                )
                .await?
            {
                GovernanceResponse::Policy(policy) => Ok(policy),
                GovernanceResponse::Rejected(reason) => Err(PortError::Network(reason)),
                other => Err(PortError::Network(format!(
                    "unexpected policy response: {other:?}"
                ))),
            }
        })
        .await
    }

    async fn fetch_ref_update(
        &self,
        peer_id: &str,
        repo_id: &str,
        ref_name: &str,
        profile: TransportProfile,
    ) -> Result<Option<SignedRefUpdate>, PortError> {
        ensure_profile_supported(profile)?;
        validate_repo_id(repo_id)?;
        let _ = parse_peer_id(peer_id)?;

        retry_with_backoff(&self.config.retry, || async {
            match self
                .send_governance_request(
                    peer_id,
                    GovernanceRequest::FetchRefUpdate {
                        repo_id: repo_id.to_string(),
                        ref_name: ref_name.to_string(),
                    },
                )
                .await?
            {
                GovernanceResponse::RefUpdate(update) => Ok(update),
                GovernanceResponse::Rejected(reason) => Err(PortError::Network(reason)),
                other => Err(PortError::Network(format!(
                    "unexpected ref update response: {other:?}"
                ))),
            }
        })
        .await
    }

    async fn broadcast_policy(
        &self,
        policy: &SignedPolicyDocument,
        profile: TransportProfile,
    ) -> Result<(), PortError> {
        ensure_profile_supported(profile)?;
        self.broadcast_governance(GovernanceRequest::BroadcastPolicy {
            policy: policy.clone(),
        })
        .await
    }

    async fn broadcast_proposal(
        &self,
        proposal: &Proposal,
        profile: TransportProfile,
    ) -> Result<(), PortError> {
        ensure_profile_supported(profile)?;
        self.broadcast_governance(GovernanceRequest::BroadcastProposal {
            proposal: proposal.clone(),
        })
        .await
    }

    async fn broadcast_proposal_vote(
        &self,
        vote: &ProposalVote,
        profile: TransportProfile,
    ) -> Result<(), PortError> {
        ensure_profile_supported(profile)?;
        self.broadcast_governance(GovernanceRequest::BroadcastProposalVote { vote: vote.clone() })
            .await
    }

    async fn broadcast_ref_update(
        &self,
        update: &SignedRefUpdate,
        profile: TransportProfile,
    ) -> Result<(), PortError> {
        ensure_profile_supported(profile)?;
        self.broadcast_governance(GovernanceRequest::BroadcastRefUpdate {
            update: update.clone(),
        })
        .await
    }
}

fn map_outbound_failure(err: OutboundFailure) -> PortError {
    match err {
        OutboundFailure::Timeout => PortError::Timeout,
        OutboundFailure::DialFailure => PortError::PeerUnreachable("dial failure".into()),
        OutboundFailure::ConnectionClosed => PortError::PeerUnreachable("connection closed".into()),
        OutboundFailure::UnsupportedProtocols => {
            PortError::Network("remote peer does not support required protocol".into())
        }
        OutboundFailure::Io(io_err) => PortError::Network(format!("protocol IO error: {io_err}")),
    }
}

fn map_dial_error(err: DialError) -> PortError {
    PortError::PeerUnreachable(format!("dial failed: {err}"))
}

struct PendingDhtPut {
    deadline: tokio::time::Instant,
    reply: Option<oneshot::Sender<Result<(), PortError>>>,
}

struct PendingDhtStartProviding {
    deadline: tokio::time::Instant,
    reply: Option<oneshot::Sender<Result<(), PortError>>>,
}

struct PendingDhtGetProviders {
    deadline: tokio::time::Instant,
    seen: HashSet<PeerId>,
    candidate_tx: Option<mpsc::Sender<DhtProviderCandidate>>,
    control_tx: Option<oneshot::Sender<DhtProviderStreamTerminal>>,
    truncated_by_backpressure: bool,
    emitted_count: usize,
    deferred: VecDeque<DhtProviderCandidate>,
    kad_finished: bool,
}

struct PendingDhtGetEntry {
    deadline: tokio::time::Instant,
    repo_id: String,
    expected_peer_id: String,
    discarded_invalid_count: u64,
    reply: oneshot::Sender<Result<Option<ProviderRecord>, PortError>>,
}

fn finish_provider_stream(
    swarm: &mut Swarm<P2pGitBehaviour>,
    pending_providers: &mut HashMap<kad::QueryId, PendingDhtGetProviders>,
    query_id: &kad::QueryId,
    terminal_fn: impl FnOnce(bool) -> DhtProviderStreamTerminal,
) {
    cancel_kad_query(swarm, query_id);
    if let Some(mut pending) = pending_providers.remove(query_id) {
        // Primero soltar el emisor de datos para garantizar que no se envíe ningún candidato
        // después de la señal terminal.
        drop(pending.candidate_tx.take());
        pending.deferred.clear();
        if let Some(tx) = pending.control_tx.take() {
            let _ = tx.send(terminal_fn(pending.truncated_by_backpressure));
        }
    }
}

fn active_dht_queries(
    pending_put: &HashMap<kad::QueryId, PendingDhtPut>,
    pending_start: &HashMap<kad::QueryId, PendingDhtStartProviding>,
    pending_providers: &HashMap<kad::QueryId, PendingDhtGetProviders>,
    pending_entries: &HashMap<kad::QueryId, PendingDhtGetEntry>,
) -> usize {
    pending_put.len() + pending_start.len() + pending_providers.len() + pending_entries.len()
}

fn cancel_kad_query(swarm: &mut Swarm<P2pGitBehaviour>, query_id: &kad::QueryId) {
    if let Some(mut query) = swarm.behaviour_mut().kad.query_mut(query_id) {
        query.finish();
    }
}

fn sweep_expired_dht_queries(
    swarm: &mut Swarm<P2pGitBehaviour>,
    pending_put: &mut HashMap<kad::QueryId, PendingDhtPut>,
    pending_start: &mut HashMap<kad::QueryId, PendingDhtStartProviding>,
    pending_providers: &mut HashMap<kad::QueryId, PendingDhtGetProviders>,
    pending_entries: &mut HashMap<kad::QueryId, PendingDhtGetEntry>,
) {
    let now = tokio::time::Instant::now();

    let expired_put: Vec<kad::QueryId> = pending_put
        .iter()
        .filter(|(_, p)| now >= p.deadline || p.reply.as_ref().is_some_and(|tx| tx.is_closed()))
        .map(|(id, _)| *id)
        .collect();
    for id in expired_put {
        cancel_kad_query(swarm, &id);
        if let Some(p) = pending_put.remove(&id)
            && now >= p.deadline
            && let Some(tx) = p.reply
        {
            let _ = tx.send(Err(PortError::Timeout));
        }
    }

    let expired_start: Vec<kad::QueryId> = pending_start
        .iter()
        .filter(|(_, p)| now >= p.deadline || p.reply.as_ref().is_some_and(|tx| tx.is_closed()))
        .map(|(id, _)| *id)
        .collect();
    for id in expired_start {
        cancel_kad_query(swarm, &id);
        if let Some(p) = pending_start.remove(&id)
            && now >= p.deadline
            && let Some(tx) = p.reply
        {
            let _ = tx.send(Err(PortError::Timeout));
        }
    }

    let expired_providers: Vec<(kad::QueryId, bool)> = pending_providers
        .iter()
        .filter_map(|(id, p)| {
            if now >= p.deadline {
                Some((*id, true))
            } else if p.candidate_tx.as_ref().is_none_or(|tx| tx.is_closed()) {
                Some((*id, false))
            } else {
                None
            }
        })
        .collect();
    for (id, timed_out) in expired_providers {
        if timed_out {
            finish_provider_stream(swarm, pending_providers, &id, |truncated| {
                DhtProviderStreamTerminal::TimedOut {
                    truncated_by_backpressure: truncated,
                }
            });
        } else {
            finish_provider_stream(swarm, pending_providers, &id, |truncated| {
                DhtProviderStreamTerminal::Cancelled {
                    truncated_by_backpressure: truncated,
                }
            });
        }
    }

    let expired_entries: Vec<kad::QueryId> = pending_entries
        .iter()
        .filter(|(_, p)| now >= p.deadline || p.reply.is_closed())
        .map(|(id, _)| *id)
        .collect();
    for id in expired_entries {
        cancel_kad_query(swarm, &id);
        if let Some(p) = pending_entries.remove(&id)
            && now >= p.deadline
        {
            let _ = p.reply.send(Err(PortError::Timeout));
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_swarm_loop<G, O>(
    mut swarm: Swarm<P2pGitBehaviour>,
    config: P2pConfig,
    local_keypair: Arc<libp2p::identity::Keypair>,
    clock: Arc<dyn P2pClock>,
    reannounce_count: Arc<AtomicU64>,
    reannounce_notify: Arc<Notify>,
    connection_notify: Arc<Notify>,
    shutdown_notify: Arc<Notify>,
    stopped: Arc<AtomicBool>,
    broadcast_completions: Arc<AtomicU64>,
    broadcast_notify: Arc<Notify>,
    dht_invalid_before_valid_count: Arc<AtomicU64>,
    mut cmd_rx: mpsc::Receiver<SwarmCommand>,
    internal_tx: mpsc::Sender<InternalEvent>,
    mut internal_rx: mpsc::Receiver<InternalEvent>,
    inbound_tx: mpsc::Sender<InboundGovernanceMessage>,
    governance_source: Arc<G>,
    object_source: Arc<O>,
) where
    G: GovernanceReadSource + 'static,
    O: ObjectReadSource + 'static,
{
    let mut pending_gov: HashMap<OutboundRequestId, oneshot::Sender<Result<GovernanceResponse, PortError>>> =
        HashMap::new();
    let mut pending_broadcast_ids: HashSet<OutboundRequestId> = HashSet::new();
    let mut pending_obj: HashMap<OutboundRequestId, oneshot::Sender<Result<ObjectResponse, PortError>>> =
        HashMap::new();
    let mut pending_dht_put: HashMap<kad::QueryId, PendingDhtPut> = HashMap::new();
    let mut pending_dht_start_providing: HashMap<kad::QueryId, PendingDhtStartProviding> =
        HashMap::new();
    let mut pending_dht_get_providers: HashMap<kad::QueryId, PendingDhtGetProviders> =
        HashMap::new();
    let mut pending_dht_get_entry: HashMap<kad::QueryId, PendingDhtGetEntry> = HashMap::new();
    let mut pending_dials: HashMap<ConnectionId, oneshot::Sender<Result<(), PortError>>> =
        HashMap::new();
    let mut emit_gate: Option<Arc<ProviderEmitGate>> = None;
    let mut announced_repos: BTreeSet<String> = BTreeSet::new();
    let global_inbound_sem = Arc::new(Semaphore::new(config.limits.max_inbound_tasks_global));
    let mut per_peer_sems: HashMap<PeerId, Arc<Semaphore>> = HashMap::new();
    let mut dedup = BoundedDedup::new(config.limits.max_dedup_entries);
    let source_timeout = config.timeouts.request_response_timeout;
    let local_peer_id = swarm.local_peer_id().to_string();

    let sweep_period = (config.timeouts.dht_query_timeout / 4)
        .clamp(Duration::from_millis(25), Duration::from_millis(250));
    let mut sweep_interval = tokio::time::interval(sweep_period);
    sweep_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    sweep_interval.tick().await;

    let mut reannounce_interval = tokio::time::interval(config.timeouts.dht_reannounce_interval);
    reannounce_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    reannounce_interval.tick().await;

    loop {
        pending_dials.retain(|_, tx| !tx.is_closed());
        pending_gov.retain(|_, tx| !tx.is_closed());
        pending_obj.retain(|_, tx| !tx.is_closed());
        sweep_expired_dht_queries(
            &mut swarm,
            &mut pending_dht_put,
            &mut pending_dht_start_providing,
            &mut pending_dht_get_providers,
            &mut pending_dht_get_entry,
        );

        tokio::select! {
            _ = sweep_interval.tick() => {
                sweep_expired_dht_queries(
                    &mut swarm,
                    &mut pending_dht_put,
                    &mut pending_dht_start_providing,
                    &mut pending_dht_get_providers,
                    &mut pending_dht_get_entry,
                );
            }
            _ = reannounce_interval.tick() => {
                if !announced_repos.is_empty() {
                    let addresses: Vec<String> = swarm.listeners().map(ToString::to_string).collect();
                    if !addresses.is_empty() {
                        let now = clock.now_unix_secs();
                        let deadline = tokio::time::Instant::now() + config.timeouts.dht_query_timeout;
                        for repo_id in &announced_repos {
                            let active = active_dht_queries(
                                &pending_dht_put,
                                &pending_dht_start_providing,
                                &pending_dht_get_providers,
                                &pending_dht_get_entry,
                            );
                            if active.saturating_add(2) > config.limits.max_concurrent_dht_queries {
                                break;
                            }
                            let Ok(entry) = DhtProviderEntry::sign(
                                &local_keypair,
                                repo_id,
                                addresses.clone(),
                                now,
                                config.dht_record_ttl_secs,
                                &config.limits,
                            ) else {
                                continue;
                            };
                            let Ok(encoded) = encode_provider_entry(&entry, &config.limits) else {
                                continue;
                            };
                            let (Ok(provider_key_bytes), Ok(entry_key_bytes)) = (
                                provider_record_key_bytes(repo_id),
                                provider_entry_key_bytes(repo_id, &local_peer_id),
                            ) else {
                                continue;
                            };
                            let provider_key = kad::RecordKey::new(&provider_key_bytes);
                            if let Ok(qid) = swarm.behaviour_mut().kad.start_providing(provider_key) {
                                pending_dht_start_providing.insert(
                                    qid,
                                    PendingDhtStartProviding {
                                        deadline,
                                        reply: None,
                                    },
                                );
                            }
                            let record = kad::Record::new(kad::RecordKey::new(&entry_key_bytes), encoded);
                            if let Ok(qid) = swarm.behaviour_mut().kad.put_record(record, kad::Quorum::One) {
                                pending_dht_put.insert(
                                    qid,
                                    PendingDhtPut {
                                        deadline,
                                        reply: None,
                                    },
                                );
                            }
                        }
                        reannounce_count.fetch_add(1, Ordering::Release);
                        reannounce_notify.notify_waiters();
                    }
                }
            }
            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    SwarmCommand::ListenOn { addr, reply } => {
                        let res = swarm
                            .listen_on(addr)
                            .map(|_| ())
                            .map_err(|e| PortError::Network(format!("listen failed: {e}")));
                        let _ = reply.send(res);
                    }
                    SwarmCommand::GetListenAddrs { reply } => {
                        let addrs = swarm.listeners().map(ToString::to_string).collect();
                        let _ = reply.send(addrs);
                    }
                    SwarmCommand::AddPeerAddress { peer_id, addr, reply } => {
                        swarm.behaviour_mut().kad.add_address(&peer_id, addr.clone());
                        swarm.add_peer_address(peer_id, addr);
                        let _ = reply.send(());
                    }
                    SwarmCommand::DialAddr { addr, reply } => {
                        let opts = DialOpts::unknown_peer_id().address(addr).build();
                        let conn_id = opts.connection_id();
                        match swarm.dial(opts) {
                            Ok(()) => {
                                pending_dials.insert(conn_id, reply);
                            }
                            Err(err) => {
                                let _ = reply.send(Err(map_dial_error(err)));
                            }
                        }
                    }
                    SwarmCommand::ConnectedPeers { reply } => {
                        let peers = swarm.connected_peers().map(ToString::to_string).collect();
                        let _ = reply.send(peers);
                    }
                    SwarmCommand::DisconnectPeer { peer_id, reply } => {
                        let _ = swarm.disconnect_peer_id(peer_id);
                        let _ = reply.send(());
                    }
                    SwarmCommand::RegisterAnnouncedRepo { repo_id, reply } => {
                        if !announced_repos.contains(&repo_id)
                            && announced_repos.len() >= config.limits.max_announced_repos
                        {
                            let _ = reply.send(Err(PortError::Network(
                                "announced repository limit reached".into(),
                            )));
                        } else {
                            announced_repos.insert(repo_id);
                            let _ = reply.send(Ok(()));
                        }
                    }
                    SwarmCommand::RegisterProviderAddresses { providers, reply } => {
                        let mut connected = Vec::new();
                        let mut disconnected = Vec::new();
                        for provider in providers {
                            let Ok(peer_id) = PeerId::from_str(&provider.peer_id) else {
                                continue;
                            };
                            for addr_str in &provider.addresses {
                                let Ok(addr) = Multiaddr::from_str(addr_str) else {
                                    continue;
                                };
                                let Ok(clean_addr) = strip_matching_p2p_suffix(&addr, &peer_id) else {
                                    continue;
                                };
                                swarm.behaviour_mut().kad.add_address(&peer_id, clean_addr.clone());
                                swarm.add_peer_address(peer_id, clean_addr);
                            }
                            if swarm.is_connected(&peer_id) {
                                connected.push(provider);
                            } else {
                                disconnected.push(provider);
                            }
                        }
                        connected.extend(disconnected);
                        let _ = reply.send(connected);
                    }
                    SwarmCommand::CancelExpiredDhtQueries => {
                        sweep_expired_dht_queries(
                            &mut swarm,
                            &mut pending_dht_put,
                            &mut pending_dht_start_providing,
                            &mut pending_dht_get_providers,
                            &mut pending_dht_get_entry,
                        );
                    }
                    SwarmCommand::ActiveDhtQueryCount { reply } => {
                        sweep_expired_dht_queries(
                            &mut swarm,
                            &mut pending_dht_put,
                            &mut pending_dht_start_providing,
                            &mut pending_dht_get_providers,
                            &mut pending_dht_get_entry,
                        );
                        let count = active_dht_queries(
                            &pending_dht_put,
                            &pending_dht_start_providing,
                            &pending_dht_get_providers,
                            &pending_dht_get_entry,
                        );
                        let _ = reply.send(count);
                    }
                    SwarmCommand::DhtPutRaw { key, value, reply } => {
                        if active_dht_queries(
                            &pending_dht_put,
                            &pending_dht_start_providing,
                            &pending_dht_get_providers,
                            &pending_dht_get_entry,
                        ) >= config.limits.max_concurrent_dht_queries
                        {
                            let _ = reply.send(Err(PortError::Network(
                                "concurrent DHT query limit reached".into(),
                            )));
                            continue;
                        }
                        let record = kad::Record::new(key, value);
                        match swarm.behaviour_mut().kad.put_record(record, kad::Quorum::One) {
                            Ok(query_id) => {
                                pending_dht_put.insert(
                                    query_id,
                                    PendingDhtPut {
                                        deadline: tokio::time::Instant::now()
                                            + config.timeouts.dht_query_timeout,
                                        reply: Some(reply),
                                    },
                                );
                            }
                            Err(err) => {
                                let _ = reply.send(Err(PortError::Network(format!("DHT put failed: {err}"))));
                            }
                        }
                    }
                    SwarmCommand::DhtStartProviding { key, reply } => {
                        if active_dht_queries(
                            &pending_dht_put,
                            &pending_dht_start_providing,
                            &pending_dht_get_providers,
                            &pending_dht_get_entry,
                        ) >= config.limits.max_concurrent_dht_queries
                        {
                            let _ = reply.send(Err(PortError::Network(
                                "concurrent DHT query limit reached".into(),
                            )));
                            continue;
                        }
                        match swarm.behaviour_mut().kad.start_providing(key) {
                            Ok(query_id) => {
                                pending_dht_start_providing.insert(
                                    query_id,
                                    PendingDhtStartProviding {
                                        deadline: tokio::time::Instant::now()
                                            + config.timeouts.dht_query_timeout,
                                        reply: Some(reply),
                                    },
                                );
                            }
                            Err(err) => {
                                let _ = reply.send(Err(PortError::Network(format!(
                                    "DHT start_providing failed: {err}"
                                ))));
                            }
                        }
                    }
                    SwarmCommand::SetProviderEmitGate { gate, reply } => {
                        emit_gate = gate;
                        let _ = reply.send(());
                    }
                    SwarmCommand::ResumeProviderEmitGate { reply } => {
                        if let Some(ref gate) = emit_gate {
                            gate.resume();
                        }
                        let ids: Vec<kad::QueryId> = pending_dht_get_providers.keys().copied().collect();
                        for id in ids {
                            let mut finish_state: Option<bool> = None;
                            if let Some(pending) = pending_dht_get_providers.get_mut(&id) {
                                while let Some(cand) = pending.deferred.pop_front() {
                                    if let Some(ref tx) = pending.candidate_tx {
                                        match tx.try_send(cand) {
                                            Ok(()) => {
                                                pending.emitted_count += 1;
                                            }
                                            Err(mpsc::error::TrySendError::Full(_)) => {
                                                pending.truncated_by_backpressure = true;
                                            }
                                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                                finish_state = Some(true);
                                                break;
                                            }
                                        }
                                    }
                                }
                                if finish_state.is_none() && pending.kad_finished {
                                    finish_state = Some(false);
                                }
                            }
                            match finish_state {
                                Some(true) => {
                                    finish_provider_stream(
                                        &mut swarm,
                                        &mut pending_dht_get_providers,
                                        &id,
                                        |truncated| DhtProviderStreamTerminal::Cancelled {
                                            truncated_by_backpressure: truncated,
                                        },
                                    );
                                }
                                Some(false) => {
                                    finish_provider_stream(
                                        &mut swarm,
                                        &mut pending_dht_get_providers,
                                        &id,
                                        |truncated| DhtProviderStreamTerminal::Completed {
                                            truncated_by_backpressure: truncated,
                                        },
                                    );
                                }
                                None => {}
                            }
                        }
                        let _ = reply.send(());
                    }
                    SwarmCommand::DhtGetProviders {
                        key,
                        candidate_tx,
                        control_tx,
                        started_reply,
                    } => {
                        if active_dht_queries(
                            &pending_dht_put,
                            &pending_dht_start_providing,
                            &pending_dht_get_providers,
                            &pending_dht_get_entry,
                        ) >= config.limits.max_concurrent_dht_queries
                        {
                            drop(candidate_tx);
                            let _ = control_tx.send(DhtProviderStreamTerminal::Cancelled {
                                truncated_by_backpressure: true,
                            });
                            let _ = started_reply.send(None);
                            continue;
                        }
                        let query_id = swarm.behaviour_mut().kad.get_providers(key);
                        pending_dht_get_providers.insert(
                            query_id,
                            PendingDhtGetProviders {
                                deadline: tokio::time::Instant::now()
                                    + config.timeouts.dht_query_timeout,
                                seen: HashSet::new(),
                                candidate_tx: Some(candidate_tx),
                                control_tx: Some(control_tx),
                                truncated_by_backpressure: false,
                                emitted_count: 0,
                                deferred: VecDeque::new(),
                                kad_finished: false,
                            },
                        );
                        let _ = started_reply.send(Some(query_id));
                    }
                    SwarmCommand::CancelDhtGetProviders { query_id } => {
                        if pending_dht_get_providers.contains_key(&query_id) {
                            if let Some(ref gate) = emit_gate {
                                gate.mark_cancelled();
                            }
                            finish_provider_stream(
                                &mut swarm,
                                &mut pending_dht_get_providers,
                                &query_id,
                                |truncated| DhtProviderStreamTerminal::Cancelled {
                                    truncated_by_backpressure: truncated,
                                },
                            );
                        }
                    }
                    SwarmCommand::DhtGetVerifiedProviderEntry {
                        repo_id,
                        expected_peer_id,
                        key,
                        reply,
                    } => {
                        if active_dht_queries(
                            &pending_dht_put,
                            &pending_dht_start_providing,
                            &pending_dht_get_providers,
                            &pending_dht_get_entry,
                        ) >= config.limits.max_concurrent_dht_queries
                        {
                            let _ = reply.send(Err(PortError::Network(
                                "concurrent DHT query limit reached".into(),
                            )));
                            continue;
                        }
                        let query_id = swarm.behaviour_mut().kad.get_record(key);
                        pending_dht_get_entry.insert(
                            query_id,
                            PendingDhtGetEntry {
                                deadline: tokio::time::Instant::now()
                                    + config.timeouts.dht_query_timeout,
                                repo_id,
                                expected_peer_id,
                                discarded_invalid_count: 0,
                                reply,
                            },
                        );
                    }
                    SwarmCommand::GovernanceRequest { peer_id, request, reply } => {
                        let req_id = swarm.behaviour_mut().governance.send_request(&peer_id, request);
                        pending_gov.insert(req_id, reply);
                    }
                    SwarmCommand::ObjectRequest { peer_id, request, reply } => {
                        let req_id = swarm.behaviour_mut().objects.send_request(&peer_id, request);
                        pending_obj.insert(req_id, reply);
                    }
                    SwarmCommand::BroadcastGovernance { request, reply } => {
                        let peers: Vec<PeerId> = swarm.connected_peers().copied().collect();
                        for peer in peers {
                            let req_id = swarm
                                .behaviour_mut()
                                .governance
                                .send_request(&peer, request.clone());
                            pending_broadcast_ids.insert(req_id);
                        }
                        let _ = reply.send(Ok(()));
                    }
                    SwarmCommand::Shutdown => {
                        break;
                    }
                }
            }
            Some(internal) = internal_rx.recv() => {
                match internal {
                    InternalEvent::GovernanceReply { channel, response } => {
                        let _ = swarm.behaviour_mut().governance.send_response(channel, response);
                    }
                    InternalEvent::ObjectReply { channel, response } => {
                        let _ = swarm.behaviour_mut().objects.send_response(channel, response);
                    }
                }
            }
            event = swarm.select_next_some() => {
                match event {
                    SwarmEvent::ConnectionEstablished { connection_id, .. } => {
                        if let Some(tx) = pending_dials.remove(&connection_id) {
                            let _ = tx.send(Ok(()));
                        }
                        connection_notify.notify_waiters();
                    }
                    SwarmEvent::ConnectionClosed { peer_id, num_established, .. } => {
                        if num_established == 0 {
                            per_peer_sems.remove(&peer_id);
                        }
                        connection_notify.notify_waiters();
                    }
                    SwarmEvent::OutgoingConnectionError { connection_id, error, .. } => {
                        if let Some(tx) = pending_dials.remove(&connection_id) {
                            let _ = tx.send(Err(map_dial_error(error)));
                        }
                    }
                    SwarmEvent::Behaviour(P2pGitBehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. })) => {
                        for addr in info.listen_addrs {
                            swarm.behaviour_mut().kad.add_address(&peer_id, addr);
                        }
                    }
                    SwarmEvent::Behaviour(P2pGitBehaviourEvent::Kad(kad::Event::InboundRequest { request })) => {
                        match request {
                            kad::InboundRequest::PutRecord { record: Some(record), .. } => {
                                if let Some((repo_id, expected_peer_id)) =
                                    parse_provider_entry_key(record.key.as_ref())
                                    && decode_and_validate_provider_entry(
                                        repo_id,
                                        Some(expected_peer_id),
                                        &record.value,
                                        clock.now_unix_secs(),
                                        &config.limits,
                                        config.max_dht_record_ttl_secs,
                                        config.max_dht_clock_skew_secs,
                                    )
                                    .is_ok()
                                {
                                    let _ = swarm.behaviour_mut().kad.store_mut().put(record);
                                }
                            }
                            kad::InboundRequest::AddProvider {
                                record: Some(provider_record),
                            } if is_valid_provider_index_key(provider_record.key.as_ref()) => {
                                let _ = swarm
                                    .behaviour_mut()
                                    .kad
                                    .store_mut()
                                    .add_provider(provider_record);
                            }
                            _ => {}
                        }
                    }
                    SwarmEvent::Behaviour(P2pGitBehaviourEvent::Kad(kad::Event::OutboundQueryProgressed { id, result, step, .. })) => {
                        match result {
                            kad::QueryResult::PutRecord(res) => {
                                if let Some(pending) = pending_dht_put.remove(&id)
                                    && let Some(tx) = pending.reply
                                {
                                    let mapped = res
                                        .map(|_| ())
                                        .map_err(|e| PortError::Network(format!("DHT put record failed: {e}")));
                                    let _ = tx.send(mapped);
                                }
                            }
                            kad::QueryResult::StartProviding(res) => {
                                if let Some(pending) = pending_dht_start_providing.remove(&id)
                                    && let Some(tx) = pending.reply
                                {
                                    let mapped = res
                                        .map(|_| ())
                                        .map_err(|e| PortError::Network(format!("DHT start_providing failed: {e}")));
                                    let _ = tx.send(mapped);
                                }
                            }
                            kad::QueryResult::GetProviders(res) => {
                                enum FinishKind {
                                    Completed,
                                    TimedOut,
                                    Cancelled,
                                }
                                let mut finish_kind: Option<FinishKind> = None;
                                match res {
                                    Ok(kad::GetProvidersOk::FoundProviders { providers, .. }) => {
                                        if let Some(pending) = pending_dht_get_providers.get_mut(&id) {
                                            for peer in providers {
                                                if pending.seen.insert(peer) {
                                                    let cand = DhtProviderCandidate {
                                                        peer_id: peer,
                                                        is_connected: swarm.is_connected(&peer),
                                                    };
                                                    if let Some(ref gate) = emit_gate
                                                        && gate.is_paused(pending.emitted_count)
                                                    {
                                                        pending.deferred.push_back(cand);
                                                        gate.mark_paused();
                                                        continue;
                                                    }
                                                    if let Some(ref tx) = pending.candidate_tx {
                                                        match tx.try_send(cand) {
                                                            Ok(()) => {
                                                                pending.emitted_count += 1;
                                                            }
                                                            Err(mpsc::error::TrySendError::Full(_)) => {
                                                                pending.truncated_by_backpressure = true;
                                                            }
                                                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                                                finish_kind = Some(FinishKind::Cancelled);
                                                                break;
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            if finish_kind.is_none() && step.last {
                                                if pending.deferred.is_empty() {
                                                    finish_kind = Some(FinishKind::Completed);
                                                } else {
                                                    pending.kad_finished = true;
                                                }
                                            }
                                        }
                                    }
                                    Ok(kad::GetProvidersOk::FinishedWithNoAdditionalRecord { .. }) => {
                                        if let Some(pending) = pending_dht_get_providers.get_mut(&id) {
                                            if pending.deferred.is_empty() {
                                                finish_kind = Some(FinishKind::Completed);
                                            } else {
                                                pending.kad_finished = true;
                                            }
                                        }
                                    }
                                    Err(kad::GetProvidersError::Timeout { .. }) => {
                                        finish_kind = Some(FinishKind::TimedOut);
                                    }
                                }
                                if let Some(kind) = finish_kind {
                                    finish_provider_stream(
                                        &mut swarm,
                                        &mut pending_dht_get_providers,
                                        &id,
                                        |truncated| match kind {
                                            FinishKind::Completed => {
                                                DhtProviderStreamTerminal::Completed {
                                                    truncated_by_backpressure: truncated,
                                                }
                                            }
                                            FinishKind::TimedOut => {
                                                DhtProviderStreamTerminal::TimedOut {
                                                    truncated_by_backpressure: truncated,
                                                }
                                            }
                                            FinishKind::Cancelled => {
                                                DhtProviderStreamTerminal::Cancelled {
                                                    truncated_by_backpressure: truncated,
                                                }
                                            }
                                        },
                                    );
                                }
                            }
                            kad::QueryResult::GetRecord(res) => {
                                match res {
                                    Ok(kad::GetRecordOk::FoundRecord(peer_record)) => {
                                        let validation = pending_dht_get_entry.get(&id).map(|pending| {
                                            decode_and_validate_provider_entry(
                                                &pending.repo_id,
                                                Some(&pending.expected_peer_id),
                                                &peer_record.record.value,
                                                clock.now_unix_secs(),
                                                &config.limits,
                                                config.max_dht_record_ttl_secs,
                                                config.max_dht_clock_skew_secs,
                                            )
                                        });
                                        if let Some(Ok(provider_record)) = validation {
                                            cancel_kad_query(&mut swarm, &id);
                                            if let Some(pending) = pending_dht_get_entry.remove(&id) {
                                                if pending.discarded_invalid_count > 0 {
                                                    dht_invalid_before_valid_count
                                                        .fetch_add(1, Ordering::Release);
                                                }
                                                let _ = pending.reply.send(Ok(Some(provider_record)));
                                            }
                                        } else {
                                            if let Some(pending) = pending_dht_get_entry.get_mut(&id) {
                                                pending.discarded_invalid_count = pending
                                                    .discarded_invalid_count
                                                    .saturating_add(1);
                                            }
                                            if step.last
                                                && let Some(pending) = pending_dht_get_entry.remove(&id)
                                            {
                                                // Descartar sin aplicar cooldown; si hubo otra copia válida
                                                // en la consulta antes de `step.last`, ya se aceptó arriba.
                                                let _ = pending.reply.send(Ok(None));
                                            }
                                        }
                                    }
                                    Ok(kad::GetRecordOk::FinishedWithNoAdditionalRecord { .. })
                                    | Err(kad::GetRecordError::NotFound { .. })
                                    | Err(_) => {
                                        if let Some(pending) = pending_dht_get_entry.remove(&id) {
                                            let _ = pending.reply.send(Ok(None));
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    SwarmEvent::Behaviour(P2pGitBehaviourEvent::Governance(event)) => {
                        match event {
                            request_response::Event::Message { peer, message, .. } => {
                                match message {
                                    request_response::Message::Request { request, channel, .. } => {
                                        let peer_sem = per_peer_sems
                                            .entry(peer)
                                            .or_insert_with(|| {
                                                Arc::new(Semaphore::new(config.limits.max_inbound_tasks_per_peer))
                                            })
                                            .clone();
                                        handle_governance_request(
                                            request,
                                            channel,
                                            &mut dedup,
                                            &inbound_tx,
                                            &internal_tx,
                                            &governance_source,
                                            &global_inbound_sem,
                                            &peer_sem,
                                            source_timeout,
                                        );
                                    }
                                    request_response::Message::Response { request_id, response } => {
                                        if let Some(tx) = pending_gov.remove(&request_id) {
                                            let _ = tx.send(Ok(response));
                                        }
                                        if pending_broadcast_ids.remove(&request_id) {
                                            broadcast_completions.fetch_add(1, Ordering::Release);
                                            broadcast_notify.notify_waiters();
                                        }
                                    }
                                }
                            }
                            request_response::Event::OutboundFailure { request_id, error, .. } => {
                                if let Some(tx) = pending_gov.remove(&request_id) {
                                    let _ = tx.send(Err(map_outbound_failure(error)));
                                }
                                if pending_broadcast_ids.remove(&request_id) {
                                    broadcast_completions.fetch_add(1, Ordering::Release);
                                    broadcast_notify.notify_waiters();
                                }
                            }
                            request_response::Event::InboundFailure { .. }
                            | request_response::Event::ResponseSent { .. } => {}
                        }
                    }
                    SwarmEvent::Behaviour(P2pGitBehaviourEvent::Objects(event)) => {
                        match event {
                            request_response::Event::Message { peer, message, .. } => {
                                match message {
                                    request_response::Message::Request { request, channel, .. } => {
                                        let peer_sem = per_peer_sems
                                            .entry(peer)
                                            .or_insert_with(|| {
                                                Arc::new(Semaphore::new(config.limits.max_inbound_tasks_per_peer))
                                            })
                                            .clone();
                                        handle_object_request(
                                            request,
                                            channel,
                                            &internal_tx,
                                            &object_source,
                                            &global_inbound_sem,
                                            &peer_sem,
                                            source_timeout,
                                        );
                                    }
                                    request_response::Message::Response { request_id, response } => {
                                        if let Some(tx) = pending_obj.remove(&request_id) {
                                            let _ = tx.send(Ok(response));
                                        }
                                    }
                                }
                            }
                            request_response::Event::OutboundFailure { request_id, error, .. } => {
                                if let Some(tx) = pending_obj.remove(&request_id) {
                                    let _ = tx.send(Err(map_outbound_failure(error)));
                                }
                            }
                            request_response::Event::InboundFailure { .. }
                            | request_response::Event::ResponseSent { .. } => {}
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    stopped.store(true, Ordering::Release);
    shutdown_notify.notify_waiters();
}

fn try_acquire_inbound_permits(
    global_sem: &Arc<Semaphore>,
    peer_sem: &Arc<Semaphore>,
) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
    let global_permit = global_sem.clone().try_acquire_owned().ok()?;
    let peer_permit = peer_sem.clone().try_acquire_owned().ok()?;
    Some((global_permit, peer_permit))
}

fn enqueue_inbound_with_dedup(
    tag: &str,
    dedup_bytes: Option<Vec<u8>>,
    msg: InboundGovernanceMessage,
    dedup: &mut BoundedDedup,
    inbound_tx: &mpsc::Sender<InboundGovernanceMessage>,
) -> GovernanceResponse {
    let Some(bytes) = dedup_bytes else {
        return GovernanceResponse::Rejected("failed to serialize broadcast for dedup".into());
    };
    let digest = BoundedDedup::compute_digest(tag, &bytes);
    if dedup.contains(&digest) {
        return GovernanceResponse::Ack;
    }
    match inbound_tx.try_send(msg) {
        Ok(()) => {
            dedup.insert(digest);
            GovernanceResponse::Ack
        }
        Err(_) => GovernanceResponse::Rejected("inbound governance queue full; retry later".into()),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_governance_request<G: GovernanceReadSource + 'static>(
    request: GovernanceRequest,
    channel: ResponseChannel<GovernanceResponse>,
    dedup: &mut BoundedDedup,
    inbound_tx: &mpsc::Sender<InboundGovernanceMessage>,
    internal_tx: &mpsc::Sender<InternalEvent>,
    source: &Arc<G>,
    global_sem: &Arc<Semaphore>,
    peer_sem: &Arc<Semaphore>,
    source_timeout: Duration,
) {
    match request {
        GovernanceRequest::FetchLatestPolicy { repo_id } => {
            let Some((global_permit, peer_permit)) =
                try_acquire_inbound_permits(global_sem, peer_sem)
            else {
                let _ = internal_tx.try_send(InternalEvent::GovernanceReply {
                    channel,
                    response: GovernanceResponse::Rejected(
                        "inbound concurrency limit reached".into(),
                    ),
                });
                return;
            };
            let src = source.clone();
            let tx = internal_tx.clone();
            tokio::spawn(async move {
                let _permits = (global_permit, peer_permit);
                let response = match tokio::time::timeout(source_timeout, src.latest_policy(&repo_id)).await {
                    Ok(Ok(policy)) => GovernanceResponse::LatestPolicy(policy),
                    Ok(Err(e)) => GovernanceResponse::Rejected(e.to_string()),
                    Err(_) => GovernanceResponse::Rejected("governance source timed out".into()),
                };
                let _ = tx
                    .send(InternalEvent::GovernanceReply { channel, response })
                    .await;
            });
        }
        GovernanceRequest::FetchPolicy { repo_id, version } => {
            let Some((global_permit, peer_permit)) =
                try_acquire_inbound_permits(global_sem, peer_sem)
            else {
                let _ = internal_tx.try_send(InternalEvent::GovernanceReply {
                    channel,
                    response: GovernanceResponse::Rejected(
                        "inbound concurrency limit reached".into(),
                    ),
                });
                return;
            };
            let src = source.clone();
            let tx = internal_tx.clone();
            tokio::spawn(async move {
                let _permits = (global_permit, peer_permit);
                let response = match tokio::time::timeout(source_timeout, src.policy(&repo_id, version)).await {
                    Ok(Ok(policy)) => GovernanceResponse::Policy(policy),
                    Ok(Err(e)) => GovernanceResponse::Rejected(e.to_string()),
                    Err(_) => GovernanceResponse::Rejected("governance source timed out".into()),
                };
                let _ = tx
                    .send(InternalEvent::GovernanceReply { channel, response })
                    .await;
            });
        }
        GovernanceRequest::FetchRefUpdate { repo_id, ref_name } => {
            let Some((global_permit, peer_permit)) =
                try_acquire_inbound_permits(global_sem, peer_sem)
            else {
                let _ = internal_tx.try_send(InternalEvent::GovernanceReply {
                    channel,
                    response: GovernanceResponse::Rejected(
                        "inbound concurrency limit reached".into(),
                    ),
                });
                return;
            };
            let src = source.clone();
            let tx = internal_tx.clone();
            tokio::spawn(async move {
                let _permits = (global_permit, peer_permit);
                let response =
                    match tokio::time::timeout(source_timeout, src.ref_update(&repo_id, &ref_name)).await {
                        Ok(Ok(update)) => GovernanceResponse::RefUpdate(update),
                        Ok(Err(e)) => GovernanceResponse::Rejected(e.to_string()),
                        Err(_) => GovernanceResponse::Rejected("governance source timed out".into()),
                    };
                let _ = tx
                    .send(InternalEvent::GovernanceReply { channel, response })
                    .await;
            });
        }
        GovernanceRequest::BroadcastPolicy { policy } => {
            let response = enqueue_inbound_with_dedup(
                "policy",
                serde_json::to_vec(&policy).ok(),
                InboundGovernanceMessage::Policy(Box::new(policy)),
                dedup,
                inbound_tx,
            );
            let _ = internal_tx.try_send(InternalEvent::GovernanceReply { channel, response });
        }
        GovernanceRequest::BroadcastProposal { proposal } => {
            let response = enqueue_inbound_with_dedup(
                "proposal",
                serde_json::to_vec(&proposal).ok(),
                InboundGovernanceMessage::Proposal(Box::new(proposal)),
                dedup,
                inbound_tx,
            );
            let _ = internal_tx.try_send(InternalEvent::GovernanceReply { channel, response });
        }
        GovernanceRequest::BroadcastProposalVote { vote } => {
            let response = enqueue_inbound_with_dedup(
                "vote",
                serde_json::to_vec(&vote).ok(),
                InboundGovernanceMessage::ProposalVote(Box::new(vote)),
                dedup,
                inbound_tx,
            );
            let _ = internal_tx.try_send(InternalEvent::GovernanceReply { channel, response });
        }
        GovernanceRequest::BroadcastRefUpdate { update } => {
            let response = enqueue_inbound_with_dedup(
                "ref_update",
                serde_json::to_vec(&update).ok(),
                InboundGovernanceMessage::RefUpdate(Box::new(update)),
                dedup,
                inbound_tx,
            );
            let _ = internal_tx.try_send(InternalEvent::GovernanceReply { channel, response });
        }
    }
}

fn handle_object_request<O: ObjectReadSource + 'static>(
    request: ObjectRequest,
    channel: ResponseChannel<ObjectResponse>,
    internal_tx: &mpsc::Sender<InternalEvent>,
    source: &Arc<O>,
    global_sem: &Arc<Semaphore>,
    peer_sem: &Arc<Semaphore>,
    source_timeout: Duration,
) {
    let Some((global_permit, peer_permit)) = try_acquire_inbound_permits(global_sem, peer_sem)
    else {
        let _ = internal_tx.try_send(InternalEvent::ObjectReply {
            channel,
            response: ObjectResponse::Rejected("inbound concurrency limit reached".into()),
        });
        return;
    };
    let src = source.clone();
    let tx = internal_tx.clone();
    tokio::spawn(async move {
        let _permits = (global_permit, peer_permit);
        let response = match request {
            ObjectRequest::GetManifest { repo_id, object_id } => {
                match tokio::time::timeout(source_timeout, src.get_manifest(&repo_id, &object_id)).await {
                    Ok(Ok(manifest)) => ObjectResponse::Manifest(manifest),
                    Ok(Err(e)) => ObjectResponse::Rejected(e.to_string()),
                    Err(_) => ObjectResponse::Rejected("object source timed out".into()),
                }
            }
            ObjectRequest::GetChunk {
                repo_id,
                object_id,
                chunk_index,
            } => {
                match tokio::time::timeout(
                    source_timeout,
                    src.get_chunk(&repo_id, &object_id, chunk_index),
                )
                .await
                {
                    Ok(Ok(chunk)) => ObjectResponse::Chunk(chunk),
                    Ok(Err(e)) => ObjectResponse::Rejected(e.to_string()),
                    Err(_) => ObjectResponse::Rejected("object source timed out".into()),
                }
            }
        };
        let _ = tx
            .send(InternalEvent::ObjectReply { channel, response })
            .await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_peer() -> PeerId {
        libp2p::identity::Keypair::generate_ed25519()
            .public()
            .to_peer_id()
    }

    #[test]
    fn invalid_signature_cooldown_backoff_expiration_redemption_and_eviction() {
        let mut cd =
            InvalidSignatureCooldown::new(2, Duration::from_secs(10), Duration::from_secs(25));
        let p1 = test_peer();
        let p2 = test_peer();
        let p3 = test_peer();
        let now = 1_000;

        // New peers are never blocked
        assert!(!cd.is_in_cooldown(&p1, now));
        assert!(!cd.is_in_cooldown(&p2, now));

        // Strike 1: base = 10s
        cd.record_invalid_signature(p1, now);
        assert!(cd.is_in_cooldown(&p1, now));
        assert!(cd.is_in_cooldown(&p1, now + 9));
        assert!(!cd.is_in_cooldown(&p1, now + 10));
        assert!(!cd.is_in_cooldown(&p2, now));

        // Strike 2: 20s
        cd.record_invalid_signature(p1, now + 10);
        assert!(cd.is_in_cooldown(&p1, now + 29));
        assert!(!cd.is_in_cooldown(&p1, now + 30));

        // Strike 3: capped at max = 25s
        cd.record_invalid_signature(p1, now + 30);
        assert!(cd.is_in_cooldown(&p1, now + 54));
        assert!(!cd.is_in_cooldown(&p1, now + 55));

        // Valid signature redeems immediately
        cd.record_valid_signature(&p1);
        assert!(!cd.is_in_cooldown(&p1, now + 30));

        // Bounded map evicts oldest entry when full
        cd.record_invalid_signature(p1, now + 100);
        cd.record_invalid_signature(p2, now + 101);
        cd.record_invalid_signature(p3, now + 102);
        assert_eq!(cd.entries.len(), 2);
        assert!(!cd.is_in_cooldown(&p1, now + 102));
        assert!(cd.is_in_cooldown(&p2, now + 102));
        assert!(cd.is_in_cooldown(&p3, now + 102));
    }
}
