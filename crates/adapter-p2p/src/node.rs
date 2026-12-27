use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use domain::policy::SignedPolicyDocument;
use domain::refs_and_proposals::{Proposal, ProposalVote, SignedRefUpdate};
use futures::StreamExt;
use libp2p::kad::store::MemoryStore;
use libp2p::request_response::{
    self, OutboundFailure, OutboundRequestId, ProtocolSupport, ResponseChannel,
};
use libp2p::swarm::dial_opts::DialOpts;
use libp2p::swarm::{ConnectionId, DialError, SwarmEvent};
use libp2p::{Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder, identify, kad, noise, tcp, yamux};
use ports::{P2pTransport, PeerDiscovery, PortError, ProviderRecord, TransportProfile};
use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

use crate::behaviour::{P2pGitBehaviour, P2pGitBehaviourEvent};
use crate::codec::{
    GOVERNANCE_PROTOCOL_NAME, GovernanceCodec, GovernanceRequest, GovernanceResponse,
    OBJECTS_PROTOCOL_NAME, ObjectCodec, ObjectRequest, ObjectResponse,
};
use crate::config::P2pConfig;
use crate::dht::{
    DhtProviderEntry, decode_and_validate_dht_record, encode_provider_record_set,
    merge_provider_entry, provider_record_key_bytes, validate_repo_id,
};
use crate::transfer::{
    ObjectChunk, ObjectManifest, ObjectReadSource, ObjectStaging, retry_with_backoff,
    validate_object_manifest,
};

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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

fn parse_multiaddr(addr: &str) -> Result<Multiaddr, PortError> {
    Multiaddr::from_str(addr)
        .map_err(|_| PortError::InvalidInput("invalid multiaddr format".into()))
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
    DhtGetRaw {
        key: kad::RecordKey,
        reply: oneshot::Sender<Result<Option<Vec<u8>>, PortError>>,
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
    config: P2pConfig,
    cmd_tx: mpsc::Sender<SwarmCommand>,
}

impl Libp2pNode {
    /// Arranca un nuevo nodo `libp2p` y devuelve el handle junto al canal acotado de mensajes entrantes.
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
        config.validate()?;
        let addr = parse_multiaddr(listen_addr)?;

        let mut swarm = SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )
            .map_err(|e| PortError::Network(format!("failed to build TCP transport: {e}")))?
            .with_behaviour(|key| {
                let peer_id = key.public().to_peer_id();
                let store = MemoryStore::new(peer_id);
                let mut kad_config = kad::Config::new(StreamProtocol::new("/p2p-git/kad/1.0.0"));
                kad_config.set_query_timeout(config.timeouts.dht_query_timeout);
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
        let (cmd_tx, cmd_rx) = mpsc::channel(256);
        let (inbound_tx, inbound_rx) = mpsc::channel(config.inbound_channel_capacity);
        let (internal_tx, internal_rx) = mpsc::channel(256);

        swarm
            .listen_on(addr)
            .map_err(|e| PortError::Network(format!("failed to listen on address: {e}")))?;

        let cfg_clone = config.clone();
        tokio::spawn(async move {
            run_swarm_loop(
                swarm,
                cfg_clone,
                cmd_rx,
                internal_tx,
                internal_rx,
                inbound_tx,
                governance_source,
                object_source,
            )
            .await;
        });

        let node = Self {
            local_peer_id,
            config,
            cmd_tx,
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

    /// Publica bytes crudos en la DHT local/red (útil para validar rechazo de registros envenenados en pruebas).
    pub async fn put_raw_dht_record(&self, repo_id: &str, raw_bytes: Vec<u8>) -> Result<(), PortError> {
        let key_bytes = provider_record_key_bytes(repo_id)?;
        self.dht_put_raw(kad::RecordKey::new(&key_bytes), raw_bytes)
            .await
    }

    pub async fn shutdown(&self) {
        let _ = self.cmd_tx.send(SwarmCommand::Shutdown).await;
    }

    async fn dht_put_raw(&self, key: kad::RecordKey, value: Vec<u8>) -> Result<(), PortError> {
        let (reply, rx) = oneshot::channel();
        tokio::time::timeout(self.config.timeouts.dht_query_timeout, async {
            self.cmd_tx
                .send(SwarmCommand::DhtPutRaw { key, value, reply })
                .await
                .map_err(|_| PortError::Network("P2P node event loop stopped".into()))?;
            rx.await
                .map_err(|_| PortError::Network("P2P node event loop dropped reply".into()))?
        })
        .await
        .map_err(|_| PortError::Timeout)?
    }

    async fn dht_get_raw(&self, key: kad::RecordKey) -> Result<Option<Vec<u8>>, PortError> {
        let (reply, rx) = oneshot::channel();
        tokio::time::timeout(self.config.timeouts.dht_query_timeout, async {
            self.cmd_tx
                .send(SwarmCommand::DhtGetRaw { key, reply })
                .await
                .map_err(|_| PortError::Network("P2P node event loop stopped".into()))?;
            rx.await
                .map_err(|_| PortError::Network("P2P node event loop dropped reply".into()))?
        })
        .await
        .map_err(|_| PortError::Timeout)?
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
        let key_bytes = provider_record_key_bytes(repo_id)?;
        let key = kad::RecordKey::new(&key_bytes);

        let addresses = self.listen_addrs().await?;
        if addresses.is_empty() {
            return Err(PortError::Network(
                "cannot announce provider without listening addresses".into(),
            ));
        }

        let existing = self.dht_get_raw(key.clone()).await?;
        let now = now_unix_secs();
        let entry = DhtProviderEntry {
            repo_id: repo_id.to_string(),
            peer_id: self.local_peer_id.clone(),
            addresses,
            published_at_unix_secs: now,
            ttl_secs: self.config.dht_record_ttl_secs,
        };
        let merged = merge_provider_entry(
            repo_id,
            existing.as_deref(),
            entry,
            now,
            &self.config.limits,
            self.config.max_dht_record_ttl_secs,
            self.config.max_dht_clock_skew_secs,
        )?;
        let encoded = encode_provider_record_set(&merged, &self.config.limits)?;
        self.dht_put_raw(key, encoded).await
    }

    async fn find_providers(
        &self,
        repo_id: &str,
        profile: TransportProfile,
    ) -> Result<Vec<ProviderRecord>, PortError> {
        ensure_profile_supported(profile)?;
        let key_bytes = provider_record_key_bytes(repo_id)?;
        let key = kad::RecordKey::new(&key_bytes);

        let Some(raw) = self.dht_get_raw(key).await? else {
            return Ok(Vec::new());
        };

        decode_and_validate_dht_record(
            repo_id,
            &raw,
            now_unix_secs(),
            &self.config.limits,
            self.config.max_dht_record_ttl_secs,
            self.config.max_dht_clock_skew_secs,
        )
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

type DhtGetReply = oneshot::Sender<Result<Option<Vec<u8>>, PortError>>;

#[allow(clippy::too_many_arguments)]
async fn run_swarm_loop<G, O>(
    mut swarm: Swarm<P2pGitBehaviour>,
    config: P2pConfig,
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
    let mut pending_obj: HashMap<OutboundRequestId, oneshot::Sender<Result<ObjectResponse, PortError>>> =
        HashMap::new();
    let mut pending_dht_put: HashMap<kad::QueryId, oneshot::Sender<Result<(), PortError>>> =
        HashMap::new();
    let mut pending_dht_get: HashMap<kad::QueryId, DhtGetReply> = HashMap::new();
    let mut pending_dials: HashMap<ConnectionId, oneshot::Sender<Result<(), PortError>>> =
        HashMap::new();
    let global_inbound_sem = Arc::new(Semaphore::new(config.limits.max_inbound_tasks_global));
    let mut per_peer_sems: HashMap<PeerId, Arc<Semaphore>> = HashMap::new();
    let mut dedup = BoundedDedup::new(config.limits.max_dedup_entries);
    let source_timeout = config.timeouts.request_response_timeout;

    loop {
        pending_dials.retain(|_, tx| !tx.is_closed());
        pending_gov.retain(|_, tx| !tx.is_closed());
        pending_obj.retain(|_, tx| !tx.is_closed());
        pending_dht_put.retain(|_, tx| !tx.is_closed());
        pending_dht_get.retain(|_, tx| !tx.is_closed());

        tokio::select! {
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
                    SwarmCommand::DhtPutRaw { key, value, reply } => {
                        let record = kad::Record::new(key, value);
                        match swarm.behaviour_mut().kad.put_record(record, kad::Quorum::One) {
                            Ok(query_id) => {
                                pending_dht_put.insert(query_id, reply);
                            }
                            Err(err) => {
                                let _ = reply.send(Err(PortError::Network(format!("DHT put failed: {err}"))));
                            }
                        }
                    }
                    SwarmCommand::DhtGetRaw { key, reply } => {
                        let query_id = swarm.behaviour_mut().kad.get_record(key);
                        pending_dht_get.insert(query_id, reply);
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
                            let _ = swarm.behaviour_mut().governance.send_request(&peer, request.clone());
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
                    }
                    SwarmEvent::ConnectionClosed { peer_id, num_established, .. } => {
                        if num_established == 0 {
                            per_peer_sems.remove(&peer_id);
                        }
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
                    SwarmEvent::Behaviour(P2pGitBehaviourEvent::Kad(kad::Event::OutboundQueryProgressed { id, result, .. })) => {
                        match result {
                            kad::QueryResult::PutRecord(res) => {
                                if let Some(tx) = pending_dht_put.remove(&id) {
                                    let mapped = res
                                        .map(|_| ())
                                        .map_err(|e| PortError::Network(format!("DHT put record failed: {e}")));
                                    let _ = tx.send(mapped);
                                }
                            }
                            kad::QueryResult::GetRecord(res) => {
                                match res {
                                    Ok(kad::GetRecordOk::FoundRecord(peer_record)) => {
                                        if let Some(tx) = pending_dht_get.remove(&id) {
                                            let _ = tx.send(Ok(Some(peer_record.record.value)));
                                        }
                                    }
                                    Ok(kad::GetRecordOk::FinishedWithNoAdditionalRecord { .. }) => {
                                        if let Some(tx) = pending_dht_get.remove(&id) {
                                            let _ = tx.send(Ok(None));
                                        }
                                    }
                                    Err(kad::GetRecordError::NotFound { .. }) => {
                                        if let Some(tx) = pending_dht_get.remove(&id) {
                                            let _ = tx.send(Ok(None));
                                        }
                                    }
                                    Err(other) => {
                                        if let Some(tx) = pending_dht_get.remove(&id) {
                                            let _ = tx.send(Err(PortError::Network(format!("DHT get record failed: {other:?}"))));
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
                                    }
                                }
                            }
                            request_response::Event::OutboundFailure { request_id, error, .. } => {
                                if let Some(tx) = pending_gov.remove(&request_id) {
                                    let _ = tx.send(Err(map_outbound_failure(error)));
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
