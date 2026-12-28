use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use adapter_p2p::dht::{
    DhtProviderEntry, DhtProviderRecordSet, encode_provider_record_set,
};
use adapter_p2p::{
    GovernanceReadSource, InMemoryObjectSource, InboundGovernanceMessage, Libp2pNode,
    ObjectChunk, ObjectManifest, ObjectReadSource, ObjectStaging, P2pConfig, P2pLimits,
    P2pTimeouts, RetryPolicy,
};
use adapter_signer::Ed25519KeySigner;
use adapter_store::{CommitFaultPoint, FsStore};
use application::{
    ApplicationError, ApproveProposalRequest, InitRepoRequest, PolicyService, ProposalService,
    SubmitProposalRequest, SyncService,
};
use async_trait::async_trait;
use domain::errors::DomainError;
use domain::identity::{CouncilMember, Role};
use domain::policy::{PolicyPayload, QuorumRule, SignedPolicyDocument};
use domain::refs_and_proposals::{
    Proposal, ProposalVote, ProposalVotePayload, RefUpdatePayload, SignedRefUpdate, VoteDecision,
};
use domain::repo_identity::RepoIdentityDoc;
use ports::{
    KeySigner, P2pTransport, PeerDiscovery, PolicyStore, PortError, RepoStore, TransportProfile,
};
use tokio::sync::oneshot;

const GLOBAL_TEST_TIMEOUT: Duration = Duration::from_secs(20);

async fn run_with_global_timeout<F: Future<Output = ()>>(future: F) {
    match tokio::time::timeout(GLOBAL_TEST_TIMEOUT, future).await {
        Ok(()) => {}
        Err(_) => panic!("E2E test exceeded global timeout of {GLOBAL_TEST_TIMEOUT:?}"),
    }
}

/// Guarda RAII para directorios temporales. Elimina el directorio incluso si una aserción falla.
struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let mut nonce = [0u8; 6];
        let _ = getrandom::getrandom(&mut nonce);
        Self(std::env::temp_dir().join(format!("p2p-git-e2e-{label}-{}", hex::encode(nonce))))
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn cleanup(self) {
        let path = self.0.clone();
        if path.exists() {
            std::fs::remove_dir_all(&path).expect("cleanup temp dir");
        }
        assert!(!path.exists(), "temp dir still exists after cleanup: {path:?}");
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.0.exists() {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

/// Guarda RAII para nodos `Libp2pNode`. Espera el cierre observable del event loop.
struct NodeGuard {
    node: Libp2pNode,
    shut_down: bool,
}

impl NodeGuard {
    fn new(node: Libp2pNode) -> Self {
        Self {
            node,
            shut_down: false,
        }
    }

    async fn shutdown_and_wait(mut self) {
        self.node.shutdown().await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if self.node.listen_addrs().await.is_err() {
                self.shut_down = true;
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.shut_down = true;
        panic!("node event loop did not shut down within deadline");
    }
}

impl std::ops::Deref for NodeGuard {
    type Target = Libp2pNode;

    fn deref(&self) -> &Self::Target {
        &self.node
    }
}

impl Drop for NodeGuard {
    fn drop(&mut self) {
        if !self.shut_down {
            let node = self.node.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    node.shutdown().await;
                });
            }
        }
    }
}

async fn start_node<G, O>(
    config: P2pConfig,
    gov_source: Arc<G>,
    obj_source: Arc<O>,
) -> (NodeGuard, tokio::sync::mpsc::Receiver<InboundGovernanceMessage>)
where
    G: GovernanceReadSource + 'static,
    O: ObjectReadSource + 'static,
{
    let (node, rx) = Libp2pNode::start("/ip4/127.0.0.1/tcp/0", config, gov_source, obj_source)
        .await
        .expect("start libp2p node");
    (NodeGuard::new(node), rx)
}

async fn wait_until_disconnected(observer: &Libp2pNode, target_peer_id: &str, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        let peers = observer.connected_peers().await.expect("connected peers");
        if !peers.iter().any(|p| p == target_peer_id) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("peer {target_peer_id} remained connected after {timeout:?}");
}

fn e2e_config() -> P2pConfig {
    P2pConfig {
        limits: P2pLimits {
            max_chunk_bytes: 1024,
            max_object_frame_bytes: 16 * 1024,
            max_in_flight_chunks: 2,
            ..P2pLimits::default()
        },
        timeouts: P2pTimeouts {
            dial_timeout: Duration::from_secs(2),
            request_response_timeout: Duration::from_millis(400),
            dht_query_timeout: Duration::from_secs(2),
            idle_connection_timeout: Duration::from_secs(15),
            sync_budget: Duration::from_secs(5),
        },
        retry: RetryPolicy {
            max_attempts: 3,
            base_backoff: Duration::from_millis(20),
            max_backoff: Duration::from_millis(80),
            jitter_max: Duration::from_millis(15),
        },
        ..P2pConfig::default()
    }
}

#[derive(Clone)]
struct SharedFsStore(Arc<FsStore>);

#[async_trait]
impl RepoStore for SharedFsStore {
    async fn init_repo_atomic(
        &self,
        repo_id: &str,
        doc: &RepoIdentityDoc,
        genesis_policy: &SignedPolicyDocument,
    ) -> Result<(), PortError> {
        self.0.init_repo_atomic(repo_id, doc, genesis_policy).await
    }

    async fn save_repo_identity(
        &self,
        repo_id: &str,
        doc: &RepoIdentityDoc,
    ) -> Result<(), PortError> {
        self.0.save_repo_identity(repo_id, doc).await
    }

    async fn get_repo_identity(&self, repo_id: &str) -> Result<Option<RepoIdentityDoc>, PortError> {
        self.0.get_repo_identity(repo_id).await
    }

    async fn save_ref_update(&self, update: &SignedRefUpdate) -> Result<(), PortError> {
        self.0.save_ref_update(update).await
    }

    async fn record_vote_and_apply_ref_atomic(
        &self,
        expected_policy_hash: &str,
        vote: &ProposalVote,
        ref_update: Option<&SignedRefUpdate>,
    ) -> Result<(), PortError> {
        self.0
            .record_vote_and_apply_ref_atomic(expected_policy_hash, vote, ref_update)
            .await
    }

    async fn apply_sync_batch_atomic(
        &self,
        repo_id: &str,
        expected_local_policy_hash: Option<&str>,
        new_policies: &[SignedPolicyDocument],
        ref_updates: &[SignedRefUpdate],
    ) -> Result<(), PortError> {
        self.0
            .apply_sync_batch_atomic(repo_id, expected_local_policy_hash, new_policies, ref_updates)
            .await
    }

    async fn get_ref_tip(&self, repo_id: &str, ref_name: &str) -> Result<Option<String>, PortError> {
        self.0.get_ref_tip(repo_id, ref_name).await
    }

    async fn list_refs(&self, repo_id: &str) -> Result<Vec<(String, String)>, PortError> {
        self.0.list_refs(repo_id).await
    }

    async fn save_proposal(&self, proposal: &Proposal) -> Result<(), PortError> {
        self.0.save_proposal(proposal).await
    }

    async fn get_proposal(
        &self,
        repo_id: &str,
        proposal_id: &str,
    ) -> Result<Option<Proposal>, PortError> {
        self.0.get_proposal(repo_id, proposal_id).await
    }

    async fn list_proposals(&self, repo_id: &str) -> Result<Vec<Proposal>, PortError> {
        self.0.list_proposals(repo_id).await
    }

    async fn save_proposal_vote(&self, vote: &ProposalVote) -> Result<(), PortError> {
        self.0.save_proposal_vote(vote).await
    }

    async fn list_proposal_votes(
        &self,
        repo_id: &str,
        proposal_id: &str,
    ) -> Result<Vec<ProposalVote>, PortError> {
        self.0.list_proposal_votes(repo_id, proposal_id).await
    }
}

#[async_trait]
impl PolicyStore for SharedFsStore {
    async fn save_policy(&self, policy: &SignedPolicyDocument) -> Result<(), PortError> {
        self.0.save_policy(policy).await
    }

    async fn get_policy(
        &self,
        repo_id: &str,
        version: u64,
    ) -> Result<Option<SignedPolicyDocument>, PortError> {
        self.0.get_policy(repo_id, version).await
    }

    async fn get_latest_policy(
        &self,
        repo_id: &str,
    ) -> Result<Option<SignedPolicyDocument>, PortError> {
        self.0.get_latest_policy(repo_id).await
    }

    async fn list_policies(&self, repo_id: &str) -> Result<Vec<SignedPolicyDocument>, PortError> {
        self.0.list_policies(repo_id).await
    }
}

/// Fuente de lectura de gobernanza respaldada directamente por `FsStore` real.
#[derive(Clone)]
struct FsBackedGovernanceSource {
    store: SharedFsStore,
    signed_refs: Arc<Mutex<HashMap<(String, String), SignedRefUpdate>>>,
    delay: Arc<Mutex<Option<Duration>>>,
}

impl FsBackedGovernanceSource {
    fn new(store: SharedFsStore) -> Self {
        Self {
            store,
            signed_refs: Arc::new(Mutex::new(HashMap::new())),
            delay: Arc::new(Mutex::new(None)),
        }
    }

    fn record_signed_ref(&self, update: SignedRefUpdate) {
        if let Ok(mut map) = self.signed_refs.lock() {
            map.insert(
                (update.payload.repo_id.clone(), update.payload.ref_name.clone()),
                update,
            );
        }
    }

    fn set_delay(&self, delay: Option<Duration>) {
        if let Ok(mut d) = self.delay.lock() {
            *d = delay;
        }
    }

    async fn maybe_delay(&self) -> Result<(), PortError> {
        let delay = self
            .delay
            .lock()
            .map_err(|_| PortError::Network("delay lock poisoned".into()))?
            .to_owned();
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        Ok(())
    }
}

#[async_trait]
impl GovernanceReadSource for FsBackedGovernanceSource {
    async fn latest_policy(&self, repo_id: &str) -> Result<Option<SignedPolicyDocument>, PortError> {
        self.maybe_delay().await?;
        self.store.get_latest_policy(repo_id).await
    }

    async fn policy(
        &self,
        repo_id: &str,
        version: u64,
    ) -> Result<Option<SignedPolicyDocument>, PortError> {
        self.maybe_delay().await?;
        self.store.get_policy(repo_id, version).await
    }

    async fn ref_update(
        &self,
        repo_id: &str,
        ref_name: &str,
    ) -> Result<Option<SignedRefUpdate>, PortError> {
        self.maybe_delay().await?;
        let map = self
            .signed_refs
            .lock()
            .map_err(|_| PortError::Network("signed_refs lock poisoned".into()))?;
        Ok(map
            .get(&(repo_id.to_string(), ref_name.to_string()))
            .cloned())
    }
}

struct StaticManifestSource {
    manifest: ObjectManifest,
}

#[async_trait]
impl ObjectReadSource for StaticManifestSource {
    async fn get_manifest(
        &self,
        _repo_id: &str,
        _object_id: &str,
    ) -> Result<Option<ObjectManifest>, PortError> {
        Ok(Some(self.manifest.clone()))
    }

    async fn get_chunk(
        &self,
        _repo_id: &str,
        _object_id: &str,
        _chunk_index: u32,
    ) -> Result<Option<ObjectChunk>, PortError> {
        Ok(None)
    }
}

/// Autentica toda la cadena local y valida contexto/firma/punta antes de persistir una propuesta.
async fn ingest_inbound_proposal(
    store: &SharedFsStore,
    node: &Libp2pNode,
    signer_seed: [u8; 32],
    proposal: &Proposal,
) -> Result<(), ApplicationError> {
    let policy_svc = PolicyService::new(
        store.clone(),
        store.clone(),
        node.clone(),
        Ed25519KeySigner::from_seed_bytes(signer_seed),
    );
    let verified_tip = policy_svc.verify_policy_chain(&proposal.repo_id).await?;
    proposal.verify_against_policy(&verified_tip.payload)?;
    let local_tip = store
        .get_ref_tip(&proposal.repo_id, &proposal.target_ref)
        .await?;
    if local_tip != proposal.base_commit {
        return Err(DomainError::Serialization(
            "inbound proposal base_commit does not match current ref tip".into(),
        )
        .into());
    }
    store.save_proposal(proposal).await?;
    Ok(())
}

/// Autentica la cadena local, carga la propuesta y valida firma, contexto, autoridad y duplicados
/// antes de persistir un voto recibido por P2P.
async fn ingest_inbound_vote(
    store: &SharedFsStore,
    node: &Libp2pNode,
    signer_seed: [u8; 32],
    vote: &ProposalVote,
) -> Result<(), ApplicationError> {
    let policy_svc = PolicyService::new(
        store.clone(),
        store.clone(),
        node.clone(),
        Ed25519KeySigner::from_seed_bytes(signer_seed),
    );
    let verified_tip = policy_svc
        .verify_policy_chain(&vote.payload.repo_id)
        .await?;
    let proposal = store
        .get_proposal(&vote.payload.repo_id, &vote.payload.proposal_id)
        .await?
        .ok_or_else(|| ApplicationError::ProposalNotFound {
            repo_id: vote.payload.repo_id.clone(),
            proposal_id: vote.payload.proposal_id.clone(),
        })?;
    proposal.verify_against_policy(&verified_tip.payload)?;
    vote.verify_signature()?;

    let mut all_votes = store
        .list_proposal_votes(&vote.payload.repo_id, &vote.payload.proposal_id)
        .await?;
    all_votes.push(vote.clone());

    match proposal.verify_votes_against_policy(&all_votes, &verified_tip.payload) {
        Ok(_) | Err(DomainError::InsufficientApprovals { .. }) => {
            store.save_proposal_vote(vote).await?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

/// Autentica la cadena local y valida la transición de referencia antes de persistirla.
async fn ingest_inbound_ref_update(
    store: &SharedFsStore,
    node: &Libp2pNode,
    signer_seed: [u8; 32],
    update: &SignedRefUpdate,
) -> Result<(), ApplicationError> {
    let policy_svc = PolicyService::new(
        store.clone(),
        store.clone(),
        node.clone(),
        Ed25519KeySigner::from_seed_bytes(signer_seed),
    );
    let verified_tip = policy_svc
        .verify_policy_chain(&update.payload.repo_id)
        .await?;
    let tip = store
        .get_ref_tip(&update.payload.repo_id, &update.payload.ref_name)
        .await?;
    update.verify_transition_from(tip.as_deref(), &verified_tip.payload)?;
    store.save_ref_update(update).await?;
    Ok(())
}

async fn connect_pair(a: &Libp2pNode, b: &Libp2pNode) {
    let b_addrs = b.listen_addrs().await.expect("b listen addrs");
    let b_addr = b_addrs.first().expect("b listen addr");
    a.add_peer_address(b.local_peer_id(), b_addr)
        .await
        .expect("a add b");
    let a_addrs = a.listen_addrs().await.expect("a listen addrs");
    let a_addr = a_addrs.first().expect("a listen addr");
    b.add_peer_address(a.local_peer_id(), a_addr)
        .await
        .expect("b add a");
    a.dial_addr(b_addr).await.expect("dial b");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        let a_peers = a.connected_peers().await.expect("a peers");
        let b_peers = b.connected_peers().await.expect("b peers");
        if a_peers.iter().any(|p| p == b.local_peer_id())
            && b_peers.iter().any(|p| p == a.local_peer_id())
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("nodes failed to connect in time");
}

async fn build_council_repo(
    owner1: &Ed25519KeySigner,
    owner2: &Ed25519KeySigner,
    contributor: Option<&Ed25519KeySigner>,
    nonce_byte: u8,
) -> (
    String,
    RepoIdentityDoc,
    BTreeMap<String, QuorumRule>,
    QuorumRule,
    SignedPolicyDocument,
) {
    let pk1 = owner1.public_key().await.expect("pk1");
    let pk2 = owner2.public_key().await.expect("pk2");
    let mut council = vec![
        CouncilMember {
            public_key: pk1,
            role: Role::Owner,
        },
        CouncilMember {
            public_key: pk2,
            role: Role::Owner,
        },
    ];
    if let Some(contrib) = contributor {
        council.push(CouncilMember {
            public_key: contrib.public_key().await.expect("contrib pk"),
            role: Role::Contributor,
        });
    }
    let mut protected_branches = BTreeMap::new();
    protected_branches.insert(
        "refs/heads/main".to_string(),
        QuorumRule {
            min_approvals: 2,
            allowed_roles: vec![Role::Owner],
        },
    );
    let policy_change_rule = QuorumRule {
        min_approvals: 2,
        allowed_roles: vec![Role::Owner],
    };

    let provisional = PolicyPayload {
        version: 1,
        repo_id: "00".repeat(32),
        prev_policy_hash: None,
        council: council.clone(),
        protected_branches: protected_branches.clone(),
        policy_change_rule: policy_change_rule.clone(),
    };
    let identity_doc = RepoIdentityDoc {
        schema_version: 1,
        created_at_unix: 1_700_000_000,
        nonce_hex: hex::encode([nonce_byte; 16]),
        initial_council: council.clone(),
        genesis_policy_hash: provisional.genesis_config_hash().expect("genesis hash"),
        alias_hint: Some("e2e-repo".into()),
    };
    let repo_id = identity_doc.compute_repo_id().expect("repo_id");

    let v1_payload = PolicyPayload {
        version: 1,
        repo_id: repo_id.clone(),
        prev_policy_hash: None,
        council,
        protected_branches: protected_branches.clone(),
        policy_change_rule: policy_change_rule.clone(),
    };
    let v1_bytes = v1_payload.canonical_bytes().expect("v1 bytes");
    let sig1 = owner1.sign_canonical(&v1_bytes).await.expect("sig1");
    let sig2 = owner2.sign_canonical(&v1_bytes).await.expect("sig2");
    let v1 = SignedPolicyDocument {
        payload: v1_payload,
        signatures: vec![sig1, sig2],
    };

    (
        repo_id,
        identity_doc,
        protected_branches,
        policy_change_rule,
        v1,
    )
}

async fn sign_next_policy(
    prev: &SignedPolicyDocument,
    signers: &[&Ed25519KeySigner],
) -> SignedPolicyDocument {
    let payload = PolicyPayload {
        version: prev.payload.version + 1,
        repo_id: prev.payload.repo_id.clone(),
        prev_policy_hash: Some(prev.policy_hash().expect("prev hash")),
        council: prev.payload.council.clone(),
        protected_branches: prev.payload.protected_branches.clone(),
        policy_change_rule: prev.payload.policy_change_rule.clone(),
    };
    let bytes = payload.canonical_bytes().expect("policy bytes");
    let mut signatures = Vec::with_capacity(signers.len());
    for s in signers {
        signatures.push(s.sign_canonical(&bytes).await.expect("sign policy"));
    }
    SignedPolicyDocument {
        payload,
        signatures,
    }
}

async fn sign_vote(
    signer: &Ed25519KeySigner,
    proposal_id: &str,
    repo_id: &str,
    target_ref: &str,
    base_commit: Option<String>,
    proposed_commit: &str,
    policy_version: u64,
) -> ProposalVote {
    let payload = ProposalVotePayload {
        proposal_id: proposal_id.to_string(),
        repo_id: repo_id.to_string(),
        target_ref: target_ref.to_string(),
        base_commit,
        proposed_commit: proposed_commit.to_string(),
        policy_version,
        decision: VoteDecision::Approve,
    };
    let sig = signer
        .sign_canonical(&payload.canonical_bytes().expect("vote bytes"))
        .await
        .expect("vote sig");
    ProposalVote {
        payload,
        signature: sig,
    }
}

#[tokio::test]
async fn e2e_proposal_quorum_voting_ref_advance_p2p_broadcast_and_convergence() {
    run_with_global_timeout(async {
        let owner1 = Ed25519KeySigner::from_seed_bytes([11u8; 32]);
        let owner2 = Ed25519KeySigner::from_seed_bytes([12u8; 32]);
        let contributor = Ed25519KeySigner::from_seed_bytes([13u8; 32]);
        let outsider = Ed25519KeySigner::from_seed_bytes([14u8; 32]);
        let (repo_id, identity_doc, protected_branches, policy_change_rule, v1) =
            build_council_repo(&owner1, &owner2, Some(&contributor), 0xA1).await;

        let dir_a = TempDirGuard::new("flow-a");
        let dir_b = TempDirGuard::new("flow-b");
        let store_a = SharedFsStore(Arc::new(FsStore::open(dir_a.path()).expect("open A")));
        let store_b = SharedFsStore(Arc::new(FsStore::open(dir_b.path()).expect("open B")));
        let gov_a = Arc::new(FsBackedGovernanceSource::new(store_a.clone()));
        let gov_b = Arc::new(FsBackedGovernanceSource::new(store_b.clone()));

        let (node_a, mut rx_a) =
            start_node(e2e_config(), gov_a.clone(), Arc::new(InMemoryObjectSource::new())).await;
        let (node_b, mut rx_b) =
            start_node(e2e_config(), gov_b.clone(), Arc::new(InMemoryObjectSource::new())).await;
        connect_pair(&node_a, &node_b).await;

        // 1. Node A initializes repo with PolicyService::init_repo
        let policy_svc_a = PolicyService::new(
            store_a.clone(),
            store_a.clone(),
            node_a.clone(),
            Ed25519KeySigner::from_seed_bytes([11u8; 32]),
        );
        let init_res = policy_svc_a
            .init_repo(InitRepoRequest {
                identity_doc: identity_doc.clone(),
                protected_branches,
                policy_change_rule,
                additional_signatures: vec![v1.signatures[1].clone()],
            })
            .await
            .expect("init repo A");
        assert_eq!(init_res.repo_id, repo_id);

        // Node B syncs genesis v1 via DHT + SyncService
        store_b
            .save_repo_identity(&repo_id, &identity_doc)
            .await
            .expect("save identity B");
        node_a
            .announce_provider(&repo_id, TransportProfile::StandardP2p)
            .await
            .expect("announce A");

        let sync_b =
            SyncService::new(store_b.clone(), store_b.clone(), node_b.clone(), node_b.clone());
        let sync_report = sync_b
            .sync_repo(&repo_id, TransportProfile::StandardP2p)
            .await
            .expect("sync B v1");
        assert_eq!(sync_report.synced_policy_version, 1);
        assert_eq!(sync_report.policies_saved, 1);

        // 2. Node A submits proposal and broadcasts over P2P
        let proposal_svc_a = ProposalService::new(
            store_a.clone(),
            store_a.clone(),
            node_a.clone(),
            Ed25519KeySigner::from_seed_bytes([11u8; 32]),
        );
        let proposed_commit = "22".repeat(20);
        let proposal = proposal_svc_a
            .submit_proposal(SubmitProposalRequest {
                proposal_id: "prop-e2e-1".into(),
                repo_id: repo_id.clone(),
                target_ref: "refs/heads/main".into(),
                base_commit: None,
                proposed_commit: proposed_commit.clone(),
                profile: TransportProfile::StandardP2p,
            })
            .await
            .expect("submit proposal");

        // Node B authenticates chain + validates context before persisting proposal
        let inbound_prop = tokio::time::timeout(Duration::from_millis(500), rx_b.recv())
            .await
            .expect("recv proposal timeout")
            .expect("recv proposal");
        match inbound_prop {
            InboundGovernanceMessage::Proposal(p) => {
                assert_eq!(*p, proposal);
                ingest_inbound_proposal(&store_b, &node_b, [12u8; 32], &p)
                    .await
                    .expect("ingest valid proposal B");
            }
            other => panic!("expected Proposal, got {other:?}"),
        }

        // 3. Owner 1 approves (1/2 -> quorum not reached, ref stays unset)
        let approve_1 = proposal_svc_a
            .approve_proposal(ApproveProposalRequest {
                repo_id: repo_id.clone(),
                proposal_id: "prop-e2e-1".into(),
                ref_update_approvals: vec![],
                profile: TransportProfile::StandardP2p,
            })
            .await
            .expect("approve 1");
        assert!(!approve_1.quorum_reached);
        assert_eq!(approve_1.approvals, 1);
        assert_eq!(
            store_a
                .get_ref_tip(&repo_id, "refs/heads/main")
                .await
                .expect("tip A"),
            None
        );

        let inbound_vote = tokio::time::timeout(Duration::from_millis(500), rx_b.recv())
            .await
            .expect("recv vote timeout")
            .expect("recv vote");
        let vote_1 = match inbound_vote {
            InboundGovernanceMessage::ProposalVote(v) => {
                ingest_inbound_vote(&store_b, &node_b, [12u8; 32], &v)
                    .await
                    .expect("ingest valid vote 1");
                *v
            }
            other => panic!("expected ProposalVote, got {other:?}"),
        };

        // 3b. Negative inbound P2P vote checks: outsider, forbidden role, wrong proposal, duplicate
        let bad_votes = vec![
            (
                "outsider",
                sign_vote(&outsider, "prop-e2e-1", &repo_id, "refs/heads/main", None, &proposed_commit, 1).await,
            ),
            (
                "forbidden_contributor",
                sign_vote(&contributor, "prop-e2e-1", &repo_id, "refs/heads/main", None, &proposed_commit, 1).await,
            ),
            (
                "wrong_proposal_commit",
                sign_vote(&owner2, "prop-e2e-1", &repo_id, "refs/heads/main", None, &"99".repeat(20), 1).await,
            ),
            (
                "other_proposal_id",
                sign_vote(&owner2, "other-prop", &repo_id, "refs/heads/main", None, &proposed_commit, 1).await,
            ),
            ("duplicate_owner1", vote_1),
        ];

        for (label, bad_vote) in bad_votes {
            node_a
                .broadcast_proposal_vote(&bad_vote, TransportProfile::StandardP2p)
                .await
                .expect("broadcast bad vote");
            if label == "duplicate_owner1" {
                // Re-validate directly to confirm duplicate rejection even if network dedup drops it
                assert!(
                    ingest_inbound_vote(&store_b, &node_b, [12u8; 32], &bad_vote)
                        .await
                        .is_err(),
                    "expected duplicate vote to be rejected"
                );
                continue;
            }
            let received = tokio::time::timeout(Duration::from_millis(500), rx_b.recv())
                .await
                .expect("recv bad vote timeout")
                .expect("recv bad vote");
            match received {
                InboundGovernanceMessage::ProposalVote(v) => {
                    assert!(
                        ingest_inbound_vote(&store_b, &node_b, [12u8; 32], &v)
                            .await
                            .is_err(),
                        "expected {label} vote to be rejected before persistence"
                    );
                }
                other => panic!("expected ProposalVote for {label}, got {other:?}"),
            }
        }
        assert_eq!(
            store_b
                .list_proposal_votes(&repo_id, "prop-e2e-1")
                .await
                .expect("votes B")
                .len(),
            1,
            "invalid inbound votes must never be persisted"
        );

        // 4. Owner 2 approves (2/2 -> quorum reached, atomic ref update applied and broadcast)
        let ref_payload = proposal.to_ref_update_payload();
        let owner1_ref_sig = owner1
            .sign_canonical(&ref_payload.canonical_bytes().expect("ref bytes"))
            .await
            .expect("owner1 ref sig");
        let proposal_svc_b = ProposalService::new(
            store_b.clone(),
            store_b.clone(),
            node_b.clone(),
            Ed25519KeySigner::from_seed_bytes([12u8; 32]),
        );
        let approve_2 = proposal_svc_b
            .approve_proposal(ApproveProposalRequest {
                repo_id: repo_id.clone(),
                proposal_id: "prop-e2e-1".into(),
                ref_update_approvals: vec![owner1_ref_sig],
                profile: TransportProfile::StandardP2p,
            })
            .await
            .expect("approve 2");
        assert!(approve_2.quorum_reached);
        let applied_ref = approve_2
            .applied_ref_update
            .expect("applied ref update on B");
        gov_b.record_signed_ref(applied_ref);

        let mut got_vote_2 = false;
        let mut got_ref_update = false;
        for _ in 0..2 {
            let msg = tokio::time::timeout(Duration::from_millis(500), rx_a.recv())
                .await
                .expect("recv A timeout")
                .expect("recv A");
            match msg {
                InboundGovernanceMessage::ProposalVote(v) => {
                    ingest_inbound_vote(&store_a, &node_a, [11u8; 32], &v)
                        .await
                        .expect("ingest vote 2 on A");
                    got_vote_2 = true;
                }
                InboundGovernanceMessage::RefUpdate(u) => {
                    ingest_inbound_ref_update(&store_a, &node_a, [11u8; 32], &u)
                        .await
                        .expect("ingest ref update on A");
                    got_ref_update = true;
                }
                other => panic!("unexpected inbound on A: {other:?}"),
            }
        }
        assert!(got_vote_2 && got_ref_update);

        assert_eq!(
            store_a
                .get_ref_tip(&repo_id, "refs/heads/main")
                .await
                .expect("final tip A"),
            Some(proposed_commit.clone())
        );
        assert_eq!(
            store_b
                .get_ref_tip(&repo_id, "refs/heads/main")
                .await
                .expect("final tip B"),
            Some(proposed_commit)
        );

        node_a.shutdown_and_wait().await;
        node_b.shutdown_and_wait().await;
        dir_a.cleanup();
        dir_b.cleanup();
    })
    .await;
}

#[tokio::test]
async fn e2e_rejects_insufficient_quorum_invalid_signature_and_stale_policy_hash_without_mutation_or_broadcast()
{
    run_with_global_timeout(async {
        let owner1 = Ed25519KeySigner::from_seed_bytes([21u8; 32]);
        let owner2 = Ed25519KeySigner::from_seed_bytes([22u8; 32]);
        let (repo_id, identity_doc, _branches, _rule, v1) =
            build_council_repo(&owner1, &owner2, None, 0xB2).await;

        let dir_a = TempDirGuard::new("reject-a");
        let dir_b = TempDirGuard::new("reject-b");
        let store_a = SharedFsStore(Arc::new(FsStore::open(dir_a.path()).expect("open A")));
        let store_b = SharedFsStore(Arc::new(FsStore::open(dir_b.path()).expect("open B")));
        store_a
            .init_repo_atomic(&repo_id, &identity_doc, &v1)
            .await
            .expect("init A");

        let (node_a, _rx_a) = start_node(
            e2e_config(),
            Arc::new(FsBackedGovernanceSource::new(store_a.clone())),
            Arc::new(InMemoryObjectSource::new()),
        )
        .await;
        let (node_b, mut rx_b) = start_node(
            e2e_config(),
            Arc::new(FsBackedGovernanceSource::new(store_b)),
            Arc::new(InMemoryObjectSource::new()),
        )
        .await;
        connect_pair(&node_a, &node_b).await;

        let policy_svc = PolicyService::new(
            store_a.clone(),
            store_a.clone(),
            node_a.clone(),
            Ed25519KeySigner::from_seed_bytes([21u8; 32]),
        );

        // 1. Insufficient quorum (1-of-2)
        let v2_insufficient = sign_next_policy(&v1, &[&owner1]).await;
        assert!(matches!(
            policy_svc
                .rotate_policy(&v2_insufficient, TransportProfile::StandardP2p)
                .await,
            Err(ApplicationError::Domain(DomainError::InsufficientApprovals {
                required: 2,
                actual: 1
            }))
        ));
        assert_eq!(
            store_a.get_latest_policy(&repo_id).await.expect("latest"),
            Some(v1.clone())
        );

        // 2. Invalid signature (1-bit flip)
        let mut v2_bad_sig = sign_next_policy(&v1, &[&owner1, &owner2]).await;
        let mut sig_bytes = hex::decode(&v2_bad_sig.signatures[0].signature_hex).expect("hex");
        sig_bytes[0] ^= 0x01;
        v2_bad_sig.signatures[0].signature_hex = hex::encode(sig_bytes);
        assert!(matches!(
            policy_svc
                .rotate_policy(&v2_bad_sig, TransportProfile::StandardP2p)
                .await,
            Err(ApplicationError::Domain(
                DomainError::SignatureVerificationFailed(_)
            ))
        ));
        assert_eq!(
            store_a.get_latest_policy(&repo_id).await.expect("latest"),
            Some(v1.clone())
        );

        assert!(
            tokio::time::timeout(Duration::from_millis(150), rx_b.recv())
                .await
                .is_err(),
            "unexpected broadcast on rejected rotation"
        );

        // 3. Stale policy_hash rejected atomically after v1 -> v2 rotation
        let v1_hash = v1.policy_hash().expect("v1 hash");
        let v2_valid = sign_next_policy(&v1, &[&owner1, &owner2]).await;
        policy_svc
            .rotate_policy(&v2_valid, TransportProfile::StandardP2p)
            .await
            .expect("rotate v2 ok");
        let valid_bc = tokio::time::timeout(Duration::from_millis(500), rx_b.recv())
            .await
            .expect("recv v2 timeout")
            .expect("recv v2");
        assert_eq!(valid_bc, InboundGovernanceMessage::Policy(Box::new(v2_valid)));

        let stale_vote = sign_vote(
            &owner1,
            "stale-prop",
            &repo_id,
            "refs/heads/main",
            None,
            &"33".repeat(20),
            1,
        )
        .await;
        assert!(matches!(
            store_a
                .record_vote_and_apply_ref_atomic(&v1_hash, &stale_vote, None)
                .await,
            Err(PortError::PolicyChanged { .. })
        ));
        assert!(
            store_a
                .list_proposal_votes(&repo_id, "stale-prop")
                .await
                .expect("list votes")
                .is_empty()
        );
        assert!(matches!(
            store_a
                .apply_sync_batch_atomic(&repo_id, Some(&v1_hash), &[], &[])
                .await,
            Err(PortError::PolicyChanged { .. })
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(150), rx_b.recv())
                .await
                .is_err()
        );

        node_a.shutdown_and_wait().await;
        node_b.shutdown_and_wait().await;
        dir_a.cleanup();
        dir_b.cleanup();
    })
    .await;
}

#[tokio::test]
async fn e2e_multinode_sync_repo_with_dht_and_policy_rotation_chain() {
    run_with_global_timeout(async {
        let owner1 = Ed25519KeySigner::from_seed_bytes([31u8; 32]);
        let owner2 = Ed25519KeySigner::from_seed_bytes([32u8; 32]);
        let (repo_id, identity_doc, _branches, _rule, v1) =
            build_council_repo(&owner1, &owner2, None, 0xC3).await;

        let dir_a = TempDirGuard::new("multi-a");
        let dir_b = TempDirGuard::new("multi-b");
        let dir_c = TempDirGuard::new("multi-c");
        let store_a = SharedFsStore(Arc::new(FsStore::open(dir_a.path()).expect("open A")));
        let store_b = SharedFsStore(Arc::new(FsStore::open(dir_b.path()).expect("open B")));
        let store_c = SharedFsStore(Arc::new(FsStore::open(dir_c.path()).expect("open C")));
        store_a
            .init_repo_atomic(&repo_id, &identity_doc, &v1)
            .await
            .expect("init A");
        store_c
            .save_repo_identity(&repo_id, &identity_doc)
            .await
            .expect("save identity C");

        let gov_a = Arc::new(FsBackedGovernanceSource::new(store_a.clone()));
        let (node_a, _rx_a) =
            start_node(e2e_config(), gov_a.clone(), Arc::new(InMemoryObjectSource::new())).await;
        let (node_b, _rx_b) = start_node(
            e2e_config(),
            Arc::new(FsBackedGovernanceSource::new(store_b)),
            Arc::new(InMemoryObjectSource::new()),
        )
        .await;
        let (node_c, _rx_c) = start_node(
            e2e_config(),
            Arc::new(FsBackedGovernanceSource::new(store_c.clone())),
            Arc::new(InMemoryObjectSource::new()),
        )
        .await;

        connect_pair(&node_a, &node_b).await;
        connect_pair(&node_b, &node_c).await;
        connect_pair(&node_a, &node_c).await;

        let policy_svc_a = PolicyService::new(
            store_a.clone(),
            store_a.clone(),
            node_a.clone(),
            Ed25519KeySigner::from_seed_bytes([31u8; 32]),
        );
        let v2 = sign_next_policy(&v1, &[&owner1, &owner2]).await;
        policy_svc_a
            .rotate_policy(&v2, TransportProfile::StandardP2p)
            .await
            .expect("rotate v2");
        let v3 = sign_next_policy(&v2, &[&owner1, &owner2]).await;
        policy_svc_a
            .rotate_policy(&v3, TransportProfile::StandardP2p)
            .await
            .expect("rotate v3");

        let ref_payload = RefUpdatePayload {
            repo_id: repo_id.clone(),
            ref_name: "refs/heads/main".into(),
            expected_previous_commit: None,
            new_commit: "44".repeat(20),
            policy_version: 3,
        };
        let ref_bytes = ref_payload.canonical_bytes().expect("ref bytes");
        let ref_update = SignedRefUpdate {
            payload: ref_payload,
            approvals: vec![
                owner1.sign_canonical(&ref_bytes).await.expect("r1"),
                owner2.sign_canonical(&ref_bytes).await.expect("r2"),
            ],
        };
        ref_update
            .verify_transition_from(None, &v3.payload)
            .expect("verify ref v3");
        store_a
            .save_ref_update(&ref_update)
            .await
            .expect("save ref A");
        gov_a.record_signed_ref(ref_update);

        node_a
            .announce_provider(&repo_id, TransportProfile::StandardP2p)
            .await
            .expect("announce A");

        let sync_c =
            SyncService::new(store_c.clone(), store_c.clone(), node_c.clone(), node_c.clone());
        let report = sync_c
            .sync_repo(&repo_id, TransportProfile::StandardP2p)
            .await
            .expect("sync C");
        assert_eq!(report.synced_policy_version, 3);
        assert_eq!(report.policies_saved, 3);
        assert_eq!(report.refs_updated, 1);

        let policy_svc_c = PolicyService::new(
            store_c.clone(),
            store_c.clone(),
            node_c.clone(),
            Ed25519KeySigner::from_seed_bytes([32u8; 32]),
        );
        let verified_tip = policy_svc_c
            .verify_policy_chain(&repo_id)
            .await
            .expect("verify chain C");
        assert_eq!(verified_tip, v3);
        assert_eq!(
            store_c
                .get_ref_tip(&repo_id, "refs/heads/main")
                .await
                .expect("tip C"),
            Some("44".repeat(20))
        );

        node_a.shutdown_and_wait().await;
        node_b.shutdown_and_wait().await;
        node_c.shutdown_and_wait().await;
        dir_a.cleanup();
        dir_b.cleanup();
        dir_c.cleanup();
    })
    .await;
}

#[tokio::test]
async fn e2e_resilience_down_peer_timeout_corrupt_chain_and_healthy_peer_recovery() {
    run_with_global_timeout(async {
        let owner1 = Ed25519KeySigner::from_seed_bytes([41u8; 32]);
        let owner2 = Ed25519KeySigner::from_seed_bytes([42u8; 32]);
        let (repo_id, identity_doc, _branches, _rule, v1) =
            build_council_repo(&owner1, &owner2, None, 0xD4).await;
        let v2 = sign_next_policy(&v1, &[&owner1, &owner2]).await;

        let local_dir = TempDirGuard::new("resilience-local");
        let local_store =
            SharedFsStore(Arc::new(FsStore::open(local_dir.path()).expect("open local")));
        local_store
            .init_repo_atomic(&repo_id, &identity_doc, &v1)
            .await
            .expect("init local");

        let mut local_cfg = e2e_config();
        local_cfg.timeouts.request_response_timeout = Duration::from_millis(180);
        local_cfg.retry.max_attempts = 1;

        let (local_node, _rx_l) = start_node(
            local_cfg,
            Arc::new(FsBackedGovernanceSource::new(local_store.clone())),
            Arc::new(InMemoryObjectSource::new()),
        )
        .await;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_secs();
        let publish_single_provider = |peer: &Libp2pNode, addrs: Vec<String>| {
            let set = DhtProviderRecordSet {
                schema_version: 1,
                repo_id: repo_id.clone(),
                providers: vec![DhtProviderEntry {
                    repo_id: repo_id.clone(),
                    peer_id: peer.local_peer_id().to_string(),
                    addresses: addrs,
                    published_at_unix_secs: now,
                    ttl_secs: 3600,
                }],
            };
            encode_provider_record_set(&set, &P2pLimits::default()).expect("encode")
        };

        // 1. Down peer -> wait for observable disconnect, verify sync fails cleanly
        let down_dir = TempDirGuard::new("resilience-down");
        let down_store = SharedFsStore(Arc::new(FsStore::open(down_dir.path()).expect("open down")));
        down_store
            .init_repo_atomic(&repo_id, &identity_doc, &v1)
            .await
            .expect("init down");
        let (down_node, _rx_d) = start_node(
            e2e_config(),
            Arc::new(FsBackedGovernanceSource::new(down_store)),
            Arc::new(InMemoryObjectSource::new()),
        )
        .await;
        connect_pair(&local_node, &down_node).await;
        let down_peer_id = down_node.local_peer_id().to_string();
        let down_addrs = down_node.listen_addrs().await.expect("down addrs");
        local_node
            .put_raw_dht_record(&repo_id, publish_single_provider(&down_node, down_addrs))
            .await
            .expect("put down");
        down_node.shutdown_and_wait().await;
        wait_until_disconnected(&local_node, &down_peer_id, Duration::from_secs(2)).await;

        let sync = SyncService::new(
            local_store.clone(),
            local_store.clone(),
            local_node.clone(),
            local_node.clone(),
        );
        assert!(
            sync.sync_repo(&repo_id, TransportProfile::StandardP2p)
                .await
                .is_err()
        );
        assert_eq!(
            local_store.get_latest_policy(&repo_id).await.expect("latest"),
            Some(v1.clone())
        );

        // 2. Slow peer / timeout -> PortError::Timeout without mutating local store
        let slow_dir = TempDirGuard::new("resilience-slow");
        let slow_store = SharedFsStore(Arc::new(FsStore::open(slow_dir.path()).expect("open slow")));
        slow_store
            .init_repo_atomic(&repo_id, &identity_doc, &v1)
            .await
            .expect("init slow");
        let slow_gov = Arc::new(FsBackedGovernanceSource::new(slow_store));
        slow_gov.set_delay(Some(Duration::from_millis(500)));
        let (slow_node, _rx_s) =
            start_node(e2e_config(), slow_gov, Arc::new(InMemoryObjectSource::new())).await;
        connect_pair(&local_node, &slow_node).await;
        let slow_addrs = slow_node.listen_addrs().await.expect("slow addrs");
        local_node
            .put_raw_dht_record(&repo_id, publish_single_provider(&slow_node, slow_addrs))
            .await
            .expect("put slow");

        assert!(matches!(
            sync.sync_repo(&repo_id, TransportProfile::StandardP2p).await,
            Err(ApplicationError::Port(PortError::Timeout))
        ));
        assert_eq!(
            local_store.get_latest_policy(&repo_id).await.expect("latest"),
            Some(v1.clone())
        );
        slow_node.shutdown_and_wait().await;

        // 3. Corrupt chain peer -> rejected without mutating local store
        let corrupt_dir = TempDirGuard::new("resilience-corrupt");
        let corrupt_store =
            SharedFsStore(Arc::new(FsStore::open(corrupt_dir.path()).expect("open corrupt")));
        corrupt_store
            .init_repo_atomic(&repo_id, &identity_doc, &v1)
            .await
            .expect("init corrupt");
        let mut forged_v2 = v2.clone();
        forged_v2.payload.prev_policy_hash = Some("ff".repeat(32));
        corrupt_store
            .save_policy(&forged_v2)
            .await
            .expect("save forged v2");
        let (corrupt_node, _rx_cor) = start_node(
            e2e_config(),
            Arc::new(FsBackedGovernanceSource::new(corrupt_store)),
            Arc::new(InMemoryObjectSource::new()),
        )
        .await;
        connect_pair(&local_node, &corrupt_node).await;
        let corrupt_addrs = corrupt_node.listen_addrs().await.expect("corrupt addrs");
        local_node
            .put_raw_dht_record(
                &repo_id,
                publish_single_provider(&corrupt_node, corrupt_addrs),
            )
            .await
            .expect("put corrupt");

        assert!(
            sync.sync_repo(&repo_id, TransportProfile::StandardP2p)
                .await
                .is_err()
        );
        assert_eq!(
            local_store.get_latest_policy(&repo_id).await.expect("latest"),
            Some(v1.clone())
        );
        corrupt_node.shutdown_and_wait().await;

        // 4. Healthy peer recovery (with an empty peer listed first in DHT)
        let empty_dir = TempDirGuard::new("resilience-empty");
        let empty_store =
            SharedFsStore(Arc::new(FsStore::open(empty_dir.path()).expect("open empty")));
        let (empty_node, _rx_e) = start_node(
            e2e_config(),
            Arc::new(FsBackedGovernanceSource::new(empty_store)),
            Arc::new(InMemoryObjectSource::new()),
        )
        .await;

        let healthy_dir = TempDirGuard::new("resilience-healthy");
        let healthy_store =
            SharedFsStore(Arc::new(FsStore::open(healthy_dir.path()).expect("open healthy")));
        healthy_store
            .init_repo_atomic(&repo_id, &identity_doc, &v1)
            .await
            .expect("init healthy");
        healthy_store.save_policy(&v2).await.expect("save v2 healthy");
        let (healthy_node, _rx_h) = start_node(
            e2e_config(),
            Arc::new(FsBackedGovernanceSource::new(healthy_store)),
            Arc::new(InMemoryObjectSource::new()),
        )
        .await;

        connect_pair(&local_node, &empty_node).await;
        connect_pair(&local_node, &healthy_node).await;
        connect_pair(&empty_node, &healthy_node).await;

        let multi_set = DhtProviderRecordSet {
            schema_version: 1,
            repo_id: repo_id.clone(),
            providers: vec![
                DhtProviderEntry {
                    repo_id: repo_id.clone(),
                    peer_id: empty_node.local_peer_id().to_string(),
                    addresses: empty_node.listen_addrs().await.expect("empty addrs"),
                    published_at_unix_secs: now,
                    ttl_secs: 3600,
                },
                DhtProviderEntry {
                    repo_id: repo_id.clone(),
                    peer_id: healthy_node.local_peer_id().to_string(),
                    addresses: healthy_node.listen_addrs().await.expect("healthy addrs"),
                    published_at_unix_secs: now,
                    ttl_secs: 3600,
                },
            ],
        };
        let raw = encode_provider_record_set(&multi_set, &P2pLimits::default()).expect("encode");
        local_node
            .put_raw_dht_record(&repo_id, raw)
            .await
            .expect("put multi");

        let report = sync
            .sync_repo(&repo_id, TransportProfile::StandardP2p)
            .await
            .expect("recover from healthy peer");
        assert_eq!(report.synced_policy_version, 2);
        assert_eq!(report.policies_saved, 1);
        assert_eq!(
            local_store.get_latest_policy(&repo_id).await.expect("latest"),
            Some(v2)
        );

        local_node.shutdown_and_wait().await;
        empty_node.shutdown_and_wait().await;
        healthy_node.shutdown_and_wait().await;
        local_dir.cleanup();
        down_dir.cleanup();
        slow_dir.cleanup();
        corrupt_dir.cleanup();
        empty_dir.cleanup();
        healthy_dir.cleanup();
    })
    .await;
}

#[tokio::test]
async fn e2e_store_concurrency_fault_no_broadcast_orphan_recovery_limits_and_chunked_transfer() {
    run_with_global_timeout(async {
        let owner1 = Ed25519KeySigner::from_seed_bytes([51u8; 32]);
        let owner2 = Ed25519KeySigner::from_seed_bytes([52u8; 32]);
        let (repo_id, identity_doc, _branches, _rule, v1) =
            build_council_repo(&owner1, &owner2, None, 0xE5).await;
        let v2 = sign_next_policy(&v1, &[&owner1, &owner2]).await;

        let store_dir = TempDirGuard::new("ops-store");
        let store_inner = Arc::new(FsStore::open(store_dir.path()).expect("open store 1"));
        let store_1 = SharedFsStore(store_inner.clone());
        store_1
            .init_repo_atomic(&repo_id, &identity_doc, &v1)
            .await
            .expect("init repo");

        // 1. Real concurrent ref updates across two OS threads + Barrier + independent FsStore handles
        let barrier = Arc::new(Barrier::new(2));
        let handle = tokio::runtime::Handle::current();
        let make_ref = |commit_byte: u8| {
            let payload = RefUpdatePayload {
                repo_id: repo_id.clone(),
                ref_name: "refs/heads/main".into(),
                expected_previous_commit: None,
                new_commit: hex::encode([commit_byte; 20]),
                policy_version: 1,
            };
            SignedRefUpdate {
                payload,
                approvals: vec![],
            }
        };

        let (tx1, rx1) = oneshot::channel();
        let (tx2, rx2) = oneshot::channel();
        for (tx, commit_byte) in [(tx1, 0x11u8), (tx2, 0x22u8)] {
            let dir = store_dir.path().to_path_buf();
            let b = barrier.clone();
            let rt = handle.clone();
            let update = make_ref(commit_byte);
            std::thread::spawn(move || {
                let res = FsStore::open(&dir).and_then(|s| {
                    b.wait();
                    rt.block_on(s.save_ref_update(&update))
                });
                let _ = tx.send(res);
            });
        }

        let r1 = tokio::time::timeout(Duration::from_secs(5), rx1)
            .await
            .expect("thread 1 timeout")
            .expect("thread 1 reply");
        let r2 = tokio::time::timeout(Duration::from_secs(5), rx2)
            .await
            .expect("thread 2 timeout")
            .expect("thread 2 reply");

        let ok_count = [r1.is_ok(), r2.is_ok()].into_iter().filter(|b| *b).count();
        let conflict_count = [
            matches!(r1, Err(PortError::Conflict(_))),
            matches!(r2, Err(PortError::Conflict(_))),
        ]
        .into_iter()
        .filter(|b| *b)
        .count();
        assert_eq!(ok_count, 1, "r1={r1:?}, r2={r2:?}");
        assert_eq!(conflict_count, 1, "r1={r1:?}, r2={r2:?}");

        // 2. Local persistence failure prevents P2P broadcast
        let obj_payload: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let obj_id = "deadbeef01";
        let obj_source = Arc::new(InMemoryObjectSource::new());
        obj_source.insert_object(&repo_id, obj_id, obj_payload.clone(), 1024);
        obj_source.inject_chunk_failures(&repo_id, obj_id, 1, 2);

        let mut strict_cfg = e2e_config();
        strict_cfg.limits.max_governance_frame_bytes = 1024;
        strict_cfg.limits.max_dht_record_bytes = 512;
        strict_cfg.retry.max_attempts = 1;

        let mut sender_cfg = e2e_config();
        sender_cfg.limits.max_governance_frame_bytes = 64 * 1024;
        sender_cfg.limits.max_dht_record_bytes = 64 * 1024;

        let (node_a, _rx_a) = start_node(
            sender_cfg,
            Arc::new(FsBackedGovernanceSource::new(store_1.clone())),
            Arc::new(InMemoryObjectSource::new()),
        )
        .await;
        let (node_b, mut rx_b) = start_node(
            strict_cfg,
            Arc::new(FsBackedGovernanceSource::new(store_1.clone())),
            obj_source,
        )
        .await;
        connect_pair(&node_a, &node_b).await;

        store_inner
            .inject_next_fault(Some(CommitFaultPoint::WriteTemp))
            .expect("inject fault");
        let policy_svc = PolicyService::new(
            store_1.clone(),
            store_1.clone(),
            node_a.clone(),
            Ed25519KeySigner::from_seed_bytes([51u8; 32]),
        );
        assert!(
            policy_svc
                .rotate_policy(&v2, TransportProfile::StandardP2p)
                .await
                .is_err()
        );
        assert_eq!(
            store_1.get_latest_policy(&repo_id).await.expect("latest"),
            Some(v1.clone())
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(150), rx_b.recv())
                .await
                .is_err()
        );

        // 3. Orphan temp file cleanup on reopen without touching valid data
        let orphan_path = store_inner.repos_dir().join(".abandoned.tmp");
        std::fs::write(&orphan_path, b"partial-write").expect("write orphan");
        assert!(orphan_path.exists());
        let reopened = FsStore::open(store_dir.path()).expect("reopen store");
        assert!(!orphan_path.exists());
        assert_eq!(
            reopened
                .get_latest_policy(&repo_id)
                .await
                .expect("reopened latest"),
            Some(v1.clone())
        );

        // 4. Oversized frame, DHT records, and malformed manifest enforced over real transport
        let oversized_ref_name = format!("refs/heads/{}", "x".repeat(1500));
        let frame_res = node_a
            .fetch_ref_update(
                node_b.local_peer_id(),
                &repo_id,
                &oversized_ref_name,
                TransportProfile::StandardP2p,
            )
            .await;
        assert!(
            matches!(
                frame_res,
                Err(PortError::Network(_) | PortError::PeerUnreachable(_) | PortError::Timeout)
            ),
            "expected oversized frame rejection over network, got {frame_res:?}"
        );
        // Node B remains healthy after rejecting oversized frame
        let after_frame_ok = node_a
            .fetch_latest_policy(
                node_b.local_peer_id(),
                &repo_id,
                TransportProfile::StandardP2p,
            )
            .await
            .expect("node B remains healthy after oversized frame");
        assert_eq!(after_frame_ok, Some(v1.clone()));

        // Oversized DHT record over real Kademlia
        let oversized_dht_repo = "aa".repeat(32);
        let oversized_dht = vec![b'{'; 600]; // > node_b's 512-byte limit
        node_a
            .put_raw_dht_record(&oversized_dht_repo, oversized_dht)
            .await
            .expect("put oversized dht");
        assert!(matches!(
            node_b
                .find_providers(&oversized_dht_repo, TransportProfile::StandardP2p)
                .await,
            Err(PortError::Network(_))
        ));

        // Corrupt DHT record over real Kademlia
        let corrupt_dht_repo = "bb".repeat(32);
        node_a
            .put_raw_dht_record(&corrupt_dht_repo, b"{corrupt".to_vec())
            .await
            .expect("put corrupt dht");
        assert!(matches!(
            node_b
                .find_providers(&corrupt_dht_repo, TransportProfile::StandardP2p)
                .await,
            Err(PortError::Network(_))
        ));

        // Valid DHT announce/find still succeeds after rejections
        node_a
            .announce_provider(&repo_id, TransportProfile::StandardP2p)
            .await
            .expect("valid announce after dht rejections");
        let providers = node_b
            .find_providers(&repo_id, TransportProfile::StandardP2p)
            .await
            .expect("valid find after dht rejections");
        assert!(providers.iter().any(|p| p.peer_id == node_a.local_peer_id()));

        let bad_manifest_dir = TempDirGuard::new("ops-bad-manifest");
        let (bad_obj_node, _rx_bad) = start_node(
            e2e_config(),
            Arc::new(FsBackedGovernanceSource::new(store_1)),
            Arc::new(StaticManifestSource {
                manifest: ObjectManifest {
                    object_id: "01aa".into(),
                    total_size: 128,
                    total_chunks: 1,
                    chunk_size: 0,
                    sha256_hex: "aa".repeat(32),
                },
            }),
        )
        .await;
        connect_pair(&node_a, &bad_obj_node).await;
        assert!(matches!(
            node_a
                .fetch_object_chunked(
                    bad_obj_node.local_peer_id(),
                    &repo_id,
                    "01aa",
                    TransportProfile::StandardP2p,
                    bad_manifest_dir.path(),
                )
                .await,
            Err(PortError::Network(_))
        ));
        assert!(!bad_manifest_dir.path().exists());

        // 5. Chunked transfer with transient failure retry, SHA-256 verification, and staging idempotency
        let staging_dir = TempDirGuard::new("ops-staging");
        let verified_path = node_a
            .fetch_object_chunked(
                node_b.local_peer_id(),
                &repo_id,
                obj_id,
                TransportProfile::StandardP2p,
                staging_dir.path(),
            )
            .await
            .expect("chunked transfer ok");
        assert_eq!(std::fs::read(&verified_path).expect("read"), obj_payload);

        let mut staging = ObjectStaging::create(staging_dir.path(), "cafebabe", 1024, 1, 1024)
            .await
            .expect("staging create");
        let part_path = staging.temp_path().to_path_buf();
        assert_eq!(staging.write_chunk(0, &obj_payload[0..1024]).await, Ok(true));
        assert_eq!(staging.write_chunk(0, &obj_payload[0..1024]).await, Ok(false));
        assert!(matches!(
            staging.write_chunk(0, &vec![0u8; 1024]).await,
            Err(PortError::Network(_))
        ));
        drop(staging);
        assert!(!part_path.exists());

        bad_obj_node.shutdown_and_wait().await;
        node_a.shutdown_and_wait().await;
        node_b.shutdown_and_wait().await;
        bad_manifest_dir.cleanup();
        staging_dir.cleanup();
        store_dir.cleanup();
    })
    .await;
}
