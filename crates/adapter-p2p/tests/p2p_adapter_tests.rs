use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use adapter_p2p::codec::{GovernanceRequest, ObjectResponse, decode_framed, encode_framed};
use adapter_p2p::dht::{
    DhtProviderEntry, decode_and_validate_provider_entry, encode_provider_entry,
};
use adapter_p2p::{
    InMemoryGovernanceSource, InMemoryObjectSource, InboundGovernanceMessage, Libp2pNode,
    ObjectChunk, ObjectManifest, ObjectReadSource, ObjectStaging, P2pConfig, P2pLimits,
    P2pTimeouts, RetryPolicy, validate_object_manifest,
};
use adapter_signer::Ed25519KeySigner;
use adapter_store::{CommitFaultPoint, FsStore};
use application::{PolicyService, SyncService};
use async_trait::async_trait;
use domain::identity::{CouncilMember, Role};
use domain::policy::{PolicyPayload, QuorumRule, SignedPolicyDocument};
use domain::refs_and_proposals::{Proposal, ProposalVote, RefUpdatePayload, SignedRefUpdate};
use domain::repo_identity::RepoIdentityDoc;
use ports::{KeySigner, P2pTransport, PeerDiscovery, PolicyStore, PortError, RepoStore, TransportProfile};
use sha2::{Digest, Sha256};

#[derive(Clone)]
struct SharedFsStore(Arc<FsStore>);

#[async_trait]
impl RepoStore for SharedFsStore {
    async fn init_repo_atomic(
        &self,
        repo_id: &str,
        identity_doc: &RepoIdentityDoc,
        genesis_policy: &SignedPolicyDocument,
    ) -> Result<(), PortError> {
        self.0
            .init_repo_atomic(repo_id, identity_doc, genesis_policy)
            .await
    }

    async fn save_repo_identity(
        &self,
        repo_id: &str,
        identity_doc: &RepoIdentityDoc,
    ) -> Result<(), PortError> {
        self.0.save_repo_identity(repo_id, identity_doc).await
    }

    async fn get_repo_identity(&self, repo_id: &str) -> Result<Option<RepoIdentityDoc>, PortError> {
        self.0.get_repo_identity(repo_id).await
    }

    async fn save_ref_update(&self, update: &SignedRefUpdate) -> Result<(), PortError> {
        self.0.save_ref_update(update).await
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

fn temp_dir(label: &str) -> PathBuf {
    let mut nonce = [0u8; 6];
    let _ = getrandom::getrandom(&mut nonce);
    std::env::temp_dir().join(format!("p2p-git-adapter-test-{label}-{}", hex::encode(nonce)))
}

fn fast_config() -> P2pConfig {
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
            ..P2pTimeouts::default()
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

async fn connect_pair(a: &Libp2pNode, b: &Libp2pNode) {
    let b_addrs = b.listen_addrs().await.expect("b listen addrs");
    let b_addr = b_addrs.first().expect("b has listen addr");
    a.add_peer_address(b.local_peer_id(), b_addr)
        .await
        .expect("a add b addr");
    let a_addrs = a.listen_addrs().await.expect("a listen addrs");
    let a_addr = a_addrs.first().expect("a has listen addr");
    b.add_peer_address(a.local_peer_id(), a_addr)
        .await
        .expect("b add a addr");
    a.dial_addr(b_addr).await.expect("dial b");

    a.wait_for_peer_connected(b.local_peer_id(), Duration::from_secs(2))
        .await
        .expect("a connected to b");
    b.wait_for_peer_connected(a.local_peer_id(), Duration::from_secs(2))
        .await
        .expect("b connected to a");
}

async fn make_signed_genesis_and_v2(
    signer: &Ed25519KeySigner,
) -> (
    String,
    RepoIdentityDoc,
    SignedPolicyDocument,
    SignedPolicyDocument,
    SignedRefUpdate,
) {
    let pk = signer.public_key().await.expect("pk");
    let council = vec![CouncilMember {
        public_key: pk.clone(),
        role: Role::Owner,
    }];
    let mut protected_branches = BTreeMap::new();
    protected_branches.insert(
        "refs/heads/main".to_string(),
        QuorumRule {
            min_approvals: 1,
            allowed_roles: vec![Role::Owner],
        },
    );
    let policy_change_rule = QuorumRule {
        min_approvals: 1,
        allowed_roles: vec![Role::Owner],
    };

    let provisional_v1 = PolicyPayload {
        version: 1,
        repo_id: "00".repeat(32),
        prev_policy_hash: None,
        council: council.clone(),
        protected_branches: protected_branches.clone(),
        policy_change_rule: policy_change_rule.clone(),
    };
    let genesis_policy_hash = provisional_v1.genesis_config_hash().expect("genesis hash");

    let identity_doc = RepoIdentityDoc {
        schema_version: 1,
        created_at_unix: 1_700_000_000,
        nonce_hex: "aa".repeat(16),
        initial_council: council.clone(),
        genesis_policy_hash,
        alias_hint: Some("test-repo".into()),
    };
    let repo_id = identity_doc.compute_repo_id().expect("repo_id");

    let v1_payload = PolicyPayload {
        version: 1,
        repo_id: repo_id.clone(),
        prev_policy_hash: None,
        council: council.clone(),
        protected_branches: protected_branches.clone(),
        policy_change_rule: policy_change_rule.clone(),
    };
    let v1_sig = signer
        .sign_canonical(&v1_payload.canonical_bytes().expect("v1 bytes"))
        .await
        .expect("v1 sig");
    let v1 = SignedPolicyDocument {
        payload: v1_payload,
        signatures: vec![v1_sig],
    };

    let v2_payload = PolicyPayload {
        version: 2,
        repo_id: repo_id.clone(),
        prev_policy_hash: Some(v1.policy_hash().expect("v1 hash")),
        council,
        protected_branches,
        policy_change_rule,
    };
    let v2_sig = signer
        .sign_canonical(&v2_payload.canonical_bytes().expect("v2 bytes"))
        .await
        .expect("v2 sig");
    let v2 = SignedPolicyDocument {
        payload: v2_payload,
        signatures: vec![v2_sig],
    };

    let ref_payload = RefUpdatePayload {
        repo_id: repo_id.clone(),
        ref_name: "refs/heads/main".into(),
        expected_previous_commit: None,
        new_commit: "11".repeat(20),
        policy_version: 2,
    };
    let ref_sig = signer
        .sign_canonical(&ref_payload.canonical_bytes().expect("ref bytes"))
        .await
        .expect("ref sig");
    let ref_update = SignedRefUpdate {
        payload: ref_payload,
        approvals: vec![ref_sig],
    };

    (repo_id, identity_doc, v1, v2, ref_update)
}

#[tokio::test]
async fn dht_missing_stale_poisoned_and_tor_profile_isolation() {
    let repo_id = "ab".repeat(32);
    let gov_a = Arc::new(InMemoryGovernanceSource::new());
    let obj_a = Arc::new(InMemoryObjectSource::new());
    let gov_b = Arc::new(InMemoryGovernanceSource::new());
    let obj_b = Arc::new(InMemoryObjectSource::new());

    let (node_a, _rx_a) = Libp2pNode::start("/ip4/127.0.0.1/tcp/0", fast_config(), gov_a, obj_a)
        .await
        .expect("node_a start");
    let (node_b, _rx_b) = Libp2pNode::start("/ip4/127.0.0.1/tcp/0", fast_config(), gov_b, obj_b)
        .await
        .expect("node_b start");
    connect_pair(&node_a, &node_b).await;

    // RestrictedTor is fail-closed
    assert!(matches!(
        node_a
            .announce_provider(&repo_id, TransportProfile::RestrictedTor)
            .await,
        Err(PortError::Network(_))
    ));
    assert!(matches!(
        node_a
            .find_providers(&repo_id, TransportProfile::RestrictedTor)
            .await,
        Err(PortError::Network(_))
    ));

    // Missing record -> empty list
    let missing = node_b
        .find_providers(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("missing lookup ok");
    assert!(missing.providers.is_empty());
    assert!(!missing.budget_exhausted);

    // Valid announce and discover across 2 Kademlia nodes
    node_a
        .announce_provider(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("announce ok");
    let found = node_b
        .find_providers(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("find ok");
    assert!(
        found
            .providers
            .iter()
            .any(|p| p.peer_id == node_a.local_peer_id())
    );

    // Poisoned / stale / corrupt / future-dated records are ignored cleanly per provider
    let stale_repo = "cd".repeat(32);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let fake_kp = libp2p::identity::Keypair::generate_ed25519();
    let fake_peer = fake_kp.public().to_peer_id().to_string();

    let stale_entry = DhtProviderEntry::sign(
        &fake_kp,
        &stale_repo,
        vec!["/ip4/127.0.0.1/tcp/4001".into()],
        now.saturating_sub(7200),
        60,
        &P2pLimits::default(),
    )
    .expect("sign stale");
    let stale_raw = encode_provider_entry(&stale_entry, &P2pLimits::default()).expect("encode");
    node_a.start_providing_raw(&stale_repo).await.expect("idx stale");
    node_a
        .put_raw_provider_entry(&stale_repo, node_a.local_peer_id(), stale_raw)
        .await
        .expect("put stale");
    let stale_found = node_b
        .find_providers(&stale_repo, TransportProfile::StandardP2p)
        .await
        .expect("stale lookup ok");
    assert!(stale_found.providers.is_empty());

    let corrupt_repo = "ef".repeat(32);
    node_a
        .start_providing_raw(&corrupt_repo)
        .await
        .expect("idx corrupt");
    node_a
        .put_raw_provider_entry(&corrupt_repo, node_a.local_peer_id(), b"{not-json".to_vec())
        .await
        .expect("put corrupt");
    let corrupt_found = node_b
        .find_providers(&corrupt_repo, TransportProfile::StandardP2p)
        .await
        .expect("corrupt lookup skips bad entry");
    assert!(corrupt_found.providers.is_empty());

    // Oversized DHT record rejected by validator
    let oversized = vec![b'a'; P2pLimits::default().max_dht_record_bytes + 10];
    assert!(matches!(
        decode_and_validate_provider_entry(
            &corrupt_repo,
            Some(&fake_peer),
            &oversized,
            now,
            &P2pLimits::default(),
            86_400,
            300,
        ),
        Err(PortError::Network(_))
    ));

    // Future-dated DHT record beyond clock skew returns no accepted providers
    let future_repo = "dc".repeat(32);
    let future_entry = DhtProviderEntry::sign(
        &fake_kp,
        &future_repo,
        vec!["/ip4/127.0.0.1/tcp/4001".into()],
        now + 3600,
        7200,
        &P2pLimits::default(),
    )
    .expect("sign future");
    let future_raw = encode_provider_entry(&future_entry, &P2pLimits::default()).expect("encode");
    node_a
        .start_providing_raw(&future_repo)
        .await
        .expect("idx future");
    node_a
        .put_raw_provider_entry(&future_repo, node_a.local_peer_id(), future_raw)
        .await
        .expect("put future");
    let future_found = node_b
        .find_providers(&future_repo, TransportProfile::StandardP2p)
        .await
        .expect("future lookup ok");
    assert!(future_found.providers.is_empty());

    node_a.shutdown().await;
    node_b.shutdown().await;
}

#[tokio::test]
async fn down_peer_and_mid_transfer_disconnect_clean_up_staging() {
    let repo_id = "12".repeat(32);
    let obj_id = "feedface";
    let staging_dir = temp_dir("disconnect-staging");

    let gov_a = Arc::new(InMemoryGovernanceSource::new());
    let obj_a = Arc::new(InMemoryObjectSource::new());
    let gov_b = Arc::new(InMemoryGovernanceSource::new());
    let obj_b = Arc::new(InMemoryObjectSource::new());

    let data = vec![0x42u8; 4096];
    obj_b.insert_object(&repo_id, obj_id, data, 1024);

    let (node_a, _rx_a) = Libp2pNode::start("/ip4/127.0.0.1/tcp/0", fast_config(), gov_a, obj_a)
        .await
        .expect("node_a start");
    let (node_b, _rx_b) = Libp2pNode::start("/ip4/127.0.0.1/tcp/0", fast_config(), gov_b, obj_b.clone())
        .await
        .expect("node_b start");
    let peer_b = node_b.local_peer_id().to_string();

    // Down peer / disconnected peer fails cleanly
    node_b.shutdown().await;
    node_b
        .wait_until_stopped(Duration::from_secs(2))
        .await
        .expect("node_b stopped");
    let res = node_a
        .fetch_latest_policy(&peer_b, &repo_id, TransportProfile::StandardP2p)
        .await;
    assert!(matches!(
        res,
        Err(PortError::PeerUnreachable(_) | PortError::Timeout | PortError::Network(_))
    ));

    // Mid-transfer disconnect aborts and leaves no .part file
    struct GatedObjectSource {
        inner: InMemoryObjectSource,
        chunk_started: tokio::sync::Notify,
    }

    #[async_trait]
    impl ObjectReadSource for GatedObjectSource {
        async fn get_manifest(
            &self,
            repo_id: &str,
            object_id: &str,
        ) -> Result<Option<ObjectManifest>, PortError> {
            self.inner.get_manifest(repo_id, object_id).await
        }

        async fn get_chunk(
            &self,
            repo_id: &str,
            object_id: &str,
            chunk_index: u32,
        ) -> Result<Option<ObjectChunk>, PortError> {
            self.chunk_started.notify_waiters();
            let _ = std::future::pending::<()>().await;
            self.inner.get_chunk(repo_id, object_id, chunk_index).await
        }
    }

    let gov_c = Arc::new(InMemoryGovernanceSource::new());
    let inner_c = InMemoryObjectSource::new();
    inner_c.insert_object(&repo_id, obj_id, vec![0x55u8; 4096], 1024);
    let obj_c = Arc::new(GatedObjectSource {
        inner: inner_c,
        chunk_started: tokio::sync::Notify::new(),
    });
    let obj_c_wait = obj_c.clone();

    let (node_c, _rx_c) = Libp2pNode::start("/ip4/127.0.0.1/tcp/0", fast_config(), gov_c, obj_c)
        .await
        .expect("node_c start");
    connect_pair(&node_a, &node_c).await;

    let peer_c = node_c.local_peer_id().to_string();
    let node_c_killer = node_c.clone();
    tokio::spawn(async move {
        obj_c_wait.chunk_started.notified().await;
        node_c_killer.shutdown().await;
    });

    let transfer_res = node_a
        .fetch_object_chunked(&peer_c, &repo_id, obj_id, TransportProfile::StandardP2p, &staging_dir)
        .await;
    assert!(transfer_res.is_err());

    if staging_dir.exists() {
        let entries: Vec<_> = std::fs::read_dir(&staging_dir)
            .expect("read staging dir")
            .filter_map(|e| e.ok())
            .collect();
        assert!(entries.is_empty(), "leftover staging files: {entries:?}");
    }

    let _ = std::fs::remove_dir_all(&staging_dir);
    node_a.shutdown().await;
    node_c.shutdown().await;
}

#[tokio::test]
async fn timeout_and_late_response_do_not_corrupt_subsequent_requests() {
    let signer = Ed25519KeySigner::from_seed_bytes([21u8; 32]);
    let (repo_id, _doc, v1, _v2, _ref_up) = make_signed_genesis_and_v2(&signer).await;

    let mut cfg = fast_config();
    cfg.timeouts.request_response_timeout = Duration::from_millis(150);
    cfg.retry.max_attempts = 1;

    struct GatedGovernanceSource {
        policy: SignedPolicyDocument,
        gate_first: std::sync::atomic::AtomicBool,
        first_entered: tokio::sync::Notify,
        release_first: tokio::sync::Notify,
        first_completed: tokio::sync::Notify,
    }

    #[async_trait]
    impl adapter_p2p::GovernanceReadSource for GatedGovernanceSource {
        async fn latest_policy(
            &self,
            _repo_id: &str,
        ) -> Result<Option<SignedPolicyDocument>, PortError> {
            if self
                .gate_first
                .swap(false, std::sync::atomic::Ordering::AcqRel)
            {
                self.first_entered.notify_waiters();
                self.release_first.notified().await;
                self.first_completed.notify_waiters();
            }
            Ok(Some(self.policy.clone()))
        }

        async fn policy(
            &self,
            _repo_id: &str,
            _version: u64,
        ) -> Result<Option<SignedPolicyDocument>, PortError> {
            Ok(None)
        }

        async fn ref_update(
            &self,
            _repo_id: &str,
            _ref_name: &str,
        ) -> Result<Option<SignedRefUpdate>, PortError> {
            Ok(None)
        }
    }

    let gov_a = Arc::new(InMemoryGovernanceSource::new());
    let obj_a = Arc::new(InMemoryObjectSource::new());
    let gov_b = Arc::new(GatedGovernanceSource {
        policy: v1.clone(),
        gate_first: std::sync::atomic::AtomicBool::new(true),
        first_entered: tokio::sync::Notify::new(),
        release_first: tokio::sync::Notify::new(),
        first_completed: tokio::sync::Notify::new(),
    });
    let obj_b = Arc::new(InMemoryObjectSource::new());

    let (node_a, _rx_a) = Libp2pNode::start("/ip4/127.0.0.1/tcp/0", cfg, gov_a, obj_a)
        .await
        .expect("node_a start");
    let (node_b, _rx_b) = Libp2pNode::start("/ip4/127.0.0.1/tcp/0", fast_config(), gov_b.clone(), obj_b)
        .await
        .expect("node_b start");
    connect_pair(&node_a, &node_b).await;

    // First call times out while blocked on gate
    let first_entered = gov_b.first_entered.notified();
    let first_fetch = node_a.fetch_latest_policy(
        node_b.local_peer_id(),
        &repo_id,
        TransportProfile::StandardP2p,
    );
    let timed_out = first_fetch.await;
    assert_eq!(timed_out, Err(PortError::Timeout));

    // Ensure the gated handler was entered, then release it and wait for completion deterministically.
    tokio::time::timeout(Duration::from_secs(2), first_entered)
        .await
        .expect("first handler entered");
    let first_completed = gov_b.first_completed.notified();
    gov_b.release_first.notify_waiters();
    tokio::time::timeout(Duration::from_secs(2), first_completed)
        .await
        .expect("first handler completed");

    let ok = node_a
        .fetch_latest_policy(node_b.local_peer_id(), &repo_id, TransportProfile::StandardP2p)
        .await
        .expect("second fetch ok");
    assert_eq!(ok, Some(v1));

    node_a.shutdown().await;
    node_b.shutdown().await;
}

#[tokio::test]
async fn sync_service_authenticates_valid_chain_rejects_invalid_and_never_broadcasts_on_store_failure()
{
    let signer = Ed25519KeySigner::from_seed_bytes([33u8; 32]);
    let (repo_id, identity_doc, v1, v2, ref_update) = make_signed_genesis_and_v2(&signer).await;

    let store_dir = temp_dir("sync-store");
    let store = SharedFsStore(Arc::new(FsStore::open(&store_dir).expect("open store")));
    store
        .init_repo_atomic(&repo_id, &identity_doc, &v1)
        .await
        .expect("init repo");

    // Remote peer serving valid v1, v2 and ref_update
    let remote_gov = Arc::new(InMemoryGovernanceSource::new());
    remote_gov.insert_policy(v1.clone());
    remote_gov.insert_policy(v2.clone());
    remote_gov.insert_ref_update(ref_update.clone());
    let (remote_node, mut remote_rx) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        remote_gov,
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("remote start");

    let (local_node, _local_rx) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("local start");
    connect_pair(&local_node, &remote_node).await;

    remote_node
        .announce_provider(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("announce remote");

    // 1. Valid sync v1 -> v2 + ref update succeeds
    let sync = SyncService::new(store.clone(), store.clone(), local_node.clone(), local_node.clone());
    let report = sync
        .sync_repo(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("sync ok");
    assert_eq!(report.synced_policy_version, 2);
    assert_eq!(report.policies_saved, 1);
    assert_eq!(report.refs_updated, 1);

    // 2. Invalid/corrupt remote chain fails without mutating local store
    let bad_dir = temp_dir("sync-bad-store");
    let bad_store_inner = Arc::new(FsStore::open(&bad_dir).expect("open bad store"));
    let bad_store = SharedFsStore(bad_store_inner.clone());
    bad_store
        .init_repo_atomic(&repo_id, &identity_doc, &v1)
        .await
        .expect("init bad store");

    let mut forged_v2 = v2.clone();
    forged_v2.payload.prev_policy_hash = Some("ff".repeat(32));
    let bad_gov = Arc::new(InMemoryGovernanceSource::new());
    bad_gov.insert_policy(v1.clone());
    bad_gov.insert_policy(forged_v2);
    let (bad_remote, _bad_rx) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        bad_gov,
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("bad remote start");

    let (local_bad_node, _local_bad_rx) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("local bad start");
    connect_pair(&local_bad_node, &bad_remote).await;
    bad_remote
        .announce_provider(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("announce bad remote");

    let bad_sync = SyncService::new(
        bad_store.clone(),
        bad_store.clone(),
        local_bad_node.clone(),
        local_bad_node.clone(),
    );
    assert!(
        bad_sync
            .sync_repo(&repo_id, TransportProfile::StandardP2p)
            .await
            .is_err()
    );
    assert_eq!(
        bad_store.get_latest_policy(&repo_id).await.expect("latest"),
        Some(v1.clone())
    );

    // 3. Persistence failure in rotate_policy must NOT broadcast any message over P2P
    bad_store_inner
        .inject_next_fault(Some(CommitFaultPoint::WriteTemp))
        .expect("inject fault");
    let policy_service = PolicyService::new(
        bad_store.clone(),
        bad_store.clone(),
        local_node.clone(),
        signer,
    );
    assert!(
        policy_service
            .rotate_policy(&v2, TransportProfile::StandardP2p)
            .await
            .is_err()
    );

    // Confirm remote peer received zero inbound broadcast messages
    let recv_res = tokio::time::timeout(Duration::from_millis(150), remote_rx.recv()).await;
    assert!(
        recv_res.is_err(),
        "unexpected broadcast after persistence failure: {recv_res:?}"
    );

    // Confirm valid broadcast IS received and deduplicated once
    local_node
        .broadcast_policy(&v2, TransportProfile::StandardP2p)
        .await
        .expect("broadcast 1");
    local_node
        .broadcast_policy(&v2, TransportProfile::StandardP2p)
        .await
        .expect("broadcast 2 duplicate");
    let msg = tokio::time::timeout(Duration::from_millis(500), remote_rx.recv())
        .await
        .expect("inbound wait")
        .expect("inbound msg");
    assert_eq!(msg, InboundGovernanceMessage::Policy(Box::new(v2)));
    let dup = tokio::time::timeout(Duration::from_millis(150), remote_rx.recv()).await;
    assert!(dup.is_err(), "duplicate broadcast should have been deduplicated");

    let _ = std::fs::remove_dir_all(&store_dir);
    let _ = std::fs::remove_dir_all(&bad_dir);
    remote_node.shutdown().await;
    local_node.shutdown().await;
    bad_remote.shutdown().await;
    local_bad_node.shutdown().await;
}

#[tokio::test]
async fn chunked_object_transfer_retries_transient_failure_and_verifies_sha256() {
    let repo_id = "99".repeat(32);
    let obj_id = "deadbeef01";
    let staging_dir = temp_dir("chunked-ok");

    let payload: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    let mut hasher = Sha256::new();
    hasher.update(&payload);
    let expected_sha = hex::encode(hasher.finalize());

    let obj_source = Arc::new(InMemoryObjectSource::new());
    obj_source.insert_object(&repo_id, obj_id, payload.clone(), 1024);
    // Fail chunk 2 twice before succeeding on attempt 3
    obj_source.inject_chunk_failures(&repo_id, obj_id, 2, 2);

    let (server, _rx_s) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        obj_source,
    )
    .await
    .expect("server start");
    let (client, _rx_c) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("client start");
    connect_pair(&client, &server).await;

    let verified_path = client
        .fetch_object_chunked(
            server.local_peer_id(),
            &repo_id,
            obj_id,
            TransportProfile::StandardP2p,
            &staging_dir,
        )
        .await
        .expect("chunked transfer ok");
    let assembled = std::fs::read(&verified_path).expect("read verified");
    assert_eq!(assembled, payload);

    // Direct idempotency and corruption checks on ObjectStaging
    let mut staging = ObjectStaging::create(&staging_dir, "cafebabe", payload.len() as u64, 5, 1024)
        .await
        .expect("staging create");
    assert_eq!(staging.write_chunk(0, &payload[0..1024]).await, Ok(true));
    assert_eq!(staging.write_chunk(0, &payload[0..1024]).await, Ok(false));
    assert!(matches!(
        staging.write_chunk(0, &vec![0u8; 1024]).await,
        Err(PortError::Network(_))
    ));
    drop(staging);

    // Oversized frame rejection check
    let req = GovernanceRequest::FetchLatestPolicy {
        repo_id: repo_id.clone(),
    };
    let encoded = encode_framed(&req, 512).expect("encode ok");
    assert!(decode_framed::<GovernanceRequest>(&encoded, 512).is_ok());
    assert!(matches!(
        decode_framed::<GovernanceRequest>(&encoded, 16),
        Err(PortError::Network(_))
    ));

    let _ = expected_sha;
    let _ = std::fs::remove_dir_all(&staging_dir);
    server.shutdown().await;
    client.shutdown().await;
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

#[tokio::test]
async fn rejects_malformed_manifests_without_panic_or_staging_files() {
    let limits = P2pLimits::default();
    let valid_hash = "aa".repeat(32);

    let bad_manifests = [
        // chunk_size = 0 with positive total_size (used to panic on div_ceil(0))
        ObjectManifest {
            object_id: "01ab".into(),
            total_size: 100,
            total_chunks: 1,
            chunk_size: 0,
            sha256_hex: valid_hash.clone(),
        },
        // empty object with non-zero total_chunks
        ObjectManifest {
            object_id: "01ab".into(),
            total_size: 0,
            total_chunks: 5000,
            chunk_size: 1024,
            sha256_hex: valid_hash.clone(),
        },
        // total_chunks exceeds max_chunks_per_object
        ObjectManifest {
            object_id: "01ab".into(),
            total_size: (limits.max_chunks_per_object as u64 + 1) * 1024,
            total_chunks: limits.max_chunks_per_object + 1,
            chunk_size: 1024,
            sha256_hex: valid_hash.clone(),
        },
        // total_size exceeds max_object_bytes
        ObjectManifest {
            object_id: "01ab".into(),
            total_size: limits.max_object_bytes + 1,
            total_chunks: 1,
            chunk_size: 1024,
            sha256_hex: valid_hash.clone(),
        },
        // invalid sha256_hex
        ObjectManifest {
            object_id: "01ab".into(),
            total_size: 0,
            total_chunks: 0,
            chunk_size: 1024,
            sha256_hex: "not-a-hash".into(),
        },
    ];

    for m in &bad_manifests {
        assert!(matches!(
            validate_object_manifest("01ab", m, &limits),
            Err(PortError::Network(_))
        ));
    }

    // Over real transport: zero staging files created
    let repo_id = "aa".repeat(32);
    let staging_dir = temp_dir("malformed-manifest");
    let bad_source = Arc::new(StaticManifestSource {
        manifest: bad_manifests[0].clone(),
    });
    let (server, _rx_s) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        bad_source,
    )
    .await
    .expect("server start");
    let (client, _rx_c) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("client start");
    connect_pair(&client, &server).await;

    let res = client
        .fetch_object_chunked(
            server.local_peer_id(),
            &repo_id,
            "01ab",
            TransportProfile::StandardP2p,
            &staging_dir,
        )
        .await;
    assert!(matches!(res, Err(PortError::Network(_))));
    assert!(!staging_dir.exists());

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test]
async fn max_size_ff_chunk_fits_default_object_frame_and_invalid_config_rejected() {
    let mut bad_cfg = P2pConfig::default();
    bad_cfg.limits.max_object_frame_bytes = bad_cfg.limits.max_chunk_bytes;
    assert!(matches!(bad_cfg.validate(), Err(PortError::InvalidInput(_))));

    let default_cfg = P2pConfig::default();
    assert!(default_cfg.validate().is_ok());

    let worst_chunk = ObjectResponse::Chunk(Some(ObjectChunk {
        object_id: "a".repeat(64),
        chunk_index: u32::MAX,
        total_chunks: u32::MAX,
        data: vec![0xFFu8; default_cfg.limits.max_chunk_bytes],
    }));
    let encoded =
        encode_framed(&worst_chunk, default_cfg.limits.max_object_frame_bytes).expect("encode ok");
    let decoded: ObjectResponse =
        decode_framed(&encoded, default_cfg.limits.max_object_frame_bytes).expect("decode ok");
    assert_eq!(decoded, worst_chunk);

    // End-to-end transfer of a worst-case 64 KiB 0xFF chunk with default limits
    let repo_id = "bb".repeat(32);
    let obj_id = "ff00c001";
    let staging_dir = temp_dir("max-ff-chunk");
    let payload = vec![0xFFu8; default_cfg.limits.max_chunk_bytes];
    let obj_source = Arc::new(InMemoryObjectSource::new());
    obj_source.insert_object(&repo_id, obj_id, payload.clone(), default_cfg.limits.max_chunk_bytes);

    let (server, _rx_s) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        default_cfg.clone(),
        Arc::new(InMemoryGovernanceSource::new()),
        obj_source,
    )
    .await
    .expect("server start");
    let (client, _rx_c) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        default_cfg,
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("client start");
    connect_pair(&client, &server).await;

    let path = client
        .fetch_object_chunked(
            server.local_peer_id(),
            &repo_id,
            obj_id,
            TransportProfile::StandardP2p,
            &staging_dir,
        )
        .await
        .expect("max ff chunk transfer ok");
    assert_eq!(std::fs::read(&path).expect("read"), payload);

    let _ = std::fs::remove_dir_all(&staging_dir);
    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test]
async fn dropped_broadcast_when_queue_full_is_not_deduplicated() {
    let signer = Ed25519KeySigner::from_seed_bytes([44u8; 32]);
    let (_repo_id, _doc, v1, v2, _ref_up) = make_signed_genesis_and_v2(&signer).await;

    let mut receiver_cfg = fast_config();
    receiver_cfg.inbound_channel_capacity = 1;

    let (receiver, mut rx) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        receiver_cfg,
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("receiver start");
    let (sender, _rx_s) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("sender start");
    connect_pair(&sender, &receiver).await;

    // Fill the capacity-1 queue with v1 and wait for receiver response deterministically
    sender
        .broadcast_policy(&v1, TransportProfile::StandardP2p)
        .await
        .expect("broadcast v1");
    sender
        .wait_for_broadcast_completions(1, Duration::from_secs(2))
        .await
        .expect("v1 broadcast handled");

    // Send v2 while queue is full -> must be dropped and NOT added to dedup
    sender
        .broadcast_policy(&v2, TransportProfile::StandardP2p)
        .await
        .expect("broadcast v2 while full");
    sender
        .wait_for_broadcast_completions(2, Duration::from_secs(2))
        .await
        .expect("v2 broadcast handled");

    // Drain v1
    let first = tokio::time::timeout(Duration::from_millis(500), rx.recv())
        .await
        .expect("recv v1 timeout")
        .expect("recv v1");
    assert_eq!(first, InboundGovernanceMessage::Policy(Box::new(v1)));

    // Retry v2 now that queue has space -> must be delivered (not deduplicated)
    sender
        .broadcast_policy(&v2, TransportProfile::StandardP2p)
        .await
        .expect("retry broadcast v2");
    let second = tokio::time::timeout(Duration::from_millis(500), rx.recv())
        .await
        .expect("recv v2 timeout")
        .expect("recv v2");
    assert_eq!(second, InboundGovernanceMessage::Policy(Box::new(v2)));

    receiver.shutdown().await;
    sender.shutdown().await;
}

#[tokio::test]
async fn inbound_task_limit_rejects_excess_concurrent_requests_per_peer() {
    let signer = Ed25519KeySigner::from_seed_bytes([55u8; 32]);
    let (repo_id, _doc, v1, _v2, _ref_up) = make_signed_genesis_and_v2(&signer).await;

    let mut server_cfg = fast_config();
    server_cfg.limits.max_inbound_tasks_per_peer = 1;
    server_cfg.limits.max_inbound_tasks_global = 2;

    let mut client_cfg = fast_config();
    client_cfg.retry.max_attempts = 1;

    let gov_s = Arc::new(InMemoryGovernanceSource::new());
    gov_s.insert_policy(v1.clone());
    gov_s.set_response_delay(Some(Duration::from_millis(200)));

    let (server, _rx_s) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        server_cfg,
        gov_s,
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("server start");
    let (client, _rx_c) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        client_cfg,
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("client start");
    connect_pair(&client, &server).await;

    let peer_s = server.local_peer_id().to_string();
    let (r1, r2) = tokio::join!(
        client.fetch_latest_policy(&peer_s, &repo_id, TransportProfile::StandardP2p),
        client.fetch_latest_policy(&peer_s, &repo_id, TransportProfile::StandardP2p),
    );

    let ok_count = [r1.is_ok(), r2.is_ok()].into_iter().filter(|b| *b).count();
    let err_count = [
        matches!(r1, Err(PortError::Network(_))),
        matches!(r2, Err(PortError::Network(_))),
    ]
    .into_iter()
    .filter(|b| *b)
    .count();
    assert_eq!(ok_count, 1, "expected exactly 1 ok: r1={r1:?}, r2={r2:?}");
    assert_eq!(err_count, 1, "expected exactly 1 concurrency rejection: r1={r1:?}, r2={r2:?}");

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test]
async fn concurrent_dials_correlate_independently() {
    let (node_a, _rx_a) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("node_a start");
    let (node_b, _rx_b) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("node_b start");

    let valid_addr = node_b.listen_addrs().await.expect("b addrs")[0].clone();
    // Bind and immediately release an ephemeral port so dialing it fails deterministically
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let closed_port = listener.local_addr().expect("local addr").port();
    drop(listener);
    let bad_addr = format!("/ip4/127.0.0.1/tcp/{closed_port}");

    let (res_bad, res_ok) = tokio::join!(node_a.dial_addr(&bad_addr), node_a.dial_addr(&valid_addr));
    assert!(
        matches!(res_bad, Err(PortError::PeerUnreachable(_) | PortError::Timeout)),
        "expected closed port dial failure, got {res_bad:?}"
    );
    assert_eq!(res_ok, Ok(()));

    node_a.shutdown().await;
    node_b.shutdown().await;
}

#[tokio::test]
async fn rejects_genesis_substitution_with_lowered_threshold_over_libp2p() {
    let owner1 = Ed25519KeySigner::from_seed_bytes([61u8; 32]);
    let owner2 = Ed25519KeySigner::from_seed_bytes([62u8; 32]);
    let pk1 = owner1.public_key().await.expect("pk1");
    let pk2 = owner2.public_key().await.expect("pk2");
    let council = vec![
        CouncilMember {
            public_key: pk1,
            role: Role::Owner,
        },
        CouncilMember {
            public_key: pk2,
            role: Role::Owner,
        },
    ];
    let mut branches = BTreeMap::new();
    branches.insert(
        "refs/heads/main".into(),
        QuorumRule {
            min_approvals: 2,
            allowed_roles: vec![Role::Owner],
        },
    );
    let policy_rule = QuorumRule {
        min_approvals: 2,
        allowed_roles: vec![Role::Owner],
    };
    let provisional = PolicyPayload {
        version: 1,
        repo_id: "00".repeat(32),
        prev_policy_hash: None,
        council: council.clone(),
        protected_branches: branches.clone(),
        policy_change_rule: policy_rule.clone(),
    };
    let identity_doc = RepoIdentityDoc {
        schema_version: 1,
        created_at_unix: 1_700_000_000,
        nonce_hex: "cc".repeat(16),
        initial_council: council.clone(),
        genesis_policy_hash: provisional.genesis_config_hash().expect("hash"),
        alias_hint: Some("quorum-test".into()),
    };
    let repo_id = identity_doc.compute_repo_id().expect("repo_id");

    // Remote peer serves a forged genesis with lowered threshold (1-of-2 instead of 2-of-2)
    let mut lowered_branches = branches;
    if let Some(rule) = lowered_branches.get_mut("refs/heads/main") {
        rule.min_approvals = 1;
    }
    let forged_payload = PolicyPayload {
        version: 1,
        repo_id: repo_id.clone(),
        prev_policy_hash: None,
        council,
        protected_branches: lowered_branches,
        policy_change_rule: QuorumRule {
            min_approvals: 1,
            allowed_roles: vec![Role::Owner],
        },
    };
    let forged_sig = owner1
        .sign_canonical(&forged_payload.canonical_bytes().expect("bytes"))
        .await
        .expect("sig");
    let forged_v1 = SignedPolicyDocument {
        payload: forged_payload,
        signatures: vec![forged_sig],
    };

    let store_dir = temp_dir("genesis-sub-store");
    let store = SharedFsStore(Arc::new(FsStore::open(&store_dir).expect("open store")));
    store
        .save_repo_identity(&repo_id, &identity_doc)
        .await
        .expect("save identity");

    let remote_gov = Arc::new(InMemoryGovernanceSource::new());
    remote_gov.insert_policy(forged_v1);
    let (remote, _rx_r) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        remote_gov,
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("remote start");
    let (local, _rx_l) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("local start");
    connect_pair(&local, &remote).await;
    remote
        .announce_provider(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("announce");

    let sync = SyncService::new(store.clone(), store.clone(), local.clone(), local.clone());
    assert!(
        sync.sync_repo(&repo_id, TransportProfile::StandardP2p)
            .await
            .is_err()
    );
    // Nothing written to local policy store
    assert!(store.list_policies(&repo_id).await.expect("list").is_empty());
    assert_eq!(store.get_latest_policy(&repo_id).await.expect("latest"), None);

    let _ = std::fs::remove_dir_all(&store_dir);
    remote.shutdown().await;
    local.shutdown().await;
}

#[tokio::test]
async fn spoofed_provider_entry_is_rejected_while_honest_provider_is_discovered() {
    let repo_id = "42".repeat(32);
    let (relay, _rx_r) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("relay start");
    let (attacker, _rx_a) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("attacker start");
    let (honest, _rx_h) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("honest start");

    connect_pair(&attacker, &relay).await;
    connect_pair(&honest, &relay).await;

    // Attacker publishes provider index under its own PeerId, but writes a spoofed/forged entry
    // signed by a different keypair claiming attacker's PeerId.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let other_kp = libp2p::identity::Keypair::generate_ed25519();
    let mut forged = DhtProviderEntry::sign(
        &other_kp,
        &repo_id,
        vec!["/ip4/127.0.0.1/tcp/4999".into()],
        now,
        600,
        &P2pLimits::default(),
    )
    .expect("sign forged");
    forged.peer_id = attacker.local_peer_id().to_string();
    let forged_raw = encode_provider_entry(&forged, &P2pLimits::default()).expect("encode forged");

    attacker
        .start_providing_raw(&repo_id)
        .await
        .expect("attacker start_providing");
    attacker
        .put_raw_provider_entry(&repo_id, attacker.local_peer_id(), forged_raw)
        .await
        .expect("attacker put forged");

    // Honest provider announces normally.
    honest
        .announce_provider(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("honest announce");

    let discovered = relay
        .find_providers(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("relay find_providers");
    assert_eq!(discovered.providers.len(), 1);
    assert_eq!(discovered.providers[0].peer_id, honest.local_peer_id());

    relay.shutdown().await;
    attacker.shutdown().await;
    honest.shutdown().await;
}

#[tokio::test]
async fn concurrent_provider_announcements_do_not_overwrite_each_other() {
    let repo_id = "55".repeat(32);
    let (relay, _rx_r) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("relay start");
    let (provider_a, _rx_a) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("provider_a start");
    let (provider_b, _rx_b) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("provider_b start");

    connect_pair(&provider_a, &relay).await;
    connect_pair(&provider_b, &relay).await;

    let (res_a, res_b) = tokio::join!(
        provider_a.announce_provider(&repo_id, TransportProfile::StandardP2p),
        provider_b.announce_provider(&repo_id, TransportProfile::StandardP2p),
    );
    assert_eq!(res_a, Ok(()));
    assert_eq!(res_b, Ok(()));

    let found = relay
        .find_providers(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("find both providers");
    let peer_ids: Vec<&str> = found.providers.iter().map(|p| p.peer_id.as_str()).collect();
    assert!(peer_ids.contains(&provider_a.local_peer_id()));
    assert!(peer_ids.contains(&provider_b.local_peer_id()));
    assert_eq!(peer_ids.len(), 2);

    relay.shutdown().await;
    provider_a.shutdown().await;
    provider_b.shutdown().await;
}

#[tokio::test]
async fn discovered_unknown_provider_registers_addresses_and_is_reachable() {
    let signer = Ed25519KeySigner::from_seed_bytes([71u8; 32]);
    let (repo_id, identity_doc, v1, v2, ref_update) = make_signed_genesis_and_v2(&signer).await;

    let store_dir = temp_dir("discovered-reachable");
    let store = SharedFsStore(Arc::new(FsStore::open(&store_dir).expect("open store")));
    store
        .init_repo_atomic(&repo_id, &identity_doc, &v1)
        .await
        .expect("init repo");

    // Topology: client <-> relay <-> provider (client and provider are NOT connected).
    let (relay, _rx_r) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("relay start");
    let provider_gov = Arc::new(InMemoryGovernanceSource::new());
    provider_gov.insert_policy(v1.clone());
    provider_gov.insert_policy(v2.clone());
    provider_gov.insert_ref_update(ref_update);
    let (provider, _rx_p) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        provider_gov,
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("provider start");
    let (client, _rx_c) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("client start");

    connect_pair(&provider, &relay).await;

    // Provider announces via DHT while client is not even connected to relay yet.
    provider
        .announce_provider(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("provider announce");

    // Now connect client to relay only; client never calls connect_pair or add_peer_address for provider.
    connect_pair(&client, &relay).await;

    assert!(
        !client
            .connected_peers()
            .await
            .expect("client peers")
            .iter()
            .any(|p| p == provider.local_peer_id())
    );

    let sync = SyncService::new(store.clone(), store.clone(), client.clone(), client.clone());
    let report = sync
        .sync_repo(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("sync via discovered unknown provider");
    assert_eq!(report.synced_policy_version, 2);
    assert_eq!(report.policies_saved, 1);
    assert_eq!(report.refs_updated, 1);

    let _ = std::fs::remove_dir_all(&store_dir);
    relay.shutdown().await;
    provider.shutdown().await;
    client.shutdown().await;
}

#[tokio::test]
async fn periodic_reannounce_renews_provider_record_before_ttl() {
    let repo_id = "66".repeat(32);
    let mut cfg = fast_config();
    cfg.dht_record_ttl_secs = 2;
    cfg.timeouts.dht_reannounce_interval = Duration::from_millis(100);

    let (provider, _rx_p) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        cfg,
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("provider start");
    let (observer, _rx_o) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("observer start");
    connect_pair(&provider, &observer).await;

    provider
        .announce_provider(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("initial announce");

    let count = provider
        .wait_for_reannounce(1, Duration::from_secs(2))
        .await
        .expect("reannounce occurred");
    assert!(count >= 1);
    assert!(provider.reannounce_count() >= 1);

    let found = observer
        .find_providers(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("observer find after reannounce");
    assert!(
        found
            .providers
            .iter()
            .any(|p| p.peer_id == provider.local_peer_id())
    );

    provider.shutdown().await;
    observer.shutdown().await;
}

#[tokio::test]
async fn connection_limit_and_dht_query_limit_are_enforced_and_expired_queries_cancelled() {
    // 1. Connection limit: max_established_connections = 1 rejects a second concurrent peer.
    let mut limited_cfg = fast_config();
    limited_cfg.limits.max_established_connections = 1;
    limited_cfg.limits.max_established_per_peer = 1;

    let (server, _rx_s) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        limited_cfg,
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("server start");
    let (peer1, _rx_1) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("peer1 start");
    let (peer2, _rx_2) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("peer2 start");

    connect_pair(&peer1, &server).await;
    let server_addr = server.listen_addrs().await.expect("server addrs")[0].clone();
    // libp2p-connection-limits checks max_established during handle_established_inbound_connection,
    // so peer2 may briefly see ConnectionEstablished before server denies and closes it.
    let _ = peer2.dial_addr(&server_addr).await;
    peer2
        .wait_for_peer_disconnected(server.local_peer_id(), Duration::from_secs(2))
        .await
        .expect("peer2 disconnected by server connection limit");
    let server_peers = server.connected_peers().await.expect("server peers");
    assert_eq!(server_peers, vec![peer1.local_peer_id().to_string()]);
    assert!(
        !peer2
            .connected_peers()
            .await
            .expect("peer2 peers")
            .iter()
            .any(|p| p == server.local_peer_id())
    );

    // 2. DHT query timeout cancellation drops active query count back to 0.
    let mut dht_cfg = fast_config();
    dht_cfg.limits.max_concurrent_dht_queries = 1;
    dht_cfg.limits.max_provider_verification_concurrency = 1;
    dht_cfg.timeouts.dht_query_timeout = Duration::from_millis(120);
    dht_cfg.timeouts.dht_reannounce_interval = Duration::from_secs(60);

    let (isolated, _rx_i) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        dht_cfg,
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("isolated start");
    let repo_id = "77".repeat(32);
    // Querying an isolated node finishes cleanly with empty result and leaves 0 active queries.
    let res = isolated
        .find_providers(&repo_id, TransportProfile::StandardP2p)
        .await;
    assert!(matches!(res, Ok(ref out) if out.providers.is_empty() && !out.budget_exhausted));
    assert_eq!(
        isolated
            .active_dht_query_count()
            .await
            .expect("active count"),
        0
    );

    // Invalid config with max_concurrent_dht_queries == 0 is rejected.
    let mut invalid_cfg = fast_config();
    invalid_cfg.limits.max_concurrent_dht_queries = 0;
    assert!(matches!(
        invalid_cfg.validate(),
        Err(PortError::InvalidInput(_))
    ));

    // Invalid config with reannounce interval >= TTL is rejected.
    let mut invalid_reannounce = fast_config();
    invalid_reannounce.dht_record_ttl_secs = 10;
    invalid_reannounce.timeouts.dht_reannounce_interval = Duration::from_secs(10);
    assert!(matches!(
        invalid_reannounce.validate(),
        Err(PortError::InvalidInput(_))
    ));

    server.shutdown().await;
    peer1.shutdown().await;
    peer2.shutdown().await;
    isolated.shutdown().await;
}

#[tokio::test]
async fn invalid_provider_candidates_do_not_exhaust_valid_provider_quota() {
    let repo_id = "88".repeat(32);

    // Observer accepts only 1 valid provider record, but inspects up to 8 raw candidates.
    let mut observer_cfg = fast_config();
    observer_cfg.limits.max_provider_records = 1;
    observer_cfg.limits.max_provider_candidates_to_inspect = 8;

    let (observer, _rx_o) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        observer_cfg,
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("observer start");
    let (attacker1, _rx_a1) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("attacker1 start");
    let (attacker2, _rx_a2) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("attacker2 start");
    let (honest, _rx_h) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("honest start");

    connect_pair(&attacker1, &observer).await;
    connect_pair(&attacker2, &observer).await;
    connect_pair(&honest, &observer).await;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_secs();

    // Two invalid/forged providers (> max_provider_records = 1) must not starve honest provider.
    for attacker in [&attacker1, &attacker2] {
        let other_kp = libp2p::identity::Keypair::generate_ed25519();
        let mut forged = DhtProviderEntry::sign(
            &other_kp,
            &repo_id,
            vec!["/ip4/127.0.0.1/tcp/4999".into()],
            now,
            600,
            &P2pLimits::default(),
        )
        .expect("sign forged");
        forged.peer_id = attacker.local_peer_id().to_string();
        let raw = encode_provider_entry(&forged, &P2pLimits::default()).expect("encode forged");
        attacker
            .start_providing_raw(&repo_id)
            .await
            .expect("attacker start_providing");
        attacker
            .put_raw_provider_entry(&repo_id, attacker.local_peer_id(), raw)
            .await
            .expect("attacker put forged");
    }

    honest
        .announce_provider(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("honest announce");

    let found = observer
        .find_providers(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("find providers");
    assert_eq!(found.providers.len(), 1);
    assert_eq!(found.providers[0].peer_id, honest.local_peer_id());

    // Config validation rejects max_provider_candidates_to_inspect < max_provider_records
    let mut bad_cfg = fast_config();
    bad_cfg.limits.max_provider_records = 4;
    bad_cfg.limits.max_provider_candidates_to_inspect = 3;
    assert!(matches!(bad_cfg.validate(), Err(PortError::InvalidInput(_))));

    observer.shutdown().await;
    attacker1.shutdown().await;
    attacker2.shutdown().await;
    honest.shutdown().await;
}

#[tokio::test]
async fn sync_repo_skips_unreachable_and_malicious_providers_to_sync_from_healthy_peer() {
    let signer = Ed25519KeySigner::from_seed_bytes([83u8; 32]);
    let (repo_id, identity_doc, v1, v2, ref_update) = make_signed_genesis_and_v2(&signer).await;

    let store_dir = temp_dir("failover-store");
    let store = SharedFsStore(Arc::new(FsStore::open(&store_dir).expect("open store")));
    store
        .init_repo_atomic(&repo_id, &identity_doc, &v1)
        .await
        .expect("init repo");

    let (client, _rx_c) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("client start");

    // 1. Down peer (announces then shuts down)
    let (down_peer, _rx_d) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("down start");
    connect_pair(&down_peer, &client).await;
    down_peer
        .announce_provider(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("down announce");
    down_peer.shutdown().await;

    // 2. Malicious peer serving forged v2
    let mut forged_v2 = v2.clone();
    forged_v2.payload.prev_policy_hash = Some("ff".repeat(32));
    let bad_gov = Arc::new(InMemoryGovernanceSource::new());
    bad_gov.insert_policy(v1.clone());
    bad_gov.insert_policy(forged_v2);
    let (malicious_peer, _rx_m) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        bad_gov,
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("malicious start");
    connect_pair(&malicious_peer, &client).await;
    malicious_peer
        .announce_provider(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("malicious announce");

    // 3. Healthy peer serving valid v1, v2 and ref_update
    let good_gov = Arc::new(InMemoryGovernanceSource::new());
    good_gov.insert_policy(v1);
    good_gov.insert_policy(v2);
    good_gov.insert_ref_update(ref_update);
    let (healthy_peer, _rx_h) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        good_gov,
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("healthy start");
    connect_pair(&healthy_peer, &client).await;
    healthy_peer
        .announce_provider(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("healthy announce");

    let sync = SyncService::new(store.clone(), store.clone(), client.clone(), client.clone());
    let report = sync
        .sync_repo(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("sync should fail over to healthy peer");
    assert_eq!(report.synced_policy_version, 2);
    assert_eq!(report.policies_saved, 1);
    assert_eq!(report.refs_updated, 1);

    let _ = std::fs::remove_dir_all(&store_dir);
    client.shutdown().await;
    malicious_peer.shutdown().await;
    healthy_peer.shutdown().await;
}

#[tokio::test]
async fn discovery_distinguishes_budget_exhaustion_from_empty_dht() {
    let signer = Ed25519KeySigner::from_seed_bytes([91u8; 32]);
    let (_base_repo_id, identity_doc, v1, _v2, _ref_up) = make_signed_genesis_and_v2(&signer).await;
    let saturated_repo = _base_repo_id;
    let missing_repo = "aa".repeat(32);

    let store_dir = temp_dir("discovery-budget-exhausted");
    let store = SharedFsStore(Arc::new(FsStore::open(&store_dir).expect("open store")));
    store
        .init_repo_atomic(&saturated_repo, &identity_doc, &v1)
        .await
        .expect("init repo");

    let clock = Arc::new(ManualClock::new(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_secs(),
    ));

    // Observer can inspect only 1 candidate total with concurrency 1.
    let mut observer_cfg = fast_config();
    observer_cfg.limits.max_provider_records = 1;
    observer_cfg.limits.max_provider_candidates_to_inspect = 1;
    observer_cfg.limits.max_provider_verification_concurrency = 1;

    let (observer, _rx_o) = Libp2pNode::start_with_clock(
        "/ip4/127.0.0.1/tcp/0",
        observer_cfg.clone(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
        clock.clone(),
    )
    .await
    .expect("observer start");
    let (attacker1, _rx_a1) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("attacker1 start");
    let (attacker2, _rx_a2) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("attacker2 start");

    connect_pair(&attacker1, &observer).await;
    connect_pair(&attacker2, &observer).await;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_secs();
    for attacker in [&attacker1, &attacker2] {
        let other_kp = libp2p::identity::Keypair::generate_ed25519();
        let mut forged = DhtProviderEntry::sign(
            &other_kp,
            &saturated_repo,
            vec!["/ip4/127.0.0.1/tcp/4999".into()],
            now,
            600,
            &P2pLimits::default(),
        )
        .expect("sign forged");
        forged.peer_id = attacker.local_peer_id().to_string();
        let raw = encode_provider_entry(&forged, &P2pLimits::default()).expect("encode forged");
        attacker
            .start_providing_raw(&saturated_repo)
            .await
            .expect("attacker start_providing");
        attacker
            .put_raw_provider_entry(&saturated_repo, attacker.local_peer_id(), raw)
            .await
            .expect("attacker put forged");
    }

    // 1. Saturated repo: budget exhausted with 0 valid providers (not treated as empty DHT).
    let outcome = observer
        .find_providers(&saturated_repo, TransportProfile::StandardP2p)
        .await
        .expect("find saturated");
    assert!(outcome.providers.is_empty());
    assert!(outcome.budget_exhausted);
    assert_eq!(outcome.candidates_inspected, 1);

    // Advance clock past the first strike cooldown so sync_repo also hits the same 1-candidate cap.
    clock.advance(observer_cfg.timeouts.invalid_sig_cooldown_base.as_secs());

    let sync = SyncService::new(
        store.clone(),
        store.clone(),
        observer.clone(),
        observer.clone(),
    );
    assert!(matches!(
        sync.sync_repo(&saturated_repo, TransportProfile::StandardP2p)
            .await,
        Err(application::ApplicationError::DiscoveryBudgetExhausted { .. })
    ));
    assert_eq!(
        store.get_latest_policy(&saturated_repo).await.expect("latest"),
        Some(v1)
    );

    // 2. Truly absent repo: empty list with budget_exhausted == false.
    let missing_outcome = observer
        .find_providers(&missing_repo, TransportProfile::StandardP2p)
        .await
        .expect("find missing");
    assert!(missing_outcome.providers.is_empty());
    assert!(!missing_outcome.budget_exhausted);
    assert_eq!(missing_outcome.candidates_inspected, 0);

    let _ = std::fs::remove_dir_all(&store_dir);
    observer.shutdown().await;
    attacker1.shutdown().await;
    attacker2.shutdown().await;
}

#[tokio::test]
async fn progressive_discovery_preserves_budget_exhausted_with_partial_providers() {
    let repo_id = "91".repeat(32);

    // Observer allows up to 2 valid records and inspects at most 2 candidates, concurrency 1.
    let mut observer_cfg = fast_config();
    observer_cfg.limits.max_provider_records = 2;
    observer_cfg.limits.max_provider_candidates_to_inspect = 2;
    observer_cfg.limits.max_provider_verification_concurrency = 1;

    let (observer, _rx_o) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        observer_cfg,
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("observer start");
    let (honest, _rx_h) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("honest start");
    let (attacker1, _rx_a1) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("attacker1 start");
    let (attacker2, _rx_a2) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("attacker2 start");

    connect_pair(&honest, &observer).await;
    connect_pair(&attacker1, &observer).await;
    connect_pair(&attacker2, &observer).await;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_secs();
    for attacker in [&attacker1, &attacker2] {
        let other_kp = libp2p::identity::Keypair::generate_ed25519();
        let mut forged = DhtProviderEntry::sign(
            &other_kp,
            &repo_id,
            vec!["/ip4/127.0.0.1/tcp/4999".into()],
            now,
            600,
            &P2pLimits::default(),
        )
        .expect("sign forged");
        forged.peer_id = attacker.local_peer_id().to_string();
        let raw = encode_provider_entry(&forged, &P2pLimits::default()).expect("encode forged");
        attacker
            .start_providing_raw(&repo_id)
            .await
            .expect("attacker start_providing");
        attacker
            .put_raw_provider_entry(&repo_id, attacker.local_peer_id(), raw)
            .await
            .expect("attacker put forged");
    }

    // Disconnect attackers so the connected honest peer is prioritized in the progressive queue.
    observer
        .disconnect_peer(attacker1.local_peer_id())
        .await
        .expect("disconnect a1");
    observer
        .disconnect_peer(attacker2.local_peer_id())
        .await
        .expect("disconnect a2");
    honest
        .announce_provider(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("honest announce");

    let outcome = observer
        .find_providers(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("partial find_providers");
    assert_eq!(outcome.providers.len(), 1);
    assert_eq!(outcome.providers[0].peer_id, honest.local_peer_id());
    assert!(outcome.budget_exhausted);
    assert_eq!(outcome.candidates_inspected, 2);

    observer.shutdown().await;
    honest.shutdown().await;
    attacker1.shutdown().await;
    attacker2.shutdown().await;
}

struct ManualClock(std::sync::atomic::AtomicU64);

impl ManualClock {
    fn new(secs: u64) -> Self {
        Self(std::sync::atomic::AtomicU64::new(secs))
    }

    fn advance(&self, secs: u64) {
        self.0.fetch_add(secs, std::sync::atomic::Ordering::Release);
    }
}

impl adapter_p2p::P2pClock for ManualClock {
    fn now_unix_secs(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }
}

#[tokio::test]
async fn consumer_reaches_max_provider_records_while_producer_paused_cancels_cleanly() {
    let repo_id = "92".repeat(32);

    let mut observer_cfg = fast_config();
    observer_cfg.limits.max_provider_records = 1;
    observer_cfg.limits.max_provider_candidates_to_inspect = 4;

    let (observer, _rx_o) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        observer_cfg,
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("observer start");
    let (p1, _rx_1) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("p1 start");
    let (p2, _rx_2) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("p2 start");

    for p in [&p1, &p2] {
        connect_pair(p, &observer).await;
        p.announce_provider(&repo_id, TransportProfile::StandardP2p)
            .await
            .expect("provider announce");
    }

    let gate = Arc::new(adapter_p2p::ProviderEmitGate::new(1));
    observer
        .set_provider_emit_gate(Some(gate.clone()))
        .await
        .expect("set gate");

    let observer_resume = observer.clone();
    let gate_wait = gate.clone();
    let resumer = tokio::spawn(async move {
        gate_wait
            .wait_paused(Duration::from_secs(2))
            .await
            .expect("producer paused before 2nd candidate");
        // Confirm consumer reached max_provider_records and sent CancelDhtGetProviders
        // BEFORE resuming the paused producer.
        gate_wait
            .wait_cancelled(Duration::from_secs(2))
            .await
            .expect("consumer cancelled QueryId before resume");
        observer_resume
            .resume_provider_emit_gate()
            .await
            .expect("resume gate");
    });

    let outcome = observer
        .find_providers(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("find_providers with paused producer");
    resumer.await.expect("resumer join");

    assert_eq!(outcome.providers.len(), 1);
    assert!(outcome.budget_exhausted);
    assert_eq!(
        observer
            .active_dht_query_count()
            .await
            .expect("active queries"),
        0
    );

    observer.set_provider_emit_gate(None).await.expect("clear gate");
    observer.shutdown().await;
    p1.shutdown().await;
    p2.shutdown().await;
}

#[tokio::test]
async fn candidate_channel_backpressure_preserves_control_signal_and_budget_exhausted_with_partial_providers()
{
    let repo_id = "93".repeat(32);

    // Candidate data channel capacity = 1 while 3 providers are known by observer.
    let mut observer_cfg = fast_config();
    observer_cfg.limits.dht_provider_candidate_channel_capacity = 1;
    observer_cfg.limits.max_provider_records = 4;
    observer_cfg.limits.max_provider_candidates_to_inspect = 4;

    let (observer, _rx_o) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        observer_cfg,
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("observer start");
    let (p1, _rx_1) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("p1 start");
    let (p2, _rx_2) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("p2 start");
    let (p3, _rx_3) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("p3 start");

    for p in [&p1, &p2, &p3] {
        connect_pair(p, &observer).await;
        p.announce_provider(&repo_id, TransportProfile::StandardP2p)
            .await
            .expect("provider announce");
    }

    let outcome = observer
        .find_providers(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("find_providers under backpressure");
    assert!(
        !outcome.providers.is_empty(),
        "expected at least one verified provider under channel backpressure"
    );
    assert!(
        outcome.providers.len() < 3,
        "expected candidate channel backpressure to drop excess candidates, got {}",
        outcome.providers.len()
    );
    assert!(
        outcome.budget_exhausted,
        "budget_exhausted must remain true when candidate channel drops entries"
    );

    observer.shutdown().await;
    p1.shutdown().await;
    p2.shutdown().await;
    p3.shutdown().await;
}

#[tokio::test]
async fn candidate_channel_full_with_no_valid_results_reports_budget_exhausted() {
    let repo_id = "95".repeat(32);

    let mut observer_cfg = fast_config();
    observer_cfg.limits.dht_provider_candidate_channel_capacity = 1;
    observer_cfg.limits.max_provider_records = 4;
    observer_cfg.limits.max_provider_candidates_to_inspect = 4;

    let (observer, _rx_o) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        observer_cfg,
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("observer start");
    let (a1, _rx_1) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("a1 start");
    let (a2, _rx_2) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("a2 start");
    let (a3, _rx_3) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("a3 start");

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_secs();
    for attacker in [&a1, &a2, &a3] {
        connect_pair(attacker, &observer).await;
        let other_kp = libp2p::identity::Keypair::generate_ed25519();
        let mut forged = DhtProviderEntry::sign(
            &other_kp,
            &repo_id,
            vec!["/ip4/127.0.0.1/tcp/4999".into()],
            now,
            600,
            &P2pLimits::default(),
        )
        .expect("sign forged");
        forged.peer_id = attacker.local_peer_id().to_string();
        let raw = encode_provider_entry(&forged, &P2pLimits::default()).expect("encode forged");
        attacker
            .start_providing_raw(&repo_id)
            .await
            .expect("attacker index");
        attacker
            .put_raw_provider_entry(&repo_id, attacker.local_peer_id(), raw)
            .await
            .expect("attacker put forged");
    }

    let outcome = observer
        .find_providers(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("find with full channel and invalid entries");
    assert!(outcome.providers.is_empty());
    assert!(
        outcome.budget_exhausted,
        "full channel with 0 valid results must not look like conclusive absence"
    );

    observer.shutdown().await;
    a1.shutdown().await;
    a2.shutdown().await;
    a3.shutdown().await;
}

#[tokio::test]
async fn normal_discovery_completion_drains_all_candidates_with_budget_exhausted_false() {
    let repo_id = "96".repeat(32);

    let mut observer_cfg = fast_config();
    observer_cfg.limits.max_provider_records = 4;
    observer_cfg.limits.max_provider_candidates_to_inspect = 4;
    observer_cfg.limits.dht_provider_candidate_channel_capacity = 8;

    let (observer, _rx_o) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        observer_cfg,
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("observer start");
    let (p1, _rx_1) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("p1 start");
    let (p2, _rx_2) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("p2 start");

    for p in [&p1, &p2] {
        connect_pair(p, &observer).await;
        p.announce_provider(&repo_id, TransportProfile::StandardP2p)
            .await
            .expect("announce");
    }

    let outcome = observer
        .find_providers(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("normal discovery");
    assert_eq!(outcome.providers.len(), 2);
    assert!(!outcome.budget_exhausted);
    assert_eq!(outcome.candidates_inspected, 2);

    observer.shutdown().await;
    p1.shutdown().await;
    p2.shutdown().await;
}

#[tokio::test]
async fn concurrent_discoveries_cancelling_one_does_not_interrupt_the_other() {
    let repo_a = "97".repeat(32);
    let repo_b = "98".repeat(32);

    let mut observer_cfg = fast_config();
    observer_cfg.limits.max_provider_records = 2;
    observer_cfg.limits.max_provider_candidates_to_inspect = 4;

    let (observer, _rx_o) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        observer_cfg,
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("observer start");
    let (p1, _rx_1) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("p1 start");
    let (p2, _rx_2) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("p2 start");
    let (p3, _rx_3) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("p3 start");

    for p in [&p1, &p2, &p3] {
        connect_pair(p, &observer).await;
        p.announce_provider(&repo_a, TransportProfile::StandardP2p)
            .await
            .expect("announce repo_a");
    }
    p1.announce_provider(&repo_b, TransportProfile::StandardP2p)
        .await
        .expect("announce repo_b");

    let (out_a, out_b) = tokio::join!(
        observer.find_providers(&repo_a, TransportProfile::StandardP2p),
        observer.find_providers(&repo_b, TransportProfile::StandardP2p),
    );
    let out_a = out_a.expect("repo_a discovery");
    let out_b = out_b.expect("repo_b discovery");

    assert_eq!(out_a.providers.len(), 2);
    assert!(out_a.budget_exhausted);
    assert_eq!(out_b.providers.len(), 1);
    assert_eq!(out_b.providers[0].peer_id, p1.local_peer_id());
    assert!(!out_b.budget_exhausted);
    assert_eq!(
        observer
            .active_dht_query_count()
            .await
            .expect("active queries"),
        0
    );

    observer.shutdown().await;
    p1.shutdown().await;
    p2.shutdown().await;
    p3.shutdown().await;
}

#[tokio::test]
async fn dht_invalid_records_never_cooldown_victim_or_honest_relay_and_valid_copy_succeeds() {
    let repo_id = "99".repeat(32);
    let t0 = 1_700_000_000u64;
    let clock = Arc::new(ManualClock::new(t0));

    let (observer, _rx_o) = Libp2pNode::start_with_clock(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
        clock.clone(),
    )
    .await
    .expect("observer start");
    let (victim, _rx_v) = Libp2pNode::start_with_clock(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
        clock.clone(),
    )
    .await
    .expect("victim start");
    let (attacker, _rx_a) = Libp2pNode::start_with_clock(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
        clock.clone(),
    )
    .await
    .expect("attacker start");

    connect_pair(&victim, &observer).await;
    connect_pair(&attacker, &observer).await;

    // 1. Third party publishes invalid record under victim's key -> victim does not enter cooldown.
    victim
        .start_providing_raw(&repo_id)
        .await
        .expect("victim index");
    let other_kp = libp2p::identity::Keypair::generate_ed25519();
    let mut framed = DhtProviderEntry::sign(
        &other_kp,
        &repo_id,
        vec!["/ip4/127.0.0.1/tcp/4999".into()],
        t0,
        600,
        &P2pLimits::default(),
    )
    .expect("sign framed");
    framed.peer_id = victim.local_peer_id().to_string();
    let framed_raw = encode_provider_entry(&framed, &P2pLimits::default()).expect("encode framed");
    attacker
        .put_raw_provider_entry(&repo_id, victim.local_peer_id(), framed_raw.clone())
        .await
        .expect("attacker put framed entry");

    let out1 = observer
        .find_providers(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("find after framing");
    assert!(out1.providers.is_empty());
    assert!(!observer.is_peer_in_cooldown(victim.local_peer_id()));

    // 2. Honest peer serves a stored invalid copy directly -> honest peer still does not enter cooldown.
    victim
        .put_raw_provider_entry(&repo_id, victim.local_peer_id(), framed_raw)
        .await
        .expect("victim stores invalid copy");
    let out2 = observer
        .find_providers(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("find with honest peer serving invalid copy");
    assert!(out2.providers.is_empty());
    assert!(!observer.is_peer_in_cooldown(victim.local_peer_id()));

    // 3. After valid copy is published, discovery finds victim immediately within budget.
    victim
        .announce_provider(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("victim valid announce");
    let out3 = observer
        .find_providers(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("find victim valid copy");
    assert!(
        out3.providers
            .iter()
            .any(|p| p.peer_id == victim.local_peer_id())
    );
    assert!(!observer.is_peer_in_cooldown(victim.local_peer_id()));

    observer.shutdown().await;
    victim.shutdown().await;
    attacker.shutdown().await;
}

#[tokio::test]
async fn invalid_dht_copy_followed_by_valid_copy_in_same_query_succeeds_without_cooldown() {
    let repo_id = "9a".repeat(32);

    let (observer, _rx_o) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("observer start");
    let (helper, _rx_h) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("helper start");
    let (relay, _rx_r) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("relay start");
    let (good_provider, _rx_g) = Libp2pNode::start(
        "/ip4/127.0.0.1/tcp/0",
        fast_config(),
        Arc::new(InMemoryGovernanceSource::new()),
        Arc::new(InMemoryObjectSource::new()),
    )
    .await
    .expect("good_provider start");

    // 1. Good provider announces validly to relay (both hold the valid signed entry).
    connect_pair(&good_provider, &relay).await;
    good_provider
        .announce_provider(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("good_provider valid announce");

    // 2. Observer stores an invalid copy locally under good_provider's key BEFORE connecting
    //    to good_provider (so Kademlia yields the corrupt local copy first in the SAME QueryId).
    connect_pair(&observer, &helper).await;
    observer
        .put_raw_provider_entry(
            &repo_id,
            good_provider.local_peer_id(),
            b"{corrupt-local-copy".to_vec(),
        )
        .await
        .expect("observer put corrupt local copy");

    // 3. Now connect observer <-> good_provider and register only the provider index on observer
    //    (does not overwrite observer's corrupt local entry).
    connect_pair(&observer, &good_provider).await;
    good_provider
        .start_providing_raw(&repo_id)
        .await
        .expect("good_provider index");

    let before = observer.dht_invalid_before_valid_count();
    let outcome = observer
        .find_providers(&repo_id, TransportProfile::StandardP2p)
        .await
        .expect("find_providers with invalid then valid copy");
    let after = observer.dht_invalid_before_valid_count();

    assert!(
        outcome
            .providers
            .iter()
            .any(|p| p.peer_id == good_provider.local_peer_id()),
        "expected valid copy in same QueryId to be accepted"
    );
    assert!(
        after > before,
        "expected invalid copy followed by valid copy inside the same QueryId (before={before}, after={after})"
    );
    assert!(!observer.is_peer_in_cooldown(good_provider.local_peer_id()));
    assert!(!observer.is_peer_in_cooldown(observer.local_peer_id()));

    observer.shutdown().await;
    helper.shutdown().await;
    relay.shutdown().await;
    good_provider.shutdown().await;
}
