use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};

use application::{
    ApplicationError, ApproveProposalRequest, InitRepoRequest, PolicyService, ProposalService,
    SubmitProposalRequest, SyncService,
};
use domain::errors::DomainError;
use domain::identity::{CouncilMember, ObjectId, PublicKeyHex, RefName, Role, SignatureProof};
use domain::policy::{GenesisPolicyConfig, PolicyPayload, QuorumRule, SignedPolicyDocument};
use domain::refs_and_proposals::{Proposal, ProposalVote, SignedRefUpdate};
use domain::repo_identity::RepoIdentityDoc;
use ports::{
    KeySigner, P2pTransport, PeerDiscovery, PolicyStore, PortError, ProviderRecord, RepoStore,
    TransportProfile,
};

fn block_on<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut fut = pin!(future);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("in-memory fake futures must complete immediately"),
    }
}

#[derive(Default)]
struct StoreState {
    identities: HashMap<String, RepoIdentityDoc>,
    policies: BTreeMap<(String, u64), SignedPolicyDocument>,
    refs: HashMap<(String, String), ObjectId>,
    proposals: HashMap<(String, String), Proposal>,
    votes: HashMap<(String, String), Vec<ProposalVote>>,
    fail_save_proposal: Option<PortError>,
    fail_save_vote: Option<PortError>,
    fail_save_ref_update: Option<PortError>,
    fail_sync_batch: Option<PortError>,
    inject_policy_before_vote: Option<SignedPolicyDocument>,
    inject_policy_before_sync: Option<SignedPolicyDocument>,
}

#[derive(Clone, Default)]
struct FakeStore {
    state: Arc<Mutex<StoreState>>,
}

impl FakeStore {
    fn set_fail_save_proposal(&self, err: Option<PortError>) {
        self.state.lock().expect("lock").fail_save_proposal = err;
    }

    fn set_fail_save_vote(&self, err: Option<PortError>) {
        self.state.lock().expect("lock").fail_save_vote = err;
    }

    fn set_fail_save_ref_update(&self, err: Option<PortError>) {
        self.state.lock().expect("lock").fail_save_ref_update = err;
    }

    fn set_fail_sync_batch(&self, err: Option<PortError>) {
        self.state.lock().expect("lock").fail_sync_batch = err;
    }

    fn set_inject_policy_before_vote(&self, policy: Option<SignedPolicyDocument>) {
        self.state.lock().expect("lock").inject_policy_before_vote = policy;
    }

    fn set_inject_policy_before_sync(&self, policy: Option<SignedPolicyDocument>) {
        self.state.lock().expect("lock").inject_policy_before_sync = policy;
    }

    fn insert_raw_policy(&self, policy: SignedPolicyDocument) {
        self.state.lock().expect("lock").policies.insert(
            (policy.payload.repo_id.clone(), policy.payload.version),
            policy,
        );
    }

    fn stored_policy(&self, repo_id: &str, version: u64) -> Option<SignedPolicyDocument> {
        self.state
            .lock()
            .expect("lock")
            .policies
            .get(&(repo_id.to_string(), version))
            .cloned()
    }

    fn policy_count(&self, repo_id: &str) -> usize {
        self.state
            .lock()
            .expect("lock")
            .policies
            .keys()
            .filter(|(id, _)| id == repo_id)
            .count()
    }

    fn vote_count(&self, repo_id: &str, proposal_id: &str) -> usize {
        self.state
            .lock()
            .expect("lock")
            .votes
            .get(&(repo_id.to_string(), proposal_id.to_string()))
            .map_or(0, Vec::len)
    }

    fn ref_tip(&self, repo_id: &str, ref_name: &str) -> Option<ObjectId> {
        self.state
            .lock()
            .expect("lock")
            .refs
            .get(&(repo_id.to_string(), ref_name.to_string()))
            .cloned()
    }
}

#[async_trait]
impl RepoStore for FakeStore {
    async fn init_repo_atomic(
        &self,
        repo_id: &str,
        doc: &RepoIdentityDoc,
        genesis_policy: &SignedPolicyDocument,
    ) -> Result<(), PortError> {
        let mut s = self.state.lock().expect("lock");
        s.identities.insert(repo_id.to_string(), doc.clone());
        s.policies.insert(
            (
                genesis_policy.payload.repo_id.clone(),
                genesis_policy.payload.version,
            ),
            genesis_policy.clone(),
        );
        Ok(())
    }

    async fn save_repo_identity(
        &self,
        repo_id: &str,
        doc: &RepoIdentityDoc,
    ) -> Result<(), PortError> {
        self.state
            .lock()
            .expect("lock")
            .identities
            .insert(repo_id.to_string(), doc.clone());
        Ok(())
    }

    async fn get_repo_identity(&self, repo_id: &str) -> Result<Option<RepoIdentityDoc>, PortError> {
        Ok(self
            .state
            .lock()
            .expect("lock")
            .identities
            .get(repo_id)
            .cloned())
    }

    async fn save_ref_update(&self, update: &SignedRefUpdate) -> Result<(), PortError> {
        let mut s = self.state.lock().expect("lock");
        if let Some(err) = s.fail_save_ref_update.take() {
            return Err(err);
        }
        let key = (update.payload.repo_id.clone(), update.payload.ref_name.clone());
        let current = s.refs.get(&key).cloned();
        if current != update.payload.expected_previous_commit {
            return Err(PortError::Conflict("stale ref tip".into()));
        }
        s.refs.insert(key, update.payload.new_commit.clone());
        Ok(())
    }

    async fn record_vote_and_apply_ref_atomic(
        &self,
        expected_policy_hash: &str,
        vote: &ProposalVote,
        ref_update: Option<&SignedRefUpdate>,
    ) -> Result<(), PortError> {
        let mut s = self.state.lock().expect("lock");

        if let Some(rotated) = s.inject_policy_before_vote.take() {
            s.policies.insert(
                (rotated.payload.repo_id.clone(), rotated.payload.version),
                rotated,
            );
        }

        let latest_hash = s
            .policies
            .iter()
            .rfind(|((id, _), _)| id == &vote.payload.repo_id)
            .map(|(_, doc)| doc.policy_hash())
            .transpose()?;
        if latest_hash.as_deref() != Some(expected_policy_hash) {
            return Err(PortError::PolicyChanged {
                expected_policy_hash: expected_policy_hash.to_string(),
            });
        }

        if let Some(err) = s.fail_save_vote.take() {
            return Err(err);
        }

        if let Some(update) = ref_update {
            if let Some(err) = s.fail_save_ref_update.take() {
                return Err(err);
            }
            let key = (
                update.payload.repo_id.clone(),
                update.payload.ref_name.clone(),
            );
            let current = s.refs.get(&key).cloned();
            if current != update.payload.expected_previous_commit {
                return Err(PortError::Conflict("stale ref tip".into()));
            }
            s.refs.insert(key, update.payload.new_commit.clone());
        }

        s.votes
            .entry((vote.payload.repo_id.clone(), vote.payload.proposal_id.clone()))
            .or_default()
            .push(vote.clone());
        Ok(())
    }

    async fn apply_sync_batch_atomic(
        &self,
        repo_id: &str,
        expected_local_policy_hash: Option<&str>,
        new_policies: &[SignedPolicyDocument],
        ref_updates: &[SignedRefUpdate],
    ) -> Result<(), PortError> {
        let mut s = self.state.lock().expect("lock");

        if let Some(rotated) = s.inject_policy_before_sync.take() {
            s.policies.insert(
                (rotated.payload.repo_id.clone(), rotated.payload.version),
                rotated,
            );
        }

        let latest_hash = s
            .policies
            .iter()
            .rfind(|((id, _), _)| id == repo_id)
            .map(|(_, doc)| doc.policy_hash())
            .transpose()?;
        if latest_hash.as_deref() != expected_local_policy_hash {
            return Err(PortError::PolicyChanged {
                expected_policy_hash: expected_local_policy_hash.unwrap_or_default().to_string(),
            });
        }

        // Stage everything before committing so a simulated failure leaves zero partial state
        let mut staged_policies = Vec::with_capacity(new_policies.len());
        for policy in new_policies {
            let key = (policy.payload.repo_id.clone(), policy.payload.version);
            if let Some(existing) = s.policies.get(&key)
                && existing.policy_hash()? != policy.policy_hash()?
            {
                return Err(PortError::Conflict("policy conflict in batch".into()));
            }
            staged_policies.push((key, policy.clone()));
        }

        let mut staged_refs = Vec::with_capacity(ref_updates.len());
        for update in ref_updates {
            let key = (
                update.payload.repo_id.clone(),
                update.payload.ref_name.clone(),
            );
            let current = s.refs.get(&key).cloned();
            if current != update.payload.expected_previous_commit {
                return Err(PortError::Conflict("stale ref tip in batch".into()));
            }
            staged_refs.push((key, update.payload.new_commit.clone()));
        }

        if let Some(err) = s.fail_sync_batch.take() {
            return Err(err);
        }

        for (key, policy) in staged_policies {
            s.policies.insert(key, policy);
        }
        for (key, oid) in staged_refs {
            s.refs.insert(key, oid);
        }
        Ok(())
    }

    async fn get_ref_tip(
        &self,
        repo_id: &str,
        ref_name: &str,
    ) -> Result<Option<ObjectId>, PortError> {
        Ok(self
            .state
            .lock()
            .expect("lock")
            .refs
            .get(&(repo_id.to_string(), ref_name.to_string()))
            .cloned())
    }

    async fn list_refs(&self, repo_id: &str) -> Result<Vec<(RefName, ObjectId)>, PortError> {
        Ok(self
            .state
            .lock()
            .expect("lock")
            .refs
            .iter()
            .filter(|((id, _), _)| id == repo_id)
            .map(|((_, r), oid)| (r.clone(), oid.clone()))
            .collect())
    }

    async fn save_proposal(&self, proposal: &Proposal) -> Result<(), PortError> {
        let mut s = self.state.lock().expect("lock");
        if let Some(err) = s.fail_save_proposal.take() {
            return Err(err);
        }
        s.proposals.insert(
            (proposal.repo_id.clone(), proposal.proposal_id.clone()),
            proposal.clone(),
        );
        Ok(())
    }

    async fn get_proposal(
        &self,
        repo_id: &str,
        proposal_id: &str,
    ) -> Result<Option<Proposal>, PortError> {
        Ok(self
            .state
            .lock()
            .expect("lock")
            .proposals
            .get(&(repo_id.to_string(), proposal_id.to_string()))
            .cloned())
    }

    async fn list_proposals(&self, repo_id: &str) -> Result<Vec<Proposal>, PortError> {
        Ok(self
            .state
            .lock()
            .expect("lock")
            .proposals
            .iter()
            .filter(|((id, _), _)| id == repo_id)
            .map(|(_, p)| p.clone())
            .collect())
    }

    async fn save_proposal_vote(&self, vote: &ProposalVote) -> Result<(), PortError> {
        let mut s = self.state.lock().expect("lock");
        if let Some(err) = s.fail_save_vote.take() {
            return Err(err);
        }
        s.votes
            .entry((vote.payload.repo_id.clone(), vote.payload.proposal_id.clone()))
            .or_default()
            .push(vote.clone());
        Ok(())
    }

    async fn list_proposal_votes(
        &self,
        repo_id: &str,
        proposal_id: &str,
    ) -> Result<Vec<ProposalVote>, PortError> {
        Ok(self
            .state
            .lock()
            .expect("lock")
            .votes
            .get(&(repo_id.to_string(), proposal_id.to_string()))
            .cloned()
            .unwrap_or_default())
    }
}

#[async_trait]
impl PolicyStore for FakeStore {
    async fn save_policy(&self, policy: &SignedPolicyDocument) -> Result<(), PortError> {
        let mut s = self.state.lock().expect("lock");
        let key = (policy.payload.repo_id.clone(), policy.payload.version);
        if let Some(existing) = s.policies.get(&key)
            && existing != policy
        {
            return Err(PortError::Conflict("policy conflict".into()));
        }
        s.policies.insert(key, policy.clone());
        Ok(())
    }

    async fn get_policy(
        &self,
        repo_id: &str,
        version: u64,
    ) -> Result<Option<SignedPolicyDocument>, PortError> {
        Ok(self
            .state
            .lock()
            .expect("lock")
            .policies
            .get(&(repo_id.to_string(), version))
            .cloned())
    }

    async fn get_latest_policy(
        &self,
        repo_id: &str,
    ) -> Result<Option<SignedPolicyDocument>, PortError> {
        Ok(self
            .state
            .lock()
            .expect("lock")
            .policies
            .iter()
            .rfind(|((id, _), _)| id == repo_id)
            .map(|(_, doc)| doc.clone()))
    }

    async fn list_policies(&self, repo_id: &str) -> Result<Vec<SignedPolicyDocument>, PortError> {
        Ok(self
            .state
            .lock()
            .expect("lock")
            .policies
            .iter()
            .filter(|((id, _), _)| id == repo_id)
            .map(|(_, doc)| doc.clone())
            .collect())
    }
}

#[derive(Default)]
struct NetworkState {
    providers: Vec<ProviderRecord>,
    remote_policies: BTreeMap<u64, SignedPolicyDocument>,
    remote_latest: Option<SignedPolicyDocument>,
    remote_refs: HashMap<String, SignedRefUpdate>,
    broadcasted_proposals: Vec<Proposal>,
    broadcasted_votes: Vec<ProposalVote>,
    broadcasted_ref_updates: Vec<SignedRefUpdate>,
}

#[derive(Clone, Default)]
struct FakeNetwork {
    state: Arc<Mutex<NetworkState>>,
}

impl FakeNetwork {
    fn set_remote(&self, peer_id: &str, repo_id: &str, policies: Vec<SignedPolicyDocument>) {
        let mut s = self.state.lock().expect("lock");
        s.providers = vec![ProviderRecord {
            repo_id: repo_id.to_string(),
            peer_id: peer_id.to_string(),
            addresses: vec!["/ip4/127.0.0.1/tcp/4001".into()],
        }];
        s.remote_policies.clear();
        s.remote_latest = policies.last().cloned();
        for p in policies {
            s.remote_policies.insert(p.payload.version, p);
        }
    }

    fn set_remote_ref(&self, ref_name: &str, update: SignedRefUpdate) {
        self.state
            .lock()
            .expect("lock")
            .remote_refs
            .insert(ref_name.to_string(), update);
    }

    fn counts(&self) -> (usize, usize, usize) {
        let s = self.state.lock().expect("lock");
        (
            s.broadcasted_proposals.len(),
            s.broadcasted_votes.len(),
            s.broadcasted_ref_updates.len(),
        )
    }
}

#[async_trait]
impl PeerDiscovery for FakeNetwork {
    async fn announce_provider(
        &self,
        _repo_id: &str,
        _profile: TransportProfile,
    ) -> Result<(), PortError> {
        Ok(())
    }

    async fn find_providers(
        &self,
        _repo_id: &str,
        _profile: TransportProfile,
    ) -> Result<Vec<ProviderRecord>, PortError> {
        Ok(self.state.lock().expect("lock").providers.clone())
    }
}

#[async_trait]
impl P2pTransport for FakeNetwork {
    async fn fetch_latest_policy(
        &self,
        _peer_id: &str,
        _repo_id: &str,
        _profile: TransportProfile,
    ) -> Result<Option<SignedPolicyDocument>, PortError> {
        Ok(self.state.lock().expect("lock").remote_latest.clone())
    }

    async fn fetch_policy(
        &self,
        _peer_id: &str,
        _repo_id: &str,
        version: u64,
        _profile: TransportProfile,
    ) -> Result<Option<SignedPolicyDocument>, PortError> {
        Ok(self
            .state
            .lock()
            .expect("lock")
            .remote_policies
            .get(&version)
            .cloned())
    }

    async fn fetch_ref_update(
        &self,
        _peer_id: &str,
        _repo_id: &str,
        ref_name: &str,
        _profile: TransportProfile,
    ) -> Result<Option<SignedRefUpdate>, PortError> {
        Ok(self
            .state
            .lock()
            .expect("lock")
            .remote_refs
            .get(ref_name)
            .cloned())
    }

    async fn broadcast_policy(
        &self,
        _policy: &SignedPolicyDocument,
        _profile: TransportProfile,
    ) -> Result<(), PortError> {
        Ok(())
    }

    async fn broadcast_proposal(
        &self,
        proposal: &Proposal,
        _profile: TransportProfile,
    ) -> Result<(), PortError> {
        self.state
            .lock()
            .expect("lock")
            .broadcasted_proposals
            .push(proposal.clone());
        Ok(())
    }

    async fn broadcast_proposal_vote(
        &self,
        vote: &ProposalVote,
        _profile: TransportProfile,
    ) -> Result<(), PortError> {
        self.state
            .lock()
            .expect("lock")
            .broadcasted_votes
            .push(vote.clone());
        Ok(())
    }

    async fn broadcast_ref_update(
        &self,
        update: &SignedRefUpdate,
        _profile: TransportProfile,
    ) -> Result<(), PortError> {
        self.state
            .lock()
            .expect("lock")
            .broadcasted_ref_updates
            .push(update.clone());
        Ok(())
    }
}

struct FakeSigner {
    key: SigningKey,
}

impl FakeSigner {
    fn from_seed(seed: u8) -> Self {
        Self {
            key: SigningKey::from_bytes(&[seed; 32]),
        }
    }

    fn pub_hex(&self) -> String {
        hex::encode(self.key.verifying_key().to_bytes())
    }

    fn sign_bytes(&self, bytes: &[u8]) -> SignatureProof {
        let sig = self.key.sign(bytes);
        SignatureProof {
            signer_public_key: self.pub_hex(),
            signature_hex: hex::encode(sig.to_bytes()),
        }
    }
}

#[async_trait]
impl KeySigner for FakeSigner {
    async fn public_key(&self) -> Result<PublicKeyHex, PortError> {
        Ok(self.pub_hex())
    }

    async fn sign_canonical(&self, canonical_bytes: &[u8]) -> Result<SignatureProof, PortError> {
        Ok(self.sign_bytes(canonical_bytes))
    }
}

fn commit(fill: &str) -> String {
    fill.repeat(20)
}

fn make_branches(min_approvals: usize) -> BTreeMap<RefName, QuorumRule> {
    let mut map = BTreeMap::new();
    map.insert(
        "refs/heads/main".into(),
        QuorumRule {
            min_approvals,
            allowed_roles: vec![Role::Owner, Role::Maintainer],
        },
    );
    map
}

fn init_two_of_three_repo(
    store: &FakeStore,
    net: &FakeNetwork,
) -> (String, RepoIdentityDoc, SignedPolicyDocument, FakeSigner, FakeSigner, FakeSigner) {
    let owner = FakeSigner::from_seed(1);
    let m1 = FakeSigner::from_seed(2);
    let contrib = FakeSigner::from_seed(3);
    let council = vec![
        CouncilMember {
            public_key: owner.pub_hex(),
            role: Role::Owner,
        },
        CouncilMember {
            public_key: m1.pub_hex(),
            role: Role::Maintainer,
        },
        CouncilMember {
            public_key: contrib.pub_hex(),
            role: Role::Contributor,
        },
    ];
    let branches = make_branches(2);
    let rule = QuorumRule {
        min_approvals: 2,
        allowed_roles: vec![Role::Owner, Role::Maintainer],
    };
    let genesis_policy_hash = GenesisPolicyConfig {
        council: council.clone(),
        protected_branches: branches.clone(),
        policy_change_rule: rule.clone(),
    }
    .compute_hash()
    .expect("genesis hash");

    let doc = RepoIdentityDoc {
        schema_version: 1,
        created_at_unix: 1_700_000_000,
        nonce_hex: "deadbeef".into(),
        initial_council: council.clone(),
        genesis_policy_hash,
        alias_hint: Some("sync-prop-repo".into()),
    };
    let repo_id = doc.compute_repo_id().expect("repo_id");
    let v1_payload = PolicyPayload {
        version: 1,
        repo_id: repo_id.clone(),
        prev_policy_hash: None,
        council,
        protected_branches: branches.clone(),
        policy_change_rule: rule.clone(),
    };
    let m1_sig = m1.sign_bytes(&v1_payload.canonical_bytes().expect("bytes"));
    let policy_svc = PolicyService::new(store.clone(), store.clone(), net.clone(), FakeSigner::from_seed(1));
    let init = block_on(policy_svc.init_repo(InitRepoRequest {
        identity_doc: doc.clone(),
        protected_branches: branches,
        policy_change_rule: rule,
        additional_signatures: vec![m1_sig],
    }))
    .expect("init ok");

    (repo_id, doc, init.genesis_policy, owner, m1, contrib)
}

#[test]
fn submit_and_approve_proposal_until_quorum_applies_ref_update() {
    let store = FakeStore::default();
    let net = FakeNetwork::default();
    let (repo_id, _doc, _v1, owner, _m1, _contrib) = init_two_of_three_repo(&store, &net);

    let owner_svc = ProposalService::new(
        store.clone(),
        store.clone(),
        net.clone(),
        FakeSigner::from_seed(1),
    );
    let m1_svc = ProposalService::new(
        store.clone(),
        store.clone(),
        net.clone(),
        FakeSigner::from_seed(2),
    );
    let contrib_svc = ProposalService::new(
        store.clone(),
        store.clone(),
        net.clone(),
        FakeSigner::from_seed(3),
    );

    let c1 = commit("11");
    let proposal = block_on(contrib_svc.submit_proposal(SubmitProposalRequest {
        proposal_id: "prop-1".into(),
        repo_id: repo_id.clone(),
        target_ref: "refs/heads/main".into(),
        base_commit: None,
        proposed_commit: c1.clone(),
        profile: TransportProfile::StandardP2p,
    }))
    .expect("submit ok");
    assert_eq!(net.counts(), (1, 0, 0));

    // First approval (1 of 2): quorum not reached yet, ref not updated
    let first = block_on(owner_svc.approve_proposal(ApproveProposalRequest {
        repo_id: repo_id.clone(),
        proposal_id: "prop-1".into(),
        ref_update_approvals: vec![],
        profile: TransportProfile::StandardP2p,
    }))
    .expect("first approval ok");
    assert!(!first.quorum_reached);
    assert_eq!(first.approvals, 1);
    assert_eq!(first.required_approvals, 2);
    assert!(first.applied_ref_update.is_none());
    assert_eq!(store.ref_tip(&repo_id, "refs/heads/main"), None);
    assert_eq!(net.counts(), (1, 1, 0));

    // Second approval (2 of 2): quorum reached, ref updated and broadcast
    let ref_payload = proposal.to_ref_update_payload();
    let owner_ref_sig = owner.sign_bytes(&ref_payload.canonical_bytes().expect("ref bytes"));
    let second = block_on(m1_svc.approve_proposal(ApproveProposalRequest {
        repo_id: repo_id.clone(),
        proposal_id: "prop-1".into(),
        ref_update_approvals: vec![owner_ref_sig],
        profile: TransportProfile::StandardP2p,
    }))
    .expect("second approval ok");
    assert!(second.quorum_reached);
    assert_eq!(second.approvals, 2);
    assert!(second.applied_ref_update.is_some());
    assert_eq!(store.ref_tip(&repo_id, "refs/heads/main"), Some(c1));
    assert_eq!(net.counts(), (1, 2, 1));
}

#[test]
fn approve_proposal_rejects_duplicate_voter_and_unauthorized_role() {
    let store = FakeStore::default();
    let net = FakeNetwork::default();
    let (repo_id, _doc, _v1, owner, _m1, contrib) = init_two_of_three_repo(&store, &net);

    let owner_svc = ProposalService::new(
        store.clone(),
        store.clone(),
        net.clone(),
        FakeSigner::from_seed(1),
    );
    let contrib_svc = ProposalService::new(
        store.clone(),
        store.clone(),
        net.clone(),
        FakeSigner::from_seed(3),
    );
    let outsider = FakeSigner::from_seed(99);
    let outsider_svc = ProposalService::new(
        store.clone(),
        store.clone(),
        net.clone(),
        FakeSigner::from_seed(99),
    );

    block_on(contrib_svc.submit_proposal(SubmitProposalRequest {
        proposal_id: "prop-1".into(),
        repo_id: repo_id.clone(),
        target_ref: "refs/heads/main".into(),
        base_commit: None,
        proposed_commit: commit("22"),
        profile: TransportProfile::StandardP2p,
    }))
    .expect("submit ok");

    block_on(owner_svc.approve_proposal(ApproveProposalRequest {
        repo_id: repo_id.clone(),
        proposal_id: "prop-1".into(),
        ref_update_approvals: vec![],
        profile: TransportProfile::StandardP2p,
    }))
    .expect("first approval ok");

    // Duplicate vote by owner
    assert_eq!(
        block_on(owner_svc.approve_proposal(ApproveProposalRequest {
            repo_id: repo_id.clone(),
            proposal_id: "prop-1".into(),
            ref_update_approvals: vec![],
            profile: TransportProfile::StandardP2p,
        })),
        Err(ApplicationError::Domain(DomainError::DuplicateSigner(
            owner.pub_hex()
        )))
    );

    // Contributor cannot approve main
    assert_eq!(
        block_on(contrib_svc.approve_proposal(ApproveProposalRequest {
            repo_id: repo_id.clone(),
            proposal_id: "prop-1".into(),
            ref_update_approvals: vec![],
            profile: TransportProfile::StandardP2p,
        })),
        Err(ApplicationError::Domain(DomainError::UnauthorizedRole(
            contrib.pub_hex()
        )))
    );

    // Outsider cannot approve main
    assert_eq!(
        block_on(outsider_svc.approve_proposal(ApproveProposalRequest {
            repo_id: repo_id.clone(),
            proposal_id: "prop-1".into(),
            ref_update_approvals: vec![],
            profile: TransportProfile::StandardP2p,
        })),
        Err(ApplicationError::Domain(DomainError::UnauthorizedRole(
            outsider.pub_hex()
        )))
    );

    assert_eq!(store.vote_count(&repo_id, "prop-1"), 1);
    assert_eq!(store.ref_tip(&repo_id, "refs/heads/main"), None);
    assert_eq!(net.counts(), (1, 1, 0));
}

#[test]
fn write_failures_prevent_network_broadcasts() {
    let store = FakeStore::default();
    let net = FakeNetwork::default();
    let (repo_id, _doc, _v1, owner, _m1, _contrib) = init_two_of_three_repo(&store, &net);

    let owner_svc = ProposalService::new(
        store.clone(),
        store.clone(),
        net.clone(),
        FakeSigner::from_seed(1),
    );
    let m1_svc = ProposalService::new(
        store.clone(),
        store.clone(),
        net.clone(),
        FakeSigner::from_seed(2),
    );

    // Fail save_proposal -> no broadcast
    store.set_fail_save_proposal(Some(PortError::Storage("disk full".into())));
    assert_eq!(
        block_on(owner_svc.submit_proposal(SubmitProposalRequest {
            proposal_id: "prop-fail".into(),
            repo_id: repo_id.clone(),
            target_ref: "refs/heads/main".into(),
            base_commit: None,
            proposed_commit: commit("33"),
            profile: TransportProfile::StandardP2p,
        })),
        Err(ApplicationError::Port(PortError::Storage(
            "disk full".into()
        )))
    );
    assert_eq!(net.counts(), (0, 0, 0));

    // Succeed submit, fail save_proposal_vote -> no vote broadcast
    let proposal = block_on(owner_svc.submit_proposal(SubmitProposalRequest {
        proposal_id: "prop-ok".into(),
        repo_id: repo_id.clone(),
        target_ref: "refs/heads/main".into(),
        base_commit: None,
        proposed_commit: commit("33"),
        profile: TransportProfile::StandardP2p,
    }))
    .expect("submit ok");
    store.set_fail_save_vote(Some(PortError::Storage("vote write err".into())));
    assert_eq!(
        block_on(owner_svc.approve_proposal(ApproveProposalRequest {
            repo_id: repo_id.clone(),
            proposal_id: "prop-ok".into(),
            ref_update_approvals: vec![],
            profile: TransportProfile::StandardP2p,
        })),
        Err(ApplicationError::Port(PortError::Storage(
            "vote write err".into()
        )))
    );
    assert_eq!(net.counts(), (1, 0, 0));

    // Succeed first approval, fail save_ref_update on quorum -> no ref broadcast
    block_on(owner_svc.approve_proposal(ApproveProposalRequest {
        repo_id: repo_id.clone(),
        proposal_id: "prop-ok".into(),
        ref_update_approvals: vec![],
        profile: TransportProfile::StandardP2p,
    }))
    .expect("first ok");
    let ref_payload = proposal.to_ref_update_payload();
    let owner_ref_sig = owner.sign_bytes(&ref_payload.canonical_bytes().expect("bytes"));
    store.set_fail_save_ref_update(Some(PortError::Storage("ref write err".into())));
    assert_eq!(
        block_on(m1_svc.approve_proposal(ApproveProposalRequest {
            repo_id,
            proposal_id: "prop-ok".into(),
            ref_update_approvals: vec![owner_ref_sig],
            profile: TransportProfile::StandardP2p,
        })),
        Err(ApplicationError::Port(PortError::Storage(
            "ref write err".into()
        )))
    );
    assert_eq!(net.counts(), (1, 1, 0));
}

#[test]
fn sync_repo_accepts_valid_chain_and_ref_update() {
    let local_store = FakeStore::default();
    let net = FakeNetwork::default();
    let (repo_id, _doc, v1, owner, m1, _contrib) = init_two_of_three_repo(&local_store, &net);

    let v2_payload = PolicyPayload {
        version: 2,
        repo_id: repo_id.clone(),
        prev_policy_hash: Some(v1.policy_hash().expect("v1 hash")),
        council: v1.payload.council.clone(),
        protected_branches: v1.payload.protected_branches.clone(),
        policy_change_rule: v1.payload.policy_change_rule.clone(),
    };
    let v2_bytes = v2_payload.canonical_bytes().expect("v2 bytes");
    let v2 = SignedPolicyDocument {
        signatures: vec![owner.sign_bytes(&v2_bytes), m1.sign_bytes(&v2_bytes)],
        payload: v2_payload,
    };

    let c1 = commit("aa");
    let ref_payload = domain::refs_and_proposals::RefUpdatePayload {
        repo_id: repo_id.clone(),
        ref_name: "refs/heads/main".into(),
        expected_previous_commit: None,
        new_commit: c1.clone(),
        policy_version: 2,
    };
    let ref_bytes = ref_payload.canonical_bytes().expect("ref bytes");
    let ref_update = SignedRefUpdate {
        payload: ref_payload,
        approvals: vec![owner.sign_bytes(&ref_bytes), m1.sign_bytes(&ref_bytes)],
    };

    net.set_remote("peer-1", &repo_id, vec![v1, v2]);
    net.set_remote_ref("refs/heads/main", ref_update);

    let sync = SyncService::new(
        local_store.clone(),
        local_store.clone(),
        net.clone(),
        net,
    );
    let report = block_on(sync.sync_repo(&repo_id, TransportProfile::StandardP2p))
        .expect("sync should succeed");

    assert_eq!(report.synced_policy_version, 2);
    assert_eq!(report.policies_saved, 1);
    assert_eq!(report.refs_updated, 1);
    assert_eq!(local_store.policy_count(&repo_id), 2);
    assert_eq!(local_store.ref_tip(&repo_id, "refs/heads/main"), Some(c1));
}

#[test]
fn sync_repo_rejects_bad_remote_chains_without_corrupting_local_state() {
    let local_store = FakeStore::default();
    let net = FakeNetwork::default();
    let (repo_id, doc, v1, owner, m1, _contrib) = init_two_of_three_repo(&local_store, &net);
    let sync = SyncService::new(
        local_store.clone(),
        local_store.clone(),
        net.clone(),
        net.clone(),
    );

    // 1. Substituted genesis on a fresh local store (only identity stored)
    let fresh_store = FakeStore::default();
    block_on(fresh_store.save_repo_identity(&repo_id, &doc)).expect("save id");
    let fake_v1_payload = PolicyPayload {
        version: 1,
        repo_id: repo_id.clone(),
        prev_policy_hash: None,
        council: v1.payload.council.clone(),
        protected_branches: v1.payload.protected_branches.clone(),
        policy_change_rule: QuorumRule {
            min_approvals: 1,
            allowed_roles: vec![Role::Owner, Role::Maintainer],
        },
    };
    let fake_v1 = SignedPolicyDocument {
        signatures: vec![owner.sign_bytes(&fake_v1_payload.canonical_bytes().expect("bytes"))],
        payload: fake_v1_payload,
    };
    net.set_remote("peer-bad-gen", &repo_id, vec![fake_v1]);
    let fresh_sync = SyncService::new(
        fresh_store.clone(),
        fresh_store.clone(),
        net.clone(),
        net.clone(),
    );
    assert_eq!(
        block_on(fresh_sync.sync_repo(&repo_id, TransportProfile::StandardP2p)),
        Err(ApplicationError::GenesisPolicyMismatch)
    );
    assert_eq!(fresh_store.policy_count(&repo_id), 0);

    // 2. Invalid signature in remote v2
    let v2_payload = PolicyPayload {
        version: 2,
        repo_id: repo_id.clone(),
        prev_policy_hash: Some(v1.policy_hash().expect("hash")),
        council: v1.payload.council.clone(),
        protected_branches: v1.payload.protected_branches.clone(),
        policy_change_rule: v1.payload.policy_change_rule.clone(),
    };
    let v2_bytes = v2_payload.canonical_bytes().expect("bytes");
    let mut bad_sig = m1.sign_bytes(&v2_bytes);
    let mut raw = hex::decode(&bad_sig.signature_hex).expect("hex");
    raw[0] ^= 0x01;
    bad_sig.signature_hex = hex::encode(raw);
    let bad_v2 = SignedPolicyDocument {
        signatures: vec![owner.sign_bytes(&v2_bytes), bad_sig],
        payload: v2_payload.clone(),
    };
    net.set_remote("peer-bad-sig", &repo_id, vec![v1.clone(), bad_v2]);
    assert_eq!(
        block_on(sync.sync_repo(&repo_id, TransportProfile::StandardP2p)),
        Err(ApplicationError::Domain(
            DomainError::SignatureVerificationFailed(m1.pub_hex())
        ))
    );
    assert_eq!(local_store.policy_count(&repo_id), 1);

    // 3. Version gap (remote advertises v2, missing v1)
    let valid_v2 = SignedPolicyDocument {
        signatures: vec![owner.sign_bytes(&v2_bytes), m1.sign_bytes(&v2_bytes)],
        payload: v2_payload,
    };
    net.set_remote("peer-gap", &repo_id, vec![valid_v2]);
    assert_eq!(
        block_on(sync.sync_repo(&repo_id, TransportProfile::StandardP2p)),
        Err(ApplicationError::RemotePolicyMissing {
            peer_id: "peer-gap".into(),
            repo_id: repo_id.clone(),
            version: 1,
        })
    );
    assert_eq!(local_store.policy_count(&repo_id), 1);

    // 4. Foreign repo_id
    let foreign_payload = PolicyPayload {
        version: 1,
        repo_id: "other-repo".into(),
        prev_policy_hash: None,
        council: v1.payload.council,
        protected_branches: v1.payload.protected_branches,
        policy_change_rule: v1.payload.policy_change_rule,
    };
    let foreign_bytes = foreign_payload.canonical_bytes().expect("bytes");
    let foreign_v1 = SignedPolicyDocument {
        signatures: vec![owner.sign_bytes(&foreign_bytes), m1.sign_bytes(&foreign_bytes)],
        payload: foreign_payload,
    };
    net.set_remote("peer-foreign", &repo_id, vec![foreign_v1]);
    assert_eq!(
        block_on(sync.sync_repo(&repo_id, TransportProfile::StandardP2p)),
        Err(ApplicationError::Domain(DomainError::RepoIdMismatch))
    );
    assert_eq!(local_store.policy_count(&repo_id), 1);
}

#[test]
fn approve_proposal_atomic_failure_rolls_back_and_retry_succeeds() {
    let store = FakeStore::default();
    let net = FakeNetwork::default();
    let (repo_id, _doc, _v1, owner, _m1, _contrib) = init_two_of_three_repo(&store, &net);

    let owner_svc = ProposalService::new(
        store.clone(),
        store.clone(),
        net.clone(),
        FakeSigner::from_seed(1),
    );
    let m1_svc = ProposalService::new(
        store.clone(),
        store.clone(),
        net.clone(),
        FakeSigner::from_seed(2),
    );

    let c1 = commit("44");
    let proposal = block_on(owner_svc.submit_proposal(SubmitProposalRequest {
        proposal_id: "prop-atomic".into(),
        repo_id: repo_id.clone(),
        target_ref: "refs/heads/main".into(),
        base_commit: None,
        proposed_commit: c1.clone(),
        profile: TransportProfile::StandardP2p,
    }))
    .expect("submit ok");

    block_on(owner_svc.approve_proposal(ApproveProposalRequest {
        repo_id: repo_id.clone(),
        proposal_id: "prop-atomic".into(),
        ref_update_approvals: vec![],
        profile: TransportProfile::StandardP2p,
    }))
    .expect("first approval ok");

    let ref_payload = proposal.to_ref_update_payload();
    let owner_ref_sig = owner.sign_bytes(&ref_payload.canonical_bytes().expect("bytes"));

    // Fail atomic vote+ref operation: neither the 2nd vote nor the ref update is persisted
    store.set_fail_save_ref_update(Some(PortError::Storage("atomic write failed".into())));
    assert_eq!(
        block_on(m1_svc.approve_proposal(ApproveProposalRequest {
            repo_id: repo_id.clone(),
            proposal_id: "prop-atomic".into(),
            ref_update_approvals: vec![owner_ref_sig.clone()],
            profile: TransportProfile::StandardP2p,
        })),
        Err(ApplicationError::Port(PortError::Storage(
            "atomic write failed".into()
        )))
    );
    assert_eq!(store.vote_count(&repo_id, "prop-atomic"), 1);
    assert_eq!(store.ref_tip(&repo_id, "refs/heads/main"), None);
    assert_eq!(net.counts(), (1, 1, 0));

    // Clean retry succeeds
    let retried = block_on(m1_svc.approve_proposal(ApproveProposalRequest {
        repo_id: repo_id.clone(),
        proposal_id: "prop-atomic".into(),
        ref_update_approvals: vec![owner_ref_sig],
        profile: TransportProfile::StandardP2p,
    }))
    .expect("retry should succeed");
    assert!(retried.quorum_reached);
    assert_eq!(store.vote_count(&repo_id, "prop-atomic"), 2);
    assert_eq!(store.ref_tip(&repo_id, "refs/heads/main"), Some(c1));
    assert_eq!(net.counts(), (1, 2, 1));
}

#[test]
fn concurrent_policy_rotation_aborts_approve_and_sync_without_writes_or_broadcasts() {
    let store = FakeStore::default();
    let net = FakeNetwork::default();
    let (repo_id, _doc, v1, owner, m1, _contrib) = init_two_of_three_repo(&store, &net);
    let expected_v1_hash = v1.policy_hash().expect("v1 hash");

    let v2_payload = PolicyPayload {
        version: 2,
        repo_id: repo_id.clone(),
        prev_policy_hash: Some(expected_v1_hash.clone()),
        council: v1.payload.council.clone(),
        protected_branches: v1.payload.protected_branches.clone(),
        policy_change_rule: v1.payload.policy_change_rule.clone(),
    };
    let v2_bytes = v2_payload.canonical_bytes().expect("bytes");
    let v2 = SignedPolicyDocument {
        signatures: vec![owner.sign_bytes(&v2_bytes), m1.sign_bytes(&v2_bytes)],
        payload: v2_payload,
    };

    // 1. Concurrent rotation during approve_proposal
    let owner_svc = ProposalService::new(
        store.clone(),
        store.clone(),
        net.clone(),
        FakeSigner::from_seed(1),
    );
    block_on(owner_svc.submit_proposal(SubmitProposalRequest {
        proposal_id: "prop-race".into(),
        repo_id: repo_id.clone(),
        target_ref: "refs/heads/main".into(),
        base_commit: None,
        proposed_commit: commit("55"),
        profile: TransportProfile::StandardP2p,
    }))
    .expect("submit ok");

    store.set_inject_policy_before_vote(Some(v2.clone()));
    assert_eq!(
        block_on(owner_svc.approve_proposal(ApproveProposalRequest {
            repo_id: repo_id.clone(),
            proposal_id: "prop-race".into(),
            ref_update_approvals: vec![],
            profile: TransportProfile::StandardP2p,
        })),
        Err(ApplicationError::ConcurrentPolicyRotation {
            repo_id: repo_id.clone(),
            expected_policy_hash: expected_v1_hash.clone(),
        })
    );
    assert_eq!(store.vote_count(&repo_id, "prop-race"), 0);
    assert_eq!(net.counts(), (1, 0, 0));

    // 2. Concurrent rotation during sync_repo
    let sync_store = FakeStore::default();
    let sync_net = FakeNetwork::default();
    let (sync_repo_id, _doc2, sync_v1, sync_owner, sync_m1, _c) =
        init_two_of_three_repo(&sync_store, &sync_net);
    let expected_sync_v1_hash = sync_v1.policy_hash().expect("hash");

    let sync_v2_payload = PolicyPayload {
        version: 2,
        repo_id: sync_repo_id.clone(),
        prev_policy_hash: Some(expected_sync_v1_hash.clone()),
        council: sync_v1.payload.council.clone(),
        protected_branches: sync_v1.payload.protected_branches.clone(),
        policy_change_rule: sync_v1.payload.policy_change_rule.clone(),
    };
    let sync_v2_bytes = sync_v2_payload.canonical_bytes().expect("bytes");
    let sync_v2 = SignedPolicyDocument {
        signatures: vec![
            sync_owner.sign_bytes(&sync_v2_bytes),
            sync_m1.sign_bytes(&sync_v2_bytes),
        ],
        payload: sync_v2_payload,
    };
    let sync_v3_payload = PolicyPayload {
        version: 3,
        repo_id: sync_repo_id.clone(),
        prev_policy_hash: Some(sync_v2.policy_hash().expect("hash")),
        council: sync_v1.payload.council.clone(),
        protected_branches: sync_v1.payload.protected_branches.clone(),
        policy_change_rule: sync_v1.payload.policy_change_rule.clone(),
    };
    let sync_v3_bytes = sync_v3_payload.canonical_bytes().expect("bytes");
    let sync_v3 = SignedPolicyDocument {
        signatures: vec![
            sync_owner.sign_bytes(&sync_v3_bytes),
            sync_m1.sign_bytes(&sync_v3_bytes),
        ],
        payload: sync_v3_payload,
    };
    let ref_payload = domain::refs_and_proposals::RefUpdatePayload {
        repo_id: sync_repo_id.clone(),
        ref_name: "refs/heads/main".into(),
        expected_previous_commit: None,
        new_commit: commit("66"),
        policy_version: 2,
    };
    let ref_bytes = ref_payload.canonical_bytes().expect("bytes");
    sync_net.set_remote("peer-1", &sync_repo_id, vec![sync_v1, sync_v2]);
    sync_net.set_remote_ref(
        "refs/heads/main",
        SignedRefUpdate {
            payload: ref_payload,
            approvals: vec![
                sync_owner.sign_bytes(&ref_bytes),
                sync_m1.sign_bytes(&ref_bytes),
            ],
        },
    );
    sync_store.set_inject_policy_before_sync(Some(sync_v3));

    let sync = SyncService::new(
        sync_store.clone(),
        sync_store.clone(),
        sync_net.clone(),
        sync_net,
    );
    assert_eq!(
        block_on(sync.sync_repo(&sync_repo_id, TransportProfile::StandardP2p)),
        Err(ApplicationError::ConcurrentPolicyRotation {
            repo_id: sync_repo_id.clone(),
            expected_policy_hash: expected_sync_v1_hash,
        })
    );
    assert_eq!(sync_store.ref_tip(&sync_repo_id, "refs/heads/main"), None);
}

#[test]
fn sync_repo_batch_failure_leaves_no_partial_state() {
    let store = FakeStore::default();
    let net = FakeNetwork::default();
    let (repo_id, _doc, v1, owner, m1, _contrib) = init_two_of_three_repo(&store, &net);

    let v2_payload = PolicyPayload {
        version: 2,
        repo_id: repo_id.clone(),
        prev_policy_hash: Some(v1.policy_hash().expect("hash")),
        council: v1.payload.council.clone(),
        protected_branches: v1.payload.protected_branches.clone(),
        policy_change_rule: v1.payload.policy_change_rule.clone(),
    };
    let v2_bytes = v2_payload.canonical_bytes().expect("bytes");
    let v2 = SignedPolicyDocument {
        signatures: vec![owner.sign_bytes(&v2_bytes), m1.sign_bytes(&v2_bytes)],
        payload: v2_payload,
    };

    let ref_payload = domain::refs_and_proposals::RefUpdatePayload {
        repo_id: repo_id.clone(),
        ref_name: "refs/heads/main".into(),
        expected_previous_commit: None,
        new_commit: commit("77"),
        policy_version: 2,
    };
    let ref_bytes = ref_payload.canonical_bytes().expect("bytes");
    net.set_remote("peer-1", &repo_id, vec![v1, v2]);
    net.set_remote_ref(
        "refs/heads/main",
        SignedRefUpdate {
            payload: ref_payload,
            approvals: vec![owner.sign_bytes(&ref_bytes), m1.sign_bytes(&ref_bytes)],
        },
    );

    store.set_fail_sync_batch(Some(PortError::Storage("batch write error".into())));
    let sync = SyncService::new(store.clone(), store.clone(), net.clone(), net);
    assert_eq!(
        block_on(sync.sync_repo(&repo_id, TransportProfile::StandardP2p)),
        Err(ApplicationError::Port(PortError::Storage(
            "batch write error".into()
        )))
    );
    assert_eq!(store.policy_count(&repo_id), 1);
    assert_eq!(store.ref_tip(&repo_id, "refs/heads/main"), None);
}

#[test]
fn sync_repo_accepts_equivalent_policy_with_reordered_or_different_valid_signatures() {
    let store = FakeStore::default();
    let net = FakeNetwork::default();

    // Use 3 eligible members (Owner + 2 Maintainers) with 2-of-3 quorum
    let owner = FakeSigner::from_seed(1);
    let m1 = FakeSigner::from_seed(2);
    let m2 = FakeSigner::from_seed(3);
    let council = vec![
        CouncilMember {
            public_key: owner.pub_hex(),
            role: Role::Owner,
        },
        CouncilMember {
            public_key: m1.pub_hex(),
            role: Role::Maintainer,
        },
        CouncilMember {
            public_key: m2.pub_hex(),
            role: Role::Maintainer,
        },
    ];
    let branches = make_branches(2);
    let rule = QuorumRule {
        min_approvals: 2,
        allowed_roles: vec![Role::Owner, Role::Maintainer],
    };
    let genesis_policy_hash = GenesisPolicyConfig {
        council: council.clone(),
        protected_branches: branches.clone(),
        policy_change_rule: rule.clone(),
    }
    .compute_hash()
    .expect("genesis hash");
    let doc = RepoIdentityDoc {
        schema_version: 1,
        created_at_unix: 1_700_000_000,
        nonce_hex: "0a0b0c0d".into(),
        initial_council: council.clone(),
        genesis_policy_hash,
        alias_hint: Some("equiv-repo".into()),
    };
    let repo_id = doc.compute_repo_id().expect("repo_id");
    let v1_payload = PolicyPayload {
        version: 1,
        repo_id: repo_id.clone(),
        prev_policy_hash: None,
        council,
        protected_branches: branches.clone(),
        policy_change_rule: rule.clone(),
    };
    let v1_bytes = v1_payload.canonical_bytes().expect("bytes");
    let policy_svc = PolicyService::new(store.clone(), store.clone(), net.clone(), FakeSigner::from_seed(1));
    let init = block_on(policy_svc.init_repo(InitRepoRequest {
        identity_doc: doc,
        protected_branches: branches,
        policy_change_rule: rule,
        additional_signatures: vec![m1.sign_bytes(&v1_bytes)],
    }))
    .expect("init ok");
    let local_v1 = init.genesis_policy;

    let sync = SyncService::new(store.clone(), store.clone(), net.clone(), net.clone());

    // 1. Reordered valid signatures (m1, owner instead of owner, m1)
    let reordered_v1 = SignedPolicyDocument {
        signatures: vec![m1.sign_bytes(&v1_bytes), owner.sign_bytes(&v1_bytes)],
        payload: v1_payload.clone(),
    };
    net.set_remote("peer-reordered", &repo_id, vec![reordered_v1]);
    let r1 = block_on(sync.sync_repo(&repo_id, TransportProfile::StandardP2p))
        .expect("reordered sigs should be accepted");
    assert_eq!(r1.policies_saved, 0);
    assert_eq!(store.stored_policy(&repo_id, 1), Some(local_v1.clone()));

    // 2. Different valid subset (m1, m2 instead of owner, m1)
    let subset_v1 = SignedPolicyDocument {
        signatures: vec![m1.sign_bytes(&v1_bytes), m2.sign_bytes(&v1_bytes)],
        payload: v1_payload,
    };
    net.set_remote("peer-subset", &repo_id, vec![subset_v1]);
    let r2 = block_on(sync.sync_repo(&repo_id, TransportProfile::StandardP2p))
        .expect("different valid subset should be accepted");
    assert_eq!(r2.policies_saved, 0);
    assert_eq!(store.stored_policy(&repo_id, 1), Some(local_v1));
}

#[test]
fn sync_rejects_broken_prev_hash_and_invalid_remote_ref_and_proposals_reject_corrupt_chain() {
    let store = FakeStore::default();
    let net = FakeNetwork::default();
    let (repo_id, _doc, v1, owner, m1, _contrib) = init_two_of_three_repo(&store, &net);
    let sync = SyncService::new(store.clone(), store.clone(), net.clone(), net.clone());

    // 1. sync_repo rejects broken prev_policy_hash between v1 -> v2
    let broken_v2_payload = PolicyPayload {
        version: 2,
        repo_id: repo_id.clone(),
        prev_policy_hash: Some("ee".repeat(32)),
        council: v1.payload.council.clone(),
        protected_branches: v1.payload.protected_branches.clone(),
        policy_change_rule: v1.payload.policy_change_rule.clone(),
    };
    let broken_v2_bytes = broken_v2_payload.canonical_bytes().expect("bytes");
    let broken_v2 = SignedPolicyDocument {
        signatures: vec![
            owner.sign_bytes(&broken_v2_bytes),
            m1.sign_bytes(&broken_v2_bytes),
        ],
        payload: broken_v2_payload,
    };
    net.set_remote("peer-broken", &repo_id, vec![v1.clone(), broken_v2]);
    assert_eq!(
        block_on(sync.sync_repo(&repo_id, TransportProfile::StandardP2p)),
        Err(ApplicationError::Domain(DomainError::BrokenPolicyChain))
    );
    assert_eq!(store.policy_count(&repo_id), 1);

    // 2. sync_repo rejects invalid remote ref update and does not persist downloaded v2
    let valid_v2_payload = PolicyPayload {
        version: 2,
        repo_id: repo_id.clone(),
        prev_policy_hash: Some(v1.policy_hash().expect("hash")),
        council: v1.payload.council.clone(),
        protected_branches: v1.payload.protected_branches.clone(),
        policy_change_rule: v1.payload.policy_change_rule.clone(),
    };
    let valid_v2_bytes = valid_v2_payload.canonical_bytes().expect("bytes");
    let valid_v2 = SignedPolicyDocument {
        signatures: vec![
            owner.sign_bytes(&valid_v2_bytes),
            m1.sign_bytes(&valid_v2_bytes),
        ],
        payload: valid_v2_payload,
    };
    let bad_ref_payload = domain::refs_and_proposals::RefUpdatePayload {
        repo_id: repo_id.clone(),
        ref_name: "refs/heads/main".into(),
        expected_previous_commit: None,
        new_commit: commit("88"),
        policy_version: 2,
    };
    let bad_ref_bytes = bad_ref_payload.canonical_bytes().expect("bytes");
    net.set_remote("peer-bad-ref", &repo_id, vec![v1.clone(), valid_v2]);
    net.set_remote_ref(
        "refs/heads/main",
        SignedRefUpdate {
            payload: bad_ref_payload,
            approvals: vec![owner.sign_bytes(&bad_ref_bytes)], // insufficient quorum (1 of 2)
        },
    );
    assert_eq!(
        block_on(sync.sync_repo(&repo_id, TransportProfile::StandardP2p)),
        Err(ApplicationError::Domain(
            DomainError::InsufficientApprovals {
                required: 2,
                actual: 1
            }
        ))
    );
    assert_eq!(store.policy_count(&repo_id), 1);
    assert_eq!(store.ref_tip(&repo_id, "refs/heads/main"), None);

    // 3. submit_proposal and approve_proposal reject corrupted local policy chain
    let owner_svc = ProposalService::new(
        store.clone(),
        store.clone(),
        net.clone(),
        FakeSigner::from_seed(1),
    );
    block_on(owner_svc.submit_proposal(SubmitProposalRequest {
        proposal_id: "prop-before-corrupt".into(),
        repo_id: repo_id.clone(),
        target_ref: "refs/heads/main".into(),
        base_commit: None,
        proposed_commit: commit("99"),
        profile: TransportProfile::StandardP2p,
    }))
    .expect("submit ok");
    assert_eq!(net.counts(), (1, 0, 0));

    let mut corrupt_v1 = v1;
    let mut raw = hex::decode(&corrupt_v1.signatures[0].signature_hex).expect("hex");
    raw[0] ^= 0x01;
    corrupt_v1.signatures[0].signature_hex = hex::encode(raw);
    store.insert_raw_policy(corrupt_v1);

    assert_eq!(
        block_on(owner_svc.submit_proposal(SubmitProposalRequest {
            proposal_id: "prop-after-corrupt".into(),
            repo_id: repo_id.clone(),
            target_ref: "refs/heads/main".into(),
            base_commit: None,
            proposed_commit: commit("aa"),
            profile: TransportProfile::StandardP2p,
        })),
        Err(ApplicationError::Domain(
            DomainError::SignatureVerificationFailed(owner.pub_hex())
        ))
    );
    assert_eq!(
        block_on(owner_svc.approve_proposal(ApproveProposalRequest {
            repo_id: repo_id.clone(),
            proposal_id: "prop-before-corrupt".into(),
            ref_update_approvals: vec![],
            profile: TransportProfile::StandardP2p,
        })),
        Err(ApplicationError::Domain(
            DomainError::SignatureVerificationFailed(owner.pub_hex())
        ))
    );
    assert_eq!(store.vote_count(&repo_id, "prop-before-corrupt"), 0);
    assert_eq!(net.counts(), (1, 0, 0));
}
