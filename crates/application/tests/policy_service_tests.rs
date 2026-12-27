use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};

use application::{ApplicationError, InitRepoRequest, PolicyService};
use domain::errors::DomainError;
use domain::identity::{CouncilMember, ObjectId, PublicKeyHex, RefName, Role, SignatureProof};
use domain::policy::{GenesisPolicyConfig, PolicyPayload, QuorumRule, SignedPolicyDocument};
use domain::refs_and_proposals::{Proposal, ProposalVote, SignedRefUpdate};
use domain::repo_identity::RepoIdentityDoc;
use ports::{KeySigner, P2pTransport, PolicyStore, PortError, RepoStore, TransportProfile};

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
struct SharedState {
    identities: HashMap<String, RepoIdentityDoc>,
    policies: BTreeMap<(String, u64), SignedPolicyDocument>,
    fail_init_atomic: Option<PortError>,
    fail_save_policy: Option<PortError>,
    latest_override: Option<Option<SignedPolicyDocument>>,
}

#[derive(Clone, Default)]
struct FakeStore {
    state: Arc<Mutex<SharedState>>,
}

impl FakeStore {
    fn insert_raw_policy(&self, policy: SignedPolicyDocument) {
        self.state
            .lock()
            .expect("lock poisoned")
            .policies
            .insert((policy.payload.repo_id.clone(), policy.payload.version), policy);
    }

    fn insert_raw_policy_under_repo(&self, repo_id: &str, policy: SignedPolicyDocument) {
        self.state
            .lock()
            .expect("lock poisoned")
            .policies
            .insert((repo_id.to_string(), policy.payload.version), policy);
    }

    fn count_policies_for_repo(&self, repo_id: &str) -> usize {
        self.state
            .lock()
            .expect("lock poisoned")
            .policies
            .keys()
            .filter(|(id, _)| id == repo_id)
            .count()
    }

    fn has_identity(&self, repo_id: &str) -> bool {
        self.state
            .lock()
            .expect("lock poisoned")
            .identities
            .contains_key(repo_id)
    }

    fn set_fail_init_atomic(&self, err: Option<PortError>) {
        self.state.lock().expect("lock poisoned").fail_init_atomic = err;
    }

    fn set_fail_save_policy(&self, err: Option<PortError>) {
        self.state.lock().expect("lock poisoned").fail_save_policy = err;
    }

    fn set_latest_override(&self, value: Option<Option<SignedPolicyDocument>>) {
        self.state.lock().expect("lock poisoned").latest_override = value;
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
        let mut state = self.state.lock().expect("lock poisoned");
        if let Some(err) = state.fail_init_atomic.take() {
            return Err(err);
        }
        if let Some(existing) = state.identities.get(repo_id)
            && existing != doc
        {
            return Err(PortError::Conflict("repo identity mismatch".into()));
        }
        let policy_key = (genesis_policy.payload.repo_id.clone(), genesis_policy.payload.version);
        if let Some(existing) = state.policies.get(&policy_key)
            && existing != genesis_policy
        {
            return Err(PortError::Conflict("genesis policy conflict".into()));
        }
        state.identities.insert(repo_id.to_string(), doc.clone());
        state.policies.insert(policy_key, genesis_policy.clone());
        Ok(())
    }

    async fn save_repo_identity(
        &self,
        repo_id: &str,
        doc: &RepoIdentityDoc,
    ) -> Result<(), PortError> {
        let mut state = self.state.lock().expect("lock poisoned");
        if let Some(existing) = state.identities.get(repo_id)
            && existing != doc
        {
            return Err(PortError::Conflict("repo identity mismatch".into()));
        }
        state.identities.insert(repo_id.to_string(), doc.clone());
        Ok(())
    }

    async fn get_repo_identity(&self, repo_id: &str) -> Result<Option<RepoIdentityDoc>, PortError> {
        Ok(self
            .state
            .lock()
            .expect("lock poisoned")
            .identities
            .get(repo_id)
            .cloned())
    }

    async fn save_ref_update(&self, _update: &SignedRefUpdate) -> Result<(), PortError> {
        Ok(())
    }

    async fn record_vote_and_apply_ref_atomic(
        &self,
        _expected_policy_hash: &str,
        _vote: &ProposalVote,
        _ref_update: Option<&SignedRefUpdate>,
    ) -> Result<(), PortError> {
        Ok(())
    }

    async fn apply_sync_batch_atomic(
        &self,
        _repo_id: &str,
        _expected_local_policy_hash: Option<&str>,
        _new_policies: &[SignedPolicyDocument],
        _ref_updates: &[SignedRefUpdate],
    ) -> Result<(), PortError> {
        Ok(())
    }

    async fn get_ref_tip(
        &self,
        _repo_id: &str,
        _ref_name: &str,
    ) -> Result<Option<ObjectId>, PortError> {
        Ok(None)
    }

    async fn list_refs(&self, _repo_id: &str) -> Result<Vec<(RefName, ObjectId)>, PortError> {
        Ok(vec![])
    }

    async fn save_proposal(&self, _proposal: &Proposal) -> Result<(), PortError> {
        Ok(())
    }

    async fn get_proposal(
        &self,
        _repo_id: &str,
        _proposal_id: &str,
    ) -> Result<Option<Proposal>, PortError> {
        Ok(None)
    }

    async fn list_proposals(&self, _repo_id: &str) -> Result<Vec<Proposal>, PortError> {
        Ok(vec![])
    }

    async fn save_proposal_vote(&self, _vote: &ProposalVote) -> Result<(), PortError> {
        Ok(())
    }

    async fn list_proposal_votes(
        &self,
        _repo_id: &str,
        _proposal_id: &str,
    ) -> Result<Vec<ProposalVote>, PortError> {
        Ok(vec![])
    }
}

#[async_trait]
impl PolicyStore for FakeStore {
    async fn save_policy(&self, policy: &SignedPolicyDocument) -> Result<(), PortError> {
        let mut state = self.state.lock().expect("lock poisoned");
        if let Some(err) = state.fail_save_policy.take() {
            return Err(err);
        }
        let key = (policy.payload.repo_id.clone(), policy.payload.version);
        if let Some(existing) = state.policies.get(&key)
            && existing != policy
        {
            return Err(PortError::Conflict("policy version already exists".into()));
        }
        state.policies.insert(key, policy.clone());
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
            .expect("lock poisoned")
            .policies
            .get(&(repo_id.to_string(), version))
            .cloned())
    }

    async fn get_latest_policy(
        &self,
        repo_id: &str,
    ) -> Result<Option<SignedPolicyDocument>, PortError> {
        let state = self.state.lock().expect("lock poisoned");
        if let Some(overridden) = state.latest_override.clone() {
            return Ok(overridden);
        }
        Ok(state
            .policies
            .iter()
            .rfind(|((id, _), _)| id == repo_id)
            .map(|(_, doc)| doc.clone()))
    }

    async fn list_policies(&self, repo_id: &str) -> Result<Vec<SignedPolicyDocument>, PortError> {
        Ok(self
            .state
            .lock()
            .expect("lock poisoned")
            .policies
            .iter()
            .filter(|((id, _), _)| id == repo_id)
            .map(|(_, doc)| doc.clone())
            .collect())
    }
}

#[derive(Clone, Default)]
struct FakeTransport {
    broadcasted_policies: Arc<Mutex<Vec<(SignedPolicyDocument, TransportProfile)>>>,
}

impl FakeTransport {
    fn broadcasted(&self) -> Vec<(SignedPolicyDocument, TransportProfile)> {
        self.broadcasted_policies
            .lock()
            .expect("lock poisoned")
            .clone()
    }
}

#[async_trait]
impl P2pTransport for FakeTransport {
    async fn fetch_latest_policy(
        &self,
        _peer_id: &str,
        _repo_id: &str,
        _profile: TransportProfile,
    ) -> Result<Option<SignedPolicyDocument>, PortError> {
        Ok(None)
    }

    async fn fetch_policy(
        &self,
        _peer_id: &str,
        _repo_id: &str,
        _version: u64,
        _profile: TransportProfile,
    ) -> Result<Option<SignedPolicyDocument>, PortError> {
        Ok(None)
    }

    async fn fetch_ref_update(
        &self,
        _peer_id: &str,
        _repo_id: &str,
        _ref_name: &str,
        _profile: TransportProfile,
    ) -> Result<Option<SignedRefUpdate>, PortError> {
        Ok(None)
    }

    async fn broadcast_policy(
        &self,
        policy: &SignedPolicyDocument,
        profile: TransportProfile,
    ) -> Result<(), PortError> {
        self.broadcasted_policies
            .lock()
            .expect("lock poisoned")
            .push((policy.clone(), profile));
        Ok(())
    }

    async fn broadcast_proposal(
        &self,
        _proposal: &Proposal,
        _profile: TransportProfile,
    ) -> Result<(), PortError> {
        Ok(())
    }

    async fn broadcast_proposal_vote(
        &self,
        _vote: &ProposalVote,
        _profile: TransportProfile,
    ) -> Result<(), PortError> {
        Ok(())
    }

    async fn broadcast_ref_update(
        &self,
        _update: &SignedRefUpdate,
        _profile: TransportProfile,
    ) -> Result<(), PortError> {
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

    fn sign_bytes(&self, bytes: &[u8]) -> SignatureProof {
        let sig = self.key.sign(bytes);
        SignatureProof {
            signer_public_key: hex::encode(self.key.verifying_key().to_bytes()),
            signature_hex: hex::encode(sig.to_bytes()),
        }
    }

    fn pub_hex(&self) -> String {
        hex::encode(self.key.verifying_key().to_bytes())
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

fn make_identity_doc(
    council: Vec<CouncilMember>,
    protected_branches: &BTreeMap<RefName, QuorumRule>,
    policy_change_rule: &QuorumRule,
) -> RepoIdentityDoc {
    let genesis_policy_hash = GenesisPolicyConfig {
        council: council.clone(),
        protected_branches: protected_branches.clone(),
        policy_change_rule: policy_change_rule.clone(),
    }
    .compute_hash()
    .expect("genesis hash");

    RepoIdentityDoc {
        schema_version: 1,
        created_at_unix: 1_700_000_000,
        nonce_hex: "01020304".into(),
        initial_council: council,
        genesis_policy_hash,
        alias_hint: Some("app-test-repo".into()),
    }
}

fn make_service(store: &FakeStore, transport: &FakeTransport, signer_seed: u8) -> PolicyService<FakeStore, FakeStore, FakeTransport, FakeSigner> {
    PolicyService::new(
        store.clone(),
        store.clone(),
        transport.clone(),
        FakeSigner::from_seed(signer_seed),
    )
}

#[test]
fn init_repo_and_verify_chain_succeed_for_single_and_multi_sig() {
    let owner = FakeSigner::from_seed(1);
    let council_1 = vec![CouncilMember {
        public_key: owner.pub_hex(),
        role: Role::Owner,
    }];
    let branches_1 = make_branches(1);
    let rule_1 = QuorumRule {
        min_approvals: 1,
        allowed_roles: vec![Role::Owner],
    };
    let store = FakeStore::default();
    let transport = FakeTransport::default();
    let svc = make_service(&store, &transport, 1);

    let init = block_on(svc.init_repo(InitRepoRequest {
        identity_doc: make_identity_doc(council_1, &branches_1, &rule_1),
        protected_branches: branches_1,
        policy_change_rule: rule_1,
        additional_signatures: vec![],
    }))
    .expect("init_repo should succeed");

    let verified = block_on(svc.verify_policy_chain(&init.repo_id)).expect("chain valid");
    assert_eq!(verified, init.genesis_policy);

    let m1 = FakeSigner::from_seed(2);
    let m2 = FakeSigner::from_seed(3);
    let council_3 = vec![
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
    let branches_2 = make_branches(2);
    let rule_2 = QuorumRule {
        min_approvals: 2,
        allowed_roles: vec![Role::Owner, Role::Maintainer],
    };
    let doc_3 = make_identity_doc(council_3.clone(), &branches_2, &rule_2);
    let repo_id_3 = doc_3.compute_repo_id().expect("repo id");
    let v1_payload = PolicyPayload {
        version: 1,
        repo_id: repo_id_3,
        prev_policy_hash: None,
        council: council_3,
        protected_branches: branches_2.clone(),
        policy_change_rule: rule_2.clone(),
    };
    let m1_sig = m1.sign_bytes(&v1_payload.canonical_bytes().expect("bytes"));

    let init_3 = block_on(svc.init_repo(InitRepoRequest {
        identity_doc: doc_3,
        protected_branches: branches_2,
        policy_change_rule: rule_2,
        additional_signatures: vec![m1_sig],
    }))
    .expect("multi-sig init_repo should succeed");
    assert_eq!(
        block_on(svc.verify_policy_chain(&init_3.repo_id)).expect("chain valid"),
        init_3.genesis_policy
    );
}

#[test]
fn rejects_genesis_substitution_with_lowered_threshold() {
    let owner = FakeSigner::from_seed(1);
    let m1 = FakeSigner::from_seed(2);
    let council = vec![
        CouncilMember {
            public_key: owner.pub_hex(),
            role: Role::Owner,
        },
        CouncilMember {
            public_key: m1.pub_hex(),
            role: Role::Maintainer,
        },
    ];
    let branches = make_branches(2);
    let strict_rule = QuorumRule {
        min_approvals: 2,
        allowed_roles: vec![Role::Owner, Role::Maintainer],
    };
    let lowered_rule = QuorumRule {
        min_approvals: 1,
        allowed_roles: vec![Role::Owner, Role::Maintainer],
    };
    let doc = make_identity_doc(council.clone(), &branches, &strict_rule);
    let repo_id = doc.compute_repo_id().expect("repo_id");

    let store = FakeStore::default();
    let transport = FakeTransport::default();
    let svc = make_service(&store, &transport, 1);

    // init_repo must reject substituted genesis rule before persisting anything
    assert_eq!(
        block_on(svc.init_repo(InitRepoRequest {
            identity_doc: doc.clone(),
            protected_branches: branches.clone(),
            policy_change_rule: lowered_rule.clone(),
            additional_signatures: vec![],
        })),
        Err(ApplicationError::GenesisPolicyMismatch)
    );
    assert!(!store.has_identity(&repo_id));
    assert_eq!(store.count_policies_for_repo(&repo_id), 0);

    // verify_policy_chain must also reject a stored substituted v1 signed by 1 member
    block_on(store.save_repo_identity(&repo_id, &doc)).expect("save id");
    let fake_v1_payload = PolicyPayload {
        version: 1,
        repo_id: repo_id.clone(),
        prev_policy_hash: None,
        council,
        protected_branches: branches,
        policy_change_rule: lowered_rule,
    };
    let fake_v1 = SignedPolicyDocument {
        signatures: vec![owner.sign_bytes(&fake_v1_payload.canonical_bytes().expect("bytes"))],
        payload: fake_v1_payload,
    };
    store.insert_raw_policy(fake_v1);

    assert_eq!(
        block_on(svc.verify_policy_chain(&repo_id)),
        Err(ApplicationError::GenesisPolicyMismatch)
    );
}

#[test]
fn init_repo_atomic_failure_leaves_no_partial_state() {
    let owner = FakeSigner::from_seed(1);
    let council = vec![CouncilMember {
        public_key: owner.pub_hex(),
        role: Role::Owner,
    }];
    let branches = make_branches(1);
    let rule = QuorumRule {
        min_approvals: 1,
        allowed_roles: vec![Role::Owner],
    };
    let doc = make_identity_doc(council, &branches, &rule);
    let repo_id = doc.compute_repo_id().expect("repo_id");

    let store = FakeStore::default();
    store.set_fail_init_atomic(Some(PortError::Storage("disk full".into())));
    let transport = FakeTransport::default();
    let svc = make_service(&store, &transport, 1);

    assert_eq!(
        block_on(svc.init_repo(InitRepoRequest {
            identity_doc: doc,
            protected_branches: branches,
            policy_change_rule: rule,
            additional_signatures: vec![],
        })),
        Err(ApplicationError::Port(PortError::Storage(
            "disk full".into()
        )))
    );
    assert!(!store.has_identity(&repo_id));
    assert_eq!(store.count_policies_for_repo(&repo_id), 0);
}

#[test]
fn rotate_policy_v1_to_v2_persists_and_broadcasts() {
    let owner = FakeSigner::from_seed(1);
    let m1 = FakeSigner::from_seed(2);
    let council = vec![
        CouncilMember {
            public_key: owner.pub_hex(),
            role: Role::Owner,
        },
        CouncilMember {
            public_key: m1.pub_hex(),
            role: Role::Maintainer,
        },
    ];
    let branches = make_branches(2);
    let rule = QuorumRule {
        min_approvals: 2,
        allowed_roles: vec![Role::Owner, Role::Maintainer],
    };
    let doc = make_identity_doc(council.clone(), &branches, &rule);
    let repo_id = doc.compute_repo_id().expect("repo_id");
    let store = FakeStore::default();
    let transport = FakeTransport::default();
    let svc = make_service(&store, &transport, 1);

    let v1_payload = PolicyPayload {
        version: 1,
        repo_id: repo_id.clone(),
        prev_policy_hash: None,
        council,
        protected_branches: branches.clone(),
        policy_change_rule: rule.clone(),
    };
    let m1_v1_sig = m1.sign_bytes(&v1_payload.canonical_bytes().expect("bytes"));
    let init = block_on(svc.init_repo(InitRepoRequest {
        identity_doc: doc,
        protected_branches: branches,
        policy_change_rule: rule,
        additional_signatures: vec![m1_v1_sig],
    }))
    .expect("init ok");

    let new_owner = FakeSigner::from_seed(10);
    let v2_payload = PolicyPayload {
        version: 2,
        repo_id: repo_id.clone(),
        prev_policy_hash: Some(init.genesis_policy.policy_hash().expect("hash")),
        council: vec![CouncilMember {
            public_key: new_owner.pub_hex(),
            role: Role::Owner,
        }],
        protected_branches: make_branches(1),
        policy_change_rule: QuorumRule {
            min_approvals: 1,
            allowed_roles: vec![Role::Owner],
        },
    };
    let v2_bytes = v2_payload.canonical_bytes().expect("v2 bytes");
    let v2 = SignedPolicyDocument {
        signatures: vec![owner.sign_bytes(&v2_bytes), m1.sign_bytes(&v2_bytes)],
        payload: v2_payload,
    };

    let rotated = block_on(svc.rotate_policy(&v2, TransportProfile::RestrictedTor))
        .expect("rotate should succeed");
    assert_eq!(rotated, v2);
    assert_eq!(store.count_policies_for_repo(&repo_id), 2);
    assert_eq!(
        transport.broadcasted(),
        vec![(v2, TransportProfile::RestrictedTor)]
    );
}

#[test]
fn verify_policy_chain_rejects_missing_or_mismatched_latest_pointer() {
    let owner = FakeSigner::from_seed(1);
    let council = vec![CouncilMember {
        public_key: owner.pub_hex(),
        role: Role::Owner,
    }];
    let branches = make_branches(1);
    let rule = QuorumRule {
        min_approvals: 1,
        allowed_roles: vec![Role::Owner],
    };
    let store = FakeStore::default();
    let transport = FakeTransport::default();
    let svc = make_service(&store, &transport, 1);

    let init = block_on(svc.init_repo(InitRepoRequest {
        identity_doc: make_identity_doc(council.clone(), &branches, &rule),
        protected_branches: branches.clone(),
        policy_change_rule: rule.clone(),
        additional_signatures: vec![],
    }))
    .expect("init ok");

    // get_latest_policy returns None
    store.set_latest_override(Some(None));
    assert_eq!(
        block_on(svc.verify_policy_chain(&init.repo_id)),
        Err(ApplicationError::InconsistentLatestPolicy(
            init.repo_id.clone()
        ))
    );

    // get_latest_policy returns a different policy than verified tip
    let other_payload = PolicyPayload {
        version: 2,
        repo_id: init.repo_id.clone(),
        prev_policy_hash: Some(init.genesis_policy.policy_hash().expect("hash")),
        council,
        protected_branches: branches,
        policy_change_rule: rule,
    };
    let other_doc = SignedPolicyDocument {
        signatures: vec![owner.sign_bytes(&other_payload.canonical_bytes().expect("bytes"))],
        payload: other_payload,
    };
    store.set_latest_override(Some(Some(other_doc)));
    assert_eq!(
        block_on(svc.verify_policy_chain(&init.repo_id)),
        Err(ApplicationError::InconsistentLatestPolicy(init.repo_id))
    );
}

#[test]
fn verify_and_rotate_reject_corrupted_or_incomplete_chain() {
    let owner = FakeSigner::from_seed(1);
    let council = vec![CouncilMember {
        public_key: owner.pub_hex(),
        role: Role::Owner,
    }];
    let branches = make_branches(1);
    let rule = QuorumRule {
        min_approvals: 1,
        allowed_roles: vec![Role::Owner],
    };
    let doc = make_identity_doc(council.clone(), &branches, &rule);
    let repo_id = doc.compute_repo_id().expect("repo_id");
    let store = FakeStore::default();
    let transport = FakeTransport::default();
    let svc = make_service(&store, &transport, 1);

    assert_eq!(
        block_on(svc.verify_policy_chain("missing-repo")),
        Err(ApplicationError::RepoNotFound("missing-repo".into()))
    );

    block_on(store.save_repo_identity(&repo_id, &doc)).expect("save id");
    assert_eq!(
        block_on(svc.verify_policy_chain(&repo_id)),
        Err(ApplicationError::MissingPolicyChain(repo_id.clone()))
    );

    // Corrupted genesis signature
    let v1_payload = PolicyPayload {
        version: 1,
        repo_id: repo_id.clone(),
        prev_policy_hash: None,
        council: council.clone(),
        protected_branches: branches.clone(),
        policy_change_rule: rule.clone(),
    };
    let mut bad_sig = owner.sign_bytes(&v1_payload.canonical_bytes().expect("bytes"));
    let mut sig_bytes = hex::decode(&bad_sig.signature_hex).expect("hex");
    sig_bytes[0] ^= 0x01;
    bad_sig.signature_hex = hex::encode(sig_bytes);
    let bad_v1 = SignedPolicyDocument {
        signatures: vec![bad_sig],
        payload: v1_payload.clone(),
    };
    store.insert_raw_policy(bad_v1.clone());

    let v2_payload = PolicyPayload {
        version: 2,
        repo_id: repo_id.clone(),
        prev_policy_hash: Some(bad_v1.policy_hash().expect("hash")),
        council: council.clone(),
        protected_branches: branches.clone(),
        policy_change_rule: rule.clone(),
    };
    let v2 = SignedPolicyDocument {
        signatures: vec![owner.sign_bytes(&v2_payload.canonical_bytes().expect("bytes"))],
        payload: v2_payload,
    };
    assert_eq!(
        block_on(svc.rotate_policy(&v2, TransportProfile::StandardP2p)),
        Err(ApplicationError::Domain(
            DomainError::SignatureVerificationFailed(owner.pub_hex())
        ))
    );
    assert!(transport.broadcasted().is_empty());

    // Gap in chain: v1 valid, v3 without v2
    let valid_v1 = SignedPolicyDocument {
        signatures: vec![owner.sign_bytes(&v1_payload.canonical_bytes().expect("bytes"))],
        payload: v1_payload,
    };
    store.insert_raw_policy(valid_v1.clone());

    let v3_payload = PolicyPayload {
        version: 3,
        repo_id: repo_id.clone(),
        prev_policy_hash: Some(valid_v1.policy_hash().expect("hash")),
        council,
        protected_branches: branches,
        policy_change_rule: rule,
    };
    let v3 = SignedPolicyDocument {
        signatures: vec![owner.sign_bytes(&v3_payload.canonical_bytes().expect("bytes"))],
        payload: v3_payload,
    };
    store.insert_raw_policy(v3);

    assert_eq!(
        block_on(svc.verify_policy_chain(&repo_id)),
        Err(ApplicationError::Domain(
            DomainError::NonConsecutivePolicyVersion {
                expected: 2,
                actual: 3
            }
        ))
    );
}

#[test]
fn verify_rejects_bad_intermediate_sig_broken_link_and_foreign_repo_id() {
    let owner = FakeSigner::from_seed(1);
    let council = vec![CouncilMember {
        public_key: owner.pub_hex(),
        role: Role::Owner,
    }];
    let branches = make_branches(1);
    let rule = QuorumRule {
        min_approvals: 1,
        allowed_roles: vec![Role::Owner],
    };
    let doc = make_identity_doc(council.clone(), &branches, &rule);
    let repo_id = doc.compute_repo_id().expect("repo_id");
    let transport = FakeTransport::default();

    // Intermediate policy v2 with invalid signature in v1 -> v2 -> v3
    let store_mid = FakeStore::default();
    let svc_mid = make_service(&store_mid, &transport, 1);
    let init = block_on(svc_mid.init_repo(InitRepoRequest {
        identity_doc: doc.clone(),
        protected_branches: branches.clone(),
        policy_change_rule: rule.clone(),
        additional_signatures: vec![],
    }))
    .expect("init ok");
    let v2_payload = PolicyPayload {
        version: 2,
        repo_id: repo_id.clone(),
        prev_policy_hash: Some(init.genesis_policy.policy_hash().expect("hash")),
        council: council.clone(),
        protected_branches: branches.clone(),
        policy_change_rule: rule.clone(),
    };
    let mut bad_v2_sig = owner.sign_bytes(&v2_payload.canonical_bytes().expect("bytes"));
    let mut sig_bytes = hex::decode(&bad_v2_sig.signature_hex).expect("hex");
    sig_bytes[0] ^= 0xff;
    bad_v2_sig.signature_hex = hex::encode(sig_bytes);
    let bad_v2 = SignedPolicyDocument {
        signatures: vec![bad_v2_sig],
        payload: v2_payload,
    };
    let v3_payload = PolicyPayload {
        version: 3,
        repo_id: repo_id.clone(),
        prev_policy_hash: Some(bad_v2.policy_hash().expect("hash")),
        council: council.clone(),
        protected_branches: branches.clone(),
        policy_change_rule: rule.clone(),
    };
    let v3 = SignedPolicyDocument {
        signatures: vec![owner.sign_bytes(&v3_payload.canonical_bytes().expect("bytes"))],
        payload: v3_payload,
    };
    store_mid.insert_raw_policy(bad_v2);
    store_mid.insert_raw_policy(v3);
    assert_eq!(
        block_on(svc_mid.verify_policy_chain(&repo_id)),
        Err(ApplicationError::Domain(
            DomainError::SignatureVerificationFailed(owner.pub_hex())
        ))
    );

    // Broken prev_policy_hash link between consecutive versions v1 -> v2
    let store_link = FakeStore::default();
    let svc_link = make_service(&store_link, &transport, 1);
    block_on(svc_link.init_repo(InitRepoRequest {
        identity_doc: doc.clone(),
        protected_branches: branches.clone(),
        policy_change_rule: rule.clone(),
        additional_signatures: vec![],
    }))
    .expect("init ok");
    let broken_v2_payload = PolicyPayload {
        version: 2,
        repo_id: repo_id.clone(),
        prev_policy_hash: Some("ff".repeat(32)),
        council: council.clone(),
        protected_branches: branches.clone(),
        policy_change_rule: rule.clone(),
    };
    let broken_v2 = SignedPolicyDocument {
        signatures: vec![owner.sign_bytes(&broken_v2_payload.canonical_bytes().expect("bytes"))],
        payload: broken_v2_payload,
    };
    store_link.insert_raw_policy(broken_v2);
    assert_eq!(
        block_on(svc_link.verify_policy_chain(&repo_id)),
        Err(ApplicationError::Domain(DomainError::BrokenPolicyChain))
    );

    // Stored policy document belonging to a different repo_id
    let store_foreign = FakeStore::default();
    let svc_foreign = make_service(&store_foreign, &transport, 1);
    let init_f = block_on(svc_foreign.init_repo(InitRepoRequest {
        identity_doc: doc,
        protected_branches: branches.clone(),
        policy_change_rule: rule.clone(),
        additional_signatures: vec![],
    }))
    .expect("init ok");
    let foreign_v2_payload = PolicyPayload {
        version: 2,
        repo_id: "foreign-repo-id".into(),
        prev_policy_hash: Some(init_f.genesis_policy.policy_hash().expect("hash")),
        council,
        protected_branches: branches,
        policy_change_rule: rule,
    };
    let foreign_v2 = SignedPolicyDocument {
        signatures: vec![owner.sign_bytes(&foreign_v2_payload.canonical_bytes().expect("bytes"))],
        payload: foreign_v2_payload,
    };
    store_foreign.insert_raw_policy_under_repo(&repo_id, foreign_v2);
    assert_eq!(
        block_on(svc_foreign.verify_policy_chain(&repo_id)),
        Err(ApplicationError::Domain(DomainError::RepoIdMismatch))
    );
}

#[test]
fn rotate_policy_save_failure_returns_error_and_does_not_broadcast() {
    let owner = FakeSigner::from_seed(1);
    let council = vec![CouncilMember {
        public_key: owner.pub_hex(),
        role: Role::Owner,
    }];
    let branches = make_branches(1);
    let rule = QuorumRule {
        min_approvals: 1,
        allowed_roles: vec![Role::Owner],
    };
    let store = FakeStore::default();
    let transport = FakeTransport::default();
    let svc = make_service(&store, &transport, 1);

    let init = block_on(svc.init_repo(InitRepoRequest {
        identity_doc: make_identity_doc(council.clone(), &branches, &rule),
        protected_branches: branches.clone(),
        policy_change_rule: rule.clone(),
        additional_signatures: vec![],
    }))
    .expect("init ok");

    let v2_payload = PolicyPayload {
        version: 2,
        repo_id: init.repo_id.clone(),
        prev_policy_hash: Some(init.genesis_policy.policy_hash().expect("hash")),
        council,
        protected_branches: branches,
        policy_change_rule: rule,
    };
    let v2 = SignedPolicyDocument {
        signatures: vec![owner.sign_bytes(&v2_payload.canonical_bytes().expect("bytes"))],
        payload: v2_payload,
    };

    store.set_fail_save_policy(Some(PortError::Storage("io error".into())));
    assert_eq!(
        block_on(svc.rotate_policy(&v2, TransportProfile::StandardP2p)),
        Err(ApplicationError::Port(PortError::Storage(
            "io error".into()
        )))
    );
    assert_eq!(store.count_policies_for_repo(&init.repo_id), 1);
    assert!(transport.broadcasted().is_empty());
}

#[test]
fn rejects_insufficient_quorum_unauthorized_role_and_duplicate_signer() {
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
    let doc = make_identity_doc(council.clone(), &branches, &rule);
    let repo_id = doc.compute_repo_id().expect("repo_id");
    let store = FakeStore::default();
    let transport = FakeTransport::default();
    let svc = make_service(&store, &transport, 1);

    assert_eq!(
        block_on(svc.init_repo(InitRepoRequest {
            identity_doc: doc.clone(),
            protected_branches: branches.clone(),
            policy_change_rule: rule.clone(),
            additional_signatures: vec![],
        })),
        Err(ApplicationError::Domain(
            DomainError::InsufficientApprovals {
                required: 2,
                actual: 1
            }
        ))
    );
    assert_eq!(store.count_policies_for_repo(&repo_id), 0);

    let v1_payload = PolicyPayload {
        version: 1,
        repo_id: repo_id.clone(),
        prev_policy_hash: None,
        council: council.clone(),
        protected_branches: branches.clone(),
        policy_change_rule: rule.clone(),
    };
    let m1_v1_sig = m1.sign_bytes(&v1_payload.canonical_bytes().expect("bytes"));
    let init = block_on(svc.init_repo(InitRepoRequest {
        identity_doc: doc,
        protected_branches: branches.clone(),
        policy_change_rule: rule.clone(),
        additional_signatures: vec![m1_v1_sig],
    }))
    .expect("init ok");

    let v2_payload = PolicyPayload {
        version: 2,
        repo_id: repo_id.clone(),
        prev_policy_hash: Some(init.genesis_policy.policy_hash().expect("hash")),
        council,
        protected_branches: branches,
        policy_change_rule: rule,
    };
    let v2_bytes = v2_payload.canonical_bytes().expect("bytes");
    let contrib_v2 = SignedPolicyDocument {
        signatures: vec![owner.sign_bytes(&v2_bytes), contrib.sign_bytes(&v2_bytes)],
        payload: v2_payload.clone(),
    };
    assert_eq!(
        block_on(svc.rotate_policy(&contrib_v2, TransportProfile::StandardP2p)),
        Err(ApplicationError::Domain(DomainError::UnauthorizedRole(
            contrib.pub_hex()
        )))
    );

    let dup_sig = owner.sign_bytes(&v2_bytes);
    let dup_v2 = SignedPolicyDocument {
        signatures: vec![dup_sig.clone(), dup_sig],
        payload: v2_payload,
    };
    assert_eq!(
        block_on(svc.rotate_policy(&dup_v2, TransportProfile::StandardP2p)),
        Err(ApplicationError::Domain(DomainError::DuplicateSigner(
            owner.pub_hex()
        )))
    );

    assert_eq!(store.count_policies_for_repo(&repo_id), 1);
    assert!(transport.broadcasted().is_empty());
}
