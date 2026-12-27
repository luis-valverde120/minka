use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::task::{Context, Poll, Waker};
use std::thread;

use adapter_store::{CommitFaultPoint, FsStore};
use domain::identity::{CouncilMember, Role, SignatureProof};
use domain::policy::{GenesisPolicyConfig, PolicyPayload, QuorumRule, SignedPolicyDocument};
use domain::refs_and_proposals::{
    ProposalVote, ProposalVotePayload, RefUpdatePayload, SignedRefUpdate, VoteDecision,
};
use domain::repo_identity::RepoIdentityDoc;
use ed25519_dalek::{Signer, SigningKey};
use ports::{PolicyStore, PortError, RepoStore};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn block_on<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut fut = pin!(future);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("FsStore futures must complete immediately"),
    }
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "p2p-git-node-fs-store-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn list_temp_files(repos_dir: &Path) -> Vec<String> {
    fs::read_dir(repos_dir)
        .expect("read repos dir")
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| name.starts_with('.') && name.ends_with(".tmp"))
        .collect()
}

fn keypair(seed: u8) -> (SigningKey, String) {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let pk = hex::encode(sk.verifying_key().to_bytes());
    (sk, pk)
}

fn sign_bytes(key: &SigningKey, bytes: &[u8]) -> SignatureProof {
    let sig = key.sign(bytes);
    SignatureProof {
        signer_public_key: hex::encode(key.verifying_key().to_bytes()),
        signature_hex: hex::encode(sig.to_bytes()),
    }
}

fn commit(fill: &str) -> String {
    fill.repeat(20)
}

fn make_fixture() -> (
    String,
    RepoIdentityDoc,
    SignedPolicyDocument,
    (SigningKey, String),
    (SigningKey, String),
) {
    let owner = keypair(1);
    let m1 = keypair(2);
    let council = vec![
        CouncilMember {
            public_key: owner.1.clone(),
            role: Role::Owner,
        },
        CouncilMember {
            public_key: m1.1.clone(),
            role: Role::Maintainer,
        },
    ];
    let mut protected_branches = BTreeMap::new();
    protected_branches.insert(
        "refs/heads/main".into(),
        QuorumRule {
            min_approvals: 2,
            allowed_roles: vec![Role::Owner, Role::Maintainer],
        },
    );
    let rule = QuorumRule {
        min_approvals: 2,
        allowed_roles: vec![Role::Owner, Role::Maintainer],
    };
    let genesis_policy_hash = GenesisPolicyConfig {
        council: council.clone(),
        protected_branches: protected_branches.clone(),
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
        alias_hint: Some("fs-store-test".into()),
    };
    let repo_id = doc.compute_repo_id().expect("repo_id");

    let v1_payload = PolicyPayload {
        version: 1,
        repo_id: repo_id.clone(),
        prev_policy_hash: None,
        council,
        protected_branches,
        policy_change_rule: rule,
    };
    let v1_bytes = v1_payload.canonical_bytes().expect("v1 bytes");
    let v1 = SignedPolicyDocument {
        signatures: vec![sign_bytes(&owner.0, &v1_bytes), sign_bytes(&m1.0, &v1_bytes)],
        payload: v1_payload,
    };

    (repo_id, doc, v1, owner, m1)
}

fn make_next_policy(
    prev: &SignedPolicyDocument,
    owner: &(SigningKey, String),
    m1: &(SigningKey, String),
) -> SignedPolicyDocument {
    let payload = PolicyPayload {
        version: prev.payload.version + 1,
        repo_id: prev.payload.repo_id.clone(),
        prev_policy_hash: Some(prev.policy_hash().expect("prev hash")),
        council: prev.payload.council.clone(),
        protected_branches: prev.payload.protected_branches.clone(),
        policy_change_rule: prev.payload.policy_change_rule.clone(),
    };
    let bytes = payload.canonical_bytes().expect("bytes");
    SignedPolicyDocument {
        signatures: vec![sign_bytes(&owner.0, &bytes), sign_bytes(&m1.0, &bytes)],
        payload,
    }
}

fn make_vote(
    repo_id: &str,
    proposal_id: &str,
    proposed_commit: &str,
    policy_version: u64,
    signer: &(SigningKey, String),
) -> ProposalVote {
    let payload = ProposalVotePayload {
        proposal_id: proposal_id.into(),
        repo_id: repo_id.into(),
        target_ref: "refs/heads/main".into(),
        base_commit: None,
        proposed_commit: proposed_commit.into(),
        policy_version,
        decision: VoteDecision::Approve,
    };
    let bytes = payload.canonical_bytes().expect("bytes");
    ProposalVote {
        payload,
        signature: sign_bytes(&signer.0, &bytes),
    }
}

fn make_ref_update(
    repo_id: &str,
    ref_name: &str,
    expected_prev: Option<String>,
    new_commit: String,
    policy_version: u64,
    owner: &(SigningKey, String),
    m1: &(SigningKey, String),
) -> SignedRefUpdate {
    let payload = RefUpdatePayload {
        repo_id: repo_id.into(),
        ref_name: ref_name.into(),
        expected_previous_commit: expected_prev,
        new_commit,
        policy_version,
    };
    let bytes = payload.canonical_bytes().expect("bytes");
    SignedRefUpdate {
        payload,
        approvals: vec![sign_bytes(&owner.0, &bytes), sign_bytes(&m1.0, &bytes)],
    }
}

#[test]
fn init_repo_atomic_persists_across_reopen_and_enforces_immutability() {
    let tmp = TempDir::new("init");
    let (repo_id, doc, v1, _owner, _m1) = make_fixture();

    let store = FsStore::open(&tmp.path).expect("open store");
    block_on(store.init_repo_atomic(&repo_id, &doc, &v1)).expect("init atomic ok");
    block_on(store.init_repo_atomic(&repo_id, &doc, &v1)).expect("idempotent init ok");

    let reopened = FsStore::open(&tmp.path).expect("reopen store");
    assert_eq!(
        block_on(reopened.get_repo_identity(&repo_id)).expect("get id"),
        Some(doc)
    );
    assert_eq!(
        block_on(reopened.get_policy(&repo_id, 1)).expect("get v1"),
        Some(v1.clone())
    );
    assert_eq!(
        block_on(reopened.get_latest_policy(&repo_id)).expect("get latest"),
        Some(v1)
    );

    assert!(matches!(
        block_on(reopened.get_repo_identity("../escape")),
        Err(PortError::InvalidInput(_))
    ));

    let mut altered_v1_payload = make_fixture().2.payload;
    altered_v1_payload.policy_change_rule.min_approvals = 1;
    let altered_v1 = SignedPolicyDocument {
        signatures: vec![],
        payload: altered_v1_payload,
    };
    assert!(matches!(
        block_on(reopened.save_policy(&altered_v1)),
        Err(PortError::Conflict(_))
    ));
}

#[test]
fn rejects_policy_hash_mismatch_and_stale_ref_tip() {
    let tmp = TempDir::new("conflicts");
    let (repo_id, doc, v1, owner, m1) = make_fixture();
    let store = FsStore::open(&tmp.path).expect("open store");
    block_on(store.init_repo_atomic(&repo_id, &doc, &v1)).expect("init ok");

    let wrong_hash = "ff".repeat(32);
    let vote = make_vote(&repo_id, "p1", &commit("11"), 1, &owner);
    assert_eq!(
        block_on(store.record_vote_and_apply_ref_atomic(&wrong_hash, &vote, None)),
        Err(PortError::PolicyChanged {
            expected_policy_hash: wrong_hash.clone()
        })
    );
    assert!(
        block_on(store.list_proposal_votes(&repo_id, "p1"))
            .expect("list")
            .is_empty()
    );

    let v2 = make_next_policy(&v1, &owner, &m1);
    assert_eq!(
        block_on(store.apply_sync_batch_atomic(&repo_id, Some(&wrong_hash), &[v2], &[])),
        Err(PortError::PolicyChanged {
            expected_policy_hash: wrong_hash
        })
    );
    assert_eq!(
        block_on(store.list_policies(&repo_id)).expect("list").len(),
        1
    );

    let u1 = make_ref_update(&repo_id, "refs/heads/main", None, commit("11"), 1, &owner, &m1);
    block_on(store.save_ref_update(&u1)).expect("u1 ok");
    let stale = make_ref_update(
        &repo_id,
        "refs/heads/main",
        Some(commit("99")),
        commit("22"),
        1,
        &owner,
        &m1,
    );
    assert!(matches!(
        block_on(store.save_ref_update(&stale)),
        Err(PortError::Conflict(_))
    ));
    assert_eq!(
        block_on(store.get_ref_tip(&repo_id, "refs/heads/main")).expect("tip"),
        Some(commit("11"))
    );
}

#[test]
fn deterministic_faults_before_rename_leave_no_partial_state_and_sync_dir_reports_post_rename_error() {
    let tmp = TempDir::new("faults");
    let (repo_id, doc, v1, owner, m1) = make_fixture();
    let v1_hash = v1.policy_hash().expect("v1 hash");
    let store = FsStore::open(&tmp.path).expect("open store");

    // Pre-rename faults during init_repo_atomic leave zero files and no partial state
    for fault in [
        CommitFaultPoint::WriteTemp,
        CommitFaultPoint::SyncTemp,
        CommitFaultPoint::Rename,
    ] {
        store.inject_next_fault(Some(fault)).expect("inject fault");
        let res = block_on(store.init_repo_atomic(&repo_id, &doc, &v1));
        assert!(matches!(res, Err(PortError::Storage(_))), "fault {fault:?}");
        assert!(list_temp_files(store.repos_dir()).is_empty());

        let reopened = FsStore::open(&tmp.path).expect("reopen");
        assert_eq!(block_on(reopened.get_repo_identity(&repo_id)).expect("id"), None);
        assert!(block_on(reopened.list_policies(&repo_id)).expect("pols").is_empty());
    }

    // Retry init_repo_atomic succeeds cleanly
    block_on(store.init_repo_atomic(&repo_id, &doc, &v1)).expect("init ok");

    // Pre-rename faults during record_vote_and_apply_ref_atomic leave neither vote nor ref
    let vote = make_vote(&repo_id, "p1", &commit("22"), 1, &owner);
    let update = make_ref_update(
        &repo_id,
        "refs/heads/main",
        None,
        commit("22"),
        1,
        &owner,
        &m1,
    );
    for fault in [
        CommitFaultPoint::WriteTemp,
        CommitFaultPoint::SyncTemp,
        CommitFaultPoint::Rename,
    ] {
        store.inject_next_fault(Some(fault)).expect("inject fault");
        let res = block_on(store.record_vote_and_apply_ref_atomic(&v1_hash, &vote, Some(&update)));
        assert!(matches!(res, Err(PortError::Storage(_))), "fault {fault:?}");
        assert!(list_temp_files(store.repos_dir()).is_empty());

        let reopened = FsStore::open(&tmp.path).expect("reopen");
        assert!(
            block_on(reopened.list_proposal_votes(&repo_id, "p1"))
                .expect("votes")
                .is_empty()
        );
        assert_eq!(
            block_on(reopened.get_ref_tip(&repo_id, "refs/heads/main")).expect("tip"),
            None
        );
    }

    // Pre-rename faults during apply_sync_batch_atomic leave neither v2 nor ref update
    let v2 = make_next_policy(&v1, &owner, &m1);
    for fault in [
        CommitFaultPoint::WriteTemp,
        CommitFaultPoint::SyncTemp,
        CommitFaultPoint::Rename,
    ] {
        store.inject_next_fault(Some(fault)).expect("inject fault");
        let res = block_on(store.apply_sync_batch_atomic(
            &repo_id,
            Some(&v1_hash),
            std::slice::from_ref(&v2),
            std::slice::from_ref(&update),
        ));
        assert!(matches!(res, Err(PortError::Storage(_))), "fault {fault:?}");
        assert!(list_temp_files(store.repos_dir()).is_empty());

        let reopened = FsStore::open(&tmp.path).expect("reopen");
        assert_eq!(
            block_on(reopened.list_policies(&repo_id)).expect("pols").len(),
            1
        );
        assert_eq!(
            block_on(reopened.get_ref_tip(&repo_id, "refs/heads/main")).expect("tip"),
            None
        );
    }

    // Post-rename SyncDir fault returns explicit uncertain-durability error without deleting data
    store
        .inject_next_fault(Some(CommitFaultPoint::SyncDir))
        .expect("inject sync dir");
    let sync_dir_err = block_on(store.apply_sync_batch_atomic(
        &repo_id,
        Some(&v1_hash),
        std::slice::from_ref(&v2),
        std::slice::from_ref(&update),
    ));
    match sync_dir_err {
        Err(PortError::Storage(msg)) => assert!(msg.contains("post-rename"), "unexpected: {msg}"),
        other => panic!("expected post-rename Storage error, got {other:?}"),
    }

    // Reopened state reflects the committed batch cleanly
    let reopened = FsStore::open(&tmp.path).expect("reopen");
    assert_eq!(
        block_on(reopened.list_policies(&repo_id)).expect("pols").len(),
        2
    );
    assert_eq!(
        block_on(reopened.get_ref_tip(&repo_id, "refs/heads/main")).expect("tip"),
        Some(commit("22"))
    );
}

#[test]
fn orphan_temp_files_are_cleaned_on_reopen_without_touching_valid_data() {
    let tmp = TempDir::new("orphan");
    let (repo_id, doc, v1, _owner, _m1) = make_fixture();
    let store = FsStore::open(&tmp.path).expect("open store");
    block_on(store.init_repo_atomic(&repo_id, &doc, &v1)).expect("init ok");

    let orphan_1 = store.repos_dir().join(format!(".{repo_id}.99999.1.tmp"));
    let orphan_2 = store.repos_dir().join(".stale.88888.2.tmp");
    fs::write(&orphan_1, b"partial-1").expect("write orphan 1");
    fs::write(&orphan_2, b"partial-2").expect("write orphan 2");
    assert_eq!(list_temp_files(store.repos_dir()).len(), 2);

    let reopened = FsStore::open(&tmp.path).expect("reopen store");
    assert!(list_temp_files(reopened.repos_dir()).is_empty());
    assert_eq!(
        block_on(reopened.get_repo_identity(&repo_id)).expect("id"),
        Some(doc)
    );
    assert_eq!(
        block_on(reopened.get_latest_policy(&repo_id)).expect("latest"),
        Some(v1)
    );
    assert!(reopened.repos_dir().join(".store.lock").exists());
}

#[test]
fn two_independent_instances_serialize_competing_ref_updates() {
    let tmp = TempDir::new("concurrency");
    let (repo_id, doc, v1, owner, m1) = make_fixture();
    let init_store = FsStore::open(&tmp.path).expect("open init store");
    block_on(init_store.init_repo_atomic(&repo_id, &doc, &v1)).expect("init ok");

    let store_a = FsStore::open(&tmp.path).expect("open store A");
    let store_b = FsStore::open(&tmp.path).expect("open store B");

    let u_a = make_ref_update(&repo_id, "refs/heads/main", None, commit("aa"), 1, &owner, &m1);
    let u_b = make_ref_update(&repo_id, "refs/heads/main", None, commit("bb"), 1, &owner, &m1);
    let barrier = Arc::new(Barrier::new(2));

    let b_a = Arc::clone(&barrier);
    let h_a = thread::spawn(move || {
        b_a.wait();
        block_on(store_a.save_ref_update(&u_a))
    });

    let b_b = Arc::clone(&barrier);
    let h_b = thread::spawn(move || {
        b_b.wait();
        block_on(store_b.save_ref_update(&u_b))
    });

    let res_a = h_a.join().expect("thread A joined");
    let res_b = h_b.join().expect("thread B joined");

    let ok_count = usize::from(res_a.is_ok()) + usize::from(res_b.is_ok());
    let conflict_count = usize::from(matches!(res_a, Err(PortError::Conflict(_))))
        + usize::from(matches!(res_b, Err(PortError::Conflict(_))));
    assert_eq!(ok_count, 1);
    assert_eq!(conflict_count, 1);

    let reopened = FsStore::open(&tmp.path).expect("reopen");
    let tip = block_on(reopened.get_ref_tip(&repo_id, "refs/heads/main")).expect("tip");
    let expected = if res_a.is_ok() {
        Some(commit("aa"))
    } else {
        Some(commit("bb"))
    };
    assert_eq!(tip, expected);
}
