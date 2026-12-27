use std::collections::BTreeMap;

use ed25519_dalek::{Signer, SigningKey};

use domain::errors::DomainError;
use domain::identity::{CouncilMember, Role, SignatureProof};
use domain::policy::{PolicyPayload, QuorumRule, SignedPolicyDocument};
use domain::refs_and_proposals::{
    Proposal, ProposalVote, ProposalVotePayload, SignedRefUpdate, VoteDecision,
};
use domain::repo_identity::RepoIdentityDoc;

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

#[test]
fn end_to_end_repo_policy_proposal_and_ref_update_workflow() {
    let owner = keypair(10);
    let m1 = keypair(11);
    let m2 = keypair(12);
    let contrib = keypair(13);

    let council = vec![
        CouncilMember {
            public_key: owner.1.clone(),
            role: Role::Owner,
        },
        CouncilMember {
            public_key: m1.1.clone(),
            role: Role::Maintainer,
        },
        CouncilMember {
            public_key: m2.1.clone(),
            role: Role::Maintainer,
        },
        CouncilMember {
            public_key: contrib.1.clone(),
            role: Role::Contributor,
        },
    ];

    let identity_doc = RepoIdentityDoc {
        schema_version: 1,
        created_at_unix: 1_700_000_000,
        nonce_hex: "01020304".into(),
        initial_council: council.clone(),
        genesis_policy_hash: "00".repeat(32),
        alias_hint: Some("p2p-demo".into()),
    };
    let repo_id = identity_doc.compute_repo_id().expect("repo_id");
    assert_eq!(identity_doc.verify_repo_id(&repo_id), Ok(()));

    let mut protected_branches = BTreeMap::new();
    protected_branches.insert(
        "refs/heads/main".into(),
        QuorumRule {
            min_approvals: 2,
            allowed_roles: vec![Role::Owner, Role::Maintainer],
        },
    );

    let v1_payload = PolicyPayload {
        version: 1,
        repo_id: repo_id.clone(),
        prev_policy_hash: None,
        council: council.clone(),
        protected_branches,
        policy_change_rule: QuorumRule {
            min_approvals: 2,
            allowed_roles: vec![Role::Owner, Role::Maintainer],
        },
    };
    let v1_bytes = v1_payload.canonical_bytes().expect("v1 bytes");
    let v1 = SignedPolicyDocument {
        signatures: vec![sign_bytes(&owner.0, &v1_bytes), sign_bytes(&m1.0, &v1_bytes)],
        payload: v1_payload,
    };
    assert_eq!(v1.verify_against_previous(None), Ok(()));

    // Genesis branch creation: None -> commit_1 under v1
    let c1 = commit("11");
    let mut prop1 = Proposal {
        proposal_id: "prop-init".into(),
        repo_id: repo_id.clone(),
        target_ref: "refs/heads/main".into(),
        base_commit: None,
        proposed_commit: c1.clone(),
        policy_version: 1,
        author_public_key: contrib.1.clone(),
        author_signature: SignatureProof {
            signer_public_key: contrib.1.clone(),
            signature_hex: "00".repeat(64),
        },
    };
    let prop1_bytes = prop1.author_signing_bytes().expect("prop1 bytes");
    prop1.author_signature = sign_bytes(&contrib.0, &prop1_bytes);

    let vote_payload = ProposalVotePayload {
        proposal_id: prop1.proposal_id.clone(),
        repo_id: repo_id.clone(),
        target_ref: prop1.target_ref.clone(),
        base_commit: prop1.base_commit.clone(),
        proposed_commit: c1.clone(),
        policy_version: 1,
        decision: VoteDecision::Approve,
    };
    let vote_bytes = vote_payload.canonical_bytes().expect("vote bytes");
    let votes = vec![
        ProposalVote {
            payload: vote_payload.clone(),
            signature: sign_bytes(&owner.0, &vote_bytes),
        },
        ProposalVote {
            payload: vote_payload,
            signature: sign_bytes(&m2.0, &vote_bytes),
        },
    ];
    let summary = prop1
        .verify_votes_against_policy(&votes, &v1.payload)
        .expect("votes pass");
    assert_eq!(summary.approvals, 2);

    let update1_payload = prop1.to_ref_update_payload();
    let update1_bytes = update1_payload.canonical_bytes().expect("u1 bytes");
    let update1 = SignedRefUpdate {
        payload: update1_payload,
        approvals: vec![
            sign_bytes(&owner.0, &update1_bytes),
            sign_bytes(&m2.0, &update1_bytes),
        ],
    };
    assert_eq!(update1.verify_transition_from(None, &v1.payload), Ok(()));

    // Advance policy to v2
    let mut v2_payload = v1.payload.clone();
    v2_payload.version = 2;
    v2_payload.prev_policy_hash = Some(v1.policy_hash().expect("v1 hash"));
    let v2_bytes = v2_payload.canonical_bytes().expect("v2 bytes");
    let v2 = SignedPolicyDocument {
        signatures: vec![sign_bytes(&owner.0, &v2_bytes), sign_bytes(&m1.0, &v2_bytes)],
        payload: v2_payload,
    };
    assert_eq!(v2.verify_against_previous(Some(&v1)), Ok(()));

    // Update using v1 fails against v2
    assert_eq!(
        update1.verify_transition_from(None, &v2.payload),
        Err(DomainError::NonConsecutivePolicyVersion {
            expected: 2,
            actual: 1
        })
    );

    // Valid transition commit_1 -> commit_2 under v2
    let c2 = commit("22");
    let mut update2_payload = update1.payload.clone();
    update2_payload.expected_previous_commit = Some(c1.clone());
    update2_payload.new_commit = c2;
    update2_payload.policy_version = 2;
    let update2_bytes = update2_payload.canonical_bytes().expect("u2 bytes");
    let update2 = SignedRefUpdate {
        payload: update2_payload,
        approvals: vec![
            sign_bytes(&m1.0, &update2_bytes),
            sign_bytes(&m2.0, &update2_bytes),
        ],
    };
    assert_eq!(
        update2.verify_transition_from(Some(&c1), &v2.payload),
        Ok(())
    );
}
