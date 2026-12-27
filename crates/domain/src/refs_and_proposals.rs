use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::errors::DomainError;
use crate::identity::{
    ObjectId, ProposalId, PublicKeyHex, RefName, RepoId, Role, SignatureProof, parse_verifying_key,
    verify_signature,
};
use crate::policy::PolicyPayload;

/// Valida que una referencia Git tenga formato seguro y canónico bajo `refs/`.
pub fn validate_ref_name(ref_name: &str) -> Result<(), DomainError> {
    let invalid = || DomainError::Serialization(format!("invalid git ref name: {ref_name}"));

    if ref_name.is_empty()
        || !ref_name.starts_with("refs/")
        || ref_name.ends_with('/')
        || ref_name.ends_with('.')
        || ref_name.contains("//")
        || ref_name.contains("..")
        || ref_name.contains("@{")
    {
        return Err(invalid());
    }

    if ref_name.bytes().any(|b| {
        b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
    }) {
        return Err(invalid());
    }

    for segment in ref_name.split('/') {
        if segment.is_empty() || segment.starts_with('.') || segment.ends_with(".lock") {
            return Err(invalid());
        }
    }

    Ok(())
}

/// Valida que un identificador de objeto Git sea SHA-1 (40) o SHA-256 (64) en hex minúscula.
pub fn validate_object_id(oid: &str) -> Result<(), DomainError> {
    let is_valid_len = oid.len() == 40 || oid.len() == 64;
    let is_lower_hex = oid
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));

    if !is_valid_len || !is_lower_hex {
        return Err(DomainError::Serialization(format!(
            "invalid git object id: {oid}"
        )));
    }

    Ok(())
}

fn build_authority_roles(policy: &PolicyPayload) -> Result<HashMap<[u8; 32], Role>, DomainError> {
    policy.validate_structure()?;

    let mut roles: HashMap<[u8; 32], Role> = HashMap::new();
    for member in &policy.council {
        let key_bytes = parse_verifying_key(&member.public_key)?.to_bytes();
        if roles.insert(key_bytes, member.role).is_some() {
            return Err(DomainError::DuplicateSigner(member.public_key.clone()));
        }
    }

    Ok(roles)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoteDecision {
    Approve,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalVotePayload {
    pub proposal_id: ProposalId,
    pub repo_id: RepoId,
    pub target_ref: RefName,
    pub base_commit: Option<ObjectId>,
    pub proposed_commit: ObjectId,
    pub policy_version: u64,
    pub decision: VoteDecision,
}

impl ProposalVotePayload {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, DomainError> {
        serde_json::to_vec(self).map_err(|e| DomainError::Serialization(e.to_string()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalVote {
    pub payload: ProposalVotePayload,
    pub signature: SignatureProof,
}

impl ProposalVote {
    pub fn verify_signature(&self) -> Result<(), DomainError> {
        let bytes = self.payload.canonical_bytes()?;
        verify_signature(&self.signature, &bytes)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalApprovalSummary {
    pub approvals: usize,
    pub rejections: usize,
    pub required_approvals: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub proposal_id: ProposalId,
    pub repo_id: RepoId,
    pub target_ref: RefName,
    pub base_commit: Option<ObjectId>,
    pub proposed_commit: ObjectId,
    pub policy_version: u64,
    pub author_public_key: PublicKeyHex,
    pub author_signature: SignatureProof,
}

impl Proposal {
    pub fn validate_structure(&self) -> Result<(), DomainError> {
        if self.proposal_id.trim().is_empty() {
            return Err(DomainError::Serialization(
                "proposal_id cannot be empty".into(),
            ));
        }

        if self.repo_id.trim().is_empty() {
            return Err(DomainError::Serialization("repo_id cannot be empty".into()));
        }

        validate_ref_name(&self.target_ref)?;
        validate_object_id(&self.proposed_commit)?;

        if let Some(base) = &self.base_commit {
            validate_object_id(base)?;
            if base == &self.proposed_commit {
                return Err(DomainError::Serialization(
                    "proposal transition is a no-op (base_commit equals proposed_commit)".into(),
                ));
            }
        }

        Ok(())
    }

    pub fn author_signing_bytes(&self) -> Result<Vec<u8>, DomainError> {
        #[derive(Serialize)]
        struct ProposalSignView<'a> {
            proposal_id: &'a ProposalId,
            repo_id: &'a RepoId,
            target_ref: &'a RefName,
            base_commit: &'a Option<ObjectId>,
            proposed_commit: &'a ObjectId,
            policy_version: u64,
            author_public_key: &'a PublicKeyHex,
        }

        let view = ProposalSignView {
            proposal_id: &self.proposal_id,
            repo_id: &self.repo_id,
            target_ref: &self.target_ref,
            base_commit: &self.base_commit,
            proposed_commit: &self.proposed_commit,
            policy_version: self.policy_version,
            author_public_key: &self.author_public_key,
        };

        serde_json::to_vec(&view).map_err(|e| DomainError::Serialization(e.to_string()))
    }

    pub fn verify_author_signature(&self) -> Result<(), DomainError> {
        self.validate_structure()?;

        let author_key = parse_verifying_key(&self.author_public_key)?.to_bytes();
        let signer_key = parse_verifying_key(&self.author_signature.signer_public_key)?.to_bytes();

        if author_key != signer_key {
            return Err(DomainError::SignatureVerificationFailed(
                self.author_signature.signer_public_key.clone(),
            ));
        }

        let bytes = self.author_signing_bytes()?;
        verify_signature(&self.author_signature, &bytes)
    }

    /// Verifica que la propuesta sea consistente con el repositorio, la versión de política,
    /// la rama protegida y una firma válida de un miembro del concilio vigente.
    pub fn verify_against_policy(&self, policy: &PolicyPayload) -> Result<(), DomainError> {
        if self.repo_id != policy.repo_id {
            return Err(DomainError::RepoIdMismatch);
        }

        if self.policy_version != policy.version {
            return Err(DomainError::NonConsecutivePolicyVersion {
                expected: policy.version,
                actual: self.policy_version,
            });
        }

        let roles = build_authority_roles(policy)?;
        if !policy.protected_branches.contains_key(&self.target_ref) {
            return Err(DomainError::UnauthorizedRole(self.target_ref.clone()));
        }

        self.verify_author_signature()?;

        let author_key = parse_verifying_key(&self.author_public_key)?.to_bytes();
        if !roles.contains_key(&author_key) {
            return Err(DomainError::UnauthorizedRole(
                self.author_public_key.clone(),
            ));
        }

        Ok(())
    }

    /// Valida los votos de la propuesta contra la política vigente y exige el quórum mínimo.
    pub fn verify_votes_against_policy(
        &self,
        votes: &[ProposalVote],
        policy: &PolicyPayload,
    ) -> Result<ProposalApprovalSummary, DomainError> {
        self.verify_against_policy(policy)?;
        let roles = build_authority_roles(policy)?;
        let rule = policy
            .protected_branches
            .get(&self.target_ref)
            .ok_or_else(|| DomainError::UnauthorizedRole(self.target_ref.clone()))?;

        let mut seen_voters: HashSet<[u8; 32]> = HashSet::new();
        let mut approvals: usize = 0;
        let mut rejections: usize = 0;

        for vote in votes {
            if vote.payload.repo_id != policy.repo_id {
                return Err(DomainError::RepoIdMismatch);
            }

            if vote.payload.policy_version != policy.version {
                return Err(DomainError::NonConsecutivePolicyVersion {
                    expected: policy.version,
                    actual: vote.payload.policy_version,
                });
            }

            if vote.payload.proposal_id != self.proposal_id
                || vote.payload.target_ref != self.target_ref
                || vote.payload.base_commit != self.base_commit
                || vote.payload.proposed_commit != self.proposed_commit
            {
                return Err(DomainError::Serialization(
                    "vote payload does not match proposal".into(),
                ));
            }

            let voter_key = parse_verifying_key(&vote.signature.signer_public_key)?.to_bytes();
            if !seen_voters.insert(voter_key) {
                return Err(DomainError::DuplicateSigner(
                    vote.signature.signer_public_key.clone(),
                ));
            }

            let role = roles
                .get(&voter_key)
                .copied()
                .ok_or_else(|| DomainError::UnauthorizedRole(vote.signature.signer_public_key.clone()))?;

            if !rule.is_role_allowed(role) {
                return Err(DomainError::UnauthorizedRole(
                    vote.signature.signer_public_key.clone(),
                ));
            }

            vote.verify_signature()?;

            match vote.payload.decision {
                VoteDecision::Approve => approvals += 1,
                VoteDecision::Reject => rejections += 1,
            }
        }

        if approvals < rule.min_approvals {
            return Err(DomainError::InsufficientApprovals {
                required: rule.min_approvals,
                actual: approvals,
            });
        }

        Ok(ProposalApprovalSummary {
            approvals,
            rejections,
            required_approvals: rule.min_approvals,
        })
    }

    pub fn to_ref_update_payload(&self) -> RefUpdatePayload {
        RefUpdatePayload {
            repo_id: self.repo_id.clone(),
            ref_name: self.target_ref.clone(),
            expected_previous_commit: self.base_commit.clone(),
            new_commit: self.proposed_commit.clone(),
            policy_version: self.policy_version,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefUpdatePayload {
    pub repo_id: RepoId,
    pub ref_name: RefName,
    pub expected_previous_commit: Option<ObjectId>,
    pub new_commit: ObjectId,
    pub policy_version: u64,
}

impl RefUpdatePayload {
    pub fn validate_transition(&self) -> Result<(), DomainError> {
        if self.repo_id.trim().is_empty() {
            return Err(DomainError::Serialization("repo_id cannot be empty".into()));
        }

        validate_ref_name(&self.ref_name)?;
        validate_object_id(&self.new_commit)?;

        if let Some(prev) = &self.expected_previous_commit {
            validate_object_id(prev)?;
            if prev == &self.new_commit {
                return Err(DomainError::Serialization(
                    "ref update transition is a no-op (expected_previous_commit equals new_commit)"
                        .into(),
                ));
            }
        }

        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, DomainError> {
        serde_json::to_vec(self).map_err(|e| DomainError::Serialization(e.to_string()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRefUpdate {
    pub payload: RefUpdatePayload,
    pub approvals: Vec<SignatureProof>,
}

impl SignedRefUpdate {
    /// Valida que la actualización de referencia cumpla la política vigente del concilio
    /// (por ejemplo, 2 de 3 aprobaciones de mantenedores/owner para `refs/heads/main`).
    pub fn verify_against_policy(&self, policy: &PolicyPayload) -> Result<(), DomainError> {
        if self.payload.repo_id != policy.repo_id {
            return Err(DomainError::RepoIdMismatch);
        }

        if self.payload.policy_version != policy.version {
            return Err(DomainError::NonConsecutivePolicyVersion {
                expected: policy.version,
                actual: self.payload.policy_version,
            });
        }

        self.payload.validate_transition()?;
        let roles = build_authority_roles(policy)?;

        let rule = policy
            .protected_branches
            .get(&self.payload.ref_name)
            .ok_or_else(|| DomainError::UnauthorizedRole(self.payload.ref_name.clone()))?;

        let canonical = self.payload.canonical_bytes()?;
        let mut seen_signers: HashSet<[u8; 32]> = HashSet::new();
        let mut valid_approvals: usize = 0;

        for approval in &self.approvals {
            let key_bytes = parse_verifying_key(&approval.signer_public_key)?.to_bytes();

            if !seen_signers.insert(key_bytes) {
                return Err(DomainError::DuplicateSigner(
                    approval.signer_public_key.clone(),
                ));
            }

            let role = roles
                .get(&key_bytes)
                .copied()
                .ok_or_else(|| DomainError::UnauthorizedRole(approval.signer_public_key.clone()))?;

            if !rule.is_role_allowed(role) {
                return Err(DomainError::UnauthorizedRole(
                    approval.signer_public_key.clone(),
                ));
            }

            verify_signature(approval, &canonical)?;
            valid_approvals += 1;
        }

        if valid_approvals < rule.min_approvals {
            return Err(DomainError::InsufficientApprovals {
                required: rule.min_approvals,
                actual: valid_approvals,
            });
        }

        Ok(())
    }

    /// Verifica además que el puntero previo esperado coincida exactamente con la punta actual.
    pub fn verify_transition_from(
        &self,
        current_tip: Option<&str>,
        policy: &PolicyPayload,
    ) -> Result<(), DomainError> {
        if self.payload.expected_previous_commit.as_deref() != current_tip {
            return Err(DomainError::Serialization(
                "stale ref update: expected_previous_commit does not match current tip".into(),
            ));
        }

        self.verify_against_policy(policy)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ed25519_dalek::{Signer, SigningKey};

    use crate::identity::CouncilMember;
    use crate::policy::QuorumRule;

    use super::*;

    struct TestCouncil {
        owner: (SigningKey, String),
        m1: (SigningKey, String),
        _m2: (SigningKey, String),
        contrib: (SigningKey, String),
        policy: PolicyPayload,
    }

    fn keypair(seed: u8) -> (SigningKey, String) {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let pk = hex::encode(sk.verifying_key().to_bytes());
        (sk, pk)
    }

    fn commit(fill: &str) -> String {
        fill.repeat(20)
    }

    fn make_council() -> TestCouncil {
        let owner = keypair(1);
        let m1 = keypair(2);
        let m2 = keypair(3);
        let contrib = keypair(4);

        let mut protected_branches = BTreeMap::new();
        protected_branches.insert(
            "refs/heads/main".into(),
            QuorumRule {
                min_approvals: 2,
                allowed_roles: vec![Role::Owner, Role::Maintainer],
            },
        );

        let policy = PolicyPayload {
            version: 1,
            repo_id: "repo-1".into(),
            prev_policy_hash: None,
            council: vec![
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
            ],
            protected_branches,
            policy_change_rule: QuorumRule {
                min_approvals: 2,
                allowed_roles: vec![Role::Owner, Role::Maintainer],
            },
        };

        TestCouncil {
            owner,
            m1,
            _m2: m2,
            contrib,
            policy,
        }
    }

    fn sign_bytes(key: &SigningKey, bytes: &[u8]) -> SignatureProof {
        let sig = key.sign(bytes);
        SignatureProof {
            signer_public_key: hex::encode(key.verifying_key().to_bytes()),
            signature_hex: hex::encode(sig.to_bytes()),
        }
    }

    fn make_proposal(
        author: &(SigningKey, String),
        base: Option<String>,
        proposed: String,
    ) -> Proposal {
        let mut proposal = Proposal {
            proposal_id: "prop-1".into(),
            repo_id: "repo-1".into(),
            target_ref: "refs/heads/main".into(),
            base_commit: base,
            proposed_commit: proposed,
            policy_version: 1,
            author_public_key: author.1.clone(),
            author_signature: SignatureProof {
                signer_public_key: author.1.clone(),
                signature_hex: "00".repeat(64),
            },
        };
        let bytes = proposal.author_signing_bytes().expect("signing bytes");
        proposal.author_signature = sign_bytes(&author.0, &bytes);
        proposal
    }

    fn make_vote(proposal: &Proposal, voter: &(SigningKey, String), decision: VoteDecision) -> ProposalVote {
        let payload = ProposalVotePayload {
            proposal_id: proposal.proposal_id.clone(),
            repo_id: proposal.repo_id.clone(),
            target_ref: proposal.target_ref.clone(),
            base_commit: proposal.base_commit.clone(),
            proposed_commit: proposal.proposed_commit.clone(),
            policy_version: proposal.policy_version,
            decision,
        };
        let bytes = payload.canonical_bytes().expect("vote bytes");
        ProposalVote {
            payload,
            signature: sign_bytes(&voter.0, &bytes),
        }
    }

    fn make_ref_update(
        payload: RefUpdatePayload,
        signers: &[&(SigningKey, String)],
    ) -> SignedRefUpdate {
        let bytes = payload.canonical_bytes().expect("ref update bytes");
        SignedRefUpdate {
            payload,
            approvals: signers.iter().map(|k| sign_bytes(&k.0, &bytes)).collect(),
        }
    }

    #[test]
    fn validate_ref_name_and_object_id_rules() {
        assert_eq!(validate_ref_name("refs/heads/main"), Ok(()));
        assert_eq!(validate_ref_name("refs/tags/v1.0.0"), Ok(()));

        for bad in [
            "",
            "main",
            "refs/",
            "refs/heads/",
            "refs//heads/main",
            "refs/heads/a..b",
            "refs/heads/a@{0}",
            "refs/heads/bad name",
            "refs/heads/.hidden",
            "refs/heads/main.",
            "refs/heads/main.lock",
            "refs/heads/a~1",
            "refs/heads/a^2",
        ] {
            assert!(
                matches!(validate_ref_name(bad), Err(DomainError::Serialization(_))),
                "expected invalid ref name for {bad:?}"
            );
        }

        let sha1 = "a".repeat(40);
        let sha256 = "b".repeat(64);
        assert_eq!(validate_object_id(&sha1), Ok(()));
        assert_eq!(validate_object_id(&sha256), Ok(()));

        for bad in ["", "a".repeat(39).as_str(), "A".repeat(40).as_str(), "z".repeat(40).as_str()] {
            assert!(matches!(
                validate_object_id(bad),
                Err(DomainError::Serialization(_))
            ));
        }
    }

    #[test]
    fn valid_proposal_and_votes_and_ref_update() {
        let ctx = make_council();
        let proposal = make_proposal(&ctx.contrib, Some(commit("11")), commit("22"));

        let votes = vec![
            make_vote(&proposal, &ctx.owner, VoteDecision::Approve),
            make_vote(&proposal, &ctx.m1, VoteDecision::Approve),
        ];

        let summary = proposal
            .verify_votes_against_policy(&votes, &ctx.policy)
            .expect("quorum should pass");
        assert_eq!(
            summary,
            ProposalApprovalSummary {
                approvals: 2,
                rejections: 0,
                required_approvals: 2,
            }
        );

        let update = make_ref_update(proposal.to_ref_update_payload(), &[&ctx.owner, &ctx.m1]);
        let prev = commit("11");
        assert_eq!(update.verify_transition_from(Some(&prev), &ctx.policy), Ok(()));
    }

    #[test]
    fn proposal_rejects_invalid_structure_and_author_mismatch() {
        let ctx = make_council();

        let noop = make_proposal(&ctx.owner, Some(commit("aa")), commit("aa"));
        assert!(matches!(
            noop.verify_against_policy(&ctx.policy),
            Err(DomainError::Serialization(_))
        ));

        let mut wrong_signer = make_proposal(&ctx.owner, None, commit("bb"));
        let bytes = wrong_signer.author_signing_bytes().expect("bytes");
        wrong_signer.author_signature = sign_bytes(&ctx.m1.0, &bytes);
        assert_eq!(
            wrong_signer.verify_author_signature(),
            Err(DomainError::SignatureVerificationFailed(ctx.m1.1.clone()))
        );

        let outsider = keypair(99);
        let outsider_prop = make_proposal(&outsider, None, commit("cc"));
        assert_eq!(
            outsider_prop.verify_against_policy(&ctx.policy),
            Err(DomainError::UnauthorizedRole(outsider.1))
        );

        let mut unprotected = make_proposal(&ctx.owner, None, commit("dd"));
        unprotected.target_ref = "refs/heads/feature".into();
        let bytes = unprotected.author_signing_bytes().expect("bytes");
        unprotected.author_signature = sign_bytes(&ctx.owner.0, &bytes);
        assert_eq!(
            unprotected.verify_against_policy(&ctx.policy),
            Err(DomainError::UnauthorizedRole("refs/heads/feature".into()))
        );
    }

    #[test]
    fn votes_reject_duplicates_unauthorized_rejections_and_mismatches() {
        let ctx = make_council();
        let proposal = make_proposal(&ctx.owner, None, commit("22"));

        // Duplicate voter
        let dup_vote = make_vote(&proposal, &ctx.owner, VoteDecision::Approve);
        assert_eq!(
            proposal.verify_votes_against_policy(&[dup_vote.clone(), dup_vote], &ctx.policy),
            Err(DomainError::DuplicateSigner(ctx.owner.1.clone()))
        );

        // Contributor cannot vote for protected main branch
        let contrib_vote = make_vote(&proposal, &ctx.contrib, VoteDecision::Approve);
        let owner_vote = make_vote(&proposal, &ctx.owner, VoteDecision::Approve);
        assert_eq!(
            proposal.verify_votes_against_policy(&[owner_vote.clone(), contrib_vote], &ctx.policy),
            Err(DomainError::UnauthorizedRole(ctx.contrib.1.clone()))
        );

        // Reject vote does not count toward approvals
        let reject_vote = make_vote(&proposal, &ctx.m1, VoteDecision::Reject);
        assert_eq!(
            proposal.verify_votes_against_policy(&[owner_vote.clone(), reject_vote], &ctx.policy),
            Err(DomainError::InsufficientApprovals {
                required: 2,
                actual: 1
            })
        );

        // Mismatched vote payload
        let other_proposal = make_proposal(&ctx.owner, None, commit("33"));
        let mismatched_vote = make_vote(&other_proposal, &ctx.m1, VoteDecision::Approve);
        assert!(matches!(
            proposal.verify_votes_against_policy(&[owner_vote, mismatched_vote], &ctx.policy),
            Err(DomainError::Serialization(_))
        ));
    }

    #[test]
    fn ref_update_rejects_stale_tip_wrong_repo_version_duplicates_and_bad_sig() {
        let ctx = make_council();
        let payload = RefUpdatePayload {
            repo_id: "repo-1".into(),
            ref_name: "refs/heads/main".into(),
            expected_previous_commit: Some(commit("11")),
            new_commit: commit("22"),
            policy_version: 1,
        };
        let update = make_ref_update(payload.clone(), &[&ctx.owner, &ctx.m1]);

        let stale = commit("99");
        assert!(matches!(
            update.verify_transition_from(Some(&stale), &ctx.policy),
            Err(DomainError::Serialization(_))
        ));

        let mut wrong_repo = payload.clone();
        wrong_repo.repo_id = "repo-2".into();
        let wrong_repo_update = make_ref_update(wrong_repo, &[&ctx.owner, &ctx.m1]);
        assert_eq!(
            wrong_repo_update.verify_against_policy(&ctx.policy),
            Err(DomainError::RepoIdMismatch)
        );

        let mut wrong_ver = payload.clone();
        wrong_ver.policy_version = 2;
        let wrong_ver_update = make_ref_update(wrong_ver, &[&ctx.owner, &ctx.m1]);
        assert_eq!(
            wrong_ver_update.verify_against_policy(&ctx.policy),
            Err(DomainError::NonConsecutivePolicyVersion {
                expected: 1,
                actual: 2
            })
        );

        let dup_update = make_ref_update(payload.clone(), &[&ctx.owner, &ctx.owner]);
        assert_eq!(
            dup_update.verify_against_policy(&ctx.policy),
            Err(DomainError::DuplicateSigner(ctx.owner.1.clone()))
        );

        let mut bad_sig_update = make_ref_update(payload, &[&ctx.owner, &ctx.m1]);
        let mut sig_bytes = hex::decode(&bad_sig_update.approvals[1].signature_hex).expect("hex");
        sig_bytes[0] ^= 0x01;
        bad_sig_update.approvals[1].signature_hex = hex::encode(sig_bytes);
        assert_eq!(
            bad_sig_update.verify_against_policy(&ctx.policy),
            Err(DomainError::SignatureVerificationFailed(ctx.m1.1.clone()))
        );
    }

    #[test]
    fn votes_reject_replayed_base_bad_sig_outsider_wrong_repo_and_wrong_version() {
        let ctx = make_council();
        let original = make_proposal(&ctx.owner, Some(commit("11")), commit("22"));
        let owner_vote = make_vote(&original, &ctx.owner, VoteDecision::Approve);
        let m1_vote = make_vote(&original, &ctx.m1, VoteDecision::Approve);

        // Same proposal_id/target_ref/proposed_commit/policy_version, different base_commit
        let rebased = make_proposal(&ctx.owner, Some(commit("33")), commit("22"));
        assert!(matches!(
            rebased.verify_votes_against_policy(&[owner_vote.clone(), m1_vote.clone()], &ctx.policy),
            Err(DomainError::Serialization(_))
        ));

        // Altered vote signature
        let mut altered_vote = m1_vote;
        let mut sig_bytes = hex::decode(&altered_vote.signature.signature_hex).expect("hex");
        sig_bytes[0] ^= 0x01;
        altered_vote.signature.signature_hex = hex::encode(sig_bytes);
        assert_eq!(
            original.verify_votes_against_policy(&[owner_vote.clone(), altered_vote], &ctx.policy),
            Err(DomainError::SignatureVerificationFailed(ctx.m1.1.clone()))
        );

        // Outsider voter
        let outsider = keypair(77);
        let outsider_vote = make_vote(&original, &outsider, VoteDecision::Approve);
        assert_eq!(
            original.verify_votes_against_policy(&[owner_vote.clone(), outsider_vote], &ctx.policy),
            Err(DomainError::UnauthorizedRole(outsider.1))
        );

        // Wrong repo_id in vote
        let wrong_repo_payload = ProposalVotePayload {
            repo_id: "repo-2".into(),
            ..owner_vote.payload.clone()
        };
        let wrong_repo_bytes = wrong_repo_payload.canonical_bytes().expect("bytes");
        let wrong_repo_vote = ProposalVote {
            payload: wrong_repo_payload,
            signature: sign_bytes(&ctx.m1.0, &wrong_repo_bytes),
        };
        assert_eq!(
            original.verify_votes_against_policy(&[owner_vote.clone(), wrong_repo_vote], &ctx.policy),
            Err(DomainError::RepoIdMismatch)
        );

        // Wrong policy_version in vote
        let wrong_ver_payload = ProposalVotePayload {
            policy_version: 2,
            ..owner_vote.payload.clone()
        };
        let wrong_ver_bytes = wrong_ver_payload.canonical_bytes().expect("bytes");
        let wrong_ver_vote = ProposalVote {
            payload: wrong_ver_payload,
            signature: sign_bytes(&ctx.m1.0, &wrong_ver_bytes),
        };
        assert_eq!(
            original.verify_votes_against_policy(&[owner_vote, wrong_ver_vote], &ctx.policy),
            Err(DomainError::NonConsecutivePolicyVersion {
                expected: 1,
                actual: 2
            })
        );
    }

    #[test]
    fn ref_update_rejects_insufficient_quorum_forbidden_role_noop_and_none_some_mismatch() {
        let ctx = make_council();
        let payload = RefUpdatePayload {
            repo_id: "repo-1".into(),
            ref_name: "refs/heads/main".into(),
            expected_previous_commit: Some(commit("11")),
            new_commit: commit("22"),
            policy_version: 1,
        };

        // Insufficient approvals
        let one_approval = make_ref_update(payload.clone(), &[&ctx.owner]);
        assert_eq!(
            one_approval.verify_against_policy(&ctx.policy),
            Err(DomainError::InsufficientApprovals {
                required: 2,
                actual: 1
            })
        );

        // Forbidden role (Contributor)
        let forbidden_role = make_ref_update(payload.clone(), &[&ctx.owner, &ctx.contrib]);
        assert_eq!(
            forbidden_role.verify_against_policy(&ctx.policy),
            Err(DomainError::UnauthorizedRole(ctx.contrib.1.clone()))
        );

        // No-op transition
        let noop_payload = RefUpdatePayload {
            expected_previous_commit: Some(commit("22")),
            new_commit: commit("22"),
            ..payload.clone()
        };
        let noop_update = make_ref_update(noop_payload, &[&ctx.owner, &ctx.m1]);
        assert!(matches!(
            noop_update.verify_against_policy(&ctx.policy),
            Err(DomainError::Serialization(_))
        ));

        // Update expects Some(tip), current_tip is None
        let some_update = make_ref_update(payload.clone(), &[&ctx.owner, &ctx.m1]);
        assert!(matches!(
            some_update.verify_transition_from(None, &ctx.policy),
            Err(DomainError::Serialization(_))
        ));

        // Update expects None, current_tip is Some(tip)
        let none_payload = RefUpdatePayload {
            expected_previous_commit: None,
            ..payload
        };
        let none_update = make_ref_update(none_payload, &[&ctx.owner, &ctx.m1]);
        let current_tip = commit("11");
        assert!(matches!(
            none_update.verify_transition_from(Some(&current_tip), &ctx.policy),
            Err(DomainError::Serialization(_))
        ));
    }
}
