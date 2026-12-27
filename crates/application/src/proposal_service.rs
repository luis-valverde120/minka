use std::collections::HashSet;

use domain::errors::DomainError;
use domain::identity::{
    ObjectId, ProposalId, RefName, RepoId, SignatureProof, council_role_map, parse_verifying_key,
};
use domain::refs_and_proposals::{
    Proposal, ProposalVote, ProposalVotePayload, SignedRefUpdate, VoteDecision,
};
use ports::{KeySigner, P2pTransport, PolicyStore, PortError, RepoStore, TransportProfile};

use crate::errors::ApplicationError;
use crate::policy_service::verify_policy_chain_from_stores;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitProposalRequest {
    pub proposal_id: ProposalId,
    pub repo_id: RepoId,
    pub target_ref: RefName,
    pub base_commit: Option<ObjectId>,
    pub proposed_commit: ObjectId,
    pub profile: TransportProfile,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproveProposalRequest {
    pub repo_id: RepoId,
    pub proposal_id: ProposalId,
    pub ref_update_approvals: Vec<SignatureProof>,
    pub profile: TransportProfile,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproveProposalResult {
    pub vote: ProposalVote,
    pub quorum_reached: bool,
    pub approvals: usize,
    pub required_approvals: usize,
    pub applied_ref_update: Option<SignedRefUpdate>,
}

pub struct ProposalService<R, P, T, S>
where
    R: RepoStore,
    P: PolicyStore,
    T: P2pTransport,
    S: KeySigner,
{
    repo_store: R,
    policy_store: P,
    transport: T,
    signer: S,
}

impl<R, P, T, S> ProposalService<R, P, T, S>
where
    R: RepoStore,
    P: PolicyStore,
    T: P2pTransport,
    S: KeySigner,
{
    pub fn new(repo_store: R, policy_store: P, transport: T, signer: S) -> Self {
        Self {
            repo_store,
            policy_store,
            transport,
            signer,
        }
    }

    async fn sign_checked(
        &self,
        expected_pk: &str,
        expected_bytes: &[u8; 32],
        canonical_bytes: &[u8],
    ) -> Result<SignatureProof, ApplicationError> {
        let signature = self.signer.sign_canonical(canonical_bytes).await?;
        let actual_bytes = parse_verifying_key(&signature.signer_public_key)?.to_bytes();
        if &actual_bytes != expected_bytes {
            return Err(ApplicationError::SignerKeyMismatch {
                expected: expected_pk.to_string(),
                actual: signature.signer_public_key,
            });
        }
        Ok(signature)
    }

    /// Autentica la política vigente, valida la propuesta contra las reglas de rama protegida,
    /// la firma con `KeySigner`, la persiste y solo después la difunde por `P2pTransport`.
    pub async fn submit_proposal(
        &self,
        req: SubmitProposalRequest,
    ) -> Result<Proposal, ApplicationError> {
        let (_identity_doc, current_policy) =
            verify_policy_chain_from_stores(&self.repo_store, &self.policy_store, &req.repo_id)
                .await?;

        let current_tip = self
            .repo_store
            .get_ref_tip(&req.repo_id, &req.target_ref)
            .await?;
        if current_tip != req.base_commit {
            return Err(DomainError::Serialization(
                "proposal base_commit does not match current ref tip".into(),
            )
            .into());
        }

        let author_pk = self.signer.public_key().await?;
        let author_bytes = parse_verifying_key(&author_pk)?.to_bytes();

        let mut proposal = Proposal {
            proposal_id: req.proposal_id,
            repo_id: req.repo_id,
            target_ref: req.target_ref,
            base_commit: req.base_commit,
            proposed_commit: req.proposed_commit,
            policy_version: current_policy.payload.version,
            author_public_key: author_pk.clone(),
            author_signature: SignatureProof {
                signer_public_key: author_pk.clone(),
                signature_hex: "00".repeat(64),
            },
        };

        proposal.validate_structure()?;
        let signing_bytes = proposal.author_signing_bytes()?;
        proposal.author_signature = self
            .sign_checked(&author_pk, &author_bytes, &signing_bytes)
            .await?;

        proposal.verify_against_policy(&current_policy.payload)?;

        self.repo_store.save_proposal(&proposal).await?;
        self.transport
            .broadcast_proposal(&proposal, req.profile)
            .await?;

        Ok(proposal)
    }

    /// Carga la propuesta y la política vigente autenticada, valida autoridad y unicidad del voto
    /// por bytes decodificados, persiste el estado y aplica la actualización de referencia solo si
    /// se alcanza el quórum requerido.
    pub async fn approve_proposal(
        &self,
        req: ApproveProposalRequest,
    ) -> Result<ApproveProposalResult, ApplicationError> {
        let (_identity_doc, current_policy) =
            verify_policy_chain_from_stores(&self.repo_store, &self.policy_store, &req.repo_id)
                .await?;

        let proposal = self
            .repo_store
            .get_proposal(&req.repo_id, &req.proposal_id)
            .await?
            .ok_or_else(|| ApplicationError::ProposalNotFound {
                repo_id: req.repo_id.clone(),
                proposal_id: req.proposal_id.clone(),
            })?;

        proposal.verify_against_policy(&current_policy.payload)?;

        let rule = current_policy
            .payload
            .protected_branches
            .get(&proposal.target_ref)
            .ok_or_else(|| DomainError::UnauthorizedRole(proposal.target_ref.clone()))?;
        let roles = council_role_map(&current_policy.payload.council)?;

        let voter_pk = self.signer.public_key().await?;
        let voter_bytes = parse_verifying_key(&voter_pk)?.to_bytes();

        let voter_role = roles
            .get(&voter_bytes)
            .copied()
            .ok_or_else(|| DomainError::UnauthorizedRole(voter_pk.clone()))?;
        if !rule.is_role_allowed(voter_role) {
            return Err(DomainError::UnauthorizedRole(voter_pk).into());
        }

        let existing_votes = self
            .repo_store
            .list_proposal_votes(&req.repo_id, &req.proposal_id)
            .await?;

        let mut seen_voters: HashSet<[u8; 32]> = HashSet::with_capacity(existing_votes.len());
        for existing in &existing_votes {
            let key_bytes = parse_verifying_key(&existing.signature.signer_public_key)?.to_bytes();
            if !seen_voters.insert(key_bytes) {
                return Err(DomainError::DuplicateSigner(
                    existing.signature.signer_public_key.clone(),
                )
                .into());
            }
        }
        if !seen_voters.insert(voter_bytes) {
            return Err(DomainError::DuplicateSigner(voter_pk).into());
        }

        let vote_payload = ProposalVotePayload {
            proposal_id: proposal.proposal_id.clone(),
            repo_id: proposal.repo_id.clone(),
            target_ref: proposal.target_ref.clone(),
            base_commit: proposal.base_commit.clone(),
            proposed_commit: proposal.proposed_commit.clone(),
            policy_version: current_policy.payload.version,
            decision: VoteDecision::Approve,
        };
        let vote_bytes = vote_payload.canonical_bytes()?;
        let vote_sig = self
            .sign_checked(&voter_pk, &voter_bytes, &vote_bytes)
            .await?;
        let vote = ProposalVote {
            payload: vote_payload,
            signature: vote_sig,
        };
        vote.verify_signature()?;

        let mut all_votes = Vec::with_capacity(existing_votes.len() + 1);
        all_votes.extend(existing_votes);
        all_votes.push(vote.clone());

        let expected_policy_hash = current_policy.policy_hash()?;

        match proposal.verify_votes_against_policy(&all_votes, &current_policy.payload) {
            Err(DomainError::InsufficientApprovals { required, actual }) => {
                self.repo_store
                    .record_vote_and_apply_ref_atomic(&expected_policy_hash, &vote, None)
                    .await
                    .map_err(|err| match err {
                        PortError::PolicyChanged {
                            expected_policy_hash,
                        } => ApplicationError::ConcurrentPolicyRotation {
                            repo_id: req.repo_id.clone(),
                            expected_policy_hash,
                        },
                        other => ApplicationError::Port(other),
                    })?;

                self.transport
                    .broadcast_proposal_vote(&vote, req.profile)
                    .await?;

                Ok(ApproveProposalResult {
                    vote,
                    quorum_reached: false,
                    approvals: actual,
                    required_approvals: required,
                    applied_ref_update: None,
                })
            }
            Err(err) => Err(err.into()),
            Ok(summary) => {
                let ref_payload = proposal.to_ref_update_payload();
                let ref_bytes = ref_payload.canonical_bytes()?;
                let local_ref_sig = self
                    .sign_checked(&voter_pk, &voter_bytes, &ref_bytes)
                    .await?;

                let mut approvals = Vec::with_capacity(1 + req.ref_update_approvals.len());
                approvals.push(local_ref_sig);
                approvals.extend(req.ref_update_approvals);

                let signed_update = SignedRefUpdate {
                    payload: ref_payload,
                    approvals,
                };

                let current_tip = self
                    .repo_store
                    .get_ref_tip(&req.repo_id, &proposal.target_ref)
                    .await?;
                signed_update
                    .verify_transition_from(current_tip.as_deref(), &current_policy.payload)?;

                self.repo_store
                    .record_vote_and_apply_ref_atomic(
                        &expected_policy_hash,
                        &vote,
                        Some(&signed_update),
                    )
                    .await
                    .map_err(|err| match err {
                        PortError::PolicyChanged {
                            expected_policy_hash,
                        } => ApplicationError::ConcurrentPolicyRotation {
                            repo_id: req.repo_id.clone(),
                            expected_policy_hash,
                        },
                        other => ApplicationError::Port(other),
                    })?;

                self.transport
                    .broadcast_proposal_vote(&vote, req.profile)
                    .await?;
                self.transport
                    .broadcast_ref_update(&signed_update, req.profile)
                    .await?;

                Ok(ApproveProposalResult {
                    vote,
                    quorum_reached: true,
                    approvals: summary.approvals,
                    required_approvals: summary.required_approvals,
                    applied_ref_update: Some(signed_update),
                })
            }
        }
    }
}
