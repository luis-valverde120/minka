use std::collections::HashSet;
use serde::{Deserialize, Serialize};

use crate::errors::DomainError;
use crate::identity::{
    ObjectId, ProposalId, PublicKeyHex, RefName, RepoId, SignatureProof, verify_signature,
};
use crate::policy::PolicyPayload;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub proposal_id: ProposalId,
    pub repo_id: RepoId,
    pub target_ref: RefName,
    pub base_commit: Option<ObjectId>,
    pub proposed_commit: ObjectId,
    pub author_public_key: PublicKeyHex,
    pub author_signature: SignatureProof,
}

impl Proposal {
    pub fn author_signing_bytes(&self) -> Result<Vec<u8>, DomainError> {
        #[derive(Serialize)]
        struct ProposalSignView<'a> {
            proposal_id: &'a ProposalId,
            repo_id: &'a RepoId,
            target_ref: &'a RefName,
            base_commit: &'a Option<ObjectId>,
            proposed_commit: &'a ObjectId,
            author_public_key: &'a PublicKeyHex,
        }

        let view = ProposalSignView {
            proposal_id: &self.proposal_id,
            repo_id: &self.repo_id,
            target_ref: &self.target_ref,
            base_commit: &self.base_commit,
            proposed_commit: &self.proposed_commit,
            author_public_key: &self.author_public_key,
        };

        serde_json::to_vec(&view).map_err(|e| DomainError::Serialization(e.to_string()))
    }

    pub fn verify_author_signature(&self) -> Result<(), DomainError> {
        if self.author_signature.signer_public_key != self.author_public_key {
            return Err(DomainError::SignatureVerificationFailed(
                self.author_signature.signer_public_key.clone(),
            ));
        }
        let bytes = self.author_signing_bytes()?;
        verify_signature(&self.author_signature, &bytes)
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
    /// (por ejemplo, 2 de 3 aprobaciones de mantenedores/owner para `main`).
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

        let rule = policy
            .protected_branches
            .get(&self.payload.ref_name)
            .ok_or_else(|| DomainError::UnauthorizedRole(self.payload.ref_name.clone()))?;

        let canonical = self.payload.canonical_bytes()?;
        let mut seen_signers: HashSet<PublicKeyHex> = HashSet::new();
        let mut valid_approvals: usize = 0;

        for approval in &self.approvals {
            if !seen_signers.insert(approval.signer_public_key.clone()) {
                return Err(DomainError::DuplicateSigner(approval.signer_public_key.clone()));
            }

            let role = policy
                .role_of(&approval.signer_public_key)
                .ok_or_else(|| DomainError::UnauthorizedRole(approval.signer_public_key.clone()))?;

            if !rule.is_role_allowed(role) {
                return Err(DomainError::UnauthorizedRole(approval.signer_public_key.clone()));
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
}
