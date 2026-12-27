use std::collections::{HashMap, HashSet};
use serde::{Deserialize, Serialize};

use crate::errors::DomainError;
use crate::identity::{
    sha256_hex, CouncilMember, HashHex, PublicKeyHex, RefName, RepoId, Role, SignatureProof,
    verify_signature,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumRule {
    pub min_approvals: usize,
    pub allowed_roles: Vec<Role>,
}

impl QuorumRule {
    pub fn is_role_allowed(&self, role: Role) -> bool {
        self.allowed_roles.contains(&role)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPayload {
    pub version: u64,
    pub repo_id: RepoId,
    pub prev_policy_hash: Option<HashHex>,
    pub council: Vec<CouncilMember>,
    pub protected_branches: HashMap<RefName, QuorumRule>,
    pub policy_change_rule: QuorumRule,
}

impl PolicyPayload {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, DomainError> {
        serde_json::to_vec(self).map_err(|e| DomainError::Serialization(e.to_string()))
    }

    pub fn compute_hash(&self) -> Result<HashHex, DomainError> {
        let bytes = self.canonical_bytes()?;
        Ok(sha256_hex(&bytes))
    }

    pub fn role_of(&self, public_key: &str) -> Option<Role> {
        self.council
            .iter()
            .find(|m| m.public_key == public_key)
            .map(|m| m.role)
    }

    pub fn validate_structure(&self) -> Result<(), DomainError> {
        if self.council.is_empty() {
            return Err(DomainError::EmptyCouncil);
        }

        if self.version == 1 {
            if self.prev_policy_hash.is_some() {
                return Err(DomainError::GenesisMustNotHavePrevHash);
            }
        } else if self.prev_policy_hash.is_none() {
            return Err(DomainError::MissingPrevPolicyHash);
        }

        let eligible_policy_members = self
            .council
            .iter()
            .filter(|m| self.policy_change_rule.is_role_allowed(m.role))
            .count();

        if self.policy_change_rule.min_approvals == 0
            || self.policy_change_rule.min_approvals > eligible_policy_members
        {
            return Err(DomainError::InvalidQuorumThreshold {
                required: self.policy_change_rule.min_approvals,
                eligible: eligible_policy_members,
            });
        }

        for rule in self.protected_branches.values() {
            let eligible = self
                .council
                .iter()
                .filter(|m| rule.is_role_allowed(m.role))
                .count();
            if rule.min_approvals == 0 || rule.min_approvals > eligible {
                return Err(DomainError::InvalidQuorumThreshold {
                    required: rule.min_approvals,
                    eligible,
                });
            }
        }

        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPolicyDocument {
    pub payload: PolicyPayload,
    pub signatures: Vec<SignatureProof>,
}

impl SignedPolicyDocument {
    pub fn policy_hash(&self) -> Result<HashHex, DomainError> {
        self.payload.compute_hash()
    }

    /// Valida una política frente a la política anterior vigente (o `None` si es versión 1).
    pub fn verify_against_previous(
        &self,
        previous: Option<&SignedPolicyDocument>,
    ) -> Result<(), DomainError> {
        self.payload.validate_structure()?;

        let canonical = self.payload.canonical_bytes()?;
        let mut seen_signers: HashSet<PublicKeyHex> = HashSet::new();
        let mut valid_approvals: usize = 0;

        // Para v1, los firmantes deben pertenecer a su propio concilio inicial;
        // para v2+, las firmas que autorizan el cambio deben venir de la política anterior vigente.
        let authority_policy = previous.unwrap_or(self);
        let rule = &authority_policy.payload.policy_change_rule;

        if let Some(prev) = previous {
            let expected_ver = prev.payload.version + 1;
            if self.payload.version != expected_ver {
                return Err(DomainError::NonConsecutivePolicyVersion {
                    expected: expected_ver,
                    actual: self.payload.version,
                });
            }

            let prev_hash = prev.policy_hash()?;
            if self.payload.prev_policy_hash.as_ref() != Some(&prev_hash) {
                return Err(DomainError::BrokenPolicyChain);
            }

            if self.payload.repo_id != prev.payload.repo_id {
                return Err(DomainError::RepoIdMismatch);
            }
        } else if self.payload.version != 1 {
            return Err(DomainError::NonConsecutivePolicyVersion {
                expected: 1,
                actual: self.payload.version,
            });
        }

        for sig in &self.signatures {
            if !seen_signers.insert(sig.signer_public_key.clone()) {
                return Err(DomainError::DuplicateSigner(sig.signer_public_key.clone()));
            }

            let role = authority_policy
                .payload
                .role_of(&sig.signer_public_key)
                .ok_or_else(|| DomainError::UnauthorizedRole(sig.signer_public_key.clone()))?;

            if !rule.is_role_allowed(role) {
                return Err(DomainError::UnauthorizedRole(sig.signer_public_key.clone()));
            }

            verify_signature(sig, &canonical)?;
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
