use serde::{Deserialize, Serialize};

use crate::errors::DomainError;
use crate::identity::{sha256_hex, CouncilMember, HashHex, RepoId};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoIdentityDoc {
    pub schema_version: u32,
    pub created_at_unix: u64,
    pub nonce_hex: String,
    pub initial_council: Vec<CouncilMember>,
    pub genesis_policy_hash: HashHex,
    pub alias_hint: Option<String>,
}

impl RepoIdentityDoc {
    /// Serializacion determinista de los campos de identidad para calcular el RepoID.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, DomainError> {
        serde_json::to_vec(self).map_err(|e| DomainError::Serialization(e.to_string()))
    }

    pub fn compute_repo_id(&self) -> Result<RepoId, DomainError> {
        if self.initial_council.is_empty() {
            return Err(DomainError::EmptyCouncil)
        }
        let bytes = self.canonical_bytes()?;
        Ok(sha256_hex(&bytes))
    }

    pub fn verify_repo_id(&self, expected_repo_id: &RepoId) -> Result<(), DomainError> {
        let computed = self.compute_repo_id()?;
        if &computed != expected_repo_id {
            return Err(DomainError::RepoIdMismatch);
        }
        Ok(())
    }
}
