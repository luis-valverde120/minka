use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::errors::DomainError;
use crate::identity::{CouncilMember, HashHex, RepoId, parse_verifying_key, sha256_hex};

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
    /// Valida que el concilio inicial no esté vacío y no contenga claves inválidas ni duplicadas.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.initial_council.is_empty() {
            return Err(DomainError::EmptyCouncil);
        }

        let mut seen_keys: HashSet<[u8; 32]> = HashSet::new();
        for member in &self.initial_council {
            let key_bytes = parse_verifying_key(&member.public_key)?.to_bytes();
            if !seen_keys.insert(key_bytes) {
                return Err(DomainError::DuplicateSigner(member.public_key.clone()));
            }
        }

        Ok(())
    }

    /// Serialización determinista de los campos de identidad para calcular el `RepoId`.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, DomainError> {
        serde_json::to_vec(self).map_err(|e| DomainError::Serialization(e.to_string()))
    }

    pub fn compute_repo_id(&self) -> Result<RepoId, DomainError> {
        self.validate()?;
        let bytes = self.canonical_bytes()?;
        Ok(sha256_hex(&bytes))
    }

    pub fn verify_repo_id(&self, expected_repo_id: &str) -> Result<(), DomainError> {
        let computed = self.compute_repo_id()?;
        if computed != expected_repo_id {
            return Err(DomainError::RepoIdMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    use crate::identity::Role;

    use super::*;

    fn test_pubkey(seed: u8) -> String {
        let key = SigningKey::from_bytes(&[seed; 32]);
        hex::encode(key.verifying_key().to_bytes())
    }

    fn valid_doc() -> RepoIdentityDoc {
        RepoIdentityDoc {
            schema_version: 1,
            created_at_unix: 1_700_000_000,
            nonce_hex: "deadbeef".into(),
            initial_council: vec![
                CouncilMember {
                    public_key: test_pubkey(1),
                    role: Role::Owner,
                },
                CouncilMember {
                    public_key: test_pubkey(2),
                    role: Role::Maintainer,
                },
            ],
            genesis_policy_hash: "00".repeat(32),
            alias_hint: Some("demo-repo".into()),
        }
    }

    #[test]
    fn compute_and_verify_repo_id_are_deterministic() {
        let doc = valid_doc();
        let id1 = doc.compute_repo_id().expect("valid doc should compute id");
        let id2 = doc.compute_repo_id().expect("valid doc should compute id");
        assert_eq!(id1, id2);
        assert_eq!(id1.len(), 64);
        assert_eq!(doc.verify_repo_id(&id1), Ok(()));
    }

    #[test]
    fn rejects_empty_council() {
        let mut doc = valid_doc();
        doc.initial_council.clear();
        assert_eq!(doc.compute_repo_id(), Err(DomainError::EmptyCouncil));
    }

    #[test]
    fn rejects_invalid_public_key_in_council() {
        let mut doc = valid_doc();
        doc.initial_council[1].public_key = "not-a-valid-key".into();
        assert!(matches!(
            doc.compute_repo_id(),
            Err(DomainError::InvalidPublicKey(_))
        ));
    }

    #[test]
    fn rejects_duplicate_public_key_in_council() {
        let mut doc = valid_doc();
        let dup = doc.initial_council[0].public_key.clone();
        doc.initial_council[1].public_key = dup.clone();
        assert_eq!(
            doc.compute_repo_id(),
            Err(DomainError::DuplicateSigner(dup))
        );
    }

    #[test]
    fn verify_repo_id_rejects_altered_id_and_altered_doc() {
        let mut doc = valid_doc();
        let id = doc.compute_repo_id().expect("valid doc");

        let altered_id = format!("{}0", &id[..63]);
        assert_eq!(
            doc.verify_repo_id(&altered_id),
            Err(DomainError::RepoIdMismatch)
        );

        doc.nonce_hex = "cafebabe".into();
        assert_eq!(doc.verify_repo_id(&id), Err(DomainError::RepoIdMismatch));
    }
}
