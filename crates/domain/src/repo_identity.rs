use serde::{Deserialize, Serialize};

use crate::errors::DomainError;
use crate::identity::{CouncilMember, HashHex, RepoId, council_role_map, councils_equivalent, sha256_hex};
use crate::policy::PolicyPayload;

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
    /// Valida que el concilio inicial no esté vacío, no contenga claves inválidas ni duplicadas
    /// y que `genesis_policy_hash` sea un hash SHA-256 hex en minúsculas válido.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.initial_council.is_empty() {
            return Err(DomainError::EmptyCouncil);
        }

        council_role_map(&self.initial_council)?;

        let valid_hash = self.genesis_policy_hash.len() == 64
            && self
                .genesis_policy_hash
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !valid_hash {
            return Err(DomainError::Serialization(
                "invalid genesis_policy_hash: must be 64 lowercase hex characters".into(),
            ));
        }

        Ok(())
    }

    /// Verifica que la política génesis `v1` coincida con el concilio inicial y el compromiso
    /// `genesis_policy_hash` anclado en este documento de identidad.
    pub fn verify_genesis_policy(&self, genesis_policy: &PolicyPayload) -> Result<(), DomainError> {
        self.validate()?;

        if genesis_policy.version != 1 {
            return Err(DomainError::NonConsecutivePolicyVersion {
                expected: 1,
                actual: genesis_policy.version,
            });
        }

        if !councils_equivalent(&self.initial_council, &genesis_policy.council)? {
            return Err(DomainError::BrokenPolicyChain);
        }

        if genesis_policy.genesis_config_hash()? != self.genesis_policy_hash {
            return Err(DomainError::BrokenPolicyChain);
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

    #[test]
    fn verify_genesis_policy_accepts_match_and_rejects_lowered_threshold() {
        use std::collections::BTreeMap;

        use crate::policy::{GenesisPolicyConfig, QuorumRule};

        let council = vec![
            CouncilMember {
                public_key: test_pubkey(1),
                role: Role::Owner,
            },
            CouncilMember {
                public_key: test_pubkey(2),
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
        let policy_change_rule = QuorumRule {
            min_approvals: 2,
            allowed_roles: vec![Role::Owner, Role::Maintainer],
        };
        let genesis_hash = GenesisPolicyConfig {
            council: council.clone(),
            protected_branches: protected_branches.clone(),
            policy_change_rule: policy_change_rule.clone(),
        }
        .compute_hash()
        .expect("genesis hash");

        let doc = RepoIdentityDoc {
            schema_version: 1,
            created_at_unix: 1_700_000_000,
            nonce_hex: "deadbeef".into(),
            initial_council: council.clone(),
            genesis_policy_hash: genesis_hash,
            alias_hint: Some("demo-repo".into()),
        };
        let repo_id = doc.compute_repo_id().expect("repo_id");

        let valid_v1 = PolicyPayload {
            version: 1,
            repo_id: repo_id.clone(),
            prev_policy_hash: None,
            council: council.clone(),
            protected_branches: protected_branches.clone(),
            policy_change_rule,
        };
        assert_eq!(doc.verify_genesis_policy(&valid_v1), Ok(()));

        // Same council, lowered threshold (1 instead of 2) must be rejected
        let substituted_v1 = PolicyPayload {
            version: 1,
            repo_id,
            prev_policy_hash: None,
            council,
            protected_branches,
            policy_change_rule: QuorumRule {
                min_approvals: 1,
                allowed_roles: vec![Role::Owner, Role::Maintainer],
            },
        };
        assert_eq!(
            doc.verify_genesis_policy(&substituted_v1),
            Err(DomainError::BrokenPolicyChain)
        );
    }
}
