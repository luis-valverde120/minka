use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::errors::DomainError;
use crate::identity::{
    CouncilMember, HashHex, RefName, RepoId, Role, SignatureProof, council_role_map,
    parse_verifying_key, sha256_hex, verify_signature,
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

/// Compromiso canónico de la configuración génesis independiente de `repo_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisPolicyConfig {
    pub council: Vec<CouncilMember>,
    pub protected_branches: BTreeMap<RefName, QuorumRule>,
    pub policy_change_rule: QuorumRule,
}

impl GenesisPolicyConfig {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, DomainError> {
        serde_json::to_vec(self).map_err(|e| DomainError::Serialization(e.to_string()))
    }

    pub fn compute_hash(&self) -> Result<HashHex, DomainError> {
        let bytes = self.canonical_bytes()?;
        Ok(sha256_hex(&bytes))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPayload {
    pub version: u64,
    pub repo_id: RepoId,
    pub prev_policy_hash: Option<HashHex>,
    pub council: Vec<CouncilMember>,
    pub protected_branches: BTreeMap<RefName, QuorumRule>,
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

    pub fn genesis_config(&self) -> GenesisPolicyConfig {
        GenesisPolicyConfig {
            council: self.council.clone(),
            protected_branches: self.protected_branches.clone(),
            policy_change_rule: self.policy_change_rule.clone(),
        }
    }

    pub fn genesis_config_hash(&self) -> Result<HashHex, DomainError> {
        self.genesis_config().compute_hash()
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

        council_role_map(&self.council)?;

        if self.version == 0 {
            return Err(DomainError::NonConsecutivePolicyVersion {
                expected: 1,
                actual: 0,
            });
        } else if self.version == 1 {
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
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, DomainError> {
        self.payload.canonical_bytes()
    }

    pub fn policy_hash(&self) -> Result<HashHex, DomainError> {
        self.payload.compute_hash()
    }

    /// Valida una política frente a la política anterior vigente (o `None` si es versión 1).
    pub fn verify_against_previous(
        &self,
        previous: Option<&SignedPolicyDocument>,
    ) -> Result<(), DomainError> {
        if let Some(prev) = previous {
            let expected_ver = prev.payload.version.checked_add(1).ok_or(
                DomainError::NonConsecutivePolicyVersion {
                    expected: u64::MAX,
                    actual: self.payload.version,
                },
            )?;
            if self.payload.version != expected_ver {
                return Err(DomainError::NonConsecutivePolicyVersion {
                    expected: expected_ver,
                    actual: self.payload.version,
                });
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

        self.payload.validate_structure()?;

        if let Some(prev) = previous {
            prev.payload.validate_structure()?;
            let prev_hash = prev.policy_hash()?;
            if self.payload.prev_policy_hash.as_ref() != Some(&prev_hash) {
                return Err(DomainError::BrokenPolicyChain);
            }
        }

        // Para v1, los firmantes deben pertenecer a su propio concilio inicial;
        // para v2+, las firmas que autorizan el cambio deben venir de la política anterior vigente.
        let authority_policy = previous.unwrap_or(self);
        let authority_roles = council_role_map(&authority_policy.payload.council)?;

        let rule = &authority_policy.payload.policy_change_rule;
        let canonical = self.canonical_bytes()?;
        let mut seen_signers: HashSet<[u8; 32]> = HashSet::new();
        let mut valid_approvals: usize = 0;

        for sig in &self.signatures {
            let key_bytes = parse_verifying_key(&sig.signer_public_key)?.to_bytes();

            if !seen_signers.insert(key_bytes) {
                return Err(DomainError::DuplicateSigner(sig.signer_public_key.clone()));
            }

            let role = authority_roles
                .get(&key_bytes)
                .copied()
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

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    fn keypair(seed: u8) -> (SigningKey, String) {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let pk = hex::encode(sk.verifying_key().to_bytes());
        (sk, pk)
    }

    fn sign_payload(payload: &PolicyPayload, key: &SigningKey) -> SignatureProof {
        let bytes = payload.canonical_bytes().expect("canonical bytes");
        let sig = key.sign(&bytes);
        SignatureProof {
            signer_public_key: hex::encode(key.verifying_key().to_bytes()),
            signature_hex: hex::encode(sig.to_bytes()),
        }
    }

    struct TestCouncil {
        owner: (SigningKey, String),
        m1: (SigningKey, String),
        _m2: (SigningKey, String),
        contrib: (SigningKey, String),
        members: Vec<CouncilMember>,
    }

    fn base_council() -> TestCouncil {
        let owner = keypair(1);
        let m1 = keypair(2);
        let m2 = keypair(3);
        let contrib = keypair(4);
        let members = vec![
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
        TestCouncil {
            owner,
            m1,
            _m2: m2,
            contrib,
            members,
        }
    }

    fn make_v1_payload(repo_id: &str, council: Vec<CouncilMember>) -> PolicyPayload {
        let mut protected_branches = BTreeMap::new();
        protected_branches.insert(
            "refs/heads/main".into(),
            QuorumRule {
                min_approvals: 2,
                allowed_roles: vec![Role::Owner, Role::Maintainer],
            },
        );
        PolicyPayload {
            version: 1,
            repo_id: repo_id.into(),
            prev_policy_hash: None,
            council,
            protected_branches,
            policy_change_rule: QuorumRule {
                min_approvals: 2,
                allowed_roles: vec![Role::Owner, Role::Maintainer],
            },
        }
    }

    #[test]
    fn valid_genesis_and_v2_transition_with_council_rotation() {
        let TestCouncil {
            owner,
            m1,
            members: council,
            ..
        } = base_council();
        let v1_payload = make_v1_payload("repo-1", council);
        let v1 = SignedPolicyDocument {
            signatures: vec![sign_payload(&v1_payload, &owner.0), sign_payload(&v1_payload, &m1.0)],
            payload: v1_payload,
        };
        assert_eq!(v1.verify_against_previous(None), Ok(()));

        let new_owner = keypair(10);
        let mut v2_payload = make_v1_payload(
            "repo-1",
            vec![CouncilMember {
                public_key: new_owner.1.clone(),
                role: Role::Owner,
            }],
        );
        v2_payload.version = 2;
        v2_payload.prev_policy_hash = Some(v1.policy_hash().expect("v1 hash"));
        v2_payload.policy_change_rule.min_approvals = 1;
        v2_payload
            .protected_branches
            .get_mut("refs/heads/main")
            .expect("main rule")
            .min_approvals = 1;

        // v2 must be authorized by v1's council
        let v2 = SignedPolicyDocument {
            signatures: vec![sign_payload(&v2_payload, &owner.0), sign_payload(&v2_payload, &m1.0)],
            payload: v2_payload,
        };
        assert_eq!(v2.verify_against_previous(Some(&v1)), Ok(()));
    }

    #[test]
    fn canonical_bytes_and_hash_ignore_branch_insertion_order() {
        let TestCouncil {
            members: council, ..
        } = base_council();
        let rule = QuorumRule {
            min_approvals: 2,
            allowed_roles: vec![Role::Owner, Role::Maintainer],
        };

        let mut b1 = BTreeMap::new();
        b1.insert("refs/heads/main".into(), rule.clone());
        b1.insert("refs/heads/release".into(), rule.clone());

        let mut b2 = BTreeMap::new();
        b2.insert("refs/heads/release".into(), rule.clone());
        b2.insert("refs/heads/main".into(), rule);

        let p1 = PolicyPayload {
            version: 1,
            repo_id: "repo-1".into(),
            prev_policy_hash: None,
            council: council.clone(),
            protected_branches: b1,
            policy_change_rule: QuorumRule {
                min_approvals: 2,
                allowed_roles: vec![Role::Owner, Role::Maintainer],
            },
        };
        let p2 = PolicyPayload {
            protected_branches: b2,
            ..p1.clone()
        };

        assert_eq!(p1.canonical_bytes(), p2.canonical_bytes());
        assert_eq!(p1.compute_hash(), p2.compute_hash());
    }

    #[test]
    fn rejects_empty_council_and_duplicate_or_invalid_member_key() {
        let TestCouncil {
            members: mut council,
            ..
        } = base_council();

        let mut empty = make_v1_payload("repo-1", vec![]);
        empty.council.clear();
        assert_eq!(empty.validate_structure(), Err(DomainError::EmptyCouncil));

        let dup_pk = council[0].public_key.clone();
        council[1].public_key = dup_pk.clone();
        let dup_payload = make_v1_payload("repo-1", council.clone());
        assert_eq!(
            dup_payload.validate_structure(),
            Err(DomainError::DuplicateSigner(dup_pk))
        );

        council[1].public_key = "INVALID".into();
        let bad_key_payload = make_v1_payload("repo-1", council);
        assert!(matches!(
            bad_key_payload.validate_structure(),
            Err(DomainError::InvalidPublicKey(_))
        ));
    }

    #[test]
    fn rejects_insufficient_approvals() {
        let TestCouncil {
            owner,
            members: council,
            ..
        } = base_council();
        let payload = make_v1_payload("repo-1", council);
        let doc = SignedPolicyDocument {
            signatures: vec![sign_payload(&payload, &owner.0)],
            payload,
        };
        assert_eq!(
            doc.verify_against_previous(None),
            Err(DomainError::InsufficientApprovals {
                required: 2,
                actual: 1
            })
        );
    }

    #[test]
    fn rejects_unauthorized_role_and_unknown_signer() {
        let TestCouncil {
            owner,
            contrib,
            members: council,
            ..
        } = base_council();
        let payload = make_v1_payload("repo-1", council);

        let contrib_doc = SignedPolicyDocument {
            signatures: vec![
                sign_payload(&payload, &owner.0),
                sign_payload(&payload, &contrib.0),
            ],
            payload: payload.clone(),
        };
        assert_eq!(
            contrib_doc.verify_against_previous(None),
            Err(DomainError::UnauthorizedRole(contrib.1))
        );

        let outsider = keypair(99);
        let outsider_doc = SignedPolicyDocument {
            signatures: vec![
                sign_payload(&payload, &owner.0),
                sign_payload(&payload, &outsider.0),
            ],
            payload,
        };
        assert_eq!(
            outsider_doc.verify_against_previous(None),
            Err(DomainError::UnauthorizedRole(outsider.1))
        );
    }

    #[test]
    fn rejects_duplicate_signer_in_signatures() {
        let TestCouncil {
            owner,
            members: council,
            ..
        } = base_council();
        let payload = make_v1_payload("repo-1", council);
        let sig = sign_payload(&payload, &owner.0);
        let doc = SignedPolicyDocument {
            signatures: vec![sig.clone(), sig],
            payload,
        };
        assert_eq!(
            doc.verify_against_previous(None),
            Err(DomainError::DuplicateSigner(owner.1))
        );
    }

    #[test]
    fn rejects_broken_chain_and_non_consecutive_versions_and_repo_mismatch() {
        let TestCouncil {
            owner,
            m1,
            members: council,
            ..
        } = base_council();
        let v1_payload = make_v1_payload("repo-1", council.clone());
        let v1 = SignedPolicyDocument {
            signatures: vec![sign_payload(&v1_payload, &owner.0), sign_payload(&v1_payload, &m1.0)],
            payload: v1_payload,
        };

        // Genesis with version 2
        let mut bad_genesis = make_v1_payload("repo-1", council.clone());
        bad_genesis.version = 2;
        bad_genesis.prev_policy_hash = Some("00".repeat(32));
        let bad_genesis_doc = SignedPolicyDocument {
            signatures: vec![
                sign_payload(&bad_genesis, &owner.0),
                sign_payload(&bad_genesis, &m1.0),
            ],
            payload: bad_genesis,
        };
        assert_eq!(
            bad_genesis_doc.verify_against_previous(None),
            Err(DomainError::NonConsecutivePolicyVersion {
                expected: 1,
                actual: 2
            })
        );

        // Genesis with prev_policy_hash set
        let mut genesis_with_prev = make_v1_payload("repo-1", council.clone());
        genesis_with_prev.prev_policy_hash = Some("11".repeat(32));
        let genesis_with_prev_doc = SignedPolicyDocument {
            signatures: vec![
                sign_payload(&genesis_with_prev, &owner.0),
                sign_payload(&genesis_with_prev, &m1.0),
            ],
            payload: genesis_with_prev,
        };
        assert_eq!(
            genesis_with_prev_doc.verify_against_previous(None),
            Err(DomainError::GenesisMustNotHavePrevHash)
        );

        // v1 -> v3
        let mut v3_payload = make_v1_payload("repo-1", council.clone());
        v3_payload.version = 3;
        v3_payload.prev_policy_hash = Some(v1.policy_hash().expect("v1 hash"));
        let v3 = SignedPolicyDocument {
            signatures: vec![sign_payload(&v3_payload, &owner.0), sign_payload(&v3_payload, &m1.0)],
            payload: v3_payload,
        };
        assert_eq!(
            v3.verify_against_previous(Some(&v1)),
            Err(DomainError::NonConsecutivePolicyVersion {
                expected: 2,
                actual: 3
            })
        );

        // Broken prev_policy_hash
        let mut broken_payload = make_v1_payload("repo-1", council.clone());
        broken_payload.version = 2;
        broken_payload.prev_policy_hash = Some("ff".repeat(32));
        let broken = SignedPolicyDocument {
            signatures: vec![
                sign_payload(&broken_payload, &owner.0),
                sign_payload(&broken_payload, &m1.0),
            ],
            payload: broken_payload,
        };
        assert_eq!(
            broken.verify_against_previous(Some(&v1)),
            Err(DomainError::BrokenPolicyChain)
        );

        // v2 missing prev_policy_hash
        let mut missing_prev = make_v1_payload("repo-1", council.clone());
        missing_prev.version = 2;
        missing_prev.prev_policy_hash = None;
        let missing_prev_doc = SignedPolicyDocument {
            signatures: vec![
                sign_payload(&missing_prev, &owner.0),
                sign_payload(&missing_prev, &m1.0),
            ],
            payload: missing_prev,
        };
        assert_eq!(
            missing_prev_doc.verify_against_previous(Some(&v1)),
            Err(DomainError::MissingPrevPolicyHash)
        );

        // Mismatched repo_id
        let mut other_repo = make_v1_payload("repo-2", council);
        other_repo.version = 2;
        other_repo.prev_policy_hash = Some(v1.policy_hash().expect("v1 hash"));
        let other_repo_doc = SignedPolicyDocument {
            signatures: vec![sign_payload(&other_repo, &owner.0), sign_payload(&other_repo, &m1.0)],
            payload: other_repo,
        };
        assert_eq!(
            other_repo_doc.verify_against_previous(Some(&v1)),
            Err(DomainError::RepoIdMismatch)
        );
    }

    #[test]
    fn rejects_invalid_quorum_threshold_and_bad_signature() {
        let TestCouncil {
            owner,
            m1,
            members: council,
            ..
        } = base_council();
        let mut bad_quorum = make_v1_payload("repo-1", council.clone());
        bad_quorum.policy_change_rule.min_approvals = 4; // only 3 eligible (Owner + 2 Maintainers)
        assert_eq!(
            bad_quorum.validate_structure(),
            Err(DomainError::InvalidQuorumThreshold {
                required: 4,
                eligible: 3
            })
        );

        let payload = make_v1_payload("repo-1", council);
        let mut bad_sig = sign_payload(&payload, &m1.0);
        let mut bytes = hex::decode(&bad_sig.signature_hex).expect("valid hex");
        bytes[0] ^= 0x01;
        bad_sig.signature_hex = hex::encode(bytes);

        let doc = SignedPolicyDocument {
            signatures: vec![sign_payload(&payload, &owner.0), bad_sig],
            payload,
        };
        assert_eq!(
            doc.verify_against_previous(None),
            Err(DomainError::SignatureVerificationFailed(m1.1))
        );
    }

    #[test]
    fn rejects_v2_signed_only_by_new_council_members() {
        let TestCouncil {
            owner,
            m1,
            members: council,
            ..
        } = base_council();
        let v1_payload = make_v1_payload("repo-1", council);
        let v1 = SignedPolicyDocument {
            signatures: vec![
                sign_payload(&v1_payload, &owner.0),
                sign_payload(&v1_payload, &m1.0),
            ],
            payload: v1_payload,
        };

        let new_owner = keypair(20);
        let new_m1 = keypair(21);
        let mut v2_payload = make_v1_payload(
            "repo-1",
            vec![
                CouncilMember {
                    public_key: new_owner.1.clone(),
                    role: Role::Owner,
                },
                CouncilMember {
                    public_key: new_m1.1.clone(),
                    role: Role::Maintainer,
                },
            ],
        );
        v2_payload.version = 2;
        v2_payload.prev_policy_hash = Some(v1.policy_hash().expect("v1 hash"));

        let v2 = SignedPolicyDocument {
            signatures: vec![
                sign_payload(&v2_payload, &new_owner.0),
                sign_payload(&v2_payload, &new_m1.0),
            ],
            payload: v2_payload,
        };

        assert_eq!(
            v2.verify_against_previous(Some(&v1)),
            Err(DomainError::UnauthorizedRole(new_owner.1))
        );
    }

    #[test]
    fn rejects_v2_signed_using_promoted_new_roles() {
        let TestCouncil {
            owner,
            m1,
            contrib,
            members: council,
            ..
        } = base_council();
        let v1_payload = make_v1_payload("repo-1", council.clone());
        let v1 = SignedPolicyDocument {
            signatures: vec![
                sign_payload(&v1_payload, &owner.0),
                sign_payload(&v1_payload, &m1.0),
            ],
            payload: v1_payload,
        };

        let mut promoted_council = council;
        promoted_council[3].role = Role::Owner; // promote Contributor -> Owner in v2
        let mut v2_payload = make_v1_payload("repo-1", promoted_council);
        v2_payload.version = 2;
        v2_payload.prev_policy_hash = Some(v1.policy_hash().expect("v1 hash"));

        let v2 = SignedPolicyDocument {
            signatures: vec![
                sign_payload(&v2_payload, &owner.0),
                sign_payload(&v2_payload, &contrib.0),
            ],
            payload: v2_payload,
        };

        assert_eq!(
            v2.verify_against_previous(Some(&v1)),
            Err(DomainError::UnauthorizedRole(contrib.1))
        );
    }

    #[test]
    fn rejects_v2_signed_with_lowered_new_threshold() {
        let TestCouncil {
            owner,
            m1,
            members: council,
            ..
        } = base_council();
        let v1_payload = make_v1_payload("repo-1", council.clone());
        let v1 = SignedPolicyDocument {
            signatures: vec![
                sign_payload(&v1_payload, &owner.0),
                sign_payload(&v1_payload, &m1.0),
            ],
            payload: v1_payload,
        };

        let mut v2_payload = make_v1_payload("repo-1", council);
        v2_payload.version = 2;
        v2_payload.prev_policy_hash = Some(v1.policy_hash().expect("v1 hash"));
        v2_payload.policy_change_rule.min_approvals = 1;

        let v2 = SignedPolicyDocument {
            signatures: vec![sign_payload(&v2_payload, &owner.0)],
            payload: v2_payload,
        };

        assert_eq!(
            v2.verify_against_previous(Some(&v1)),
            Err(DomainError::InsufficientApprovals {
                required: 2,
                actual: 1
            })
        );
    }

    #[test]
    fn rejects_zero_threshold_and_invalid_protected_branch_thresholds() {
        let TestCouncil {
            owner,
            m1,
            members: council,
            ..
        } = base_council();

        let mut zero_policy_rule = make_v1_payload("repo-1", council.clone());
        zero_policy_rule.policy_change_rule.min_approvals = 0;
        assert_eq!(
            zero_policy_rule.validate_structure(),
            Err(DomainError::InvalidQuorumThreshold {
                required: 0,
                eligible: 3
            })
        );
        let zero_policy_doc = SignedPolicyDocument {
            signatures: vec![
                sign_payload(&zero_policy_rule, &owner.0),
                sign_payload(&zero_policy_rule, &m1.0),
            ],
            payload: zero_policy_rule,
        };
        assert_eq!(
            zero_policy_doc.verify_against_previous(None),
            Err(DomainError::InvalidQuorumThreshold {
                required: 0,
                eligible: 3
            })
        );

        let mut zero_branch_rule = make_v1_payload("repo-1", council.clone());
        zero_branch_rule
            .protected_branches
            .get_mut("refs/heads/main")
            .expect("main rule")
            .min_approvals = 0;
        assert_eq!(
            zero_branch_rule.validate_structure(),
            Err(DomainError::InvalidQuorumThreshold {
                required: 0,
                eligible: 3
            })
        );

        let mut over_branch_rule = make_v1_payload("repo-1", council);
        over_branch_rule.protected_branches.insert(
            "refs/heads/release".into(),
            QuorumRule {
                min_approvals: 2,
                allowed_roles: vec![Role::Owner],
            },
        );
        assert_eq!(
            over_branch_rule.validate_structure(),
            Err(DomainError::InvalidQuorumThreshold {
                required: 2,
                eligible: 1
            })
        );
    }

    #[test]
    fn rejects_version_zero_and_u64_max_increment_overflow() {
        let TestCouncil {
            owner,
            m1,
            members: council,
            ..
        } = base_council();

        let mut v0_payload = make_v1_payload("repo-1", council.clone());
        v0_payload.version = 0;
        assert_eq!(
            v0_payload.validate_structure(),
            Err(DomainError::NonConsecutivePolicyVersion {
                expected: 1,
                actual: 0
            })
        );
        let v0_doc = SignedPolicyDocument {
            signatures: vec![
                sign_payload(&v0_payload, &owner.0),
                sign_payload(&v0_payload, &m1.0),
            ],
            payload: v0_payload,
        };
        assert_eq!(
            v0_doc.verify_against_previous(None),
            Err(DomainError::NonConsecutivePolicyVersion {
                expected: 1,
                actual: 0
            })
        );

        let mut max_payload = make_v1_payload("repo-1", council);
        max_payload.version = u64::MAX;
        max_payload.prev_policy_hash = Some("aa".repeat(32));
        let prev_max = SignedPolicyDocument {
            signatures: vec![
                sign_payload(&max_payload, &owner.0),
                sign_payload(&max_payload, &m1.0),
            ],
            payload: max_payload.clone(),
        };
        let next_max = SignedPolicyDocument {
            signatures: vec![
                sign_payload(&max_payload, &owner.0),
                sign_payload(&max_payload, &m1.0),
            ],
            payload: max_payload,
        };
        assert_eq!(
            next_max.verify_against_previous(Some(&prev_max)),
            Err(DomainError::NonConsecutivePolicyVersion {
                expected: u64::MAX,
                actual: u64::MAX
            })
        );
    }
}
