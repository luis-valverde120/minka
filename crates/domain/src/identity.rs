use std::collections::HashMap;

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::errors::DomainError;

pub type HashHex = String;
pub type RepoId = String;
pub type PeerId = String;
pub type ObjectId = String;
pub type RefName = String;
pub type ProposalId = String;
pub type PublicKeyHex = String;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Owner,
    Maintainer,
    Contributor,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CouncilMember {
    pub public_key: PublicKeyHex,
    pub role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureProof {
    pub signer_public_key: PublicKeyHex,
    pub signature_hex: String,
}

pub fn sha256_hex(bytes: &[u8]) -> HashHex {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn is_lowercase_hex(input: &str) -> bool {
    input
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn parse_verifying_key(pub_key_hex: &str) -> Result<VerifyingKey, DomainError> {
    if pub_key_hex.len() != 64 || !is_lowercase_hex(pub_key_hex) {
        return Err(DomainError::InvalidPublicKey(
            "must be exactly 64 lowercase hex characters without whitespace".into(),
        ));
    }

    let bytes = hex::decode(pub_key_hex)
        .map_err(|e| DomainError::InvalidPublicKey(format!("invalid hex: {e}")))?;

    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| DomainError::InvalidPublicKey("must be exactly 32 bytes".into()))?;

    VerifyingKey::from_bytes(&array)
        .map_err(|e| DomainError::InvalidPublicKey(e.to_string()))
}

pub fn parse_signature(sig_hex: &str) -> Result<Signature, DomainError> {
    if sig_hex.len() != 128 || !is_lowercase_hex(sig_hex) {
        return Err(DomainError::InvalidSignature(
            "must be exactly 128 lowercase hex characters without whitespace".into(),
        ));
    }

    let bytes = hex::decode(sig_hex)
        .map_err(|e| DomainError::InvalidSignature(format!("invalid hex: {e}")))?;

    let array: [u8; 64] = bytes
        .try_into()
        .map_err(|_| DomainError::InvalidSignature("must be exactly 64 bytes".into()))?;

    Ok(Signature::from_bytes(&array))
}

/// Verifica que `proof.signature_hex` corresponda exactamente a `canonical_message`
/// firmado con la clave privada asociada a `proof.signer_public_key`.
pub fn verify_signature(
    proof: &SignatureProof,
    canonical_message: &[u8],
) -> Result<(), DomainError> {
    let verifying_key = parse_verifying_key(&proof.signer_public_key)?;
    let signature = parse_signature(&proof.signature_hex)?;

    verifying_key
        .verify_strict(canonical_message, &signature)
        .map_err(|_| DomainError::SignatureVerificationFailed(proof.signer_public_key.clone()))
}

/// Construye un mapa `[u8; 32] -> Role` validando claves públicas y rechazando duplicados
/// por bytes decodificados.
pub fn council_role_map(council: &[CouncilMember]) -> Result<HashMap<[u8; 32], Role>, DomainError> {
    let mut roles = HashMap::with_capacity(council.len());
    for member in council {
        let key_bytes = parse_verifying_key(&member.public_key)?.to_bytes();
        if roles.insert(key_bytes, member.role).is_some() {
            return Err(DomainError::DuplicateSigner(member.public_key.clone()));
        }
    }
    Ok(roles)
}

/// Compara dos concilios por sus claves públicas decodificadas (`[u8; 32]`) y roles.
pub fn councils_equivalent(a: &[CouncilMember], b: &[CouncilMember]) -> Result<bool, DomainError> {
    Ok(council_role_map(a)? == council_role_map(b)?)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    fn test_keypair(seed: u8) -> (SigningKey, PublicKeyHex) {
        let signing_key = SigningKey::from_bytes(&[seed; 32]);
        let public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());
        (signing_key, public_key_hex)
    }

    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn verify_signature_accepts_valid_signature() {
        let (signing_key, pub_hex) = test_keypair(1);
        let message = b"canonical-payload-v1";
        let sig = signing_key.sign(message);

        let proof = SignatureProof {
            signer_public_key: pub_hex,
            signature_hex: hex::encode(sig.to_bytes()),
        };

        assert_eq!(verify_signature(&proof, message), Ok(()));
    }

    #[test]
    fn verify_signature_rejects_tampered_message() {
        let (signing_key, pub_hex) = test_keypair(2);
        let sig = signing_key.sign(b"original");

        let proof = SignatureProof {
            signer_public_key: pub_hex.clone(),
            signature_hex: hex::encode(sig.to_bytes()),
        };

        assert_eq!(
            verify_signature(&proof, b"tampered"),
            Err(DomainError::SignatureVerificationFailed(pub_hex))
        );
    }

    #[test]
    fn verify_signature_rejects_wrong_public_key() {
        let (signing_key, _) = test_keypair(3);
        let (_, other_pub_hex) = test_keypair(4);
        let message = b"canonical-payload";
        let sig = signing_key.sign(message);

        let proof = SignatureProof {
            signer_public_key: other_pub_hex.clone(),
            signature_hex: hex::encode(sig.to_bytes()),
        };

        assert_eq!(
            verify_signature(&proof, message),
            Err(DomainError::SignatureVerificationFailed(other_pub_hex))
        );
    }

    #[test]
    fn parse_verifying_key_rejects_invalid_hex_and_length() {
        let (_, pub_hex) = test_keypair(5);
        let len_31 = "00".repeat(31);
        let len_33 = "00".repeat(33);
        let odd_63 = "0".repeat(63);
        let uppercase = pub_hex.to_uppercase();
        let leading_ws = format!(" {pub_hex}");
        let trailing_ws = format!("{pub_hex} ");

        for input in [
            "",
            "not-hex!",
            "abc",
            len_31.as_str(),
            len_33.as_str(),
            odd_63.as_str(),
            uppercase.as_str(),
            leading_ws.as_str(),
            trailing_ws.as_str(),
        ] {
            assert!(
                matches!(
                    parse_verifying_key(input),
                    Err(DomainError::InvalidPublicKey(_))
                ),
                "expected InvalidPublicKey for input: {input:?}"
            );
        }
    }

    #[test]
    fn parse_signature_rejects_invalid_hex_and_length() {
        let (signing_key, _) = test_keypair(6);
        let sig_hex = hex::encode(signing_key.sign(b"msg").to_bytes());
        let len_63 = "00".repeat(63);
        let len_65 = "00".repeat(65);
        let odd_127 = "0".repeat(127);
        let uppercase = sig_hex.to_uppercase();
        let leading_ws = format!(" {sig_hex}");
        let trailing_ws = format!("{sig_hex} ");

        for input in [
            "",
            "not-hex!",
            "abc",
            len_63.as_str(),
            len_65.as_str(),
            odd_127.as_str(),
            uppercase.as_str(),
            leading_ws.as_str(),
            trailing_ws.as_str(),
        ] {
            assert!(
                matches!(parse_signature(input), Err(DomainError::InvalidSignature(_))),
                "expected InvalidSignature for input: {input:?}"
            );
        }
    }

    #[test]
    fn verify_signature_rejects_altered_64_byte_signature() {
        let (signing_key, pub_hex) = test_keypair(7);
        let message = b"canonical-payload-v2";
        let mut sig_bytes = signing_key.sign(message).to_bytes();
        sig_bytes[0] ^= 0x01;

        let proof = SignatureProof {
            signer_public_key: pub_hex.clone(),
            signature_hex: hex::encode(sig_bytes),
        };

        assert_eq!(
            verify_signature(&proof, message),
            Err(DomainError::SignatureVerificationFailed(pub_hex))
        );
    }
}
