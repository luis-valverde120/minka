use std::collections::BTreeMap;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use adapter_signer::Ed25519KeySigner;
use domain::errors::DomainError;
use domain::identity::{CouncilMember, Role, SignatureProof};
use domain::policy::{PolicyPayload, QuorumRule, SignedPolicyDocument};
use domain::refs_and_proposals::RefUpdatePayload;
use ports::{KeySigner, PortError};

fn block_on<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut fut = pin!(future);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("Ed25519KeySigner futures must complete immediately"),
    }
}

#[test]
fn generate_and_sign_and_verify_canonical_domain_bytes() {
    let signer_a = Ed25519KeySigner::generate().expect("generate A");
    let signer_b = Ed25519KeySigner::generate().expect("generate B");
    assert_ne!(signer_a.public_key_hex(), signer_b.public_key_hex());
    assert_eq!(signer_a.public_key_hex().len(), 64);

    let pk = block_on(signer_a.public_key()).expect("public_key");
    assert_eq!(pk, signer_a.public_key_hex());

    let mut protected_branches = BTreeMap::new();
    protected_branches.insert(
        "refs/heads/main".into(),
        QuorumRule {
            min_approvals: 1,
            allowed_roles: vec![Role::Owner],
        },
    );
    let payload = PolicyPayload {
        version: 1,
        repo_id: "aa".repeat(32),
        prev_policy_hash: None,
        council: vec![CouncilMember {
            public_key: pk.clone(),
            role: Role::Owner,
        }],
        protected_branches,
        policy_change_rule: QuorumRule {
            min_approvals: 1,
            allowed_roles: vec![Role::Owner],
        },
    };
    let canonical = payload.canonical_bytes().expect("canonical bytes");
    let proof = block_on(signer_a.sign_canonical(&canonical)).expect("sign ok");
    assert_eq!(proof.signer_public_key, pk);
    assert_eq!(proof.signature_hex.len(), 128);
    assert_eq!(Ed25519KeySigner::verify_canonical(&proof, &canonical), Ok(()));

    let doc = SignedPolicyDocument {
        payload,
        signatures: vec![proof],
    };
    assert_eq!(doc.verify_against_previous(None), Ok(()));

    let ref_payload = RefUpdatePayload {
        repo_id: "aa".repeat(32),
        ref_name: "refs/heads/main".into(),
        expected_previous_commit: None,
        new_commit: "11".repeat(20),
        policy_version: 1,
    };
    let ref_bytes = ref_payload.canonical_bytes().expect("ref bytes");
    let ref_sig = block_on(signer_a.sign_canonical(&ref_bytes)).expect("ref sign ok");
    assert_eq!(
        Ed25519KeySigner::verify_canonical(&ref_sig, &ref_bytes),
        Ok(())
    );
}

#[test]
fn rejects_bit_flip_in_payload_signature_and_wrong_public_key() {
    let signer = Ed25519KeySigner::from_seed_bytes([7u8; 32]);
    let other = Ed25519KeySigner::from_seed_bytes([8u8; 32]);
    let payload = b"canonical-domain-message-v1";
    let proof = block_on(signer.sign_canonical(payload)).expect("sign ok");

    // 1-bit flip in payload
    let mut tampered_payload = payload.to_vec();
    tampered_payload[0] ^= 0x01;
    assert_eq!(
        Ed25519KeySigner::verify_canonical(&proof, &tampered_payload),
        Err(PortError::Domain(DomainError::SignatureVerificationFailed(
            signer.public_key_hex().to_string()
        )))
    );

    // 1-bit flip in signature
    let mut sig_bytes = hex::decode(&proof.signature_hex).expect("hex");
    sig_bytes[0] ^= 0x01;
    let tampered_sig = SignatureProof {
        signer_public_key: proof.signer_public_key.clone(),
        signature_hex: hex::encode(sig_bytes),
    };
    assert_eq!(
        Ed25519KeySigner::verify_canonical(&tampered_sig, payload),
        Err(PortError::Domain(DomainError::SignatureVerificationFailed(
            signer.public_key_hex().to_string()
        )))
    );

    // Wrong public key
    let wrong_pk_proof = SignatureProof {
        signer_public_key: other.public_key_hex().to_string(),
        signature_hex: proof.signature_hex,
    };
    assert_eq!(
        Ed25519KeySigner::verify_canonical(&wrong_pk_proof, payload),
        Err(PortError::Domain(DomainError::SignatureVerificationFailed(
            other.public_key_hex().to_string()
        )))
    );
}

#[test]
fn rejects_malformed_or_truncated_keys_and_signatures() {
    let signer = Ed25519KeySigner::from_seed_bytes([9u8; 32]);
    let payload = b"canonical-msg";
    let valid_proof = block_on(signer.sign_canonical(payload)).expect("sign ok");

    for bad_pk in [
        "",
        "abcd",
        &"00".repeat(31),
        &"00".repeat(33),
        &"a".repeat(63),
        &"a".repeat(65),
        &"g".repeat(64),
        &valid_proof.signer_public_key.to_uppercase(),
        &format!(" {}", valid_proof.signer_public_key),
    ] {
        let proof = SignatureProof {
            signer_public_key: bad_pk.to_string(),
            signature_hex: valid_proof.signature_hex.clone(),
        };
        assert!(matches!(
            Ed25519KeySigner::verify_canonical(&proof, payload),
            Err(PortError::Domain(DomainError::InvalidPublicKey(_)))
        ));
    }

    for bad_sig in [
        "",
        "abcd",
        &"00".repeat(63),
        &"00".repeat(65),
        &"a".repeat(127),
        &"a".repeat(129),
        &"g".repeat(128),
        &valid_proof.signature_hex.to_uppercase(),
        &format!("{} ", valid_proof.signature_hex),
    ] {
        let proof = SignatureProof {
            signer_public_key: valid_proof.signer_public_key.clone(),
            signature_hex: bad_sig.to_string(),
        };
        assert!(matches!(
            Ed25519KeySigner::verify_canonical(&proof, payload),
            Err(PortError::Domain(DomainError::InvalidSignature(_)))
        ));
    }
}

#[test]
fn imports_same_seed_via_bytes_slice_and_hex_to_expected_public_key() {
    // RFC 8032 Section 7.1 Test 1
    const SEED_HEX: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const EXPECTED_PK_HEX: &str =
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

    let seed_bytes: [u8; 32] = hex::decode(SEED_HEX)
        .expect("valid test seed hex")
        .try_into()
        .expect("32-byte test seed");

    let from_bytes = Ed25519KeySigner::from_seed_bytes(seed_bytes);
    let from_slice = Ed25519KeySigner::from_seed_slice(&seed_bytes).expect("from_seed_slice");
    let from_hex = Ed25519KeySigner::from_seed_hex(SEED_HEX).expect("from_seed_hex");

    for signer in [&from_bytes, &from_slice, &from_hex] {
        assert_eq!(signer.public_key_hex(), EXPECTED_PK_HEX);
        assert_eq!(block_on(signer.public_key()), Ok(EXPECTED_PK_HEX.to_string()));
    }

    let payload = b"canonical-deterministic-import-test";
    let proof_bytes = block_on(from_bytes.sign_canonical(payload)).expect("sign bytes");
    let proof_slice = block_on(from_slice.sign_canonical(payload)).expect("sign slice");
    let proof_hex = block_on(from_hex.sign_canonical(payload)).expect("sign hex");

    assert_eq!(proof_bytes, proof_slice);
    assert_eq!(proof_bytes, proof_hex);
    assert_eq!(Ed25519KeySigner::verify_canonical(&proof_bytes, payload), Ok(()));
}

#[test]
fn seed_validation_empty_payload_and_secret_redaction() {
    let secret_hex = "ab".repeat(32);
    let signer = Ed25519KeySigner::from_seed_hex(&secret_hex).expect("valid seed hex");

    // Debug output must never contain the private seed hex
    let debug_str = format!("{signer:?}");
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains(&secret_hex));

    // Empty canonical payload rejected
    assert!(matches!(
        block_on(signer.sign_canonical(b"")),
        Err(PortError::InvalidInput(_))
    ));

    // Invalid seed slices
    for bad_slice in [&[][..], &[0u8; 31][..], &[0u8; 33][..]] {
        assert!(matches!(
            Ed25519KeySigner::from_seed_slice(bad_slice),
            Err(PortError::InvalidInput(_))
        ));
    }

    // Invalid seed hex must not echo input in error message
    let bad_upper = secret_hex.to_uppercase();
    let bad_non_hex_exact = "g".repeat(64);
    let bad_trailing_non_hex = format!("{}z", "a".repeat(63));
    let bad_trailing_space = format!("{} ", "a".repeat(63));
    let bad_odd_63 = "a".repeat(63);
    let bad_odd_65 = "a".repeat(65);
    let bad_with_leading_space = format!(" {secret_hex}");
    for bad in [
        "",
        "abc",
        "zz",
        &"aa".repeat(31),
        &"aa".repeat(33),
        &bad_odd_63,
        &bad_odd_65,
        &bad_non_hex_exact,
        &bad_trailing_non_hex,
        &bad_trailing_space,
        &bad_upper,
        &bad_with_leading_space,
    ] {
        match Ed25519KeySigner::from_seed_hex(bad) {
            Err(PortError::InvalidInput(msg)) => {
                if !bad.is_empty() && bad.len() >= 16 {
                    assert!(!msg.contains(bad), "error leaked secret input: {msg}");
                }
            }
            other => panic!("expected InvalidInput for bad seed hex, got {other:?}"),
        }
    }
}
