use std::collections::HashSet;
use std::str::FromStr;

use libp2p::identity::{Keypair, PublicKey};
use libp2p::multiaddr::Protocol;
use libp2p::{Multiaddr, PeerId};
use ports::{PortError, ProviderRecord};
use serde::{Deserialize, Serialize};

use crate::config::P2pLimits;

pub const DHT_PROVIDER_SCHEMA_VERSION: u8 = 1;
pub const DHT_PROVIDER_KEY_PREFIX: &str = "p2p-git/v1/providers/";
pub const DHT_PROVIDER_ENTRY_KEY_PREFIX: &str = "p2p-git/v1/provider-entry/";
const DHT_PROVIDER_SIGNING_DOMAIN: &[u8] = b"p2p-git/v1/dht-provider-entry\0";
const MAX_MULTIADDR_LEN: usize = 256;
const MAX_PUBLIC_KEY_PROTOBUF_BYTES: usize = 256;
const MAX_SIGNATURE_BYTES: usize = 256;

/// Registro independiente de proveedor firmado criptográficamente por la identidad del peer.
///
/// Nunca es fuente de verdad sobre ramas ni permisos: solo sirve como pista de localización
/// vinculada al `PeerId` que la firmó.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhtProviderEntry {
    pub schema_version: u8,
    pub repo_id: String,
    pub peer_id: String,
    pub public_key_protobuf_hex: String,
    pub addresses: Vec<String>,
    pub published_at_unix_secs: u64,
    pub ttl_secs: u64,
    pub signature_hex: String,
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

impl DhtProviderEntry {
    /// Bytes canónicos deterministas sobre los que se firma y verifica el anuncio.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(DHT_PROVIDER_SIGNING_DOMAIN);
        out.push(self.schema_version);
        push_len_prefixed(&mut out, self.repo_id.as_bytes());
        push_len_prefixed(&mut out, self.peer_id.as_bytes());
        push_len_prefixed(&mut out, self.public_key_protobuf_hex.as_bytes());
        let addr_count = u32::try_from(self.addresses.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&addr_count.to_be_bytes());
        for addr in &self.addresses {
            push_len_prefixed(&mut out, addr.as_bytes());
        }
        out.extend_from_slice(&self.published_at_unix_secs.to_be_bytes());
        out.extend_from_slice(&self.ttl_secs.to_be_bytes());
        out
    }

    /// Construye y firma un anuncio de proveedor vinculado al `Keypair` del peer local.
    pub fn sign(
        keypair: &Keypair,
        repo_id: &str,
        addresses: Vec<String>,
        published_at_unix_secs: u64,
        ttl_secs: u64,
        limits: &P2pLimits,
    ) -> Result<Self, PortError> {
        validate_repo_id(repo_id)?;
        if ttl_secs == 0 {
            return Err(PortError::InvalidInput(
                "provider entry ttl_secs must be greater than zero".into(),
            ));
        }
        let local_public = keypair.public();
        let local_peer_id = local_public.to_peer_id();
        let valid_addrs = validate_and_dedup_addresses(&local_peer_id, &addresses, limits)?;
        let public_key_protobuf_hex = hex::encode(local_public.encode_protobuf());

        let mut entry = Self {
            schema_version: DHT_PROVIDER_SCHEMA_VERSION,
            repo_id: repo_id.to_string(),
            peer_id: local_peer_id.to_string(),
            public_key_protobuf_hex,
            addresses: valid_addrs,
            published_at_unix_secs,
            ttl_secs,
            signature_hex: String::new(),
        };

        let signing_bytes = entry.canonical_signing_bytes();
        let signature = keypair
            .sign(&signing_bytes)
            .map_err(|e| PortError::Network(format!("failed to sign DHT provider entry: {e}")))?;
        entry.signature_hex = hex::encode(signature);
        Ok(entry)
    }
}

pub fn validate_repo_id(repo_id: &str) -> Result<(), PortError> {
    if repo_id.len() != 64
        || !repo_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(PortError::InvalidInput(
            "repo_id must be exactly 64 lowercase hex characters".into(),
        ));
    }
    Ok(())
}

/// Deriva la clave DHT namespaced para el índice nativo de proveedores (`start_providing`/`get_providers`).
pub fn provider_record_key_bytes(repo_id: &str) -> Result<Vec<u8>, PortError> {
    validate_repo_id(repo_id)?;
    let mut key = Vec::with_capacity(DHT_PROVIDER_KEY_PREFIX.len() + repo_id.len());
    key.extend_from_slice(DHT_PROVIDER_KEY_PREFIX.as_bytes());
    key.extend_from_slice(repo_id.as_bytes());
    Ok(key)
}

/// Deriva la clave DHT independiente por `(repo_id, peer_id)` para anuncios firmados.
pub fn provider_entry_key_bytes(repo_id: &str, peer_id: &str) -> Result<Vec<u8>, PortError> {
    validate_repo_id(repo_id)?;
    let _ = PeerId::from_str(peer_id)
        .map_err(|_| PortError::InvalidInput("invalid peer identifier format".into()))?;
    let mut key =
        Vec::with_capacity(DHT_PROVIDER_ENTRY_KEY_PREFIX.len() + repo_id.len() + 1 + peer_id.len());
    key.extend_from_slice(DHT_PROVIDER_ENTRY_KEY_PREFIX.as_bytes());
    key.extend_from_slice(repo_id.as_bytes());
    key.push(b'/');
    key.extend_from_slice(peer_id.as_bytes());
    Ok(key)
}

/// Elimina un sufijo `/p2p/<peer>` únicamente si coincide con `expected_peer`;
/// rechaza cualquier dirección que apunte a un `PeerId` distinto.
pub fn strip_matching_p2p_suffix(
    addr: &Multiaddr,
    expected_peer: &PeerId,
) -> Result<Multiaddr, PortError> {
    let mut clean = Multiaddr::empty();
    for proto in addr.iter() {
        match proto {
            Protocol::P2p(peer) if peer != *expected_peer => {
                return Err(PortError::Network(
                    "provider multiaddr /p2p component does not match expected PeerId".into(),
                ));
            }
            Protocol::P2p(_) => {}
            other => clean.push(other),
        }
    }
    if clean.is_empty() {
        return Err(PortError::Network(
            "provider multiaddr has no transport component".into(),
        ));
    }
    Ok(clean)
}

fn validate_and_dedup_addresses(
    expected_peer: &PeerId,
    addresses: &[String],
    limits: &P2pLimits,
) -> Result<Vec<String>, PortError> {
    if addresses.is_empty() || addresses.len() > limits.max_addresses_per_provider {
        return Err(PortError::InvalidInput(
            "provider entry address list is empty or exceeds limit".into(),
        ));
    }

    let mut valid_addrs = Vec::with_capacity(addresses.len());
    let mut seen_addrs = HashSet::with_capacity(addresses.len());
    for addr in addresses {
        if addr.is_empty() || addr.len() > MAX_MULTIADDR_LEN {
            return Err(PortError::InvalidInput(
                "provider multiaddr length is invalid".into(),
            ));
        }
        let parsed = Multiaddr::from_str(addr)
            .map_err(|_| PortError::InvalidInput("invalid provider multiaddr format".into()))?;
        let _ = strip_matching_p2p_suffix(&parsed, expected_peer)?;
        if seen_addrs.insert(addr.as_str()) {
            valid_addrs.push(addr.clone());
        }
    }

    Ok(valid_addrs)
}

fn is_entry_fresh(
    entry: &DhtProviderEntry,
    now_unix_secs: u64,
    max_ttl_secs: u64,
    max_clock_skew_secs: u64,
) -> bool {
    if entry.ttl_secs == 0 || entry.ttl_secs > max_ttl_secs {
        return false;
    }
    if entry.published_at_unix_secs > now_unix_secs.saturating_add(max_clock_skew_secs) {
        return false;
    }
    match entry.published_at_unix_secs.checked_add(entry.ttl_secs) {
        Some(expires_at) => now_unix_secs <= expires_at,
        None => false,
    }
}

/// Serializa un anuncio firmado de proveedor respetando el límite de tamaño DHT.
pub fn encode_provider_entry(
    entry: &DhtProviderEntry,
    limits: &P2pLimits,
) -> Result<Vec<u8>, PortError> {
    validate_repo_id(&entry.repo_id)?;
    if entry.schema_version != DHT_PROVIDER_SCHEMA_VERSION {
        return Err(PortError::InvalidInput(
            "unsupported DHT provider entry schema version".into(),
        ));
    }
    let encoded = serde_json::to_vec(entry)
        .map_err(|e| PortError::Network(format!("failed to encode DHT provider entry: {e}")))?;
    if encoded.len() > limits.max_dht_record_bytes {
        return Err(PortError::Network(format!(
            "DHT provider entry exceeds limit ({} > {} bytes)",
            encoded.len(),
            limits.max_dht_record_bytes
        )));
    }
    Ok(encoded)
}

/// Verifica estrictamente esquema, frescura, `repo_id`, vinculación `public_key <-> PeerId`,
/// firma criptográfica sobre bytes canónicos y validez de multiaddrs.
pub fn validate_and_extract_provider_entry(
    expected_repo_id: &str,
    expected_peer_id: Option<&str>,
    entry: &DhtProviderEntry,
    now_unix_secs: u64,
    limits: &P2pLimits,
    max_ttl_secs: u64,
    max_clock_skew_secs: u64,
) -> Result<ProviderRecord, PortError> {
    validate_repo_id(expected_repo_id)?;
    if entry.schema_version != DHT_PROVIDER_SCHEMA_VERSION {
        return Err(PortError::Network(
            "unsupported DHT provider entry schema version".into(),
        ));
    }
    if entry.repo_id != expected_repo_id {
        return Err(PortError::Network(
            "DHT provider entry repo_id does not match requested repo".into(),
        ));
    }
    if let Some(expected_peer) = expected_peer_id
        && entry.peer_id != expected_peer
    {
        return Err(PortError::Network(
            "DHT provider entry peer_id does not match expected peer".into(),
        ));
    }
    if !is_entry_fresh(entry, now_unix_secs, max_ttl_secs, max_clock_skew_secs) {
        return Err(PortError::Network(
            "DHT provider entry is expired or has invalid timestamp/TTL".into(),
        ));
    }

    let parsed_peer_id = PeerId::from_str(&entry.peer_id)
        .map_err(|_| PortError::Network("DHT provider entry has invalid peer_id".into()))?;

    if entry.public_key_protobuf_hex.is_empty()
        || entry.public_key_protobuf_hex.len() > MAX_PUBLIC_KEY_PROTOBUF_BYTES * 2
    {
        return Err(PortError::Network(
            "DHT provider entry has invalid public key length".into(),
        ));
    }
    let pk_bytes = hex::decode(&entry.public_key_protobuf_hex)
        .map_err(|_| PortError::Network("DHT provider entry public key hex is invalid".into()))?;
    let public_key = PublicKey::try_decode_protobuf(&pk_bytes).map_err(|_| {
        PortError::Network("DHT provider entry public key protobuf is invalid".into())
    })?;
    if public_key.to_peer_id() != parsed_peer_id {
        return Err(PortError::Network(
            "DHT provider entry public key does not match peer_id".into(),
        ));
    }

    if entry.signature_hex.is_empty() || entry.signature_hex.len() > MAX_SIGNATURE_BYTES * 2 {
        return Err(PortError::Network(
            "DHT provider entry has invalid signature length".into(),
        ));
    }
    let sig_bytes = hex::decode(&entry.signature_hex)
        .map_err(|_| PortError::Network("DHT provider entry signature hex is invalid".into()))?;
    let signing_bytes = entry.canonical_signing_bytes();
    if !public_key.verify(&signing_bytes, &sig_bytes) {
        return Err(PortError::Network(
            "DHT provider entry signature verification failed".into(),
        ));
    }

    let valid_addrs = validate_and_dedup_addresses(&parsed_peer_id, &entry.addresses, limits)
        .map_err(|e| PortError::Network(format!("invalid provider entry addresses: {e}")))?;

    Ok(ProviderRecord {
        repo_id: expected_repo_id.to_string(),
        peer_id: entry.peer_id.clone(),
        addresses: valid_addrs,
    })
}

/// Decodifica y valida criptográficamente un anuncio DHT crudo no confiable.
pub fn decode_and_validate_provider_entry(
    expected_repo_id: &str,
    expected_peer_id: Option<&str>,
    raw_bytes: &[u8],
    now_unix_secs: u64,
    limits: &P2pLimits,
    max_ttl_secs: u64,
    max_clock_skew_secs: u64,
) -> Result<ProviderRecord, PortError> {
    validate_repo_id(expected_repo_id)?;
    if raw_bytes.len() > limits.max_dht_record_bytes {
        return Err(PortError::Network(format!(
            "DHT provider entry exceeds limit ({} > {} bytes)",
            raw_bytes.len(),
            limits.max_dht_record_bytes
        )));
    }
    let entry: DhtProviderEntry = serde_json::from_slice(raw_bytes)
        .map_err(|e| PortError::Network(format!("malformed DHT provider entry: {e}")))?;
    validate_and_extract_provider_entry(
        expected_repo_id,
        expected_peer_id,
        &entry,
        now_unix_secs,
        limits,
        max_ttl_secs,
        max_clock_skew_secs,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keypair() -> Keypair {
        Keypair::generate_ed25519()
    }

    #[test]
    fn signed_provider_entry_validates_and_rejects_spoofing_or_tampering() {
        let repo_id = "ab".repeat(32);
        let other_repo = "cd".repeat(32);
        let limits = P2pLimits::default();
        let now = 1_700_000_000;

        let kp_a = test_keypair();
        let peer_a = kp_a.public().to_peer_id().to_string();
        let kp_b = test_keypair();
        let peer_b = kp_b.public().to_peer_id().to_string();

        // 1. Valid signed entry accepted
        let valid_entry = DhtProviderEntry::sign(
            &kp_a,
            &repo_id,
            vec![
                "/ip4/127.0.0.1/tcp/4001".into(),
                "/ip4/127.0.0.1/tcp/4001".into(),
            ],
            now - 10,
            600,
            &limits,
        )
        .expect("sign valid");
        let encoded = encode_provider_entry(&valid_entry, &limits).expect("encode valid");
        let record = decode_and_validate_provider_entry(
            &repo_id,
            Some(&peer_a),
            &encoded,
            now,
            &limits,
            86_400,
            300,
        )
        .expect("validate valid");
        assert_eq!(record.repo_id, repo_id);
        assert_eq!(record.peer_id, peer_a);
        assert_eq!(record.addresses, vec!["/ip4/127.0.0.1/tcp/4001".to_string()]);

        // 2. Empty signature rejected
        let mut unsigned = valid_entry.clone();
        unsigned.signature_hex.clear();
        assert!(matches!(
            validate_and_extract_provider_entry(
                &repo_id,
                Some(&peer_a),
                &unsigned,
                now,
                &limits,
                86_400,
                300,
            ),
            Err(PortError::Network(_))
        ));

        // 3. Tampered address rejected
        let mut tampered_addr = valid_entry.clone();
        tampered_addr.addresses = vec!["/ip4/127.0.0.1/tcp/9999".into()];
        assert!(matches!(
            validate_and_extract_provider_entry(
                &repo_id,
                Some(&peer_a),
                &tampered_addr,
                now,
                &limits,
                86_400,
                300,
            ),
            Err(PortError::Network(_))
        ));

        // 4. Spoofed peer_id (Keypair B signs, but claims PeerId A) rejected
        let mut spoofed_peer = DhtProviderEntry::sign(
            &kp_b,
            &repo_id,
            vec!["/ip4/127.0.0.1/tcp/4002".into()],
            now,
            600,
            &limits,
        )
        .expect("sign b");
        spoofed_peer.peer_id = peer_a.clone();
        assert!(matches!(
            validate_and_extract_provider_entry(
                &repo_id,
                Some(&peer_a),
                &spoofed_peer,
                now,
                &limits,
                86_400,
                300,
            ),
            Err(PortError::Network(_))
        ));

        // 5. Keypair A pubkey paired with PeerId B rejected
        let mut mismatched_pubkey = valid_entry.clone();
        mismatched_pubkey.peer_id = peer_b.clone();
        assert!(matches!(
            validate_and_extract_provider_entry(
                &repo_id,
                Some(&peer_b),
                &mismatched_pubkey,
                now,
                &limits,
                86_400,
                300,
            ),
            Err(PortError::Network(_))
        ));

        // 6. Wrong expected_peer_id rejected even with valid signature
        assert!(matches!(
            validate_and_extract_provider_entry(
                &repo_id,
                Some(&peer_b),
                &valid_entry,
                now,
                &limits,
                86_400,
                300,
            ),
            Err(PortError::Network(_))
        ));

        // 7. Wrong repo_id rejected
        assert!(matches!(
            validate_and_extract_provider_entry(
                &other_repo,
                Some(&peer_a),
                &valid_entry,
                now,
                &limits,
                86_400,
                300,
            ),
            Err(PortError::Network(_))
        ));

        // 8. Expired TTL rejected
        let expired = DhtProviderEntry::sign(
            &kp_a,
            &repo_id,
            vec!["/ip4/127.0.0.1/tcp/4001".into()],
            now - 1000,
            100,
            &limits,
        )
        .expect("sign expired");
        assert!(matches!(
            validate_and_extract_provider_entry(
                &repo_id,
                Some(&peer_a),
                &expired,
                now,
                &limits,
                86_400,
                300,
            ),
            Err(PortError::Network(_))
        ));

        // 9. Future timestamp within clock skew accepted; beyond skew rejected
        let future_ok = DhtProviderEntry::sign(
            &kp_a,
            &repo_id,
            vec!["/ip4/127.0.0.1/tcp/4010".into()],
            now + 300,
            600,
            &limits,
        )
        .expect("sign future ok");
        assert!(
            validate_and_extract_provider_entry(
                &repo_id,
                Some(&peer_a),
                &future_ok,
                now,
                &limits,
                86_400,
                300,
            )
            .is_ok()
        );
        let future_bad = DhtProviderEntry::sign(
            &kp_a,
            &repo_id,
            vec!["/ip4/127.0.0.1/tcp/4011".into()],
            now + 301,
            600,
            &limits,
        )
        .expect("sign future bad");
        assert!(matches!(
            validate_and_extract_provider_entry(
                &repo_id,
                Some(&peer_a),
                &future_bad,
                now,
                &limits,
                86_400,
                300,
            ),
            Err(PortError::Network(_))
        ));

        // 10. Multiaddr with mismatched /p2p/<other> rejected
        let mismatched_p2p_addr = format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer_b}");
        assert!(matches!(
            DhtProviderEntry::sign(
                &kp_a,
                &repo_id,
                vec![mismatched_p2p_addr],
                now,
                600,
                &limits,
            ),
            Err(PortError::Network(_))
        ));

        // 11. Oversized and corrupt JSON rejected
        let oversized = vec![b'{'; limits.max_dht_record_bytes + 1];
        assert!(matches!(
            decode_and_validate_provider_entry(
                &repo_id,
                Some(&peer_a),
                &oversized,
                now,
                &limits,
                86_400,
                300,
            ),
            Err(PortError::Network(_))
        ));
        assert!(matches!(
            decode_and_validate_provider_entry(
                &repo_id,
                Some(&peer_a),
                b"{corrupt",
                now,
                &limits,
                86_400,
                300,
            ),
            Err(PortError::Network(_))
        ));
    }

    #[test]
    fn provider_entry_key_binds_repo_and_peer_id() {
        let repo_id = "ab".repeat(32);
        let peer_id = test_keypair().public().to_peer_id().to_string();
        let key = provider_entry_key_bytes(&repo_id, &peer_id).expect("valid key");
        let expected = format!("{DHT_PROVIDER_ENTRY_KEY_PREFIX}{repo_id}/{peer_id}");
        assert_eq!(key, expected.as_bytes());
        assert!(matches!(
            provider_entry_key_bytes("bad", &peer_id),
            Err(PortError::InvalidInput(_))
        ));
        assert!(matches!(
            provider_entry_key_bytes(&repo_id, "not-a-peer"),
            Err(PortError::InvalidInput(_))
        ));
    }
}
