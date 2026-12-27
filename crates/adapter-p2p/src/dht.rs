use std::collections::HashSet;
use std::str::FromStr;

use libp2p::{Multiaddr, PeerId};
use ports::{PortError, ProviderRecord};
use serde::{Deserialize, Serialize};

use crate::config::P2pLimits;

pub const DHT_PROVIDER_KEY_PREFIX: &str = "p2p-git/v1/providers/";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhtProviderEntry {
    pub repo_id: String,
    pub peer_id: String,
    pub addresses: Vec<String>,
    pub published_at_unix_secs: u64,
    pub ttl_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhtProviderRecordSet {
    pub schema_version: u8,
    pub repo_id: String,
    pub providers: Vec<DhtProviderEntry>,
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

/// Deriva la clave DHT namespaced para un `repo_id` válido.
pub fn provider_record_key_bytes(repo_id: &str) -> Result<Vec<u8>, PortError> {
    validate_repo_id(repo_id)?;
    let mut key = Vec::with_capacity(DHT_PROVIDER_KEY_PREFIX.len() + repo_id.len());
    key.extend_from_slice(DHT_PROVIDER_KEY_PREFIX.as_bytes());
    key.extend_from_slice(repo_id.as_bytes());
    Ok(key)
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

fn validate_entry_to_provider_record(
    expected_repo_id: &str,
    entry: &DhtProviderEntry,
    limits: &P2pLimits,
) -> Option<ProviderRecord> {
    if entry.repo_id != expected_repo_id {
        return None;
    }
    if PeerId::from_str(&entry.peer_id).is_err() {
        return None;
    }
    if entry.addresses.is_empty() || entry.addresses.len() > limits.max_addresses_per_provider {
        return None;
    }

    let mut valid_addrs = Vec::with_capacity(entry.addresses.len());
    let mut seen_addrs = HashSet::with_capacity(entry.addresses.len());
    for addr in &entry.addresses {
        if addr.is_empty() || addr.len() > 256 {
            return None;
        }
        if Multiaddr::from_str(addr).is_err() {
            return None;
        }
        if seen_addrs.insert(addr.as_str()) {
            valid_addrs.push(addr.clone());
        }
    }

    Some(ProviderRecord {
        repo_id: expected_repo_id.to_string(),
        peer_id: entry.peer_id.clone(),
        addresses: valid_addrs,
    })
}

/// Serializa un conjunto de proveedores para almacenamiento DHT respetando el límite de tamaño.
pub fn encode_provider_record_set(
    record_set: &DhtProviderRecordSet,
    limits: &P2pLimits,
) -> Result<Vec<u8>, PortError> {
    validate_repo_id(&record_set.repo_id)?;
    if record_set.schema_version != 1 {
        return Err(PortError::InvalidInput(
            "unsupported DHT provider record schema version".into(),
        ));
    }
    if record_set.providers.len() > limits.max_provider_records {
        return Err(PortError::InvalidInput(
            "provider record set exceeds max_provider_records".into(),
        ));
    }

    let encoded = serde_json::to_vec(record_set)
        .map_err(|e| PortError::Network(format!("failed to encode DHT provider record: {e}")))?;
    if encoded.len() > limits.max_dht_record_bytes {
        return Err(PortError::Network(format!(
            "DHT provider record exceeds limit ({} > {} bytes)",
            encoded.len(),
            limits.max_dht_record_bytes
        )));
    }
    Ok(encoded)
}

/// Decodifica y sanea un registro DHT no confiable.
///
/// - Rechaza registros sobredimensionados, corruptos o con `repo_id` distinto.
/// - Descarta entradas expiradas/obsoletas o envenenadas (`PeerId`/`Multiaddr` inválidos).
/// - Deduplica proveedores por `peer_id`.
pub fn decode_and_validate_dht_record(
    expected_repo_id: &str,
    raw_bytes: &[u8],
    now_unix_secs: u64,
    limits: &P2pLimits,
    max_ttl_secs: u64,
    max_clock_skew_secs: u64,
) -> Result<Vec<ProviderRecord>, PortError> {
    validate_repo_id(expected_repo_id)?;

    if raw_bytes.len() > limits.max_dht_record_bytes {
        return Err(PortError::Network(format!(
            "DHT record exceeds limit ({} > {} bytes)",
            raw_bytes.len(),
            limits.max_dht_record_bytes
        )));
    }

    let record_set: DhtProviderRecordSet = serde_json::from_slice(raw_bytes)
        .map_err(|e| PortError::Network(format!("malformed DHT provider record: {e}")))?;

    if record_set.schema_version != 1 {
        return Err(PortError::Network(
            "unsupported DHT provider record schema version".into(),
        ));
    }
    if record_set.repo_id != expected_repo_id {
        return Err(PortError::Network(
            "DHT record repo_id does not match requested repo".into(),
        ));
    }
    if record_set.providers.len() > limits.max_provider_records {
        return Err(PortError::Network(
            "DHT record contains more providers than allowed".into(),
        ));
    }

    let mut seen_peers = HashSet::new();
    let mut accepted = Vec::new();
    for entry in &record_set.providers {
        if !is_entry_fresh(entry, now_unix_secs, max_ttl_secs, max_clock_skew_secs) {
            continue;
        }
        let Some(provider) = validate_entry_to_provider_record(expected_repo_id, entry, limits)
        else {
            continue;
        };
        if seen_peers.insert(provider.peer_id.clone()) {
            accepted.push(provider);
        }
    }

    Ok(accepted)
}

/// Incorpora o actualiza una entrada de proveedor, purgando entradas obsoletas o inválidas.
pub fn merge_provider_entry(
    expected_repo_id: &str,
    existing_raw: Option<&[u8]>,
    new_entry: DhtProviderEntry,
    now_unix_secs: u64,
    limits: &P2pLimits,
    max_ttl_secs: u64,
    max_clock_skew_secs: u64,
) -> Result<DhtProviderRecordSet, PortError> {
    validate_repo_id(expected_repo_id)?;
    if !is_entry_fresh(&new_entry, now_unix_secs, max_ttl_secs, max_clock_skew_secs)
        || validate_entry_to_provider_record(expected_repo_id, &new_entry, limits).is_none()
    {
        return Err(PortError::InvalidInput(
            "local DHT provider entry is invalid or expired".into(),
        ));
    }

    let mut providers = Vec::new();
    if let Some(raw) = existing_raw
        && raw.len() <= limits.max_dht_record_bytes
        && let Ok(parsed) = serde_json::from_slice::<DhtProviderRecordSet>(raw)
        && parsed.schema_version == 1
        && parsed.repo_id == expected_repo_id
    {
        for entry in parsed.providers {
            if entry.peer_id == new_entry.peer_id {
                continue;
            }
            if is_entry_fresh(&entry, now_unix_secs, max_ttl_secs, max_clock_skew_secs)
                && validate_entry_to_provider_record(expected_repo_id, &entry, limits).is_some()
            {
                providers.push(entry);
            }
        }
    }

    providers.push(new_entry);
    if providers.len() > limits.max_provider_records {
        let excess = providers.len() - limits.max_provider_records;
        providers.drain(0..excess);
    }

    Ok(DhtProviderRecordSet {
        schema_version: 1,
        repo_id: expected_repo_id.to_string(),
        providers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_peer_id() -> String {
        libp2p::identity::Keypair::generate_ed25519()
            .public()
            .to_peer_id()
            .to_string()
    }

    #[test]
    fn dht_record_validation_filters_stale_and_poisoned_entries() {
        let repo_id = "ab".repeat(32);
        let valid_peer = test_peer_id();
        let other_repo = "cd".repeat(32);
        let limits = P2pLimits::default();
        let now = 1_700_000_000;

        let record_set = DhtProviderRecordSet {
            schema_version: 1,
            repo_id: repo_id.clone(),
            providers: vec![
                // Valid
                DhtProviderEntry {
                    repo_id: repo_id.clone(),
                    peer_id: valid_peer.clone(),
                    addresses: vec!["/ip4/127.0.0.1/tcp/4001".into()],
                    published_at_unix_secs: now - 10,
                    ttl_secs: 600,
                },
                // Duplicate of valid peer
                DhtProviderEntry {
                    repo_id: repo_id.clone(),
                    peer_id: valid_peer.clone(),
                    addresses: vec!["/ip4/127.0.0.1/tcp/4002".into()],
                    published_at_unix_secs: now - 5,
                    ttl_secs: 600,
                },
                // Expired (stale)
                DhtProviderEntry {
                    repo_id: repo_id.clone(),
                    peer_id: test_peer_id(),
                    addresses: vec!["/ip4/127.0.0.1/tcp/4003".into()],
                    published_at_unix_secs: now - 1000,
                    ttl_secs: 100,
                },
                // Wrong repo_id
                DhtProviderEntry {
                    repo_id: other_repo,
                    peer_id: test_peer_id(),
                    addresses: vec!["/ip4/127.0.0.1/tcp/4004".into()],
                    published_at_unix_secs: now,
                    ttl_secs: 600,
                },
                // Invalid peer_id
                DhtProviderEntry {
                    repo_id: repo_id.clone(),
                    peer_id: "not-a-peer-id".into(),
                    addresses: vec!["/ip4/127.0.0.1/tcp/4005".into()],
                    published_at_unix_secs: now,
                    ttl_secs: 600,
                },
                // Invalid multiaddr
                DhtProviderEntry {
                    repo_id: repo_id.clone(),
                    peer_id: test_peer_id(),
                    addresses: vec!["http://not-a-multiaddr".into()],
                    published_at_unix_secs: now,
                    ttl_secs: 600,
                },
            ],
        };

        let raw = match encode_provider_record_set(&record_set, &limits) {
            Ok(bytes) => bytes,
            Err(e) => panic!("expected encode ok, got {e}"),
        };
        let providers =
            match decode_and_validate_dht_record(&repo_id, &raw, now, &limits, 86_400, 300) {
                Ok(p) => p,
                Err(e) => panic!("expected decode ok, got {e}"),
            };

        assert_eq!(providers.len(), 1);
        assert_eq!(providers[0].peer_id, valid_peer);

        // Future timestamp within clock skew is accepted; beyond skew is rejected
        let future_peer_ok = test_peer_id();
        let future_peer_bad = test_peer_id();
        let future_set = DhtProviderRecordSet {
            schema_version: 1,
            repo_id: repo_id.clone(),
            providers: vec![
                DhtProviderEntry {
                    repo_id: repo_id.clone(),
                    peer_id: future_peer_ok.clone(),
                    addresses: vec!["/ip4/127.0.0.1/tcp/4010".into()],
                    published_at_unix_secs: now + 300,
                    ttl_secs: 600,
                },
                DhtProviderEntry {
                    repo_id: repo_id.clone(),
                    peer_id: future_peer_bad,
                    addresses: vec!["/ip4/127.0.0.1/tcp/4011".into()],
                    published_at_unix_secs: now + 301,
                    ttl_secs: 600,
                },
            ],
        };
        let future_raw = match encode_provider_record_set(&future_set, &limits) {
            Ok(bytes) => bytes,
            Err(e) => panic!("expected encode ok, got {e}"),
        };
        let future_accepted =
            match decode_and_validate_dht_record(&repo_id, &future_raw, now, &limits, 86_400, 300) {
                Ok(p) => p,
                Err(e) => panic!("expected decode ok, got {e}"),
            };
        assert_eq!(future_accepted.len(), 1);
        assert_eq!(future_accepted[0].peer_id, future_peer_ok);

        // Wrong top-level repo_id rejected
        assert!(matches!(
            decode_and_validate_dht_record(&"ef".repeat(32), &raw, now, &limits, 86_400, 300),
            Err(PortError::Network(_))
        ));

        // Oversized record rejected
        let oversized = vec![b'{'; limits.max_dht_record_bytes + 1];
        assert!(matches!(
            decode_and_validate_dht_record(&repo_id, &oversized, now, &limits, 86_400, 300),
            Err(PortError::Network(_))
        ));

        // Corrupted JSON rejected
        assert!(matches!(
            decode_and_validate_dht_record(&repo_id, b"{corrupt", now, &limits, 86_400, 300),
            Err(PortError::Network(_))
        ));
    }
}
