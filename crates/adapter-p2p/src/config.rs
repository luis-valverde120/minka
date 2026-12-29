use std::time::Duration;

use ports::PortError;

/// Límites explícitos de tamaño y concurrencia para proteger memoria y red.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pLimits {
    pub max_governance_frame_bytes: usize,
    pub max_object_frame_bytes: usize,
    pub max_chunk_bytes: usize,
    pub max_chunks_per_object: u32,
    pub max_object_bytes: u64,
    pub max_dht_record_bytes: usize,
    pub max_provider_records: usize,
    pub max_provider_candidates_to_inspect: usize,
    pub max_provider_verification_concurrency: usize,
    pub max_addresses_per_provider: usize,
    pub max_in_flight_chunks: usize,
    pub max_inbound_tasks_global: usize,
    pub max_inbound_tasks_per_peer: usize,
    pub max_dedup_entries: usize,
    pub max_established_connections: u32,
    pub max_established_per_peer: u32,
    pub max_pending_incoming_connections: u32,
    pub max_pending_outgoing_connections: u32,
    pub max_concurrent_dht_queries: usize,
    pub max_announced_repos: usize,
    pub max_invalid_sig_cooldown_entries: usize,
    pub dht_provider_candidate_channel_capacity: usize,
}

impl Default for P2pLimits {
    fn default() -> Self {
        Self {
            max_governance_frame_bytes: 256 * 1024,
            // Los chunks se codifican en hex (expansión exacta 2x) + metadatos JSON.
            max_object_frame_bytes: 192 * 1024,
            max_chunk_bytes: 64 * 1024,
            max_chunks_per_object: 4096,
            max_object_bytes: 16 * 1024 * 1024,
            max_dht_record_bytes: 16 * 1024,
            max_provider_records: 64,
            max_provider_candidates_to_inspect: 256,
            max_provider_verification_concurrency: 4,
            max_addresses_per_provider: 16,
            max_in_flight_chunks: 4,
            max_inbound_tasks_global: 64,
            max_inbound_tasks_per_peer: 8,
            max_dedup_entries: 512,
            max_established_connections: 64,
            max_established_per_peer: 2,
            max_pending_incoming_connections: 16,
            max_pending_outgoing_connections: 16,
            max_concurrent_dht_queries: 32,
            max_announced_repos: 256,
            max_invalid_sig_cooldown_entries: 512,
            dht_provider_candidate_channel_capacity: 256,
        }
    }
}

/// Timeouts configurables para operaciones de red, DHT y sincronización.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pTimeouts {
    pub dial_timeout: Duration,
    pub request_response_timeout: Duration,
    pub dht_query_timeout: Duration,
    pub dht_discovery_budget: Duration,
    pub dht_reannounce_interval: Duration,
    pub idle_connection_timeout: Duration,
    pub sync_budget: Duration,
    pub invalid_sig_cooldown_base: Duration,
    pub invalid_sig_cooldown_max: Duration,
}

impl Default for P2pTimeouts {
    fn default() -> Self {
        Self {
            dial_timeout: Duration::from_secs(5),
            request_response_timeout: Duration::from_secs(5),
            dht_query_timeout: Duration::from_secs(5),
            dht_discovery_budget: Duration::from_secs(10),
            dht_reannounce_interval: Duration::from_secs(1800),
            idle_connection_timeout: Duration::from_secs(30),
            sync_budget: Duration::from_secs(30),
            invalid_sig_cooldown_base: Duration::from_secs(5),
            invalid_sig_cooldown_max: Duration::from_secs(300),
        }
    }
}

/// Política de reintentos acotados con backoff exponencial y jitter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryPolicy {
    pub max_attempts: usize,
    pub base_backoff: Duration,
    pub max_backoff: Duration,
    pub jitter_max: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_millis(500),
            jitter_max: Duration::from_millis(25),
        }
    }
}

impl RetryPolicy {
    /// Calcula el retardo para un intento fallido (base 0) usando entropía del SO para el jitter.
    pub fn compute_backoff(&self, attempt_index: usize) -> Duration {
        let shift = attempt_index.min(16) as u32;
        let factor = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        let exp_backoff = self
            .base_backoff
            .saturating_mul(factor)
            .min(self.max_backoff);

        let jitter_ms_cap = self.jitter_max.as_millis();
        if jitter_ms_cap == 0 {
            return exp_backoff;
        }

        let mut buf = [0u8; 8];
        if getrandom::getrandom(&mut buf).is_err() {
            return exp_backoff;
        }
        let sample = u64::from_le_bytes(buf) as u128;
        let jitter_ms = sample % (jitter_ms_cap + 1);
        let jitter = Duration::from_millis(jitter_ms.min(u64::MAX as u128) as u64);
        exp_backoff.saturating_add(jitter)
    }
}

/// Configuración completa de un nodo `Libp2pNode`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pConfig {
    pub limits: P2pLimits,
    pub timeouts: P2pTimeouts,
    pub retry: RetryPolicy,
    pub dht_record_ttl_secs: u64,
    pub max_dht_record_ttl_secs: u64,
    pub max_dht_clock_skew_secs: u64,
    pub inbound_channel_capacity: usize,
}

impl Default for P2pConfig {
    fn default() -> Self {
        Self {
            limits: P2pLimits::default(),
            timeouts: P2pTimeouts::default(),
            retry: RetryPolicy::default(),
            dht_record_ttl_secs: 3600,
            max_dht_record_ttl_secs: 86_400,
            max_dht_clock_skew_secs: 300,
            inbound_channel_capacity: 128,
        }
    }
}

impl P2pConfig {
    pub fn validate(&self) -> Result<(), PortError> {
        let l = &self.limits;
        if l.max_governance_frame_bytes == 0 || l.max_object_frame_bytes == 0 {
            return Err(PortError::InvalidInput(
                "frame size limits must be greater than zero".into(),
            ));
        }
        let min_object_frame = l.max_chunk_bytes.saturating_mul(2).saturating_add(1024);
        if l.max_chunk_bytes == 0 || l.max_object_frame_bytes < min_object_frame {
            return Err(PortError::InvalidInput(
                "max_object_frame_bytes must fit a hex-encoded max_chunk_bytes plus metadata overhead"
                    .into(),
            ));
        }
        if l.max_chunks_per_object == 0 || l.max_object_bytes == 0 {
            return Err(PortError::InvalidInput(
                "max_chunks_per_object and max_object_bytes must be greater than zero".into(),
            ));
        }
        if l.max_dht_record_bytes == 0
            || l.max_provider_records == 0
            || l.max_provider_candidates_to_inspect < l.max_provider_records
            || l.max_provider_verification_concurrency == 0
            || l.max_provider_verification_concurrency > l.max_concurrent_dht_queries
            || l.max_addresses_per_provider == 0
        {
            return Err(PortError::InvalidInput(
                "DHT record and provider limits must be greater than zero".into(),
            ));
        }
        if l.max_in_flight_chunks == 0
            || l.max_dedup_entries == 0
            || l.max_inbound_tasks_global == 0
            || l.max_inbound_tasks_per_peer == 0
            || l.max_inbound_tasks_per_peer > l.max_inbound_tasks_global
        {
            return Err(PortError::InvalidInput(
                "concurrency and dedup limits are invalid".into(),
            ));
        }

        if l.max_established_connections == 0
            || l.max_established_per_peer == 0
            || l.max_established_per_peer > l.max_established_connections
            || l.max_pending_incoming_connections == 0
            || l.max_pending_outgoing_connections == 0
            || l.max_concurrent_dht_queries == 0
            || l.max_announced_repos == 0
            || l.max_invalid_sig_cooldown_entries == 0
            || l.dht_provider_candidate_channel_capacity == 0
        {
            return Err(PortError::InvalidInput(
                "connection and DHT concurrency limits are invalid".into(),
            ));
        }

        let t = &self.timeouts;
        if t.dial_timeout.is_zero()
            || t.request_response_timeout.is_zero()
            || t.dht_query_timeout.is_zero()
            || t.dht_discovery_budget.is_zero()
            || t.dht_reannounce_interval.is_zero()
            || t.idle_connection_timeout.is_zero()
            || t.sync_budget.is_zero()
            || t.invalid_sig_cooldown_base.is_zero()
            || t.invalid_sig_cooldown_max < t.invalid_sig_cooldown_base
        {
            return Err(PortError::InvalidInput(
                "timeouts must be greater than zero".into(),
            ));
        }

        if self.retry.max_attempts == 0 {
            return Err(PortError::InvalidInput(
                "retry max_attempts must be at least 1".into(),
            ));
        }
        if self.dht_record_ttl_secs == 0
            || self.max_dht_record_ttl_secs == 0
            || self.dht_record_ttl_secs > self.max_dht_record_ttl_secs
            || self.max_dht_clock_skew_secs > self.max_dht_record_ttl_secs
            || t.dht_reannounce_interval >= Duration::from_secs(self.dht_record_ttl_secs)
        {
            return Err(PortError::InvalidInput(
                "invalid DHT TTL, reannounce interval, or clock skew configuration".into(),
            ));
        }
        if self.inbound_channel_capacity == 0 {
            return Err(PortError::InvalidInput(
                "inbound_channel_capacity must be greater than zero".into(),
            ));
        }

        Ok(())
    }
}
