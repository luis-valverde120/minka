use std::collections::{HashMap, HashSet};

use domain::errors::DomainError;
use domain::identity::RepoId;
use domain::policy::SignedPolicyDocument;
use domain::refs_and_proposals::SignedRefUpdate;
use domain::repo_identity::RepoIdentityDoc;
use ports::{P2pTransport, PeerDiscovery, PolicyStore, PortError, RepoStore, TransportProfile};

use crate::errors::ApplicationError;
use crate::policy_service::{verify_policy_chain_from_stores, verify_policy_slice};

enum CandidateSyncOutcome {
    Verified {
        effective_tip: SignedPolicyDocument,
        remote_chain: Vec<SignedPolicyDocument>,
        validated_updates: Vec<SignedRefUpdate>,
    },
    ProviderFailed(ApplicationError),
    PolicyForkConflict(ApplicationError),
    LocalStoreFailed(ApplicationError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub repo_id: RepoId,
    pub synced_policy_version: u64,
    pub policies_saved: usize,
    pub refs_updated: usize,
}

pub struct SyncService<R, P, D, T>
where
    R: RepoStore,
    P: PolicyStore,
    D: PeerDiscovery,
    T: P2pTransport,
{
    repo_store: R,
    policy_store: P,
    discovery: D,
    transport: T,
    max_provider_attempts: Option<usize>,
}

impl<R, P, D, T> SyncService<R, P, D, T>
where
    R: RepoStore,
    P: PolicyStore,
    D: PeerDiscovery,
    T: P2pTransport,
{
    pub fn new(repo_store: R, policy_store: P, discovery: D, transport: T) -> Self {
        Self {
            repo_store,
            policy_store,
            discovery,
            transport,
            max_provider_attempts: None,
        }
    }

    /// Acota opcionalmente cuántos proveedores únicos válidos intenta sincronizar `sync_repo`.
    /// Si no se configura, se intentan todos los proveedores válidos devueltos por descubrimiento.
    pub fn with_max_provider_attempts(mut self, max_attempts: usize) -> Self {
        self.max_provider_attempts = Some(max_attempts.max(1));
        self
    }

    #[allow(clippy::too_many_arguments)]
    async fn try_sync_from_provider(
        &self,
        peer_id: &str,
        repo_id: &str,
        profile: TransportProfile,
        identity_doc: &RepoIdentityDoc,
        local_by_version: &HashMap<u64, SignedPolicyDocument>,
        local_tip: Option<&SignedPolicyDocument>,
    ) -> CandidateSyncOutcome {
        let remote_latest = match self
            .transport
            .fetch_latest_policy(peer_id, repo_id, profile)
            .await
        {
            Ok(Some(latest)) => latest,
            Ok(None) => {
                return CandidateSyncOutcome::ProviderFailed(ApplicationError::MissingPolicyChain(
                    repo_id.to_string(),
                ));
            }
            Err(err) => return CandidateSyncOutcome::ProviderFailed(err.into()),
        };

        if remote_latest.payload.repo_id != repo_id {
            return CandidateSyncOutcome::ProviderFailed(DomainError::RepoIdMismatch.into());
        }

        let remote_latest_version = remote_latest.payload.version;
        if remote_latest_version == 0 {
            return CandidateSyncOutcome::ProviderFailed(
                DomainError::NonConsecutivePolicyVersion {
                    expected: 1,
                    actual: 0,
                }
                .into(),
            );
        }

        let mut remote_chain = Vec::new();
        for version in 1..remote_latest_version {
            match self
                .transport
                .fetch_policy(peer_id, repo_id, version, profile)
                .await
            {
                Ok(Some(policy)) => remote_chain.push(policy),
                Ok(None) => {
                    return CandidateSyncOutcome::ProviderFailed(
                        ApplicationError::RemotePolicyMissing {
                            peer_id: peer_id.to_string(),
                            repo_id: repo_id.to_string(),
                            version,
                        },
                    );
                }
                Err(err) => return CandidateSyncOutcome::ProviderFailed(err.into()),
            }
        }
        remote_chain.push(remote_latest);

        let remote_tip = match verify_policy_slice(repo_id, identity_doc, &remote_chain) {
            Ok(tip) => tip,
            Err(err) => return CandidateSyncOutcome::ProviderFailed(err),
        };

        for remote_policy in &remote_chain {
            if let Some(local_policy) = local_by_version.get(&remote_policy.payload.version) {
                let local_hash = match local_policy.policy_hash() {
                    Ok(h) => h,
                    Err(err) => return CandidateSyncOutcome::LocalStoreFailed(err.into()),
                };
                let remote_hash = match remote_policy.policy_hash() {
                    Ok(h) => h,
                    Err(err) => return CandidateSyncOutcome::ProviderFailed(err.into()),
                };
                if local_hash != remote_hash {
                    return CandidateSyncOutcome::PolicyForkConflict(
                        PortError::Conflict(
                            "remote policy chain forks from local verified chain".into(),
                        )
                        .into(),
                    );
                }
            }
        }

        let effective_tip = match local_tip {
            Some(local) if local.payload.version > remote_tip.payload.version => local.clone(),
            _ => remote_tip.clone(),
        };

        let mut validated_updates: Vec<SignedRefUpdate> = Vec::new();
        for ref_name in effective_tip.payload.protected_branches.keys() {
            let update_opt = match self
                .transport
                .fetch_ref_update(peer_id, repo_id, ref_name, profile)
                .await
            {
                Ok(opt) => opt,
                Err(err) => return CandidateSyncOutcome::ProviderFailed(err.into()),
            };
            if let Some(update) = update_opt {
                let local_ref_tip = match self.repo_store.get_ref_tip(repo_id, ref_name).await {
                    Ok(tip) => tip,
                    Err(err) => return CandidateSyncOutcome::LocalStoreFailed(err.into()),
                };
                if local_ref_tip.as_deref() == Some(update.payload.new_commit.as_str()) {
                    continue;
                }
                if let Err(err) = update
                    .verify_transition_from(local_ref_tip.as_deref(), &effective_tip.payload)
                {
                    return CandidateSyncOutcome::ProviderFailed(err.into());
                }
                validated_updates.push(update);
            }
        }

        CandidateSyncOutcome::Verified {
            effective_tip,
            remote_chain,
            validated_updates,
        }
    }

    /// Descubre proveedores, prueba candidatos de forma acotada omitiendo proveedores caídos,
    /// lentos o con cadenas inválidas, autentica la cadena de políticas remota desde `v1`
    /// (incluyendo el compromiso génesis en `RepoIdentityDoc`, `prev_policy_hash`, `repo_id` y firmas)
    /// y valida las actualizaciones de referencia en memoria antes de persistir nada localmente.
    pub async fn sync_repo(
        &self,
        repo_id: &str,
        profile: TransportProfile,
    ) -> Result<SyncReport, ApplicationError> {
        let identity_doc = self
            .repo_store
            .get_repo_identity(repo_id)
            .await?
            .ok_or_else(|| ApplicationError::RepoNotFound(repo_id.to_string()))?;

        identity_doc.verify_repo_id(repo_id)?;

        let local_policies = self.policy_store.list_policies(repo_id).await?;
        let (local_by_version, local_tip) = if local_policies.is_empty() {
            (HashMap::new(), None)
        } else {
            let (_doc, tip) =
                verify_policy_chain_from_stores(&self.repo_store, &self.policy_store, repo_id)
                    .await?;
            let map: HashMap<u64, SignedPolicyDocument> = local_policies
                .into_iter()
                .map(|p| (p.payload.version, p))
                .collect();
            (map, Some(tip))
        };
        let local_latest_version = local_tip.as_ref().map(|p| p.payload.version).unwrap_or(0);
        let expected_local_policy_hash = local_tip
            .as_ref()
            .map(SignedPolicyDocument::policy_hash)
            .transpose()?;

        let discovery = self.discovery.find_providers(repo_id, profile).await?;
        let mut seen_peers: HashSet<String> = HashSet::new();
        let mut unique_providers = Vec::with_capacity(discovery.providers.len());
        for provider in discovery.providers {
            if seen_peers.insert(provider.peer_id.clone()) {
                unique_providers.push(provider);
            }
        }
        if unique_providers.is_empty() {
            if discovery.budget_exhausted {
                return Err(ApplicationError::DiscoveryBudgetExhausted {
                    repo_id: repo_id.to_string(),
                    candidates_inspected: discovery.candidates_inspected,
                });
            }
            return Err(ApplicationError::NoProvidersFound(repo_id.to_string()));
        }

        let attempt_budget = self.max_provider_attempts.unwrap_or(unique_providers.len());
        let mut first_specific_error: Option<ApplicationError> = None;
        let mut last_error: Option<ApplicationError> = None;
        let mut attempts = 0usize;
        let mut verified: Option<(
            SignedPolicyDocument,
            Vec<SignedPolicyDocument>,
            Vec<SignedRefUpdate>,
        )> = None;

        for provider in &unique_providers {
            if attempts >= attempt_budget {
                break;
            }
            attempts += 1;

            match self
                .try_sync_from_provider(
                    &provider.peer_id,
                    repo_id,
                    profile,
                    &identity_doc,
                    &local_by_version,
                    local_tip.as_ref(),
                )
                .await
            {
                CandidateSyncOutcome::Verified {
                    effective_tip,
                    remote_chain,
                    validated_updates,
                } => {
                    verified = Some((effective_tip, remote_chain, validated_updates));
                    break;
                }
                CandidateSyncOutcome::PolicyForkConflict(err) => {
                    return Err(err);
                }
                CandidateSyncOutcome::LocalStoreFailed(err) => {
                    return Err(err);
                }
                CandidateSyncOutcome::ProviderFailed(err) => {
                    if first_specific_error.is_none()
                        && !matches!(err, ApplicationError::MissingPolicyChain(_))
                    {
                        first_specific_error = Some(err);
                    } else {
                        last_error = Some(err);
                    }
                }
            }
        }

        let (effective_tip, remote_chain, validated_updates) = match verified {
            Some(bundle) => bundle,
            None => {
                if attempts < unique_providers.len() {
                    return Err(ApplicationError::SyncBudgetExhausted {
                        repo_id: repo_id.to_string(),
                        attempted_providers: attempts,
                        available_providers: unique_providers.len(),
                    });
                }
                if discovery.budget_exhausted {
                    return Err(ApplicationError::DiscoveryBudgetExhausted {
                        repo_id: repo_id.to_string(),
                        candidates_inspected: discovery.candidates_inspected,
                    });
                }
                return Err(first_specific_error
                    .or(last_error)
                    .unwrap_or_else(|| ApplicationError::MissingPolicyChain(repo_id.to_string())));
            }
        };

        let new_policies: Vec<SignedPolicyDocument> = remote_chain
            .into_iter()
            .filter(|policy| policy.payload.version > local_latest_version)
            .collect();

        self.repo_store
            .apply_sync_batch_atomic(
                repo_id,
                expected_local_policy_hash.as_deref(),
                &new_policies,
                &validated_updates,
            )
            .await
            .map_err(|err| match err {
                PortError::PolicyChanged {
                    expected_policy_hash,
                } => ApplicationError::ConcurrentPolicyRotation {
                    repo_id: repo_id.to_string(),
                    expected_policy_hash,
                },
                other => ApplicationError::Port(other),
            })?;

        Ok(SyncReport {
            repo_id: repo_id.to_string(),
            synced_policy_version: effective_tip.payload.version,
            policies_saved: new_policies.len(),
            refs_updated: validated_updates.len(),
        })
    }
}
