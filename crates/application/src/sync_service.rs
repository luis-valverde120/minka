use std::collections::HashMap;

use domain::errors::DomainError;
use domain::identity::RepoId;
use domain::policy::SignedPolicyDocument;
use domain::refs_and_proposals::SignedRefUpdate;
use ports::{P2pTransport, PeerDiscovery, PolicyStore, PortError, RepoStore, TransportProfile};

use crate::errors::ApplicationError;
use crate::policy_service::{verify_policy_chain_from_stores, verify_policy_slice};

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
        }
    }

    /// Descubre proveedores, descarga y autentica toda la cadena de políticas remota desde `v1`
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

        let providers = self.discovery.find_providers(repo_id, profile).await?;
        if providers.is_empty() {
            return Err(ApplicationError::NoProvidersFound(repo_id.to_string()));
        }

        let mut selected_peer: Option<String> = None;
        let mut remote_latest: Option<SignedPolicyDocument> = None;
        for provider in &providers {
            if let Some(latest) = self
                .transport
                .fetch_latest_policy(&provider.peer_id, repo_id, profile)
                .await?
            {
                selected_peer = Some(provider.peer_id.clone());
                remote_latest = Some(latest);
                break;
            }
        }

        let (peer_id, remote_latest) = match (selected_peer, remote_latest) {
            (Some(peer), Some(latest)) => (peer, latest),
            _ => return Err(ApplicationError::MissingPolicyChain(repo_id.to_string())),
        };

        if remote_latest.payload.repo_id != repo_id {
            return Err(DomainError::RepoIdMismatch.into());
        }

        let remote_latest_version = remote_latest.payload.version;
        if remote_latest_version == 0 {
            return Err(DomainError::NonConsecutivePolicyVersion {
                expected: 1,
                actual: 0,
            }
            .into());
        }

        let mut remote_chain = Vec::new();
        for version in 1..remote_latest_version {
            let policy = self
                .transport
                .fetch_policy(&peer_id, repo_id, version, profile)
                .await?
                .ok_or_else(|| ApplicationError::RemotePolicyMissing {
                    peer_id: peer_id.clone(),
                    repo_id: repo_id.to_string(),
                    version,
                })?;
            remote_chain.push(policy);
        }
        remote_chain.push(remote_latest);

        let remote_tip = verify_policy_slice(repo_id, &identity_doc, &remote_chain)?;

        for remote_policy in &remote_chain {
            if let Some(local_policy) = local_by_version.get(&remote_policy.payload.version)
                && local_policy.policy_hash()? != remote_policy.policy_hash()?
            {
                return Err(PortError::Conflict(
                    "remote policy chain forks from local verified chain".into(),
                )
                .into());
            }
        }

        let effective_tip = match &local_tip {
            Some(local) if local.payload.version > remote_tip.payload.version => local.clone(),
            _ => remote_tip.clone(),
        };

        let mut validated_updates: Vec<SignedRefUpdate> = Vec::new();
        for ref_name in effective_tip.payload.protected_branches.keys() {
            if let Some(update) = self
                .transport
                .fetch_ref_update(&peer_id, repo_id, ref_name, profile)
                .await?
            {
                let local_ref_tip = self.repo_store.get_ref_tip(repo_id, ref_name).await?;
                if local_ref_tip.as_deref() == Some(update.payload.new_commit.as_str()) {
                    continue;
                }
                update.verify_transition_from(
                    local_ref_tip.as_deref(),
                    &effective_tip.payload,
                )?;
                validated_updates.push(update);
            }
        }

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
