use async_trait::async_trait;
use domain::identity::{PeerId, RepoId};
use domain::policy::SignedPolicyDocument;
use domain::refs_and_proposals::{Proposal, ProposalVote, SignedRefUpdate};

use crate::errors::PortError;

/// Perfil de transporte para aislar tráfico estándar de perfiles privados (por ejemplo, Tor).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportProfile {
    StandardP2p,
    RestrictedTor,
}

/// Registro de localización devuelto por descubrimiento (nunca fuente de verdad de estado).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderRecord {
    pub repo_id: RepoId,
    pub peer_id: PeerId,
    pub addresses: Vec<String>,
}

/// Descubrimiento de proveedores en la red (por ejemplo, DHT solo para localización).
#[async_trait]
pub trait PeerDiscovery: Send + Sync {
    async fn announce_provider(
        &self,
        repo_id: &str,
        profile: TransportProfile,
    ) -> Result<(), PortError>;

    async fn find_providers(
        &self,
        repo_id: &str,
        profile: TransportProfile,
    ) -> Result<Vec<ProviderRecord>, PortError>;
}

/// Transporte P2P para consultar y difundir documentos que deben verificarse localmente en `domain`.
#[async_trait]
pub trait P2pTransport: Send + Sync {
    async fn fetch_latest_policy(
        &self,
        peer_id: &str,
        repo_id: &str,
        profile: TransportProfile,
    ) -> Result<Option<SignedPolicyDocument>, PortError>;

    async fn fetch_policy(
        &self,
        peer_id: &str,
        repo_id: &str,
        version: u64,
        profile: TransportProfile,
    ) -> Result<Option<SignedPolicyDocument>, PortError>;

    async fn fetch_ref_update(
        &self,
        peer_id: &str,
        repo_id: &str,
        ref_name: &str,
        profile: TransportProfile,
    ) -> Result<Option<SignedRefUpdate>, PortError>;

    async fn broadcast_policy(
        &self,
        policy: &SignedPolicyDocument,
        profile: TransportProfile,
    ) -> Result<(), PortError>;

    async fn broadcast_proposal(
        &self,
        proposal: &Proposal,
        profile: TransportProfile,
    ) -> Result<(), PortError>;

    async fn broadcast_proposal_vote(
        &self,
        vote: &ProposalVote,
        profile: TransportProfile,
    ) -> Result<(), PortError>;

    async fn broadcast_ref_update(
        &self,
        update: &SignedRefUpdate,
        profile: TransportProfile,
    ) -> Result<(), PortError>;
}
