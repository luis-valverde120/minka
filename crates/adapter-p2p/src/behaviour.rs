use libp2p::kad::store::MemoryStore;
use libp2p::swarm::NetworkBehaviour;
use libp2p::{connection_limits, identify, kad, request_response};

use crate::codec::{GovernanceCodec, ObjectCodec};

#[derive(NetworkBehaviour)]
pub(crate) struct P2pGitBehaviour {
    pub(crate) connection_limits: connection_limits::Behaviour,
    pub(crate) kad: kad::Behaviour<MemoryStore>,
    pub(crate) governance: request_response::Behaviour<GovernanceCodec>,
    pub(crate) objects: request_response::Behaviour<ObjectCodec>,
    pub(crate) identify: identify::Behaviour,
}
