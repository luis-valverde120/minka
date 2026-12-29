use domain::errors::DomainError;
use ports::errors::PortError;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ApplicationError {
    #[error("repository not found: {0}")]
    RepoNotFound(String),

    #[error("policy chain is missing for repository: {0}")]
    MissingPolicyChain(String),

    #[error("proposal not found: {repo_id}/{proposal_id}")]
    ProposalNotFound {
        repo_id: String,
        proposal_id: String,
    },

    #[error("no providers found for repository: {0}")]
    NoProvidersFound(String),

    #[error("provider discovery budget exhausted for repository {repo_id} after inspecting {candidates_inspected} candidates")]
    DiscoveryBudgetExhausted {
        repo_id: String,
        candidates_inspected: usize,
    },

    #[error("sync attempt budget exhausted for repository {repo_id} after trying {attempted_providers} of {available_providers} providers")]
    SyncBudgetExhausted {
        repo_id: String,
        attempted_providers: usize,
        available_providers: usize,
    },

    #[error("remote peer {peer_id} is missing policy version {version} for repository {repo_id}")]
    RemotePolicyMissing {
        peer_id: String,
        repo_id: String,
        version: u64,
    },

    #[error("genesis policy council does not match repository identity document")]
    GenesisCouncilMismatch,

    #[error("genesis policy does not match repository identity commitment")]
    GenesisPolicyMismatch,

    #[error("latest policy pointer is missing or inconsistent for repository: {0}")]
    InconsistentLatestPolicy(String),

    #[error("concurrent policy rotation for repository {repo_id} (expected policy hash {expected_policy_hash})")]
    ConcurrentPolicyRotation {
        repo_id: String,
        expected_policy_hash: String,
    },

    #[error("signer returned unexpected public key (expected {expected}, actual {actual})")]
    SignerKeyMismatch { expected: String, actual: String },

    #[error(transparent)]
    Domain(#[from] DomainError),

    #[error(transparent)]
    Port(#[from] PortError),
}
