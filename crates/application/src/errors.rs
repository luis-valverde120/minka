use domain::errors::DomainError;
use ports::errors::PortError;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ApplicationError {
    #[error("repository not found: {0}")]
    RepoNotFound(String),

    #[error("policy chain is missing for repository: {0}")]
    MissingPolicyChain(String),

    #[error("genesis policy council does not match repository identity document")]
    GenesisCouncilMismatch,

    #[error("genesis policy does not match repository identity commitment")]
    GenesisPolicyMismatch,

    #[error("latest policy pointer is missing or inconsistent for repository: {0}")]
    InconsistentLatestPolicy(String),

    #[error("signer returned unexpected public key (expected {expected}, actual {actual})")]
    SignerKeyMismatch { expected: String, actual: String },

    #[error(transparent)]
    Domain(#[from] DomainError),

    #[error(transparent)]
    Port(#[from] PortError),
}
