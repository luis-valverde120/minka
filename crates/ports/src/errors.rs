use domain::errors::DomainError;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PortError {
    #[error("resource not found: {0}")]
    NotFound(String),

    #[error("state conflict: {0}")]
    Conflict(String),

    #[error("concurrent policy rotation detected (expected policy hash {expected_policy_hash})")]
    PolicyChanged { expected_policy_hash: String },

    #[error("storage error: {0}")]
    Storage(String),

    #[error("network error: {0}")]
    Network(String),

    #[error("peer unreachable: {0}")]
    PeerUnreachable(String),

    #[error("operation timed out")]
    Timeout,

    #[error("signing error: {0}")]
    Signing(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error(transparent)]
    Domain(#[from] DomainError),
}
