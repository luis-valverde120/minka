use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DomainError {
    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),

    #[error("invalid cryptographic signature: {0}")]
    InvalidSignature(String),

    #[error("signature verification failed for key: {0}")]
    SignatureVerificationFailed(String),

    #[error("duplicate signer detected: {0}")]
    DuplicateSigner(String),

    #[error("repo_id does not match the initial identity document hash")]
    RepoIdMismatch,

    #[error("non-consecutive policy version (expected {expected}, got {actual})")]
    NonConsecutivePolicyVersion { expected: u64, actual: u64 },

    #[error("broken policy chain: prev_policy_hash does not match")]
    BrokenPolicyChain,

    #[error("genesis policy must have prev_policy_hash set to None")]
    GenesisMustNotHavePrevHash,

    #[error("post-genesis policies require prev_policy_hash")]
    MissingPrevPolicyHash,

    #[error("signer {0} does not have an authorized role for this action")]
    UnauthorizedRole(String),

    #[error("insufficient approvals: required {required}, valid {actual}")]
    InsufficientApprovals { required: usize, actual: usize },

    #[error("council cannot be empty")]
    EmptyCouncil,

    #[error("invalid quorum threshold (required {required}, eligible members {eligible})")]
    InvalidQuorumThreshold { required: usize, eligible: usize },

    #[error("canonical serialization error: {0}")]
    Serialization(String),
}
