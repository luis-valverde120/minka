use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::exit_codes::{
    EXIT_DOMAIN_OR_STORE, EXIT_INVALID_ARGS, EXIT_IPC_OR_DAEMON, EXIT_NETWORK,
};

pub const IPC_VERSION: u16 = 1;
pub const MIN_CONTROL_FRAME_BYTES: usize = 64 * 1024;
pub const DEFAULT_MAX_FRAME_BYTES: usize = 256 * 1024;
pub const MAX_CONTROL_FRAME_BYTES: usize = 1024 * 1024;
pub const DEFAULT_IPC_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcLimits {
    pub max_frame_bytes: usize,
}

impl Default for IpcLimits {
    fn default() -> Self {
        Self {
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        }
    }
}

impl IpcLimits {
    pub fn validate(self) -> Result<Self, IpcError> {
        if self.max_frame_bytes < MIN_CONTROL_FRAME_BYTES
            || self.max_frame_bytes > MAX_CONTROL_FRAME_BYTES
        {
            return Err(IpcError::InvalidArguments(format!(
                "max_frame_bytes must be between {MIN_CONTROL_FRAME_BYTES} and {MAX_CONTROL_FRAME_BYTES}"
            )));
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpcTransportProfile {
    StandardP2p,
    RestrictedTor,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcSignatureProof {
    pub signer_public_key: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcRefEntry {
    pub ref_name: String,
    pub commit: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcRequestEnvelope {
    pub ipc_version: u16,
    pub command: IpcCommand,
}

impl IpcRequestEnvelope {
    pub fn new(command: IpcCommand) -> Self {
        Self {
            ipc_version: IPC_VERSION,
            command,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcCommand {
    Status,
    Stop,
    Sync {
        repo_id: String,
        profile: IpcTransportProfile,
    },
    Refs {
        repo_id: String,
    },
    Propose {
        proposal_id: String,
        repo_id: String,
        target_ref: String,
        base_commit: Option<String>,
        proposed_commit: String,
        profile: IpcTransportProfile,
    },
    Vote {
        repo_id: String,
        proposal_id: String,
        ref_update_approvals: Vec<IpcSignatureProof>,
        profile: IpcTransportProfile,
    },
}

impl IpcCommand {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Stop => "stop",
            Self::Sync { .. } => "sync",
            Self::Refs { .. } => "refs",
            Self::Propose { .. } => "propose",
            Self::Vote { .. } => "vote",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcErrorPayload {
    pub code: String,
    pub exit_code: u8,
    pub message: String,
}

impl IpcErrorPayload {
    pub fn new(code: impl Into<String>, exit_code: u8, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            exit_code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcResponseEnvelope {
    pub ipc_version: u16,
    pub result: IpcResponseResult,
}

impl IpcResponseEnvelope {
    pub fn ok(data: IpcResponseData) -> Self {
        Self {
            ipc_version: IPC_VERSION,
            result: IpcResponseResult::Ok(data),
        }
    }

    pub fn err(error: IpcErrorPayload) -> Self {
        Self {
            ipc_version: IPC_VERSION,
            result: IpcResponseResult::Err(error),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "payload", rename_all = "snake_case")]
pub enum IpcResponseResult {
    Ok(IpcResponseData),
    Err(IpcErrorPayload),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IpcResponseData {
    Status {
        running: bool,
        pid: u32,
        public_key_hex: String,
        connected_peers: usize,
        socket_path: String,
    },
    Stop {
        stopping: bool,
    },
    Sync {
        repo_id: String,
        synced_policy_version: u64,
        policies_saved: usize,
        refs_updated: usize,
    },
    Refs {
        repo_id: String,
        refs: Vec<IpcRefEntry>,
    },
    Propose {
        proposal_id: String,
        repo_id: String,
        target_ref: String,
        base_commit: Option<String>,
        proposed_commit: String,
        policy_version: u64,
    },
    Vote {
        repo_id: String,
        proposal_id: String,
        quorum_reached: bool,
        approvals: usize,
        required_approvals: usize,
        applied_commit: Option<String>,
    },
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IpcError {
    #[error("invalid arguments: {0}")]
    InvalidArguments(String),

    #[error("unsupported IPC version: expected {expected}, got {actual}")]
    UnsupportedVersion { expected: u16, actual: u16 },

    #[error("IPC frame size {size} exceeds limit {limit}")]
    FrameTooLarge { size: usize, limit: usize },

    #[error("IPC frame is invalid: {0}")]
    MalformedFrame(String),

    #[error("IPC operation timed out")]
    Timeout,

    #[error("daemon unavailable: {0}")]
    DaemonUnavailable(String),

    #[error("IPC IO error: {0}")]
    Io(String),

    #[error("domain error: {0}")]
    Domain(String),

    #[error("network error: {0}")]
    Network(String),
}

impl IpcError {
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::InvalidArguments(_) => EXIT_INVALID_ARGS,
            Self::Domain(_) => EXIT_DOMAIN_OR_STORE,
            Self::Network(_) => EXIT_NETWORK,
            Self::UnsupportedVersion { .. }
            | Self::FrameTooLarge { .. }
            | Self::MalformedFrame(_)
            | Self::Timeout
            | Self::DaemonUnavailable(_)
            | Self::Io(_) => EXIT_IPC_OR_DAEMON,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidArguments(_) => "INVALID_ARGUMENTS",
            Self::UnsupportedVersion { .. } => "UNSUPPORTED_IPC_VERSION",
            Self::FrameTooLarge { .. } => "IPC_FRAME_TOO_LARGE",
            Self::MalformedFrame(_) => "IPC_MALFORMED_FRAME",
            Self::Timeout => "IPC_TIMEOUT",
            Self::DaemonUnavailable(_) => "DAEMON_UNAVAILABLE",
            Self::Io(_) => "IPC_IO_ERROR",
            Self::Domain(_) => "DOMAIN_ERROR",
            Self::Network(_) => "NETWORK_ERROR",
        }
    }

    pub fn to_payload(&self) -> IpcErrorPayload {
        IpcErrorPayload::new(self.code(), self.exit_code(), self.to_string())
    }
}
