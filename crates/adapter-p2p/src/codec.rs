use std::io;

use async_trait::async_trait;
use domain::policy::SignedPolicyDocument;
use domain::refs_and_proposals::{Proposal, ProposalVote, SignedRefUpdate};
use futures::prelude::*;
use libp2p::StreamProtocol;
use libp2p::request_response::Codec;
use ports::PortError;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::transfer::{ObjectChunk, ObjectManifest};

pub const GOVERNANCE_PROTOCOL_NAME: &str = "/p2p-git/governance/1.0.0";
pub const OBJECTS_PROTOCOL_NAME: &str = "/p2p-git/objects/1.0.0";

/// Mensajes de petición en el plano de gobernanza/referencias.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GovernanceRequest {
    FetchLatestPolicy { repo_id: String },
    FetchPolicy { repo_id: String, version: u64 },
    FetchRefUpdate { repo_id: String, ref_name: String },
    BroadcastPolicy { policy: SignedPolicyDocument },
    BroadcastProposal { proposal: Proposal },
    BroadcastProposalVote { vote: ProposalVote },
    BroadcastRefUpdate { update: SignedRefUpdate },
}

/// Mensajes de respuesta en el plano de gobernanza/referencias.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GovernanceResponse {
    LatestPolicy(Option<SignedPolicyDocument>),
    Policy(Option<SignedPolicyDocument>),
    RefUpdate(Option<SignedRefUpdate>),
    Ack,
    Rejected(String),
}

/// Mensajes de petición en el plano de objetos/packs Git.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObjectRequest {
    GetManifest {
        repo_id: String,
        object_id: String,
    },
    GetChunk {
        repo_id: String,
        object_id: String,
        chunk_index: u32,
    },
}

/// Mensajes de respuesta en el plano de objetos/packs Git.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObjectResponse {
    Manifest(Option<ObjectManifest>),
    Chunk(Option<ObjectChunk>),
    Rejected(String),
}

/// Serializa un mensaje con prefijo big-endian `u32` validando el límite antes de emitirlo.
pub fn encode_framed<T: Serialize>(value: &T, max_frame_bytes: usize) -> Result<Vec<u8>, PortError> {
    let payload = serde_json::to_vec(value)
        .map_err(|e| PortError::Network(format!("failed to serialize frame payload: {e}")))?;
    if payload.is_empty() {
        return Err(PortError::Network("frame payload cannot be empty".into()));
    }
    if payload.len() > max_frame_bytes {
        return Err(PortError::Network(format!(
            "frame payload exceeds limit ({} > {max_frame_bytes} bytes)",
            payload.len()
        )));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| PortError::Network("frame payload length overflows u32".into()))?;

    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Decodifica un frame completo validando longitud antes de deserializar JSON.
pub fn decode_framed<T: DeserializeOwned>(
    raw: &[u8],
    max_frame_bytes: usize,
) -> Result<T, PortError> {
    if raw.len() < 4 {
        return Err(PortError::Network(
            "frame truncated: missing 4-byte length prefix".into(),
        ));
    }
    let len_bytes: [u8; 4] = [raw[0], raw[1], raw[2], raw[3]];
    let declared_len = u32::from_be_bytes(len_bytes) as usize;
    if declared_len == 0 {
        return Err(PortError::Network("frame length cannot be zero".into()));
    }
    if declared_len > max_frame_bytes {
        return Err(PortError::Network(format!(
            "declared frame length exceeds limit ({declared_len} > {max_frame_bytes} bytes)"
        )));
    }
    let payload = &raw[4..];
    if payload.len() != declared_len {
        return Err(PortError::Network(format!(
            "frame length mismatch (declared {declared_len}, got {})",
            payload.len()
        )));
    }
    serde_json::from_slice(payload)
        .map_err(|e| PortError::Network(format!("malformed frame JSON payload: {e}")))
}

async fn read_framed_io<T, R>(io: &mut R, max_frame_bytes: usize) -> io::Result<T>
where
    T: DeserializeOwned,
    R: AsyncRead + Unpin + Send,
{
    let mut len_buf = [0u8; 4];
    io.read_exact(&mut len_buf).await?;
    let declared_len = u32::from_be_bytes(len_buf) as usize;
    if declared_len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame length cannot be zero",
        ));
    }
    if declared_len > max_frame_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("declared frame length exceeds limit ({declared_len} > {max_frame_bytes})"),
        ));
    }

    let mut payload = vec![0u8; declared_len];
    io.read_exact(&mut payload).await?;
    serde_json::from_slice(&payload).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("malformed frame JSON payload: {e}"),
        )
    })
}

async fn write_framed_io<T, W>(io: &mut W, value: &T, max_frame_bytes: usize) -> io::Result<()>
where
    T: Serialize,
    W: AsyncWrite + Unpin + Send,
{
    let framed = encode_framed(value, max_frame_bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    io.write_all(&framed).await?;
    io.close().await
}

#[derive(Debug, Clone)]
pub struct GovernanceCodec {
    max_frame_bytes: usize,
}

impl GovernanceCodec {
    pub fn new(max_frame_bytes: usize) -> Self {
        Self { max_frame_bytes }
    }
}

#[async_trait]
impl Codec for GovernanceCodec {
    type Protocol = StreamProtocol;
    type Request = GovernanceRequest;
    type Response = GovernanceResponse;

    async fn read_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_framed_io(io, self.max_frame_bytes).await
    }

    async fn read_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_framed_io(io, self.max_frame_bytes).await
    }

    async fn write_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_framed_io(io, &req, self.max_frame_bytes).await
    }

    async fn write_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        res: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_framed_io(io, &res, self.max_frame_bytes).await
    }
}

#[derive(Debug, Clone)]
pub struct ObjectCodec {
    max_frame_bytes: usize,
}

impl ObjectCodec {
    pub fn new(max_frame_bytes: usize) -> Self {
        Self { max_frame_bytes }
    }
}

#[async_trait]
impl Codec for ObjectCodec {
    type Protocol = StreamProtocol;
    type Request = ObjectRequest;
    type Response = ObjectResponse;

    async fn read_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_framed_io(io, self.max_frame_bytes).await
    }

    async fn read_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_framed_io(io, self.max_frame_bytes).await
    }

    async fn write_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_framed_io(io, &req, self.max_frame_bytes).await
    }

    async fn write_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        res: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_framed_io(io, &res, self.max_frame_bytes).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framed_codec_roundtrip_and_rejects_oversized_or_malformed() {
        let req = GovernanceRequest::FetchLatestPolicy {
            repo_id: "aa".repeat(32),
        };
        let encoded = match encode_framed(&req, 1024) {
            Ok(bytes) => bytes,
            Err(e) => panic!("expected encode ok, got {e}"),
        };
        let decoded: GovernanceRequest = match decode_framed(&encoded, 1024) {
            Ok(val) => val,
            Err(e) => panic!("expected decode ok, got {e}"),
        };
        assert_eq!(decoded, req);

        // Oversized frame rejected on encode
        assert!(matches!(
            encode_framed(&req, 8),
            Err(PortError::Network(_))
        ));

        // Oversized declared length rejected without allocating giant buffer
        let mut huge = Vec::from((100_000_000u32).to_be_bytes());
        huge.extend_from_slice(b"{}");
        assert!(matches!(
            decode_framed::<GovernanceRequest>(&huge, 1024),
            Err(PortError::Network(_))
        ));

        // Zero-length frame rejected
        assert!(matches!(
            decode_framed::<GovernanceRequest>(&0u32.to_be_bytes(), 1024),
            Err(PortError::Network(_))
        ));

        // Truncated frame rejected
        assert!(matches!(
            decode_framed::<GovernanceRequest>(&[0u8, 0u8], 1024),
            Err(PortError::Network(_))
        ));

        // Mismatched length / malformed JSON rejected
        let mut bad_json = Vec::from((4u32).to_be_bytes());
        bad_json.extend_from_slice(b"{bad");
        assert!(matches!(
            decode_framed::<GovernanceRequest>(&bad_json, 1024),
            Err(PortError::Network(_))
        ));
    }
}
