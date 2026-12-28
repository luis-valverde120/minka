use std::time::Duration;

use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::protocol::{
    IPC_VERSION, IpcError, IpcRequestEnvelope, IpcResponseEnvelope,
};

/// Serializa un payload con prefijo `u32` big-endian validando el límite antes de emitir.
pub fn encode_frame<T: Serialize>(value: &T, max_frame_bytes: usize) -> Result<Vec<u8>, IpcError> {
    let payload =
        serde_json::to_vec(value).map_err(|e| IpcError::MalformedFrame(e.to_string()))?;
    if payload.is_empty() {
        return Err(IpcError::MalformedFrame("frame payload cannot be empty".into()));
    }
    if payload.len() > max_frame_bytes {
        return Err(IpcError::FrameTooLarge {
            size: payload.len(),
            limit: max_frame_bytes,
        });
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| IpcError::MalformedFrame("frame length overflows u32".into()))?;

    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Decodifica un frame completo validando el prefijo `u32` antes de deserializar JSON.
pub fn decode_frame<T: DeserializeOwned>(raw: &[u8], max_frame_bytes: usize) -> Result<T, IpcError> {
    if raw.len() < 4 {
        return Err(IpcError::MalformedFrame(
            "frame truncated: missing 4-byte length prefix".into(),
        ));
    }
    let declared_len = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    if declared_len == 0 {
        return Err(IpcError::MalformedFrame("frame length cannot be zero".into()));
    }
    if declared_len > max_frame_bytes {
        return Err(IpcError::FrameTooLarge {
            size: declared_len,
            limit: max_frame_bytes,
        });
    }
    let payload = &raw[4..];
    if payload.len() != declared_len {
        return Err(IpcError::MalformedFrame(format!(
            "frame length mismatch (declared {declared_len}, got {})",
            payload.len()
        )));
    }
    serde_json::from_slice(payload).map_err(|e| IpcError::MalformedFrame(e.to_string()))
}

pub fn decode_request(raw: &[u8], max_frame_bytes: usize) -> Result<IpcRequestEnvelope, IpcError> {
    let env: IpcRequestEnvelope = decode_frame(raw, max_frame_bytes)?;
    if env.ipc_version != IPC_VERSION {
        return Err(IpcError::UnsupportedVersion {
            expected: IPC_VERSION,
            actual: env.ipc_version,
        });
    }
    Ok(env)
}

pub fn decode_response(raw: &[u8], max_frame_bytes: usize) -> Result<IpcResponseEnvelope, IpcError> {
    let env: IpcResponseEnvelope = decode_frame(raw, max_frame_bytes)?;
    if env.ipc_version != IPC_VERSION {
        return Err(IpcError::UnsupportedVersion {
            expected: IPC_VERSION,
            actual: env.ipc_version,
        });
    }
    Ok(env)
}

/// Escribe un frame length-prefixed con timeout explícito.
pub async fn write_frame_async<W, T>(
    writer: &mut W,
    value: &T,
    max_frame_bytes: usize,
    timeout: Duration,
) -> Result<(), IpcError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let framed = encode_frame(value, max_frame_bytes)?;
    tokio::time::timeout(timeout, async {
        writer
            .write_all(&framed)
            .await
            .map_err(|e| IpcError::Io(e.to_string()))?;
        writer
            .flush()
            .await
            .map_err(|e| IpcError::Io(e.to_string()))
    })
    .await
    .map_err(|_| IpcError::Timeout)?
}

/// Lee un frame length-prefixed validando el tamaño antes de reservar memoria, con timeout explícito.
pub async fn read_frame_async<R, T>(
    reader: &mut R,
    max_frame_bytes: usize,
    timeout: Duration,
) -> Result<T, IpcError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    tokio::time::timeout(timeout, async {
        let mut len_buf = [0u8; 4];
        reader
            .read_exact(&mut len_buf)
            .await
            .map_err(|e| IpcError::MalformedFrame(format!("failed to read frame prefix: {e}")))?;

        let declared_len = u32::from_be_bytes(len_buf) as usize;
        if declared_len == 0 {
            return Err(IpcError::MalformedFrame("frame length cannot be zero".into()));
        }
        if declared_len > max_frame_bytes {
            return Err(IpcError::FrameTooLarge {
                size: declared_len,
                limit: max_frame_bytes,
            });
        }

        let mut payload = vec![0u8; declared_len];
        reader
            .read_exact(&mut payload)
            .await
            .map_err(|e| IpcError::MalformedFrame(format!("failed to read frame payload: {e}")))?;

        serde_json::from_slice(&payload).map_err(|e| IpcError::MalformedFrame(e.to_string()))
    })
    .await
    .map_err(|_| IpcError::Timeout)?
}
