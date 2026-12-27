use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use ports::PortError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use crate::config::{P2pLimits, RetryPolicy};

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(deserializer)?;
        hex::decode(&s).map_err(|e| D::Error::custom(format!("invalid chunk hex data: {e}")))
    }
}

/// Metadatos de un objeto/pack Git transferido por chunks en el plano de datos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectManifest {
    pub object_id: String,
    pub total_size: u64,
    pub total_chunks: u32,
    pub chunk_size: u32,
    pub sha256_hex: String,
}

/// Chunk individual de un objeto/pack Git (serializado en hex para expansión acotada 2x).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectChunk {
    pub object_id: String,
    pub chunk_index: u32,
    pub total_chunks: u32,
    #[serde(with = "hex_bytes")]
    pub data: Vec<u8>,
}

fn is_valid_object_id(object_id: &str) -> bool {
    !object_id.is_empty()
        && object_id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'-' || b == b'_')
}

fn is_valid_sha256_hex(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Valida completamente un manifiesto remoto antes de dividir, reservar memoria o crear archivos.
pub fn validate_object_manifest(
    expected_object_id: &str,
    manifest: &ObjectManifest,
    limits: &P2pLimits,
) -> Result<(), PortError> {
    if !is_valid_object_id(expected_object_id) || manifest.object_id != expected_object_id {
        return Err(PortError::Network(
            "object manifest object_id mismatch or invalid".into(),
        ));
    }
    if !is_valid_sha256_hex(&manifest.sha256_hex) {
        return Err(PortError::Network(
            "object manifest sha256_hex is invalid".into(),
        ));
    }
    if manifest.total_size > limits.max_object_bytes {
        return Err(PortError::Network(format!(
            "object exceeds max_object_bytes ({} > {})",
            manifest.total_size, limits.max_object_bytes
        )));
    }
    if manifest.total_chunks > limits.max_chunks_per_object {
        return Err(PortError::Network(format!(
            "object exceeds max_chunks_per_object ({} > {})",
            manifest.total_chunks, limits.max_chunks_per_object
        )));
    }
    if (manifest.chunk_size as usize) > limits.max_chunk_bytes {
        return Err(PortError::Network(
            "object chunk_size exceeds configured limit".into(),
        ));
    }

    if manifest.total_size == 0 {
        if manifest.total_chunks != 0 {
            return Err(PortError::Network(
                "empty object manifest must have total_chunks == 0".into(),
            ));
        }
        return Ok(());
    }

    if manifest.chunk_size == 0 {
        return Err(PortError::Network(
            "non-empty object manifest cannot have chunk_size == 0".into(),
        ));
    }

    let expected_chunks = manifest.total_size.div_ceil(manifest.chunk_size as u64);
    if expected_chunks != manifest.total_chunks as u64 {
        return Err(PortError::Network(
            "object manifest total_chunks does not match total_size".into(),
        ));
    }

    Ok(())
}

/// Fuente de solo lectura para servir objetos/packs Git desde el plano de datos.
#[async_trait]
pub trait ObjectReadSource: Send + Sync {
    async fn get_manifest(
        &self,
        repo_id: &str,
        object_id: &str,
    ) -> Result<Option<ObjectManifest>, PortError>;

    async fn get_chunk(
        &self,
        repo_id: &str,
        object_id: &str,
        chunk_index: u32,
    ) -> Result<Option<ObjectChunk>, PortError>;
}

type ObjectKey = (String, String);
type ObjectEntry = (Vec<u8>, usize);
type ChunkKey = (String, String, u32);

/// Implementación en memoria de `ObjectReadSource` (útil para composición y pruebas).
#[derive(Clone, Default)]
pub struct InMemoryObjectSource {
    objects: Arc<Mutex<HashMap<ObjectKey, ObjectEntry>>>,
    fail_counts: Arc<Mutex<HashMap<ChunkKey, usize>>>,
    chunk_delay: Arc<Mutex<Option<Duration>>>,
}

impl InMemoryObjectSource {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_object(&self, repo_id: &str, object_id: &str, data: Vec<u8>, chunk_size: usize) {
        if chunk_size == 0 {
            return;
        }
        if let Ok(mut map) = self.objects.lock() {
            map.insert((repo_id.to_string(), object_id.to_string()), (data, chunk_size));
        }
    }

    /// Configura cuántos fallos transitorios devolver para un chunk antes de servirlo normalmente.
    pub fn inject_chunk_failures(
        &self,
        repo_id: &str,
        object_id: &str,
        chunk_index: u32,
        count: usize,
    ) {
        if let Ok(mut map) = self.fail_counts.lock() {
            map.insert(
                (repo_id.to_string(), object_id.to_string(), chunk_index),
                count,
            );
        }
    }

    /// Configura un retardo artificial por chunk (para pruebas de timeout/respuesta tardía).
    pub fn set_chunk_delay(&self, delay: Option<Duration>) {
        if let Ok(mut d) = self.chunk_delay.lock() {
            *d = delay;
        }
    }
}

#[async_trait]
impl ObjectReadSource for InMemoryObjectSource {
    async fn get_manifest(
        &self,
        repo_id: &str,
        object_id: &str,
    ) -> Result<Option<ObjectManifest>, PortError> {
        let entry = self
            .objects
            .lock()
            .map_err(|_| PortError::Network("object source lock poisoned".into()))?
            .get(&(repo_id.to_string(), object_id.to_string()))
            .cloned();

        let Some((data, chunk_size)) = entry else {
            return Ok(None);
        };
        let total_chunks = if data.is_empty() {
            0
        } else {
            u32::try_from(data.len().div_ceil(chunk_size))
                .map_err(|_| PortError::InvalidInput("too many chunks for object".into()))?
        };
        let chunk_size_u32 = u32::try_from(chunk_size)
            .map_err(|_| PortError::InvalidInput("chunk_size overflows u32".into()))?;

        let mut hasher = Sha256::new();
        hasher.update(&data);
        let sha256_hex = hex::encode(hasher.finalize());

        Ok(Some(ObjectManifest {
            object_id: object_id.to_string(),
            total_size: data.len() as u64,
            total_chunks,
            chunk_size: chunk_size_u32,
            sha256_hex,
        }))
    }

    async fn get_chunk(
        &self,
        repo_id: &str,
        object_id: &str,
        chunk_index: u32,
    ) -> Result<Option<ObjectChunk>, PortError> {
        let delay = self
            .chunk_delay
            .lock()
            .map_err(|_| PortError::Network("object source lock poisoned".into()))?
            .to_owned();
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }

        let should_fail = {
            let mut fails = self
                .fail_counts
                .lock()
                .map_err(|_| PortError::Network("object source lock poisoned".into()))?;
            let key = (repo_id.to_string(), object_id.to_string(), chunk_index);
            if let Some(remaining) = fails.get_mut(&key)
                && *remaining > 0
            {
                *remaining -= 1;
                true
            } else {
                false
            }
        };
        if should_fail {
            return Err(PortError::Network("injected transient chunk failure".into()));
        }

        let entry = self
            .objects
            .lock()
            .map_err(|_| PortError::Network("object source lock poisoned".into()))?
            .get(&(repo_id.to_string(), object_id.to_string()))
            .cloned();

        let Some((data, chunk_size)) = entry else {
            return Ok(None);
        };
        let total_chunks = if data.is_empty() {
            0
        } else {
            data.len().div_ceil(chunk_size)
        };
        let idx = chunk_index as usize;
        if idx >= total_chunks {
            return Ok(None);
        }
        let start = idx * chunk_size;
        let end = (start + chunk_size).min(data.len());
        let total_chunks_u32 = u32::try_from(total_chunks)
            .map_err(|_| PortError::InvalidInput("too many chunks for object".into()))?;

        Ok(Some(ObjectChunk {
            object_id: object_id.to_string(),
            chunk_index,
            total_chunks: total_chunks_u32,
            data: data[start..end].to_vec(),
        }))
    }
}

/// Staging temporal verificable para ensamblar chunks de objetos/packs Git.
///
/// - Idempotente ante chunks duplicados con el mismo contenido.
/// - Rechaza chunks duplicados conflictivos, fuera de rango o con tamaño inválido.
/// - Elimina automáticamente el archivo temporal `.part` si se descarta sin finalizar.
pub struct ObjectStaging {
    temp_path: PathBuf,
    file: Option<tokio::fs::File>,
    total_size: u64,
    total_chunks: u32,
    chunk_size: u32,
    received: Vec<bool>,
    received_count: u32,
    completed: bool,
}

impl ObjectStaging {
    pub async fn create(
        staging_dir: &Path,
        object_id: &str,
        total_size: u64,
        total_chunks: u32,
        chunk_size: u32,
    ) -> Result<Self, PortError> {
        let max_chunks = P2pLimits::default().max_chunks_per_object;
        Self::create_with_limit(
            staging_dir,
            object_id,
            total_size,
            total_chunks,
            chunk_size,
            max_chunks,
        )
        .await
    }

    pub async fn create_with_limit(
        staging_dir: &Path,
        object_id: &str,
        total_size: u64,
        total_chunks: u32,
        chunk_size: u32,
        max_chunks_per_object: u32,
    ) -> Result<Self, PortError> {
        if !is_valid_object_id(object_id) {
            return Err(PortError::InvalidInput(
                "object_id contains invalid characters".into(),
            ));
        }
        if total_chunks > max_chunks_per_object {
            return Err(PortError::InvalidInput(
                "total_chunks exceeds max_chunks_per_object".into(),
            ));
        }
        if total_size == 0 && total_chunks != 0 {
            return Err(PortError::InvalidInput(
                "empty object must have total_chunks == 0".into(),
            ));
        }
        if total_size > 0 && (total_chunks == 0 || chunk_size == 0) {
            return Err(PortError::InvalidInput(
                "non-empty object must have non-zero total_chunks and chunk_size".into(),
            ));
        }

        tokio::fs::create_dir_all(staging_dir)
            .await
            .map_err(|e| PortError::Storage(format!("failed to create staging dir: {e}")))?;

        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| PortError::Storage(format!("failed to generate staging nonce: {e}")))?;
        let file_name = format!("{object_id}-{}.part", hex::encode(nonce));
        let temp_path = staging_dir.join(file_name);

        let file = tokio::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&temp_path)
            .await
            .map_err(|e| PortError::Storage(format!("failed to create staging file: {e}")))?;

        if total_size > 0 {
            file.set_len(total_size)
                .await
                .map_err(|e| PortError::Storage(format!("failed to preallocate staging file: {e}")))?;
        }

        Ok(Self {
            temp_path,
            file: Some(file),
            total_size,
            total_chunks,
            chunk_size,
            received: vec![false; total_chunks as usize],
            received_count: 0,
            completed: false,
        })
    }

    pub fn temp_path(&self) -> &Path {
        &self.temp_path
    }

    fn expected_chunk_len(&self, chunk_index: u32) -> Result<usize, PortError> {
        if chunk_index >= self.total_chunks {
            return Err(PortError::Network(format!(
                "chunk_index {chunk_index} out of bounds (total {})",
                self.total_chunks
            )));
        }
        let offset = (chunk_index as u64)
            .checked_mul(self.chunk_size as u64)
            .ok_or_else(|| PortError::Network("chunk offset overflow".into()))?;
        let remaining = self.total_size.saturating_sub(offset);
        let expected = remaining.min(self.chunk_size as u64);
        usize::try_from(expected)
            .map_err(|_| PortError::Network("expected chunk length overflows usize".into()))
    }

    /// Escribe un chunk en su offset. Retorna `Ok(true)` si es nuevo, `Ok(false)` si es un duplicado idéntico.
    pub async fn write_chunk(&mut self, chunk_index: u32, data: &[u8]) -> Result<bool, PortError> {
        let expected_len = self.expected_chunk_len(chunk_index)?;
        if data.len() != expected_len {
            return Err(PortError::Network(format!(
                "chunk {chunk_index} size mismatch (expected {expected_len}, got {})",
                data.len()
            )));
        }

        let offset = (chunk_index as u64) * (self.chunk_size as u64);
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| PortError::Storage("staging file already closed".into()))?;

        if self.received[chunk_index as usize] {
            let mut existing = vec![0u8; expected_len];
            file.seek(std::io::SeekFrom::Start(offset))
                .await
                .map_err(|e| PortError::Storage(format!("staging seek failed: {e}")))?;
            file.read_exact(&mut existing)
                .await
                .map_err(|e| PortError::Storage(format!("staging read failed: {e}")))?;
            if existing == data {
                return Ok(false);
            }
            return Err(PortError::Network(format!(
                "conflicting duplicate received for chunk {chunk_index}"
            )));
        }

        file.seek(std::io::SeekFrom::Start(offset))
            .await
            .map_err(|e| PortError::Storage(format!("staging seek failed: {e}")))?;
        file.write_all(data)
            .await
            .map_err(|e| PortError::Storage(format!("staging write failed: {e}")))?;

        self.received[chunk_index as usize] = true;
        self.received_count += 1;
        Ok(true)
    }

    /// Verifica integridad SHA-256 sobre todo el objeto ensamblado y retorna la ruta del archivo verificado.
    pub async fn finalize_and_verify(
        mut self,
        expected_sha256_hex: &str,
    ) -> Result<PathBuf, PortError> {
        if self.received_count != self.total_chunks {
            return Err(PortError::Network(format!(
                "incomplete object transfer ({}/{} chunks received)",
                self.received_count, self.total_chunks
            )));
        }

        let mut file = self
            .file
            .take()
            .ok_or_else(|| PortError::Storage("staging file already closed".into()))?;
        file.flush()
            .await
            .map_err(|e| PortError::Storage(format!("staging flush failed: {e}")))?;
        file.seek(std::io::SeekFrom::Start(0))
            .await
            .map_err(|e| PortError::Storage(format!("staging rewind failed: {e}")))?;

        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 8192];
        loop {
            let read = file
                .read(&mut buf)
                .await
                .map_err(|e| PortError::Storage(format!("staging hash read failed: {e}")))?;
            if read == 0 {
                break;
            }
            hasher.update(&buf[..read]);
        }

        let actual_sha256 = hex::encode(hasher.finalize());
        if actual_sha256 != expected_sha256_hex {
            return Err(PortError::Network(
                "object SHA-256 verification failed after assembly".into(),
            ));
        }

        let final_path = self.temp_path.with_extension("verified");
        drop(file);
        tokio::fs::rename(&self.temp_path, &final_path)
            .await
            .map_err(|e| PortError::Storage(format!("staging rename failed: {e}")))?;
        self.completed = true;
        Ok(final_path)
    }
}

impl Drop for ObjectStaging {
    fn drop(&mut self) {
        if !self.completed {
            let _ = std::fs::remove_file(&self.temp_path);
        }
    }
}

pub fn is_retryable_port_error(err: &PortError) -> bool {
    matches!(
        err,
        PortError::Timeout | PortError::PeerUnreachable(_) | PortError::Network(_)
    )
}

/// Ejecuta `op` con reintentos acotados, backoff exponencial y jitter.
pub async fn retry_with_backoff<T, F, Fut>(
    policy: &RetryPolicy,
    mut op: F,
) -> Result<T, PortError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, PortError>>,
{
    let attempts = policy.max_attempts.max(1);
    let mut last_err = None;

    for attempt in 0..attempts {
        match op().await {
            Ok(val) => return Ok(val),
            Err(err) => {
                let can_retry = attempt + 1 < attempts && is_retryable_port_error(&err);
                if !can_retry {
                    return Err(err);
                }
                last_err = Some(err);
                tokio::time::sleep(policy.compute_backoff(attempt)).await;
            }
        }
    }

    Err(last_err.unwrap_or_else(|| PortError::Network("retry budget exhausted".into())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_temp_dir(label: &str) -> PathBuf {
        let mut nonce = [0u8; 6];
        let _ = getrandom::getrandom(&mut nonce);
        std::env::temp_dir().join(format!("p2p-git-staging-{label}-{}", hex::encode(nonce)))
    }

    #[tokio::test]
    async fn staging_is_idempotent_and_cleans_up_on_corruption_or_drop() {
        let dir = test_temp_dir("idempotent");
        let payload = b"hello world chunked payload!".to_vec();
        let mut hasher = Sha256::new();
        hasher.update(&payload);
        let expected_sha = hex::encode(hasher.finalize());

        let mut staging = match ObjectStaging::create(&dir, "aabbcc", payload.len() as u64, 3, 10).await {
            Ok(s) => s,
            Err(e) => panic!("create staging failed: {e}"),
        };

        assert_eq!(staging.write_chunk(0, &payload[0..10]).await, Ok(true));
        // Duplicate identical chunk -> Ok(false)
        assert_eq!(staging.write_chunk(0, &payload[0..10]).await, Ok(false));
        // Conflicting duplicate chunk -> Err
        assert!(matches!(
            staging.write_chunk(0, b"0123456789").await,
            Err(PortError::Network(_))
        ));

        assert_eq!(staging.write_chunk(1, &payload[10..20]).await, Ok(true));
        assert_eq!(staging.write_chunk(2, &payload[20..]).await, Ok(true));

        let verified = match staging.finalize_and_verify(&expected_sha).await {
            Ok(p) => p,
            Err(e) => panic!("finalize failed: {e}"),
        };
        assert!(verified.exists());
        let _ = std::fs::remove_dir_all(&dir);

        // Corrupt SHA-256 cleans up .part file
        let dir2 = test_temp_dir("corrupt");
        let mut staging2 = match ObjectStaging::create(&dir2, "ddeeff", 4, 1, 4).await {
            Ok(s) => s,
            Err(e) => panic!("create staging2 failed: {e}"),
        };
        let part_path = staging2.temp_path().to_path_buf();
        assert_eq!(staging2.write_chunk(0, b"abcd").await, Ok(true));
        assert!(matches!(
            staging2.finalize_and_verify(&"00".repeat(32)).await,
            Err(PortError::Network(_))
        ));
        assert!(!part_path.exists());
        let _ = std::fs::remove_dir_all(&dir2);
    }
}
