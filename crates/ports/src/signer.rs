use async_trait::async_trait;
use domain::identity::{PublicKeyHex, SignatureProof};

use crate::errors::PortError;

/// Puerto de firma local que expone únicamente la clave pública y la firma resultante.
#[async_trait]
pub trait KeySigner: Send + Sync {
    async fn public_key(&self) -> Result<PublicKeyHex, PortError>;

    async fn sign_canonical(&self, canonical_bytes: &[u8]) -> Result<SignatureProof, PortError>;
}
