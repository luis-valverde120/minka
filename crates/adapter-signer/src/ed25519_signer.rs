use std::fmt;

use async_trait::async_trait;
use domain::identity::{PublicKeyHex, SignatureProof, verify_signature};
use ed25519_dalek::{Signer, SigningKey};
use ports::{KeySigner, PortError};
use zeroize::{Zeroize, Zeroizing};

fn is_lowercase_hex(input: &str) -> bool {
    input
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Adaptador local de firma `Ed25519` que implementa `ports::KeySigner`.
///
/// La clave privada nunca se expone mediante getters, errores ni `Debug`.
pub struct Ed25519KeySigner {
    signing_key: SigningKey,
    public_key_hex: PublicKeyHex,
}

impl fmt::Debug for Ed25519KeySigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519KeySigner")
            .field("public_key_hex", &self.public_key_hex)
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

impl Ed25519KeySigner {
    fn from_seed_ref(seed: &[u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(seed);
        let public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());
        Self {
            signing_key,
            public_key_hex,
        }
    }

    /// Genera una nueva clave `Ed25519` usando entropía criptográfica del sistema operativo.
    ///
    /// El buffer temporal de la semilla se limpia automáticamente al salir de la función,
    /// incluso si `getrandom` devuelve un error.
    pub fn generate() -> Result<Self, PortError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut *seed)
            .map_err(|e| PortError::Signing(format!("failed to generate key entropy: {e}")))?;
        Ok(Self::from_seed_ref(&seed))
    }

    /// Construye un firmante desde una semilla de 32 bytes y borra el parámetro local.
    ///
    /// Nota: dado que `[u8; 32]` implementa `Copy`, cualquier copia previa en el código
    /// llamador sigue bajo la responsabilidad del consumidor.
    pub fn from_seed_bytes(mut seed: [u8; 32]) -> Self {
        let signer = Self::from_seed_ref(&seed);
        seed.zeroize();
        signer
    }

    /// Construye un firmante validando que el slice tenga exactamente 32 bytes.
    ///
    /// La copia interna temporal se limpia al salir de la función. El slice `seed_bytes`
    /// proporcionado por el consumidor sigue bajo su responsabilidad.
    pub fn from_seed_slice(seed_bytes: &[u8]) -> Result<Self, PortError> {
        if seed_bytes.len() != 32 {
            return Err(PortError::InvalidInput(
                "seed must be exactly 32 bytes".into(),
            ));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(seed_bytes);
        Ok(Self::from_seed_ref(&seed))
    }

    /// Construye un firmante validando exactamente 64 caracteres hex en minúsculas sin espacios.
    ///
    /// El buffer interno decodificado se limpia al salir de la función, incluidos los retornos
    /// anticipados por error. El string `seed_hex` proporcionado por el consumidor sigue bajo
    /// su responsabilidad.
    pub fn from_seed_hex(seed_hex: &str) -> Result<Self, PortError> {
        if seed_hex.len() != 64 || !is_lowercase_hex(seed_hex) {
            return Err(PortError::InvalidInput(
                "seed hex must be exactly 64 lowercase hex characters without whitespace".into(),
            ));
        }

        let mut seed = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(seed_hex, &mut *seed)
            .map_err(|_| PortError::InvalidInput("seed hex could not be decoded".into()))?;

        Ok(Self::from_seed_ref(&seed))
    }

    pub fn public_key_hex(&self) -> &str {
        &self.public_key_hex
    }

    /// Verifica estrictamente una firma `Ed25519` sobre bytes canónicos delegando en `domain`.
    pub fn verify_canonical(
        proof: &SignatureProof,
        canonical_bytes: &[u8],
    ) -> Result<(), PortError> {
        verify_signature(proof, canonical_bytes).map_err(PortError::from)
    }
}

#[async_trait]
impl KeySigner for Ed25519KeySigner {
    async fn public_key(&self) -> Result<PublicKeyHex, PortError> {
        Ok(self.public_key_hex.clone())
    }

    async fn sign_canonical(&self, canonical_bytes: &[u8]) -> Result<SignatureProof, PortError> {
        if canonical_bytes.is_empty() {
            return Err(PortError::InvalidInput(
                "canonical_bytes cannot be empty".into(),
            ));
        }

        let signature = self.signing_key.sign(canonical_bytes);
        let proof = SignatureProof {
            signer_public_key: self.public_key_hex.clone(),
            signature_hex: hex::encode(signature.to_bytes()),
        };

        verify_signature(&proof, canonical_bytes)?;
        Ok(proof)
    }
}
