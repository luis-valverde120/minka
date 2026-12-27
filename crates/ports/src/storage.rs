use async_trait::async_trait;
use domain::identity::{ObjectId, RefName};
use domain::policy::SignedPolicyDocument;
use domain::refs_and_proposals::{Proposal, ProposalVote, SignedRefUpdate};
use domain::repo_identity::RepoIdentityDoc;

use crate::errors::PortError;

/// Almacén local de documentos de identidad, referencias y propuestas por `RepoId`.
#[async_trait]
pub trait RepoStore: Send + Sync {
    /// Persiste atómicamente el documento de identidad inicial (`RepoIdentityDoc`) junto con su
    /// política génesis `v1` (`SignedPolicyDocument`).
    ///
    /// Contrato:
    /// - Operación todo-o-nada: si falla cualquier parte de la escritura, no debe quedar ningún
    ///   estado parcial persistido (ni identidad sin política `v1` ni política sin identidad).
    /// - `repo_id` debe coincidir con el hash inmutable de `doc` y con `genesis_policy.payload.repo_id`.
    /// - Ante conflictos con datos existentes distintos debe devolver `PortError::Conflict`.
    async fn init_repo_atomic(
        &self,
        repo_id: &str,
        doc: &RepoIdentityDoc,
        genesis_policy: &SignedPolicyDocument,
    ) -> Result<(), PortError>;

    /// Persiste el documento de identidad inicial del repositorio.
    ///
    /// Contrato:
    /// - `repo_id` debe coincidir exactamente con el hash inmutable de `doc` (`doc.compute_repo_id()`).
    /// - La identidad es inmutable: no debe sobrescribirse un `repo_id` existente con un
    ///   documento distinto; ante cualquier discrepancia debe devolverse `PortError::Conflict`
    ///   (guardar exactamente el mismo documento puede ser idempotente).
    /// - La autorización criptográfica y validación de dominio corresponden a `domain`/`application`.
    async fn save_repo_identity(
        &self,
        repo_id: &str,
        doc: &RepoIdentityDoc,
    ) -> Result<(), PortError>;

    async fn get_repo_identity(&self, repo_id: &str) -> Result<Option<RepoIdentityDoc>, PortError>;

    /// Aplica una actualización de referencia con comparación e intercambio atómicos (CAS).
    ///
    /// Contrato:
    /// - Debe comparar atómicamente `update.payload.expected_previous_commit` con la punta
    ///   almacenada actualmente para `(repo_id, ref_name)` antes de escribir `new_commit`.
    /// - Si la punta almacenada cambió (por ejemplo, una escritura concurrente), debe abortar
    ///   sin modificar el estado y devolver `PortError::Conflict`.
    /// - La validación de firmas, roles y quórum permanece en `domain`/`application`.
    async fn save_ref_update(&self, update: &SignedRefUpdate) -> Result<(), PortError>;

    /// Persiste un voto y, si `ref_update` es `Some`, aplica la actualización de referencia en
    /// una sola operación atómica condicionada a que la política vigente siga teniendo
    /// `expected_policy_hash`.
    ///
    /// Contrato:
    /// - Operación todo-o-nada: si cualquier verificación o escritura falla, no debe persistirse
    ///   ni el voto ni la actualización de referencia.
    /// - Debe comprobar atómicamente que el hash de la última política almacenada para el
    ///   repositorio siga siendo `expected_policy_hash`; si rotó concurrentemente, debe abortar
    ///   y devolver `PortError::PolicyChanged`.
    /// - Si `ref_update` es `Some`, debe comprobar atómicamente `expected_previous_commit`
    ///   contra la punta actual y devolver `PortError::Conflict` ante discrepancias.
    async fn record_vote_and_apply_ref_atomic(
        &self,
        expected_policy_hash: &str,
        vote: &ProposalVote,
        ref_update: Option<&SignedRefUpdate>,
    ) -> Result<(), PortError>;

    /// Persiste en un solo lote atómico las políticas nuevas y las actualizaciones de referencia
    /// validadas por sincronización, condicionadas a `expected_local_policy_hash` y a la punta
    /// previa de cada referencia.
    ///
    /// Contrato:
    /// - Operación todo-o-nada: si falla cualquier verificación o escritura intermedia del lote,
    ///   no debe quedar ningún estado parcial persistido.
    /// - Debe comprobar atómicamente que el hash de la última política local coincida con
    ///   `expected_local_policy_hash` (`None` si aún no había políticas locales); si cambió
    ///   concurrentemente, debe devolver `PortError::PolicyChanged`.
    /// - Para cada elemento de `ref_updates`, debe comprobar atómicamente
    ///   `expected_previous_commit` y devolver `PortError::Conflict` ante discrepancias.
    async fn apply_sync_batch_atomic(
        &self,
        repo_id: &str,
        expected_local_policy_hash: Option<&str>,
        new_policies: &[SignedPolicyDocument],
        ref_updates: &[SignedRefUpdate],
    ) -> Result<(), PortError>;

    async fn get_ref_tip(&self, repo_id: &str, ref_name: &str)
    -> Result<Option<ObjectId>, PortError>;

    async fn list_refs(&self, repo_id: &str) -> Result<Vec<(RefName, ObjectId)>, PortError>;

    async fn save_proposal(&self, proposal: &Proposal) -> Result<(), PortError>;

    async fn get_proposal(
        &self,
        repo_id: &str,
        proposal_id: &str,
    ) -> Result<Option<Proposal>, PortError>;

    async fn list_proposals(&self, repo_id: &str) -> Result<Vec<Proposal>, PortError>;

    async fn save_proposal_vote(&self, vote: &ProposalVote) -> Result<(), PortError>;

    async fn list_proposal_votes(
        &self,
        repo_id: &str,
        proposal_id: &str,
    ) -> Result<Vec<ProposalVote>, PortError>;
}

/// Almacén local de políticas versionadas y encadenadas por `RepoId`.
#[async_trait]
pub trait PolicyStore: Send + Sync {
    /// Inserta una política versionada para `(policy.payload.repo_id, policy.payload.version)`.
    ///
    /// Contrato:
    /// - Las políticas persistidas son inmutables por par `(repo_id, version)`.
    /// - No debe reemplazarse una política existente con contenido distinto; ante discrepancias
    ///   debe devolverse `PortError::Conflict` (reinsertar contenido idéntico puede ser idempotente).
    /// - La validación criptográfica y de encadenamiento (`prev_policy_hash`) permanece en `domain`/`application`.
    async fn save_policy(&self, policy: &SignedPolicyDocument) -> Result<(), PortError>;

    async fn get_policy(
        &self,
        repo_id: &str,
        version: u64,
    ) -> Result<Option<SignedPolicyDocument>, PortError>;

    async fn get_latest_policy(
        &self,
        repo_id: &str,
    ) -> Result<Option<SignedPolicyDocument>, PortError>;

    async fn list_policies(&self, repo_id: &str) -> Result<Vec<SignedPolicyDocument>, PortError>;
}
