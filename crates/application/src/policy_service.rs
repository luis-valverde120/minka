use std::collections::BTreeMap;

use domain::errors::DomainError;
use domain::identity::{RefName, RepoId, SignatureProof, councils_equivalent, parse_verifying_key};
use domain::policy::{PolicyPayload, QuorumRule, SignedPolicyDocument};
use domain::repo_identity::RepoIdentityDoc;
use ports::{KeySigner, P2pTransport, PolicyStore, RepoStore, TransportProfile};

use crate::errors::ApplicationError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitRepoRequest {
    pub identity_doc: RepoIdentityDoc,
    pub protected_branches: BTreeMap<RefName, QuorumRule>,
    pub policy_change_rule: QuorumRule,
    pub additional_signatures: Vec<SignatureProof>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitRepoResult {
    pub repo_id: RepoId,
    pub genesis_policy: SignedPolicyDocument,
}

/// Autentica una secuencia ordenada en memoria de políticas desde `v1` hasta la punta
/// contra `RepoIdentityDoc` (sin depender del estado almacenado).
pub(crate) fn verify_policy_slice(
    repo_id: &str,
    identity_doc: &RepoIdentityDoc,
    policies: &[SignedPolicyDocument],
) -> Result<SignedPolicyDocument, ApplicationError> {
    if policies.is_empty() {
        return Err(ApplicationError::MissingPolicyChain(repo_id.to_string()));
    }

    let genesis = &policies[0];
    if genesis.payload.repo_id != repo_id {
        return Err(DomainError::RepoIdMismatch.into());
    }
    genesis.verify_against_previous(None)?;

    if !councils_equivalent(&identity_doc.initial_council, &genesis.payload.council)? {
        return Err(ApplicationError::GenesisCouncilMismatch);
    }

    if genesis.payload.genesis_config_hash()? != identity_doc.genesis_policy_hash {
        return Err(ApplicationError::GenesisPolicyMismatch);
    }

    for pair in policies.windows(2) {
        let prev = &pair[0];
        let next = &pair[1];
        if next.payload.repo_id != repo_id {
            return Err(DomainError::RepoIdMismatch.into());
        }
        next.verify_against_previous(Some(prev))?;
    }

    Ok(policies[policies.len() - 1].clone())
}

/// Carga y autentica toda la cadena de políticas locales desde `v1` hasta la punta vigente.
pub(crate) async fn verify_policy_chain_from_stores<R, P>(
    repo_store: &R,
    policy_store: &P,
    repo_id: &str,
) -> Result<(RepoIdentityDoc, SignedPolicyDocument), ApplicationError>
where
    R: RepoStore,
    P: PolicyStore,
{
    let identity_doc = repo_store
        .get_repo_identity(repo_id)
        .await?
        .ok_or_else(|| ApplicationError::RepoNotFound(repo_id.to_string()))?;

    identity_doc.verify_repo_id(repo_id)?;

    let mut policies = policy_store.list_policies(repo_id).await?;
    if policies.is_empty() {
        return Err(ApplicationError::MissingPolicyChain(repo_id.to_string()));
    }

    policies.sort_by_key(|p| p.payload.version);
    let tip = verify_policy_slice(repo_id, &identity_doc, &policies)?;

    match policy_store.get_latest_policy(repo_id).await? {
        Some(latest) if latest == tip => Ok((identity_doc, tip)),
        _ => Err(ApplicationError::InconsistentLatestPolicy(
            repo_id.to_string(),
        )),
    }
}

pub struct PolicyService<R, P, T, S>
where
    R: RepoStore,
    P: PolicyStore,
    T: P2pTransport,
    S: KeySigner,
{
    repo_store: R,
    policy_store: P,
    transport: T,
    signer: S,
}

impl<R, P, T, S> PolicyService<R, P, T, S>
where
    R: RepoStore,
    P: PolicyStore,
    T: P2pTransport,
    S: KeySigner,
{
    pub fn new(repo_store: R, policy_store: P, transport: T, signer: S) -> Self {
        Self {
            repo_store,
            policy_store,
            transport,
            signer,
        }
    }

    /// Firma un `PolicyPayload` válido usando el puerto local `KeySigner`.
    pub async fn sign_policy_payload(
        &self,
        payload: &PolicyPayload,
    ) -> Result<SignatureProof, ApplicationError> {
        payload.validate_structure()?;
        let canonical = payload.canonical_bytes()?;
        let expected_pk = self.signer.public_key().await?;
        let expected_bytes = parse_verifying_key(&expected_pk)?.to_bytes();

        let signature = self.signer.sign_canonical(&canonical).await?;
        let actual_bytes = parse_verifying_key(&signature.signer_public_key)?.to_bytes();

        if actual_bytes != expected_bytes {
            return Err(ApplicationError::SignerKeyMismatch {
                expected: expected_pk,
                actual: signature.signer_public_key,
            });
        }

        Ok(signature)
    }

    /// Inicializa un repositorio inmutable, comprueba el compromiso génesis en `RepoIdentityDoc`,
    /// firma y verifica su política génesis `v1`, y persiste ambos atómicamente.
    pub async fn init_repo(&self, req: InitRepoRequest) -> Result<InitRepoResult, ApplicationError> {
        let repo_id = req.identity_doc.compute_repo_id()?;

        let v1_payload = PolicyPayload {
            version: 1,
            repo_id: repo_id.clone(),
            prev_policy_hash: None,
            council: req.identity_doc.initial_council.clone(),
            protected_branches: req.protected_branches,
            policy_change_rule: req.policy_change_rule,
        };

        if v1_payload.genesis_config_hash()? != req.identity_doc.genesis_policy_hash {
            return Err(ApplicationError::GenesisPolicyMismatch);
        }

        let local_sig = self.sign_policy_payload(&v1_payload).await?;
        let mut signatures = Vec::with_capacity(1 + req.additional_signatures.len());
        signatures.push(local_sig);
        signatures.extend(req.additional_signatures);

        let genesis_policy = SignedPolicyDocument {
            payload: v1_payload,
            signatures,
        };
        genesis_policy.verify_against_previous(None)?;

        self.repo_store
            .init_repo_atomic(&repo_id, &req.identity_doc, &genesis_policy)
            .await?;

        Ok(InitRepoResult {
            repo_id,
            genesis_policy,
        })
    }

    /// Autentica toda la cadena de políticas almacenadas desde `v1` hasta la punta vigente,
    /// incluyendo el compromiso génesis y la consistencia exacta de `get_latest_policy()`.
    pub async fn verify_policy_chain(
        &self,
        repo_id: &str,
    ) -> Result<SignedPolicyDocument, ApplicationError> {
        let (_identity_doc, tip) =
            verify_policy_chain_from_stores(&self.repo_store, &self.policy_store, repo_id).await?;
        Ok(tip)
    }

    /// Autentica la cadena vigente, valida la nueva política contra ella,
    /// la persiste y la difunde bajo el `TransportProfile` indicado.
    pub async fn rotate_policy(
        &self,
        next_policy: &SignedPolicyDocument,
        profile: TransportProfile,
    ) -> Result<SignedPolicyDocument, ApplicationError> {
        let current = self
            .verify_policy_chain(&next_policy.payload.repo_id)
            .await?;

        next_policy.verify_against_previous(Some(&current))?;

        self.policy_store.save_policy(next_policy).await?;
        self.transport
            .broadcast_policy(next_policy, profile)
            .await?;

        Ok(next_policy.clone())
    }
}
