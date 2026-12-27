use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use domain::identity::{ObjectId, ProposalId, RefName, parse_verifying_key};
use domain::policy::SignedPolicyDocument;
use domain::refs_and_proposals::{Proposal, ProposalVote, SignedRefUpdate};
use domain::repo_identity::RepoIdentityDoc;
use ports::{PolicyStore, PortError, RepoStore};
use serde::{Deserialize, Serialize};

const LOCK_FILE_NAME: &str = ".store.lock";

static GLOBAL_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitFaultPoint {
    WriteTemp,
    SyncTemp,
    Rename,
    SyncDir,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RepoStateFile {
    identity: Option<RepoIdentityDoc>,
    policies: BTreeMap<u64, SignedPolicyDocument>,
    refs: BTreeMap<RefName, ObjectId>,
    proposals: BTreeMap<ProposalId, Proposal>,
    votes: BTreeMap<ProposalId, Vec<ProposalVote>>,
}

impl RepoStateFile {
    fn latest_policy(&self) -> Option<&SignedPolicyDocument> {
        self.policies.iter().next_back().map(|(_, p)| p)
    }

    fn latest_policy_hash(&self) -> Result<Option<String>, PortError> {
        self.latest_policy()
            .map(SignedPolicyDocument::policy_hash)
            .transpose()
            .map_err(PortError::from)
    }
}

struct StoreLockGuard {
    _file: File,
}

struct TempFileGuard {
    path: PathBuf,
    active: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn validate_repo_id_for_path(repo_id: &str) -> Result<(), PortError> {
    if repo_id.is_empty()
        || repo_id.len() > 128
        || !repo_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' | b'-' | b'_'))
    {
        return Err(PortError::InvalidInput(format!(
            "invalid repo_id for storage path: {repo_id}"
        )));
    }
    Ok(())
}

fn is_temp_artifact(name: &str) -> bool {
    name.starts_with('.') && name.ends_with(".tmp") && name != LOCK_FILE_NAME
}

fn next_unique_temp_name(repo_id: &str) -> String {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = GLOBAL_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!(".{repo_id}.{pid}.{nanos}.{seq}.tmp")
}

/// Almacén local persistente basado en archivos JSON canónicos con bloqueo de archivo del SO,
/// escritura temporal única, `sync_all()` y renombrado atómico por repositorio.
pub struct FsStore {
    repos_dir: PathBuf,
    lock_path: PathBuf,
    injected_fault: Mutex<Option<CommitFaultPoint>>,
}

impl FsStore {
    /// Abre o crea el directorio raíz del almacén y recupera temporales huérfanos bajo
    /// bloqueo exclusivo del sistema operativo.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, PortError> {
        let repos_dir = root.as_ref().join("repos");
        fs::create_dir_all(&repos_dir)
            .map_err(|e| PortError::Storage(format!("failed to create storage directory: {e}")))?;

        let lock_path = repos_dir.join(LOCK_FILE_NAME);
        let store = Self {
            repos_dir,
            lock_path,
            injected_fault: Mutex::new(None),
        };

        let _guard = store.lock_exclusive()?;
        store.cleanup_orphan_temp_files()?;
        drop(_guard);

        Ok(store)
    }

    pub fn repos_dir(&self) -> &Path {
        &self.repos_dir
    }

    #[doc(hidden)]
    pub fn inject_next_fault(&self, fault: Option<CommitFaultPoint>) -> Result<(), PortError> {
        let mut slot = self
            .injected_fault
            .lock()
            .map_err(|_| PortError::Storage("fault injection mutex poisoned".into()))?;
        *slot = fault;
        Ok(())
    }

    fn take_fault(&self, point: CommitFaultPoint) -> Result<bool, PortError> {
        let mut slot = self
            .injected_fault
            .lock()
            .map_err(|_| PortError::Storage("fault injection mutex poisoned".into()))?;
        if *slot == Some(point) {
            *slot = None;
            return Ok(true);
        }
        Ok(false)
    }

    fn open_lock_file(&self) -> Result<File, PortError> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.lock_path)
            .map_err(|e| PortError::Storage(format!("failed to open lock file: {e}")))
    }

    fn lock_shared(&self) -> Result<StoreLockGuard, PortError> {
        let file = self.open_lock_file()?;
        file.lock_shared()
            .map_err(|e| PortError::Storage(format!("failed to acquire shared lock: {e}")))?;
        Ok(StoreLockGuard { _file: file })
    }

    fn lock_exclusive(&self) -> Result<StoreLockGuard, PortError> {
        let file = self.open_lock_file()?;
        file.lock()
            .map_err(|e| PortError::Storage(format!("failed to acquire exclusive lock: {e}")))?;
        Ok(StoreLockGuard { _file: file })
    }

    fn cleanup_orphan_temp_files(&self) -> Result<(), PortError> {
        let entries = fs::read_dir(&self.repos_dir)
            .map_err(|e| PortError::Storage(format!("failed to read storage directory: {e}")))?;

        let mut removed_any = false;
        for entry in entries {
            let entry = entry
                .map_err(|e| PortError::Storage(format!("failed to inspect directory entry: {e}")))?;
            let file_type = entry
                .file_type()
                .map_err(|e| PortError::Storage(format!("failed to read entry type: {e}")))?;
            if !file_type.is_file() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str()
                && is_temp_artifact(name)
            {
                fs::remove_file(entry.path()).map_err(|e| {
                    PortError::Storage(format!("failed to remove orphan temp file {name}: {e}"))
                })?;
                removed_any = true;
            }
        }

        if removed_any {
            let dir = File::open(&self.repos_dir).map_err(|e| {
                PortError::Storage(format!("failed to open storage directory for sync: {e}"))
            })?;
            dir.sync_all().map_err(|e| {
                PortError::Storage(format!(
                    "failed to sync storage directory after temp cleanup: {e}"
                ))
            })?;
        }

        Ok(())
    }

    fn repo_path(&self, repo_id: &str) -> Result<PathBuf, PortError> {
        validate_repo_id_for_path(repo_id)?;
        Ok(self.repos_dir.join(format!("{repo_id}.json")))
    }

    fn load_state(&self, repo_id: &str) -> Result<RepoStateFile, PortError> {
        let path = self.repo_path(repo_id)?;
        if !path.exists() {
            return Ok(RepoStateFile::default());
        }

        let bytes = fs::read(&path)
            .map_err(|e| PortError::Storage(format!("failed to read repo state: {e}")))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| PortError::Storage(format!("failed to deserialize repo state: {e}")))
    }

    fn commit_state_atomic(&self, repo_id: &str, state: &RepoStateFile) -> Result<(), PortError> {
        let target_path = self.repo_path(repo_id)?;
        let encoded = serde_json::to_vec(state)
            .map_err(|e| PortError::Storage(format!("failed to serialize repo state: {e}")))?;

        // Abrir el directorio antes de crear/renombrar para no omitir fallos de descriptor.
        let dir_handle = File::open(&self.repos_dir).map_err(|e| {
            PortError::Storage(format!("failed to open storage directory for sync: {e}"))
        })?;

        let tmp_path = self.repos_dir.join(next_unique_temp_name(repo_id));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| PortError::Storage(format!("failed to create temp file: {e}")))?;

        // Armar la limpieza únicamente después de haber creado este archivo temporal concreto.
        let mut tmp_guard = TempFileGuard::new(tmp_path.clone());

        if self.take_fault(CommitFaultPoint::WriteTemp)? {
            return Err(PortError::Storage(
                "injected fault while writing temp file".into(),
            ));
        }
        file.write_all(&encoded)
            .map_err(|e| PortError::Storage(format!("failed to write temp file: {e}")))?;

        if self.take_fault(CommitFaultPoint::SyncTemp)? {
            return Err(PortError::Storage(
                "injected fault while syncing temp file".into(),
            ));
        }
        file.sync_all()
            .map_err(|e| PortError::Storage(format!("failed to sync temp file: {e}")))?;

        drop(file);

        if self.take_fault(CommitFaultPoint::Rename)? {
            return Err(PortError::Storage(
                "injected fault before renaming temp file".into(),
            ));
        }
        fs::rename(&tmp_path, &target_path)
            .map_err(|e| PortError::Storage(format!("failed to rename temp file: {e}")))?;

        // Tras el renombrado atómico no debemos borrar ningún archivo temporal ni destino.
        tmp_guard.disarm();

        if self.take_fault(CommitFaultPoint::SyncDir)? {
            return Err(PortError::Storage(
                "post-rename directory sync failed (injected fault); persisted state durability is uncertain".into(),
            ));
        }
        dir_handle.sync_all().map_err(|e| {
            PortError::Storage(format!(
                "post-rename directory sync failed ({e}); persisted state durability is uncertain"
            ))
        })?;

        Ok(())
    }
}

#[async_trait]
impl RepoStore for FsStore {
    async fn init_repo_atomic(
        &self,
        repo_id: &str,
        doc: &RepoIdentityDoc,
        genesis_policy: &SignedPolicyDocument,
    ) -> Result<(), PortError> {
        validate_repo_id_for_path(repo_id)?;
        doc.verify_repo_id(repo_id)?;

        if genesis_policy.payload.repo_id != repo_id {
            return Err(PortError::InvalidInput(
                "genesis policy repo_id does not match repo_id".into(),
            ));
        }
        if genesis_policy.payload.version != 1 {
            return Err(PortError::InvalidInput(
                "genesis policy version must be 1".into(),
            ));
        }

        let _guard = self.lock_exclusive()?;
        let mut state = self.load_state(repo_id)?;

        if let Some(existing) = &state.identity
            && existing != doc
        {
            return Err(PortError::Conflict(
                "repository identity already exists with different content".into(),
            ));
        }
        if let Some(existing_v1) = state.policies.get(&1)
            && existing_v1.policy_hash()? != genesis_policy.policy_hash()?
        {
            return Err(PortError::Conflict(
                "genesis policy v1 already exists with different content".into(),
            ));
        }

        state.identity = Some(doc.clone());
        state
            .policies
            .entry(1)
            .or_insert_with(|| genesis_policy.clone());

        self.commit_state_atomic(repo_id, &state)
    }

    async fn save_repo_identity(
        &self,
        repo_id: &str,
        doc: &RepoIdentityDoc,
    ) -> Result<(), PortError> {
        validate_repo_id_for_path(repo_id)?;
        doc.verify_repo_id(repo_id)?;

        let _guard = self.lock_exclusive()?;
        let mut state = self.load_state(repo_id)?;

        if let Some(existing) = &state.identity {
            if existing != doc {
                return Err(PortError::Conflict(
                    "repository identity already exists with different content".into(),
                ));
            }
            return Ok(());
        }

        state.identity = Some(doc.clone());
        self.commit_state_atomic(repo_id, &state)
    }

    async fn get_repo_identity(&self, repo_id: &str) -> Result<Option<RepoIdentityDoc>, PortError> {
        let _guard = self.lock_shared()?;
        Ok(self.load_state(repo_id)?.identity)
    }

    async fn save_ref_update(&self, update: &SignedRefUpdate) -> Result<(), PortError> {
        let repo_id = &update.payload.repo_id;
        validate_repo_id_for_path(repo_id)?;

        let _guard = self.lock_exclusive()?;
        let mut state = self.load_state(repo_id)?;

        let current_tip = state.refs.get(&update.payload.ref_name).cloned();
        if current_tip != update.payload.expected_previous_commit {
            return Err(PortError::Conflict(format!(
                "ref tip mismatch for {repo_id}/{}",
                update.payload.ref_name
            )));
        }

        state
            .refs
            .insert(update.payload.ref_name.clone(), update.payload.new_commit.clone());
        self.commit_state_atomic(repo_id, &state)
    }

    async fn record_vote_and_apply_ref_atomic(
        &self,
        expected_policy_hash: &str,
        vote: &ProposalVote,
        ref_update: Option<&SignedRefUpdate>,
    ) -> Result<(), PortError> {
        let repo_id = &vote.payload.repo_id;
        validate_repo_id_for_path(repo_id)?;

        let _guard = self.lock_exclusive()?;
        let mut state = self.load_state(repo_id)?;

        let current_policy_hash = state.latest_policy_hash()?;
        if current_policy_hash.as_deref() != Some(expected_policy_hash) {
            return Err(PortError::PolicyChanged {
                expected_policy_hash: expected_policy_hash.to_string(),
            });
        }

        let voter_bytes = parse_verifying_key(&vote.signature.signer_public_key)?.to_bytes();
        let votes = state
            .votes
            .entry(vote.payload.proposal_id.clone())
            .or_default();
        for existing in votes.iter() {
            let existing_bytes =
                parse_verifying_key(&existing.signature.signer_public_key)?.to_bytes();
            if existing_bytes == voter_bytes {
                return Err(PortError::Conflict(format!(
                    "duplicate vote for proposal {}",
                    vote.payload.proposal_id
                )));
            }
        }

        if let Some(update) = ref_update {
            if update.payload.repo_id != *repo_id {
                return Err(PortError::InvalidInput(
                    "ref_update repo_id does not match vote repo_id".into(),
                ));
            }
            let current_tip = state.refs.get(&update.payload.ref_name).cloned();
            if current_tip != update.payload.expected_previous_commit {
                return Err(PortError::Conflict(format!(
                    "ref tip mismatch for {repo_id}/{}",
                    update.payload.ref_name
                )));
            }
            state
                .refs
                .insert(update.payload.ref_name.clone(), update.payload.new_commit.clone());
        }

        votes.push(vote.clone());
        self.commit_state_atomic(repo_id, &state)
    }

    async fn apply_sync_batch_atomic(
        &self,
        repo_id: &str,
        expected_local_policy_hash: Option<&str>,
        new_policies: &[SignedPolicyDocument],
        ref_updates: &[SignedRefUpdate],
    ) -> Result<(), PortError> {
        validate_repo_id_for_path(repo_id)?;

        let _guard = self.lock_exclusive()?;
        let mut state = self.load_state(repo_id)?;

        let current_policy_hash = state.latest_policy_hash()?;
        if current_policy_hash.as_deref() != expected_local_policy_hash {
            return Err(PortError::PolicyChanged {
                expected_policy_hash: expected_local_policy_hash.unwrap_or_default().to_string(),
            });
        }

        for policy in new_policies {
            if policy.payload.repo_id != repo_id {
                return Err(PortError::InvalidInput(
                    "sync policy repo_id does not match target repo_id".into(),
                ));
            }
            if let Some(existing) = state.policies.get(&policy.payload.version) {
                if existing.policy_hash()? != policy.policy_hash()? {
                    return Err(PortError::Conflict(format!(
                        "policy conflict for {repo_id} version {}",
                        policy.payload.version
                    )));
                }
            } else {
                state
                    .policies
                    .insert(policy.payload.version, policy.clone());
            }
        }

        for update in ref_updates {
            if update.payload.repo_id != repo_id {
                return Err(PortError::InvalidInput(
                    "sync ref_update repo_id does not match target repo_id".into(),
                ));
            }
            let current_tip = state.refs.get(&update.payload.ref_name).cloned();
            if current_tip != update.payload.expected_previous_commit {
                return Err(PortError::Conflict(format!(
                    "ref tip mismatch for {repo_id}/{}",
                    update.payload.ref_name
                )));
            }
            state
                .refs
                .insert(update.payload.ref_name.clone(), update.payload.new_commit.clone());
        }

        self.commit_state_atomic(repo_id, &state)
    }

    async fn get_ref_tip(
        &self,
        repo_id: &str,
        ref_name: &str,
    ) -> Result<Option<ObjectId>, PortError> {
        let _guard = self.lock_shared()?;
        Ok(self.load_state(repo_id)?.refs.get(ref_name).cloned())
    }

    async fn list_refs(&self, repo_id: &str) -> Result<Vec<(RefName, ObjectId)>, PortError> {
        let _guard = self.lock_shared()?;
        Ok(self.load_state(repo_id)?.refs.into_iter().collect())
    }

    async fn save_proposal(&self, proposal: &Proposal) -> Result<(), PortError> {
        let repo_id = &proposal.repo_id;
        validate_repo_id_for_path(repo_id)?;

        let _guard = self.lock_exclusive()?;
        let mut state = self.load_state(repo_id)?;

        if let Some(existing) = state.proposals.get(&proposal.proposal_id) {
            if existing != proposal {
                return Err(PortError::Conflict(format!(
                    "proposal {} already exists with different content",
                    proposal.proposal_id
                )));
            }
            return Ok(());
        }

        state
            .proposals
            .insert(proposal.proposal_id.clone(), proposal.clone());
        self.commit_state_atomic(repo_id, &state)
    }

    async fn get_proposal(
        &self,
        repo_id: &str,
        proposal_id: &str,
    ) -> Result<Option<Proposal>, PortError> {
        let _guard = self.lock_shared()?;
        Ok(self
            .load_state(repo_id)?
            .proposals
            .get(proposal_id)
            .cloned())
    }

    async fn list_proposals(&self, repo_id: &str) -> Result<Vec<Proposal>, PortError> {
        let _guard = self.lock_shared()?;
        Ok(self
            .load_state(repo_id)?
            .proposals
            .into_values()
            .collect())
    }

    async fn save_proposal_vote(&self, vote: &ProposalVote) -> Result<(), PortError> {
        let repo_id = &vote.payload.repo_id;
        validate_repo_id_for_path(repo_id)?;

        let _guard = self.lock_exclusive()?;
        let mut state = self.load_state(repo_id)?;
        let voter_bytes = parse_verifying_key(&vote.signature.signer_public_key)?.to_bytes();

        let votes = state
            .votes
            .entry(vote.payload.proposal_id.clone())
            .or_default();
        for existing in votes.iter() {
            let existing_bytes =
                parse_verifying_key(&existing.signature.signer_public_key)?.to_bytes();
            if existing_bytes == voter_bytes {
                return Err(PortError::Conflict(format!(
                    "duplicate vote for proposal {}",
                    vote.payload.proposal_id
                )));
            }
        }

        votes.push(vote.clone());
        self.commit_state_atomic(repo_id, &state)
    }

    async fn list_proposal_votes(
        &self,
        repo_id: &str,
        proposal_id: &str,
    ) -> Result<Vec<ProposalVote>, PortError> {
        let _guard = self.lock_shared()?;
        Ok(self
            .load_state(repo_id)?
            .votes
            .get(proposal_id)
            .cloned()
            .unwrap_or_default())
    }
}

#[async_trait]
impl PolicyStore for FsStore {
    async fn save_policy(&self, policy: &SignedPolicyDocument) -> Result<(), PortError> {
        let repo_id = &policy.payload.repo_id;
        validate_repo_id_for_path(repo_id)?;

        let _guard = self.lock_exclusive()?;
        let mut state = self.load_state(repo_id)?;

        if let Some(existing) = state.policies.get(&policy.payload.version) {
            if existing.policy_hash()? != policy.policy_hash()? {
                return Err(PortError::Conflict(format!(
                    "policy conflict for {repo_id} version {}",
                    policy.payload.version
                )));
            }
            return Ok(());
        }

        state
            .policies
            .insert(policy.payload.version, policy.clone());
        self.commit_state_atomic(repo_id, &state)
    }

    async fn get_policy(
        &self,
        repo_id: &str,
        version: u64,
    ) -> Result<Option<SignedPolicyDocument>, PortError> {
        let _guard = self.lock_shared()?;
        Ok(self.load_state(repo_id)?.policies.get(&version).cloned())
    }

    async fn get_latest_policy(
        &self,
        repo_id: &str,
    ) -> Result<Option<SignedPolicyDocument>, PortError> {
        let _guard = self.lock_shared()?;
        Ok(self.load_state(repo_id)?.latest_policy().cloned())
    }

    async fn list_policies(&self, repo_id: &str) -> Result<Vec<SignedPolicyDocument>, PortError> {
        let _guard = self.lock_shared()?;
        Ok(self
            .load_state(repo_id)?
            .policies
            .into_values()
            .collect())
    }
}
