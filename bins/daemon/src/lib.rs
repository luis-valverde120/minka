use std::collections::HashMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use adapter_p2p::{
    GovernanceReadSource, InMemoryObjectSource, Libp2pNode, P2pConfig,
};
use adapter_signer::Ed25519KeySigner;
use adapter_store::FsStore;
use application::{
    ApplicationError, ApproveProposalRequest, PolicyService, ProposalService,
    SubmitProposalRequest, SyncService,
};
use async_trait::async_trait;
use domain::identity::{ProposalId, PublicKeyHex, RefName, RepoId, SignatureProof};
use domain::policy::SignedPolicyDocument;
use domain::refs_and_proposals::{Proposal, ProposalVote, SignedRefUpdate};
use domain::repo_identity::RepoIdentityDoc;
use ipc_protocol::{
    DEFAULT_IPC_TIMEOUT, DEFAULT_MAX_FRAME_BYTES, EXIT_DOMAIN_OR_STORE, EXIT_IPC_OR_DAEMON,
    EXIT_NETWORK, IPC_VERSION, IpcCommand, IpcError, IpcErrorPayload, IpcLimits, IpcRefEntry,
    IpcRequestEnvelope, IpcResponseData, IpcResponseEnvelope, IpcTransportProfile,
    lock_path_for_socket, read_frame_async, write_frame_async,
};
use ports::{
    KeySigner, PolicyStore, PortError, RepoStore, TransportProfile,
};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{RwLock, watch};
use tokio::task::JoinSet;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub data_dir: PathBuf,
    pub listen_addr: String,
    pub seed_file: Option<PathBuf>,
    pub max_frame_bytes: usize,
    pub io_timeout: Duration,
    pub command_timeout: Duration,
    pub shutdown_drain_timeout: Duration,
    #[doc(hidden)]
    pub command_delay: Option<Duration>,
}

impl DaemonConfig {
    pub fn with_paths(socket_path: PathBuf, data_dir: PathBuf) -> Self {
        Self {
            socket_path,
            data_dir,
            listen_addr: "/ip4/127.0.0.1/tcp/0".to_string(),
            seed_file: None,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            io_timeout: DEFAULT_IPC_TIMEOUT,
            command_timeout: DEFAULT_IPC_TIMEOUT,
            shutdown_drain_timeout: Duration::from_secs(5),
            command_delay: None,
        }
    }
}

#[derive(Clone)]
struct SharedFsStore(Arc<FsStore>);

#[async_trait]
impl RepoStore for SharedFsStore {
    async fn init_repo_atomic(
        &self,
        repo_id: &str,
        doc: &RepoIdentityDoc,
        genesis_policy: &SignedPolicyDocument,
    ) -> Result<(), PortError> {
        self.0.init_repo_atomic(repo_id, doc, genesis_policy).await
    }

    async fn save_repo_identity(
        &self,
        repo_id: &str,
        doc: &RepoIdentityDoc,
    ) -> Result<(), PortError> {
        self.0.save_repo_identity(repo_id, doc).await
    }

    async fn get_repo_identity(&self, repo_id: &str) -> Result<Option<RepoIdentityDoc>, PortError> {
        self.0.get_repo_identity(repo_id).await
    }

    async fn save_ref_update(&self, update: &SignedRefUpdate) -> Result<(), PortError> {
        self.0.save_ref_update(update).await
    }

    async fn record_vote_and_apply_ref_atomic(
        &self,
        expected_policy_hash: &str,
        vote: &ProposalVote,
        ref_update: Option<&SignedRefUpdate>,
    ) -> Result<(), PortError> {
        self.0
            .record_vote_and_apply_ref_atomic(expected_policy_hash, vote, ref_update)
            .await
    }

    async fn apply_sync_batch_atomic(
        &self,
        repo_id: &str,
        expected_local_policy_hash: Option<&str>,
        new_policies: &[SignedPolicyDocument],
        ref_updates: &[SignedRefUpdate],
    ) -> Result<(), PortError> {
        self.0
            .apply_sync_batch_atomic(repo_id, expected_local_policy_hash, new_policies, ref_updates)
            .await
    }

    async fn get_ref_tip(&self, repo_id: &str, ref_name: &str) -> Result<Option<String>, PortError> {
        self.0.get_ref_tip(repo_id, ref_name).await
    }

    async fn list_refs(&self, repo_id: &str) -> Result<Vec<(RefName, String)>, PortError> {
        self.0.list_refs(repo_id).await
    }

    async fn save_proposal(&self, proposal: &Proposal) -> Result<(), PortError> {
        self.0.save_proposal(proposal).await
    }

    async fn get_proposal(
        &self,
        repo_id: &str,
        proposal_id: &str,
    ) -> Result<Option<Proposal>, PortError> {
        self.0.get_proposal(repo_id, proposal_id).await
    }

    async fn list_proposals(&self, repo_id: &str) -> Result<Vec<Proposal>, PortError> {
        self.0.list_proposals(repo_id).await
    }

    async fn save_proposal_vote(&self, vote: &ProposalVote) -> Result<(), PortError> {
        self.0.save_proposal_vote(vote).await
    }

    async fn list_proposal_votes(
        &self,
        repo_id: &str,
        proposal_id: &str,
    ) -> Result<Vec<ProposalVote>, PortError> {
        self.0.list_proposal_votes(repo_id, proposal_id).await
    }
}

#[async_trait]
impl PolicyStore for SharedFsStore {
    async fn save_policy(&self, policy: &SignedPolicyDocument) -> Result<(), PortError> {
        self.0.save_policy(policy).await
    }

    async fn get_policy(
        &self,
        repo_id: &str,
        version: u64,
    ) -> Result<Option<SignedPolicyDocument>, PortError> {
        self.0.get_policy(repo_id, version).await
    }

    async fn get_latest_policy(
        &self,
        repo_id: &str,
    ) -> Result<Option<SignedPolicyDocument>, PortError> {
        self.0.get_latest_policy(repo_id).await
    }

    async fn list_policies(&self, repo_id: &str) -> Result<Vec<SignedPolicyDocument>, PortError> {
        self.0.list_policies(repo_id).await
    }
}

#[derive(Clone)]
struct SharedSigner(Arc<Ed25519KeySigner>);

#[async_trait]
impl KeySigner for SharedSigner {
    async fn public_key(&self) -> Result<PublicKeyHex, PortError> {
        self.0.public_key().await
    }

    async fn sign_canonical(&self, canonical_bytes: &[u8]) -> Result<SignatureProof, PortError> {
        self.0.sign_canonical(canonical_bytes).await
    }
}

#[derive(Clone)]
struct FsBackedGovernanceSource {
    store: SharedFsStore,
    signed_refs: Arc<Mutex<HashMap<(RepoId, RefName), SignedRefUpdate>>>,
}

impl FsBackedGovernanceSource {
    fn new(store: SharedFsStore) -> Self {
        Self {
            store,
            signed_refs: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn record_signed_ref(&self, update: SignedRefUpdate) {
        if let Ok(mut map) = self.signed_refs.lock() {
            map.insert(
                (update.payload.repo_id.clone(), update.payload.ref_name.clone()),
                update,
            );
        }
    }
}

#[async_trait]
impl GovernanceReadSource for FsBackedGovernanceSource {
    async fn latest_policy(&self, repo_id: &str) -> Result<Option<SignedPolicyDocument>, PortError> {
        self.store.get_latest_policy(repo_id).await
    }

    async fn policy(
        &self,
        repo_id: &str,
        version: u64,
    ) -> Result<Option<SignedPolicyDocument>, PortError> {
        self.store.get_policy(repo_id, version).await
    }

    async fn ref_update(
        &self,
        repo_id: &str,
        ref_name: &str,
    ) -> Result<Option<SignedRefUpdate>, PortError> {
        let map = self
            .signed_refs
            .lock()
            .map_err(|_| PortError::Network("governance read lock poisoned".into()))?;
        Ok(map
            .get(&(repo_id.to_string(), ref_name.to_string()))
            .cloned())
    }
}

/// Guarda de socket que elimina el archivo `.sock` y libera el lock exclusivo del SO al salir.
struct SocketLifecycleGuard {
    socket_path: PathBuf,
    _lock_file: File,
}

impl Drop for SocketLifecycleGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket_path);
    }
}

struct DaemonContext {
    store: SharedFsStore,
    signer: SharedSigner,
    p2p: Libp2pNode,
    gov_source: Arc<FsBackedGovernanceSource>,
    socket_path: PathBuf,
    max_frame_bytes: usize,
    io_timeout: Duration,
    command_timeout: Duration,
    command_delay: Option<Duration>,
    critical_ops: Arc<RwLock<()>>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
}

fn map_profile(profile: IpcTransportProfile) -> TransportProfile {
    match profile {
        IpcTransportProfile::StandardP2p => TransportProfile::StandardP2p,
        IpcTransportProfile::RestrictedTor => TransportProfile::RestrictedTor,
    }
}

fn sanitize_message(msg: &str) -> String {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("peerid")
        || lower.contains("multiaddr")
        || lower.contains("libp2p")
        || lower.contains("kademlia")
        || lower.contains("swarm")
    {
        return "network transport error".to_string();
    }
    msg.to_string()
}

fn map_port_error(err: PortError) -> IpcErrorPayload {
    match err {
        PortError::NotFound(m) => IpcErrorPayload::new("NOT_FOUND", EXIT_DOMAIN_OR_STORE, m),
        PortError::Conflict(m) => IpcErrorPayload::new("CONFLICT", EXIT_DOMAIN_OR_STORE, m),
        PortError::PolicyChanged { .. } => {
            IpcErrorPayload::new("POLICY_CHANGED", EXIT_DOMAIN_OR_STORE, err.to_string())
        }
        PortError::Storage(m) => IpcErrorPayload::new("STORAGE_ERROR", EXIT_DOMAIN_OR_STORE, m),
        PortError::Signing(m) => IpcErrorPayload::new("SIGNING_ERROR", EXIT_DOMAIN_OR_STORE, m),
        PortError::InvalidInput(m) => {
            IpcErrorPayload::new("INVALID_INPUT", EXIT_DOMAIN_OR_STORE, m)
        }
        PortError::Domain(e) => {
            IpcErrorPayload::new("DOMAIN_ERROR", EXIT_DOMAIN_OR_STORE, e.to_string())
        }
        PortError::Network(m) => {
            IpcErrorPayload::new("NETWORK_ERROR", EXIT_NETWORK, sanitize_message(&m))
        }
        PortError::PeerUnreachable(m) => {
            IpcErrorPayload::new("PEER_UNREACHABLE", EXIT_NETWORK, sanitize_message(&m))
        }
        PortError::Timeout => {
            IpcErrorPayload::new("NETWORK_TIMEOUT", EXIT_NETWORK, "network operation timed out")
        }
    }
}

fn map_application_error(err: ApplicationError) -> IpcErrorPayload {
    match err {
        ApplicationError::NoProvidersFound(_) => {
            IpcErrorPayload::new("NO_PROVIDERS_FOUND", EXIT_NETWORK, err.to_string())
        }
        ApplicationError::RemotePolicyMissing { .. } => {
            IpcErrorPayload::new("REMOTE_POLICY_MISSING", EXIT_NETWORK, err.to_string())
        }
        ApplicationError::Port(port_err) => map_port_error(port_err),
        other => IpcErrorPayload::new("APPLICATION_ERROR", EXIT_DOMAIN_OR_STORE, other.to_string()),
    }
}

fn load_signer(seed_file: Option<&Path>) -> Result<Ed25519KeySigner, IpcErrorPayload> {
    let Some(path) = seed_file else {
        return Ed25519KeySigner::generate().map_err(map_port_error);
    };
    let raw = Zeroizing::new(
        fs::read_to_string(path)
            .map_err(|_| IpcErrorPayload::new("SIGNER_INIT_ERROR", EXIT_DOMAIN_OR_STORE, "failed to read seed file"))?,
    );
    let trimmed = raw.trim();
    Ed25519KeySigner::from_seed_hex(trimmed)
        .map_err(|_| IpcErrorPayload::new("SIGNER_INIT_ERROR", EXIT_DOMAIN_OR_STORE, "invalid seed format"))
}

fn current_uid() -> Result<u32, IpcErrorPayload> {
    fs::metadata("/proc/self").map(|m| m.uid()).map_err(|e| {
        IpcErrorPayload::new(
            "IPC_UID_ERROR",
            EXIT_IPC_OR_DAEMON,
            format!("failed to determine current user id: {e}"),
        )
    })
}

fn verify_private_dir(path: &Path, expected_uid: u32) -> Result<(), IpcErrorPayload> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        IpcErrorPayload::new(
            "IPC_INSECURE_DIR",
            EXIT_IPC_OR_DAEMON,
            format!("failed to inspect socket directory: {e}"),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(IpcErrorPayload::new(
            "IPC_INSECURE_DIR",
            EXIT_IPC_OR_DAEMON,
            "socket directory must not be a symlink",
        ));
    }
    if !meta.is_dir() {
        return Err(IpcErrorPayload::new(
            "IPC_INSECURE_DIR",
            EXIT_IPC_OR_DAEMON,
            "socket parent path is not a directory",
        ));
    }
    if meta.uid() != expected_uid {
        return Err(IpcErrorPayload::new(
            "IPC_INSECURE_DIR",
            EXIT_IPC_OR_DAEMON,
            "socket directory must be owned by the current user",
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(IpcErrorPayload::new(
            "IPC_INSECURE_DIR",
            EXIT_IPC_OR_DAEMON,
            format!("socket directory permissions {mode:o} are too permissive (expected 0700)"),
        ));
    }
    Ok(())
}

fn prepare_private_socket_dir(parent: &Path) -> Result<(), IpcErrorPayload> {
    let uid = current_uid()?;
    match fs::symlink_metadata(parent) {
        Ok(_) => {
            // Nunca hacer chmod sobre un directorio preexistente: solo validarlo.
            verify_private_dir(parent, uid)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|err| {
                    IpcErrorPayload::new(
                        "IPC_DIR_ERROR",
                        EXIT_IPC_OR_DAEMON,
                        format!("failed to create private socket directory: {err}"),
                    )
                })?;
            verify_private_dir(parent, uid)
        }
        Err(e) => Err(IpcErrorPayload::new(
            "IPC_INSECURE_DIR",
            EXIT_IPC_OR_DAEMON,
            format!("failed to inspect socket directory: {e}"),
        )),
    }
}

fn reject_if_symlink(path: &Path, label: &str) -> Result<(), IpcErrorPayload> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(IpcErrorPayload::new(
            "IPC_INSECURE_PATH",
            EXIT_IPC_OR_DAEMON,
            format!("{label} must not be a symlink"),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(IpcErrorPayload::new(
            "IPC_INSECURE_PATH",
            EXIT_IPC_OR_DAEMON,
            format!("failed to inspect {label}: {e}"),
        )),
    }
}

fn prepare_socket_and_lock(
    socket_path: &Path,
) -> Result<(UnixListener, SocketLifecycleGuard), IpcErrorPayload> {
    let parent = socket_path.parent().unwrap_or_else(|| Path::new("."));
    prepare_private_socket_dir(parent)?;

    let lock_path = lock_path_for_socket(socket_path);
    reject_if_symlink(&lock_path, "daemon lock file")?;
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| {
            IpcErrorPayload::new(
                "IPC_LOCK_ERROR",
                EXIT_IPC_OR_DAEMON,
                format!("failed to open daemon lock file: {e}"),
            )
        })?;
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
        IpcErrorPayload::new(
            "IPC_LOCK_PERMISSIONS_ERROR",
            EXIT_IPC_OR_DAEMON,
            format!("failed to set lock file permissions to 0600: {e}"),
        )
    })?;

    match lock_file.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            return Err(IpcErrorPayload::new(
                "DAEMON_ALREADY_RUNNING",
                EXIT_IPC_OR_DAEMON,
                "another daemon instance already holds the socket lock",
            ));
        }
        Err(std::fs::TryLockError::Error(e)) => {
            return Err(IpcErrorPayload::new(
                "IPC_LOCK_ERROR",
                EXIT_IPC_OR_DAEMON,
                format!("failed to acquire daemon lock: {e}"),
            ));
        }
    }

    reject_if_symlink(socket_path, "unix socket path")?;
    // Solo con el lock exclusivo adquirido es seguro limpiar un socket huérfano.
    if socket_path.exists() {
        fs::remove_file(socket_path).map_err(|e| {
            IpcErrorPayload::new(
                "IPC_STALE_SOCKET_ERROR",
                EXIT_IPC_OR_DAEMON,
                format!("failed to remove stale socket: {e}"),
            )
        })?;
    }

    let listener = UnixListener::bind(socket_path).map_err(|e| {
        IpcErrorPayload::new(
            "IPC_BIND_ERROR",
            EXIT_IPC_OR_DAEMON,
            format!("failed to bind unix socket: {e}"),
        )
    })?;

    // Aplicar permisos 0600 antes de aceptar cualquier conexión.
    if let Err(e) = fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(socket_path);
        return Err(IpcErrorPayload::new(
            "IPC_SOCKET_PERMISSIONS_ERROR",
            EXIT_IPC_OR_DAEMON,
            format!("failed to set socket permissions to 0600: {e}"),
        ));
    }

    Ok((
        listener,
        SocketLifecycleGuard {
            socket_path: socket_path.to_path_buf(),
            _lock_file: lock_file,
        },
    ))
}

async fn handle_command(ctx: &DaemonContext, cmd: IpcCommand) -> IpcResponseEnvelope {
    match cmd {
        IpcCommand::Status => {
            let public_key_hex = match ctx.signer.public_key().await {
                Ok(pk) => pk,
                Err(e) => return IpcResponseEnvelope::err(map_port_error(e)),
            };
            let connected_peers = ctx
                .p2p
                .connected_peers()
                .await
                .map(|p| p.len())
                .unwrap_or(0);
            IpcResponseEnvelope::ok(IpcResponseData::Status {
                running: true,
                pid: std::process::id(),
                public_key_hex,
                connected_peers,
                socket_path: ctx.socket_path.display().to_string(),
            })
        }
        IpcCommand::Stop => {
            let _ = ctx.shutdown_tx.send(true);
            IpcResponseEnvelope::ok(IpcResponseData::Stop { stopping: true })
        }
        IpcCommand::Sync { repo_id, profile } => {
            let sync = SyncService::new(
                ctx.store.clone(),
                ctx.store.clone(),
                ctx.p2p.clone(),
                ctx.p2p.clone(),
            );
            match sync.sync_repo(&repo_id, map_profile(profile)).await {
                Ok(report) => IpcResponseEnvelope::ok(IpcResponseData::Sync {
                    repo_id: report.repo_id,
                    synced_policy_version: report.synced_policy_version,
                    policies_saved: report.policies_saved,
                    refs_updated: report.refs_updated,
                }),
                Err(e) => IpcResponseEnvelope::err(map_application_error(e)),
            }
        }
        IpcCommand::Refs { repo_id } => {
            let policy_svc = PolicyService::new(
                ctx.store.clone(),
                ctx.store.clone(),
                ctx.p2p.clone(),
                ctx.signer.clone(),
            );
            if let Err(e) = policy_svc.verify_policy_chain(&repo_id).await {
                return IpcResponseEnvelope::err(map_application_error(e));
            }
            match ctx.store.list_refs(&repo_id).await {
                Ok(entries) => IpcResponseEnvelope::ok(IpcResponseData::Refs {
                    repo_id,
                    refs: entries
                        .into_iter()
                        .map(|(ref_name, commit)| IpcRefEntry { ref_name, commit })
                        .collect(),
                }),
                Err(e) => IpcResponseEnvelope::err(map_port_error(e)),
            }
        }
        IpcCommand::Propose {
            proposal_id,
            repo_id,
            target_ref,
            base_commit,
            proposed_commit,
            profile,
        } => {
            let svc = ProposalService::new(
                ctx.store.clone(),
                ctx.store.clone(),
                ctx.p2p.clone(),
                ctx.signer.clone(),
            );
            let req = SubmitProposalRequest {
                proposal_id: proposal_id as ProposalId,
                repo_id,
                target_ref,
                base_commit,
                proposed_commit,
                profile: map_profile(profile),
            };
            match svc.submit_proposal(req).await {
                Ok(prop) => IpcResponseEnvelope::ok(IpcResponseData::Propose {
                    proposal_id: prop.proposal_id,
                    repo_id: prop.repo_id,
                    target_ref: prop.target_ref,
                    base_commit: prop.base_commit,
                    proposed_commit: prop.proposed_commit,
                    policy_version: prop.policy_version,
                }),
                Err(e) => IpcResponseEnvelope::err(map_application_error(e)),
            }
        }
        IpcCommand::Vote {
            repo_id,
            proposal_id,
            ref_update_approvals,
            profile,
        } => {
            let svc = ProposalService::new(
                ctx.store.clone(),
                ctx.store.clone(),
                ctx.p2p.clone(),
                ctx.signer.clone(),
            );
            let approvals = ref_update_approvals
                .into_iter()
                .map(|s| SignatureProof {
                    signer_public_key: s.signer_public_key,
                    signature_hex: s.signature_hex,
                })
                .collect();
            let req = ApproveProposalRequest {
                repo_id: repo_id.clone(),
                proposal_id: proposal_id.clone(),
                ref_update_approvals: approvals,
                profile: map_profile(profile),
            };
            match svc.approve_proposal(req).await {
                Ok(res) => {
                    let applied_commit = res.applied_ref_update.as_ref().map(|u| {
                        ctx.gov_source.record_signed_ref(u.clone());
                        u.payload.new_commit.clone()
                    });
                    IpcResponseEnvelope::ok(IpcResponseData::Vote {
                        repo_id,
                        proposal_id,
                        quorum_reached: res.quorum_reached,
                        approvals: res.approvals,
                        required_approvals: res.required_approvals,
                        applied_commit,
                    })
                }
                Err(e) => IpcResponseEnvelope::err(map_application_error(e)),
            }
        }
    }
}

async fn handle_client_connection(mut stream: UnixStream, ctx: Arc<DaemonContext>) {
    let mut shutdown_rx = ctx.shutdown_rx.clone();
    let req: Result<IpcRequestEnvelope, IpcError> = tokio::select! {
        res = read_frame_async(&mut stream, ctx.max_frame_bytes, ctx.io_timeout) => res,
        _ = shutdown_rx.changed() => {
            let err = IpcErrorPayload::new(
                "DAEMON_SHUTTING_DOWN",
                EXIT_IPC_OR_DAEMON,
                "daemon is shutting down",
            );
            let _ = write_frame_async(
                &mut stream,
                &IpcResponseEnvelope::err(err),
                ctx.max_frame_bytes,
                ctx.io_timeout,
            )
            .await;
            return;
        }
    };

    let response = match req {
        Ok(env) if env.ipc_version != IPC_VERSION => {
            let err = IpcError::UnsupportedVersion {
                expected: IPC_VERSION,
                actual: env.ipc_version,
            };
            IpcResponseEnvelope::err(err.to_payload())
        }
        Ok(env) => {
            if *ctx.shutdown_rx.borrow() && !matches!(env.command, IpcCommand::Status | IpcCommand::Stop) {
                IpcResponseEnvelope::err(IpcErrorPayload::new(
                    "DAEMON_SHUTTING_DOWN",
                    EXIT_IPC_OR_DAEMON,
                    "daemon is shutting down",
                ))
            } else {
                let is_critical = matches!(
                    env.command,
                    IpcCommand::Sync { .. } | IpcCommand::Propose { .. } | IpcCommand::Vote { .. }
                );
                let _crit_guard = if is_critical {
                    Some(ctx.critical_ops.read().await)
                } else {
                    None
                };
                if let Some(delay) = ctx.command_delay
                    && !matches!(env.command, IpcCommand::Status | IpcCommand::Stop)
                {
                    match tokio::time::timeout(ctx.command_timeout, tokio::time::sleep(delay)).await {
                        Ok(()) => match tokio::time::timeout(
                            ctx.command_timeout,
                            handle_command(&ctx, env.command),
                        )
                        .await
                        {
                            Ok(resp) => resp,
                            Err(_) => IpcResponseEnvelope::err(IpcErrorPayload::new(
                                "COMMAND_TIMEOUT",
                                EXIT_IPC_OR_DAEMON,
                                "command timed out; outcome may be uncertain if a local write was in progress",
                            )),
                        },
                        Err(_) => IpcResponseEnvelope::err(IpcErrorPayload::new(
                            "COMMAND_TIMEOUT",
                            EXIT_IPC_OR_DAEMON,
                            "command timed out; outcome may be uncertain if a local write was in progress",
                        )),
                    }
                } else {
                    match tokio::time::timeout(
                        ctx.command_timeout,
                        handle_command(&ctx, env.command),
                    )
                    .await
                    {
                        Ok(resp) => resp,
                        Err(_) => IpcResponseEnvelope::err(IpcErrorPayload::new(
                            "COMMAND_TIMEOUT",
                            EXIT_IPC_OR_DAEMON,
                            "command timed out; outcome may be uncertain if a local write was in progress",
                        )),
                    }
                }
            }
        }
        Err(err) => IpcResponseEnvelope::err(err.to_payload()),
    };

    let _ = write_frame_async(&mut stream, &response, ctx.max_frame_bytes, ctx.io_timeout).await;
}

/// Arranca el demonio y bloquea hasta recibir `SIGINT`, `SIGTERM` o el comando IPC `Stop`.
pub async fn run_daemon(config: DaemonConfig) -> Result<(), IpcErrorPayload> {
    IpcLimits {
        max_frame_bytes: config.max_frame_bytes,
    }
    .validate()
    .map_err(|e| e.to_payload())?;

    // Registrar manejadores de señales síncronamente ANTES de crear el socket para evitar carreras.
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    #[cfg(unix)]
    let sigint_stream = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();
    #[cfg(unix)]
    let sigterm_stream = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    let signal_tx = shutdown_tx.clone();
    let signal_task = tokio::spawn(async move {
        #[cfg(unix)]
        {
            match (sigint_stream, sigterm_stream) {
                (Some(mut sigint), Some(mut sigterm)) => {
                    tokio::select! {
                        _ = sigint.recv() => {}
                        _ = sigterm.recv() => {}
                    }
                }
                (Some(mut sigint), None) => {
                    let _ = sigint.recv().await;
                }
                (None, Some(mut sigterm)) => {
                    let _ = sigterm.recv().await;
                }
                (None, None) => {
                    let _ = tokio::signal::ctrl_c().await;
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        let _ = signal_tx.send(true);
    });

    let (listener, _socket_guard) = match prepare_socket_and_lock(&config.socket_path) {
        Ok(pair) => pair,
        Err(e) => {
            signal_task.abort();
            return Err(e);
        }
    };

    let store = match FsStore::open(&config.data_dir) {
        Ok(s) => SharedFsStore(Arc::new(s)),
        Err(e) => {
            signal_task.abort();
            return Err(map_port_error(e));
        }
    };
    let signer = match load_signer(config.seed_file.as_deref()) {
        Ok(s) => SharedSigner(Arc::new(s)),
        Err(e) => {
            signal_task.abort();
            return Err(e);
        }
    };
    let gov_source = Arc::new(FsBackedGovernanceSource::new(store.clone()));
    let obj_source = Arc::new(InMemoryObjectSource::new());

    let (p2p, _inbound_rx) = match Libp2pNode::start(
        &config.listen_addr,
        P2pConfig::default(),
        gov_source.clone(),
        obj_source,
    )
    .await
    {
        Ok(pair) => pair,
        Err(e) => {
            signal_task.abort();
            return Err(map_port_error(e));
        }
    };

    let ctx = Arc::new(DaemonContext {
        store,
        signer,
        p2p: p2p.clone(),
        gov_source,
        socket_path: config.socket_path.clone(),
        max_frame_bytes: config.max_frame_bytes,
        io_timeout: config.io_timeout,
        command_timeout: config.command_timeout,
        command_delay: config.command_delay,
        critical_ops: Arc::new(RwLock::new(())),
        shutdown_tx: shutdown_tx.clone(),
        shutdown_rx: shutdown_rx.clone(),
    });

    let mut active_tasks: JoinSet<()> = JoinSet::new();

    loop {
        while active_tasks.try_join_next().is_some() {}

        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _addr)) => {
                        let c = ctx.clone();
                        active_tasks.spawn(async move {
                            handle_client_connection(stream, c).await;
                        });
                    }
                    Err(_) => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        }
    }

    signal_task.abort();

    // 1. Intentar drenar todas las tareas activas dentro de shutdown_drain_timeout.
    let deadline = tokio::time::Instant::now() + config.shutdown_drain_timeout;
    while !active_tasks.is_empty() {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline - now;
        if tokio::time::timeout(remaining, active_tasks.join_next())
            .await
            .is_err()
        {
            break;
        }
    }

    // 2. Si aún quedan tareas, esperar obligatoriamente a que terminen operaciones críticas
    //    (con el listener y el lock exclusivo todavía retenidos) antes de abortar pendientes.
    if !active_tasks.is_empty() {
        let _crit_drain = ctx.critical_ops.write().await;
        active_tasks.abort_all();
        while active_tasks.join_next().await.is_some() {}
    }

    drop(listener);
    p2p.shutdown().await;
    // `_socket_guard` elimina el `.sock` y libera el lock exclusivo del SO solo aquí.
    Ok(())
}
