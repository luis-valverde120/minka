use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use ipc_protocol::{
    DEFAULT_IPC_TIMEOUT, DEFAULT_MAX_FRAME_BYTES, EXIT_IPC_OR_DAEMON, EXIT_OK, IpcCommand,
    IpcError, IpcErrorPayload, IpcRequestEnvelope, IpcResponseData, IpcResponseEnvelope,
    IpcResponseResult, IpcSignatureProof, IpcTransportProfile, JsonErrorEnvelope,
    JsonSuccessEnvelope, read_frame_async, resolve_default_socket_path, write_frame_async,
};
use serde::Serialize;
use tokio::net::UnixStream;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOptions {
    pub json: bool,
    pub socket_path: PathBuf,
    pub timeout: Duration,
    pub command: CliCommand,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    Start {
        data_dir: PathBuf,
        listen_addr: String,
        seed_file: Option<PathBuf>,
    },
    Ipc(IpcCommand),
}

impl CliCommand {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Start { .. } => "start",
            Self::Ipc(cmd) => cmd.name(),
        }
    }
}

fn parse_profile(raw: &str) -> Result<IpcTransportProfile, IpcError> {
    match raw {
        "standard" | "standard_p2p" => Ok(IpcTransportProfile::StandardP2p),
        "tor" | "restricted_tor" => Ok(IpcTransportProfile::RestrictedTor),
        other => Err(IpcError::InvalidArguments(format!(
            "invalid transport profile: {other} (expected standard|tor)"
        ))),
    }
}

fn parse_approval(raw: &str) -> Result<IpcSignatureProof, IpcError> {
    let Some((pk, sig)) = raw.split_once(':') else {
        return Err(IpcError::InvalidArguments(
            "approval must be formatted as <public_key_hex>:<signature_hex>".into(),
        ));
    };
    if pk.is_empty() || sig.is_empty() {
        return Err(IpcError::InvalidArguments(
            "approval public key and signature cannot be empty".into(),
        ));
    }
    Ok(IpcSignatureProof {
        signer_public_key: pk.to_string(),
        signature_hex: sig.to_string(),
    })
}

fn require_value(iter: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, IpcError> {
    iter.next()
        .ok_or_else(|| IpcError::InvalidArguments(format!("{flag} requires a value")))
}

fn require_field(val: Option<String>, flag: &str) -> Result<String, IpcError> {
    val.ok_or_else(|| IpcError::InvalidArguments(format!("missing required flag {flag}")))
}

pub fn parse_cli_args(args: Vec<String>) -> Result<(CliOptions, bool), (String, IpcError)> {
    let mut json = false;
    let mut socket_path = resolve_default_socket_path();
    let mut timeout = DEFAULT_IPC_TIMEOUT;
    let mut positional = Vec::new();

    let mut iter = args.into_iter().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" => json = true,
            "--socket" => {
                let val = require_value(&mut iter, "--socket").map_err(|e| ("unknown".into(), e))?;
                socket_path = PathBuf::from(val);
            }
            "--timeout-ms" => {
                let val =
                    require_value(&mut iter, "--timeout-ms").map_err(|e| ("unknown".into(), e))?;
                let ms: u64 = val.parse().map_err(|_| {
                    (
                        "unknown".into(),
                        IpcError::InvalidArguments("--timeout-ms must be a positive integer".into()),
                    )
                })?;
                if ms == 0 {
                    return Err((
                        "unknown".into(),
                        IpcError::InvalidArguments("--timeout-ms must be greater than zero".into()),
                    ));
                }
                timeout = Duration::from_millis(ms);
            }
            other => positional.push(other.to_string()),
        }
    }

    let mut p_iter = positional.into_iter();
    let Some(subcmd) = p_iter.next() else {
        return Err((
            "unknown".into(),
            IpcError::InvalidArguments(
                "missing subcommand (expected: start|stop|status|sync|refs|propose|vote)".into(),
            ),
        ));
    };

    let cmd = match subcmd.as_str() {
        "start" => parse_start(&mut p_iter),
        "stop" => {
            if let Some(extra) = p_iter.next() {
                Err(IpcError::InvalidArguments(format!(
                    "unexpected argument for stop: {extra}"
                )))
            } else {
                Ok(CliCommand::Ipc(IpcCommand::Stop))
            }
        }
        "status" => {
            if let Some(extra) = p_iter.next() {
                Err(IpcError::InvalidArguments(format!(
                    "unexpected argument for status: {extra}"
                )))
            } else {
                Ok(CliCommand::Ipc(IpcCommand::Status))
            }
        }
        "sync" => parse_sync(&mut p_iter),
        "refs" => parse_refs(&mut p_iter),
        "propose" => parse_propose(&mut p_iter),
        "vote" => parse_vote(&mut p_iter),
        other => Err(IpcError::InvalidArguments(format!(
            "unknown subcommand: {other}"
        ))),
    }
    .map_err(|e| (subcmd.clone(), e))?;

    Ok((
        CliOptions {
            json,
            socket_path,
            timeout,
            command: cmd,
        },
        json,
    ))
}

fn parse_start(iter: &mut impl Iterator<Item = String>) -> Result<CliCommand, IpcError> {
    let mut data_dir = std::env::temp_dir().join("p2p-git-node-data");
    let mut listen_addr = "/ip4/127.0.0.1/tcp/0".to_string();
    let mut seed_file: Option<PathBuf> = None;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--data-dir" => data_dir = PathBuf::from(require_value(iter, "--data-dir")?),
            "--listen" => listen_addr = require_value(iter, "--listen")?,
            "--seed-file" => seed_file = Some(PathBuf::from(require_value(iter, "--seed-file")?)),
            other => {
                return Err(IpcError::InvalidArguments(format!(
                    "unknown argument for start: {other}"
                )));
            }
        }
    }

    Ok(CliCommand::Start {
        data_dir,
        listen_addr,
        seed_file,
    })
}

fn parse_sync(iter: &mut impl Iterator<Item = String>) -> Result<CliCommand, IpcError> {
    let mut repo_id = None;
    let mut profile = IpcTransportProfile::StandardP2p;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--repo" => repo_id = Some(require_value(iter, "--repo")?),
            "--profile" => profile = parse_profile(&require_value(iter, "--profile")?)?,
            other => {
                return Err(IpcError::InvalidArguments(format!(
                    "unknown argument for sync: {other}"
                )));
            }
        }
    }

    Ok(CliCommand::Ipc(IpcCommand::Sync {
        repo_id: require_field(repo_id, "--repo")?,
        profile,
    }))
}

fn parse_refs(iter: &mut impl Iterator<Item = String>) -> Result<CliCommand, IpcError> {
    let mut repo_id = None;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--repo" => repo_id = Some(require_value(iter, "--repo")?),
            other => {
                return Err(IpcError::InvalidArguments(format!(
                    "unknown argument for refs: {other}"
                )));
            }
        }
    }

    Ok(CliCommand::Ipc(IpcCommand::Refs {
        repo_id: require_field(repo_id, "--repo")?,
    }))
}

fn parse_propose(iter: &mut impl Iterator<Item = String>) -> Result<CliCommand, IpcError> {
    let mut proposal_id = None;
    let mut repo_id = None;
    let mut target_ref = None;
    let mut base_commit = None;
    let mut proposed_commit = None;
    let mut profile = IpcTransportProfile::StandardP2p;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--id" => proposal_id = Some(require_value(iter, "--id")?),
            "--repo" => repo_id = Some(require_value(iter, "--repo")?),
            "--ref" => target_ref = Some(require_value(iter, "--ref")?),
            "--base" => base_commit = Some(require_value(iter, "--base")?),
            "--commit" => proposed_commit = Some(require_value(iter, "--commit")?),
            "--profile" => profile = parse_profile(&require_value(iter, "--profile")?)?,
            other => {
                return Err(IpcError::InvalidArguments(format!(
                    "unknown argument for propose: {other}"
                )));
            }
        }
    }

    Ok(CliCommand::Ipc(IpcCommand::Propose {
        proposal_id: require_field(proposal_id, "--id")?,
        repo_id: require_field(repo_id, "--repo")?,
        target_ref: require_field(target_ref, "--ref")?,
        base_commit,
        proposed_commit: require_field(proposed_commit, "--commit")?,
        profile,
    }))
}

fn parse_vote(iter: &mut impl Iterator<Item = String>) -> Result<CliCommand, IpcError> {
    let mut repo_id = None;
    let mut proposal_id = None;
    let mut approvals = Vec::new();
    let mut profile = IpcTransportProfile::StandardP2p;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--repo" => repo_id = Some(require_value(iter, "--repo")?),
            "--proposal" => proposal_id = Some(require_value(iter, "--proposal")?),
            "--approval" => approvals.push(parse_approval(&require_value(iter, "--approval")?)?),
            "--profile" => profile = parse_profile(&require_value(iter, "--profile")?)?,
            other => {
                return Err(IpcError::InvalidArguments(format!(
                    "unknown argument for vote: {other}"
                )));
            }
        }
    }

    Ok(CliCommand::Ipc(IpcCommand::Vote {
        repo_id: require_field(repo_id, "--repo")?,
        proposal_id: require_field(proposal_id, "--proposal")?,
        ref_update_approvals: approvals,
        profile,
    }))
}

pub async fn send_ipc_command(
    socket_path: &Path,
    command: IpcCommand,
    timeout: Duration,
) -> Result<IpcResponseData, IpcErrorPayload> {
    let connect_res = tokio::time::timeout(timeout, UnixStream::connect(socket_path))
        .await
        .map_err(|_| IpcError::Timeout.to_payload())?;

    let mut stream = connect_res.map_err(|e| {
        IpcError::DaemonUnavailable(format!(
            "failed to connect to daemon socket {}: {e}",
            socket_path.display()
        ))
        .to_payload()
    })?;

    let env = IpcRequestEnvelope::new(command);
    write_frame_async(&mut stream, &env, DEFAULT_MAX_FRAME_BYTES, timeout)
        .await
        .map_err(|e| e.to_payload())?;

    let resp: IpcResponseEnvelope =
        read_frame_async(&mut stream, DEFAULT_MAX_FRAME_BYTES, timeout)
            .await
            .map_err(|e| e.to_payload())?;

    if resp.ipc_version != ipc_protocol::IPC_VERSION {
        return Err(IpcError::UnsupportedVersion {
            expected: ipc_protocol::IPC_VERSION,
            actual: resp.ipc_version,
        }
        .to_payload());
    }

    match resp.result {
        IpcResponseResult::Ok(data) => Ok(data),
        IpcResponseResult::Err(err) => Err(err),
    }
}

fn find_daemon_binary() -> Result<PathBuf, IpcErrorPayload> {
    if let Ok(explicit) = std::env::var("P2P_GIT_DAEMON_BIN")
        && !explicit.trim().is_empty()
    {
        return Ok(PathBuf::from(explicit));
    }
    if let Ok(current_exe) = std::env::current_exe()
        && let Some(dir) = current_exe.parent()
    {
        let sibling = dir.join("daemon");
        if sibling.exists() {
            return Ok(sibling);
        }
    }
    Ok(PathBuf::from("daemon"))
}

fn wait_child_reap(child: &mut std::process::Child) {
    loop {
        match child.wait() {
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

/// Guarda de propiedad directa del subproceso `daemon` lanzado por `cli start`.
/// Garantiza `kill` + `wait` (`waitpid`, reintentando ante `EINTR`) en todos los caminos
/// (error, timeout o pánico), salvo que el llamador desarme explícitamente la guarda tras
/// confirmar que `Status` responde con el PID exacto del hijo.
struct StartChildGuard {
    child: Option<std::process::Child>,
    reaped: bool,
}

impl StartChildGuard {
    fn new(child: std::process::Child) -> Self {
        Self {
            child: Some(child),
            reaped: false,
        }
    }

    fn id(&self) -> u32 {
        self.child.as_ref().map(|c| c.id()).unwrap_or(0)
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        let Some(ref mut child) = self.child else {
            return Ok(None);
        };
        let status = child.try_wait()?;
        if status.is_some() {
            self.reaped = true;
        }
        Ok(status)
    }

    async fn wait_exit(&mut self, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(_)) = self.try_wait() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    async fn graceful_stop(&mut self, socket_path: &Path, child_pid: u32) {
        if self.reaped {
            return;
        }
        if let Some(ref mut child) = self.child {
            graceful_stop_child(child, socket_path, child_pid).await;
            wait_child_reap(child);
            self.reaped = true;
        }
    }

    fn disarm(&mut self) {
        self.child = None;
        self.reaped = true;
    }
}

impl Drop for StartChildGuard {
    fn drop(&mut self) {
        if !self.reaped
            && let Some(ref mut child) = self.child
        {
            let _ = child.kill();
            wait_child_reap(child);
            self.reaped = true;
        }
    }
}

async fn wait_child_exit(child: &mut std::process::Child, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

/// Solicita cierre ordenado únicamente del hijo lanzado (IPC Stop si coincide PID, luego SIGTERM);
/// reserva `child.kill()` como último recurso explícito tras agotar el plazo de gracia.
pub async fn graceful_stop_child(
    child: &mut std::process::Child,
    socket_path: &Path,
    child_pid: u32,
) {
    if let Ok(IpcResponseData::Status { pid, .. }) =
        send_ipc_command(socket_path, IpcCommand::Status, Duration::from_millis(200)).await
        && pid == child_pid
    {
        let _ = send_ipc_command(socket_path, IpcCommand::Stop, Duration::from_millis(300)).await;
        if wait_child_exit(child, Duration::from_secs(2)).await {
            return;
        }
    }

    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .arg("-TERM")
            .arg(child_pid.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if wait_child_exit(child, Duration::from_secs(2)).await {
            return;
        }
    }

    // Último recurso solo si el hijo propio no respondió al cierre ordenado.
    let _ = child.kill();
    wait_child_reap(child);
}

pub async fn execute_cli(options: CliOptions) -> Result<IpcResponseData, IpcErrorPayload> {
    let no_hook: Option<fn(u32) -> std::future::Ready<()>> = None;
    execute_cli_with_start_hook(options, None, no_hook).await
}

/// Versión con binario y hook de sincronización aislados a pruebas: permite confirmar
/// externamente la preparación real del daemon hijo (lock exclusivo + socket aceptando)
/// **antes** de iniciar el cronómetro de timeout de `start`, sin alterar la semántica
/// normal de producción ni requerir `unsafe` para mutar variables de entorno.
#[doc(hidden)]
pub async fn execute_cli_with_start_hook<F, Fut>(
    options: CliOptions,
    daemon_bin_override: Option<&Path>,
    before_timeout_start: Option<F>,
) -> Result<IpcResponseData, IpcErrorPayload>
where
    F: FnOnce(u32) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    match options.command {
        CliCommand::Ipc(cmd) => {
            send_ipc_command(&options.socket_path, cmd, options.timeout).await
        }
        CliCommand::Start {
            data_dir,
            listen_addr,
            seed_file,
        } => {
            if options.socket_path.exists()
                && send_ipc_command(
                    &options.socket_path,
                    IpcCommand::Status,
                    Duration::from_millis(200),
                )
                .await
                .is_ok()
            {
                return Err(IpcErrorPayload::new(
                    "DAEMON_ALREADY_RUNNING",
                    EXIT_IPC_OR_DAEMON,
                    "another daemon instance is already running",
                ));
            }

            let daemon_bin = match daemon_bin_override {
                Some(path) => path.to_path_buf(),
                None => find_daemon_binary()?,
            };
            let mut proc_cmd = Command::new(&daemon_bin);
            proc_cmd
                .arg("--socket")
                .arg(&options.socket_path)
                .arg("--data-dir")
                .arg(&data_dir)
                .arg("--listen")
                .arg(&listen_addr)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if let Some(seed) = seed_file {
                proc_cmd.arg("--seed-file").arg(seed);
            }

            let child = proc_cmd.spawn().map_err(|e| {
                IpcErrorPayload::new(
                    "DAEMON_SPAWN_ERROR",
                    EXIT_IPC_OR_DAEMON,
                    format!("failed to spawn daemon binary: {e}"),
                )
            })?;
            let mut guard = StartChildGuard::new(child);
            let child_pid = guard.id();

            if let Some(hook) = before_timeout_start {
                hook(child_pid).await;
            }

            let deadline = tokio::time::Instant::now() + options.timeout;
            while tokio::time::Instant::now() < deadline {
                if let Ok(Some(status)) = guard.try_wait() {
                    let code = status.code().unwrap_or(EXIT_IPC_OR_DAEMON as i32);
                    return Err(IpcErrorPayload::new(
                        if code == EXIT_IPC_OR_DAEMON as i32 {
                            "DAEMON_ALREADY_RUNNING"
                        } else {
                            "DAEMON_EXITED_EARLY"
                        },
                        EXIT_IPC_OR_DAEMON,
                        format!("daemon exited early with status {code}"),
                    ));
                }

                if let Ok(data) = send_ipc_command(
                    &options.socket_path,
                    IpcCommand::Status,
                    Duration::from_millis(250),
                )
                .await
                {
                    match data {
                        IpcResponseData::Status { pid, .. } if pid == child_pid => {
                            guard.disarm();
                            return Ok(data);
                        }
                        IpcResponseData::Status { .. } => {
                            // Otro arranque concurrente ganó el lock; esperar/apagar solo el hijo propio.
                            if !guard.wait_exit(Duration::from_secs(1)).await {
                                guard.graceful_stop(&options.socket_path, child_pid).await;
                            }
                            return Err(IpcErrorPayload::new(
                                "DAEMON_ALREADY_RUNNING",
                                EXIT_IPC_OR_DAEMON,
                                "another daemon instance won the startup race",
                            ));
                        }
                        _ => {}
                    }
                }

                tokio::time::sleep(Duration::from_millis(25)).await;
            }

            guard.graceful_stop(&options.socket_path, child_pid).await;
            Err(IpcErrorPayload::new(
                "DAEMON_START_TIMEOUT",
                EXIT_IPC_OR_DAEMON,
                "timed out waiting for daemon socket readiness",
            ))
        }
    }
}

pub fn format_success<T: Serialize>(command: &str, data: &T, json: bool) -> Result<String, String> {
    if json {
        serde_json::to_string(&JsonSuccessEnvelope::new(command, data))
            .map_err(|e| format!("failed to serialize json output: {e}"))
    } else {
        serde_json::to_string_pretty(data).map_err(|e| format!("failed to format output: {e}"))
    }
}

pub fn format_error(command: &str, err: &IpcErrorPayload, json: bool) -> String {
    if json {
        serde_json::to_string(&JsonErrorEnvelope::new(command, err)).unwrap_or_else(|_| {
            format!(
                "{{\"ok\":false,\"command\":\"{command}\",\"ipc_version\":1,\"error\":{{\"code\":\"SERIALIZE_ERROR\",\"exit_code\":{},\"message\":\"failed to serialize error\"}}}}",
                err.exit_code
            )
        })
    } else {
        format!("error [{}]: {}", err.code, err.message)
    }
}

pub fn exit_code_for_result(res: &Result<IpcResponseData, IpcErrorPayload>) -> u8 {
    match res {
        Ok(_) => EXIT_OK,
        Err(err) => err.exit_code,
    }
}
