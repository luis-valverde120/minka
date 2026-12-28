use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use adapter_signer::Ed25519KeySigner;
use adapter_store::FsStore;
use domain::identity::{CouncilMember, Role};
use domain::policy::{PolicyPayload, QuorumRule, SignedPolicyDocument};
use domain::repo_identity::RepoIdentityDoc;
use ports::{KeySigner, RepoStore};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let mut nonce = [0u8; 6];
        let _ = getrandom::getrandom(&mut nonce);
        Self(std::env::temp_dir().join(format!("p2p-git-cli-e2e-{label}-{}", hex::encode(nonce))))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn find_daemon_bin() -> PathBuf {
    let cli_bin = PathBuf::from(env!("CARGO_BIN_EXE_cli"));
    let dir = cli_bin.parent().expect("cli parent dir");
    let daemon_bin = dir.join("daemon");
    assert!(
        daemon_bin.exists(),
        "daemon binary not found at {daemon_bin:?}; build workspace bins first"
    );
    daemon_bin
}

fn run_cli(daemon_bin: &Path, args: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_cli"))
        .env("P2P_GIT_DAEMON_BIN", daemon_bin)
        .args(args)
        .output()
        .expect("run cli");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    (code, stdout, stderr)
}

fn parse_single_json(stdout: &str) -> serde_json::Value {
    let trimmed = stdout.trim();
    assert_eq!(
        trimmed.lines().count(),
        1,
        "expected single JSON object on stdout, got: {stdout:?}"
    );
    serde_json::from_str(trimmed).expect("valid JSON on stdout")
}

#[tokio::test]
async fn cli_daemon_ipc_full_lifecycle_json_schema_and_exit_codes() {
    let daemon_bin = find_daemon_bin();
    let dir = TempDirGuard::new("full");
    let socket_path = dir.path().join("run").join("node.sock");
    let data_dir = dir.path().join("data");
    let seed_path = dir.path().join("owner.seed");

    let sock_str = socket_path.to_str().expect("utf8 sock");
    let data_str = data_dir.to_str().expect("utf8 data");
    let seed_str = seed_path.to_str().expect("utf8 seed");

    // Seed single-owner repo on disk before starting daemon
    fs::create_dir_all(dir.path()).expect("create temp dir");
    let seed_hex = "42".repeat(32);
    fs::write(&seed_path, &seed_hex).expect("write seed");
    let signer = Ed25519KeySigner::from_seed_hex(&seed_hex).expect("signer");
    let pk = signer.public_key().await.expect("pk");
    let council = vec![CouncilMember {
        public_key: pk,
        role: Role::Owner,
    }];
    let mut protected_branches = BTreeMap::new();
    protected_branches.insert(
        "refs/heads/main".into(),
        QuorumRule {
            min_approvals: 1,
            allowed_roles: vec![Role::Owner],
        },
    );
    let policy_change_rule = QuorumRule {
        min_approvals: 1,
        allowed_roles: vec![Role::Owner],
    };
    let provisional = PolicyPayload {
        version: 1,
        repo_id: "00".repeat(32),
        prev_policy_hash: None,
        council: council.clone(),
        protected_branches: protected_branches.clone(),
        policy_change_rule: policy_change_rule.clone(),
    };
    let identity_doc = RepoIdentityDoc {
        schema_version: 1,
        created_at_unix: 1_700_000_000,
        nonce_hex: "aa".repeat(16),
        initial_council: council.clone(),
        genesis_policy_hash: provisional.genesis_config_hash().expect("hash"),
        alias_hint: Some("cli-e2e".into()),
    };
    let repo_id = identity_doc.compute_repo_id().expect("repo_id");
    let v1_payload = PolicyPayload {
        version: 1,
        repo_id: repo_id.clone(),
        prev_policy_hash: None,
        council,
        protected_branches,
        policy_change_rule,
    };
    let v1_sig = signer
        .sign_canonical(&v1_payload.canonical_bytes().expect("v1 bytes"))
        .await
        .expect("v1 sig");
    let v1 = SignedPolicyDocument {
        payload: v1_payload,
        signatures: vec![v1_sig],
    };
    let store = FsStore::open(&data_dir).expect("open store");
    store
        .init_repo_atomic(&repo_id, &identity_doc, &v1)
        .await
        .expect("init repo");

    // 1. Invalid args -> exit 2 + valid JSON error
    let (code, stdout, _) = run_cli(&daemon_bin, &["--json", "--socket", sock_str, "bogus"]);
    assert_eq!(code, 2);
    let j = parse_single_json(&stdout);
    assert_eq!(j["ok"], false);
    assert_eq!(j["ipc_version"], 1);
    assert_eq!(j["error"]["exit_code"], 2);
    assert_eq!(j["error"]["code"], "INVALID_ARGUMENTS");

    // 2. Command with daemon stopped -> exit 3 + valid JSON error
    let (code, stdout, _) = run_cli(&daemon_bin, &["--json", "--socket", sock_str, "status"]);
    assert_eq!(code, 3);
    let j = parse_single_json(&stdout);
    assert_eq!(j["ok"], false);
    assert_eq!(j["command"], "status");
    assert_eq!(j["error"]["exit_code"], 3);
    assert_eq!(j["error"]["code"], "DAEMON_UNAVAILABLE");

    // 3. Start daemon -> exit 0
    let (code, stdout, _) = run_cli(
        &daemon_bin,
        &[
            "--json",
            "--socket",
            sock_str,
            "start",
            "--data-dir",
            data_str,
            "--seed-file",
            seed_str,
        ],
    );
    assert_eq!(code, 0, "start stdout={stdout}");
    let j = parse_single_json(&stdout);
    assert_eq!(j["ok"], true);
    assert_eq!(j["command"], "start");
    assert_eq!(j["ipc_version"], 1);
    assert_eq!(j["data"]["running"], true);
    assert!(!stdout.contains(&seed_hex), "seed must never appear in stdout");

    // 4. Duplicate start -> exit 3
    let (code, stdout, _) = run_cli(
        &daemon_bin,
        &[
            "--json",
            "--socket",
            sock_str,
            "start",
            "--data-dir",
            data_str,
            "--seed-file",
            seed_str,
        ],
    );
    assert_eq!(code, 3, "duplicate start stdout={stdout}");
    let j = parse_single_json(&stdout);
    assert_eq!(j["ok"], false);
    assert_eq!(j["error"]["exit_code"], 3);
    assert_eq!(j["error"]["code"], "DAEMON_ALREADY_RUNNING");

    // 5. Status -> exit 0
    let (code, stdout, _) = run_cli(&daemon_bin, &["--json", "--socket", sock_str, "status"]);
    assert_eq!(code, 0);
    let j = parse_single_json(&stdout);
    assert_eq!(j["ok"], true);
    assert_eq!(j["data"]["kind"], "status");

    // 6. Refs initially empty -> exit 0
    let (code, stdout, _) = run_cli(
        &daemon_bin,
        &["--json", "--socket", sock_str, "refs", "--repo", &repo_id],
    );
    assert_eq!(code, 0);
    let j = parse_single_json(&stdout);
    assert_eq!(j["ok"], true);
    assert_eq!(j["data"]["refs"].as_array().map(|a| a.len()), Some(0));

    // 7. Propose -> exit 0
    let commit = "11".repeat(20);
    let (code, stdout, _) = run_cli(
        &daemon_bin,
        &[
            "--json",
            "--socket",
            sock_str,
            "propose",
            "--id",
            "prop-cli-1",
            "--repo",
            &repo_id,
            "--ref",
            "refs/heads/main",
            "--commit",
            &commit,
        ],
    );
    assert_eq!(code, 0, "propose stdout={stdout}");
    let j = parse_single_json(&stdout);
    assert_eq!(j["ok"], true);
    assert_eq!(j["data"]["proposal_id"], "prop-cli-1");

    // 8. Vote reaches 1/1 quorum and advances ref -> exit 0
    let (code, stdout, _) = run_cli(
        &daemon_bin,
        &[
            "--json",
            "--socket",
            sock_str,
            "vote",
            "--repo",
            &repo_id,
            "--proposal",
            "prop-cli-1",
        ],
    );
    assert_eq!(code, 0, "vote stdout={stdout}");
    let j = parse_single_json(&stdout);
    assert_eq!(j["ok"], true);
    assert_eq!(j["data"]["quorum_reached"], true);
    assert_eq!(j["data"]["applied_commit"], commit);

    // 9. Duplicate vote -> exit 1 (domain rejection)
    let (code, stdout, _) = run_cli(
        &daemon_bin,
        &[
            "--json",
            "--socket",
            sock_str,
            "vote",
            "--repo",
            &repo_id,
            "--proposal",
            "prop-cli-1",
        ],
    );
    assert_eq!(code, 1, "dup vote stdout={stdout}");
    let j = parse_single_json(&stdout);
    assert_eq!(j["ok"], false);
    assert_eq!(j["error"]["exit_code"], 1);

    // 10. Refs reflects applied commit -> exit 0
    let (code, stdout, _) = run_cli(
        &daemon_bin,
        &["--json", "--socket", sock_str, "refs", "--repo", &repo_id],
    );
    assert_eq!(code, 0);
    let j = parse_single_json(&stdout);
    assert_eq!(j["data"]["refs"][0]["ref_name"], "refs/heads/main");
    assert_eq!(j["data"]["refs"][0]["commit"], commit);

    // 11. Sync with no providers in DHT -> exit 4 (network error)
    let (code, stdout, _) = run_cli(
        &daemon_bin,
        &["--json", "--socket", sock_str, "sync", "--repo", &repo_id],
    );
    assert_eq!(code, 4, "sync stdout={stdout}");
    let j = parse_single_json(&stdout);
    assert_eq!(j["ok"], false);
    assert_eq!(j["error"]["exit_code"], 4);

    // 12. Stop -> exit 0 and removes socket file
    let (code, stdout, _) = run_cli(&daemon_bin, &["--json", "--socket", sock_str, "stop"]);
    assert_eq!(code, 0, "stop stdout={stdout}");
    let j = parse_single_json(&stdout);
    assert_eq!(j["ok"], true);
    assert_eq!(j["data"]["stopping"], true);

    // Wait briefly for socket cleanup
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline && socket_path.exists() {
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    assert!(!socket_path.exists(), "socket must be removed after stop");
}

#[tokio::test]
async fn cli_propose_rejected_returns_exit_1_preserves_store_and_valid_json() {
    let daemon_bin = find_daemon_bin();
    let dir = TempDirGuard::new("propose-reject");
    let socket_path = dir.path().join("run").join("node.sock");
    let data_dir = dir.path().join("data");
    let seed_path = dir.path().join("owner.seed");

    fs::create_dir_all(dir.path()).expect("create temp dir");
    let sock_str = socket_path.to_str().expect("utf8 sock");
    let data_str = data_dir.to_str().expect("utf8 data");
    let seed_str = seed_path.to_str().expect("utf8 seed");

    let seed_hex = "77".repeat(32);
    fs::write(&seed_path, &seed_hex).expect("write seed");
    let signer = Ed25519KeySigner::from_seed_hex(&seed_hex).expect("signer");
    let pk = signer.public_key().await.expect("pk");
    let council = vec![CouncilMember {
        public_key: pk,
        role: Role::Owner,
    }];
    let mut protected_branches = BTreeMap::new();
    protected_branches.insert(
        "refs/heads/main".into(),
        QuorumRule {
            min_approvals: 1,
            allowed_roles: vec![Role::Owner],
        },
    );
    let policy_change_rule = QuorumRule {
        min_approvals: 1,
        allowed_roles: vec![Role::Owner],
    };
    let provisional = PolicyPayload {
        version: 1,
        repo_id: "00".repeat(32),
        prev_policy_hash: None,
        council: council.clone(),
        protected_branches: protected_branches.clone(),
        policy_change_rule: policy_change_rule.clone(),
    };
    let identity_doc = RepoIdentityDoc {
        schema_version: 1,
        created_at_unix: 1_700_000_000,
        nonce_hex: "cc".repeat(16),
        initial_council: council.clone(),
        genesis_policy_hash: provisional.genesis_config_hash().expect("hash"),
        alias_hint: Some("propose-reject".into()),
    };
    let repo_id = identity_doc.compute_repo_id().expect("repo_id");
    let v1_payload = PolicyPayload {
        version: 1,
        repo_id: repo_id.clone(),
        prev_policy_hash: None,
        council,
        protected_branches,
        policy_change_rule,
    };
    let v1_sig = signer
        .sign_canonical(&v1_payload.canonical_bytes().expect("v1 bytes"))
        .await
        .expect("v1 sig");
    let v1 = SignedPolicyDocument {
        payload: v1_payload,
        signatures: vec![v1_sig],
    };
    let store = FsStore::open(&data_dir).expect("open store");
    store
        .init_repo_atomic(&repo_id, &identity_doc, &v1)
        .await
        .expect("init repo");

    let (code, stdout, _) = run_cli(
        &daemon_bin,
        &[
            "--json",
            "--socket",
            sock_str,
            "start",
            "--data-dir",
            data_str,
            "--seed-file",
            seed_str,
        ],
    );
    assert_eq!(code, 0, "start stdout={stdout}");

    // 1. Rejected propose due to mismatched base_commit
    let stale_base = "aa".repeat(20);
    let new_commit = "bb".repeat(20);
    let (code, stdout, _) = run_cli(
        &daemon_bin,
        &[
            "--json",
            "--socket",
            sock_str,
            "propose",
            "--id",
            "prop-stale-base",
            "--repo",
            &repo_id,
            "--ref",
            "refs/heads/main",
            "--base",
            &stale_base,
            "--commit",
            &new_commit,
        ],
    );
    assert_eq!(code, 1, "stale base stdout={stdout}");
    let j = parse_single_json(&stdout);
    assert_eq!(j["ok"], false);
    assert_eq!(j["command"], "propose");
    assert_eq!(j["ipc_version"], 1);
    assert_eq!(j["error"]["exit_code"], 1);

    // 2. Rejected propose due to unprotected/unauthorized ref
    let (code, stdout, _) = run_cli(
        &daemon_bin,
        &[
            "--json",
            "--socket",
            sock_str,
            "propose",
            "--id",
            "prop-bad-ref",
            "--repo",
            &repo_id,
            "--ref",
            "refs/heads/unprotected",
            "--commit",
            &new_commit,
        ],
    );
    assert_eq!(code, 1, "bad ref stdout={stdout}");
    let j = parse_single_json(&stdout);
    assert_eq!(j["ok"], false);
    assert_eq!(j["command"], "propose");
    assert_eq!(j["ipc_version"], 1);
    assert_eq!(j["error"]["exit_code"], 1);

    // Local store state must remain untouched
    assert!(
        store.list_proposals(&repo_id).await.expect("list").is_empty(),
        "rejected proposals must not be persisted"
    );
    assert_eq!(
        store
            .get_ref_tip(&repo_id, "refs/heads/main")
            .await
            .expect("tip"),
        None
    );

    let (code, _, _) = run_cli(&daemon_bin, &["--json", "--socket", sock_str, "stop"]);
    assert_eq!(code, 0);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline && socket_path.exists() {
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    assert!(!socket_path.exists(), "socket must be removed after stop");
}

#[cfg(unix)]
fn wait_until_lock_contended(lock_path: &Path, timeout: std::time::Duration) {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if let Ok(file) = fs::OpenOptions::new().read(true).write(true).open(lock_path)
            && matches!(file.try_lock(), Err(std::fs::TryLockError::WouldBlock))
        {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("lock did not become contended within {timeout:?}: {lock_path:?}");
}

#[cfg(unix)]
fn wait_until_socket_accepts(socket_path: &Path, timeout: std::time::Duration) {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if std::os::unix::net::UnixStream::connect(socket_path).is_ok() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("unix socket did not accept connections within {timeout:?}: {socket_path:?}");
}

#[cfg(unix)]
fn lock_is_free(lock_path: &Path) -> bool {
    let Ok(file) = fs::OpenOptions::new().read(true).write(true).open(lock_path) else {
        return true;
    };
    file.try_lock().is_ok()
}

/// Entrypoint real en Rust invocado como subproceso stub para probar el timeout de `cli start`.
/// Retiene un bloqueo exclusivo real del SO y un `UnixListener` real sin responder a `Status`.
#[cfg(unix)]
#[ignore]
#[tokio::test]
async fn fake_daemon_entrypoint() {
    use std::fs::DirBuilder;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    let socket_path = match std::env::var("FAKE_DAEMON_SOCKET") {
        Ok(p) => PathBuf::from(p),
        Err(_) => return,
    };
    let mode = std::env::var("FAKE_DAEMON_MODE").unwrap_or_else(|_| "graceful".into());
    let marker = std::env::var("FAKE_DAEMON_MARKER").ok().map(PathBuf::from);

    let sock_dir = socket_path.parent().unwrap_or_else(|| Path::new("."));
    let _ = DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(sock_dir);
    let _ = fs::set_permissions(sock_dir, fs::Permissions::from_mode(0o700));

    let lock_path = sock_dir.join("node.lock");
    let lock_file = match fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
    {
        Ok(f) => f,
        Err(_) => return,
    };
    if lock_file.try_lock().is_err() {
        std::process::exit(3);
    }

    let _ = fs::remove_file(&socket_path);
    let listener = match tokio::net::UnixListener::bind(&socket_path) {
        Ok(l) => l,
        Err(_) => return,
    };
    let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600));

    let mut sigterm =
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => return,
        };

    loop {
        tokio::select! {
            _ = sigterm.recv() => {
                if mode == "graceful" {
                    drop(listener);
                    let _ = fs::remove_file(&socket_path);
                    if let Some(ref m) = marker {
                        let _ = fs::write(m, b"TERM_RECEIVED");
                    }
                    drop(lock_file);
                    return;
                }
                // En modo stubborn ignoramos SIGTERM y retenemos lock + socket.
            }
            accepted = listener.accept() => {
                // Aceptamos la conexión pero nunca respondemos a `Status`, forzando timeout en CLI.
                if let Ok((stream, _)) = accepted {
                    tokio::spawn(async move {
                        let _hold = stream;
                        std::future::pending::<()>().await;
                    });
                }
            }
        }
    }
}

/// Prueba real de `cli start` con orden temporal estricto:
/// preparación real (lock exclusivo + `UnixStream::connect`) -> confirmación explícita ->
/// inicio del cronómetro de timeout -> cierre por `SIGTERM` o escalado a `SIGKILL` + `wait`.
#[cfg(unix)]
#[tokio::test]
async fn cli_start_timeout_ordered_prep_sigterm_and_sigkill_escalation() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let real_daemon_bin = find_daemon_bin();
    let test_exe = std::env::current_exe().expect("current test exe");
    let dir = TempDirGuard::new("start-timeout-ordered");
    fs::create_dir_all(dir.path()).expect("create temp dir");
    let sock_dir = dir.path().join("run");
    let socket_path = sock_dir.join("node.sock");
    let lock_path = sock_dir.join("node.lock");
    let data_dir = dir.path().join("data");
    let sock_str = socket_path.to_str().expect("utf8 sock").to_string();
    let data_str = data_dir.to_str().expect("utf8 data").to_string();

    // Wrapper con `exec` para que el PID hijo directo de `StartChildGuard` sea el stub Rust.
    let wrapper_script = dir.path().join("fake_daemon_wrapper.sh");
    let marker = dir.path().join("term_marker");
    fs::write(
        &wrapper_script,
        format!(
            "#!/bin/sh\n\
             export FAKE_DAEMON_SOCKET=\"{}\"\n\
             export FAKE_DAEMON_MARKER=\"{}\"\n\
             exec \"{}\" --ignored --exact fake_daemon_entrypoint --nocapture\n",
            socket_path.display(),
            marker.display(),
            test_exe.display()
        ),
    )
    .expect("write wrapper");
    fs::set_permissions(&wrapper_script, fs::Permissions::from_mode(0o700))
        .expect("chmod wrapper");

    // 1. Timeout con cierre ordenado por SIGTERM.
    let wrapper_graceful = dir.path().join("fake_daemon_graceful.sh");
    fs::write(
        &wrapper_graceful,
        format!(
            "#!/bin/sh\n\
             export FAKE_DAEMON_MODE=graceful\n\
             exec \"{}\"\n",
            wrapper_script.display()
        ),
    )
    .expect("write graceful wrapper");
    fs::set_permissions(&wrapper_graceful, fs::Permissions::from_mode(0o700))
        .expect("chmod graceful wrapper");

    let prepared_at_1 = Arc::new(Mutex::new(None::<Instant>));
    let prepared_at_1_cb = prepared_at_1.clone();
    let lock_1 = lock_path.clone();
    let sock_1 = socket_path.clone();

    let (opts_1, _) = cli::parse_cli_args(vec![
        "cli".into(),
        "--json".into(),
        "--socket".into(),
        sock_str.clone(),
        "--timeout-ms".into(),
        "150".into(),
        "start".into(),
        "--data-dir".into(),
        data_str.clone(),
    ])
    .expect("parse cli args");

    let res_1 = cli::execute_cli_with_start_hook(
        opts_1,
        Some(&wrapper_graceful),
        Some(move |_child_pid| {
            let lock = lock_1.clone();
            let sock = sock_1.clone();
            let stamp = prepared_at_1_cb.clone();
            async move {
                wait_until_lock_contended(&lock, Duration::from_secs(5));
                wait_until_socket_accepts(&sock, Duration::from_secs(5));
                if let Ok(mut slot) = stamp.lock() {
                    *slot = Some(Instant::now());
                }
            }
        }),
    )
    .await;
    let elapsed_1 = prepared_at_1
        .lock()
        .expect("lock")
        .expect("prep confirmed before timeout started")
        .elapsed();
    assert!(
        elapsed_1 >= Duration::from_millis(150),
        "timeout must start only after prep confirmation, elapsed={elapsed_1:?}"
    );
    let err_1 = res_1.expect_err("expected DAEMON_START_TIMEOUT for graceful stub");
    assert_eq!(err_1.exit_code, 3);
    assert_eq!(err_1.code, "DAEMON_START_TIMEOUT");
    let json_1 = parse_single_json(&cli::format_error("start", &err_1, true));
    assert_eq!(json_1["ok"], false);
    assert_eq!(json_1["error"]["exit_code"], 3);
    assert_eq!(
        fs::read_to_string(&marker).expect("read term marker"),
        "TERM_RECEIVED"
    );
    assert!(!socket_path.exists(), "graceful stub must remove socket");
    assert!(lock_is_free(&lock_path), "lock must be free after SIGTERM");

    // 2. Timeout con escalado a SIGKILL + waitpid real.
    let wrapper_stubborn = dir.path().join("fake_daemon_stubborn.sh");
    fs::write(
        &wrapper_stubborn,
        format!(
            "#!/bin/sh\n\
             export FAKE_DAEMON_MODE=stubborn\n\
             exec \"{}\"\n",
            wrapper_script.display()
        ),
    )
    .expect("write stubborn wrapper");
    fs::set_permissions(&wrapper_stubborn, fs::Permissions::from_mode(0o700))
        .expect("chmod stubborn wrapper");

    let prepared_at_2 = Arc::new(Mutex::new(None::<Instant>));
    let prepared_at_2_cb = prepared_at_2.clone();
    let lock_2 = lock_path.clone();
    let sock_2 = socket_path.clone();

    let (opts_2, _) = cli::parse_cli_args(vec![
        "cli".into(),
        "--json".into(),
        "--socket".into(),
        sock_str.clone(),
        "--timeout-ms".into(),
        "150".into(),
        "start".into(),
        "--data-dir".into(),
        data_str.clone(),
    ])
    .expect("parse cli args 2");

    let res_2 = cli::execute_cli_with_start_hook(
        opts_2,
        Some(&wrapper_stubborn),
        Some(move |_child_pid| {
            let lock = lock_2.clone();
            let sock = sock_2.clone();
            let stamp = prepared_at_2_cb.clone();
            async move {
                wait_until_lock_contended(&lock, Duration::from_secs(5));
                wait_until_socket_accepts(&sock, Duration::from_secs(5));
                if let Ok(mut slot) = stamp.lock() {
                    *slot = Some(Instant::now());
                }
            }
        }),
    )
    .await;
    let elapsed_2 = prepared_at_2
        .lock()
        .expect("lock")
        .expect("prep confirmed before timeout started")
        .elapsed();
    assert!(
        elapsed_2 >= Duration::from_millis(150),
        "timeout must start only after prep confirmation, elapsed={elapsed_2:?}"
    );
    let err_2 = res_2.expect_err("expected DAEMON_START_TIMEOUT for stubborn stub");
    assert_eq!(err_2.exit_code, 3);
    assert_eq!(err_2.code, "DAEMON_START_TIMEOUT");
    assert!(
        lock_is_free(&lock_path),
        "lock must be released after last-resort SIGKILL + wait"
    );

    // 3. El daemon real recupera el socket obsoleto, arranca y limpia al detenerse.
    let (code, stdout, _) = run_cli(
        &real_daemon_bin,
        &[
            "--json",
            "--socket",
            &sock_str,
            "start",
            "--data-dir",
            &data_str,
        ],
    );
    assert_eq!(code, 0, "real start after timeout stdout={stdout}");
    let (code, _, _) = run_cli(&real_daemon_bin, &["--json", "--socket", &sock_str, "stop"]);
    assert_eq!(code, 0);

    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < deadline && socket_path.exists() {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(!socket_path.exists(), "socket must be removed after stop");
}

/// Comprueba que ante un pánico tras la preparación real del daemon, `StartChildGuard::drop`
/// ejecuta `kill` + `wait` sin doble pánico, libera el lock y permite arrancar el daemon real.
#[cfg(unix)]
#[tokio::test]
async fn cli_start_panic_during_prep_still_kills_and_reaps_daemon() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    let real_daemon_bin = find_daemon_bin();
    let test_exe = std::env::current_exe().expect("current test exe");
    let dir = TempDirGuard::new("start-panic-reap");
    fs::create_dir_all(dir.path()).expect("create temp dir");
    let sock_dir = dir.path().join("run");
    let socket_path = sock_dir.join("node.sock");
    let lock_path = sock_dir.join("node.lock");
    let data_dir = dir.path().join("data");
    let sock_str = socket_path.to_str().expect("utf8 sock").to_string();
    let data_str = data_dir.to_str().expect("utf8 data").to_string();

    let wrapper = dir.path().join("fake_panic_daemon.sh");
    fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\n\
             export FAKE_DAEMON_MODE=stubborn\n\
             export FAKE_DAEMON_SOCKET=\"{}\"\n\
             exec \"{}\" --ignored --exact fake_daemon_entrypoint --nocapture\n",
            socket_path.display(),
            test_exe.display()
        ),
    )
    .expect("write wrapper");
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700)).expect("chmod wrapper");

    let (opts, _) = cli::parse_cli_args(vec![
        "cli".into(),
        "--json".into(),
        "--socket".into(),
        sock_str.clone(),
        "--timeout-ms".into(),
        "500".into(),
        "start".into(),
        "--data-dir".into(),
        data_str.clone(),
    ])
    .expect("parse args");

    let lock_for_hook = lock_path.clone();
    let sock_for_hook = socket_path.clone();
    let join_res = tokio::spawn(async move {
        let _ = cli::execute_cli_with_start_hook(
            opts,
            Some(&wrapper),
            Some(move |_child_pid| {
                let lock = lock_for_hook.clone();
                let sock = sock_for_hook.clone();
                async move {
                    wait_until_lock_contended(&lock, Duration::from_secs(5));
                    wait_until_socket_accepts(&sock, Duration::from_secs(5));
                    panic!("simulated panic after daemon prepared");
                }
            }),
        )
        .await;
    })
    .await;

    let join_err = join_res.expect_err("expected panic from hook");
    assert!(join_err.is_panic(), "expected panic join error");
    assert!(
        lock_is_free(&lock_path),
        "StartChildGuard::drop must kill+wait daemon and release lock on panic"
    );

    // El daemon real puede recuperar el socket obsoleto y limpiar al detenerse.
    let (code, stdout, _) = run_cli(
        &real_daemon_bin,
        &[
            "--json",
            "--socket",
            &sock_str,
            "start",
            "--data-dir",
            &data_str,
        ],
    );
    assert_eq!(code, 0, "real start after panic stdout={stdout}");
    let (code, _, _) = run_cli(&real_daemon_bin, &["--json", "--socket", &sock_str, "stop"]);
    assert_eq!(code, 0);

    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < deadline && socket_path.exists() {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(!socket_path.exists(), "socket must be removed after stop");
}

#[test]
fn concurrent_cli_start_only_one_wins_and_matches_pid() {
    let daemon_bin = find_daemon_bin();
    let dir = TempDirGuard::new("concurrent-start");
    fs::create_dir_all(dir.path()).expect("create temp dir");
    let socket_path = dir.path().join("run").join("node.sock");
    let data_dir = dir.path().join("data");

    let sock_str = socket_path.to_str().expect("utf8 sock").to_string();
    let data_str = data_dir.to_str().expect("utf8 data").to_string();

    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let bin = daemon_bin.clone();
        let sock = sock_str.clone();
        let data = data_str.clone();
        let b = barrier.clone();
        handles.push(std::thread::spawn(move || {
            b.wait();
            run_cli(
                &bin,
                &["--json", "--socket", &sock, "start", "--data-dir", &data],
            )
        }));
    }

    let results: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("thread join"))
        .collect();
    let ok_results: Vec<_> = results.iter().filter(|(code, _, _)| *code == 0).collect();
    let err_results: Vec<_> = results.iter().filter(|(code, _, _)| *code == 3).collect();
    assert_eq!(ok_results.len(), 1, "expected 1 winner: {results:?}");
    assert_eq!(err_results.len(), 1, "expected 1 loser (exit 3): {results:?}");

    let winner_json = parse_single_json(&ok_results[0].1);
    let winner_pid = winner_json["data"]["pid"].as_u64().expect("winner pid");
    let loser_json = parse_single_json(&err_results[0].1);
    assert_eq!(loser_json["error"]["code"], "DAEMON_ALREADY_RUNNING");

    let (code, stdout, _) = run_cli(&daemon_bin, &["--json", "--socket", &sock_str, "status"]);
    assert_eq!(code, 0);
    let status_json = parse_single_json(&stdout);
    assert_eq!(status_json["data"]["pid"].as_u64(), Some(winner_pid));

    let (code, _, _) = run_cli(&daemon_bin, &["--json", "--socket", &sock_str, "stop"]);
    assert_eq!(code, 0);

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < deadline && socket_path.exists() {
        std::thread::sleep(std::time::Duration::from_millis(15));
    }
    assert!(!socket_path.exists(), "socket must be removed after stop");
}
