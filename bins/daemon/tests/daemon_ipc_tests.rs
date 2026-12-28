use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use daemon::{DaemonConfig, run_daemon};
use ipc_protocol::{
    DEFAULT_MAX_FRAME_BYTES, EXIT_IPC_OR_DAEMON, IPC_VERSION, IpcCommand, IpcRequestEnvelope,
    IpcResponseEnvelope, IpcResponseResult, read_frame_async, write_frame_async,
};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let mut nonce = [0u8; 6];
        let _ = getrandom::getrandom(&mut nonce);
        let path = std::env::temp_dir().join(format!("p2p-git-daemon-test-{label}-{}", hex::encode(nonce)));
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn wait_for_socket(socket_path: &std::path::Path, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if UnixStream::connect(socket_path).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    panic!("daemon socket did not become ready: {socket_path:?}");
}

async fn send_raw(socket_path: &std::path::Path, cmd: IpcCommand) -> IpcResponseEnvelope {
    let mut stream = UnixStream::connect(socket_path).await.expect("connect");
    let req = IpcRequestEnvelope::new(cmd);
    write_frame_async(&mut stream, &req, DEFAULT_MAX_FRAME_BYTES, Duration::from_secs(2))
        .await
        .expect("write");
    read_frame_async(&mut stream, DEFAULT_MAX_FRAME_BYTES, Duration::from_secs(2))
        .await
        .expect("read")
}

#[tokio::test]
async fn socket_permissions_lock_collision_stale_recovery_and_oversized_frame() {
    let dir = TempDirGuard::new("lifecycle");
    let sock_dir = dir.path().join("run");
    let socket_path = sock_dir.join("node.sock");
    let data_dir = dir.path().join("data");

    // 1. Pre-create a stale socket file inside a valid 0700 dir with no process holding the lock
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&sock_dir)
        .expect("create sock_dir");
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).expect("set 0700");
    fs::write(&socket_path, b"stale").expect("write stale sock");
    assert!(socket_path.exists());

    let cfg = DaemonConfig::with_paths(socket_path.clone(), data_dir.clone());
    let task = tokio::spawn(run_daemon(cfg.clone()));
    wait_for_socket(&socket_path, Duration::from_secs(3)).await;

    // 2. Verify directory 0700 and socket 0600 permissions
    let dir_mode = fs::metadata(&sock_dir).expect("dir meta").permissions().mode() & 0o777;
    let sock_mode = fs::metadata(&socket_path).expect("sock meta").permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "expected 0700 dir mode, got {dir_mode:o}");
    assert_eq!(sock_mode, 0o600, "expected 0600 sock mode, got {sock_mode:o}");

    // 3. Second daemon start collides on lock -> exit 3, live socket preserved
    let second_res = run_daemon(cfg).await;
    match second_res {
        Err(err) => {
            assert_eq!(err.code, "DAEMON_ALREADY_RUNNING");
            assert_eq!(err.exit_code, EXIT_IPC_OR_DAEMON);
        }
        Ok(()) => panic!("second daemon must fail when lock is held"),
    }
    assert!(socket_path.exists());

    // 4. Oversized IPC frame rejected by server, daemon remains healthy
    let mut raw_stream = UnixStream::connect(&socket_path).await.expect("connect raw");
    let oversized_len = (DEFAULT_MAX_FRAME_BYTES as u32 + 10).to_be_bytes();
    raw_stream.write_all(&oversized_len).await.expect("write huge len");
    raw_stream.flush().await.expect("flush");
    let resp: IpcResponseEnvelope =
        read_frame_async(&mut raw_stream, DEFAULT_MAX_FRAME_BYTES, Duration::from_secs(2))
            .await
            .expect("read reject");
    assert_eq!(resp.ipc_version, IPC_VERSION);
    match resp.result {
        IpcResponseResult::Err(err) => {
            assert_eq!(err.code, "IPC_FRAME_TOO_LARGE");
            assert_eq!(err.exit_code, EXIT_IPC_OR_DAEMON);
        }
        IpcResponseResult::Ok(_) => panic!("oversized frame must be rejected"),
    }

    // Status still works after rejected oversized frame
    let status_resp = send_raw(&socket_path, IpcCommand::Status).await;
    assert!(matches!(status_resp.result, IpcResponseResult::Ok(_)));

    // 5. Stop command shuts down gracefully and removes socket file
    let stop_resp = send_raw(&socket_path, IpcCommand::Stop).await;
    assert!(matches!(stop_resp.result, IpcResponseResult::Ok(_)));

    let join_res = tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("daemon shutdown timeout")
        .expect("daemon join");
    assert!(join_res.is_ok());
    assert!(!socket_path.exists(), "socket file must be removed on stop");
}

#[cfg(unix)]
#[tokio::test]
async fn daemon_handles_sigterm_and_sigint_with_socket_cleanup() {
    let daemon_bin = env!("CARGO_BIN_EXE_daemon");

    for (label, sig_flag) in [("sigterm", "-TERM"), ("sigint", "-INT")] {
        let dir = TempDirGuard::new(label);
        let socket_path = dir.path().join("run").join("node.sock");
        let data_dir = dir.path().join("data");

        let mut child = Command::new(daemon_bin)
            .arg("--socket")
            .arg(&socket_path)
            .arg("--data-dir")
            .arg(&data_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn daemon");

        wait_for_socket(&socket_path, Duration::from_secs(3)).await;
        let pid = child.id().to_string();
        let kill_status = Command::new("kill")
            .arg(sig_flag)
            .arg(&pid)
            .status()
            .expect("send signal");
        assert!(kill_status.success(), "kill {sig_flag} failed");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let exited = loop {
            if let Some(st) = child.try_wait().expect("try_wait") {
                break st;
            }
            if tokio::time::Instant::now() >= deadline {
                let _ = child.kill();
                panic!("daemon did not exit on {sig_flag}");
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        };

        assert!(exited.success(), "expected clean exit on {sig_flag}, got {exited:?}");
        assert!(
            !socket_path.exists(),
            "socket must be cleaned up on {sig_flag}"
        );
    }
}

#[tokio::test]
async fn rejects_insecure_and_symlink_socket_directories_without_modifying_permissions() {
    let dir = TempDirGuard::new("insecure-dir");
    fs::create_dir_all(dir.path()).expect("create root");
    let data_dir = dir.path().join("data");

    // 1. Pre-existing 0755 directory must be rejected WITHOUT modifying its permissions
    let open_dir = dir.path().join("open");
    DirBuilder::new().mode(0o755).create(&open_dir).expect("create 0755");
    fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o755)).expect("force 0755");
    let res = run_daemon(DaemonConfig::with_paths(
        open_dir.join("node.sock"),
        data_dir.clone(),
    ))
    .await;
    match res {
        Err(err) => {
            assert_eq!(err.code, "IPC_INSECURE_DIR");
            assert_eq!(err.exit_code, EXIT_IPC_OR_DAEMON);
        }
        Ok(()) => panic!("expected insecure directory rejection"),
    }
    let mode_after = fs::metadata(&open_dir).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode_after, 0o755, "daemon must not chmod pre-existing dir");

    // 2. Symlink pointing to a 0700 directory must be rejected
    let real_private = dir.path().join("real-private");
    DirBuilder::new()
        .mode(0o700)
        .create(&real_private)
        .expect("create real private");
    let link_dir = dir.path().join("link-dir");
    symlink(&real_private, &link_dir).expect("create symlink");
    let res = run_daemon(DaemonConfig::with_paths(
        link_dir.join("node.sock"),
        data_dir,
    ))
    .await;
    match res {
        Err(err) => {
            assert_eq!(err.code, "IPC_INSECURE_DIR");
            assert_eq!(err.exit_code, EXIT_IPC_OR_DAEMON);
        }
        Ok(()) => panic!("expected symlink directory rejection"),
    }
}

#[tokio::test]
async fn shutdown_with_active_command_preserves_lock_until_finished_and_cleans_socket() {
    let dir = TempDirGuard::new("active-shutdown");
    let socket_path = dir.path().join("run").join("node.sock");
    let data_dir = dir.path().join("data");

    let mut cfg = DaemonConfig::with_paths(socket_path.clone(), data_dir.clone());
    cfg.shutdown_drain_timeout = Duration::from_millis(60);
    cfg.command_delay = Some(Duration::from_millis(300));
    cfg.command_timeout = Duration::from_secs(2);

    let daemon_task = tokio::spawn(run_daemon(cfg.clone()));
    wait_for_socket(&socket_path, Duration::from_secs(3)).await;

    // Launch an active critical command (Sync) that outlives shutdown_drain_timeout
    let sock_for_sync = socket_path.clone();
    let sync_task = tokio::spawn(async move {
        send_raw(
            &sock_for_sync,
            IpcCommand::Sync {
                repo_id: "aa".repeat(32),
                profile: ipc_protocol::IpcTransportProfile::StandardP2p,
            },
        )
        .await
    });

    // Give the server a moment to enter the critical section
    tokio::time::sleep(Duration::from_millis(60)).await;

    // Trigger Stop while the critical command is still running
    let stop_resp = send_raw(&socket_path, IpcCommand::Stop).await;
    assert!(matches!(stop_resp.result, IpcResponseResult::Ok(_)));

    // Wait past shutdown_drain_timeout: lock MUST still be held until the critical op completes
    tokio::time::sleep(Duration::from_millis(90)).await;
    let collision = run_daemon(cfg).await;
    match collision {
        Err(err) => {
            assert_eq!(err.code, "DAEMON_ALREADY_RUNNING");
            assert_eq!(err.exit_code, EXIT_IPC_OR_DAEMON);
        }
        Ok(()) => panic!("lock must not be released while critical op is active"),
    }

    // Active command completes cleanly (repo not found -> exit 1)
    let sync_resp = tokio::time::timeout(Duration::from_secs(3), sync_task)
        .await
        .expect("sync wait timeout")
        .expect("sync join");
    match sync_resp.result {
        IpcResponseResult::Err(err) => assert_eq!(err.exit_code, 1),
        IpcResponseResult::Ok(_) => panic!("expected domain error for missing repo"),
    }

    // Now daemon exits cleanly and removes socket
    let daemon_res = tokio::time::timeout(Duration::from_secs(3), daemon_task)
        .await
        .expect("daemon exit timeout")
        .expect("daemon join");
    assert!(daemon_res.is_ok());
    assert!(!socket_path.exists());
}

#[tokio::test]
async fn command_execution_timeout_returns_explicit_timeout_and_preserves_health() {
    let dir = TempDirGuard::new("cmd-timeout");
    let socket_path = dir.path().join("run").join("node.sock");
    let data_dir = dir.path().join("data");

    let mut cfg = DaemonConfig::with_paths(socket_path.clone(), data_dir);
    cfg.command_delay = Some(Duration::from_millis(300));
    cfg.command_timeout = Duration::from_millis(100);

    let daemon_task = tokio::spawn(run_daemon(cfg));
    wait_for_socket(&socket_path, Duration::from_secs(3)).await;

    let resp = send_raw(
        &socket_path,
        IpcCommand::Sync {
            repo_id: "bb".repeat(32),
            profile: ipc_protocol::IpcTransportProfile::StandardP2p,
        },
    )
    .await;
    match resp.result {
        IpcResponseResult::Err(err) => {
            assert_eq!(err.code, "COMMAND_TIMEOUT");
            assert_eq!(err.exit_code, EXIT_IPC_OR_DAEMON);
        }
        IpcResponseResult::Ok(_) => panic!("expected COMMAND_TIMEOUT"),
    }

    // Daemon stays healthy and accepts Status + Stop
    let status_resp = send_raw(&socket_path, IpcCommand::Status).await;
    assert!(matches!(status_resp.result, IpcResponseResult::Ok(_)));
    let stop_resp = send_raw(&socket_path, IpcCommand::Stop).await;
    assert!(matches!(stop_resp.result, IpcResponseResult::Ok(_)));

    let res = tokio::time::timeout(Duration::from_secs(3), daemon_task)
        .await
        .expect("daemon exit timeout")
        .expect("daemon join");
    assert!(res.is_ok());
    assert!(!socket_path.exists());
}
