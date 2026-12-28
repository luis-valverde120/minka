use std::path::PathBuf;
use std::process::ExitCode;

use daemon::{DaemonConfig, run_daemon};
use ipc_protocol::{EXIT_INVALID_ARGS, EXIT_OK, resolve_default_socket_path};

fn parse_args(args: Vec<String>) -> Result<DaemonConfig, String> {
    let mut socket_path = resolve_default_socket_path();
    let mut data_dir = std::env::temp_dir().join("p2p-git-node-data");
    let mut listen_addr = "/ip4/127.0.0.1/tcp/0".to_string();
    let mut seed_file: Option<PathBuf> = None;

    let mut iter = args.into_iter().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--socket" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--socket requires a path argument".to_string())?;
                socket_path = PathBuf::from(val);
            }
            "--data-dir" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--data-dir requires a path argument".to_string())?;
                data_dir = PathBuf::from(val);
            }
            "--listen" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--listen requires a multiaddr argument".to_string())?;
                listen_addr = val;
            }
            "--seed-file" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--seed-file requires a path argument".to_string())?;
                seed_file = Some(PathBuf::from(val));
            }
            other => {
                return Err(format!("unknown daemon flag: {other}"));
            }
        }
    }

    let mut cfg = DaemonConfig::with_paths(socket_path, data_dir);
    cfg.listen_addr = listen_addr;
    cfg.seed_file = seed_file;
    Ok(cfg)
}

#[tokio::main]
async fn main() -> ExitCode {
    let config = match parse_args(std::env::args().collect()) {
        Ok(cfg) => cfg,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(EXIT_INVALID_ARGS);
        }
    };

    match run_daemon(config).await {
        Ok(()) => ExitCode::from(EXIT_OK),
        Err(err) => {
            eprintln!("error [{}]: {}", err.code, err.message);
            ExitCode::from(err.exit_code)
        }
    }
}
