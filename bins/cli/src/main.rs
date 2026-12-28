use std::process::ExitCode;

use cli::{execute_cli, format_error, format_success, parse_cli_args};
use ipc_protocol::EXIT_OK;

#[tokio::main]
async fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().collect();
    let json_hint = raw_args.iter().any(|a| a == "--json");

    let (options, json) = match parse_cli_args(raw_args) {
        Ok(parsed) => parsed,
        Err((cmd_name, err)) => {
            let payload = err.to_payload();
            if json_hint {
                println!("{}", format_error(&cmd_name, &payload, true));
            } else {
                eprintln!("{}", format_error(&cmd_name, &payload, false));
            }
            return ExitCode::from(payload.exit_code);
        }
    };

    let cmd_name = options.command.name();
    match execute_cli(options).await {
        Ok(data) => match format_success(cmd_name, &data, json) {
            Ok(out) => {
                println!("{out}");
                ExitCode::from(EXIT_OK)
            }
            Err(msg) => {
                eprintln!("error: {msg}");
                ExitCode::from(1)
            }
        },
        Err(err) => {
            if json {
                println!("{}", format_error(cmd_name, &err, true));
            } else {
                eprintln!("{}", format_error(cmd_name, &err, false));
            }
            ExitCode::from(err.exit_code)
        }
    }
}
