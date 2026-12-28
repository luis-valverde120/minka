pub mod exit_codes;
pub mod framing;
pub mod json_output;
pub mod paths;
pub mod protocol;

pub use exit_codes::{
    EXIT_DOMAIN_OR_STORE, EXIT_INVALID_ARGS, EXIT_IPC_OR_DAEMON, EXIT_NETWORK, EXIT_OK,
};
pub use framing::{
    decode_frame, decode_request, decode_response, encode_frame, read_frame_async,
    write_frame_async,
};
pub use json_output::{JsonErrorEnvelope, JsonSuccessEnvelope};
pub use paths::{lock_path_for_socket, resolve_default_socket_path};
pub use protocol::{
    DEFAULT_IPC_TIMEOUT, DEFAULT_MAX_FRAME_BYTES, IPC_VERSION, IpcCommand, IpcError,
    IpcErrorPayload, IpcLimits, IpcRefEntry, IpcRequestEnvelope, IpcResponseData,
    IpcResponseEnvelope, IpcResponseResult, IpcSignatureProof, IpcTransportProfile,
    MAX_CONTROL_FRAME_BYTES, MIN_CONTROL_FRAME_BYTES,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_roundtrip_version_and_limit_checks() {
        let req = IpcRequestEnvelope::new(IpcCommand::Status);
        let encoded = match encode_frame(&req, MIN_CONTROL_FRAME_BYTES) {
            Ok(b) => b,
            Err(e) => panic!("encode failed: {e}"),
        };
        let decoded = match decode_request(&encoded, MIN_CONTROL_FRAME_BYTES) {
            Ok(r) => r,
            Err(e) => panic!("decode failed: {e}"),
        };
        assert_eq!(decoded, req);

        // Oversized declared length rejected without allocating giant buffer
        let mut huge = Vec::from((500_000_000u32).to_be_bytes());
        huge.extend_from_slice(b"{}");
        assert!(matches!(
            decode_request(&huge, MIN_CONTROL_FRAME_BYTES),
            Err(IpcError::FrameTooLarge { .. })
        ));

        // Zero-length rejected
        assert!(matches!(
            decode_request(&0u32.to_be_bytes(), MIN_CONTROL_FRAME_BYTES),
            Err(IpcError::MalformedFrame(_))
        ));

        // Truncated rejected
        assert!(matches!(
            decode_request(&[0, 1], MIN_CONTROL_FRAME_BYTES),
            Err(IpcError::MalformedFrame(_))
        ));

        // Unsupported IPC version rejected
        let bad_ver = IpcRequestEnvelope {
            ipc_version: 99,
            command: IpcCommand::Status,
        };
        let bad_bytes = match encode_frame(&bad_ver, MIN_CONTROL_FRAME_BYTES) {
            Ok(b) => b,
            Err(e) => panic!("encode bad_ver failed: {e}"),
        };
        assert!(matches!(
            decode_request(&bad_bytes, MIN_CONTROL_FRAME_BYTES),
            Err(IpcError::UnsupportedVersion {
                expected: IPC_VERSION,
                actual: 99
            })
        ));
    }

    #[test]
    fn exit_codes_and_json_envelopes_match_contract() {
        assert_eq!(EXIT_OK, 0);
        assert_eq!(IpcError::Domain("bad sig".into()).exit_code(), 1);
        assert_eq!(IpcError::InvalidArguments("missing".into()).exit_code(), 2);
        assert_eq!(IpcError::Timeout.exit_code(), 3);
        assert_eq!(IpcError::DaemonUnavailable("down".into()).exit_code(), 3);
        assert_eq!(IpcError::Network("dht".into()).exit_code(), 4);

        let ok_json = match serde_json::to_value(JsonSuccessEnvelope::new(
            "stop",
            IpcResponseData::Stop { stopping: true },
        )) {
            Ok(v) => v,
            Err(e) => panic!("serialize ok failed: {e}"),
        };
        assert_eq!(ok_json["ok"], true);
        assert_eq!(ok_json["command"], "stop");
        assert_eq!(ok_json["ipc_version"], IPC_VERSION);
        assert_eq!(ok_json["data"]["kind"], "stop");
        assert_eq!(ok_json["data"]["stopping"], true);

        let err_payload = IpcError::Network("unreachable".into()).to_payload();
        let err_json = match serde_json::to_value(JsonErrorEnvelope::new("sync", &err_payload)) {
            Ok(v) => v,
            Err(e) => panic!("serialize err failed: {e}"),
        };
        assert_eq!(err_json["ok"], false);
        assert_eq!(err_json["command"], "sync");
        assert_eq!(err_json["ipc_version"], IPC_VERSION);
        assert_eq!(err_json["error"]["code"], "NETWORK_ERROR");
        assert_eq!(err_json["error"]["exit_code"], 4);
    }

    #[test]
    fn limits_enforce_64k_to_1m_range() {
        assert!(IpcLimits { max_frame_bytes: 1024 }.validate().is_err());
        assert!(
            IpcLimits {
                max_frame_bytes: MAX_CONTROL_FRAME_BYTES + 1
            }
            .validate()
            .is_err()
        );
        assert!(IpcLimits::default().validate().is_ok());
    }
}
