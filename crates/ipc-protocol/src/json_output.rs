use serde::Serialize;

use crate::protocol::{IPC_VERSION, IpcErrorPayload};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JsonSuccessEnvelope<'a, T: Serialize> {
    pub ok: bool,
    pub command: &'a str,
    pub ipc_version: u16,
    pub data: T,
}

impl<'a, T: Serialize> JsonSuccessEnvelope<'a, T> {
    pub fn new(command: &'a str, data: T) -> Self {
        Self {
            ok: true,
            command,
            ipc_version: IPC_VERSION,
            data,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JsonErrorEnvelope<'a> {
    pub ok: bool,
    pub command: &'a str,
    pub ipc_version: u16,
    pub error: &'a IpcErrorPayload,
}

impl<'a> JsonErrorEnvelope<'a> {
    pub fn new(command: &'a str, error: &'a IpcErrorPayload) -> Self {
        Self {
            ok: false,
            command,
            ipc_version: IPC_VERSION,
            error,
        }
    }
}
