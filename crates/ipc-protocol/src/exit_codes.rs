/// Códigos de salida Unix deterministas compartidos entre CLI y daemon.
pub const EXIT_OK: u8 = 0;
pub const EXIT_DOMAIN_OR_STORE: u8 = 1;
pub const EXIT_INVALID_ARGS: u8 = 2;
pub const EXIT_IPC_OR_DAEMON: u8 = 3;
pub const EXIT_NETWORK: u8 = 4;
