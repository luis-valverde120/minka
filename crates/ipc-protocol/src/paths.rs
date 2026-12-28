use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Resuelve la ruta del Unix socket en un directorio privado por usuario:
/// `$XDG_RUNTIME_DIR/p2p-git-node/node.sock` o fallback `<temp_dir>/p2p-git-node-<uid>/node.sock`.
pub fn resolve_default_socket_path() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("p2p-git-node").join("node.sock");
    }

    let uid = std::fs::metadata("/proc/self")
        .map(|m| m.uid())
        .unwrap_or(0);
    std::env::temp_dir()
        .join(format!("p2p-git-node-{uid}"))
        .join("node.sock")
}

/// Resuelve la ruta del archivo `.lock` hermano usado para exclusión mutua del socket.
pub fn lock_path_for_socket(socket_path: &Path) -> PathBuf {
    let file_name = socket_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("node");
    let dir = socket_path.parent().unwrap_or_else(|| Path::new("."));
    dir.join(format!("{file_name}.lock"))
}
