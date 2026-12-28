---
trigger: model_decision
description: Enforce strict hexagonal architecture and crate boundaries across the Rust workspace
---

# Hexagonal Architecture & Boundaries

- **`crates/domain` is pure:** never import `tokio`, `libp2p`, `git2`, SQLite/storage drivers, filesystem/OS crates, or UI crates. Only domain types, errors, policies, canonical serialization, and cryptographic verification.
- **`crates/ports` defines contracts only:** expose `async_trait` traits (`GitStorePort`, `P2pNetworkPort`, `StateStorePort`, `EventEmitterPort`) with `Send + Sync` and typed error enums (`thiserror`).
- **`crates/application` orchestrates:** depend only on `domain` and `ports`. Coordinate use cases without embedding socket, `libp2p`, or raw `.git` layout details.
- **`crates/adapter-*` and `bins/*`:** implement ports and wire dependencies. Keep CLI as the primary interface over `ipc-protocol`; do not duplicate cryptography or policy checks in CLI/desktop layers.
- **No external graph coupling:** do not embed community graph collection or indexing inside the core repository crates.
