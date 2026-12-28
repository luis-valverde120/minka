---
trigger: model_decision
description: Enforce idiomatic Rust error handling, scoped edits, and unit/security tests
---

# Rust Implementation & Testing Standards

- **No production panics:** avoid `unwrap()` and `expect()` outside `#[cfg(test)]`; return explicit `Result<..., Error>` types. Avoid `unsafe` unless explicitly requested and justified.
- **Strict scope:** edit only the files/crates requested for the current task. Do not invent unrequested features or refactor unrelated modules. Use `TODO:` comments when a dependency or design decision is still open.
- **Mandatory tests for security & state logic:** whenever adding or modifying domain validation, policy/quorum rules, or use cases, add unit tests covering both valid paths and rejection cases (invalid signature, insufficient approvals, unauthorized role, duplicate signer, broken policy chain, or mismatched `RepoId`).
- **Verification before finishing:** run `cargo check --workspace` and relevant `cargo test` commands, reporting exact results.
