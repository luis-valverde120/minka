---
trigger: model_decision
description: Enforce cryptographic verification, RepoId immutability, council quorum rules, and DHT boundaries
---

# Cryptographic & Council Security

- **`RepoId` derivation:** compute `RepoId` strictly from canonical serialization of the immutable initial identity document (`RepoIdentityDoc`), never from repo name, URL, peer address, or a single maintainer key.
- **Canonical signing & verification:** always verify signatures (`Ed25519`) over deterministic canonical bytes before accepting announcements, policy updates, or protected branch updates (`SignedRefUpdate`).
- **Council & quorum enforcement:**
  - Validate policy chaining (`version` increments by 1, `prev_policy_hash` matches prior hash, matching `repo_id`).
  - Enforce roles (`Owner`, `Maintainer`, `Contributor`), reject duplicate signers, and require at least `min_approvals` from authorized roles.
- **DHT != source of truth:** treat DHT provider/announcement queries purely as discovery/location hints; never accept unverified DHT data as authoritative branch state or permissions.
- **Privacy & transport isolation:** keep `TransportProfile` explicit on network operations so restricted/Tor profiles never leak into standard P2P discovery or public announcements.
