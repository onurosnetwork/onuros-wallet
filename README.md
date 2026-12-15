# Onuros Wallet — Experimental Rust Core and Disabled GUI

> **SECURITY STATUS: NOT PRODUCTION READY. Do not use this repository to manage real funds.**

This repository contains a Rust wallet core and a legacy HTML/Tao/Wry desktop GUI. The Rust core includes an Argon2id + ChaCha20-Poly1305 encrypted seed-vault implementation and MAYO key wrappers. The current GUI, however, derives placeholder addresses in JavaScript and does not use the Rust wallet core as its complete transaction engine. In the security containment state, GUI wallet creation, unlock, restore, sync, send, faucet, and innocence-proof actions are disabled.

## Components

- crates/onuros-wallet-core — the workspace currently builds only master-seed vault and account derivation. Legacy sync, transfer, receipt, and privacy-pool modules remain quarantined and are not exported or tested until their missing storage/node integration is implemented.
- crates/mayo-core — typed wrapper around the upstream MAYO implementation.
- crates/onuros-gui — desktop WebView wrapper and legacy HTML UI.

## Security changes

- New vault encryption uses Argon2id and ChaCha20-Poly1305; derived KDF keys and decrypted seed plaintext are zeroized through RAII on normal and error paths.
- Vault decryption rejects unknown versions/KDF identifiers and malformed salt, nonce, or ciphertext lengths.
- New vault passwords require at least 12 bytes; existing vault decryption remains compatible with older passwords.
- Tracked-note blinding and spending-secret fields are excluded from serde serialization and zeroized on drop. Deserialized records cannot be spent until secret material is safely re-derived; they fail closed.
- Fake privacy-pool innocence proof generation and verification are disabled.
- The legacy GUI's placeholder wallet operations are disabled and visibly labeled as a prototype.

## Important limitations

- The legacy GUI previously used CryptoJS password encryption with default parameters, localStorage, and SHA-256-derived placeholder addresses. It is not equivalent to the Rust Argon2id vault.
- The repository does not yet implement a production light-client filter protocol or prove that wallet scanning is private from RPC nodes.
- The complete transaction-validity proof, ownership relation, consensus verifier, and block acceptance pipeline are not production-ready.
- MAYO is a candidate in the NIST post-quantum standardization process, not a finalized NIST standard. The wrapper depends on an upstream implementation that requires independent audit.
- Native OS secure storage, signed release artifacts, reproducible builds, and device-level security testing remain outstanding.

## Build and test

```bash
cargo fmt --all -- --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

Passing unit tests does not establish cryptographic soundness or production readiness.

## License

Dual-licensed under MIT or Apache-2.0.
