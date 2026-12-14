# Onuros Shielded Desktop Wallet (`onuros-wallet`)

> **Native, Portable GUI Shielded Wallet for Onuros Network with Sub-Second Zero-Scan Synchronization**

[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](LICENSE)
[![CI Test Suite](https://github.com/onurosnetwork/onuros-wallet/actions/workflows/ci.yml/badge.svg)](https://github.com/onurosnetwork/onuros-wallet/actions/workflows/ci.yml) [![Platform](https://img.shields.io/badge/platform-Windows%20x64-cyan.svg)]()
[![Post--Quantum](https://img.shields.io/badge/quantum--safe-MAYO--3%20Level%203-purple.svg)]()

---

## Features

* **100% Shielded UTXO Privacy:** All balances, note commitments, and transaction outputs are cryptographically blinded.
* **NIST Level 3 MAYO-3 Signatures:** Generates post-quantum stealth addresses (`ONRS_...`) and signs transactions locally.
* **Zero-Scan BIP 157/158 Filter Sync:** Streams 32-byte compact block filters to scan for incoming funds in milliseconds without revealing addresses or note commitments to public RPC nodes.
* **Encrypted Vault Storage:** Local AES-256-GCM / Argon2id keystores ensuring zero plaintext persistence on disk.
* **Portable Native Binary:** Standalone executable (`Onuros-Wallet.exe`) with zero runtime installer requirements.

---

## Building from Source

### Prerequisites
* **Rust 1.85+** (`rustup default stable`)
* **WebView2 runtime** (included by default on Windows 10/11)

### Build Command
```bash
git clone https://github.com/onurosnetwork/onuros-wallet.git
cd onuros-wallet
cargo build --release -p onuros-gui
```

The resulting binary will be located at:
`target/release/onuros-wallet.exe`

---

## License

Dual-licensed under MIT or Apache-2.0.

