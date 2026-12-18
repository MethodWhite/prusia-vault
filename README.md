# Prusia Vault

Prusia Vault is a Rust cryptography/vault component used by optional integrations in the MethodWhite ecosystem. This repository is **not an independently validated production wallet** and is not, by itself, evidence that any consuming product has end-to-end post-quantum protection.

## Status

- Cargo package version: `0.3.0`.
- The default feature set is `simple`; the `pqc` feature is optional and must be explicitly enabled by downstream crates.
- Review the exact source and feature configuration before relying on a cryptographic operation. Do not use the default build as a claim of PQC support.
- This code is not a blockchain, token issuer, wallet user interface, or settlement service.

## Build and test

```bash
cargo check --locked
cargo test --locked
cargo test --locked --features pqc
```

## License and distribution warning

The repository's [`LICENSE`](LICENSE) contains proprietary/confidential terms and states that the software is not open source. It is the governing license text; this README and the Cargo `license-file` metadata do not grant additional rights. Obtain explicit written authorization from the rights holder before redistributing, sublicensing, publishing packages, or shipping this dependency to customers.

At the time this README was prepared, GitHub reported this repository as public while the license text restricted distribution. Public visibility is not a license grant. Resolve the visibility/rights mismatch and verify the actual intended license before any release. This documentation change does not alter repository visibility or determine legal rights.

## Consumers

- [Synapsis Core](https://github.com/MethodWhite/synapsis-core) optionally references this crate for PQC code.
- [Synapsis](https://github.com/MethodWhite/synapsis) is the MCP application; its PQC transport behavior is documented separately.
- [Klidara](https://github.com/MethodWhite/klidara) has a separate EVM/x402 compatibility boundary; this crate does not make its current wallet or on-chain signatures post-quantum.
