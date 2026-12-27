# AGENTS.md — firmware-depot

Concise repository architecture map and engineering guardrails for contributors and AI agents.

## Public Repository Boundary

- This repository is **100% public open-source** (`BlueBlock/firmware-depot`).
- **Never** commit real LAN IPs, private domains, hostnames, Dell Service Tags, private fleet inventories, private Gitea remotes, or credentials. Use RFC 5737 addresses (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) and placeholder domains (`firmware.example.internal`) in all examples, docs, and tests.

## Architecture Map

- `src/model.rs` — `FleetProfile`, `DellManifest`, `IsoManifest`, `VendorManifest`, `UnifiedInventory`, and verification matrices (`idrac7`, `idrac8`, `idrac9`).
- `src/archive.rs` — Archive directory layout (`catalog/`, `dell/`, `isos/`, `vendors/`, `_staging/`), atomic same-filesystem staging/rename helpers, SHA-256 streaming, and exact-case path verification (Windows SMB -> Linux ZFS guardrail).
- `src/authenticode.rs` — Zero-`unsafe` pure-Rust PE/PE32+ Authenticode digest verifier and ASN.1 DER PKCS#7 signer inspector.
- `src/dell.rs` — UTF-16LE/BE/UTF-8 `Catalog.xml.gz` decoder, streaming XML parser, exact SystemID/PCI-ID matcher, pinned-build override & exclusion resolver, offline verifier, and UTF-16LE trimmed `Catalog.xml` generator.
- `src/iso.rs` — Pure-Rust read-only ISO9660 volume/directory inspector and byte-preserving legacy ISO ingest.
- `src/vendor.rs` — Non-Dell vendor firmware ingestion and manifest handling.
- `src/ui.rs` + `web/template.html` — Self-contained, zero-CDN offline HTML catalog viewer with strictly relative links (`file://`, HTTP LAN, and HTTPS proxy compatible) and RFC 5737 demo archive builder.
- `src/server.rs` — Pure `std::net::TcpListener` strictly HTTP/1.1 read-only LAN server (`0.0.0.0:8080`, `/healthz`, `HEAD`, `Accept-Ranges: bytes`/`Range`, no forced redirects/compression, `:ro` and UID `568:568` compatible).
- `src/main.rs` — `clap` CLI entrypoint.
- `deploy/Dockerfile` — Multi-stage Alpine container image pinned by `@sha256:` digest, running non-root as `568:568`.

## Verification Gates

Run before committing or tagging:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --lib --no-deps --locked
cargo test --locked --verbose
```
