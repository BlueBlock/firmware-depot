# Security Policy

## Supported Versions

Security fixes are applied to the `main` branch and released in the latest tagged release.

| Version | Supported |
| --- | --- |
| Latest release / `main` | Yes |
| Older tags | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Report vulnerabilities privately via GitHub Security Advisories:

- [Report a vulnerability](https://github.com/BlueBlock/firmware-depot/security/advisories/new)

Please include:

- The affected version or commit (`firmware-depot --version`).
- A clear description of the vulnerability and its potential impact.
- Minimal reproduction steps using sanitized configs and RFC 5737 addresses.

## Security Architecture Highlights

- **No `unsafe` Rust:** Enforced at compile time via `unsafe_code = "forbid"`.
- **Zero telemetry / zero background phone-home:** Outbound HTTP requests occur only when explicitly invoked via `firmware-depot sync`.
- **Zero third-party CDNs:** The generated `catalog/index.html` is 100% self-contained and offline with safe DOM rendering and strictly relative links.
- **Least-privilege read-only serving:** `firmware-depot serve` performs zero filesystem writes, runs as non-root (`568:568` by default), supports `read_only: true` root filesystems and `:ro` archive mounts, enforces strict canonical path containment, and blocks access to `_staging/` and traversal/symlink escapes.
- **Supply-chain hardening:** Dependencies are built with `--locked` and audited with `cargo-deny`; GitHub Actions are commit-SHA pinned and audited with `zizmor`, CodeQL, and OpenSSF Scorecard; Docker base images are pinned by `@sha256:` digest, scanned with Trivy, and published with SBOM + SLSA build provenance attestations.

## Ownership & Supply-Chain Stewardship

This project is maintained solely by `@BlueBlock`. Because firmware archives sit at the foundation of server and infrastructure security, I follow these stewardship commitments to guard against silent supply-chain takeovers:

- **Not for sale / no silent handoffs:** I will never quietly sell, monetize, or transfer ownership of this repository, its GHCR container namespace, or its release pipeline.
- **Public advance notice:** If I ever add another maintainer with commit/release privileges or transfer ownership, I will announce it publicly in a pinned GitHub issue and release notes *before* granting access.
- **Archive over unvetted handover:** If I ever step away from maintaining this project without a vetted, publicly announced successor, I will archive the repository cleanly so anyone can inspect and fork it openly rather than handing control to an unknown third party.
- **CI-only releases & signed commits/tags:** Official container images and static release binaries are built exclusively in GitHub Actions from public source with SLSA build provenance (`gh attestation verify oci://ghcr.io/blueblock/firmware-depot:<tag> --owner BlueBlock`) — never uploaded manually. New commits and release tags are cryptographically SSH-signed (`Verified` on GitHub). For strict immutability, pin container deployments by `@sha256:` digest rather than `:latest`.
