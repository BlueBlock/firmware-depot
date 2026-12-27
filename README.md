# firmware-depot

Self-hosted, offline-first **Local Firmware & Legacy ISO Library** written in safe Rust (`unsafe_code = "forbid"`).

Built to protect homelabs and isolated infrastructure against vendor EOL link rot, broken firmware repacks, and aging BMC TLS/SMB incompatibilities by mirroring, verifying, cataloging, and serving known-good firmware locally over plain HTTP/1.1.

## Key Features

- **Dell `Catalog.xml.gz` (UTF-16) Sync & Trimmed Local Catalog:**
  - Native UTF-16LE/BE/UTF-8 streaming XML parser (`quick-xml` + `flate2`).
  - Matches Dell Windows `.EXE` Update Packages (DUPs) strictly by **exact Dell `systemID` and PCI `vendor:device[:subvendor:subdevice]` IDs** from an external `fleet-profile.yaml` — never fuzzy model names.
  - **Pinned-build overrides & exclusions:** Pin known-good DUPs (e.g., final releases before hardware drops, or builds accepted by iDRAC8's frozen signing-certificate store) and supersede newer upstream repacks automatically.
  - **Pure-Rust offline verification:** Computes SHA-256 hashes, verifies embedded PE/PE32+ Authenticode digests and Dell signer attributes without external binaries, audits exact-case paths (preventing Windows SMB → Linux ZFS mismatches), and tracks per-controller `idrac7` / `idrac8` / `idrac9` verification states + notes.
  - Emits trimmed, UTF-16LE `dell/repo/Catalog.xml` and `Catalog.xml.gz` with `baseLocation=""` for native Lifecycle Controller / `racadm` HTTP updates.
- **Untouched Legacy ISO Archiving:**
  - Copies legacy bootable ISOs byte-for-byte via `_staging/` atomic renames without modifying originals.
  - Pure-Rust read-only ISO9660 inspector indexes volume labels and embedded firmware/DUP filenames.
- **Non-Dell Vendor Firmware Categories:**
  - Stores and SHA-256-verifies switch, AP, motherboard BIOS, retail NIC/HBA, and drive firmware under `vendors/<vendor>/<model>/`.
- **Self-Contained, Zero-CDN Offline HTML Catalog UI:**
  - Generates `catalog/index.html` and `catalog/inventory.json` with zero third-party CDNs and strictly relative links (works identically via `file://`, plain LAN `http://`, and reverse-proxied `https://`).
  - Search/filter by Dell SystemID, PCI ID, verification status, SHA-256, and ISO internal files, with one-click copyable `racadm` plain-HTTP commands.
- **iDRAC7/8-Friendly Read-Only Plain-HTTP/1.1 Server:**
  - Strictly `HTTP/1.1` with accurate `Content-Length`, `Accept-Ranges: bytes` / `Range` (`206`), `HEAD`, proper MIME types, `/healthz`, zero forced HTTPS redirects, and zero forced gzip encoding.
  - Runs non-root (`568:568` default), supports `read_only: true` root filesystems and `:ro` archive mounts.
- **Privacy & Supply-Chain Stewardship:** Zero telemetry, zero background phone-home (downloads run only when explicitly triggered via `sync`), and transparent stewardship commitments in [SECURITY.md](SECURITY.md#ownership--supply-chain-stewardship).

## Archive Directory Layout

```text
<ARCHIVE_ROOT>/
├── catalog/
│   ├── index.html              # Self-contained zero-CDN offline HTML viewer
│   └── inventory.json          # Unified machine-readable inventory
├── dell/
│   ├── upstream-snapshots/     # Timestamped raw Dell Catalog.xml.gz archives
│   ├── repo/                   # Served directly over plain HTTP to iDRAC / LC
│   │   ├── Catalog.xml         # Trimmed UTF-16LE local catalog
│   │   ├── Catalog.xml.gz
│   │   └── FOLDER.../          # Exact-case DUP paths matching Catalog.xml
│   ├── pins/                   # Local pinned known-good DUPs
│   └── manifest.yaml           # SHA-256, Authenticode, System/PCI IDs, iDRAC7/8 status
├── isos/
│   ├── dell-legacy/            # Untouched legacy Dell Platform Specific Bootable ISOs
│   ├── other-hardware/         # Untouched non-Dell legacy bootable ISOs
│   └── manifest.yaml
├── vendors/
│   ├── <vendor>/<model>/       # Non-Dell firmware binaries
│   └── manifest.yaml
└── _staging/                   # Same-filesystem temp scratch for atomic rename()
```

## Quick Start

### 1. Preview with a Synthetic Demo Archive

```bash
firmware-depot demo --archive ./demo-archive
firmware-depot serve --archive ./demo-archive --bind 127.0.0.1:8080
```

Open `http://127.0.0.1:8080/catalog/` (or open `./demo-archive/catalog/index.html` directly via `file://`).

### 2. Sync Dell DUPs with a Private Fleet Profile

Copy [`examples/fleet-profile.example.yaml`](examples/fleet-profile.example.yaml) to a private location outside git, customize your exact Dell `system_id`s, `pci_devices`, and `pins`, then run:

```bash
# Dry-run matching plan first
firmware-depot sync --archive /mnt/archive --profile ./fleet-profile.yaml --dry-run

# Perform sync, verify, and rebuild catalog/index.html
firmware-depot sync --archive /mnt/archive --profile ./fleet-profile.yaml

# Record live controller verification result
firmware-depot dell mark --archive /mnt/archive --package WTTP6 --target idrac8 --status verified --note "Flashed via LC HTTP"

# Offline integrity + Authenticode + exact-case check
firmware-depot verify --archive /mnt/archive
```

### 3. Ingest Legacy ISOs and Non-Dell Firmware

```bash
firmware-depot iso ingest \
  --archive /mnt/archive \
  --file /path/to/Legacy_Platform_Bootable.iso \
  --category dell-legacy \
  --title "PowerEdge 12G Bootable ISO" \
  --tag 12G,iDRAC7

firmware-depot vendor add \
  --archive /mnt/archive \
  --file /path/to/switch-7.18.2.bin \
  --vendor ExampleNet \
  --model SW-24P-10G \
  --category network \
  --version 7.18.2

firmware-depot build-ui --archive /mnt/archive --profile ./fleet-profile.yaml
```

### 4. Serve Read-Only Over LAN HTTP/1.1 (Docker)

```bash
docker run -d --name firmware-depot \
  --user 568:568 \
  --read-only \
  --security-opt no-new-privileges:true \
  -p 192.0.2.10:8080:8080 \
  -v /path/to/archive:/archive:ro \
  ghcr.io/blueblock/firmware-depot:latest
```

> **Note for Dell iDRAC7/8 Lifecycle Controller:** iDRAC7/8 defaults to TCP port 80 over plain HTTP and does not reliably parse `:port` suffixes or modern HTTPS cipher suites. Front the container on port 80 with a plain-HTTP reverse proxy block (zero HTTPS redirect, zero HSTS, no response compression) or bind port 80 directly on your LAN host, then run:
>
> ```bash
> racadm update -f Catalog.xml -e firmware.example.internal/dell/repo -t HTTP
> ```

## Environment Variables & CLI Flags (`serve`)

| Env Var | CLI Flag | Default | Description |
| --- | --- | --- | --- |
| `FIRMWARE_DEPOT_ARCHIVE` | `--archive` | `/archive` | Root directory of the archive (`:ro` supported in `serve` mode) |
| `FIRMWARE_DEPOT_BIND` | `--bind` | `0.0.0.0:8080` | Listen `host:port` for the HTTP/1.1 server (and `healthcheck` probe target) |

## License

MIT — see [LICENSE](LICENSE).
