//! CLI entrypoint for `firmware-depot`.

use clap::{Parser, Subcommand, ValueEnum};
use firmware_depot::archive::ArchiveLayout;
use firmware_depot::dell::{SyncOptions, mark_dell_verification, sync_dell, verify_archive};
use firmware_depot::error::{DepotError, Result};
use firmware_depot::iso::{IsoIngestParams, ingest_iso, inspect_iso_readonly};
use firmware_depot::model::{FleetProfile, VerificationState};
use firmware_depot::server::{ServerConfig, run_healthcheck, serve_blocking};
use firmware_depot::ui::{build_catalog_ui, populate_demo_archive};
use firmware_depot::vendor::{VendorAddParams, add_vendor_firmware};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "firmware-depot",
    version,
    about = "Self-hosted, offline-first Local Firmware & Legacy ISO Library"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize the archive directory tree (`catalog/`, `dell/`, `isos/`, `vendors/`, `_staging/`).
    Init {
        /// Archive root directory.
        #[arg(long, env = "FIRMWARE_DEPOT_ARCHIVE", default_value = "/archive")]
        archive: PathBuf,
    },

    /// Sync Dell DUPs matching an external fleet profile YAML and generate trimmed `dell/repo/Catalog.xml`.
    Sync {
        /// Archive root directory.
        #[arg(long, env = "FIRMWARE_DEPOT_ARCHIVE", default_value = "/archive")]
        archive: PathBuf,

        /// Path to private `fleet-profile.yaml`.
        #[arg(long, env = "FIRMWARE_DEPOT_PROFILE")]
        profile: PathBuf,

        /// Optional local `Catalog.xml` or `Catalog.xml.gz` (skips fetching upstream Dell catalog).
        #[arg(long)]
        catalog_file: Option<PathBuf>,

        /// Plan matches without downloading DUPs or writing manifests.
        #[arg(long)]
        dry_run: bool,

        /// Never touch the network (only use local catalog + already-staged/pinned DUPs).
        #[arg(long)]
        offline: bool,

        /// HTTP request timeout in seconds.
        #[arg(long, default_value_t = 180)]
        timeout_secs: u64,

        /// Skip rebuilding `catalog/index.html` after sync.
        #[arg(long)]
        no_build_ui: bool,
    },

    /// Verify SHA-256 digests, PE Authenticode signatures, and exact-case paths completely offline.
    Verify {
        /// Archive root directory.
        #[arg(long, env = "FIRMWARE_DEPOT_ARCHIVE", default_value = "/archive")]
        archive: PathBuf,
    },

    /// Dell-specific manifest actions (e.g., record live iDRAC7/8/9 verification results).
    Dell {
        #[command(subcommand)]
        action: DellCommands,
    },

    /// Legacy bootable ISO ingestion and read-only ISO9660 inspection.
    Iso {
        #[command(subcommand)]
        action: IsoCommands,
    },

    /// Non-Dell vendor firmware management (switches, APs, motherboards, NICs, HBAs, drives).
    Vendor {
        #[command(subcommand)]
        action: VendorCommands,
    },

    /// Generate the self-contained zero-CDN `catalog/index.html` and `catalog/inventory.json`.
    BuildUi {
        /// Archive root directory.
        #[arg(long, env = "FIRMWARE_DEPOT_ARCHIVE", default_value = "/archive")]
        archive: PathBuf,

        /// Optional `fleet-profile.yaml` for human-readable Dell SystemID labels.
        #[arg(long, env = "FIRMWARE_DEPOT_PROFILE")]
        profile: Option<PathBuf>,
    },

    /// Serve the archive over read-only plain HTTP/1.1 tuned for iDRAC7/8 Lifecycle Controller.
    Serve {
        /// Archive root directory (read-only mount supported).
        #[arg(long, env = "FIRMWARE_DEPOT_ARCHIVE", default_value = "/archive")]
        archive: PathBuf,

        /// Listen address (`host:port`).
        #[arg(long, env = "FIRMWARE_DEPOT_BIND", default_value = "0.0.0.0:8080")]
        bind: SocketAddr,
    },

    /// Probe `/healthz` over HTTP/1.1 (used by container `HEALTHCHECK`).
    Healthcheck {
        /// Target `host:port` (defaults to `FIRMWARE_DEPOT_BIND` or `127.0.0.1:8080`).
        #[arg(long, env = "FIRMWARE_DEPOT_BIND", default_value = "127.0.0.1:8080")]
        bind: SocketAddr,
    },

    /// Populate a synthetic, RFC 5737 safe demo archive (for UI preview and E2E testing).
    Demo {
        /// Target archive root directory.
        #[arg(long, default_value = "./demo-archive")]
        archive: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum DellCommands {
    /// Record live controller verification status (`verified` / `rejected` / `untested` / `na`) for a DUP.
    Mark {
        /// Archive root directory.
        #[arg(long, env = "FIRMWARE_DEPOT_ARCHIVE", default_value = "/archive")]
        archive: PathBuf,

        /// Release ID or relative `repo_path` suffix to match (e.g. `WTTP6` or `124X2`).
        #[arg(long)]
        package: String,

        /// Target controller generation.
        #[arg(long, value_enum)]
        target: IdracTarget,

        /// Verification outcome.
        #[arg(long, value_enum)]
        status: CliVerifyState,

        /// Optional verification note (e.g., iDRAC version, error seen).
        #[arg(long)]
        note: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum IdracTarget {
    Idrac7,
    Idrac8,
    Idrac9,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliVerifyState {
    Untested,
    Verified,
    Rejected,
    Na,
}

impl From<CliVerifyState> for VerificationState {
    fn from(v: CliVerifyState) -> Self {
        match v {
            CliVerifyState::Untested => VerificationState::Untested,
            CliVerifyState::Verified => VerificationState::Verified,
            CliVerifyState::Rejected => VerificationState::Rejected,
            CliVerifyState::Na => VerificationState::Na,
        }
    }
}

#[derive(Debug, Subcommand)]
enum IsoCommands {
    /// Copy an existing legacy ISO untouched into the archive, hash it, and catalog it.
    Ingest {
        /// Archive root directory.
        #[arg(long, env = "FIRMWARE_DEPOT_ARCHIVE", default_value = "/archive")]
        archive: PathBuf,

        /// Source `.iso` file path.
        #[arg(long)]
        file: PathBuf,

        /// Archive category (`dell-legacy` or `other-hardware`).
        #[arg(long, default_value = "dell-legacy")]
        category: String,

        /// Optional display title.
        #[arg(long)]
        title: Option<String>,

        /// Hardware tags (repeatable or comma-separated).
        #[arg(long, value_delimiter = ',')]
        tag: Vec<String>,

        /// Optional provenance/boot notes.
        #[arg(long, default_value = "")]
        notes: String,

        /// Skip read-only ISO9660 directory inspection.
        #[arg(long)]
        no_inspect: bool,
    },

    /// Read-only ISO9660 metadata & firmware-file listing without modifying the file.
    Inspect {
        /// Path to `.iso` image.
        file: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum VendorCommands {
    /// Stage, hash, and record a non-Dell firmware file under `vendors/<vendor>/<model>/`.
    Add {
        /// Archive root directory.
        #[arg(long, env = "FIRMWARE_DEPOT_ARCHIVE", default_value = "/archive")]
        archive: PathBuf,

        /// Source firmware file.
        #[arg(long)]
        file: PathBuf,

        /// Vendor name (e.g., `Intel`, `Supermicro`, `MikroTik`).
        #[arg(long)]
        vendor: String,

        /// Hardware model.
        #[arg(long)]
        model: String,

        /// Firmware version.
        #[arg(long)]
        version: String,

        /// Category (`network`, `bios`, `nic`, `hba`, `drive`, `bmc`, `other`).
        #[arg(long, default_value = "other")]
        category: String,

        /// Optional PCI or hardware IDs (repeatable or comma-separated).
        #[arg(long, value_delimiter = ',')]
        hardware_id: Vec<String>,

        /// Optional notes.
        #[arg(long, default_value = "")]
        notes: String,
    },
}

fn load_profile(path: &PathBuf) -> Result<FleetProfile> {
    if !path.is_file() {
        return Err(DepotError::NotFound(path.clone()));
    }
    let text = fs::read_to_string(path)?;
    Ok(serde_yaml_ng::from_str(&text)?)
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Init { archive } => {
            let layout = ArchiveLayout::new(archive);
            layout.ensure_dirs()?;
            println!(
                "Initialized firmware-depot archive at {}",
                layout.root().display()
            );
        }
        Commands::Sync {
            archive,
            profile,
            catalog_file,
            dry_run,
            offline,
            timeout_secs,
            no_build_ui,
        } => {
            let layout = ArchiveLayout::new(archive);
            let fleet = load_profile(&profile)?;
            let rep = sync_dell(
                &layout,
                &fleet,
                &SyncOptions {
                    catalog_file,
                    dry_run,
                    offline,
                    timeout_secs,
                },
            )?;
            println!(
                "Dell sync complete: catalog={} matched={} pinned={} downloaded={} reused={} skipped={}",
                rep.total_catalog_components,
                rep.matched_components,
                rep.pinned_applied,
                rep.downloaded,
                rep.reused,
                rep.skipped
            );
            for line in &rep.planned_entries {
                println!("  {line}");
            }
            for w in &rep.warnings {
                eprintln!("WARN: {w}");
            }
            if !dry_run && !no_build_ui {
                build_catalog_ui(&layout, Some(&fleet))?;
                println!(
                    "Rebuilt offline UI at {}",
                    layout.catalog_dir().join("index.html").display()
                );
            }
        }
        Commands::Verify { archive } => {
            let layout = ArchiveLayout::new(archive);
            let rep = verify_archive(&layout)?;
            println!(
                "Verified dell={} isos={} vendors={} errors={} warnings={}",
                rep.dell_checked,
                rep.iso_checked,
                rep.vendor_checked,
                rep.errors.len(),
                rep.warnings.len()
            );
            for w in &rep.warnings {
                eprintln!("WARN [{}] {}: {}", w.category, w.target, w.message);
            }
            for e in &rep.errors {
                eprintln!("ERROR [{}] {}: {}", e.category, e.target, e.message);
            }
            if !rep.errors.is_empty() {
                return Err(DepotError::Verification(format!(
                    "{} integrity or exact-case error(s) found",
                    rep.errors.len()
                )));
            }
        }
        Commands::Dell { action } => match action {
            DellCommands::Mark {
                archive,
                package,
                target,
                status,
                note,
            } => {
                let layout = ArchiveLayout::new(archive);
                let target_str = match target {
                    IdracTarget::Idrac7 => "idrac7",
                    IdracTarget::Idrac8 => "idrac8",
                    IdracTarget::Idrac9 => "idrac9",
                };
                let n = mark_dell_verification(
                    &layout,
                    &package,
                    target_str,
                    status.into(),
                    note.as_deref(),
                )?;
                if n == 0 {
                    return Err(DepotError::Config(format!(
                        "No Dell package in manifest matched '{package}'"
                    )));
                }
                println!("Updated verification status on {n} Dell package(s)");
            }
        },
        Commands::Iso { action } => match action {
            IsoCommands::Ingest {
                archive,
                file,
                category,
                title,
                tag,
                notes,
                no_inspect,
            } => {
                let layout = ArchiveLayout::new(archive);
                let rec = ingest_iso(
                    &layout,
                    &IsoIngestParams {
                        source_file: &file,
                        category: &category,
                        title: title.as_deref(),
                        hardware_tags: tag,
                        notes,
                        inspect_contents: !no_inspect,
                    },
                )?;
                println!(
                    "Ingested ISO {} ({} bytes, sha256={})",
                    rec.rel_path, rec.size_bytes, rec.sha256
                );
            }
            IsoCommands::Inspect { file } => {
                let info = inspect_iso_readonly(&file)?;
                println!("Volume ID: {:?}", info.volume_id);
                println!("System ID: {:?}", info.system_id);
                println!("Application ID: {:?}", info.application_id);
                println!(
                    "Discovered firmware files ({}):",
                    info.discovered_files.len()
                );
                for f in info.discovered_files {
                    println!("  - {f}");
                }
            }
        },
        Commands::Vendor { action } => match action {
            VendorCommands::Add {
                archive,
                file,
                vendor,
                model,
                version,
                category,
                hardware_id,
                notes,
            } => {
                let layout = ArchiveLayout::new(archive);
                let rec = add_vendor_firmware(
                    &layout,
                    &VendorAddParams {
                        source_file: &file,
                        vendor: &vendor,
                        model: &model,
                        category: &category,
                        version: &version,
                        hardware_ids: hardware_id,
                        notes,
                    },
                )?;
                println!(
                    "Added vendor firmware {} ({} bytes, sha256={})",
                    rec.rel_path, rec.size_bytes, rec.sha256
                );
            }
        },
        Commands::BuildUi { archive, profile } => {
            let layout = ArchiveLayout::new(archive);
            let loaded = match profile {
                Some(p) => Some(load_profile(&p)?),
                None => None,
            };
            let inv = build_catalog_ui(&layout, loaded.as_ref())?;
            println!(
                "Built catalog UI: dell={} isos={} vendors={} -> {}",
                inv.summary.dell_count,
                inv.summary.iso_count,
                inv.summary.vendor_count,
                layout.catalog_dir().join("index.html").display()
            );
        }
        Commands::Serve { archive, bind } => {
            serve_blocking(ServerConfig {
                bind,
                archive_root: archive,
            })?;
        }
        Commands::Healthcheck { bind } => {
            run_healthcheck(bind)?;
        }
        Commands::Demo { archive } => {
            let layout = ArchiveLayout::new(archive);
            let inv = populate_demo_archive(&layout)?;
            println!(
                "Populated demo archive at {} (dell={} isos={} vendors={})",
                layout.root().display(),
                inv.summary.dell_count,
                inv.summary.iso_count,
                inv.summary.vendor_count
            );
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
