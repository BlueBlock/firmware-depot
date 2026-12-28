//! Data models for fleet profiles, manifests, verification records, and unified catalog inventory.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Schema version for `fleet-profile.yaml` and archive manifests.
pub const SCHEMA_VERSION: u32 = 1;

/// Default Dell upstream catalog URL (only fetched when the user explicitly runs `sync`).
pub const DEFAULT_DELL_CATALOG_URL: &str = "https://downloads.dell.com/catalog/Catalog.xml.gz";

/// Default Dell DUP download base URL.
pub const DEFAULT_DELL_BASE_URL: &str = "https://downloads.dell.com";

/// Fleet profile describing exact Dell system IDs, PCI IDs, pinned overrides, and exclusions.
///
/// Stored privately outside the public repository so homelab-specific hardware lists and
/// identifiers stay separate from open-source code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetProfile {
    /// Schema version (currently `1`).
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,

    /// Optional human-readable profile name (e.g., `"Lab Fleet"`).
    #[serde(default)]
    pub profile_name: String,

    /// Upstream Dell catalog URL (defaults to `https://downloads.dell.com/catalog/Catalog.xml.gz`).
    #[serde(default = "default_catalog_url")]
    pub dell_catalog_url: String,

    /// Upstream Dell download base URL (defaults to `https://downloads.dell.com`).
    #[serde(default = "default_base_url")]
    pub dell_base_url: String,

    /// Allowed Dell package types (defaults to Windows DUPs `["LWXP", "LW64"]`).
    #[serde(default = "default_package_types")]
    pub allowed_package_types: Vec<String>,

    /// Exact Dell system ID rules (never fuzzy model names).
    #[serde(default)]
    pub systems: Vec<SystemRule>,

    /// Exact PCI vendor/device/subsystem ID rules.
    #[serde(default)]
    pub pci_devices: Vec<PciRule>,

    /// Explicit release IDs to include regardless of component-type filters.
    #[serde(default)]
    pub include_release_ids: Vec<String>,

    /// Explicit release IDs to exclude (e.g., repacks rejected by iDRAC8).
    #[serde(default)]
    pub exclude_release_ids: Vec<String>,

    /// Explicit relative catalog paths or filename substrings to exclude.
    #[serde(default)]
    pub exclude_paths: Vec<String>,

    /// Pinned known-good package overrides (supersede newer upstream repacks).
    #[serde(default)]
    pub pins: Vec<PinOverride>,
}

impl Default for FleetProfile {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            profile_name: String::new(),
            dell_catalog_url: DEFAULT_DELL_CATALOG_URL.to_string(),
            dell_base_url: DEFAULT_DELL_BASE_URL.to_string(),
            allowed_package_types: default_package_types(),
            systems: Vec::new(),
            pci_devices: Vec::new(),
            include_release_ids: Vec::new(),
            exclude_release_ids: Vec::new(),
            exclude_paths: Vec::new(),
            pins: Vec::new(),
        }
    }
}

/// Exact Dell `systemID` matching rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemRule {
    /// Exact Dell hexadecimal `systemID` from `Catalog.xml` (e.g., `"0619"`).
    pub system_id: String,

    /// Optional human-readable label (e.g., `"PowerEdge R730xd"`).
    #[serde(default)]
    pub label: String,

    /// Optional Dell `ComponentType` values to include for this system (empty = all system-level firmware such as BIOS/iDRAC/CPLD/Backplane/PSU).
    #[serde(default)]
    pub component_types: Vec<String>,

    /// Optional Dell `Category` codes or display names to include for this system (empty = all categories).
    #[serde(default)]
    pub categories: Vec<String>,

    /// Optional Dell `Category` codes or display names to exclude (e.g., `["AS", "SA"]` to skip OEM drive firmware).
    #[serde(default)]
    pub exclude_categories: Vec<String>,

    /// When `true`, only match components that do NOT require a specific PCI device unless also matched by `pci_devices`.
    #[serde(default = "default_true")]
    pub require_pci_match_for_cards: bool,
}

/// Exact PCI vendor/device/subsystem ID matching rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PciRule {
    /// 4-character hex PCI Vendor ID (e.g., `"8086"` or `"1000"`).
    pub vendor_id: String,

    /// 4-character hex PCI Device ID (e.g., `"154d"` or `"0097"`).
    pub device_id: String,

    /// Optional 4-character hex PCI Subsystem Vendor ID (e.g., `"1028"` or `"8086"`).
    #[serde(default)]
    pub sub_vendor_id: Option<String>,

    /// Optional 4-character hex PCI Subsystem Device ID (e.g., `"1f53"` or `"7b11"`).
    #[serde(default)]
    pub sub_device_id: Option<String>,

    /// Optional human-readable label (e.g., `"HBA330 Mini"`).
    #[serde(default)]
    pub label: String,

    /// Optional exact Dell `system_id` allowlist so 14G packages cannot match 13G systems.
    #[serde(default)]
    pub system_ids: Vec<String>,
}

/// Pinned known-good package override.
///
/// Used when a newer Dell repack drops hardware support (e.g., X520 dropped after 22.0.9)
/// or fails verification against iDRAC8's frozen certificate store.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinOverride {
    /// Unique identifier for this pin (e.g., `"x520-wttp6-22.0.9"`).
    pub id: String,

    /// Human-readable package name.
    pub name: String,

    /// Dell release ID (e.g., `"WTTP6"` or `"124X2"`).
    pub release_id: String,

    /// Version string (e.g., `"22.0.9"` or `"16.17.01.00"`).
    pub version: String,

    /// Relative path inside `dell/repo/` where the DUP should live (exact case!).
    pub repo_path: String,

    /// Optional direct download URL if the file is not already staged locally in `dell/pins/`.
    #[serde(default)]
    pub source_url: Option<String>,

    /// Optional local filename inside `<ARCHIVE_ROOT>/dell/pins/` to copy into `dell/repo/`.
    #[serde(default)]
    pub local_pin_file: Option<String>,

    /// Optional expected lowercase SHA-256 hex digest.
    #[serde(default)]
    pub sha256: Option<String>,

    /// Dell component type (e.g., `"FRMW"`, `"BIOS"`).
    #[serde(default = "default_frmw")]
    pub component_type: String,

    /// Optional Dell `componentID` (e.g., `"159"` for BIOS, `"25227"` for iDRAC/LC) used when
    /// synthesizing `<SupportedDevices>` for a pin pruned from Dell's current `Catalog.xml`.
    #[serde(default)]
    pub component_id: Option<String>,

    /// Dell category code (e.g., `"NI"`, `"SA"`, `"BI"`, `"ES"`).
    #[serde(default)]
    pub category: String,

    /// Dell package type (e.g., `"LW64"` or `"LWXP"`).
    #[serde(default = "default_lw64")]
    pub package_type: String,

    /// Dell system IDs this pinned package applies to.
    #[serde(default)]
    pub system_ids: Vec<String>,

    /// PCI IDs (`vendor:device` or `vendor:device:subvendor:subdevice`) this pin covers.
    #[serde(default)]
    pub pci_ids: Vec<String>,

    /// Component IDs or release IDs from upstream `Catalog.xml` that this pin supersedes.
    #[serde(default)]
    pub supersedes_release_ids: Vec<String>,

    /// PCI IDs for which this pin suppresses newer upstream catalog matches.
    #[serde(default)]
    pub supersedes_pci_ids: Vec<String>,

    /// Optional rationale note displayed in the offline HTML catalog.
    #[serde(default)]
    pub reason: String,

    /// Optional pre-known iDRAC7/8/9 verification notes.
    #[serde(default)]
    pub verification: VerificationMatrix,
}

/// Hardware/controller verification state for a firmware package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VerificationState {
    /// Not yet live-tested against this controller.
    #[default]
    Untested,
    /// Successfully accepted/flashed on this controller.
    Verified,
    /// Rejected by this controller (e.g., iDRAC8 frozen signing-certificate store).
    Rejected,
    /// Not applicable to this controller generation.
    Na,
}

/// Per-controller verification status recorded for a package.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VerificationMatrix {
    /// Verification status on Dell iDRAC7 (12G).
    #[serde(default)]
    pub idrac7: VerificationState,

    /// Verification status on Dell iDRAC8 (13G, frozen cert store).
    #[serde(default)]
    pub idrac8: VerificationState,

    /// Verification status on Dell iDRAC9 (14G+).
    #[serde(default)]
    pub idrac9: VerificationState,

    /// Free-form verification notes (e.g., firmware build, host generation, error seen).
    #[serde(default)]
    pub notes: String,
}

/// Pure-Rust PE Authenticode inspection result.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthenticodeReport {
    /// Whether an embedded PKCS#7 Authenticode signature table was found.
    pub present: bool,

    /// Digest algorithm recorded in `SpcIndirectDataContent` (`"sha256"`, `"sha1"`, etc.).
    #[serde(default)]
    pub digest_algorithm: Option<String>,

    /// Whether the computed PE Authenticode digest matches the signed digest in `SpcIndirectDataContent`.
    pub digest_match: bool,

    /// Extracted signer Common Name (`CN`), if present in embedded X.509 certs.
    #[serde(default)]
    pub signer_cn: Option<String>,

    /// Extracted signer Organization (`O`), if present.
    #[serde(default)]
    pub signer_org: Option<String>,

    /// Whether an embedded signing certificate identifies Dell (`Dell Inc` / `Dell Products` / `Dell Technologies`).
    pub dell_signer: bool,

    /// SHA-256 fingerprint of the matched signer certificate, if found.
    #[serde(default)]
    pub cert_thumbprint_sha256: Option<String>,

    /// Diagnostic detail or error note.
    #[serde(default)]
    pub note: String,
}

/// Manifest stored at `<ARCHIVE_ROOT>/dell/manifest.yaml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DellManifest {
    /// Schema version.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,

    /// RFC 3339 timestamp of the last sync/update.
    #[serde(default)]
    pub updated_at: String,

    /// Upstream catalog snapshot filename in `dell/upstream-snapshots/`, if any.
    #[serde(default)]
    pub catalog_snapshot: Option<String>,

    /// Archived and pinned Dell DUP records.
    #[serde(default)]
    pub packages: Vec<DellPackageRecord>,
}

impl Default for DellManifest {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            updated_at: String::new(),
            catalog_snapshot: None,
            packages: Vec::new(),
        }
    }
}

/// Single archived Dell DUP record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DellPackageRecord {
    /// Dell release ID (e.g., `"WTTP6"`, `"124X2"`, `"VWF72"`).
    pub release_id: String,

    /// Human-readable component name.
    pub name: String,

    /// Vendor version string.
    pub version: String,

    /// Dell package version / build string (if distinct).
    #[serde(default)]
    pub dell_version: String,

    /// Dell component type code (e.g., `"FRMW"`, `"BIOS"`).
    #[serde(default)]
    pub component_type: String,

    /// Dell category display or code (e.g., `"Network"`, `"BIOS"`, `"SAS RAID"`).
    #[serde(default)]
    pub category: String,

    /// Package type (`"LW64"`, `"LWXP"`, etc.).
    #[serde(default)]
    pub package_type: String,

    /// Exact-case relative path under `<ARCHIVE_ROOT>/dell/repo/` (forward slashes).
    pub repo_path: String,

    /// Source URL (upstream Dell URL or `"local-pin"`).
    #[serde(default)]
    pub source_url: String,

    /// File size in bytes.
    pub size_bytes: u64,

    /// Lowercase SHA-256 hex digest of the archived `.EXE`.
    pub sha256: String,

    /// Whether this entry came from a pinned override.
    #[serde(default)]
    pub pinned: bool,

    /// Optional pin ID / rationale when `pinned == true`.
    #[serde(default)]
    pub pin_reason: String,

    /// Exact Dell `systemID` values supported/matched.
    #[serde(default)]
    pub system_ids: Vec<String>,

    /// Exact PCI IDs (`vendor:device` or `vendor:device:subvendor:subdevice`).
    #[serde(default)]
    pub pci_ids: Vec<String>,

    /// Matched rule labels from the fleet profile.
    #[serde(default)]
    pub matched_rules: Vec<String>,

    /// Authenticode inspection report.
    #[serde(default)]
    pub authenticode: AuthenticodeReport,

    /// Per-controller verification status (iDRAC7/8/9).
    #[serde(default)]
    pub verification: VerificationMatrix,

    /// Raw `<SoftwareComponent>...</SoftwareComponent>` XML snippet preserved for trimmed `Catalog.xml` output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_component_xml: Option<String>,
}

/// Manifest stored at `<ARCHIVE_ROOT>/isos/manifest.yaml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsoManifest {
    /// Schema version.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,

    /// RFC 3339 timestamp of the last update.
    #[serde(default)]
    pub updated_at: String,

    /// Archived legacy ISO records.
    #[serde(default)]
    pub isos: Vec<IsoRecord>,
}

impl Default for IsoManifest {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            updated_at: String::new(),
            isos: Vec::new(),
        }
    }
}

/// Single archived legacy bootable ISO record (original file never modified).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsoRecord {
    /// Unique slug or identifier.
    pub id: String,

    /// Display title.
    pub title: String,

    /// Category directory (`"dell-legacy"` or `"other-hardware"`).
    pub category: String,

    /// Exact-case relative path under `<ARCHIVE_ROOT>/isos/` (forward slashes).
    pub rel_path: String,

    /// File size in bytes.
    pub size_bytes: u64,

    /// Lowercase SHA-256 hex digest.
    pub sha256: String,

    /// ISO9660 volume identifier (if ISO9660 PVD was readable).
    #[serde(default)]
    pub volume_id: Option<String>,

    /// ISO9660 application/system metadata.
    #[serde(default)]
    pub application_id: Option<String>,

    /// Hardware tags (e.g., `["PowerEdge R720xd", "12G"]`).
    #[serde(default)]
    pub hardware_tags: Vec<String>,

    /// Optional read-only list of firmware/DUP filenames discovered inside the ISO.
    #[serde(default)]
    pub discovered_files: Vec<String>,

    /// Notes about boot behavior or provenance.
    #[serde(default)]
    pub notes: String,

    /// RFC 3339 ingest timestamp.
    #[serde(default)]
    pub ingested_at: String,
}

/// Manifest stored at `<ARCHIVE_ROOT>/vendors/manifest.yaml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VendorManifest {
    /// Schema version.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,

    /// RFC 3339 timestamp of the last update.
    #[serde(default)]
    pub updated_at: String,

    /// Non-Dell firmware records.
    #[serde(default)]
    pub packages: Vec<VendorRecord>,
}

impl Default for VendorManifest {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            updated_at: String::new(),
            packages: Vec::new(),
        }
    }
}

/// Single non-Dell firmware archive record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VendorRecord {
    /// Unique identifier.
    pub id: String,

    /// Vendor display name (e.g., `"Intel"`, `"Broadcom"`, `"Supermicro"`).
    pub vendor: String,

    /// Hardware model (e.g., `"X520-DA2"`, `"CRS326-24G"`).
    pub model: String,

    /// Category (`"network"`, `"bios"`, `"nic"`, `"hba"`, `"drive"`, `"bmc"`, `"other"`).
    pub category: String,

    /// Firmware version.
    pub version: String,

    /// Exact-case relative path under `<ARCHIVE_ROOT>/vendors/` (forward slashes).
    pub rel_path: String,

    /// File size in bytes.
    pub size_bytes: u64,

    /// Lowercase SHA-256 hex digest.
    pub sha256: String,

    /// Optional PCI IDs or hardware identifiers.
    #[serde(default)]
    pub hardware_ids: Vec<String>,

    /// Optional source URL or notes.
    #[serde(default)]
    pub notes: String,

    /// RFC 3339 timestamp when added.
    #[serde(default)]
    pub added_at: String,
}

/// Unified inventory JSON written to `<ARCHIVE_ROOT>/catalog/inventory.json` and embedded into `catalog/index.html`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnifiedInventory {
    /// Schema version.
    pub schema_version: u32,

    /// RFC 3339 generation timestamp.
    pub generated_at: String,

    /// Tool version that generated the catalog.
    pub generator_version: String,

    /// Summary statistics.
    pub summary: InventorySummary,

    /// Dell DUP entries (without raw XML blobs to keep UI payload lean).
    pub dell_packages: Vec<DellPackageSummary>,

    /// Legacy ISO entries.
    pub isos: Vec<IsoRecord>,

    /// Non-Dell vendor firmware entries.
    pub vendor_packages: Vec<VendorRecord>,

    /// Optional system ID -> label map for display convenience.
    #[serde(default)]
    pub system_labels: BTreeMap<String, String>,
}

/// Summary counters for the offline catalog UI.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InventorySummary {
    /// Total Dell DUPs archived.
    pub dell_count: usize,
    /// Total legacy ISOs archived.
    pub iso_count: usize,
    /// Total non-Dell vendor packages archived.
    pub vendor_count: usize,
    /// Total archived bytes across all categories.
    pub total_bytes: u64,
    /// Dell DUPs marked `verified` on iDRAC7 or iDRAC8.
    pub idrac_verified_count: usize,
    /// Dell DUPs marked `rejected` on iDRAC7 or iDRAC8.
    pub idrac_rejected_count: usize,
    /// Dell DUPs that are pinned known-good overrides.
    pub pinned_count: usize,
}

/// Compact Dell package entry for `inventory.json` and `catalog/index.html`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DellPackageSummary {
    /// Dell release ID.
    pub release_id: String,
    /// Component name.
    pub name: String,
    /// Vendor version string.
    pub version: String,
    /// Dell version string.
    pub dell_version: String,
    /// Component type code.
    pub component_type: String,
    /// Category label.
    pub category: String,
    /// Package type (`LW64`, `LWXP`).
    pub package_type: String,
    /// Relative path inside `dell/repo/`.
    pub repo_path: String,
    /// Relative link from `catalog/index.html` (e.g. `../dell/repo/...`).
    pub href: String,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Lowercase SHA-256 hex digest.
    pub sha256: String,
    /// Whether entry is a pinned override.
    pub pinned: bool,
    /// Pin rationale note.
    pub pin_reason: String,
    /// Supported/matched Dell `systemID`s.
    pub system_ids: Vec<String>,
    /// Supported/matched PCI IDs.
    pub pci_ids: Vec<String>,
    /// Matched rule labels.
    pub matched_rules: Vec<String>,
    /// Authenticode inspection report.
    pub authenticode: AuthenticodeReport,
    /// Per-controller verification matrix.
    pub verification: VerificationMatrix,
}

impl From<&DellPackageRecord> for DellPackageSummary {
    fn from(r: &DellPackageRecord) -> Self {
        Self {
            release_id: r.release_id.clone(),
            name: r.name.clone(),
            version: r.version.clone(),
            dell_version: r.dell_version.clone(),
            component_type: r.component_type.clone(),
            category: r.category.clone(),
            package_type: r.package_type.clone(),
            repo_path: r.repo_path.clone(),
            href: format!("../dell/repo/{}", r.repo_path.trim_start_matches('/')),
            size_bytes: r.size_bytes,
            sha256: r.sha256.clone(),
            pinned: r.pinned,
            pin_reason: r.pin_reason.clone(),
            system_ids: r.system_ids.clone(),
            pci_ids: r.pci_ids.clone(),
            matched_rules: r.matched_rules.clone(),
            authenticode: r.authenticode.clone(),
            verification: r.verification.clone(),
        }
    }
}

fn default_schema_version() -> u32 {
    SCHEMA_VERSION
}

fn default_catalog_url() -> String {
    DEFAULT_DELL_CATALOG_URL.to_string()
}

fn default_base_url() -> String {
    DEFAULT_DELL_BASE_URL.to_string()
}

fn default_package_types() -> Vec<String> {
    vec!["LWXP".to_string(), "LW64".to_string()]
}

fn default_true() -> bool {
    true
}

fn default_frmw() -> String {
    "FRMW".to_string()
}

fn default_lw64() -> String {
    "LW64".to_string()
}
