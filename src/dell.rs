//! Dell `Catalog.xml.gz` (UTF-16) parser, exact SystemID/PCI-ID matcher, pinned-override sync,
//! offline verifier, and trimmed `Catalog.xml` generator.

use crate::archive::{
    ArchiveLayout, hex_lower, join_rel_path, normalize_rel_path, now_rfc3339, replace_file_atomic,
    sha256_file, verify_exact_case_on_disk,
};
use crate::authenticode::inspect_pe_authenticode;
use crate::error::{DepotError, Result};
use crate::model::{
    DellManifest, DellPackageRecord, FleetProfile, PciRule, PinOverride, SystemRule,
    VerificationMatrix, VerificationState,
};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use quick_xml::Reader;
use quick_xml::XmlVersion;
use quick_xml::escape::unescape as xml_unescape;
use quick_xml::events::{BytesStart, Event};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Parsed `<SoftwareComponent>` entry from Dell's `Catalog.xml`.
#[derive(Debug, Clone)]
pub struct CatalogComponent {
    /// Relative path from Dell's `path` attribute (exact case).
    pub path: String,
    /// Dell release ID (`releaseID`).
    pub release_id: String,
    /// Vendor version (`vendorVersion`).
    pub vendor_version: String,
    /// Dell version (`dellVersion`).
    pub dell_version: String,
    /// Package type (`LWXP`, `LW64`, `LLXP`, etc.).
    pub package_type: String,
    /// Declared byte size.
    pub size_bytes: u64,
    /// Human-readable display name.
    pub name: String,
    /// Component type value (`FRMW`, `BIOS`, `DRVR`, etc.).
    pub component_type: String,
    /// Category code attribute (`BI`, `NI`, `AS`, `SA`, `SE`, `SF`, etc.).
    pub category_code: String,
    /// Category display label.
    pub category: String,
    /// Normalized uppercase Dell `systemID` values (e.g., `"0619"`).
    pub system_ids: BTreeSet<String>,
    /// Normalized lowercase PCI tuples `(vendor, device, sub_vendor, sub_device)`.
    pub pci_devices: Vec<PciTuple>,
    /// Exact `<SoftwareComponent>...</SoftwareComponent>` XML snippet for faithful re-emission.
    pub raw_xml: String,
}

/// Normalized PCI identifier tuple extracted from `<PCIInfo>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PciTuple {
    /// 4-hex lowercase vendor ID.
    pub vendor_id: String,
    /// 4-hex lowercase device ID.
    pub device_id: String,
    /// Optional 4-hex lowercase subsystem vendor ID.
    pub sub_vendor_id: Option<String>,
    /// Optional 4-hex lowercase subsystem device ID.
    pub sub_device_id: Option<String>,
}

impl PciTuple {
    /// Formats as `vendor:device` or `vendor:device:subvendor:subdevice`.
    pub fn to_colon_string(&self) -> String {
        match (&self.sub_vendor_id, &self.sub_device_id) {
            (Some(sv), Some(sd)) => {
                format!("{}:{}:{}:{}", self.vendor_id, self.device_id, sv, sd)
            }
            _ => format!("{}:{}", self.vendor_id, self.device_id),
        }
    }
}

/// Options controlling `sync_dell`.
#[derive(Debug, Clone)]
pub struct SyncOptions {
    /// Optional local `Catalog.xml` or `Catalog.xml.gz` path to use instead of downloading from Dell.
    pub catalog_file: Option<PathBuf>,
    /// When `true`, parse/match/plan only without downloading DUPs or writing files.
    pub dry_run: bool,
    /// Skip network downloads even for missing DUPs (useful for offline testing / pin-only rebuilds).
    pub offline: bool,
    /// HTTP timeout in seconds per request.
    pub timeout_secs: u64,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            catalog_file: None,
            dry_run: false,
            offline: false,
            timeout_secs: 180,
        }
    }
}

/// Summary returned by `sync_dell`.
#[derive(Debug, Clone, Default)]
pub struct SyncReport {
    /// Total `<SoftwareComponent>` entries parsed from catalog.
    pub total_catalog_components: usize,
    /// Components matched by exact `system_id` / `pci_devices` rules.
    pub matched_components: usize,
    /// Pinned overrides applied.
    pub pinned_applied: usize,
    /// Packages downloaded during this run.
    pub downloaded: usize,
    /// Existing verified packages reused without re-downloading.
    pub reused: usize,
    /// Packages skipped (e.g., dry-run or offline missing file).
    pub skipped: usize,
    /// Planned entries printed during `--dry-run` (`"[pin]" / "[match] ..."`).
    pub planned_entries: Vec<String>,
    /// Warnings generated during sync (e.g., missing pin file, superseded repacks).
    pub warnings: Vec<String>,
}

/// Decodes UTF-16LE, UTF-16BE, or UTF-8 bytes (optionally gzip-compressed) into a UTF-8 `String`.
pub fn decode_catalog_bytes(raw: &[u8]) -> Result<String> {
    let bytes = if raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
        let mut decoder = GzDecoder::new(raw);
        let mut out = Vec::new();
        decoder.read_to_end(&mut out)?;
        out
    } else {
        raw.to_vec()
    };

    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        decode_utf16(&bytes[2..], false)
    } else if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        decode_utf16(&bytes[2..], true)
    } else if looks_like_utf16_le(&bytes) {
        decode_utf16(&bytes, false)
    } else if looks_like_utf16_be(&bytes) {
        decode_utf16(&bytes, true)
    } else {
        let slice = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            &bytes[3..]
        } else {
            &bytes[..]
        };
        Ok(String::from_utf8_lossy(slice).into_owned())
    }
}

/// Encodes a UTF-8 string into UTF-16LE with BOM (`0xFF 0xFE`) for Dell iDRAC/Lifecycle Controller.
pub fn encode_utf16le_bom(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + text.len() * 2);
    out.push(0xFF);
    out.push(0xFE);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn looks_like_utf16_le(bytes: &[u8]) -> bool {
    bytes.len() >= 4
        && bytes[0] == b'<'
        && bytes[1] == 0
        && (bytes[2] == b'?' || bytes[2] == b'M')
        && bytes[3] == 0
}

fn looks_like_utf16_be(bytes: &[u8]) -> bool {
    bytes.len() >= 4
        && bytes[0] == 0
        && bytes[1] == b'<'
        && bytes[2] == 0
        && (bytes[3] == b'?' || bytes[3] == b'M')
}

fn decode_utf16(bytes: &[u8], big_endian: bool) -> Result<String> {
    let iter = bytes.chunks_exact(2).map(|pair| {
        if big_endian {
            u16::from_be_bytes([pair[0], pair[1]])
        } else {
            u16::from_le_bytes([pair[0], pair[1]])
        }
    });
    let mut out = String::with_capacity(bytes.len() / 2);
    for ch in char::decode_utf16(iter) {
        out.push(ch.unwrap_or('\u{FFFD}'));
    }
    Ok(out)
}

/// Parses Dell `Catalog.xml` UTF-8 text into structured [`CatalogComponent`] records while
/// preserving each `<SoftwareComponent>...</SoftwareComponent>` XML block verbatim.
pub fn parse_dell_catalog_xml(xml: &str) -> Result<Vec<CatalogComponent>> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut components = Vec::new();
    let mut in_prerequisites = false;
    let mut in_component = false;
    let mut comp_start_pos: usize = 0;

    let mut cur_path = String::new();
    let mut cur_release_id = String::new();
    let mut cur_vendor_ver = String::new();
    let mut cur_dell_ver = String::new();
    let mut cur_pkg_type = String::new();
    let mut cur_size: u64 = 0;
    let mut cur_name = String::new();
    let mut cur_comp_type = String::new();
    let mut cur_category_code = String::new();
    let mut cur_category = String::new();
    let mut cur_systems = BTreeSet::new();
    let mut cur_pcis: Vec<PciTuple> = Vec::new();

    let mut in_name = false;
    let mut in_name_display = false;
    let mut in_category = false;
    let mut in_category_display = false;

    loop {
        let pos_before = reader.buffer_position() as usize;
        match reader.read_event()? {
            Event::Start(ref e) => {
                let name_q = e.name();
                let tag = local_name_str(name_q.as_ref());
                if tag == "Prerequisites" {
                    in_prerequisites = true;
                } else if !in_prerequisites && tag == "SoftwareComponent" {
                    in_component = true;
                    comp_start_pos = pos_before;
                    cur_path = get_attr(e, "path")?.unwrap_or_default();
                    cur_release_id = get_attr(e, "releaseID")?.unwrap_or_default();
                    cur_vendor_ver = get_attr(e, "vendorVersion")?.unwrap_or_default();
                    cur_dell_ver = get_attr(e, "dellVersion")?.unwrap_or_default();
                    cur_pkg_type = get_attr(e, "packageType")?.unwrap_or_default();
                    cur_size = get_attr(e, "size")?
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    cur_name.clear();
                    cur_comp_type.clear();
                    cur_category_code.clear();
                    cur_category.clear();
                    cur_systems.clear();
                    cur_pcis.clear();
                } else if in_component {
                    match tag {
                        "Name" => in_name = true,
                        "Display" if in_name => in_name_display = true,
                        "Category" => {
                            in_category = true;
                            if let Some(val) = get_attr(e, "value")? {
                                cur_category_code = val.clone();
                                if cur_category.is_empty() {
                                    cur_category = val;
                                }
                            }
                        }
                        "Display" if in_category => in_category_display = true,
                        "ComponentType" => {
                            if let Some(val) = get_attr(e, "value")? {
                                cur_comp_type = val;
                            }
                        }
                        "Model" => {
                            if let Some(sid) = get_attr(e, "systemID")? {
                                let norm = normalize_hex_upper(&sid);
                                if !norm.is_empty() {
                                    cur_systems.insert(norm);
                                }
                            }
                        }
                        "PCIInfo" => {
                            if let Some(tuple) = parse_pci_attrs(e)? {
                                if !cur_pcis.contains(&tuple) {
                                    cur_pcis.push(tuple);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            Event::Empty(ref e) => {
                if in_component {
                    let name_q = e.name();
                    let tag = local_name_str(name_q.as_ref());
                    match tag {
                        "ComponentType" => {
                            if let Some(val) = get_attr(e, "value")? {
                                cur_comp_type = val;
                            }
                        }
                        "Category" => {
                            if let Some(val) = get_attr(e, "value")? {
                                cur_category_code = val.clone();
                                if cur_category.is_empty() {
                                    cur_category = val;
                                }
                            }
                        }
                        "Model" => {
                            if let Some(sid) = get_attr(e, "systemID")? {
                                let norm = normalize_hex_upper(&sid);
                                if !norm.is_empty() {
                                    cur_systems.insert(norm);
                                }
                            }
                        }
                        "PCIInfo" => {
                            if let Some(tuple) = parse_pci_attrs(e)? {
                                if !cur_pcis.contains(&tuple) {
                                    cur_pcis.push(tuple);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            Event::Text(ref e) => {
                if in_component && (in_name_display || in_category_display) {
                    let raw_text = e.xml_content(XmlVersion::default()).unwrap_or_default();
                    let text = match xml_unescape(&raw_text) {
                        Ok(s) => s.trim().to_string(),
                        Err(_) => raw_text.trim().to_string(),
                    };
                    if !text.is_empty() {
                        if in_name_display && cur_name.is_empty() {
                            cur_name = text;
                        } else if in_category_display {
                            cur_category = text;
                        }
                    }
                }
            }
            Event::CData(ref e) => {
                if in_component && (in_name_display || in_category_display) {
                    let text = String::from_utf8_lossy(e.as_ref()).trim().to_string();
                    if !text.is_empty() {
                        if in_name_display && cur_name.is_empty() {
                            cur_name = text;
                        } else if in_category_display {
                            cur_category = text;
                        }
                    }
                }
            }
            Event::End(ref e) => {
                let name_q = e.name();
                let tag = local_name_str(name_q.as_ref());
                if tag == "Prerequisites" {
                    in_prerequisites = false;
                } else if tag == "SoftwareComponent" && in_component {
                    let end_pos = reader.buffer_position() as usize;
                    let raw_xml = xml
                        .get(comp_start_pos..end_pos)
                        .unwrap_or_default()
                        .to_string();
                    if !cur_path.is_empty() {
                        components.push(CatalogComponent {
                            path: cur_path.clone(),
                            release_id: cur_release_id.clone(),
                            vendor_version: cur_vendor_ver.clone(),
                            dell_version: cur_dell_ver.clone(),
                            package_type: cur_pkg_type.clone(),
                            size_bytes: cur_size,
                            name: if cur_name.is_empty() {
                                cur_release_id.clone()
                            } else {
                                cur_name.clone()
                            },
                            component_type: cur_comp_type.clone(),
                            category_code: cur_category_code.clone(),
                            category: cur_category.clone(),
                            system_ids: cur_systems.clone(),
                            pci_devices: cur_pcis.clone(),
                            raw_xml,
                        });
                    }
                    in_component = false;
                    in_name = false;
                    in_name_display = false;
                    in_category = false;
                    in_category_display = false;
                } else if in_component {
                    match tag {
                        "Name" => {
                            in_name = false;
                            in_name_display = false;
                        }
                        "Display" => {
                            in_name_display = false;
                            in_category_display = false;
                        }
                        "Category" => {
                            in_category = false;
                            in_category_display = false;
                        }
                        _ => {}
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }

    Ok(components)
}

fn local_name_str(raw: &[u8]) -> &str {
    let s = std::str::from_utf8(raw).unwrap_or("");
    match s.rsplit_once(':') {
        Some((_, local)) => local,
        None => s,
    }
}

fn get_attr(e: &BytesStart<'_>, name: &str) -> Result<Option<String>> {
    for attr in e.attributes() {
        let attr = attr?;
        if attr.key.as_ref() == name.as_bytes() {
            return Ok(Some(
                attr.normalized_value(XmlVersion::default())?.into_owned(),
            ));
        }
    }
    Ok(None)
}

fn parse_pci_attrs(e: &BytesStart<'_>) -> Result<Option<PciTuple>> {
    let Some(vendor) = get_attr(e, "vendorID")? else {
        return Ok(None);
    };
    let Some(device) = get_attr(e, "deviceID")? else {
        return Ok(None);
    };
    let vendor_id = normalize_hex_lower(&vendor);
    let device_id = normalize_hex_lower(&device);
    if vendor_id.is_empty() || device_id.is_empty() {
        return Ok(None);
    }
    let sub_vendor_id = get_attr(e, "subVendorID")?
        .map(|s| normalize_hex_lower(&s))
        .filter(|s| !s.is_empty());
    let sub_device_id = get_attr(e, "subDeviceID")?
        .map(|s| normalize_hex_lower(&s))
        .filter(|s| !s.is_empty());

    Ok(Some(PciTuple {
        vendor_id,
        device_id,
        sub_vendor_id,
        sub_device_id,
    }))
}

fn normalize_hex_upper(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .to_ascii_uppercase()
}

fn normalize_hex_lower(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .to_ascii_lowercase()
}

/// Evaluates whether a [`CatalogComponent`] matches a [`FleetProfile`] using exact SystemID,
/// exact PCI IDs, explicit includes, explicit exclusions, and pin-superseding rules.
///
/// Returns the list of matched rule labels if included, or `None` if excluded/unmatched.
pub fn match_component(comp: &CatalogComponent, profile: &FleetProfile) -> Option<Vec<String>> {
    // 1. Package type allowlist (e.g., LWXP, LW64 Windows DUPs)
    if !profile.allowed_package_types.is_empty()
        && !profile
            .allowed_package_types
            .iter()
            .any(|t| t.eq_ignore_ascii_case(&comp.package_type))
    {
        return None;
    }

    // 2. Explicit exclusions take top precedence
    if profile
        .exclude_release_ids
        .iter()
        .any(|id| id.eq_ignore_ascii_case(&comp.release_id))
    {
        return None;
    }
    if profile
        .exclude_paths
        .iter()
        .any(|pat| !pat.is_empty() && comp.path.contains(pat))
    {
        return None;
    }

    // 3. Superseded by a pinned build override?
    for pin in &profile.pins {
        if pin
            .supersedes_release_ids
            .iter()
            .any(|id| id.eq_ignore_ascii_case(&comp.release_id))
        {
            return None;
        }
        if !pin.supersedes_pci_ids.is_empty() && !comp.pci_devices.is_empty() {
            for sup_pci in &pin.supersedes_pci_ids {
                if comp
                    .pci_devices
                    .iter()
                    .any(|p| pci_matches_pattern(p, sup_pci))
                {
                    return None;
                }
            }
        }
    }

    let mut matched = Vec::new();

    // 4. Explicit release_id allowlist
    if profile
        .include_release_ids
        .iter()
        .any(|id| id.eq_ignore_ascii_case(&comp.release_id))
    {
        matched.push(format!("release:{}", comp.release_id));
    }

    // 5. Exact PCI ID matching (with optional system_ids scope to block 14G cross-matches)
    for rule in &profile.pci_devices {
        if pci_rule_matches(comp, rule) {
            let label = if rule.label.is_empty() {
                format!("pci:{}:{}", rule.vendor_id, rule.device_id)
            } else {
                format!("pci:{}", rule.label)
            };
            if !matched.contains(&label) {
                matched.push(label);
            }
        }
    }

    // 6. Exact SystemID matching
    for rule in &profile.systems {
        if system_rule_matches(comp, rule) {
            let label = if rule.label.is_empty() {
                format!("system:{}", rule.system_id)
            } else {
                format!("system:{}", rule.label)
            };
            if !matched.contains(&label) {
                matched.push(label);
            }
        }
    }

    if matched.is_empty() {
        None
    } else {
        Some(matched)
    }
}

fn system_rule_matches(comp: &CatalogComponent, rule: &SystemRule) -> bool {
    let want_id = normalize_hex_upper(&rule.system_id);
    if !comp.system_ids.contains(&want_id) {
        return false;
    }
    if rule.require_pci_match_for_cards && !comp.pci_devices.is_empty() {
        return false;
    }
    if !rule.component_types.is_empty()
        && !rule
            .component_types
            .iter()
            .any(|ct| ct.eq_ignore_ascii_case(&comp.component_type))
    {
        return false;
    }
    if !rule.categories.is_empty()
        && !rule.categories.iter().any(|c| {
            c.eq_ignore_ascii_case(&comp.category) || c.eq_ignore_ascii_case(&comp.category_code)
        })
    {
        return false;
    }
    if rule.exclude_categories.iter().any(|c| {
        c.eq_ignore_ascii_case(&comp.category) || c.eq_ignore_ascii_case(&comp.category_code)
    }) {
        return false;
    }
    true
}

fn pci_rule_matches(comp: &CatalogComponent, rule: &PciRule) -> bool {
    if !rule.system_ids.is_empty() && !comp.system_ids.is_empty() {
        let sys_ok = rule
            .system_ids
            .iter()
            .any(|sid| comp.system_ids.contains(&normalize_hex_upper(sid)));
        if !sys_ok {
            return false;
        }
    }

    let want_v = normalize_hex_lower(&rule.vendor_id);
    let want_d = normalize_hex_lower(&rule.device_id);
    let want_sv = rule.sub_vendor_id.as_deref().map(normalize_hex_lower);
    let want_sd = rule.sub_device_id.as_deref().map(normalize_hex_lower);

    comp.pci_devices.iter().any(|p| {
        if p.vendor_id != want_v || p.device_id != want_d {
            return false;
        }
        if let Some(ref sv) = want_sv {
            if p.sub_vendor_id.as_deref() != Some(sv.as_str()) {
                return false;
            }
        }
        if let Some(ref sd) = want_sd {
            if p.sub_device_id.as_deref() != Some(sd.as_str()) {
                return false;
            }
        }
        true
    })
}

fn pci_matches_pattern(pci: &PciTuple, pattern: &str) -> bool {
    let parts: Vec<String> = pattern.split(':').map(normalize_hex_lower).collect();
    match parts.as_slice() {
        [v, d] => pci.vendor_id == *v && pci.device_id == *d,
        [v, d, sv, sd] => {
            pci.vendor_id == *v
                && pci.device_id == *d
                && pci.sub_vendor_id.as_deref() == Some(sv.as_str())
                && pci.sub_device_id.as_deref() == Some(sd.as_str())
        }
        _ => false,
    }
}

/// Loads `<ARCHIVE_ROOT>/dell/manifest.yaml`, returning an empty manifest if absent.
pub fn load_dell_manifest(layout: &ArchiveLayout) -> Result<DellManifest> {
    let path = layout.dell_manifest_path();
    if !path.exists() {
        return Ok(DellManifest::default());
    }
    let text = fs::read_to_string(&path)?;
    Ok(serde_yaml_ng::from_str(&text)?)
}

/// Saves `<ARCHIVE_ROOT>/dell/manifest.yaml` atomically via `_staging/`.
pub fn save_dell_manifest(layout: &ArchiveLayout, manifest: &DellManifest) -> Result<()> {
    let yaml = serde_yaml_ng::to_string(manifest)?;
    layout.write_atomic(&layout.dell_manifest_path(), yaml.as_bytes())
}

/// Runs an explicitly user-triggered Dell catalog sync, applying exact matching, pinned overrides,
/// SHA-256 + Authenticode verification, and trimmed `Catalog.xml` / `Catalog.xml.gz` generation.
pub fn sync_dell(
    layout: &ArchiveLayout,
    profile: &FleetProfile,
    opts: &SyncOptions,
) -> Result<SyncReport> {
    if !opts.dry_run {
        layout.ensure_dirs()?;
    }

    let existing_manifest = load_dell_manifest(layout).unwrap_or_default();
    let existing_verifications = index_existing_verifications(&existing_manifest);

    // 1. Acquire raw catalog bytes (local file or explicit download from Dell).
    let (raw_catalog_bytes, snapshot_name) = if let Some(ref local_path) = opts.catalog_file {
        let bytes = fs::read(local_path)?;
        let fname = local_path
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.to_string());
        (bytes, fname)
    } else if opts.offline {
        return Err(DepotError::Config(
            "offline sync requires --catalog-file pointing to a local Catalog.xml or Catalog.xml.gz"
                .to_string(),
        ));
    } else {
        let bytes = download_bytes(&profile.dell_catalog_url, opts.timeout_secs)?;
        let ts = now_rfc3339().replace(':', "-");
        let snap = format!("Catalog-{ts}.xml.gz");
        if !opts.dry_run {
            layout.write_atomic(&layout.dell_snapshots_dir().join(&snap), &bytes)?;
        }
        (bytes, Some(snap))
    };

    let xml_text = decode_catalog_bytes(&raw_catalog_bytes)?;
    let catalog_components = parse_dell_catalog_xml(&xml_text)?;

    let mut report = SyncReport {
        total_catalog_components: catalog_components.len(),
        ..Default::default()
    };

    let mut final_records: Vec<DellPackageRecord> = Vec::new();
    let mut seen_repo_paths: BTreeSet<String> = BTreeSet::new();

    // 2. Process pinned overrides first so they take priority.
    for pin in &profile.pins {
        let repo_path = normalize_rel_path(&pin.repo_path)?;
        if !seen_repo_paths.insert(repo_path.clone()) {
            report
                .warnings
                .push(format!("Duplicate pinned repo_path skipped: {repo_path}"));
            continue;
        }
        let target_file = join_rel_path(&layout.dell_repo_dir(), &repo_path)?;
        let maybe_catalog_xml = catalog_components
            .iter()
            .find(|c| normalize_rel_path(&c.path).ok().as_deref() == Some(repo_path.as_str()))
            .or_else(|| {
                catalog_components
                    .iter()
                    .find(|c| c.release_id.eq_ignore_ascii_case(&pin.release_id))
            })
            .map(|c| c.raw_xml.clone());

        if opts.dry_run {
            report.planned_entries.push(format!(
                "[pin]   {} v{} ({}) -> {}",
                pin.release_id, pin.version, pin.category, repo_path
            ));
            report.pinned_applied += 1;
            continue;
        }

        let source_desc = stage_pinned_file(layout, pin, &target_file, opts, &mut report)?;
        let Some(source_url) = source_desc else {
            report.skipped += 1;
            continue;
        };

        let (size_bytes, sha256) = sha256_file(&target_file)?;
        if let Some(ref expected) = pin.sha256 {
            if !expected.eq_ignore_ascii_case(&sha256) {
                return Err(DepotError::Verification(format!(
                    "Pinned package {} SHA-256 mismatch: expected {}, got {}",
                    pin.id, expected, sha256
                )));
            }
        }
        let authenticode = inspect_pe_authenticode(&target_file)?;
        let verification = existing_verifications
            .get(&(pin.release_id.clone(), sha256.clone()))
            .or_else(|| existing_verifications.get(&(repo_path.clone(), sha256.clone())))
            .cloned()
            .unwrap_or_else(|| pin.verification.clone());

        let raw_component_xml = maybe_catalog_xml
            .map(|xml| rewrite_pinned_component_xml(&xml, pin, &repo_path, size_bytes, &sha256))
            .or_else(|| {
                Some(synthesize_component_xml(
                    pin, &repo_path, size_bytes, &sha256,
                ))
            });

        final_records.push(DellPackageRecord {
            release_id: pin.release_id.clone(),
            name: pin.name.clone(),
            version: pin.version.clone(),
            dell_version: pin.version.clone(),
            component_type: pin.component_type.clone(),
            category: pin.category.clone(),
            package_type: pin.package_type.clone(),
            repo_path,
            source_url,
            size_bytes,
            sha256,
            pinned: true,
            pin_reason: pin.reason.clone(),
            system_ids: pin
                .system_ids
                .iter()
                .map(|s| normalize_hex_upper(s))
                .collect(),
            pci_ids: pin.pci_ids.iter().map(|s| s.to_ascii_lowercase()).collect(),
            matched_rules: vec![format!("pin:{}", pin.id)],
            authenticode,
            verification,
            raw_component_xml,
        });
        report.pinned_applied += 1;
    }

    // 3. Process exact-matched upstream catalog components.
    for comp in &catalog_components {
        let Some(matched_rules) = match_component(comp, profile) else {
            continue;
        };
        report.matched_components += 1;

        let repo_path = normalize_rel_path(&comp.path)?;
        if !seen_repo_paths.insert(repo_path.clone()) {
            continue;
        }
        let target_file = join_rel_path(&layout.dell_repo_dir(), &repo_path)?;
        let download_url = format!(
            "{}/{}",
            profile.dell_base_url.trim_end_matches('/'),
            repo_path
        );

        if opts.dry_run {
            report.planned_entries.push(format!(
                "[match] {} v{} ({}/{}) -> {} [{}]",
                comp.release_id,
                comp.vendor_version,
                comp.component_type,
                comp.category_code,
                repo_path,
                matched_rules.join(", ")
            ));
            continue;
        }

        if target_file.is_file() && verify_exact_case_on_disk(&layout.dell_repo_dir(), &repo_path)?
        {
            report.reused += 1;
        } else if opts.offline {
            report.skipped += 1;
            report.warnings.push(format!(
                "Offline mode: missing matched DUP {repo_path} ({})",
                comp.release_id
            ));
            continue;
        } else {
            download_to_target(layout, &download_url, &target_file, opts.timeout_secs)?;
            report.downloaded += 1;
        }

        let (size_bytes, sha256) = sha256_file(&target_file)?;
        let authenticode = inspect_pe_authenticode(&target_file)?;
        let verification = existing_verifications
            .get(&(comp.release_id.clone(), sha256.clone()))
            .or_else(|| existing_verifications.get(&(repo_path.clone(), sha256.clone())))
            .cloned()
            .unwrap_or_default();

        final_records.push(DellPackageRecord {
            release_id: comp.release_id.clone(),
            name: comp.name.clone(),
            version: comp.vendor_version.clone(),
            dell_version: comp.dell_version.clone(),
            component_type: comp.component_type.clone(),
            category: comp.category.clone(),
            package_type: comp.package_type.clone(),
            repo_path,
            source_url: download_url,
            size_bytes,
            sha256,
            pinned: false,
            pin_reason: String::new(),
            system_ids: comp.system_ids.iter().cloned().collect(),
            pci_ids: comp
                .pci_devices
                .iter()
                .map(PciTuple::to_colon_string)
                .collect(),
            matched_rules,
            authenticode,
            verification,
            raw_component_xml: Some(comp.raw_xml.clone()),
        });
    }

    if !opts.dry_run {
        final_records.sort_by(|a, b| {
            a.category
                .cmp(&b.category)
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.release_id.cmp(&b.release_id))
        });

        let manifest = DellManifest {
            schema_version: crate::model::SCHEMA_VERSION,
            updated_at: now_rfc3339(),
            catalog_snapshot: snapshot_name,
            packages: final_records,
        };
        save_dell_manifest(layout, &manifest)?;
        generate_trimmed_catalog(layout, &manifest)?;
    }

    Ok(report)
}

fn stage_pinned_file(
    layout: &ArchiveLayout,
    pin: &PinOverride,
    target_file: &Path,
    opts: &SyncOptions,
    report: &mut SyncReport,
) -> Result<Option<String>> {
    let repo_path = normalize_rel_path(&pin.repo_path)?;
    if target_file.is_file() && verify_exact_case_on_disk(&layout.dell_repo_dir(), &repo_path)? {
        report.reused += 1;
        return Ok(Some(
            pin.source_url
                .clone()
                .unwrap_or_else(|| "local-pin".to_string()),
        ));
    }

    if let Some(ref local_name) = pin.local_pin_file {
        let pin_src = join_rel_path(&layout.dell_pins_dir(), local_name)?;
        if pin_src.is_file() {
            layout.copy_via_staging_and_hash(&pin_src, target_file)?;
            report.reused += 1;
            return Ok(Some(format!("local-pin:{local_name}")));
        }
    }

    if let Some(ref url) = pin.source_url {
        if opts.offline {
            report.warnings.push(format!(
                "Offline mode: pinned build {} not found in dell/pins/ or dell/repo/",
                pin.id
            ));
            return Ok(None);
        }
        download_to_target(layout, url, target_file, opts.timeout_secs)?;
        report.downloaded += 1;
        return Ok(Some(url.clone()));
    }

    report.warnings.push(format!(
        "Pinned build {} missing: place file in dell/pins/ or configure source_url",
        pin.id
    ));
    Ok(None)
}

/// Generates trimmed UTF-16LE `dell/repo/Catalog.xml` and `dell/repo/Catalog.xml.gz` containing only
/// the archived and pinned Dell DUPs present on disk (excluding packages explicitly marked
/// `rejected` on every tested controller if desired, while keeping all archived entries selectable).
pub fn generate_trimmed_catalog(layout: &ArchiveLayout, manifest: &DellManifest) -> Result<()> {
    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"utf-16\"?>\r\n");
    xml.push_str(&format!(
        "<Manifest baseLocation=\"\" dateTime=\"{}\" identifier=\"firmware-depot\" releaseID=\"local\" version=\"1.0\">\r\n",
        xml_escape(&now_rfc3339())
    ));

    for pkg in &manifest.packages {
        let on_disk = verify_exact_case_on_disk(&layout.dell_repo_dir(), &pkg.repo_path)?;
        if !on_disk {
            continue;
        }
        if let Some(ref raw) = pkg.raw_component_xml {
            xml.push_str("  ");
            xml.push_str(raw.trim());
            xml.push_str("\r\n");
        }
    }

    xml.push_str("</Manifest>\r\n");

    let utf16_bytes = encode_utf16le_bom(&xml);
    layout.write_atomic(&layout.dell_repo_dir().join("Catalog.xml"), &utf16_bytes)?;

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&utf16_bytes)?;
    let gz_bytes = gz.finish()?;
    layout.write_atomic(&layout.dell_repo_dir().join("Catalog.xml.gz"), &gz_bytes)?;

    Ok(())
}

fn rewrite_pinned_component_xml(
    upstream_xml: &str,
    pin: &PinOverride,
    repo_path: &str,
    size_bytes: u64,
    sha256: &str,
) -> String {
    let mut xml = upstream_xml.to_string();
    if let Some(gt_idx) = xml.find('>') {
        let mut open_tag = xml[..gt_idx].to_string();
        open_tag = replace_or_insert_attr(&open_tag, "path", repo_path);
        open_tag = replace_or_insert_attr(&open_tag, "size", &size_bytes.to_string());
        open_tag = replace_or_insert_attr(&open_tag, "hash", sha256);
        open_tag = replace_or_insert_attr(&open_tag, "hashAlgorithm", "SHA256");
        open_tag = strip_attr(&open_tag, "hashMD5");
        xml = format!("{open_tag}{}", &xml[gt_idx..]);
    }

    let missing_sids: Vec<String> = pin
        .system_ids
        .iter()
        .map(|s| normalize_hex_upper(s))
        .filter(|sid| !sid.is_empty() && !xml.contains(&format!("systemID=\"{sid}\"")))
        .collect();

    if !missing_sids.is_empty() {
        let mut models = String::new();
        for sid in &missing_sids {
            models.push_str(&format!(
                "<Model systemID=\"{}\" systemIDType=\"BIOS\"><Display lang=\"en\">System {}</Display></Model>",
                xml_escape(sid),
                xml_escape(sid)
            ));
        }
        if let Some(idx) = xml.find("</Brand>") {
            xml.insert_str(idx, &models);
        } else if let Some(idx) = xml.find("</SupportedSystems>") {
            let brand = format!(
                "<Brand key=\"3\" prefix=\"PE\"><Display lang=\"en\">PowerEdge</Display>{models}</Brand>"
            );
            xml.insert_str(idx, &brand);
        }
    }

    xml
}

fn replace_or_insert_attr(open_tag: &str, attr: &str, value: &str) -> String {
    let needle = format!(" {attr}=\"");
    if let Some(start) = open_tag.find(&needle) {
        let val_start = start + needle.len();
        if let Some(rel_end) = open_tag[val_start..].find('"') {
            let val_end = val_start + rel_end;
            return format!(
                "{}{}{}",
                &open_tag[..val_start],
                xml_escape(value),
                &open_tag[val_end..]
            );
        }
    }
    format!("{open_tag} {attr}=\"{}\"", xml_escape(value))
}

fn strip_attr(open_tag: &str, attr: &str) -> String {
    let needle = format!(" {attr}=\"");
    if let Some(start) = open_tag.find(&needle) {
        let val_start = start + needle.len();
        if let Some(rel_end) = open_tag[val_start..].find('"') {
            let after_quote = val_start + rel_end + 1;
            return format!("{}{}", &open_tag[..start], &open_tag[after_quote..]);
        }
    }
    open_tag.to_string()
}

fn synthesize_component_xml(
    pin: &PinOverride,
    repo_path: &str,
    size_bytes: u64,
    sha256: &str,
) -> String {
    let mut out = format!(
        "<SoftwareComponent schemaVersion=\"3.0\" path=\"{}\" packageID=\"{}\" releaseID=\"{}\" vendorVersion=\"{}\" dellVersion=\"{}\" packageType=\"{}\" size=\"{}\" hash=\"{}\" hashAlgorithm=\"SHA256\">",
        xml_escape(repo_path),
        xml_escape(&pin.release_id),
        xml_escape(&pin.release_id),
        xml_escape(&pin.version),
        xml_escape(&pin.version),
        xml_escape(&pin.package_type),
        size_bytes,
        xml_escape(sha256),
    );
    out.push_str(&format!(
        "<Name><Display lang=\"en\"><![CDATA[{}]]></Display></Name>",
        pin.name.replace("]]>", "]]]]><![CDATA[>")
    ));
    out.push_str(&format!(
        "<ComponentType value=\"{}\"><Display lang=\"en\">{}</Display></ComponentType>",
        xml_escape(&pin.component_type),
        xml_escape(&pin.component_type)
    ));
    if !pin.category.is_empty() {
        let cat_code = if pin.category.eq_ignore_ascii_case("BIOS") {
            "BI"
        } else {
            pin.category.as_str()
        };
        out.push_str(&format!(
            "<Category value=\"{}\"><Display lang=\"en\">{}</Display></Category>",
            xml_escape(cat_code),
            xml_escape(&pin.category)
        ));
    }
    if !pin.system_ids.is_empty() {
        out.push_str("<SupportedSystems><Brand key=\"3\" prefix=\"PE\">");
        for sid in &pin.system_ids {
            out.push_str(&format!(
                "<Model systemID=\"{}\" systemIDType=\"BIOS\"><Display lang=\"en\">System {}</Display></Model>",
                xml_escape(&normalize_hex_upper(sid)),
                xml_escape(&normalize_hex_upper(sid))
            ));
        }
        out.push_str("</Brand></SupportedSystems>");
    }
    let effective_comp_id = pin.component_id.as_deref().or_else(|| {
        if pin.component_type.eq_ignore_ascii_case("BIOS") {
            Some("159")
        } else if pin.category.to_ascii_lowercase().contains("idrac") {
            Some("25227")
        } else {
            None
        }
    });
    if !pin.pci_ids.is_empty() {
        let cid = effective_comp_id.unwrap_or("0");
        out.push_str(&format!(
            "<SupportedDevices><Device componentID=\"{}\">",
            xml_escape(cid)
        ));
        for pci in &pin.pci_ids {
            let parts: Vec<String> = pci.split(':').map(normalize_hex_lower).collect();
            match parts.as_slice() {
                [v, d] => out.push_str(&format!(
                    "<PCIInfo vendorID=\"{}\" deviceID=\"{}\"/>",
                    xml_escape(v),
                    xml_escape(d)
                )),
                [v, d, sv, sd] => out.push_str(&format!(
                    "<PCIInfo vendorID=\"{}\" deviceID=\"{}\" subVendorID=\"{}\" subDeviceID=\"{}\"/>",
                    xml_escape(v),
                    xml_escape(d),
                    xml_escape(sv),
                    xml_escape(sd)
                )),
                _ => {}
            }
        }
        out.push_str("</Device></SupportedDevices>");
    } else if let Some(cid) = effective_comp_id {
        out.push_str(&format!(
            "<SupportedDevices><Device componentID=\"{}\" embedded=\"1\"><Display lang=\"en\"><![CDATA[{}]]></Display></Device></SupportedDevices>",
            xml_escape(cid),
            pin.name.replace("]]>", "]]]]><![CDATA[>")
        ));
    }
    out.push_str("</SoftwareComponent>");
    out
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn index_existing_verifications(
    manifest: &DellManifest,
) -> BTreeMap<(String, String), VerificationMatrix> {
    let mut map = BTreeMap::new();
    for p in &manifest.packages {
        map.insert(
            (p.release_id.clone(), p.sha256.clone()),
            p.verification.clone(),
        );
        map.insert(
            (p.repo_path.clone(), p.sha256.clone()),
            p.verification.clone(),
        );
    }
    map
}

/// Updates the `idrac7` / `idrac8` / `idrac9` verification status and notes for a matching Dell DUP.
pub fn mark_dell_verification(
    layout: &ArchiveLayout,
    package_query: &str,
    target: &str,
    status: VerificationState,
    note: Option<&str>,
) -> Result<usize> {
    let mut manifest = load_dell_manifest(layout)?;
    let mut updated = 0usize;
    for pkg in &mut manifest.packages {
        if pkg.release_id.eq_ignore_ascii_case(package_query)
            || pkg.repo_path == package_query
            || pkg.repo_path.ends_with(package_query)
        {
            match target.to_ascii_lowercase().as_str() {
                "idrac7" => pkg.verification.idrac7 = status,
                "idrac8" => pkg.verification.idrac8 = status,
                "idrac9" => pkg.verification.idrac9 = status,
                other => {
                    return Err(DepotError::Config(format!(
                        "Unknown target '{other}' (expected idrac7, idrac8, or idrac9)"
                    )));
                }
            }
            if let Some(n) = note {
                pkg.verification.notes = n.to_string();
            }
            updated += 1;
        }
    }
    if updated > 0 {
        manifest.updated_at = now_rfc3339();
        save_dell_manifest(layout, &manifest)?;
    }
    Ok(updated)
}

/// Verification finding returned by offline `verify_archive`.
#[derive(Debug, Clone)]
pub struct VerifyIssue {
    /// Category (`dell`, `iso`, `vendor`, `catalog`).
    pub category: String,
    /// Path or package identifier.
    pub target: String,
    /// Human-readable description of the problem.
    pub message: String,
}

/// Summary of an offline archive integrity check.
#[derive(Debug, Clone, Default)]
pub struct VerifyReport {
    /// Total Dell packages checked.
    pub dell_checked: usize,
    /// Total ISOs checked.
    pub iso_checked: usize,
    /// Total non-Dell vendor files checked.
    pub vendor_checked: usize,
    /// Integrity or exact-case errors found.
    pub errors: Vec<VerifyIssue>,
    /// Non-fatal warnings (e.g., untested on iDRAC8, unsigned binary).
    pub warnings: Vec<VerifyIssue>,
}

/// Verifies all archived Dell DUPs, trimmed `Catalog.xml`, legacy ISOs, and non-Dell vendor files
/// completely offline (zero network calls).
pub fn verify_archive(layout: &ArchiveLayout) -> Result<VerifyReport> {
    let mut report = VerifyReport::default();

    // 1. Dell manifest packages
    let dell = load_dell_manifest(layout)?;
    for pkg in &dell.packages {
        report.dell_checked += 1;
        let path = match join_rel_path(&layout.dell_repo_dir(), &pkg.repo_path) {
            Ok(p) => p,
            Err(e) => {
                report.errors.push(VerifyIssue {
                    category: "dell".to_string(),
                    target: pkg.repo_path.clone(),
                    message: e.to_string(),
                });
                continue;
            }
        };

        if !verify_exact_case_on_disk(&layout.dell_repo_dir(), &pkg.repo_path)? {
            report.errors.push(VerifyIssue {
                category: "dell".to_string(),
                target: pkg.repo_path.clone(),
                message: "Missing file or case mismatch on disk (Linux ZFS requires exact case matching Catalog.xml)".to_string(),
            });
            continue;
        }

        let (size, sha256) = sha256_file(&path)?;
        if size != pkg.size_bytes {
            report.errors.push(VerifyIssue {
                category: "dell".to_string(),
                target: pkg.repo_path.clone(),
                message: format!(
                    "Size mismatch: manifest {} vs disk {}",
                    pkg.size_bytes, size
                ),
            });
        }
        if !sha256.eq_ignore_ascii_case(&pkg.sha256) {
            report.errors.push(VerifyIssue {
                category: "dell".to_string(),
                target: pkg.repo_path.clone(),
                message: format!(
                    "SHA-256 mismatch: manifest {} vs disk {}",
                    pkg.sha256, sha256
                ),
            });
        }

        let auth = inspect_pe_authenticode(&path)?;
        if !auth.present {
            report.warnings.push(VerifyIssue {
                category: "dell".to_string(),
                target: pkg.repo_path.clone(),
                message: format!("Authenticode not present: {}", auth.note),
            });
        } else if !auth.digest_match {
            report.errors.push(VerifyIssue {
                category: "dell".to_string(),
                target: pkg.repo_path.clone(),
                message: "Embedded PE Authenticode digest mismatch".to_string(),
            });
        } else if !auth.dell_signer {
            report.warnings.push(VerifyIssue {
                category: "dell".to_string(),
                target: pkg.repo_path.clone(),
                message: format!(
                    "Authenticode signer is not recognized as Dell (CN={:?})",
                    auth.signer_cn
                ),
            });
        }
    }

    // 2. Verify trimmed Catalog.xml references match exact-case files on disk
    let trimmed_catalog = layout.dell_repo_dir().join("Catalog.xml");
    if trimmed_catalog.is_file() {
        let raw = fs::read(&trimmed_catalog)?;
        let xml = decode_catalog_bytes(&raw)?;
        let comps = parse_dell_catalog_xml(&xml)?;
        for comp in comps {
            let norm = normalize_rel_path(&comp.path)?;
            if !verify_exact_case_on_disk(&layout.dell_repo_dir(), &norm)? {
                report.errors.push(VerifyIssue {
                    category: "catalog".to_string(),
                    target: norm,
                    message:
                        "Referenced in dell/repo/Catalog.xml but missing or wrong case on disk"
                            .to_string(),
                });
            }
        }
    }

    // 3. Legacy ISOs
    let iso_manifest = crate::iso::load_iso_manifest(layout)?;
    for iso in &iso_manifest.isos {
        report.iso_checked += 1;
        if !verify_exact_case_on_disk(&layout.isos_dir(), &iso.rel_path)? {
            report.errors.push(VerifyIssue {
                category: "iso".to_string(),
                target: iso.rel_path.clone(),
                message: "Missing ISO or exact-case mismatch on disk".to_string(),
            });
            continue;
        }
        let path = join_rel_path(&layout.isos_dir(), &iso.rel_path)?;
        let (size, sha256) = sha256_file(&path)?;
        if size != iso.size_bytes || !sha256.eq_ignore_ascii_case(&iso.sha256) {
            report.errors.push(VerifyIssue {
                category: "iso".to_string(),
                target: iso.rel_path.clone(),
                message: format!(
                    "ISO integrity mismatch (expected {} / {} bytes, got {} / {} bytes)",
                    iso.sha256, iso.size_bytes, sha256, size
                ),
            });
        }
    }

    // 4. Non-Dell vendor files
    let vendors = crate::vendor::load_vendor_manifest(layout)?;
    for pkg in &vendors.packages {
        report.vendor_checked += 1;
        if !verify_exact_case_on_disk(&layout.vendors_dir(), &pkg.rel_path)? {
            report.errors.push(VerifyIssue {
                category: "vendor".to_string(),
                target: pkg.rel_path.clone(),
                message: "Missing vendor firmware or exact-case mismatch on disk".to_string(),
            });
            continue;
        }
        let path = join_rel_path(&layout.vendors_dir(), &pkg.rel_path)?;
        let (size, sha256) = sha256_file(&path)?;
        if size != pkg.size_bytes || !sha256.eq_ignore_ascii_case(&pkg.sha256) {
            report.errors.push(VerifyIssue {
                category: "vendor".to_string(),
                target: pkg.rel_path.clone(),
                message: format!(
                    "Vendor firmware integrity mismatch (expected {}, got {})",
                    pkg.sha256, sha256
                ),
            });
        }
    }

    Ok(report)
}

fn build_http_agent(timeout_secs: u64) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(timeout_secs)))
        .user_agent(concat!("firmware-depot/", env!("CARGO_PKG_VERSION")))
        .build();
    config.into()
}

fn download_bytes(url: &str, timeout_secs: u64) -> Result<Vec<u8>> {
    validate_download_url(url)?;
    let agent = build_http_agent(timeout_secs);
    let resp = agent
        .get(url)
        .call()
        .map_err(|e| DepotError::Http(format!("{url}: {e}")))?;
    let mut reader = resp.into_body().into_reader();
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf)?;
    Ok(buf)
}

fn download_to_target(
    layout: &ArchiveLayout,
    url: &str,
    target: &Path,
    timeout_secs: u64,
) -> Result<(u64, String)> {
    validate_download_url(url)?;
    let agent = build_http_agent(timeout_secs);
    let tmp = layout.next_staging_path("dl")?;

    let res = (|| -> Result<(u64, String)> {
        let resp = agent
            .get(url)
            .call()
            .map_err(|e| DepotError::Http(format!("{url}: {e}")))?;
        let mut reader = resp.into_body().into_reader();
        let mut writer = File::create(&tmp)?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
            hasher.update(&buf[..n]);
            total += n as u64;
        }
        writer.sync_all()?;
        drop(writer);
        let digest = hex_lower(&hasher.finalize());
        replace_file_atomic(&tmp, target)?;
        Ok((total, digest))
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn validate_download_url(url: &str) -> Result<()> {
    if url.starts_with("https://") || url.starts_with("http://") {
        Ok(())
    } else {
        Err(DepotError::Config(format!(
            "Unsupported download URL scheme (expected https:// or http://): {url}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_XML: &str = r#"<?xml version="1.0" encoding="utf-16"?>
<Manifest baseLocation="downloads.dell.com" dateTime="2026-01-01T00:00:00Z" identifier="sample">
  <SoftwareComponent path="FOLDER100001M/1/BIOS_R730_2.19.0.EXE" releaseID="BIOS730" vendorVersion="2.19.0" dellVersion="2.19.0" packageType="LW64" size="1024">
    <Name><Display lang="en"><![CDATA[Dell PowerEdge R730xd BIOS 2.19.0]]></Display></Name>
    <ComponentType value="BIOS"><Display lang="en">BIOS</Display></ComponentType>
    <Category value="BI"><Display lang="en">BIOS</Display></Category>
    <SupportedSystems><Brand key="3"><Model systemID="0619"><Display lang="en">PowerEdge R730xd</Display></Model></Brand></SupportedSystems>
  </SoftwareComponent>
  <SoftwareComponent path="FOLDER100002M/1/Network_Firmware_BAD2257_WN64_22.5.7.EXE" releaseID="NEWX520" vendorVersion="22.5.7" dellVersion="22.5.7" packageType="LW64" size="2048">
    <Name><Display lang="en"><![CDATA[Intel NIC 22.5.7 (drops X520)]]></Display></Name>
    <ComponentType value="FRMW"><Display lang="en">Firmware</Display></ComponentType>
    <Category value="NI"><Display lang="en">Network</Display></Category>
    <SupportedSystems><Brand key="3"><Model systemID="0619"><Display lang="en">PowerEdge R730xd</Display></Model></Brand></SupportedSystems>
    <SupportedDevices><Device componentID="1"><PCIInfo vendorID="8086" deviceID="154d" subVendorID="8086" subDeviceID="7b11"/></Device></SupportedDevices>
  </SoftwareComponent>
  <SoftwareComponent path="FOLDER100003M/1/Expander_14G_ONLY.EXE" releaseID="EXP14G" vendorVersion="4.00" dellVersion="4.00" packageType="LW64" size="512">
    <Name><Display lang="en"><![CDATA[14G Expander Firmware]]></Display></Name>
    <ComponentType value="FRMW"><Display lang="en">Firmware</Display></ComponentType>
    <Category value="SE"><Display lang="en">SAS Non-RAID</Display></Category>
    <SupportedSystems><Brand key="3"><Model systemID="0715"><Display lang="en">PowerEdge R740</Display></Model></Brand></SupportedSystems>
  </SoftwareComponent>
  <Prerequisites>
    <SoftwareComponent path="FOLDER000001M/1/Old_Prereq_2091K.EXE" releaseID="2091K" vendorVersion="2.40.40.40" dellVersion="A00" packageType="LW64" size="512">
      <Name><Display lang="en">Obsolete Prerequisite</Display></Name>
      <ComponentType value="FRMW"/>
      <SupportedSystems><Brand key="3"><Model systemID="0619"/></Brand></SupportedSystems>
    </SoftwareComponent>
  </Prerequisites>
</Manifest>"#;

    #[test]
    fn utf16_gzip_catalog_roundtrip_and_exact_matching() {
        let utf16 = encode_utf16le_bom(SAMPLE_XML);
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&utf16).unwrap();
        let compressed = gz.finish().unwrap();

        let decoded = decode_catalog_bytes(&compressed).unwrap();
        let comps = parse_dell_catalog_xml(&decoded).unwrap();
        assert_eq!(comps.len(), 3);
        assert_eq!(comps[0].release_id, "BIOS730");
        assert!(comps[0].system_ids.contains("0619"));
        assert_eq!(
            comps[1].pci_devices[0].to_colon_string(),
            "8086:154d:8086:7b11"
        );

        // Build profile with exact system 0619 and a pin superseding 8086:154d:8086:7b11
        let profile = FleetProfile {
            systems: vec![SystemRule {
                system_id: "0619".to_string(),
                label: "R730xd".to_string(),
                component_types: vec![],
                categories: vec![],
                exclude_categories: vec![],
                require_pci_match_for_cards: true,
            }],
            pci_devices: vec![PciRule {
                vendor_id: "8086".to_string(),
                device_id: "154d".to_string(),
                sub_vendor_id: Some("8086".to_string()),
                sub_device_id: Some("7b11".to_string()),
                label: "Intel X520".to_string(),
                system_ids: vec!["0619".to_string()],
            }],
            pins: vec![PinOverride {
                id: "x520-wttp6".to_string(),
                name: "Intel X520 22.0.9".to_string(),
                release_id: "WTTP6".to_string(),
                version: "22.0.9".to_string(),
                repo_path: "pins/Network_Firmware_WTTP6_WN64_22.0.9.EXE".to_string(),
                source_url: None,
                local_pin_file: None,
                sha256: None,
                component_type: "FRMW".to_string(),
                component_id: None,
                category: "Network".to_string(),
                package_type: "LW64".to_string(),
                system_ids: vec!["0619".to_string()],
                pci_ids: vec!["8086:154d:8086:7b11".to_string()],
                supersedes_release_ids: vec![],
                supersedes_pci_ids: vec!["8086:154d:8086:7b11".to_string()],
                reason: "Final build supporting X520".to_string(),
                verification: VerificationMatrix::default(),
            }],
            ..Default::default()
        };

        // BIOS730 matches 0619
        assert!(match_component(&comps[0], &profile).is_some());
        // NEWX520 (22.5.7) is superseded by pin for 8086:154d:8086:7b11
        assert!(match_component(&comps[1], &profile).is_none());
        // EXP14G (0715) never matches 0619
        assert!(match_component(&comps[2], &profile).is_none());

        // Synthesized BIOS pin automatically gets Dell universal BIOS componentID 159 + Category BI
        let bios_pin = PinOverride {
            id: "bios-example".to_string(),
            name: "Example Server BIOS 2.19.0".to_string(),
            release_id: "BIOS1".to_string(),
            version: "2.19.0".to_string(),
            repo_path: "pins/BIOS_EXAMPLE.EXE".to_string(),
            source_url: None,
            local_pin_file: None,
            sha256: None,
            component_type: "BIOS".to_string(),
            component_id: None,
            category: "BIOS".to_string(),
            package_type: "LW64".to_string(),
            system_ids: vec!["0619".to_string()],
            pci_ids: vec![],
            supersedes_release_ids: vec![],
            supersedes_pci_ids: vec![],
            reason: "Pruned from current catalog".to_string(),
            verification: VerificationMatrix::default(),
        };
        let synth = synthesize_component_xml(&bios_pin, "pins/BIOS_EXAMPLE.EXE", 1024, "deadbeef");
        assert!(synth.contains("componentID=\"159\""));
        assert!(synth.contains("Category value=\"BI\""));
        assert!(synth.contains("hashAlgorithm=\"SHA256\""));
    }
}
