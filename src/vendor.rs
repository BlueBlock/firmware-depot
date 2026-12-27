//! Non-Dell vendor firmware ingestion and manifest management (switches, APs, motherboards, NICs, HBAs, drives).

use crate::archive::{ArchiveLayout, join_rel_path, now_rfc3339, sanitize_slug};
use crate::error::{DepotError, Result};
use crate::model::{VendorManifest, VendorRecord};
use std::fs;
use std::path::Path;

/// Loads `<ARCHIVE_ROOT>/vendors/manifest.yaml`, returning an empty manifest if absent.
pub fn load_vendor_manifest(layout: &ArchiveLayout) -> Result<VendorManifest> {
    let path = layout.vendors_manifest_path();
    if !path.exists() {
        return Ok(VendorManifest::default());
    }
    let text = fs::read_to_string(&path)?;
    Ok(serde_yaml_ng::from_str(&text)?)
}

/// Saves `<ARCHIVE_ROOT>/vendors/manifest.yaml` atomically via `_staging/`.
pub fn save_vendor_manifest(layout: &ArchiveLayout, manifest: &VendorManifest) -> Result<()> {
    let yaml = serde_yaml_ng::to_string(manifest)?;
    layout.write_atomic(&layout.vendors_manifest_path(), yaml.as_bytes())
}

/// Parameters for adding a non-Dell firmware file to `<ARCHIVE_ROOT>/vendors/`.
#[derive(Debug, Clone)]
pub struct VendorAddParams<'a> {
    /// Source firmware file path.
    pub source_file: &'a Path,
    /// Vendor name (e.g., `"Intel"`, `"MikroTik"`, `"Supermicro"`).
    pub vendor: &'a str,
    /// Hardware model (e.g., `"X520-DA2"`, `"CRS326-24G"`).
    pub model: &'a str,
    /// Category (`network`, `bios`, `nic`, `hba`, `drive`, `bmc`, `other`).
    pub category: &'a str,
    /// Firmware version string.
    pub version: &'a str,
    /// Optional PCI or hardware IDs.
    pub hardware_ids: Vec<String>,
    /// Optional provenance or flashing notes.
    pub notes: String,
}

/// Stages, hashes, and records a non-Dell firmware package into `<ARCHIVE_ROOT>/vendors/<vendor>/<model>/`.
pub fn add_vendor_firmware(
    layout: &ArchiveLayout,
    params: &VendorAddParams<'_>,
) -> Result<VendorRecord> {
    layout.ensure_dirs()?;

    if !params.source_file.is_file() {
        return Err(DepotError::NotFound(params.source_file.to_path_buf()));
    }
    let filename = params
        .source_file
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| DepotError::UnsafePath("Invalid firmware filename".to_string()))?;

    let vendor_slug = sanitize_slug(params.vendor);
    let model_slug = sanitize_slug(params.model);
    let rel_path = format!("{vendor_slug}/{model_slug}/{filename}");
    let target = join_rel_path(&layout.vendors_dir(), &rel_path)?;

    let (size_bytes, sha256) = layout.copy_via_staging_and_hash(params.source_file, &target)?;

    let record = VendorRecord {
        id: sanitize_slug(&format!(
            "{}-{}-{}",
            params.vendor, params.model, params.version
        )),
        vendor: params.vendor.trim().to_string(),
        model: params.model.trim().to_string(),
        category: params.category.trim().to_ascii_lowercase(),
        version: params.version.trim().to_string(),
        rel_path: rel_path.clone(),
        size_bytes,
        sha256,
        hardware_ids: params.hardware_ids.clone(),
        notes: params.notes.clone(),
        added_at: now_rfc3339(),
    };

    let mut manifest = load_vendor_manifest(layout)?;
    manifest.packages.retain(|p| p.rel_path != rel_path);
    manifest.packages.push(record.clone());
    manifest.packages.sort_by(|a, b| {
        a.vendor
            .cmp(&b.vendor)
            .then_with(|| a.model.cmp(&b.model))
            .then_with(|| a.version.cmp(&b.version))
    });
    manifest.updated_at = now_rfc3339();
    save_vendor_manifest(layout, &manifest)?;

    Ok(record)
}
