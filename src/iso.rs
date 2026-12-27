//! Read-only ISO9660 inspector and non-destructive legacy ISO archive ingest.

use crate::archive::{ArchiveLayout, join_rel_path, now_rfc3339, sanitize_slug};
use crate::error::{DepotError, Result};
use crate::model::{IsoManifest, IsoRecord};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const SECTOR_SIZE: u64 = 2048;
const MAX_WALK_DEPTH: usize = 8;
const MAX_DISCOVERED_FILES: usize = 250;

/// Read-only ISO9660 metadata extracted from an ISO image.
#[derive(Debug, Clone, Default)]
pub struct IsoInspection {
    /// Volume identifier from Primary Volume Descriptor.
    pub volume_id: Option<String>,
    /// System identifier from Primary Volume Descriptor.
    pub system_id: Option<String>,
    /// Application identifier from Primary Volume Descriptor.
    pub application_id: Option<String>,
    /// Firmware/DUP/archive files discovered inside the ISO9660 directory tree.
    pub discovered_files: Vec<String>,
}

/// Inspects an ISO file read-only without modifying it.
///
/// Gracefully handles non-ISO9660 or raw hybrid images by returning empty metadata rather than
/// failing ingest, so legacy bootable media is always preserved safely.
pub fn inspect_iso_readonly(path: &Path) -> Result<IsoInspection> {
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    if file_len < 17 * SECTOR_SIZE {
        return Ok(IsoInspection::default());
    }

    f.seek(SeekFrom::Start(16 * SECTOR_SIZE))?;
    let mut pvd = [0u8; SECTOR_SIZE as usize];
    f.read_exact(&mut pvd)?;

    // ISO9660 Primary Volume Descriptor: type == 1, magic == "CD001"
    if pvd[0] != 1 || &pvd[1..6] != b"CD001" {
        return Ok(IsoInspection::default());
    }

    let system_id = trim_iso_str(&pvd[8..40]);
    let volume_id = trim_iso_str(&pvd[40..72]);
    let application_id = trim_iso_str(&pvd[574..702]);

    // Root directory record starts at offset 156 (34 bytes).
    let root_extent = u32::from_le_bytes([pvd[158], pvd[159], pvd[160], pvd[161]]) as u64;
    let root_len = u32::from_le_bytes([pvd[166], pvd[167], pvd[168], pvd[169]]) as u64;

    let mut discovered = Vec::new();
    if root_extent > 0 && root_len > 0 {
        walk_iso_dir(
            &mut f,
            file_len,
            root_extent,
            root_len,
            "",
            0,
            &mut discovered,
        );
    }
    discovered.sort();

    Ok(IsoInspection {
        volume_id,
        system_id,
        application_id,
        discovered_files: discovered,
    })
}

fn walk_iso_dir(
    f: &mut File,
    file_len: u64,
    extent_lba: u64,
    data_len: u64,
    prefix: &str,
    depth: usize,
    out: &mut Vec<String>,
) {
    if depth > MAX_WALK_DEPTH || out.len() >= MAX_DISCOVERED_FILES {
        return;
    }
    let byte_offset = match extent_lba.checked_mul(SECTOR_SIZE) {
        Some(off) if off < file_len => off,
        _ => return,
    };
    let clamped_len = data_len.min(file_len - byte_offset).min(2 * 1024 * 1024) as usize;
    if clamped_len == 0 {
        return;
    }

    if f.seek(SeekFrom::Start(byte_offset)).is_err() {
        return;
    }
    let mut buf = vec![0u8; clamped_len];
    if f.read_exact(&mut buf).is_err() {
        return;
    }

    let mut offset = 0usize;
    while offset < buf.len() && out.len() < MAX_DISCOVERED_FILES {
        let rec_len = buf[offset] as usize;
        if rec_len == 0 {
            // Advance to next 2048-byte sector boundary
            let next_sector = ((offset / SECTOR_SIZE as usize) + 1) * SECTOR_SIZE as usize;
            if next_sector <= offset || next_sector >= buf.len() {
                break;
            }
            offset = next_sector;
            continue;
        }
        if rec_len < 34 || offset + rec_len > buf.len() {
            break;
        }
        let rec = &buf[offset..offset + rec_len];
        offset += rec_len;

        let name_len = rec[32] as usize;
        if 33 + name_len > rec.len() || name_len == 0 {
            continue;
        }
        let raw_name = &rec[33..33 + name_len];
        // Skip "." (0x00) and ".." (0x01)
        if raw_name == [0x00] || raw_name == [0x01] {
            continue;
        }

        let name = String::from_utf8_lossy(raw_name);
        let clean_name = name
            .split(';')
            .next()
            .unwrap_or(&name)
            .trim_end_matches('.');
        if clean_name.is_empty() {
            continue;
        }

        let child_extent = u32::from_le_bytes([rec[2], rec[3], rec[4], rec[5]]) as u64;
        let child_len = u32::from_le_bytes([rec[10], rec[11], rec[12], rec[13]]) as u64;
        let flags = rec[25];
        let is_dir = (flags & 0x02) != 0;

        let full_path = if prefix.is_empty() {
            clean_name.to_string()
        } else {
            format!("{prefix}/{clean_name}")
        };

        if is_dir {
            if child_extent != extent_lba {
                walk_iso_dir(
                    f,
                    file_len,
                    child_extent,
                    child_len,
                    &full_path,
                    depth + 1,
                    out,
                );
            }
        } else if is_interesting_firmware_entry(clean_name) {
            out.push(full_path);
        }
    }
}

fn is_interesting_firmware_entry(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".exe")
        || lower.ends_with(".bin")
        || lower.ends_with(".rom")
        || lower.ends_with(".cap")
        || lower.ends_with(".img")
        || lower.ends_with(".xml")
        || lower.ends_with(".gz")
        || lower.ends_with(".sh")
        || lower.ends_with(".hdr")
}

fn trim_iso_str(bytes: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(bytes)
        .trim_matches(|c: char| c.is_ascii_whitespace() || c == '\0')
        .to_string();
    if s.is_empty() { None } else { Some(s) }
}

/// Loads `<ARCHIVE_ROOT>/isos/manifest.yaml`, returning an empty manifest if absent.
pub fn load_iso_manifest(layout: &ArchiveLayout) -> Result<IsoManifest> {
    let path = layout.isos_manifest_path();
    if !path.exists() {
        return Ok(IsoManifest::default());
    }
    let text = fs::read_to_string(&path)?;
    Ok(serde_yaml_ng::from_str(&text)?)
}

/// Saves `<ARCHIVE_ROOT>/isos/manifest.yaml` atomically via `_staging/`.
pub fn save_iso_manifest(layout: &ArchiveLayout, manifest: &IsoManifest) -> Result<()> {
    let yaml = serde_yaml_ng::to_string(manifest)?;
    layout.write_atomic(&layout.isos_manifest_path(), yaml.as_bytes())
}

/// Parameters for ingesting a legacy bootable ISO without modifying the original file.
#[derive(Debug, Clone)]
pub struct IsoIngestParams<'a> {
    /// Path to source ISO file.
    pub source_file: &'a Path,
    /// Category directory (`"dell-legacy"` or `"other-hardware"`).
    pub category: &'a str,
    /// Display title (defaults to filename if empty).
    pub title: Option<&'a str>,
    /// Hardware tags (e.g., `["PowerEdge R720xd", "12G"]`).
    pub hardware_tags: Vec<String>,
    /// Optional notes about provenance/usage.
    pub notes: String,
    /// Whether to run read-only ISO9660 directory inspection.
    pub inspect_contents: bool,
}

/// Copies a legacy ISO untouched via `_staging/`, computes SHA-256 + optional ISO9660 metadata,
/// and records it in `<ARCHIVE_ROOT>/isos/manifest.yaml`.
pub fn ingest_iso(layout: &ArchiveLayout, params: &IsoIngestParams<'_>) -> Result<IsoRecord> {
    layout.ensure_dirs()?;

    if !params.source_file.is_file() {
        return Err(DepotError::NotFound(params.source_file.to_path_buf()));
    }
    let cat = match params.category {
        "dell-legacy" | "other-hardware" => params.category,
        other => {
            return Err(DepotError::Config(format!(
                "Invalid ISO category '{other}' (expected 'dell-legacy' or 'other-hardware')"
            )));
        }
    };

    let filename = params
        .source_file
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| DepotError::UnsafePath("Invalid ISO filename".to_string()))?;
    let rel_path = format!("{cat}/{filename}");
    let target = join_rel_path(&layout.isos_dir(), &rel_path)?;

    let (size_bytes, sha256) = layout.copy_via_staging_and_hash(params.source_file, &target)?;
    let inspection = if params.inspect_contents {
        inspect_iso_readonly(&target)?
    } else {
        IsoInspection::default()
    };

    let title = params
        .title
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| filename.to_string());

    let record = IsoRecord {
        id: sanitize_slug(&format!("{cat}-{filename}")),
        title,
        category: cat.to_string(),
        rel_path: rel_path.clone(),
        size_bytes,
        sha256,
        volume_id: inspection.volume_id,
        application_id: inspection.application_id,
        hardware_tags: params.hardware_tags.clone(),
        discovered_files: inspection.discovered_files,
        notes: params.notes.clone(),
        ingested_at: now_rfc3339(),
    };

    let mut manifest = load_iso_manifest(layout)?;
    manifest.isos.retain(|i| i.rel_path != rel_path);
    manifest.isos.push(record.clone());
    manifest.isos.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    manifest.updated_at = now_rfc3339();
    save_iso_manifest(layout, &manifest)?;

    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal valid ISO9660 image in memory containing one firmware file `BIOS_12G.EXE`.
    pub(crate) fn build_synthetic_iso(volume_label: &str, filename: &str) -> Vec<u8> {
        let mut img = vec![0u8; 20 * SECTOR_SIZE as usize];
        let pvd = &mut img[16 * SECTOR_SIZE as usize..17 * SECTOR_SIZE as usize];
        pvd[0] = 1; // Primary Volume Descriptor
        pvd[1..6].copy_from_slice(b"CD001");
        pvd[6] = 1;
        let label_bytes = volume_label.as_bytes();
        let copy_len = label_bytes.len().min(32);
        pvd[40..40 + copy_len].copy_from_slice(&label_bytes[..copy_len]);
        // Root directory record at offset 156 pointing to sector 18, length 2048
        pvd[156] = 34;
        pvd[158..162].copy_from_slice(&18u32.to_le_bytes());
        pvd[166..170].copy_from_slice(&(SECTOR_SIZE as u32).to_le_bytes());
        pvd[181] = 0x02; // directory

        // Sector 18: root directory with one file entry
        let dir = &mut img[18 * SECTOR_SIZE as usize..19 * SECTOR_SIZE as usize];
        let fname = format!("{filename};1");
        let name_bytes = fname.as_bytes();
        let rec_len = 33 + name_bytes.len() + usize::from(name_bytes.len() % 2 == 0);
        dir[0] = rec_len as u8;
        dir[2..6].copy_from_slice(&19u32.to_le_bytes());
        dir[10..14].copy_from_slice(&16u32.to_le_bytes());
        dir[25] = 0x00; // regular file
        dir[32] = name_bytes.len() as u8;
        dir[33..33 + name_bytes.len()].copy_from_slice(name_bytes);
        img
    }

    #[test]
    fn inspect_and_ingest_synthetic_iso_preserves_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let src_iso = dir.path().join("PE_R720xd_Legacy.iso");
        let bytes = build_synthetic_iso("DELL_12G_BOOT", "BIOS_R720.EXE");
        fs::write(&src_iso, &bytes).unwrap();

        let archive_dir = dir.path().join("archive");
        let layout = ArchiveLayout::new(&archive_dir);
        let rec = ingest_iso(
            &layout,
            &IsoIngestParams {
                source_file: &src_iso,
                category: "dell-legacy",
                title: Some("PowerEdge 12G Platform Bootable ISO"),
                hardware_tags: vec!["12G".to_string(), "R720xd".to_string()],
                notes: "Preserved untouched".to_string(),
                inspect_contents: true,
            },
        )
        .unwrap();

        assert_eq!(rec.volume_id.as_deref(), Some("DELL_12G_BOOT"));
        assert_eq!(rec.discovered_files, vec!["BIOS_R720.EXE".to_string()]);
        assert_eq!(rec.size_bytes, bytes.len() as u64);

        let archived_bytes = fs::read(layout.isos_dir().join(&rec.rel_path)).unwrap();
        assert_eq!(archived_bytes, bytes);
    }
}
