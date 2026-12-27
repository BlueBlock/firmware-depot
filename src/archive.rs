//! Archive layout management, atomic `_staging/` writes, SHA-256 hashing, and exact-case checks.

use crate::error::{DepotError, Result};
use jiff::Timestamp;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static STAGING_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Directory layout helper rooted at `<ARCHIVE_ROOT>`.
#[derive(Debug, Clone)]
pub struct ArchiveLayout {
    root: PathBuf,
}

impl ArchiveLayout {
    /// Creates a layout handle for the given archive root path.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Root directory of the archive.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `<ARCHIVE_ROOT>/catalog`
    pub fn catalog_dir(&self) -> PathBuf {
        self.root.join("catalog")
    }

    /// `<ARCHIVE_ROOT>/dell`
    pub fn dell_dir(&self) -> PathBuf {
        self.root.join("dell")
    }

    /// `<ARCHIVE_ROOT>/dell/upstream-snapshots`
    pub fn dell_snapshots_dir(&self) -> PathBuf {
        self.dell_dir().join("upstream-snapshots")
    }

    /// `<ARCHIVE_ROOT>/dell/repo`
    pub fn dell_repo_dir(&self) -> PathBuf {
        self.dell_dir().join("repo")
    }

    /// `<ARCHIVE_ROOT>/dell/pins`
    pub fn dell_pins_dir(&self) -> PathBuf {
        self.dell_dir().join("pins")
    }

    /// `<ARCHIVE_ROOT>/dell/manifest.yaml`
    pub fn dell_manifest_path(&self) -> PathBuf {
        self.dell_dir().join("manifest.yaml")
    }

    /// `<ARCHIVE_ROOT>/isos`
    pub fn isos_dir(&self) -> PathBuf {
        self.root.join("isos")
    }

    /// `<ARCHIVE_ROOT>/isos/dell-legacy`
    pub fn isos_dell_legacy_dir(&self) -> PathBuf {
        self.isos_dir().join("dell-legacy")
    }

    /// `<ARCHIVE_ROOT>/isos/other-hardware`
    pub fn isos_other_hardware_dir(&self) -> PathBuf {
        self.isos_dir().join("other-hardware")
    }

    /// `<ARCHIVE_ROOT>/isos/manifest.yaml`
    pub fn isos_manifest_path(&self) -> PathBuf {
        self.isos_dir().join("manifest.yaml")
    }

    /// `<ARCHIVE_ROOT>/vendors`
    pub fn vendors_dir(&self) -> PathBuf {
        self.root.join("vendors")
    }

    /// `<ARCHIVE_ROOT>/vendors/manifest.yaml`
    pub fn vendors_manifest_path(&self) -> PathBuf {
        self.vendors_dir().join("manifest.yaml")
    }

    /// `<ARCHIVE_ROOT>/_staging` (kept inside the same filesystem/dataset for atomic `rename()`).
    pub fn staging_dir(&self) -> PathBuf {
        self.root.join("_staging")
    }

    /// Creates the full archive directory tree if missing.
    pub fn ensure_dirs(&self) -> Result<()> {
        let dirs = [
            self.root.clone(),
            self.catalog_dir(),
            self.dell_dir(),
            self.dell_snapshots_dir(),
            self.dell_repo_dir(),
            self.dell_pins_dir(),
            self.isos_dir(),
            self.isos_dell_legacy_dir(),
            self.isos_other_hardware_dir(),
            self.vendors_dir(),
            self.staging_dir(),
        ];
        for dir in dirs {
            fs::create_dir_all(dir)?;
        }
        Ok(())
    }

    /// Allocates a unique temporary file path inside `<ARCHIVE_ROOT>/_staging/`.
    pub fn next_staging_path(&self, prefix: &str) -> Result<PathBuf> {
        fs::create_dir_all(self.staging_dir())?;
        let seq = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let ts = Timestamp::now().as_millisecond();
        let clean_prefix = sanitize_slug(prefix);
        Ok(self
            .staging_dir()
            .join(format!("{clean_prefix}-{pid}-{ts}-{seq}.tmp")))
    }

    /// Atomically writes `bytes` to `target` via `<ARCHIVE_ROOT>/_staging/` and `rename()`.
    pub fn write_atomic(&self, target: &Path, bytes: &[u8]) -> Result<()> {
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = self.next_staging_path("write")?;
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        replace_file_atomic(&tmp, target)
    }

    /// Copies a source file into `<ARCHIVE_ROOT>/_staging/`, computes its SHA-256 & byte length,
    /// and atomically renames it into `target`.
    pub fn copy_via_staging_and_hash(&self, src: &Path, target: &Path) -> Result<(u64, String)> {
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = self.next_staging_path("copy")?;
        let copy_res = (|| -> Result<(u64, String)> {
            let mut reader = File::open(src)?;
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

        if copy_res.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        copy_res
    }
}

/// Moves `src` to `dst` within the same filesystem.
///
/// On Windows, `fs::rename` fails if `dst` already exists, so when a direct rename fails
/// because the target exists we remove the old destination and complete the rename.
pub fn replace_file_atomic(src: &Path, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(err) if dst.exists() => {
            // On Windows SMB/NTFS, rename over an existing file returns AlreadyExists/PermissionDenied.
            // Remove existing target only after confirming `src` is intact, then rename.
            if !src.exists() {
                return Err(err.into());
            }
            fs::remove_file(dst)?;
            fs::rename(src, dst)?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

/// Validates and normalizes a relative archive path using forward slashes.
///
/// Rejects absolute paths, `..` traversal, Windows drive prefixes, backslashes, and null bytes.
pub fn normalize_rel_path(raw: &str) -> Result<String> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(DepotError::UnsafePath(raw.to_string()));
    }
    let replaced = raw.replace('\\', "/");
    let trimmed = replaced.trim_start_matches('/');
    if trimmed.is_empty() {
        return Err(DepotError::UnsafePath(raw.to_string()));
    }
    let mut parts = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." || segment.contains(':') {
            return Err(DepotError::UnsafePath(raw.to_string()));
        }
        parts.push(segment);
    }
    if parts.is_empty() {
        return Err(DepotError::UnsafePath(raw.to_string()));
    }
    Ok(parts.join("/"))
}

/// Joins a validated relative path (`a/b/c`) onto a base directory safely.
pub fn join_rel_path(base: &Path, rel: &str) -> Result<PathBuf> {
    let norm = normalize_rel_path(rel)?;
    let mut out = base.to_path_buf();
    for part in norm.split('/') {
        out.push(part);
    }
    Ok(out)
}

/// Verifies that every component of `rel` exists on disk with **exact matching case**.
///
/// Crucial when syncing from case-insensitive Windows SMB onto a case-sensitive Linux ZFS dataset.
pub fn verify_exact_case_on_disk(base: &Path, rel: &str) -> Result<bool> {
    let norm = normalize_rel_path(rel)?;
    let mut cur = base.to_path_buf();
    for expected in norm.split('/') {
        let mut matched = false;
        let rd = match fs::read_dir(&cur) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        for entry in rd {
            let entry = entry?;
            if entry.file_name().to_str() == Some(expected) {
                matched = true;
                break;
            }
        }
        if !matched {
            return Ok(false);
        }
        cur.push(expected);
    }
    Ok(cur.is_file())
}

/// Streams a file and returns `(size_bytes, lowercase_sha256_hex)`.
pub fn sha256_file(path: &Path) -> Result<(u64, String)> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex_lower(&hasher.finalize())))
}

/// Encodes bytes as lowercase hexadecimal.
pub fn hex_lower(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

/// Returns current UTC timestamp in RFC 3339 format.
pub fn now_rfc3339() -> String {
    Timestamp::now().to_string()
}

/// Produces a filesystem-safe lowercase slug.
pub fn sanitize_slug(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_dash = false;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').trim_matches('.');
    if trimmed.is_empty() {
        "item".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Checks that a resolved path does not contain parent traversal components.
pub fn is_clean_relative(path: &Path) -> bool {
    !path.is_absolute()
        && path
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_rel_path_blocks_traversal() {
        assert!(normalize_rel_path("../etc/passwd").is_err());
        assert!(normalize_rel_path("a/../../b").is_err());
        assert!(normalize_rel_path("C:\\Windows\\cmd.exe").is_err());
        assert!(normalize_rel_path("").is_err());
        assert_eq!(
            normalize_rel_path("FOLDER12345M/1/BIOS_ABC.EXE").unwrap(),
            "FOLDER12345M/1/BIOS_ABC.EXE"
        );
    }

    #[test]
    fn exact_case_check_detects_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let layout = ArchiveLayout::new(dir.path());
        layout.ensure_dirs().unwrap();
        let target = layout.dell_repo_dir().join("FOLDER01M/1/TestPkg.EXE");
        layout.write_atomic(&target, b"hello").unwrap();

        assert!(
            verify_exact_case_on_disk(&layout.dell_repo_dir(), "FOLDER01M/1/TestPkg.EXE").unwrap()
        );
        assert!(
            !verify_exact_case_on_disk(&layout.dell_repo_dir(), "folder01m/1/testpkg.exe").unwrap()
        );
    }
}
