//! Pure-Rust PE/PE32+ Authenticode inspector and digest verifier (zero `unsafe`).
//!
//! Computes the authentic Microsoft PE Authenticode digest (both SHA-256 and SHA-1 in one pass)
//! over the PE image excluding the 4-byte `CheckSum` field, the 8-byte Certificate Table data
//! directory entry, and the trailing `WIN_CERTIFICATE` table itself. It then parses the embedded
//! ASN.1 DER PKCS#7 `SignedData` to compare the signed `SpcIndirectDataContent` digest against
//! the computed PE digest and inspects embedded X.509 certificates for Dell signer attributes.
//!
//! Note: This offline cryptographic digest and signer-identity check complements — and does NOT
//! replace — recording live `idrac7` / `idrac8` verification status, because iDRAC8 2.86.86.86
//! enforces a frozen signing-certificate store that can reject valid newer Dell repacks.

use crate::archive::hex_lower;
use crate::error::Result;
use crate::model::AuthenticodeReport;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a]; // 1.3.14.3.2.26
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]; // 2.16.840.1.101.3.4.2.1
const OID_SPC_INDIRECT_DATA: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04]; // 1.3.6.1.4.1.311.2.1.4
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3
const OID_ORGANIZATION: &[u8] = &[0x55, 0x04, 0x0a]; // 2.5.4.10

/// Inspects a Windows PE (`.EXE`) file for an embedded Authenticode signature.
pub fn inspect_pe_authenticode(path: &Path) -> Result<AuthenticodeReport> {
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    if file_len < 64 {
        return Ok(AuthenticodeReport {
            present: false,
            note: "File too small to be a Windows PE image".to_string(),
            ..Default::default()
        });
    }

    let mut dos_hdr = [0u8; 64];
    f.read_exact(&mut dos_hdr)?;
    if &dos_hdr[0..2] != b"MZ" {
        return Ok(AuthenticodeReport {
            present: false,
            note: "Not a Windows PE executable (missing MZ header)".to_string(),
            ..Default::default()
        });
    }

    let pe_offset = u32::from_le_bytes([dos_hdr[60], dos_hdr[61], dos_hdr[62], dos_hdr[63]]) as u64;
    if pe_offset + 24 > file_len {
        return Ok(AuthenticodeReport {
            present: false,
            note: "Invalid PE header offset".to_string(),
            ..Default::default()
        });
    }

    f.seek(SeekFrom::Start(pe_offset))?;
    let mut pe_coff = [0u8; 24];
    f.read_exact(&mut pe_coff)?;
    if &pe_coff[0..4] != b"PE\0\0" {
        return Ok(AuthenticodeReport {
            present: false,
            note: "Missing PE\\0\\0 signature".to_string(),
            ..Default::default()
        });
    }

    let num_sections = u16::from_le_bytes([pe_coff[6], pe_coff[7]]) as usize;
    let opt_hdr_size = u16::from_le_bytes([pe_coff[20], pe_coff[21]]) as usize;
    let opt_hdr_offset = pe_offset + 24;
    if opt_hdr_size < 96 || opt_hdr_offset + opt_hdr_size as u64 > file_len {
        return Ok(AuthenticodeReport {
            present: false,
            note: "Truncated or unsupported PE Optional Header".to_string(),
            ..Default::default()
        });
    }

    let mut opt_hdr = vec![0u8; opt_hdr_size];
    f.read_exact(&mut opt_hdr)?;
    let magic = u16::from_le_bytes([opt_hdr[0], opt_hdr[1]]);
    let (data_dir_rel, rva_count_rel) = match magic {
        0x010b => (96usize, 92usize),   // PE32
        0x020b => (112usize, 108usize), // PE32+
        _ => {
            return Ok(AuthenticodeReport {
                present: false,
                note: format!("Unknown PE optional header magic 0x{magic:04x}"),
                ..Default::default()
            });
        }
    };

    if opt_hdr_size < data_dir_rel + 40 {
        return Ok(AuthenticodeReport {
            present: false,
            note: "PE Optional Header does not include Certificate Table directory".to_string(),
            ..Default::default()
        });
    }

    let num_rvas = u32::from_le_bytes([
        opt_hdr[rva_count_rel],
        opt_hdr[rva_count_rel + 1],
        opt_hdr[rva_count_rel + 2],
        opt_hdr[rva_count_rel + 3],
    ]);
    let checksum_offset = opt_hdr_offset + 64;
    let cert_dir_offset = opt_hdr_offset + (data_dir_rel + 4 * 8) as u64;
    let size_of_headers =
        u32::from_le_bytes([opt_hdr[60], opt_hdr[61], opt_hdr[62], opt_hdr[63]]) as u64;

    if num_rvas <= 4 {
        return Ok(AuthenticodeReport {
            present: false,
            note: "No Certificate Table present in PE image".to_string(),
            ..Default::default()
        });
    }

    let cert_entry = &opt_hdr[data_dir_rel + 32..data_dir_rel + 40];
    let cert_table_offset =
        u32::from_le_bytes([cert_entry[0], cert_entry[1], cert_entry[2], cert_entry[3]]) as u64;
    let cert_table_size =
        u32::from_le_bytes([cert_entry[4], cert_entry[5], cert_entry[6], cert_entry[7]]) as u64;

    if cert_table_offset == 0
        || cert_table_size < 8
        || cert_table_offset + cert_table_size > file_len
    {
        return Ok(AuthenticodeReport {
            present: false,
            note: "PE image has no valid embedded Authenticode signature".to_string(),
            ..Default::default()
        });
    }

    // Parse section headers for Authenticode hashing order.
    let sec_table_offset = opt_hdr_offset + opt_hdr_size as u64;
    f.seek(SeekFrom::Start(sec_table_offset))?;
    let mut sections: Vec<(u64, u64)> = Vec::with_capacity(num_sections);
    for _ in 0..num_sections {
        let mut sh = [0u8; 40];
        if f.read_exact(&mut sh).is_err() {
            break;
        }
        let size_of_raw = u32::from_le_bytes([sh[16], sh[17], sh[18], sh[19]]) as u64;
        let ptr_to_raw = u32::from_le_bytes([sh[20], sh[21], sh[22], sh[23]]) as u64;
        if size_of_raw > 0 && ptr_to_raw + size_of_raw <= file_len {
            sections.push((ptr_to_raw, size_of_raw));
        }
    }
    sections.sort_by_key(|&(ptr, _)| ptr);

    // Compute PE Authenticode digests (SHA-256 and SHA-1 simultaneously).
    let (computed_sha256, computed_sha1) = compute_pe_digests(
        &mut f,
        file_len,
        checksum_offset,
        cert_dir_offset,
        size_of_headers,
        &sections,
        cert_table_offset,
        cert_table_size,
    )?;

    // Read WIN_CERTIFICATE (guard against absurdly huge tables; Dell DUP PKCS#7 is typically < 64 KB).
    if cert_table_size > 16 * 1024 * 1024 {
        return Ok(AuthenticodeReport {
            present: true,
            note: format!("Certificate table unusually large ({cert_table_size} bytes)"),
            ..Default::default()
        });
    }

    f.seek(SeekFrom::Start(cert_table_offset))?;
    let mut win_cert = vec![0u8; cert_table_size as usize];
    f.read_exact(&mut win_cert)?;
    let dw_len = u32::from_le_bytes([win_cert[0], win_cert[1], win_cert[2], win_cert[3]]) as usize;
    let cert_type = u16::from_le_bytes([win_cert[6], win_cert[7]]);
    if cert_type != 0x0002 || dw_len <= 8 || dw_len > win_cert.len() {
        return Ok(AuthenticodeReport {
            present: true,
            note: format!("Unsupported WIN_CERTIFICATE type 0x{cert_type:04x}"),
            ..Default::default()
        });
    }

    let pkcs7 = &win_cert[8..dw_len];
    let parsed = parse_pkcs7_authenticode(pkcs7);

    let (digest_algorithm, digest_match) = match (&parsed.digest_alg, &parsed.digest_bytes) {
        (Some(alg), Some(expected)) if alg == "sha256" => (
            Some(alg.clone()),
            expected.as_slice() == computed_sha256.as_slice(),
        ),
        (Some(alg), Some(expected)) if alg == "sha1" => (
            Some(alg.clone()),
            expected.as_slice() == computed_sha1.as_slice(),
        ),
        (Some(alg), _) => (Some(alg.clone()), false),
        _ => (None, false),
    };

    let note = if digest_match && parsed.dell_signer {
        "Embedded PE Authenticode digest matches and Dell signer certificate present (still verify iDRAC7/8 cert-store acceptance separately)".to_string()
    } else if digest_match {
        "Embedded PE Authenticode digest matches (signer CN/O is not recognized as Dell)"
            .to_string()
    } else {
        "Embedded PKCS#7 present, but PE Authenticode digest did not verify against SpcIndirectDataContent".to_string()
    };

    Ok(AuthenticodeReport {
        present: true,
        digest_algorithm,
        digest_match,
        signer_cn: parsed.signer_cn,
        signer_org: parsed.signer_org,
        dell_signer: parsed.dell_signer,
        cert_thumbprint_sha256: parsed.cert_thumbprint_sha256,
        note,
    })
}

#[allow(clippy::too_many_arguments)]
fn compute_pe_digests(
    f: &mut File,
    file_len: u64,
    checksum_offset: u64,
    cert_dir_offset: u64,
    size_of_headers: u64,
    sections: &[(u64, u64)],
    cert_table_offset: u64,
    cert_table_size: u64,
) -> Result<([u8; 32], [u8; 20])> {
    let mut sha256 = Sha256::new();
    let mut sha1 = Sha1::new();

    // 1. Hash from 0..checksum_offset
    hash_range(f, 0, checksum_offset, &mut sha256, &mut sha1)?;
    // 2. Skip 4-byte CheckSum, hash up to cert_dir_offset
    hash_range(
        f,
        checksum_offset + 4,
        cert_dir_offset - (checksum_offset + 4),
        &mut sha256,
        &mut sha1,
    )?;
    // 3. Skip 8-byte Certificate Table directory entry, hash up to size_of_headers
    let after_cert_dir = cert_dir_offset + 8;
    let headers_end = size_of_headers.min(file_len);
    if headers_end > after_cert_dir {
        hash_range(
            f,
            after_cert_dir,
            headers_end - after_cert_dir,
            &mut sha256,
            &mut sha1,
        )?;
    }

    // 4. Hash sections in ascending PointerToRawData order
    let mut sum_of_bytes_hashed = headers_end;
    for &(ptr, len) in sections {
        hash_range(f, ptr, len, &mut sha256, &mut sha1)?;
        sum_of_bytes_hashed = sum_of_bytes_hashed.saturating_add(len);
    }

    // 5. Hash remaining extra data between sum_of_bytes_hashed and the Certificate Table
    let trailing_end = if cert_table_offset >= sum_of_bytes_hashed {
        cert_table_offset
    } else {
        file_len.saturating_sub(cert_table_size)
    };
    if trailing_end > sum_of_bytes_hashed {
        hash_range(
            f,
            sum_of_bytes_hashed,
            trailing_end - sum_of_bytes_hashed,
            &mut sha256,
            &mut sha1,
        )?;
    }

    let mut out256 = [0u8; 32];
    out256.copy_from_slice(&sha256.finalize());
    let mut out1 = [0u8; 20];
    out1.copy_from_slice(&sha1.finalize());
    Ok((out256, out1))
}

fn hash_range(
    f: &mut File,
    start: u64,
    mut remaining: u64,
    sha256: &mut Sha256,
    sha1: &mut Sha1,
) -> Result<()> {
    if remaining == 0 {
        return Ok(());
    }
    f.seek(SeekFrom::Start(start))?;
    let mut buf = [0u8; 64 * 1024];
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = f.read(&mut buf[..to_read])?;
        if n == 0 {
            break;
        }
        sha256.update(&buf[..n]);
        sha1.update(&buf[..n]);
        remaining -= n as u64;
    }
    Ok(())
}

#[derive(Default)]
struct ParsedPkcs7 {
    digest_alg: Option<String>,
    digest_bytes: Option<Vec<u8>>,
    signer_cn: Option<String>,
    signer_org: Option<String>,
    dell_signer: bool,
    cert_thumbprint_sha256: Option<String>,
}

/// Minimal safe ASN.1 DER TLV element.
struct DerNode<'a> {
    tag: u8,
    raw: &'a [u8],
    value: &'a [u8],
    rest: &'a [u8],
}

fn read_der(input: &[u8]) -> Option<DerNode<'_>> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, hdr_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_bytes = (len_byte & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_bytes)
    };
    if input.len() < hdr_len.checked_add(len)? {
        return None;
    }
    Some(DerNode {
        tag,
        raw: &input[..hdr_len + len],
        value: &input[hdr_len..hdr_len + len],
        rest: &input[hdr_len + len..],
    })
}

fn parse_pkcs7_authenticode(der: &[u8]) -> ParsedPkcs7 {
    let mut out = ParsedPkcs7::default();

    // ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT SignedData }
    let Some(ci) = read_der(der) else {
        return out;
    };
    if ci.tag != 0x30 {
        return out;
    }
    let Some(content_type) = read_der(ci.value) else {
        return out;
    };
    let Some(explicit0) = read_der(content_type.rest) else {
        return out;
    };
    let Some(signed_data) = read_der(explicit0.value) else {
        return out;
    };
    if signed_data.tag != 0x30 {
        return out;
    }

    // SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo, [0] certificates, ... }
    let Some(ver) = read_der(signed_data.value) else {
        return out;
    };
    let Some(digest_algs) = read_der(ver.rest) else {
        return out;
    };
    let Some(encap_ci) = read_der(digest_algs.rest) else {
        return out;
    };

    extract_spc_digest(encap_ci.value, &mut out);

    // Walk remaining fields in SignedData looking for [0] IMPLICIT CertificateSet (tag 0xA0)
    let mut cursor = encap_ci.rest;
    while let Some(node) = read_der(cursor) {
        if node.tag == 0xA0 {
            extract_certificates(node.value, &mut out);
            break;
        }
        cursor = node.rest;
    }

    out
}

fn extract_spc_digest(encap_value: &[u8], out: &mut ParsedPkcs7) {
    let Some(oid) = read_der(encap_value) else {
        return;
    };
    if oid.tag != 0x06 || oid.value != OID_SPC_INDIRECT_DATA {
        return;
    }
    let Some(explicit0) = read_der(oid.rest) else {
        return;
    };
    let Some(spc) = read_der(explicit0.value) else {
        return;
    };
    if spc.tag != 0x30 {
        return;
    }
    // SpcIndirectDataContent ::= SEQUENCE { data SpcAttributeTypeAndOptionalValue, messageDigest DigestInfo }
    let Some(data_field) = read_der(spc.value) else {
        return;
    };
    let Some(digest_info) = read_der(data_field.rest) else {
        return;
    };
    if digest_info.tag != 0x30 {
        return;
    }
    // DigestInfo ::= SEQUENCE { digestAlgorithm AlgorithmIdentifier, digest OCTET STRING }
    let Some(alg_id) = read_der(digest_info.value) else {
        return;
    };
    let Some(digest_octets) = read_der(alg_id.rest) else {
        return;
    };
    if alg_id.tag == 0x30 && digest_octets.tag == 0x04 {
        if let Some(alg_oid) = read_der(alg_id.value) {
            if alg_oid.tag == 0x06 {
                out.digest_alg = if alg_oid.value == OID_SHA256 {
                    Some("sha256".to_string())
                } else if alg_oid.value == OID_SHA1 {
                    Some("sha1".to_string())
                } else {
                    Some(format!("oid:{}", hex_lower(alg_oid.value)))
                };
                out.digest_bytes = Some(digest_octets.value.to_vec());
            }
        }
    }
}

fn extract_certificates(certs_der: &[u8], out: &mut ParsedPkcs7) {
    let mut cursor = certs_der;
    let mut fallback_cn: Option<String> = None;
    let mut fallback_org: Option<String> = None;
    let mut fallback_fp: Option<String> = None;

    while let Some(cert) = read_der(cursor) {
        if cert.tag == 0x30 {
            let (cn, org) = extract_x509_subject_cn_org(cert.value);
            let fp = hex_lower(&Sha256::digest(cert.raw));
            let is_dell = is_dell_identity(cn.as_deref()) || is_dell_identity(org.as_deref());
            if is_dell {
                out.dell_signer = true;
                out.signer_cn = cn;
                out.signer_org = org;
                out.cert_thumbprint_sha256 = Some(fp);
                return;
            }
            if fallback_cn.is_none() && cn.is_some() {
                fallback_cn = cn;
                fallback_org = org;
                fallback_fp = Some(fp);
            }
        }
        cursor = cert.rest;
    }

    if out.signer_cn.is_none() {
        out.signer_cn = fallback_cn;
        out.signer_org = fallback_org;
        out.cert_thumbprint_sha256 = fallback_fp;
    }
}

fn extract_x509_subject_cn_org(cert_seq: &[u8]) -> (Option<String>, Option<String>) {
    // Certificate ::= SEQUENCE { tbsCertificate TBSCertificate, signatureAlgorithm, signatureValue }
    let Some(tbs) = read_der(cert_seq) else {
        return (None, None);
    };
    if tbs.tag != 0x30 {
        return (None, None);
    }
    let mut cursor = tbs.value;
    // Optional [0] EXPLICIT version
    if let Some(first) = read_der(cursor) {
        if first.tag == 0xA0 {
            cursor = first.rest;
        }
    }
    // Skip serialNumber, signature, issuer, validity (4 elements)
    for _ in 0..4 {
        let Some(next) = read_der(cursor) else {
            return (None, None);
        };
        cursor = next.rest;
    }
    // 5th element is subject Name ::= SEQUENCE OF RelativeDistinguishedName
    let Some(subject) = read_der(cursor) else {
        return (None, None);
    };
    if subject.tag != 0x30 {
        return (None, None);
    }

    let mut cn = None;
    let mut org = None;
    let mut rdn_cur = subject.value;
    while let Some(rdn) = read_der(rdn_cur) {
        if rdn.tag == 0x31 {
            let mut atv_cur = rdn.value;
            while let Some(atv) = read_der(atv_cur) {
                if atv.tag == 0x30 {
                    if let Some(oid) = read_der(atv.value) {
                        if let Some(val) = read_der(oid.rest) {
                            if oid.tag == 0x06 {
                                let text = String::from_utf8_lossy(val.value).trim().to_string();
                                if oid.value == OID_COMMON_NAME && !text.is_empty() {
                                    cn = Some(text);
                                } else if oid.value == OID_ORGANIZATION && !text.is_empty() {
                                    org = Some(text);
                                }
                            }
                        }
                    }
                }
                atv_cur = atv.rest;
            }
        }
        rdn_cur = rdn.rest;
    }

    (cn, org)
}

fn is_dell_identity(s: Option<&str>) -> bool {
    let Some(s) = s else {
        return false;
    };
    let lower = s.to_ascii_lowercase();
    lower.contains("dell inc")
        || lower.contains("dell products")
        || lower.contains("dell technologies")
        || lower == "dell"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_pe_file_reports_not_present() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("dummy.bin");
        std::fs::write(&p, b"not a windows pe binary at all, just text padding to exceed 64 bytes for test coverage!").unwrap();
        let report = inspect_pe_authenticode(&p).unwrap();
        assert!(!report.present);
        assert!(!report.digest_match);
    }

    #[test]
    fn dell_identity_matcher_works() {
        assert!(is_dell_identity(Some("Dell Inc.")));
        assert!(is_dell_identity(Some("Dell Products L.P.")));
        assert!(is_dell_identity(Some("Dell Technologies")));
        assert!(!is_dell_identity(Some("Example Corp")));
    }
}
