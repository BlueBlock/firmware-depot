//! Self-contained, zero-CDN offline HTML catalog UI generator and synthetic RFC 5737 demo builder.

use crate::archive::{ArchiveLayout, now_rfc3339};
use crate::dell::{generate_trimmed_catalog, load_dell_manifest, save_dell_manifest};
use crate::error::Result;
use crate::iso::{IsoIngestParams, ingest_iso, load_iso_manifest};
use crate::model::{
    AuthenticodeReport, DellManifest, DellPackageRecord, DellPackageSummary, FleetProfile,
    InventorySummary, SCHEMA_VERSION, UnifiedInventory, VerificationMatrix, VerificationState,
};
use crate::vendor::{VendorAddParams, add_vendor_firmware, load_vendor_manifest};
use std::collections::BTreeMap;
use std::fs;

const TEMPLATE_HTML: &str = include_str!("../web/template.html");
const DATA_PLACEHOLDER: &str = "__FIRMWARE_DEPOT_INVENTORY_JSON__";

/// Builds `<ARCHIVE_ROOT>/catalog/inventory.json` and `<ARCHIVE_ROOT>/catalog/index.html`.
///
/// The generated HTML has zero external CDN dependencies and uses strictly relative asset links
/// so it renders identically over `file://`, plain HTTP LAN, and HTTPS reverse proxies.
pub fn build_catalog_ui(
    layout: &ArchiveLayout,
    profile: Option<&FleetProfile>,
) -> Result<UnifiedInventory> {
    layout.ensure_dirs()?;

    let dell_manifest = load_dell_manifest(layout)?;
    let iso_manifest = load_iso_manifest(layout)?;
    let vendor_manifest = load_vendor_manifest(layout)?;

    let dell_packages: Vec<DellPackageSummary> = dell_manifest
        .packages
        .iter()
        .map(DellPackageSummary::from)
        .collect();

    let mut total_bytes: u64 = 0;
    let mut idrac_verified_count = 0usize;
    let mut idrac_rejected_count = 0usize;
    let mut pinned_count = 0usize;

    for pkg in &dell_packages {
        total_bytes = total_bytes.saturating_add(pkg.size_bytes);
        if pkg.pinned {
            pinned_count += 1;
        }
        if pkg.verification.idrac7 == VerificationState::Verified
            || pkg.verification.idrac8 == VerificationState::Verified
            || pkg.verification.idrac9 == VerificationState::Verified
        {
            idrac_verified_count += 1;
        }
        if pkg.verification.idrac7 == VerificationState::Rejected
            || pkg.verification.idrac8 == VerificationState::Rejected
            || pkg.verification.idrac9 == VerificationState::Rejected
        {
            idrac_rejected_count += 1;
        }
    }
    for iso in &iso_manifest.isos {
        total_bytes = total_bytes.saturating_add(iso.size_bytes);
    }
    for v in &vendor_manifest.packages {
        total_bytes = total_bytes.saturating_add(v.size_bytes);
    }

    let mut system_labels = BTreeMap::new();
    if let Some(p) = profile {
        for s in &p.systems {
            if !s.label.is_empty() {
                system_labels.insert(s.system_id.to_ascii_uppercase(), s.label.clone());
            }
        }
    }

    let inventory = UnifiedInventory {
        schema_version: SCHEMA_VERSION,
        generated_at: now_rfc3339(),
        generator_version: env!("CARGO_PKG_VERSION").to_string(),
        summary: InventorySummary {
            dell_count: dell_packages.len(),
            iso_count: iso_manifest.isos.len(),
            vendor_count: vendor_manifest.packages.len(),
            total_bytes,
            idrac_verified_count,
            idrac_rejected_count,
            pinned_count,
        },
        dell_packages,
        isos: iso_manifest.isos,
        vendor_packages: vendor_manifest.packages,
        system_labels,
    };

    let pretty_json = serde_json::to_string_pretty(&inventory)?;
    layout.write_atomic(
        &layout.catalog_dir().join("inventory.json"),
        pretty_json.as_bytes(),
    )?;

    // Escape `</` and `<script` sequences so embedded JSON can never break out of `<script>`.
    let safe_embedded_json = serde_json::to_string(&inventory)?
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");

    let html = TEMPLATE_HTML.replace(DATA_PLACEHOLDER, &safe_embedded_json);
    layout.write_atomic(&layout.catalog_dir().join("index.html"), html.as_bytes())?;

    Ok(inventory)
}

/// Populates a synthetic, 100% public-safe (RFC 5737) demo archive for local UI previews and
/// Playwright E2E CI testing.
pub fn populate_demo_archive(layout: &ArchiveLayout) -> Result<UnifiedInventory> {
    layout.ensure_dirs()?;

    let dup_bios_rel = "FOLDER100001M/1/BIOS_DEMO_WN64_2.19.0.EXE";
    let dup_x520_rel = "pins/Network_Firmware_WTTP6_WN64_22.0.9.EXE";
    let dup_hba_ok_rel = "pins/SAS-Non-RAID_Firmware_124X2_WN64_16.17.01.00_A08_04.EXE";
    let dup_hba_bad_rel = "FOLDER100004M/1/SAS-Non-RAID_Firmware_124X2_WN64_16.17.01.00_A08_05.EXE";

    let bios_bytes = b"MZ\x90\x00DEMO-BIOS-2.19.0-PAYLOAD-SYNTHETIC-TEST-ONLY";
    let x520_bytes = b"MZ\x90\x00DEMO-X520-WTTP6-22.0.9-PINNED-SYNTHETIC-TEST";
    let hba_ok_bytes = b"MZ\x90\x00DEMO-HBA330-A08-04-VERIFIED-SYNTHETIC-TEST";
    let hba_bad_bytes = b"MZ\x90\x00DEMO-HBA330-A08-05-REJECTED-SYNTHETIC-TEST";

    layout.write_atomic(&layout.dell_repo_dir().join(dup_bios_rel), bios_bytes)?;
    layout.write_atomic(&layout.dell_repo_dir().join(dup_x520_rel), x520_bytes)?;
    layout.write_atomic(&layout.dell_repo_dir().join(dup_hba_ok_rel), hba_ok_bytes)?;
    layout.write_atomic(&layout.dell_repo_dir().join(dup_hba_bad_rel), hba_bad_bytes)?;

    let (s1, h1) = crate::archive::sha256_file(&layout.dell_repo_dir().join(dup_bios_rel))?;
    let (s2, h2) = crate::archive::sha256_file(&layout.dell_repo_dir().join(dup_x520_rel))?;
    let (s3, h3) = crate::archive::sha256_file(&layout.dell_repo_dir().join(dup_hba_ok_rel))?;
    let (s4, h4) = crate::archive::sha256_file(&layout.dell_repo_dir().join(dup_hba_bad_rel))?;

    let dell_manifest = DellManifest {
        schema_version: SCHEMA_VERSION,
        updated_at: now_rfc3339(),
        catalog_snapshot: Some("Catalog-demo-snapshot.xml.gz".to_string()),
        packages: vec![
            DellPackageRecord {
                release_id: "BIOS13G".to_string(),
                name: "Dell Server BIOS 2.19.0 (Example 13G)".to_string(),
                version: "2.19.0".to_string(),
                dell_version: "2.19.0".to_string(),
                component_type: "BIOS".to_string(),
                category: "BIOS".to_string(),
                package_type: "LW64".to_string(),
                repo_path: dup_bios_rel.to_string(),
                source_url: "https://downloads.dell.com/FOLDER100001M/1/BIOS_DEMO_WN64_2.19.0.EXE".to_string(),
                size_bytes: s1,
                sha256: h1,
                pinned: false,
                pin_reason: String::new(),
                system_ids: vec!["0619".to_string(), "0618".to_string()],
                pci_ids: vec![],
                matched_rules: vec!["system:PowerEdge 13G Example".to_string()],
                authenticode: AuthenticodeReport {
                    present: true,
                    digest_algorithm: Some("sha256".to_string()),
                    digest_match: true,
                    signer_cn: Some("Dell Inc.".to_string()),
                    signer_org: Some("Dell Inc.".to_string()),
                    dell_signer: true,
                    cert_thumbprint_sha256: Some("demo000000000000000000000000000000000000000000000000000000000001".to_string()),
                    note: "Synthetic demo fixture".to_string(),
                },
                verification: VerificationMatrix {
                    idrac7: VerificationState::Na,
                    idrac8: VerificationState::Verified,
                    idrac9: VerificationState::Na,
                    notes: "Staged via NextReboot on iDRAC8 2.86.86.86".to_string(),
                },
                raw_component_xml: Some(format!(
                    "<SoftwareComponent path=\"{dup_bios_rel}\" releaseID=\"BIOS13G\" vendorVersion=\"2.19.0\" packageType=\"LW64\" size=\"{s1}\"><Name><Display lang=\"en\">Dell Server BIOS 2.19.0</Display></Name></SoftwareComponent>"
                )),
            },
            DellPackageRecord {
                release_id: "WTTP6".to_string(),
                name: "Intel X520 / I350 Network Firmware 22.0.9".to_string(),
                version: "22.0.9".to_string(),
                dell_version: "22.0.9".to_string(),
                component_type: "FRMW".to_string(),
                category: "Network".to_string(),
                package_type: "LW64".to_string(),
                repo_path: dup_x520_rel.to_string(),
                source_url: "local-pin:Network_Firmware_WTTP6_WN64_22.0.9.EXE".to_string(),
                size_bytes: s2,
                sha256: h2,
                pinned: true,
                pin_reason: "Final Dell DUP supporting Intel X520 (22.5.7+ drops X520)".to_string(),
                system_ids: vec!["0619".to_string(), "0618".to_string()],
                pci_ids: vec![
                    "8086:154d:8086:7b11".to_string(),
                    "1028:1f72".to_string(),
                ],
                matched_rules: vec!["pin:x520-wttp6-22.0.9".to_string()],
                authenticode: AuthenticodeReport {
                    present: true,
                    digest_algorithm: Some("sha256".to_string()),
                    digest_match: true,
                    signer_cn: Some("Dell Inc.".to_string()),
                    signer_org: Some("Dell Inc.".to_string()),
                    dell_signer: true,
                    cert_thumbprint_sha256: Some("demo000000000000000000000000000000000000000000000000000000000002".to_string()),
                    note: "Synthetic demo fixture".to_string(),
                },
                verification: VerificationMatrix {
                    idrac7: VerificationState::Untested,
                    idrac8: VerificationState::Verified,
                    idrac9: VerificationState::Na,
                    notes: "Pinned known-good X520 release".to_string(),
                },
                raw_component_xml: Some(format!(
                    "<SoftwareComponent path=\"{dup_x520_rel}\" releaseID=\"WTTP6\" vendorVersion=\"22.0.9\" packageType=\"LW64\" size=\"{s2}\"><Name><Display lang=\"en\">Intel X520 / I350 Network Firmware 22.0.9</Display></Name></SoftwareComponent>"
                )),
            },
            DellPackageRecord {
                release_id: "124X2".to_string(),
                name: "Dell HBA330 Mini Firmware 16.17.01.00 (A08_04)".to_string(),
                version: "16.17.01.00".to_string(),
                dell_version: "A08_04".to_string(),
                component_type: "FRMW".to_string(),
                category: "SAS Non-RAID".to_string(),
                package_type: "LW64".to_string(),
                repo_path: dup_hba_ok_rel.to_string(),
                source_url: "local-pin:HBA330_124X2_A08_04.EXE".to_string(),
                size_bytes: s3,
                sha256: h3,
                pinned: true,
                pin_reason: "Accepted by iDRAC8 frozen signing-certificate store (_A08_05 rejected)".to_string(),
                system_ids: vec!["0619".to_string()],
                pci_ids: vec!["1000:0097:1028:1f53".to_string()],
                matched_rules: vec!["pin:hba330-124x2-a08-04".to_string()],
                authenticode: AuthenticodeReport {
                    present: true,
                    digest_algorithm: Some("sha256".to_string()),
                    digest_match: true,
                    signer_cn: Some("Dell Inc.".to_string()),
                    signer_org: Some("Dell Inc.".to_string()),
                    dell_signer: true,
                    cert_thumbprint_sha256: Some("demo000000000000000000000000000000000000000000000000000000000003".to_string()),
                    note: "Synthetic demo fixture".to_string(),
                },
                verification: VerificationMatrix {
                    idrac7: VerificationState::Na,
                    idrac8: VerificationState::Verified,
                    idrac9: VerificationState::Verified,
                    notes: "Flashed cleanly via iDRAC8 2.86.86.86".to_string(),
                },
                raw_component_xml: Some(format!(
                    "<SoftwareComponent path=\"{dup_hba_ok_rel}\" releaseID=\"124X2\" vendorVersion=\"16.17.01.00\" packageType=\"LW64\" size=\"{s3}\"><Name><Display lang=\"en\">Dell HBA330 Mini 16.17.01.00 A08_04</Display></Name></SoftwareComponent>"
                )),
            },
            DellPackageRecord {
                release_id: "124X2-A0805".to_string(),
                name: "Dell HBA330 Mini Repack 16.17.01.00 (A08_05)".to_string(),
                version: "16.17.01.00".to_string(),
                dell_version: "A08_05".to_string(),
                component_type: "FRMW".to_string(),
                category: "SAS Non-RAID".to_string(),
                package_type: "LW64".to_string(),
                repo_path: dup_hba_bad_rel.to_string(),
                source_url: "https://downloads.dell.com/FOLDER100004M/1/SAS-Non-RAID_Firmware_124X2_WN64_16.17.01.00_A08_05.EXE".to_string(),
                size_bytes: s4,
                sha256: h4,
                pinned: false,
                pin_reason: String::new(),
                system_ids: vec!["0619".to_string()],
                pci_ids: vec!["1000:0097:1028:1f53".to_string()],
                matched_rules: vec!["pci:HBA330 Mini".to_string()],
                authenticode: AuthenticodeReport {
                    present: true,
                    digest_algorithm: Some("sha256".to_string()),
                    digest_match: true,
                    signer_cn: Some("Dell Inc.".to_string()),
                    signer_org: Some("Dell Inc.".to_string()),
                    dell_signer: true,
                    cert_thumbprint_sha256: Some("demo000000000000000000000000000000000000000000000000000000000004".to_string()),
                    note: "Valid Windows Authenticode, rejected by iDRAC8 frozen store".to_string(),
                },
                verification: VerificationMatrix {
                    idrac7: VerificationState::Na,
                    idrac8: VerificationState::Rejected,
                    idrac9: VerificationState::Untested,
                    notes: "Rejected by iDRAC8 2.86.86.86 frozen signing-certificate store; use pinned A08_04 instead".to_string(),
                },
                raw_component_xml: None,
            },
        ],
    };
    save_dell_manifest(layout, &dell_manifest)?;
    generate_trimmed_catalog(layout, &dell_manifest)?;

    // Synthetic untouched legacy ISO
    let tmp_iso = layout.next_staging_path("demo-iso")?;
    let mut iso_img = vec![0u8; 20 * 2048];
    let pvd = &mut iso_img[16 * 2048..17 * 2048];
    pvd[0] = 1;
    pvd[1..6].copy_from_slice(b"CD001");
    pvd[6] = 1;
    pvd[40..54].copy_from_slice(b"DELL_12G_DEMO ");
    pvd[156] = 34;
    pvd[158..162].copy_from_slice(&18u32.to_le_bytes());
    pvd[166..170].copy_from_slice(&2048u32.to_le_bytes());
    pvd[181] = 0x02;
    let dir = &mut iso_img[18 * 2048..19 * 2048];
    let fname = b"BIOS_12G_DEMO.EXE;1";
    dir[0] = (33 + fname.len() + usize::from(fname.len() % 2 == 0)) as u8;
    dir[2..6].copy_from_slice(&19u32.to_le_bytes());
    dir[10..14].copy_from_slice(&16u32.to_le_bytes());
    dir[32] = fname.len() as u8;
    dir[33..33 + fname.len()].copy_from_slice(fname);
    fs::write(&tmp_iso, &iso_img)?;

    let demo_iso_src = layout
        .staging_dir()
        .join("PowerEdge_12G_Platform_Bootable_Demo.iso");
    fs::rename(&tmp_iso, &demo_iso_src)?;
    let _ = ingest_iso(
        layout,
        &IsoIngestParams {
            source_file: &demo_iso_src,
            category: "dell-legacy",
            title: Some("PowerEdge 12G Platform Specific Bootable ISO (Demo)"),
            hardware_tags: vec!["12G".to_string(), "iDRAC7".to_string(), "Demo".to_string()],
            notes: "Original ISO preserved byte-for-byte untouched.".to_string(),
            inspect_contents: true,
        },
    )?;
    let _ = fs::remove_file(&demo_iso_src);

    // Synthetic non-Dell vendor firmware
    let demo_vendor_src = layout.staging_dir().join("switch-os-7.18.2.bin");
    fs::write(&demo_vendor_src, b"DEMO-SWITCH-FIRMWARE-7.18.2")?;
    let _ = add_vendor_firmware(
        layout,
        &VendorAddParams {
            source_file: &demo_vendor_src,
            vendor: "ExampleNet",
            model: "SW-24P-10G",
            category: "network",
            version: "7.18.2",
            hardware_ids: vec!["example-sw-24p".to_string()],
            notes: "Archived known-good LTS switch firmware.".to_string(),
        },
    )?;
    let _ = fs::remove_file(&demo_vendor_src);

    let mut demo_profile = FleetProfile::default();
    demo_profile.systems.push(crate::model::SystemRule {
        system_id: "0619".to_string(),
        label: "PowerEdge 13G (Example)".to_string(),
        component_types: vec![],
        categories: vec![],
        exclude_categories: vec![],
        require_pci_match_for_cards: true,
    });

    build_catalog_ui(layout, Some(&demo_profile))
}
