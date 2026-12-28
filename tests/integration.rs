//! End-to-end integration tests for `firmware-depot`.

use firmware_depot::archive::ArchiveLayout;
use firmware_depot::dell::{
    SyncOptions, decode_catalog_bytes, encode_utf16le_bom, mark_dell_verification,
    parse_dell_catalog_xml, sync_dell, verify_archive,
};
use firmware_depot::model::{
    FleetProfile, PciRule, PinOverride, SystemRule, VerificationMatrix, VerificationState,
};
use firmware_depot::server::{ServerConfig, run_healthcheck, spawn_server};
use firmware_depot::ui::{build_catalog_ui, populate_demo_archive};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;

#[test]
fn end_to_end_demo_verify_and_http_serve() {
    let dir = tempfile::tempdir().unwrap();
    let layout = ArchiveLayout::new(dir.path());
    let inv = populate_demo_archive(&layout).unwrap();

    assert_eq!(inv.summary.dell_count, 4);
    assert_eq!(inv.summary.iso_count, 1);
    assert_eq!(inv.summary.vendor_count, 1);
    assert_eq!(inv.summary.pinned_count, 2);

    // Offline verification must pass with zero integrity/case errors.
    let vrep = verify_archive(&layout).unwrap();
    assert!(
        vrep.errors.is_empty(),
        "unexpected errors: {:?}",
        vrep.errors
    );

    // Trimmed Catalog.xml must be valid UTF-16LE and reference archived DUPs.
    let raw_cat = fs::read(layout.dell_repo_dir().join("Catalog.xml")).unwrap();
    assert!(
        raw_cat.starts_with(&[0xFF, 0xFE]),
        "Catalog.xml must have UTF-16LE BOM"
    );
    let decoded = decode_catalog_bytes(&raw_cat).unwrap();
    let comps = parse_dell_catalog_xml(&decoded).unwrap();
    assert_eq!(comps.len(), 3); // 3 active entries have raw XML; rejected entry excluded from catalog

    // Generated HTML UI must have zero third-party CDNs and strictly relative links.
    let html = fs::read_to_string(layout.catalog_dir().join("index.html")).unwrap();
    assert!(!html.contains("https://cdn"), "no CDN links allowed");
    assert!(
        !html.contains("googleapis.com"),
        "no external font links allowed"
    );
    assert!(html.contains("../dell/repo/Catalog.xml"));

    // Serve over plain HTTP/1.1 and verify key endpoints.
    let srv = spawn_server(ServerConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        archive_root: dir.path().to_path_buf(),
    })
    .unwrap();

    run_healthcheck(srv.local_addr()).unwrap();

    let mut s = TcpStream::connect(srv.local_addr()).unwrap();
    s.write_all(b"GET /catalog/ HTTP/1.1\r\nHost: 192.0.2.10\r\n\r\n")
        .unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK"));
    assert!(resp.contains("Content-Type: text/html; charset=utf-8"));
    assert!(resp.contains("Firmware Depot"));

    let mut s2 = TcpStream::connect(srv.local_addr()).unwrap();
    s2.write_all(b"GET /dell/repo/pins/Network_Firmware_WTTP6_WN64_22.0.9.EXE HTTP/1.1\r\nHost: 192.0.2.10\r\nRange: bytes=0-3\r\n\r\n")
        .unwrap();
    let mut resp2 = Vec::new();
    s2.read_to_end(&mut resp2).unwrap();
    let text2 = String::from_utf8_lossy(&resp2);
    assert!(text2.starts_with("HTTP/1.1 206 Partial Content"));
    assert!(text2.contains("Content-Type: application/octet-stream"));
    assert!(resp2.ends_with(b"MZ\x90\x00"));

    srv.stop();
}

#[test]
fn offline_sync_with_local_pin_and_mark_preserves_verification_status() {
    let dir = tempfile::tempdir().unwrap();
    let layout = ArchiveLayout::new(dir.path());
    layout.ensure_dirs().unwrap();

    // Stage a local pinned DUP in dell/pins/
    let pin_bytes = b"MZ\x90\x00PINNED-X520-WTTP6-TEST-BINARY";
    fs::write(
        layout
            .dell_pins_dir()
            .join("Network_Firmware_WTTP6_WN64_22.0.9.EXE"),
        pin_bytes,
    )
    .unwrap();

    // Stage a local UTF-16 Catalog.xml containing a newer repack that should be superseded
    let sample_catalog = r#"<?xml version="1.0" encoding="utf-16"?>
<Manifest baseLocation="downloads.dell.com" dateTime="2026-01-01T00:00:00Z">
  <SoftwareComponent path="FOLDER999M/1/Network_Firmware_NEW2257_WN64_22.5.7.EXE" releaseID="NEW2257" vendorVersion="22.5.7" dellVersion="22.5.7" packageType="LW64" size="999">
    <Name><Display lang="en">Intel NIC 22.5.7</Display></Name>
    <ComponentType value="FRMW"/>
    <Category value="NI"><Display lang="en">Network</Display></Category>
    <SupportedSystems><Brand key="3"><Model systemID="0619"/></Brand></SupportedSystems>
    <SupportedDevices><Device componentID="1"><PCIInfo vendorID="8086" deviceID="154d" subVendorID="8086" subDeviceID="7b11"/></Device></SupportedDevices>
  </SoftwareComponent>
</Manifest>"#;
    let cat_path = dir.path().join("upstream-sample.xml");
    fs::write(&cat_path, encode_utf16le_bom(sample_catalog)).unwrap();

    let profile = FleetProfile {
        systems: vec![SystemRule {
            system_id: "0619".to_string(),
            label: "Example 13G".to_string(),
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
            local_pin_file: Some("Network_Firmware_WTTP6_WN64_22.0.9.EXE".to_string()),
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

    let rep = sync_dell(
        &layout,
        &profile,
        &SyncOptions {
            catalog_file: Some(cat_path.clone()),
            dry_run: false,
            offline: true,
            timeout_secs: 30,
        },
    )
    .unwrap();
    assert_eq!(rep.pinned_applied, 1);
    assert_eq!(rep.matched_components, 0); // NEW2257 superseded by pin

    // Mark WTTP6 verified on iDRAC8 and confirm re-sync preserves that verification state
    let marked = mark_dell_verification(
        &layout,
        "WTTP6",
        "idrac8",
        VerificationState::Verified,
        Some("Accepted on iDRAC8 2.86.86.86"),
    )
    .unwrap();
    assert_eq!(marked, 1);

    let _ = sync_dell(
        &layout,
        &profile,
        &SyncOptions {
            catalog_file: Some(cat_path),
            dry_run: false,
            offline: true,
            timeout_secs: 30,
        },
    )
    .unwrap();

    let inv = build_catalog_ui(&layout, Some(&profile)).unwrap();
    assert_eq!(inv.dell_packages.len(), 1);
    assert_eq!(
        inv.dell_packages[0].verification.idrac8,
        VerificationState::Verified
    );
    assert_eq!(
        inv.dell_packages[0].verification.notes,
        "Accepted on iDRAC8 2.86.86.86"
    );
}
