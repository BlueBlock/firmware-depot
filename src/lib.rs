//! `firmware-depot`: Self-hosted, offline-first Local Firmware & Legacy ISO Library.
//!
//! Provides:
//! - Dell UTF-16 `Catalog.xml.gz` parsing, exact `SystemID` / PCI ID matching, pinned-build
//!   overrides, pure-Rust PE Authenticode inspection, and trimmed `Catalog.xml` generation.
//! - Non-destructive legacy ISO ingestion with read-only ISO9660 directory inspection.
//! - Non-Dell vendor firmware archiving (switches, APs, motherboards, retail NIC/HBA/drives).
//! - Self-contained, zero-CDN offline HTML catalog UI with strictly relative links.
//! - Read-only plain-HTTP/1.1 LAN static server tuned for Dell iDRAC7/8 Lifecycle Controller.

pub mod archive;
pub mod authenticode;
pub mod dell;
pub mod error;
pub mod iso;
pub mod model;
pub mod server;
pub mod ui;
pub mod vendor;
