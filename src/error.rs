//! Error types for `firmware-depot`.

use std::path::PathBuf;
use thiserror::Error;

/// Unified result alias for `firmware-depot`.
pub type Result<T> = std::result::Result<T, DepotError>;

/// Errors produced by `firmware-depot` operations.
#[derive(Debug, Error)]
pub enum DepotError {
    /// Filesystem or network I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// YAML serialization or deserialization error.
    #[error("YAML error: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),

    /// JSON serialization or deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// XML parsing error.
    #[error("XML error: {0}")]
    Xml(#[from] quick_xml::Error),

    /// XML attribute error.
    #[error("XML attribute error: {0}")]
    XmlAttr(#[from] quick_xml::events::attributes::AttrError),

    /// HTTP client error during explicit download operations.
    #[error("HTTP download error: {0}")]
    Http(String),

    /// Invalid configuration, fleet profile, or CLI arguments.
    #[error("configuration error: {0}")]
    Config(String),

    /// Path safety violation (traversal, absolute path, or invalid characters).
    #[error("unsafe path rejected: {0}")]
    UnsafePath(String),

    /// Integrity or verification error.
    #[error("verification error: {0}")]
    Verification(String),

    /// Missing required file or directory.
    #[error("path not found: {}", .0.display())]
    NotFound(PathBuf),

    /// ISO9660 parsing error.
    #[error("ISO9660 error: {0}")]
    Iso(String),
}
