//! Strictly HTTP/1.1 read-only LAN static server tuned for Dell iDRAC7/8 Lifecycle Controller
//! and browser catalog access.
//!
//! Design properties:
//! - Strictly `HTTP/1.1` (no HTTP/2 upgrade surprises).
//! - Accurate `Content-Length`, `Accept-Ranges: bytes`, single-range `206 Partial Content` / `416`,
//!   and clean `HEAD` support.
//! - Zero forced HTTPS redirects, zero HSTS, and zero forced gzip encoding on `.EXE`/`.ISO`/`Catalog.xml`.
//! - Zero writes to disk: compatible with `read_only: true` root filesystems, `:ro` archive mounts,
//!   and non-root `568:568` container execution.
//! - Strict canonicalization and containment checks preventing path traversal, symlink escape,
//!   and access to `_staging/`.

use crate::error::{DepotError, Result};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

const MAX_CONCURRENT_CONNS: usize = 64;
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const WRITE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_REQUEST_LINE: usize = 4096;
const MAX_HEADERS: usize = 64;

/// Configuration for the read-only HTTP/1.1 server.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Socket address to bind (e.g., `0.0.0.0:8080`).
    pub bind: SocketAddr,
    /// Archive root directory (mounted read-only in container deployments).
    pub archive_root: PathBuf,
}

/// Handle to a running background server (useful for integration tests and graceful shutdown).
pub struct RunningServer {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl RunningServer {
    /// Returns the actual bound address (helpful when binding port `0` in tests).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Signals shutdown and waits for the accept loop to exit.
    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.local_addr, Duration::from_millis(200));
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.local_addr, Duration::from_millis(100));
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

/// Runs the HTTP/1.1 server in the foreground until terminated.
pub fn serve_blocking(cfg: ServerConfig) -> Result<()> {
    let canonical_root = fs::canonicalize(&cfg.archive_root).map_err(|e| {
        DepotError::Config(format!(
            "Archive root '{}' is not readable: {e}",
            cfg.archive_root.display()
        ))
    })?;
    let listener = TcpListener::bind(cfg.bind)?;
    let bound = listener.local_addr()?;
    eprintln!(
        "firmware-depot serving read-only HTTP/1.1 on http://{bound} (archive: {})",
        canonical_root.display()
    );

    let root = Arc::new(canonical_root);
    let active = Arc::new(AtomicUsize::new(0));

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => spawn_connection(stream, Arc::clone(&root), Arc::clone(&active)),
            Err(e) => {
                eprintln!("accept error: {e}");
            }
        }
    }
    Ok(())
}

/// Starts the HTTP/1.1 server on a background thread (for tests or embedded orchestration).
pub fn spawn_server(cfg: ServerConfig) -> Result<RunningServer> {
    let canonical_root = fs::canonicalize(&cfg.archive_root)?;
    let listener = TcpListener::bind(cfg.bind)?;
    listener.set_nonblocking(false)?;
    let local_addr = listener.local_addr()?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_bg = Arc::clone(&shutdown);
    let root = Arc::new(canonical_root);
    let active = Arc::new(AtomicUsize::new(0));

    let join = thread::spawn(move || {
        for incoming in listener.incoming() {
            if shutdown_bg.load(Ordering::SeqCst) {
                break;
            }
            if let Ok(stream) = incoming {
                if shutdown_bg.load(Ordering::SeqCst) {
                    break;
                }
                spawn_connection(stream, Arc::clone(&root), Arc::clone(&active));
            }
        }
    });

    Ok(RunningServer {
        local_addr,
        shutdown,
        join: Some(join),
    })
}

fn spawn_connection(stream: TcpStream, root: Arc<PathBuf>, active: Arc<AtomicUsize>) {
    let prev = active.fetch_add(1, Ordering::AcqRel);
    if prev >= MAX_CONCURRENT_CONNS {
        active.fetch_sub(1, Ordering::AcqRel);
        let mut s = stream;
        let _ = write_simple_response(
            &mut s,
            503,
            "Service Unavailable",
            "text/plain; charset=utf-8",
            b"Too many concurrent connections\n",
            false,
        );
        return;
    }

    thread::spawn(move || {
        let _ = handle_connection(stream, &root);
        active.fetch_sub(1, Ordering::AcqRel);
    });
}

fn handle_connection(mut stream: TcpStream, root: &Path) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    let n = reader
        .by_ref()
        .take(MAX_REQUEST_LINE as u64)
        .read_line(&mut request_line)?;
    if n == 0 {
        return Ok(());
    }

    let trimmed = request_line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");

    if !version.starts_with("HTTP/1.") {
        return write_simple_response(
            &mut stream,
            400,
            "Bad Request",
            "text/plain; charset=utf-8",
            b"Bad Request\n",
            false,
        );
    }

    let mut range_header: Option<String> = None;
    for _ in 0..MAX_HEADERS {
        let mut line = String::new();
        let len = reader
            .by_ref()
            .take(MAX_REQUEST_LINE as u64)
            .read_line(&mut line)?;
        if len == 0 {
            break;
        }
        let h = line.trim_end_matches(['\r', '\n']);
        if h.is_empty() {
            break;
        }
        if let Some((name, value)) = h.split_once(':') {
            if name.trim().eq_ignore_ascii_case("range") {
                range_header = Some(value.trim().to_string());
            }
        }
    }

    let is_head = match method {
        "GET" => false,
        "HEAD" => true,
        _ => {
            let resp = "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nContent-Length: 19\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nMethod Not Allowed\n";
            return stream.write_all(resp.as_bytes());
        }
    };

    let path_only = raw_target.split('?').next().unwrap_or("/");
    let decoded_path = match percent_decode(path_only) {
        Some(p) => p,
        None => {
            return write_simple_response(
                &mut stream,
                400,
                "Bad Request",
                "text/plain; charset=utf-8",
                b"Invalid percent-encoding\n",
                is_head,
            );
        }
    };

    // 1. Healthcheck endpoint
    if decoded_path == "/healthz" {
        let archive_ok = root.is_dir();
        if archive_ok {
            return write_simple_response(
                &mut stream,
                200,
                "OK",
                "application/json",
                br#"{"status":"ok","archive_ready":true}"#,
                is_head,
            );
        } else {
            return write_simple_response(
                &mut stream,
                503,
                "Service Unavailable",
                "application/json",
                br#"{"status":"degraded","archive_ready":false}"#,
                is_head,
            );
        }
    }

    // 2. Root landing page (no redirects, plain relative links)
    if decoded_path == "/" {
        let landing = build_landing_html(root);
        return write_simple_response(
            &mut stream,
            200,
            "OK",
            "text/html; charset=utf-8",
            landing.as_bytes(),
            is_head,
        );
    }

    // 3. `/catalog` -> `/catalog/` so relative `../` asset links inside `catalog/index.html` resolve cleanly
    if decoded_path == "/catalog" {
        let resp = "HTTP/1.1 308 Permanent Redirect\r\nLocation: /catalog/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        return stream.write_all(resp.as_bytes());
    }

    // 4. Resolve safe relative file path under allowed top-level directories
    let rel = if decoded_path == "/catalog/" {
        "catalog/index.html".to_string()
    } else {
        decoded_path.trim_start_matches('/').to_string()
    };

    let Some(target) = resolve_safe_serve_path(root, &rel) else {
        return write_simple_response(
            &mut stream,
            404,
            "Not Found",
            "text/plain; charset=utf-8",
            b"Not Found\n",
            is_head,
        );
    };

    serve_file(&mut stream, &target, range_header.as_deref(), is_head)
}

fn resolve_safe_serve_path(root: &Path, rel: &str) -> Option<PathBuf> {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') {
        return None;
    }

    let mut segments = Vec::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains(':') {
            return None;
        }
        segments.push(seg);
    }
    let first = *segments.first()?;
    // Block internal staging and hidden paths; serve only public archive sections.
    if !matches!(first, "catalog" | "dell" | "isos" | "vendors") {
        return None;
    }
    // Never expose upstream snapshots or staging if not requested? Upstream snapshots are harmless RO files,
    // while `_staging` is strictly blocked above.

    let mut candidate = root.to_path_buf();
    for seg in segments {
        candidate.push(seg);
    }

    let canonical = fs::canonicalize(&candidate).ok()?;
    if !canonical.starts_with(root) || !canonical.is_file() {
        return None;
    }
    Some(canonical)
}

fn serve_file(
    stream: &mut TcpStream,
    path: &Path,
    range_hdr: Option<&str>,
    is_head: bool,
) -> io::Result<()> {
    let mut file = File::open(path)?;
    let total_len = file.metadata()?.len();
    let mime = mime_for_path(path);
    let cache_ctrl = cache_control_for_path(path);

    if let Some(range_val) = range_hdr {
        match parse_single_byte_range(range_val, total_len) {
            RangeOutcome::Satisfiable(start, end) => {
                let slice_len = end - start + 1;
                let hdr = format!(
                    "HTTP/1.1 206 Partial Content\r\n\
                     Content-Type: {mime}\r\n\
                     Content-Length: {slice_len}\r\n\
                     Content-Range: bytes {start}-{end}/{total_len}\r\n\
                     Accept-Ranges: bytes\r\n\
                     Cache-Control: {cache_ctrl}\r\n\
                     X-Content-Type-Options: nosniff\r\n\
                     X-Frame-Options: SAMEORIGIN\r\n\
                     Referrer-Policy: no-referrer\r\n\
                     Connection: close\r\n\r\n"
                );
                stream.write_all(hdr.as_bytes())?;
                if !is_head {
                    file.seek(SeekFrom::Start(start))?;
                    stream_range(&mut file, stream, slice_len)?;
                }
                return Ok(());
            }
            RangeOutcome::Unsatisfiable => {
                let hdr = format!(
                    "HTTP/1.1 416 Range Not Satisfiable\r\n\
                     Content-Range: bytes */{total_len}\r\n\
                     Content-Length: 0\r\n\
                     Connection: close\r\n\r\n"
                );
                return stream.write_all(hdr.as_bytes());
            }
            RangeOutcome::Ignore => {}
        }
    }

    let hdr = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: {mime}\r\n\
         Content-Length: {total_len}\r\n\
         Accept-Ranges: bytes\r\n\
         Cache-Control: {cache_ctrl}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: SAMEORIGIN\r\n\
         Referrer-Policy: no-referrer\r\n\
         Connection: close\r\n\r\n"
    );
    stream.write_all(hdr.as_bytes())?;
    if !is_head {
        stream_range(&mut file, stream, total_len)?;
    }
    Ok(())
}

fn stream_range(file: &mut File, stream: &mut TcpStream, mut remaining: u64) -> io::Result<()> {
    let mut buf = [0u8; 64 * 1024];
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = file.read(&mut buf[..to_read])?;
        if n == 0 {
            break;
        }
        stream.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    Ok(())
}

fn write_simple_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    is_head: bool,
) -> io::Result<()> {
    let hdr = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-cache\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: SAMEORIGIN\r\n\
         Referrer-Policy: no-referrer\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes())?;
    if !is_head {
        stream.write_all(body)?;
    }
    Ok(())
}

enum RangeOutcome {
    Satisfiable(u64, u64),
    Unsatisfiable,
    Ignore,
}

fn parse_single_byte_range(header: &str, total_len: u64) -> RangeOutcome {
    let Some(spec) = header.strip_prefix("bytes=") else {
        return RangeOutcome::Ignore;
    };
    if spec.contains(',') {
        // Multi-range not required for iDRAC; serve full representation cleanly.
        return RangeOutcome::Ignore;
    }
    if total_len == 0 {
        return RangeOutcome::Unsatisfiable;
    }
    let Some((start_s, end_s)) = spec.split_once('-') else {
        return RangeOutcome::Ignore;
    };
    let start_s = start_s.trim();
    let end_s = end_s.trim();

    if start_s.is_empty() {
        let Ok(suffix) = end_s.parse::<u64>() else {
            return RangeOutcome::Ignore;
        };
        if suffix == 0 {
            return RangeOutcome::Unsatisfiable;
        }
        let start = total_len.saturating_sub(suffix);
        return RangeOutcome::Satisfiable(start, total_len - 1);
    }

    let Ok(start) = start_s.parse::<u64>() else {
        return RangeOutcome::Ignore;
    };
    if start >= total_len {
        return RangeOutcome::Unsatisfiable;
    }
    if end_s.is_empty() {
        return RangeOutcome::Satisfiable(start, total_len - 1);
    }
    let Ok(end_raw) = end_s.parse::<u64>() else {
        return RangeOutcome::Ignore;
    };
    if end_raw < start {
        return RangeOutcome::Unsatisfiable;
    }
    RangeOutcome::Satisfiable(start, end_raw.min(total_len - 1))
}

fn mime_for_path(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("xml") => "application/xml",
        Some("gz") => "application/gzip",
        Some("html") | Some("htm") => "text/html; charset=utf-8",
        Some("json") => "application/json",
        Some("yaml") | Some("yml") | Some("txt") | Some("sha256") | Some("md") => {
            "text/plain; charset=utf-8"
        }
        Some("exe") | Some("iso") | Some("bin") | Some("rom") | Some("img") | Some("cap") => {
            "application/octet-stream"
        }
        _ => "application/octet-stream",
    }
}

fn cache_control_for_path(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("exe") | Some("iso") | Some("bin") | Some("rom") | Some("img") => {
            "public, max-age=3600"
        }
        _ => "no-cache",
    }
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn build_landing_html(root: &Path) -> String {
    let has_ui = root.join("catalog").join("index.html").is_file();
    let has_dell_cat = root.join("dell").join("repo").join("Catalog.xml").is_file();
    let ui_status = if has_ui {
        "<a href=\"catalog/\">Open Offline Catalog UI</a>"
    } else {
        "<span>Catalog UI not built yet (run <code>firmware-depot build-ui</code>)</span>"
    };
    let dell_status = if has_dell_cat {
        "<a href=\"dell/repo/Catalog.xml\">dell/repo/Catalog.xml</a> &middot; <a href=\"dell/repo/Catalog.xml.gz\">Catalog.xml.gz</a>"
    } else {
        "<span>No Dell Catalog.xml generated yet</span>"
    };

    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>firmware-depot</title>\
         <style>body{{font-family:system-ui,-apple-system,sans-serif;background:#0b1120;color:#e2e8f0;margin:0;padding:2rem;}}\
         main{{max-width:44rem;margin:0 auto;background:#111827;border:1px solid #1f2937;border-radius:12px;padding:1.5rem 2rem;}}\
         a{{color:#38bdf8;text-decoration:none;}}a:hover{{text-decoration:underline;}}\
         code{{background:#1e293b;padding:0.15rem 0.4rem;border-radius:4px;font-size:0.9em;}}\
         ul{{line-height:1.8;}}</style></head><body><main>\
         <h1>firmware-depot</h1>\
         <p>Read-only HTTP/1.1 local firmware &amp; legacy ISO repository.</p>\
         <ul>\
         <li><strong>Catalog UI:</strong> {ui_status}</li>\
         <li><strong>Dell Lifecycle Controller Catalog:</strong> {dell_status}</li>\
         <li><strong>Healthcheck:</strong> <a href=\"healthz\">/healthz</a></li>\
         </ul>\
         </main></body></html>"
    )
}

/// Performs a lightweight local HTTP/1.1 `GET /healthz` probe for Docker `HEALTHCHECK`.
pub fn run_healthcheck(addr: SocketAddr) -> Result<()> {
    let connect_addr = if addr.ip().is_unspecified() {
        SocketAddr::from(([127, 0, 0, 1], addr.port()))
    } else {
        addr
    };
    let mut stream = TcpStream::connect_timeout(&connect_addr, Duration::from_secs(3))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp)?;
    let status_line = resp.lines().next().unwrap_or("");
    if status_line.contains("200") {
        Ok(())
    } else {
        Err(DepotError::Http(format!(
            "Healthcheck failed: {status_line}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::ArchiveLayout;

    fn raw_http_request(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn http11_server_supports_healthz_head_range_and_blocks_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let layout = ArchiveLayout::new(dir.path());
        layout.ensure_dirs().unwrap();
        layout
            .write_atomic(
                &layout.dell_repo_dir().join("Catalog.xml"),
                b"0123456789ABCDEF",
            )
            .unwrap();
        layout
            .write_atomic(&layout.staging_dir().join("secret.tmp"), b"staging-only")
            .unwrap();

        let srv = spawn_server(ServerConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            archive_root: dir.path().to_path_buf(),
        })
        .unwrap();

        // /healthz
        run_healthcheck(srv.local_addr()).unwrap();

        // HEAD on Catalog.xml
        let head = raw_http_request(
            srv.local_addr(),
            "HEAD /dell/repo/Catalog.xml HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert!(head.starts_with("HTTP/1.1 200 OK"));
        assert!(head.contains("Content-Type: application/xml"));
        assert!(head.contains("Content-Length: 16"));
        assert!(head.contains("Accept-Ranges: bytes"));
        assert!(head.ends_with("\r\n\r\n"));

        // Range request (bytes=4-7 -> "4567")
        let range = raw_http_request(
            srv.local_addr(),
            "GET /dell/repo/Catalog.xml HTTP/1.1\r\nHost: localhost\r\nRange: bytes=4-7\r\n\r\n",
        );
        assert!(range.starts_with("HTTP/1.1 206 Partial Content"));
        assert!(range.contains("Content-Range: bytes 4-7/16"));
        assert!(range.ends_with("\r\n\r\n4567"));

        // Traversal and _staging blocked
        let trav = raw_http_request(
            srv.local_addr(),
            "GET /dell/repo/../../_staging/secret.tmp HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert!(trav.starts_with("HTTP/1.1 404 Not Found"));

        let staging = raw_http_request(
            srv.local_addr(),
            "GET /_staging/secret.tmp HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert!(staging.starts_with("HTTP/1.1 404 Not Found"));

        srv.stop();
    }
}
