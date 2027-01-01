//! Bounded HTTP/HTTPS and `file://` UTF-8 text payload fetching.

use std::fs;
use std::io::Read;
use std::path::Path;

use crate::config::path_security::strip_windows_file_uri_leading_slash;
use crate::config::repo::is_symlink;
use crate::engine::EngineError;

use super::git_err;
use super::http::build_http_agent;

fn fetch_local_file_text(file_path: &str, max_bytes: usize) -> Result<String, EngineError> {
    let p = Path::new(file_path);
    if is_symlink(p) {
        return Err(EngineError::HardBlockedPath {
            path: p.to_path_buf(),
            reason: "symbolic links are prohibited".to_string(),
        });
    }
    let metadata = fs::metadata(p)
        .map_err(|e| git_err("http-get", format!("Failed to read '{}': {e}", p.display())))?;
    if metadata.len() as usize > max_bytes {
        return Err(EngineError::PayloadExceeded {
            size_bytes: metadata.len() as usize,
            limit_bytes: max_bytes,
        });
    }
    let bytes = fs::read(p)?;
    String::from_utf8(bytes).map_err(|_| git_err("http-get", "Response payload is not valid UTF-8"))
}

/// Fetches a UTF-8 text payload (such as `dotler.toml` or JSON vault config) over HTTP/HTTPS GET
/// (or `file://` for local fixtures) within `max_bytes` using pure-Rust `ureq`.
pub fn fetch_http_text(url: &str, max_bytes: usize) -> Result<String, EngineError> {
    let trimmed = url.trim();
    if let Some(stripped) = trimmed.strip_prefix("file://") {
        let file_path = strip_windows_file_uri_leading_slash(stripped);
        return fetch_local_file_text(file_path, max_bytes);
    }

    if !trimmed.starts_with("https://") && !trimmed.starts_with("http://") {
        return Err(EngineError::InvalidUrlFormat {
            url: trimmed.to_string(),
            reason: "Expected an http:// or https:// URL".to_string(),
        });
    }

    let agent = build_http_agent(20, true);
    let response = agent
        .get(trimmed)
        .header("User-Agent", concat!("dotler/", env!("CARGO_PKG_VERSION")))
        .header(
            "Accept",
            "application/toml, application/json, text/plain, */*",
        )
        .call()
        .map_err(|e| {
            git_err(
                "http-get",
                format!("HTTP GET request to '{trimmed}' failed: {e}"),
            )
        })?;

    let mut reader = response
        .into_body()
        .into_reader()
        .take((max_bytes + 1) as u64);
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).map_err(|e| {
        git_err(
            "http-get",
            format!("Failed to read HTTP response body: {e}"),
        )
    })?;
    if buf.len() > max_bytes {
        return Err(EngineError::PayloadExceeded {
            size_bytes: buf.len(),
            limit_bytes: max_bytes,
        });
    }

    String::from_utf8(buf).map_err(|_| git_err("http-get", "HTTP response body is not valid UTF-8"))
}
