//! Release metadata resolution, asset download, and SHA-256 checksum verification.

use std::cmp::Ordering;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::cli::channel::{HOMEBREW_CORE_RELEASE_MARKER, ReleaseMetadata, update_err};
use crate::engine::EngineError;

/// Normalizes a version string or Git tag (`v1.0.0` or `1.0.0`) into bare semver (`1.0.0`).
pub fn normalize_version(raw: &str) -> Result<String, EngineError> {
    let trimmed = raw.trim();
    let bare = trimmed.strip_prefix('v').unwrap_or(trimmed);
    if bare.is_empty()
        || !bare.chars().next().is_some_and(|c| c.is_ascii_digit())
        || !bare.contains('.')
        || bare
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '+'))
    {
        return Err(update_err(format!(
            "Invalid version identifier '{raw}'. Expected semantic version such as 'v1.0.0' or '1.0.0'."
        )));
    }
    Ok(bare.to_string())
}

/// Verifies that the SHA-256 digest of `archive_bytes` matches the expected hex digest in `sha256_text`.
pub fn verify_sha256_checksum(archive_bytes: &[u8], sha256_text: &str) -> Result<(), EngineError> {
    let expected = sha256_text
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(update_err(
            "Malformed SHA-256 checksum file in release assets.",
        ));
    }

    let mut hasher = Sha256::new();
    hasher.update(archive_bytes);
    let actual: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    if actual != expected {
        return Err(update_err(format!(
            "SHA-256 checksum mismatch for release archive (expected {expected}, got {actual})."
        )));
    }
    Ok(())
}

#[derive(Deserialize)]
struct GithubReleasePayload {
    tag_name: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    homebrew_core: Option<bool>,
}

fn is_homebrew_core_env_override() -> bool {
    #[cfg(any(test, feature = "test-hooks"))]
    {
        std::env::var("DOTLER_HOMEBREW_CORE").ok().as_deref() == Some("1")
    }
    #[cfg(not(any(test, feature = "test-hooks")))]
    {
        false
    }
}

fn is_mock_keyring_sandbox() -> bool {
    #[cfg(any(test, feature = "test-hooks"))]
    {
        std::env::var("DOTLER_MOCK_KEYRING").ok().as_deref() == Some("1")
    }
    #[cfg(not(any(test, feature = "test-hooks")))]
    {
        false
    }
}

/// Parses JSON or plain-text release metadata into a normalized [`ReleaseMetadata`].
pub fn parse_release_metadata(body: &str) -> Result<ReleaseMetadata, EngineError> {
    let env_core = is_homebrew_core_env_override();
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        let parsed: GithubReleasePayload = serde_json::from_str(trimmed)
            .map_err(|e| update_err(format!("Failed to parse release metadata JSON: {e}")))?;
        let version = normalize_version(&parsed.tag_name)?;
        let body_has_marker = parsed
            .body
            .as_deref()
            .is_some_and(|b| b.contains(HOMEBREW_CORE_RELEASE_MARKER));
        Ok(ReleaseMetadata {
            version,
            homebrew_core_available: env_core
                || parsed.homebrew_core.unwrap_or(false)
                || body_has_marker,
        })
    } else {
        let first_line = trimmed.lines().next().unwrap_or("");
        let version = normalize_version(first_line)?;
        Ok(ReleaseMetadata {
            version,
            homebrew_core_available: env_core || trimmed.contains(HOMEBREW_CORE_RELEASE_MARKER),
        })
    }
}

/// Compares two bare SemVer strings (`MAJOR.MINOR.PATCH[-prerelease]`).
/// Returns `None` if either string does not start with numeric `MAJOR.MINOR[.PATCH]`.
pub fn compare_semver(a: &str, b: &str) -> Option<Ordering> {
    fn parse_core(v: &str) -> Option<([u64; 3], Option<&str>)> {
        let trimmed = v.trim();
        let bare = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        let without_build = bare.split_once('+').map_or(bare, |(head, _)| head);
        let (core, pre) = match without_build.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (without_build, None),
        };
        let mut nums = [0u64; 3];
        let mut count = 0usize;
        for part in core.split('.') {
            if count >= 3 {
                return None;
            }
            nums[count] = part.parse().ok()?;
            count += 1;
        }
        if count < 2 {
            return None;
        }
        Some((nums, pre))
    }

    let (a_nums, a_pre) = parse_core(a)?;
    let (b_nums, b_pre) = parse_core(b)?;
    match a_nums.cmp(&b_nums) {
        Ordering::Equal => match (a_pre, b_pre) {
            (None, None) => Some(Ordering::Equal),
            (None, Some(_)) => Some(Ordering::Greater),
            (Some(_), None) => Some(Ordering::Less),
            (Some(ap), Some(bp)) => Some(ap.cmp(bp)),
        },
        ord => Some(ord),
    }
}

fn build_update_http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
        .into()
}

fn strip_windows_file_uri_leading_slash(path: &str) -> &str {
    if let Some(rest) = path.strip_prefix('/') {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'/' | b'\\')
        {
            return rest;
        }
    }
    path
}

fn fetch_bytes_from_source(source: &str) -> Result<Vec<u8>, EngineError> {
    if let Some(stripped) = source.strip_prefix("file://") {
        let file_path = strip_windows_file_uri_leading_slash(stripped);
        return fs::read(file_path).map_err(|e| {
            update_err(format!(
                "Failed to read release asset from '{file_path}': {e}"
            ))
        });
    }
    if Path::new(source).is_absolute() && !source.starts_with("http") {
        return fs::read(source)
            .map_err(|e| update_err(format!("Failed to read release asset from '{source}': {e}")));
    }

    let agent = build_update_http_agent();
    let mut response = agent
        .get(source)
        .header(
            "User-Agent",
            &format!("dotler/{}", env!("CARGO_PKG_VERSION")),
        )
        .call()
        .map_err(|e| update_err(format!("Failed to download release asset '{source}': {e}")))?;

    let mut buf = Vec::new();
    response
        .body_mut()
        .as_reader()
        .read_to_end(&mut buf)
        .map_err(|e| {
            update_err(format!(
                "Failed to read response stream from '{source}': {e}"
            ))
        })?;
    Ok(buf)
}

/// Resolves the target release metadata (version and `homebrew-core` availability).
pub fn resolve_target_release(
    requested_version: Option<&str>,
    base_url_override: Option<&str>,
    repo: &str,
) -> Result<ReleaseMetadata, EngineError> {
    let env_core = is_homebrew_core_env_override();
    if let Some(v) = requested_version {
        return Ok(ReleaseMetadata {
            version: normalize_version(v)?,
            homebrew_core_available: env_core,
        });
    }

    if let Some(base) = base_url_override {
        let trimmed_base = base.trim_end_matches('/');
        for suffix in ["latest.json", "latest-version", "latest"] {
            let candidate = format!("{trimmed_base}/{suffix}");
            if let Ok(bytes) = fetch_bytes_from_source(&candidate)
                && let Ok(text) = String::from_utf8(bytes)
                && let Ok(meta) = parse_release_metadata(&text)
            {
                return Ok(meta);
            }
        }
        return Err(update_err(format!(
            "Failed to resolve latest release version from '{trimmed_base}'."
        )));
    }

    // Hermetic sandbox guard when no explicit release mirror URL override is provided.
    if is_mock_keyring_sandbox() {
        return Ok(ReleaseMetadata {
            version: env!("CARGO_PKG_VERSION").to_string(),
            homebrew_core_available: env_core,
        });
    }

    let api_url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let agent = build_update_http_agent();
    let mut response = agent
        .get(&api_url)
        .header(
            "User-Agent",
            &format!("dotler/{}", env!("CARGO_PKG_VERSION")),
        )
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| {
            update_err(format!(
                "Failed to query latest release from GitHub ('{api_url}'): {e}"
            ))
        })?;

    let body = response
        .body_mut()
        .read_to_string()
        .map_err(|e| update_err(format!("Failed to read GitHub API response: {e}")))?;
    parse_release_metadata(&body)
}

pub(super) fn fetch_release_asset(
    base_url_override: Option<&str>,
    repo: &str,
    version: &str,
    file_name: &str,
) -> Result<Vec<u8>, EngineError> {
    let tag = format!("v{version}");
    if let Some(base) = base_url_override {
        let trimmed = base.trim_end_matches('/');
        let versioned = format!("{trimmed}/{tag}/{file_name}");
        if let Ok(bytes) = fetch_bytes_from_source(&versioned) {
            return Ok(bytes);
        }
        return fetch_bytes_from_source(&format!("{trimmed}/{file_name}"));
    }
    fetch_bytes_from_source(&format!(
        "https://github.com/{repo}/releases/download/{tag}/{file_name}"
    ))
}
