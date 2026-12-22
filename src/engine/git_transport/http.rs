//! Pure-Rust HTTP transport adapter for `gix_transport` and bounded HTTP text fetching.

use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use crate::config::repo::is_symlink;
use crate::engine::EngineError;

use super::git_err;

pub(super) struct UreqGitHttp {
    agent: ureq::Agent,
    redirected_base: Option<String>,
}

impl Default for UreqGitHttp {
    fn default() -> Self {
        Self {
            agent: build_http_agent(30, false),
            redirected_base: None,
        }
    }
}

impl UreqGitHttp {
    fn effective_url(&self, base_url: &str, url: String) -> String {
        if let Some(effective_base) = &self.redirected_base
            && let Some(suffix) = url.strip_prefix(base_url)
        {
            return format!("{effective_base}{suffix}");
        }
        url
    }

    fn record_redirect(&mut self, base_url: &str, request_url: &str, final_uri: &str) {
        let suffix = request_url.strip_prefix(base_url).unwrap_or("");
        if let Some(new_base) = final_uri.strip_suffix(suffix) {
            let current_base = self.redirected_base.as_deref().unwrap_or(base_url);
            if !new_base.is_empty() && new_base != current_base {
                self.redirected_base = Some(new_base.to_string());
            }
        }
    }
}

fn build_http_agent(timeout_secs: u64, http_status_as_error: bool) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(timeout_secs)))
        .http_status_as_error(http_status_as_error)
        .build()
        .into()
}

fn http_status_io_error(status: u16) -> std::io::Error {
    let kind = if status == 401 {
        std::io::ErrorKind::PermissionDenied
    } else {
        std::io::ErrorKind::Other
    };
    std::io::Error::new(kind, format!("HTTP status {status}"))
}

fn parse_header_pairs(headers: impl IntoIterator<Item = impl AsRef<str>>) -> Vec<(String, String)> {
    headers
        .into_iter()
        .filter_map(|h| {
            h.as_ref()
                .split_once(':')
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
}

fn pipe_ureq_headers(headers: &ureq::http::HeaderMap, tx: &mut gix::features::io::pipe::Writer) {
    let mut header_bytes = Vec::new();
    for (name, val) in headers {
        if let Ok(v_str) = val.to_str() {
            let _ = writeln!(header_bytes, "{}:{v_str}", name.as_str());
        }
    }
    if !header_bytes.is_empty() {
        let _ = tx.write_all(&header_bytes);
    }
}

fn run_post_worker(
    agent: ureq::Agent,
    effective_url: String,
    header_list: Vec<(String, String)>,
    mut post_body_rx: gix::features::io::pipe::Reader,
    mut headers_tx: gix::features::io::pipe::Writer,
    mut body_tx: gix::features::io::pipe::Writer,
) {
    let mut upload_buf = Vec::new();
    if let Err(e) = post_body_rx.read_to_end(&mut upload_buf) {
        let _ = headers_tx.channel.send(Err(e));
        return;
    }
    let mut req = agent.post(&effective_url);
    for (k, v) in &header_list {
        req = req.header(k, v);
    }
    let res = match req.send(&upload_buf[..]) {
        Ok(r) => r,
        Err(e) => {
            let _ = headers_tx.channel.send(Err(std::io::Error::other(e)));
            return;
        }
    };
    let status = res.status().as_u16();
    if !(200..300).contains(&status) {
        let _ = headers_tx.channel.send(Err(http_status_io_error(status)));
        return;
    }
    pipe_ureq_headers(res.headers(), &mut headers_tx);
    drop(headers_tx);
    let mut reader = res.into_body().into_reader();
    if let Err(e) = std::io::copy(&mut reader, &mut body_tx) {
        let _ = body_tx.channel.send(Err(e));
    }
}

impl gix_transport::client::blocking_io::http::Http for UreqGitHttp {
    type Headers = gix::features::io::pipe::Reader;
    type ResponseBody = gix::features::io::pipe::Reader;
    type PostBody = gix::features::io::pipe::Writer;

    fn get(
        &mut self,
        url: &str,
        base_url: &str,
        headers: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Result<
        gix_transport::client::blocking_io::http::GetResponse<Self::Headers, Self::ResponseBody>,
        gix_transport::client::blocking_io::http::Error,
    > {
        use gix::features::io::pipe;
        use gix_transport::client::blocking_io::http::{Error as HttpError, GetResponse};
        use ureq::ResponseExt;

        let effective_url = self.effective_url(base_url, url.to_owned());
        let mut req = self.agent.get(&effective_url);
        for (k, v) in parse_header_pairs(headers) {
            req = req.header(&k, &v);
        }
        let res = req.call().map_err(|e| HttpError::InitHttpClient {
            source: Box::new(e),
        })?;
        let final_uri = res.get_uri().to_string();
        self.record_redirect(base_url, url, &final_uri);
        let status = res.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(HttpError::PostBody(http_status_io_error(status)));
        }

        let (mut headers_tx, headers_rx) = pipe::unidirectional(1);
        let (mut body_tx, body_rx) = pipe::unidirectional(0);
        pipe_ureq_headers(res.headers(), &mut headers_tx);
        drop(headers_tx);

        let mut reader = res.into_body().into_reader();
        std::thread::spawn(move || {
            if let Err(e) = std::io::copy(&mut reader, &mut body_tx) {
                let _ = body_tx.channel.send(Err(e));
            }
        });
        Ok(GetResponse {
            headers: headers_rx,
            body: body_rx,
        })
    }

    fn post(
        &mut self,
        url: &str,
        base_url: &str,
        headers: impl IntoIterator<Item = impl AsRef<str>>,
        _body: gix_transport::client::blocking_io::http::PostBodyDataKind,
    ) -> Result<
        gix_transport::client::blocking_io::http::PostResponse<
            Self::Headers,
            Self::ResponseBody,
            Self::PostBody,
        >,
        gix_transport::client::blocking_io::http::Error,
    > {
        use gix::features::io::pipe;
        use gix_transport::client::blocking_io::http::PostResponse;

        let effective_url = self.effective_url(base_url, url.to_owned());
        let header_list = parse_header_pairs(headers);
        let (post_body_tx, post_body_rx) = pipe::unidirectional(0);
        let (headers_tx, headers_rx) = pipe::unidirectional(1);
        let (body_tx, body_rx) = pipe::unidirectional(0);
        let agent = self.agent.clone();

        std::thread::spawn(move || {
            run_post_worker(
                agent,
                effective_url,
                header_list,
                post_body_rx,
                headers_tx,
                body_tx,
            );
        });
        Ok(PostResponse {
            post_body: post_body_tx,
            headers: headers_rx,
            body: body_rx,
        })
    }

    fn configure(
        &mut self,
        _config: &dyn std::any::Any,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
        Ok(())
    }

    fn redirected_base_url(&self) -> Option<String> {
        self.redirected_base.clone()
    }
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
