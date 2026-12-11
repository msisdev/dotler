//! Shallow Git clone transport and bounded HTTP payload fetching.

#[cfg(test)]
mod tests;

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use crate::config::repo::is_symlink;
use crate::engine::EngineError;

/// RAII temporary directory deleted on drop unless explicitly defused.
pub(crate) struct TempDirGuard {
    path: PathBuf,
    active: bool,
}

impl TempDirGuard {
    /// Creates a new temporary directory under the system temp dir with restricted permissions.
    pub(crate) fn new() -> Result<Self, std::io::Error> {
        Self::in_parent(&std::env::temp_dir(), ".dotler-tmp-")
    }

    /// Creates a new temporary directory under `parent` using `prefix` with restricted permissions.
    pub(crate) fn in_parent(parent: &Path, prefix: &str) -> Result<Self, std::io::Error> {
        fs::create_dir_all(parent)?;
        let rand_id: u64 = crate::crypto::random_u64();
        let path = parent.join(format!("{prefix}{rand_id:016x}"));
        create_private_dir(&path)?;
        Ok(Self { path, active: true })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Disarms automatic removal on drop (for example, after an atomic rename succeeds).
    pub(crate) fn defuse(&mut self) {
        self.active = false;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.active && self.path.exists() {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn create_private_dir(path: &Path) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)
    }
}

struct UreqGitHttp {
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
    fn effective_url(&self, base_url: &str, mut url: String) -> String {
        if let Some(effective_base) = &self.redirected_base {
            url.replace_range(..base_url.len(), effective_base);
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
        for h in headers {
            if let Some((k, v)) = h.as_ref().split_once(':') {
                req = req.header(k.trim(), v.trim());
            }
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
        let header_list: Vec<(String, String)> = headers
            .into_iter()
            .filter_map(|h| {
                h.as_ref()
                    .split_once(':')
                    .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            })
            .collect();

        let (post_body_tx, mut post_body_rx) = pipe::unidirectional(0);
        let (mut headers_tx, headers_rx) = pipe::unidirectional(1);
        let (mut body_tx, body_rx) = pipe::unidirectional(0);
        let agent = self.agent.clone();

        std::thread::spawn(move || {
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

fn git_err(operation: &str, message: impl std::fmt::Display) -> EngineError {
    EngineError::GitError {
        operation: operation.to_string(),
        message: message.to_string(),
    }
}

fn peel_commit_tree_id(
    repo: &gix::Repository,
    commit_id: gix::ObjectId,
    label: &str,
) -> Result<gix::ObjectId, EngineError> {
    let obj = repo.find_object(commit_id).map_err(|e| {
        git_err(
            "clone",
            format!("Failed to find {label} commit {commit_id}: {e}"),
        )
    })?;
    let tree = obj.peel_to_tree().map_err(|e| {
        git_err(
            "clone",
            format!("Failed to peel {label} commit {commit_id} to tree: {e}"),
        )
    })?;
    Ok(tree.id)
}

fn materialize_tree_to_dir(
    repo: &gix::Repository,
    tree_id: gix::ObjectId,
    dest: &Path,
) -> Result<(), EngineError> {
    fs::create_dir_all(dest)?;
    let tree = repo
        .find_object(tree_id)
        .map_err(|e| git_err("checkout", format!("Failed to read tree object: {e}")))?
        .try_into_tree()
        .map_err(|e| git_err("checkout", format!("Object is not a git tree: {e}")))?;

    for entry_res in tree.iter() {
        let entry = entry_res
            .map_err(|e| git_err("checkout", format!("Failed to decode tree entry: {e}")))?;
        let name = std::str::from_utf8(entry.filename())
            .map_err(|_| git_err("checkout", "Tree entry filename is not valid UTF-8"))?;
        if name == ".git" || name.contains('/') || name.contains('\\') || name == ".." {
            continue;
        }
        let target_path = dest.join(name);
        match entry.mode().kind() {
            gix::objs::tree::EntryKind::Tree => {
                materialize_tree_to_dir(repo, entry.oid().to_owned(), &target_path)?;
            }
            gix::objs::tree::EntryKind::Blob | gix::objs::tree::EntryKind::BlobExecutable => {
                let obj = repo
                    .find_object(entry.oid())
                    .map_err(|e| git_err("checkout", format!("Failed to read blob object: {e}")))?;
                fs::write(&target_path, &obj.data)?;
                #[cfg(unix)]
                if entry.mode().kind() == gix::objs::tree::EntryKind::BlobExecutable {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&target_path, fs::Permissions::from_mode(0o755));
                }
            }
            gix::objs::tree::EntryKind::Link => {
                return Err(EngineError::HardBlockedPath {
                    path: target_path,
                    reason: "symbolic links are prohibited inside a dotler repository".to_string(),
                });
            }
            gix::objs::tree::EntryKind::Commit => {}
        }
    }
    Ok(())
}

fn read_checked_local_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, EngineError> {
    if is_symlink(path) {
        return Err(EngineError::HardBlockedPath {
            path: path.to_path_buf(),
            reason: "symbolic links are prohibited inside a dotler repository".to_string(),
        });
    }
    let metadata = fs::metadata(path)?;
    if metadata.len() as usize > max_bytes {
        return Err(EngineError::PayloadExceeded {
            size_bytes: metadata.len() as usize,
            limit_bytes: max_bytes,
        });
    }
    Ok(fs::read(path)?)
}

/// Fetches a UTF-8 text payload (such as `dotler.toml` or JSON vault config) over HTTP/HTTPS GET
/// (or `file://` for local fixtures) within `max_bytes` using pure-Rust `ureq`.
pub fn fetch_http_text(url: &str, max_bytes: usize) -> Result<String, EngineError> {
    let trimmed = url.trim();
    if let Some(file_path) = trimmed.strip_prefix("file://") {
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
        return String::from_utf8(bytes)
            .map_err(|_| git_err("http-get", "Response payload is not valid UTF-8"));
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

/// Pure-Rust Git shallow fetch and checkout executor backed by `gix` and `ureq`.
pub struct GitRunner;

impl GitRunner {
    pub fn clone_shallow(url: &str, branch: Option<&str>, dest: &Path) -> Result<(), EngineError> {
        let local_candidate = if let Some(stripped) = url.strip_prefix("file://") {
            Some(Path::new(stripped))
        } else if !url.contains("://") {
            Some(Path::new(url))
        } else {
            None
        };

        if let Some(local_path) = local_candidate {
            return clone_shallow_local(local_path, branch, dest);
        }

        clone_shallow_remote(url, branch, dest)
    }

    pub fn fetch_file_shallow(
        url: &str,
        branch: Option<&str>,
        file_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, EngineError> {
        let local_path = Path::new(url.strip_prefix("file://").unwrap_or(url));
        if branch.is_none() && local_path.is_dir() {
            let direct_file = local_path.join(file_path);
            if is_symlink(&direct_file) || direct_file.is_file() {
                return read_checked_local_file(&direct_file, max_bytes);
            }
        }

        let temp_dir = TempDirGuard::new().map_err(EngineError::Io)?;
        Self::clone_shallow(url, branch, temp_dir.path())?;

        let target_file = temp_dir.path().join(file_path);
        if !is_symlink(&target_file) && !target_file.is_file() {
            return Err(EngineError::MissingRemoteToml {
                url: url.to_string(),
            });
        }
        read_checked_local_file(&target_file, max_bytes)
    }
}

fn clone_shallow_local(
    local_path: &Path,
    branch: Option<&str>,
    dest: &Path,
) -> Result<(), EngineError> {
    if !local_path.exists() {
        return Err(git_err(
            "clone",
            format!(
                "Local git repository '{}' does not exist",
                local_path.display()
            ),
        ));
    }
    let src_repo = gix::open(local_path).map_err(|e| {
        git_err(
            "clone",
            format!(
                "Failed to open git repository '{}': {e}",
                local_path.display()
            ),
        )
    })?;
    let commit_id = if let Some(b) = branch {
        let ref_name = format!("refs/heads/{b}");
        let mut r = src_repo
            .find_reference(&ref_name)
            .or_else(|_| src_repo.find_reference(b))
            .map_err(|e| git_err("clone", format!("Branch '{b}' not found: {e}")))?;
        r.peel_to_id()
            .map_err(|e| git_err("clone", format!("Failed to peel branch '{b}': {e}")))?
            .detach()
    } else {
        src_repo
            .head_id()
            .map_err(|e| git_err("clone", format!("Failed to resolve HEAD: {e}")))?
            .detach()
    };
    let tree_id = peel_commit_tree_id(&src_repo, commit_id, "local")?;
    fs::create_dir_all(dest)?;
    let _ = gix::init(dest);
    materialize_tree_to_dir(&src_repo, tree_id, dest)
}

fn clone_shallow_remote(url: &str, branch: Option<&str>, dest: &Path) -> Result<(), EngineError> {
    fs::create_dir_all(dest)?;
    let repo = gix::init(dest).map_err(|e| {
        git_err(
            "clone",
            format!("Failed to initialize staging repository: {e}"),
        )
    })?;

    let refspec = match branch {
        Some(b) => format!("+refs/heads/{b}:refs/remotes/origin/{b}"),
        None => "+HEAD:refs/remotes/origin/HEAD".to_string(),
    };
    let remote = repo
        .remote_at(url)
        .map_err(|e| git_err("clone", format!("Invalid remote URL '{url}': {e}")))?
        .with_fetch_tags(gix::remote::fetch::Tags::None)
        .with_refspecs(Some(refspec.as_str()), gix::remote::Direction::Fetch)
        .map_err(|e| git_err("clone", format!("Invalid refspec '{refspec}': {e}")))?;

    let (sanitized_url, version) = remote
        .sanitized_url_and_version(gix::remote::Direction::Fetch)
        .map_err(|e| {
            git_err(
                "clone",
                format!("Failed to prepare remote URL '{url}': {e}"),
            )
        })?;

    let transport = gix_transport::client::blocking_io::http::connect_http(
        UreqGitHttp::default(),
        sanitized_url,
        version,
        false,
    );
    let connection = remote.to_connection_with_transport(transport);
    let should_interrupt = AtomicBool::new(false);
    let depth = std::num::NonZeroU32::new(1).expect("non-zero");
    let outcome = connection
        .prepare_fetch(&mut gix::progress::Discard, Default::default())
        .map_err(|e| git_err("clone", format!("Failed to connect to '{url}': {e}")))?
        .with_shallow(gix::remote::fetch::Shallow::DepthAtRemote(depth))
        .receive(&mut gix::progress::Discard, &should_interrupt)
        .map_err(|e| git_err("clone", format!("Failed to fetch pack from '{url}': {e}")))?;

    let commit_id = outcome
        .ref_map
        .mappings
        .iter()
        .find_map(|m| m.remote.as_id().map(|id| id.to_owned()))
        .ok_or_else(|| git_err("clone", format!("No commit found on remote '{url}'")))?;
    let tree_id = peel_commit_tree_id(&repo, commit_id, "fetched")?;
    materialize_tree_to_dir(&repo, tree_id, dest)
}
