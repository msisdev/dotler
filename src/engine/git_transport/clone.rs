//! Pure-Rust shallow Git clone and tree materialization backed by `gix`.

use std::fs;
use std::path::Path;
use std::sync::atomic::AtomicBool;

use crate::config::repo::is_symlink;
use crate::engine::EngineError;

use super::http::UreqGitHttp;
use super::{TempDirGuard, git_err};

/// Pure-Rust Git shallow fetch and checkout executor backed by `gix` and `ureq`.
pub struct GitRunner;

fn strip_windows_file_uri_slash(path: &str) -> &str {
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

impl GitRunner {
    pub fn clone_shallow(url: &str, branch: Option<&str>, dest: &Path) -> Result<(), EngineError> {
        let local_candidate = if let Some(stripped) = url.strip_prefix("file://") {
            Some(Path::new(strip_windows_file_uri_slash(stripped)))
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
        let local_path = Path::new(
            url.strip_prefix("file://")
                .map(strip_windows_file_uri_slash)
                .unwrap_or(url),
        );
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

/// Initializes a temporary staging repository isolated from host Git config and with reflogs
/// disabled in memory so remote ref updates succeed even on fresh machines without `user.name`
/// or `user.email` configured.
fn init_staging_repo(dest: &Path) -> Result<gix::Repository, EngineError> {
    let open_opts =
        gix::open::Options::isolated().config_overrides(["core.logAllRefUpdates=false"]);
    gix::ThreadSafeRepository::init_opts(
        dest,
        gix::create::Kind::WithWorktree,
        gix::create::Options::default(),
        open_opts,
    )
    .map(Into::into)
    .map_err(|e| {
        git_err(
            "clone",
            format!("Failed to initialize staging repository: {e}"),
        )
    })
}

fn clone_shallow_remote(url: &str, branch: Option<&str>, dest: &Path) -> Result<(), EngineError> {
    fs::create_dir_all(dest)?;
    let repo = init_staging_repo(dest)?;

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
