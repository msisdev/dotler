//! Shallow Git clone transport and bounded HTTP payload fetching.

mod clone;
mod fetch;
mod http;
#[cfg(test)]
mod tests;

use std::fs;
use std::path::{Path, PathBuf};

use crate::engine::EngineError;

pub use clone::GitRunner;
pub use fetch::fetch_http_text;
#[cfg(test)]
use http::UreqGitHttp;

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

pub(super) fn git_err(operation: &str, message: impl std::fmt::Display) -> EngineError {
    EngineError::GitError {
        operation: operation.to_string(),
        message: message.to_string(),
    }
}
