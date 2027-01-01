use std::fs;
use std::path::{Component, Path, PathBuf};

pub struct WalkEntry {
    path: PathBuf,
    file_name: std::ffi::OsString,
    file_type: fs::FileType,
    depth: usize,
}

impl WalkEntry {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn file_name(&self) -> &std::ffi::OsStr {
        &self.file_name
    }

    pub fn file_type(&self) -> fs::FileType {
        self.file_type
    }

    pub fn depth(&self) -> usize {
        self.depth
    }
}

pub struct WalkDir {
    root: PathBuf,
    min_depth: usize,
}

impl WalkDir {
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
            min_depth: 0,
        }
    }

    pub fn min_depth(mut self, depth: usize) -> Self {
        self.min_depth = depth;
        self
    }

    pub fn filter_entry<P>(self, mut predicate: P) -> std::vec::IntoIter<std::io::Result<WalkEntry>>
    where
        P: FnMut(&WalkEntry) -> bool,
    {
        let mut out = Vec::new();
        Self::collect_entries(&self.root, 0, self.min_depth, &mut predicate, &mut out);
        out.into_iter()
    }

    fn collect_entries<P>(
        path: &Path,
        depth: usize,
        min_depth: usize,
        predicate: &mut P,
        out: &mut Vec<std::io::Result<WalkEntry>>,
    ) where
        P: FnMut(&WalkEntry) -> bool,
    {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) => {
                out.push(Err(e));
                return;
            }
        };
        let file_type = meta.file_type();
        let file_name = path
            .file_name()
            .map(|n| n.to_os_string())
            .unwrap_or_else(|| path.as_os_str().to_os_string());
        let entry = WalkEntry {
            path: path.to_path_buf(),
            file_name,
            file_type,
            depth,
        };
        if !predicate(&entry) {
            return;
        }
        let is_real_dir = file_type.is_dir() && !file_type.is_symlink();
        if depth >= min_depth {
            out.push(Ok(entry));
        }
        if is_real_dir {
            match fs::read_dir(path) {
                Ok(rd) => {
                    let mut children: Vec<PathBuf> =
                        rd.filter_map(|r| r.ok().map(|e| e.path())).collect();
                    children.sort();
                    for child in children {
                        Self::collect_entries(&child, depth + 1, min_depth, predicate, out);
                    }
                }
                Err(e) => out.push(Err(e)),
            }
        }
    }
}

impl IntoIterator for WalkDir {
    type Item = std::io::Result<WalkEntry>;
    type IntoIter = std::vec::IntoIter<std::io::Result<WalkEntry>>;

    fn into_iter(self) -> Self::IntoIter {
        self.filter_entry(|_| true)
    }
}

/// Returns true if `path` itself is a symbolic link (including broken/dangling links).
pub fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

/// Recursively removes empty parent directories starting from `file_path.parent()` upward,
/// stopping immediately upon reaching `stop_at_root`, encountering a non-empty directory,
/// or encountering a symbolic link or filesystem error.
pub fn prune_empty_parent_dirs(file_path: &Path, stop_at_root: &Path) {
    let stop_root = normalize_lexical_path(stop_at_root);
    if stop_root.as_os_str().is_empty() {
        return;
    }
    let normalized_file = normalize_lexical_path(file_path);
    let Some(parent) = normalized_file.parent() else {
        return;
    };
    let Ok(rel_parent) = parent.strip_prefix(&stop_root) else {
        return;
    };
    if rel_parent.as_os_str().is_empty() {
        return;
    }

    // Verify no intermediate ancestor below `stop_root` is a symbolic link before pruning upward.
    let mut probe = stop_root.clone();
    for comp in rel_parent.components() {
        probe.push(comp);
        if is_symlink(&probe) {
            return;
        }
    }

    let mut current = Some(parent);
    while let Some(dir) = current {
        if dir == stop_root || !dir.starts_with(&stop_root) {
            break;
        }
        let Ok(meta) = fs::symlink_metadata(dir) else {
            break;
        };
        let file_type = meta.file_type();
        if file_type.is_symlink() || !file_type.is_dir() {
            break;
        }
        if fs::remove_dir(dir).is_err() {
            break;
        }
        current = dir.parent();
    }
}

pub(crate) fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub(crate) fn resolve_with_existing_ancestors(path: &Path) -> PathBuf {
    let lexical = normalize_lexical_path(path);
    let mut current = lexical.as_path();
    while let Some(parent) = current.parent() {
        if current.exists() {
            if let Ok(canon) = fs::canonicalize(current)
                && let Ok(tail) = lexical.strip_prefix(current)
            {
                if tail.as_os_str().is_empty() {
                    return canon;
                }
                return normalize_lexical_path(&canon.join(tail));
            }
            break;
        }
        if parent == current {
            break;
        }
        current = parent;
    }
    lexical
}

pub(crate) fn remove_file_ignore_not_found(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

pub(crate) fn strip_windows_file_uri_leading_slash(path: &str) -> &str {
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

pub(crate) fn strip_relative_suffix_to_base(target: &Path, relative_path: &str) -> Option<PathBuf> {
    let rel_comps: Vec<_> = Path::new(relative_path)
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .collect();
    if rel_comps.is_empty() {
        return None;
    }
    let mut base = target.to_path_buf();
    for comp in rel_comps.into_iter().rev() {
        if base.file_name() == Some(comp.as_os_str()) {
            base.pop();
        } else {
            return None;
        }
    }
    (!base.as_os_str().is_empty() && base.parent().is_some()).then_some(base)
}
