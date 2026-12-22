//! Remote Git URL normalization, shorthand expansion, and monorepo subpath extraction.

use std::path::{Path, PathBuf};

use crate::engine::EngineError;

use super::RemoteRepoUrl;

const SHORTHAND_HOSTS: &[(&str, &str, &str, bool)] = &[
    ("gh:", "github:", "https://github.com/", true),
    ("cb:", "codeberg:", "https://codeberg.org/", true),
    ("srht:", "sourcehut:", "https://git.sr.ht/", false),
    ("bb:", "bitbucket:", "https://bitbucket.org/", true),
];

pub(super) fn normalize_subpath(raw_sub: &str) -> Result<String, EngineError> {
    let trimmed = raw_sub.trim_matches('/');
    if trimmed.contains("..") || trimmed.contains('\\') {
        return Err(EngineError::HardBlockedPath {
            path: PathBuf::from(raw_sub),
            reason: "directory traversal ('..') or backslash is prohibited in dotler.toml path"
                .to_string(),
        });
    }
    if trimmed.is_empty() || trimmed == "dotler.toml" {
        return Ok(String::new());
    }
    if let Some(stripped) = trimmed.strip_suffix("/dotler.toml") {
        return Ok(stripped.trim_matches('/').to_string());
    }
    Ok(trimmed.to_string())
}

fn split_two_segment_slug(clean: &str) -> (&str, Option<&str>) {
    if let Some((repo_part, sub_part)) = clean.split_once(".git/") {
        return (repo_part, Some(sub_part));
    }
    let mut indices = clean.match_indices('/');
    if let (Some(_), Some((second_slash, _))) = (indices.next(), indices.next()) {
        let repo_part = clean[..second_slash]
            .trim_end_matches('/')
            .trim_end_matches(".git");
        let sub_part = &clean[second_slash + 1..];
        (repo_part, Some(sub_part))
    } else {
        (clean.trim_end_matches(".git"), None)
    }
}

fn is_git_repo_dir(dir: &Path) -> bool {
    if dir.as_os_str().is_empty() {
        return false;
    }
    dir.join(".git").exists() || (dir.join("HEAD").is_file() && dir.join("objects").is_dir())
}

fn parse_shorthand_slug(
    raw: &str,
    slug: &str,
    host_base: &str,
    append_dot_git: bool,
) -> Result<(String, Option<String>), EngineError> {
    let clean = slug.trim_matches('/');
    if clean.is_empty() {
        return Err(EngineError::InvalidUrlFormat {
            url: raw.to_string(),
            reason: "Repository slug cannot be empty".to_string(),
        });
    }
    let (repo_part, sub) = split_two_segment_slug(clean);
    let sub_norm = match sub {
        Some(s) => Some(normalize_subpath(s)?),
        None => None,
    };
    let suffix = if append_dot_git { ".git" } else { "" };
    Ok((format!("{host_base}{repo_part}{suffix}"), sub_norm))
}

impl RemoteRepoUrl {
    /// Parses and normalizes a raw Git repository URL or shorthand (`gh:`/`github:`, `gl:`/`gitlab:`,
    /// `cb:`/`codeberg:`, `srht:`/`sourcehut:`, `bb:`/`bitbucket:`, `https://`, `http://`, `file://`).
    pub fn parse(raw: &str) -> Result<Self, EngineError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(EngineError::InvalidUrlFormat {
                url: raw.to_string(),
                reason: "URL cannot be empty".to_string(),
            });
        }

        let (clone_url, subpath) = parse_scheme_and_subpath(raw, trimmed)?;
        Ok(RemoteRepoUrl {
            raw: trimmed.to_string(),
            clone_url,
            subpath,
        })
    }
}

fn is_windows_drive_path(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
}

fn strip_file_uri_prefix(trimmed: &str) -> &str {
    let Some(stripped) = trimmed.strip_prefix("file://") else {
        return trimmed;
    };
    if let Some(after_slash) = stripped.strip_prefix('/')
        && is_windows_drive_path(after_slash)
    {
        return after_slash;
    }
    stripped
}

fn parse_scheme_and_subpath(
    raw: &str,
    trimmed: &str,
) -> Result<(String, Option<String>), EngineError> {
    for &(short, long, host_base, append_dot_git) in SHORTHAND_HOSTS {
        if let Some(slug) = trimmed
            .strip_prefix(short)
            .or_else(|| trimmed.strip_prefix(long))
        {
            return parse_shorthand_slug(raw, slug, host_base, append_dot_git);
        }
    }

    if let Some(slug) = trimmed
        .strip_prefix("gl:")
        .or_else(|| trimmed.strip_prefix("gitlab:"))
    {
        return parse_gitlab_shorthand(raw, slug);
    }

    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        return parse_http_repo_url(trimmed);
    }

    if trimmed.starts_with("file://")
        || trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with(".\\")
        || is_windows_drive_path(trimmed)
    {
        return parse_local_repo_url(trimmed);
    }

    Err(EngineError::InvalidUrlFormat {
        url: trimmed.to_string(),
        reason: "Unrecognized URL scheme. Use gh:/github:, gl:/gitlab:, cb:/codeberg:, srht:/sourcehut:, bb:/bitbucket:, or https://"
            .to_string(),
    })
}

fn parse_gitlab_shorthand(raw: &str, slug: &str) -> Result<(String, Option<String>), EngineError> {
    let clean = slug.trim_matches('/');
    if clean.is_empty() {
        return Err(EngineError::InvalidUrlFormat {
            url: raw.to_string(),
            reason: "Repository slug cannot be empty".to_string(),
        });
    }
    if let Some((repo_part, sub_part)) = clean.split_once(".git/") {
        return Ok((
            format!("https://gitlab.com/{repo_part}.git"),
            Some(normalize_subpath(sub_part)?),
        ));
    }
    if let Some(repo_part) = clean.strip_suffix("/dotler.toml") {
        let repo_clean = repo_part.trim_end_matches('/').trim_end_matches(".git");
        return Ok((
            format!("https://gitlab.com/{repo_clean}.git"),
            Some(String::new()),
        ));
    }
    Ok((
        format!("https://gitlab.com/{}.git", clean.trim_end_matches(".git")),
        None,
    ))
}

fn parse_http_repo_url(trimmed: &str) -> Result<(String, Option<String>), EngineError> {
    if let Some((left, right)) = trimmed.split_once(".git/") {
        return Ok((format!("{left}.git"), Some(normalize_subpath(right)?)));
    }
    if let Some((scheme, rest)) = trimmed.split_once("://")
        && let Some((host, path_part)) = rest.split_once('/')
    {
        let clean_path = path_part.trim_matches('/');
        let is_two_seg_host = matches!(
            host,
            "github.com" | "codeberg.org" | "bitbucket.org" | "git.sr.ht"
        );
        if is_two_seg_host {
            let (repo_part, sub) = split_two_segment_slug(clean_path);
            let sub_norm = match sub {
                Some(s) => Some(normalize_subpath(s)?),
                None => None,
            };
            let suffix = if host == "git.sr.ht" { "" } else { ".git" };
            return Ok((format!("{scheme}://{host}/{repo_part}{suffix}"), sub_norm));
        }
        if let Some(repo_part) = clean_path.strip_suffix("/dotler.toml") {
            let repo_clean = repo_part.trim_end_matches('/').trim_end_matches(".git");
            return Ok((
                format!("{scheme}://{host}/{repo_clean}.git"),
                Some(String::new()),
            ));
        }
        if trimmed.ends_with(".git") {
            return Ok((trimmed.to_string(), None));
        }
        return Ok((format!("{}.git", trimmed.trim_end_matches('/')), None));
    }
    if trimmed.ends_with(".git") {
        Ok((trimmed.to_string(), None))
    } else {
        Ok((format!("{trimmed}.git"), None))
    }
}

fn parse_local_repo_url(trimmed: &str) -> Result<(String, Option<String>), EngineError> {
    if let Some((left, right)) = trimmed.split_once(".git/")
        && !left.ends_with('/')
    {
        return Ok((format!("{left}.git"), Some(normalize_subpath(right)?)));
    }
    let has_file_scheme = trimmed.starts_with("file://");
    let fs_str = strip_file_uri_prefix(trimmed);
    let (cand_str, explicit_toml) = match fs_str
        .strip_suffix("/dotler.toml")
        .or_else(|| fs_str.strip_suffix("\\dotler.toml"))
    {
        Some(s) => (s, true),
        None => (fs_str, false),
    };
    let cand_path = Path::new(cand_str);
    let mut found_split: Option<(String, String)> = None;
    if explicit_toml || !is_git_repo_dir(cand_path) {
        for anc in cand_path.ancestors() {
            if is_git_repo_dir(anc) {
                if let Ok(rel) = cand_path.strip_prefix(anc) {
                    let repo_str = if has_file_scheme {
                        format!("file://{}", anc.display())
                    } else {
                        anc.display().to_string()
                    };
                    found_split = Some((repo_str, rel.to_string_lossy().replace('\\', "/")));
                }
                break;
            }
        }
    }
    if let Some((repo_str, rel_str)) = found_split {
        Ok((repo_str, Some(normalize_subpath(&rel_str)?)))
    } else if explicit_toml {
        let repo_str = if has_file_scheme {
            format!("file://{cand_str}")
        } else {
            cand_str.to_string()
        };
        Ok((repo_str, Some(String::new())))
    } else {
        Ok((trimmed.to_string(), None))
    }
}

pub fn parse_url(raw: &str) -> Result<RemoteRepoUrl, EngineError> {
    RemoteRepoUrl::parse(raw)
}
