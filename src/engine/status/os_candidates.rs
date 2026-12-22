//! OS filesystem and literal selection-rule candidate discovery for `status` reconciliation.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use crate::config::local::{WalkDir, expand_tilde};
use crate::config::path_security::resolve_with_existing_ancestors;
use crate::config::repo::{
    SelectionMode, evaluate_selection, group_repo_dir, is_delegated_to_subgroup,
    path_to_slash_string, validate_os_dir_path_with_home,
};
use crate::config::state::TMP_FILE_PREFIX;
use crate::engine::EngineError;

use super::reconcile::GroupPlanContext;

pub(super) fn collect_os_candidates(
    ctx: &GroupPlanContext<'_>,
    candidates: &mut BTreeSet<String>,
) -> Result<(), EngineError> {
    validate_os_dir_path_with_home(ctx.target_base_path, ctx.boundary_dir, ctx.home_dir)?;
    if !ctx.target_base_path.is_dir() {
        return Ok(());
    }

    let dotler_config_dir = ctx
        .engine
        .home_dir
        .as_ref()
        .map(|h| h.join(".config").join("dotler"))
        .unwrap_or_else(|| expand_tilde("~/.config/dotler"));
    let canon_dotler_config_dir = resolve_with_existing_ancestors(&dotler_config_dir);
    let canon_repo_dir = resolve_with_existing_ancestors(&ctx.engine.repo_dir);
    let manifest_path = ctx.engine.repo_dir.join("dotler.toml");
    let canon_manifest = resolve_with_existing_ancestors(&manifest_path);
    let group_storage_dirs: Vec<(PathBuf, PathBuf)> = if ctx.in_project_repo {
        ctx.engine
            .repo_config
            .groups
            .keys()
            .map(|g| {
                let p = group_repo_dir(&ctx.engine.repo_dir, g);
                let c = resolve_with_existing_ancestors(&p);
                (p, c)
            })
            .collect()
    } else {
        Vec::new()
    };

    let is_repo_internal = |p: &Path| -> bool {
        let rp = resolve_with_existing_ancestors(p);
        if ctx.in_project_repo {
            p == manifest_path
                || rp == canon_manifest
                || group_storage_dirs
                    .iter()
                    .any(|(gp, gc)| p == gp || p.starts_with(gp) || rp == *gc || rp.starts_with(gc))
        } else {
            p == ctx.engine.repo_dir
                || p.starts_with(&ctx.engine.repo_dir)
                || rp == canon_repo_dir
                || rp.starts_with(&canon_repo_dir)
        }
    };

    for entry in WalkDir::new(ctx.target_base_path)
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let p = e.path();
            let rp = resolve_with_existing_ancestors(p);
            if p.starts_with(&dotler_config_dir)
                || p == dotler_config_dir
                || rp == canon_dotler_config_dir
                || rp.starts_with(&canon_dotler_config_dir)
                || is_repo_internal(p)
                || e.file_name() == ".git"
            {
                return false;
            }
            !p.strip_prefix(ctx.target_base_path).is_ok_and(|rel| {
                let rel_s = path_to_slash_string(rel);
                is_reserved_dotler_or_git(&rel_s)
                    || is_delegated_to_subgroup(&rel_s, ctx.delegated_subpaths)
            })
        })
        .filter_map(|e| e.ok())
    {
        let ft = entry.file_type();
        if !(ft.is_file() || (ft.is_symlink() && !entry.path().is_dir()))
            || entry
                .file_name()
                .to_string_lossy()
                .starts_with(TMP_FILE_PREFIX)
        {
            continue;
        }
        if let Ok(rel) = entry.path().strip_prefix(ctx.target_base_path) {
            let rel_str = path_to_slash_string(rel);
            if !is_reserved_dotler_or_git(&rel_str)
                && !is_delegated_to_subgroup(&rel_str, ctx.delegated_subpaths)
                && !is_repo_internal(entry.path())
                && evaluate_selection(ctx.rules, &rel_str).is_some()
            {
                candidates.insert(rel_str);
            }
        }
    }

    Ok(())
}

pub(super) fn collect_single_file_rule_candidates(
    ctx: &GroupPlanContext<'_>,
    candidates: &mut BTreeSet<String>,
) {
    for rule in ctx.rules {
        if rule.mode == SelectionMode::Exclude || rule.pattern.ends_with('/') {
            continue;
        }
        let trimmed = rule.pattern.trim_start_matches("./").trim_end_matches('/');
        if trimmed.is_empty()
            || trimmed.contains('*')
            || trimmed.contains('?')
            || trimmed.contains('[')
            || is_delegated_to_subgroup(trimmed, ctx.delegated_subpaths)
        {
            continue;
        }
        let dir_prefix = format!("{trimmed}/");
        if ctx.target_base_path.join(trimmed).is_dir()
            || ctx.group_repo_dir.join(trimmed).is_dir()
            || candidates.iter().any(|c| c.starts_with(&dir_prefix))
            || ctx
                .rules
                .iter()
                .any(|r| r.pattern.trim_start_matches("./").starts_with(&dir_prefix))
        {
            continue;
        }
        candidates.insert(trimmed.to_string());
    }
}

pub(super) fn is_reserved_dotler_or_git(rel: &str) -> bool {
    let mut parts = Vec::new();
    for comp in Path::new(rel).components() {
        if let Component::Normal(os) = comp {
            for seg in os.to_string_lossy().split(['/', '\\']) {
                if seg.is_empty() {
                    continue;
                }
                if seg == ".git" {
                    return true;
                }
                parts.push(seg.to_string());
            }
        }
    }
    parts.len() >= 2 && parts[0] == ".config" && parts[1] == "dotler"
}
