//! Per-group validation and repository walk helpers for `run_check`.

use std::path::{Component, Path, PathBuf};

use crate::config::local::WalkDir;
use crate::config::path_security::resolve_with_existing_ancestors;
use crate::config::repo::{
    GroupConfig, OsInfo, RepoConfig, SelectionMode, SelectionRule, evaluate_selection,
    find_literal_full_enc_rules, group_repo_dir, is_cwd_group_path, is_delegated_to_subgroup,
    is_home_group_path, parse_selection_rules, path_to_slash_string,
    rules_have_effective_full_encryption, validate_dir_no_symlinks, validate_os_dir_path_with_home,
    validate_repo_target_disjointness,
};
use crate::config::state::TMP_FILE_PREFIX;
use crate::crypto::vault::{VaultKey, is_full_enc_name, strip_content_enc_suffix};
use crate::engine::EngineError;
use crate::engine::sync::{expand_cwd_group_path, expand_home_group_path};

use super::artifacts::{
    verify_content_enc_artifact, verify_full_enc_artifact, verify_plain_or_legacy_artifact,
};

pub(super) struct CheckContext<'a> {
    pub(super) repo_cfg: &'a RepoConfig,
    pub(super) repo_path: &'a Path,
    pub(super) canon_repo: &'a Path,
    pub(super) devices: &'a [String],
    pub(super) os_info: &'a OsInfo,
    pub(super) home_dir: &'a Path,
    pub(super) cwd: &'a Path,
    pub(super) expected_vid: Option<&'a str>,
    pub(super) optional_vault_key: Option<&'a VaultKey>,
}

pub(super) struct GroupVerifyMeta<'a> {
    pub(super) group_name: &'a str,
    pub(super) rules: &'a [SelectionRule],
    pub(super) delegated_subpaths: &'a [String],
    pub(super) has_full_enc_rule: bool,
}

pub(super) fn check_group(
    ctx: &CheckContext<'_>,
    g_name: &str,
    g_cfg: &GroupConfig,
    warnings: &mut Vec<String>,
) -> Result<(), EngineError> {
    let group_repo_dir = group_repo_dir(ctx.repo_path, g_name);
    let delegated_subpaths = ctx.repo_cfg.descendant_subpaths(g_name);
    validate_dir_no_symlinks(&group_repo_dir)?;

    let target_and_boundary = resolve_group_target_and_boundary(ctx, g_name);
    let target_base_opt = target_and_boundary.as_ref().map(|(t, _)| t.clone());
    if let Some((ref target_base_path, ref boundary_dir)) = target_and_boundary {
        validate_os_dir_path_with_home(target_base_path, boundary_dir, ctx.home_dir)?;
        validate_repo_target_disjointness(
            ctx.repo_path,
            ctx.repo_cfg.groups.keys().map(String::as_str),
            target_base_path,
        )?;
    }

    let rules = parse_selection_rules(&g_cfg.files)?;
    if let Some(ref target_base_path) = target_base_opt {
        check_in_project_literal_disjointness(ctx, target_base_path, &rules, &delegated_subpaths)?;
    }

    for (line_no, literal_pat) in
        find_literal_full_enc_rules(&rules, target_base_opt.as_deref(), Some(&group_repo_dir))
    {
        warnings.push(format!(
            "Group '{g_name}' line {line_no}: literal path '{literal_pat}' with 'enc=full' remains visible in dotler.toml; use a wildcard or directory pattern (e.g. '*.ext enc=full' or '* enc=full') to hide the filename in dotler.toml as well."
        ));
    }

    if group_repo_dir.is_dir() {
        check_group_repo_files(ctx, g_name, &group_repo_dir, &rules, &delegated_subpaths)?;
    }
    Ok(())
}

fn resolve_group_target_and_boundary(
    ctx: &CheckContext<'_>,
    g_name: &str,
) -> Option<(PathBuf, PathBuf)> {
    ctx.repo_cfg
        .resolve_target_path(g_name, ctx.devices, ctx.os_info)
        .map(|s| {
            if is_home_group_path(&s) {
                (
                    expand_home_group_path(&s, ctx.home_dir),
                    ctx.home_dir.to_path_buf(),
                )
            } else if is_cwd_group_path(&s) {
                (expand_cwd_group_path(&s, ctx.cwd), ctx.cwd.to_path_buf())
            } else {
                (PathBuf::from(s), ctx.home_dir.to_path_buf())
            }
        })
}

fn check_in_project_literal_disjointness(
    ctx: &CheckContext<'_>,
    target_base_path: &Path,
    rules: &[SelectionRule],
    delegated_subpaths: &[String],
) -> Result<(), EngineError> {
    if !resolve_with_existing_ancestors(target_base_path).starts_with(ctx.canon_repo) {
        return Ok(());
    }
    for rule in rules {
        if rule.mode == SelectionMode::Exclude {
            continue;
        }
        let clean = rule.pattern.trim_start_matches("./").trim_end_matches('/');
        if clean.is_empty()
            || clean.contains('*')
            || clean.contains('?')
            || clean.contains('[')
            || is_delegated_to_subgroup(clean, delegated_subpaths)
        {
            continue;
        }
        if evaluate_selection(rules, clean).is_some_and(|m| m.is_included()) {
            let candidate_target = target_base_path.join(clean);
            validate_repo_target_disjointness(
                ctx.repo_path,
                ctx.repo_cfg.groups.keys().map(String::as_str),
                &candidate_target,
            )?;
        }
    }
    Ok(())
}

fn check_group_repo_files(
    ctx: &CheckContext<'_>,
    g_name: &str,
    group_repo_dir: &Path,
    rules: &[SelectionRule],
    delegated_subpaths: &[String],
) -> Result<(), EngineError> {
    let meta = GroupVerifyMeta {
        group_name: g_name,
        rules,
        delegated_subpaths,
        has_full_enc_rule: rules_have_effective_full_encryption(rules),
    };
    for entry in WalkDir::new(group_repo_dir)
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            !e.path().strip_prefix(group_repo_dir).is_ok_and(|rel| {
                is_delegated_to_subgroup(&path_to_slash_string(rel), delegated_subpaths)
            })
        })
        .filter_map(|e| e.ok())
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let file_name = entry.file_name().to_string_lossy();
        if file_name.starts_with(TMP_FILE_PREFIX) || file_name == ".git" {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(group_repo_dir) else {
            continue;
        };
        let rel_str = path_to_slash_string(rel);
        if has_git_component(rel) {
            continue;
        }

        if is_full_enc_name(&rel_str) {
            verify_full_enc_artifact(ctx, &meta, entry.path(), rel, &file_name, &rel_str)?;
        } else if let Some(clean_rel) = strip_content_enc_suffix(&rel_str) {
            verify_content_enc_artifact(ctx, entry.path(), &rel_str, clean_rel, rules)?;
        } else {
            verify_plain_or_legacy_artifact(ctx, entry.path(), &rel_str, rules)?;
        }
    }
    Ok(())
}

fn has_git_component(rel: &Path) -> bool {
    rel.components().any(|c| match c {
        Component::Normal(os) => os.to_string_lossy().split(['/', '\\']).any(|s| s == ".git"),
        _ => false,
    })
}
