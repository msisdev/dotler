//! Shared path-expansion, vault unlock, and group plan collection helpers for sync commands.

use std::path::{Path, PathBuf};

use crate::config::repo::join_posix_rel;
use crate::config::state::DotlerLockGuard;
use crate::core::context::{CoreContext, ResolvedRepoContext};
use crate::core::vault_loader::{
    has_encrypted_repo_files_for_groups, has_encrypted_repo_files_for_tidy_groups,
    has_encrypted_rules_for_groups, unlock_vault_if_needed,
};
use crate::crypto::vault::VaultKey;
use crate::engine::EngineError;
use crate::engine::check::{FileActionPlan, plan};

use super::SyncEngine;

pub(crate) fn expand_home_group_path(base_str: &str, home: &Path) -> PathBuf {
    let rel = base_str.strip_prefix("~/").unwrap_or("").trim_matches('/');
    if rel.is_empty() {
        home.to_path_buf()
    } else {
        join_posix_rel(home, rel)
    }
}

pub(crate) fn expand_cwd_group_path(base_str: &str, cwd: &Path) -> PathBuf {
    let mut rel = base_str
        .strip_prefix('.')
        .unwrap_or(base_str)
        .trim_start_matches('/');
    while let Some(next) = rel.strip_prefix("./") {
        rel = next.trim_start_matches('/');
    }
    let rel = rel.trim_end_matches('/');
    if rel.is_empty() || rel == "." {
        cwd.to_path_buf()
    } else {
        join_posix_rel(cwd, rel)
    }
}

pub(crate) fn unlock_vault_for_groups(
    ctx: &CoreContext,
    resolved: &ResolvedRepoContext,
    groups: &[String],
    use_keyring: bool,
    fail_on_locked: bool,
    include_tidy_scan: bool,
) -> Result<Option<VaultKey>, EngineError> {
    if ctx.skip_encrypted {
        return Ok(None);
    }
    let has_repo_enc = if include_tidy_scan {
        has_encrypted_repo_files_for_tidy_groups(&resolved.repo_path, &resolved.repo_config, groups)
    } else {
        has_encrypted_repo_files_for_groups(&resolved.repo_path, &resolved.repo_config, groups)
    };
    if !(has_encrypted_rules_for_groups(&resolved.repo_config, groups) || has_repo_enc) {
        return Ok(None);
    }
    unlock_vault_if_needed(
        &resolved.repo_config,
        use_keyring,
        ctx.is_interactive,
        fail_on_locked,
    )
}

pub(crate) fn collect_filtered_sync_plans(
    engine: &SyncEngine,
    groups: &[String],
    lock: &DotlerLockGuard,
    skip_encrypted: bool,
) -> Result<(Vec<FileActionPlan>, usize), EngineError> {
    let mut plans = collect_group_plans(engine, groups, lock)?;
    let skipped_encrypted = if skip_encrypted {
        let before = plans.len();
        plans.retain(|p| !p.is_encrypted);
        before - plans.len()
    } else {
        0
    };
    Ok((plans, skipped_encrypted))
}

pub(crate) fn collect_group_plans(
    engine: &SyncEngine,
    groups: &[String],
    lock: &DotlerLockGuard,
) -> Result<Vec<FileActionPlan>, EngineError> {
    if groups.is_empty() {
        return plan(engine, None, lock);
    }
    for g in groups {
        if !engine
            .repo_config
            .groups
            .keys()
            .any(|k| crate::config::repo::group_matches_filter(k, g))
        {
            return Err(EngineError::GroupNotFound {
                group: g.clone(),
                available: engine.repo_config.groups.keys().cloned().collect(),
            });
        }
    }
    let all = plan(engine, None, lock)?;
    Ok(all
        .into_iter()
        .filter(|p| {
            groups
                .iter()
                .any(|f| crate::config::repo::group_matches_filter(&p.group_name, f))
        })
        .collect())
}
