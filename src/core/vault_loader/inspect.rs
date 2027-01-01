//! Read-only encryption detection and multi-repository vault status inspection.

use std::fs;
use std::path::Path;

use crate::config::local::LocalConfig;
use crate::config::repo::{
    RepoConfig, group_matches_filter, parse_selection_rules, rules_have_effective_encryption,
};
use crate::crypto::SecretString;
use crate::crypto::keyring::OsKeyring;
use crate::crypto::vault::VaultSlot;

use super::reports::{VaultLsReport, VaultRepoStatusEntry};
use super::targets::walk_group_files;

/// Returns `true` if any group matching `groups` (or any group when `groups` is empty)
/// has an effective encrypted (`+e`, `+et`, `+ee`, `+eet`) selection rule.
pub fn has_encrypted_rules_for_groups(repo_cfg: &RepoConfig, groups: &[String]) -> bool {
    for (g_name, g) in &repo_cfg.groups {
        if !groups.is_empty() && !groups.iter().any(|f| group_matches_filter(g_name, f)) {
            continue;
        }
        if let Ok(rules) = parse_selection_rules(&g.files)
            && rules_have_effective_encryption(&rules)
        {
            return true;
        }
    }
    false
}

/// Returns `true` if any group in `repo_cfg` has an effective encrypted selection rule.
pub fn has_encrypted_rules(repo_cfg: &RepoConfig) -> bool {
    has_encrypted_rules_for_groups(repo_cfg, &[])
}

/// Returns `true` if `path` has a recognized encrypted dotfile suffix (`.e.dotler` or `.ee.dotler`).
pub fn is_encrypted_repo_extension(path: &Path) -> bool {
    path.file_name().and_then(|s| s.to_str()).is_some_and(|n| {
        crate::crypto::is_content_enc_name(n) || crate::crypto::is_full_enc_name(n)
    })
}

fn is_legacy_encrypted_archive(path: &Path, expected_vid: Option<&str>) -> bool {
    let Some(fname) = path.file_name().map(|n| n.to_string_lossy()) else {
        return false;
    };
    (crate::crypto::LEGACY_CONTENT_ENC_SUFFIXES
        .iter()
        .any(|s| fname.ends_with(s))
        || crate::crypto::LEGACY_FULL_ENC_SUFFIXES
            .iter()
            .any(|s| fname.ends_with(s)))
        && fs::read(path).ok().is_some_and(|bytes| {
            crate::crypto::is_legacy_dotler_archive_bytes(&bytes, expected_vid)
        })
}

fn has_encrypted_repo_files_matching<F>(
    repo_path: &Path,
    repo_cfg: &RepoConfig,
    mut pred: F,
) -> bool
where
    F: FnMut(&str) -> bool,
{
    let expected_vid = repo_cfg.vault.as_ref().map(|v| v.vault_id.as_str());
    for g_name in repo_cfg.groups.keys() {
        if !pred(g_name) {
            continue;
        }
        for file_path in walk_group_files(repo_path, repo_cfg, g_name) {
            if is_encrypted_repo_extension(&file_path)
                || is_legacy_encrypted_archive(&file_path, expected_vid)
            {
                return true;
            }
        }
    }
    false
}

/// Returns `true` if any group matching `groups` (or any group when `groups` is empty)
/// contains a `.e.dotler`, `.ee.dotler`, or vault-matching legacy (`.dotler.enc`/`.dotler.fenc`/`.enc`/`.fenc`) archive.
pub fn has_encrypted_repo_files_for_groups(
    repo_path: &Path,
    repo_cfg: &RepoConfig,
    groups: &[String],
) -> bool {
    has_encrypted_repo_files_matching(repo_path, repo_cfg, |g_name| {
        groups.is_empty() || groups.iter().any(|f| group_matches_filter(g_name, f))
    })
}

/// Returns `true` if any group scanned during `tidy` for `groups` (matching groups and their
/// ancestor groups) contains an encrypted repository archive.
pub fn has_encrypted_repo_files_for_tidy_groups(
    repo_path: &Path,
    repo_cfg: &RepoConfig,
    groups: &[String],
) -> bool {
    has_encrypted_repo_files_matching(repo_path, repo_cfg, |g_name| {
        groups.is_empty()
            || groups
                .iter()
                .any(|f| group_matches_filter(g_name, f) || group_matches_filter(f, g_name))
    })
}

/// Returns `true` if any group directory in `repo_path` contains a `.e.dotler`, `.ee.dotler`,
/// or vault-matching legacy (`.dotler.enc`/`.dotler.fenc`/`.enc`/`.fenc`) archive.
pub fn has_encrypted_repo_files(repo_path: &Path, repo_cfg: &RepoConfig) -> bool {
    has_encrypted_repo_files_for_groups(repo_path, repo_cfg, &[])
}

fn classify_keyring_status(
    vcfg: &crate::config::repo::VaultConfig,
    use_keyring: bool,
    default_secret: Option<&SecretString>,
) -> &'static str {
    if !use_keyring {
        return "disabled";
    }
    let slot = VaultSlot::from_base64(&vcfg.password_slot).ok();
    let vault_sec = OsKeyring::get_for_vault(&vcfg.vault_id).ok().flatten();
    if let Some(ref sec) = vault_sec
        && slot
            .as_ref()
            .is_some_and(|s| s.unwrap(sec, Some(&vcfg.vault_id)).is_ok())
    {
        "vault_slot"
    } else if let Some(dsec) = default_secret
        && slot
            .as_ref()
            .is_some_and(|s| s.unwrap(dsec, Some(&vcfg.vault_id)).is_ok())
    {
        "default_fallback"
    } else if vault_sec.is_some() {
        "mismatch"
    } else {
        "locked"
    }
}

fn inspect_repo_vault_status(
    label: String,
    repo_path: &Path,
    use_keyring: bool,
    default_secret: Option<&SecretString>,
) -> VaultRepoStatusEntry {
    let manifest_path = repo_path.join("dotler.toml");
    let path_str = repo_path.display().to_string();
    let empty_entry = |status: &str| VaultRepoStatusEntry {
        label: label.clone(),
        path: path_str.clone(),
        vault_id: None,
        vault_hint: None,
        keyring_status: status.to_string(),
    };

    if !manifest_path.is_file() {
        return empty_entry("missing_repo");
    }
    let Ok(repo_cfg) = RepoConfig::load_without_vault_check(&manifest_path) else {
        return empty_entry("missing_repo");
    };
    let Some(vcfg) = repo_cfg.vault else {
        return empty_entry("no_vault");
    };

    let status = classify_keyring_status(&vcfg, use_keyring, default_secret);
    VaultRepoStatusEntry {
        label,
        path: path_str,
        vault_id: Some(vcfg.vault_id),
        vault_hint: vcfg.vault_hint,
        keyring_status: status.to_string(),
    }
}

/// Collects read-only vault and OS keyring status across registered repositories and the
/// repository discovered from `cwd_override` (or the current working directory).
pub fn collect_vault_ls_report(
    local_cfg: &LocalConfig,
    cwd_override: Option<&Path>,
) -> VaultLsReport {
    let candidates = local_cfg.candidate_repos_from_dir(cwd_override);
    let default_secret = if local_cfg.use_keyring {
        OsKeyring::get().ok().flatten()
    } else {
        None
    };

    let repos = candidates
        .into_iter()
        .map(|(label, repo_path)| {
            inspect_repo_vault_status(
                label,
                &repo_path,
                local_cfg.use_keyring,
                default_secret.as_ref(),
            )
        })
        .collect();

    VaultLsReport {
        use_keyring: local_cfg.use_keyring,
        default_slot_set: default_secret.is_some(),
        repos,
    }
}
