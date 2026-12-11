//! Conditional vault master key loader and multi-repository vault rotation.

mod rekey;
mod rotate;
mod unlock;

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::local::{LocalConfig, WalkDir, resolve_repo_path_with_cwd};
use crate::config::repo::{
    RepoConfig, VaultConfig, group_matches_filter, parse_selection_rules,
    rules_have_effective_encryption,
};
use crate::crypto::keyring::OsKeyring;
use crate::crypto::vault::VaultSlot;
use crate::engine::EngineError;

pub use rekey::{apply_rekey_writes, plan_repo_rekey_writes, rotate_vault_key};
pub use rotate::{rotate_vault_passphrases, rotate_vault_recovery};
pub use unlock::{
    read_new_passphrase, resolve_old_passphrase_for_vaults, unlock_vault_if_needed,
    unlock_vault_if_needed_with_prompt,
};

/// Policy governing whether a command requires unlocking the repository vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultUnlockPolicy {
    Optional,
    RequiredIfEncrypted,
    RequiredAlways,
}

/// Per-repository vault and keyring status entry returned by `vault ls` and `dotler_vault_ls`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRepoStatusEntry {
    pub label: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_hint: Option<String>,
    pub keyring_status: String,
}

/// Summary report returned by `vault ls` and `dotler_vault_ls`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultLsReport {
    pub use_keyring: bool,
    pub default_slot_set: bool,
    pub repos: Vec<VaultRepoStatusEntry>,
}

/// Summary report returned by [`rotate_vault_passphrases`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRotateReport {
    pub status: String,
    pub rotated_repos: Vec<String>,
    pub skipped_repos: Vec<String>,
    pub keyring_updated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub already_synced_repos: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
}

/// Summary report returned by [`rotate_vault_recovery`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRotateRecoveryReport {
    pub status: String,
    pub vault_id: String,
    pub rotated_repos: Vec<String>,
    pub skipped_repos: Vec<String>,
    pub new_mnemonic: String,
}

/// Summary report returned by [`rotate_vault_key`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRotateKeyReport {
    pub status: String,
    pub old_vault_id: String,
    pub vault_id: String,
    pub rotated_repos: Vec<String>,
    pub skipped_repos: Vec<String>,
    pub rekeyed_files: usize,
    pub keyring_updated: bool,
    pub new_mnemonic: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Pending atomic file write produced by in-memory vault re-keying.
#[derive(Debug, Clone)]
pub struct PendingRekeyWrite {
    pub dest_path: PathBuf,
    pub bytes: Vec<u8>,
    pub stale_path: Option<PathBuf>,
}

/// Returns `true` if any group matching `groups` (or any group when `groups` is empty)
/// has an effective `enc` (`enc=cont` / `enc=full`) selection rule.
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

/// Returns `true` if any group in `repo_cfg` has an effective `enc` selection rule.
pub fn has_encrypted_rules(repo_cfg: &RepoConfig) -> bool {
    has_encrypted_rules_for_groups(repo_cfg, &[])
}

/// Returns `true` if `path` has a recognized encrypted dotfile suffix (`.dotler.enc` or `.dotler.fenc`).
pub fn is_encrypted_repo_extension(path: &Path) -> bool {
    path.file_name().and_then(|s| s.to_str()).is_some_and(|n| {
        crate::crypto::is_content_enc_name(n) || crate::crypto::is_full_enc_name(n)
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
        let group_dir = crate::config::repo::group_repo_dir(repo_path, g_name);
        if !group_dir.is_dir() {
            continue;
        }
        let delegated = repo_cfg.descendant_subpaths(g_name);
        for entry in WalkDir::new(&group_dir)
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                !e.path().strip_prefix(&group_dir).is_ok_and(|rel| {
                    crate::config::repo::is_delegated_to_subgroup(
                        &rel.to_string_lossy(),
                        &delegated,
                    )
                })
            })
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            if is_encrypted_repo_extension(entry.path()) {
                return true;
            }
            let fname = entry.file_name().to_string_lossy();
            if (fname.ends_with(crate::crypto::LEGACY_CONTENT_ENC_SUFFIX)
                || fname.ends_with(crate::crypto::LEGACY_FULL_ENC_SUFFIX))
                && let Ok(bytes) = fs::read(entry.path())
                && crate::crypto::is_legacy_dotler_archive_bytes(&bytes, expected_vid)
            {
                return true;
            }
        }
    }
    false
}

/// Returns `true` if any group matching `groups` (or any group when `groups` is empty)
/// contains a `.dotler.enc`, `.dotler.fenc`, or vault-matching legacy `.enc`/`.fenc` archive.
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

/// Returns `true` if any group directory in `repo_path` contains a `.dotler.enc`, `.dotler.fenc`,
/// or vault-matching legacy `.enc`/`.fenc` archive.
pub fn has_encrypted_repo_files(repo_path: &Path, repo_cfg: &RepoConfig) -> bool {
    has_encrypted_repo_files_for_groups(repo_path, repo_cfg, &[])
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

    let mut entries = Vec::with_capacity(candidates.len());
    for (label, repo_path) in candidates {
        let manifest_path = repo_path.join("dotler.toml");
        let path_str = repo_path.display().to_string();
        if !manifest_path.is_file() {
            entries.push(VaultRepoStatusEntry {
                label,
                path: path_str,
                vault_id: None,
                vault_hint: None,
                keyring_status: "missing_repo".to_string(),
            });
            continue;
        }
        let Ok(repo_cfg) = RepoConfig::load_without_vault_check(&manifest_path) else {
            entries.push(VaultRepoStatusEntry {
                label,
                path: path_str,
                vault_id: None,
                vault_hint: None,
                keyring_status: "missing_repo".to_string(),
            });
            continue;
        };
        let Some(vcfg) = repo_cfg.vault else {
            entries.push(VaultRepoStatusEntry {
                label,
                path: path_str,
                vault_id: None,
                vault_hint: None,
                keyring_status: "no_vault".to_string(),
            });
            continue;
        };

        let status = if !local_cfg.use_keyring {
            "disabled".to_string()
        } else {
            let slot = VaultSlot::from_base64(&vcfg.password_slot).ok();
            let vault_sec = OsKeyring::get_for_vault(&vcfg.vault_id).ok().flatten();
            if let Some(ref sec) = vault_sec
                && slot
                    .as_ref()
                    .is_some_and(|s| s.unwrap(sec, Some(&vcfg.vault_id)).is_ok())
            {
                "vault_slot".to_string()
            } else if let Some(ref dsec) = default_secret
                && slot
                    .as_ref()
                    .is_some_and(|s| s.unwrap(dsec, Some(&vcfg.vault_id)).is_ok())
            {
                "default_fallback".to_string()
            } else if vault_sec.is_some() {
                "mismatch".to_string()
            } else {
                "locked".to_string()
            }
        };

        entries.push(VaultRepoStatusEntry {
            label,
            path: path_str,
            vault_id: Some(vcfg.vault_id),
            vault_hint: vcfg.vault_hint,
            keyring_status: status,
        });
    }

    VaultLsReport {
        use_keyring: local_cfg.use_keyring,
        default_slot_set: default_secret.is_some(),
        repos: entries,
    }
}

fn canonical_or_raw(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub(super) struct VaultIdTargetRepo {
    pub(super) label: String,
    pub(super) repo_path: PathBuf,
    pub(super) manifest_path: PathBuf,
    pub(super) repo_cfg: RepoConfig,
    pub(super) vault_cfg: VaultConfig,
}

pub(super) fn collect_repos_sharing_vault_id(
    local_cfg: &LocalConfig,
    requested_label: Option<&str>,
) -> Result<(VaultIdTargetRepo, Vec<VaultIdTargetRepo>, Vec<String>, bool), EngineError> {
    let (active_label, active_path) = resolve_repo_path_with_cwd(local_cfg, requested_label)?;
    let active_manifest = active_path.join("dotler.toml");
    if !active_manifest.is_file() {
        return Err(EngineError::Config(
            crate::config::ConfigError::RepoPathNotFound(active_path.display().to_string()),
        ));
    }
    let active_repo_cfg = RepoConfig::load(&active_manifest)?;
    let active_vault_cfg =
        active_repo_cfg
            .vault
            .clone()
            .ok_or_else(|| EngineError::VaultLocked {
                reason: "Vault is not configured".to_string(),
            })?;
    let target_vid = active_vault_cfg.vault_id.clone();
    let active_canon = canonical_or_raw(&active_path);

    let active_target = VaultIdTargetRepo {
        label: active_label.clone(),
        repo_path: active_path.clone(),
        manifest_path: active_manifest.clone(),
        repo_cfg: active_repo_cfg.clone(),
        vault_cfg: active_vault_cfg.clone(),
    };

    if requested_label.is_some() {
        let mut other_uses_vid = false;
        for (_label, cand_path) in local_cfg.candidate_repos_with_cwd() {
            if canonical_or_raw(&cand_path) == active_canon {
                continue;
            }
            let manifest = cand_path.join("dotler.toml");
            if let Ok(cfg) = RepoConfig::load_without_vault_check(&manifest)
                && cfg.vault.as_ref().is_some_and(|v| v.vault_id == target_vid)
            {
                other_uses_vid = true;
                break;
            }
        }
        return Ok((
            VaultIdTargetRepo {
                label: active_label,
                repo_path: active_path,
                manifest_path: active_manifest,
                repo_cfg: active_repo_cfg,
                vault_cfg: active_vault_cfg,
            },
            vec![active_target],
            Vec::new(),
            other_uses_vid,
        ));
    }

    let mut targets = Vec::new();
    let mut skipped_repos = Vec::new();
    let mut seen_paths = HashSet::new();

    for (label, cand_path) in local_cfg.candidate_repos_with_cwd() {
        let canon = canonical_or_raw(&cand_path);
        if !seen_paths.insert(canon) {
            continue;
        }
        let manifest = cand_path.join("dotler.toml");
        if !manifest.is_file() {
            skipped_repos.push(label);
            continue;
        }
        let Ok(cfg) = RepoConfig::load(&manifest) else {
            skipped_repos.push(label);
            continue;
        };
        match cfg.vault.clone() {
            Some(vcfg) if vcfg.vault_id == target_vid => {
                targets.push(VaultIdTargetRepo {
                    label,
                    repo_path: cand_path,
                    manifest_path: manifest,
                    repo_cfg: cfg,
                    vault_cfg: vcfg,
                });
            }
            _ => skipped_repos.push(label),
        }
    }

    if !seen_paths.contains(&active_canon) {
        targets.push(VaultIdTargetRepo {
            label: active_label,
            repo_path: active_path,
            manifest_path: active_manifest,
            repo_cfg: active_repo_cfg,
            vault_cfg: active_vault_cfg,
        });
    }

    skipped_repos.sort();
    Ok((active_target, targets, skipped_repos, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_only_repo_skips_vault_unlock() {
        let repo_cfg = RepoConfig::default();
        assert!(!has_encrypted_rules(&repo_cfg));
        let res = unlock_vault_if_needed(&repo_cfg, false, false, false).unwrap();
        assert!(res.is_none());
    }
}
