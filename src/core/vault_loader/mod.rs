//! Conditional vault master key loader and multi-repository vault rotation.

mod rekey;
mod rotate;
#[cfg(test)]
mod rotate_tests;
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
use crate::crypto::{ExposeSecret, SecretString};
use crate::engine::EngineError;

pub use rekey::{apply_rekey_writes, plan_repo_rekey_writes, rotate_vault_key};
pub use rotate::{rotate_vault_passphrases, rotate_vault_recovery};
pub use unlock::{
    read_new_passphrase, resolve_old_passphrase_for_vaults, unlock_vault_if_needed,
    unlock_vault_if_needed_with_prompt,
};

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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRotateRecoveryReport {
    pub status: String,
    pub vault_id: String,
    pub rotated_repos: Vec<String>,
    pub skipped_repos: Vec<String>,
    pub new_mnemonic: String,
}

impl std::fmt::Debug for VaultRotateRecoveryReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultRotateRecoveryReport")
            .field("status", &self.status)
            .field("vault_id", &self.vault_id)
            .field("rotated_repos", &self.rotated_repos)
            .field("skipped_repos", &self.skipped_repos)
            .field("new_mnemonic", &"[REDACTED]")
            .finish()
    }
}

/// Summary report returned by [`rotate_vault_key`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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

impl std::fmt::Debug for VaultRotateKeyReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultRotateKeyReport")
            .field("status", &self.status)
            .field("old_vault_id", &self.old_vault_id)
            .field("vault_id", &self.vault_id)
            .field("rotated_repos", &self.rotated_repos)
            .field("skipped_repos", &self.skipped_repos)
            .field("rekeyed_files", &self.rekeyed_files)
            .field("keyring_updated", &self.keyring_updated)
            .field("new_mnemonic", &"[REDACTED]")
            .field("hint", &self.hint)
            .finish()
    }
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

    let status = if !use_keyring {
        "disabled"
    } else {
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
    };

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

pub(super) fn should_update_default_keyring_slot(
    old_pass: &SecretString,
    new_pass: &SecretString,
) -> bool {
    match OsKeyring::get().ok().flatten() {
        None => true,
        Some(ref sec) => {
            sec.expose_secret() == old_pass.expose_secret()
                || sec.expose_secret() == new_pass.expose_secret()
        }
    }
}

fn canonical_or_raw(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

#[derive(Clone)]
pub(super) struct VaultIdTargetRepo {
    pub(super) label: String,
    pub(super) repo_path: PathBuf,
    pub(super) manifest_path: PathBuf,
    pub(super) repo_cfg: RepoConfig,
    pub(super) vault_cfg: VaultConfig,
}

fn load_active_vault_target(
    local_cfg: &LocalConfig,
    requested_label: Option<&str>,
) -> Result<VaultIdTargetRepo, EngineError> {
    let (label, repo_path) = resolve_repo_path_with_cwd(local_cfg, requested_label)?;
    let manifest_path = repo_path.join("dotler.toml");
    if !manifest_path.is_file() {
        return Err(EngineError::Config(
            crate::config::ConfigError::RepoPathNotFound(repo_path.display().to_string()),
        ));
    }
    let repo_cfg = RepoConfig::load(&manifest_path)?;
    let vault_cfg = repo_cfg
        .vault
        .clone()
        .ok_or_else(|| EngineError::VaultLocked {
            reason: "Vault is not configured".to_string(),
        })?;
    Ok(VaultIdTargetRepo {
        label,
        repo_path,
        manifest_path,
        repo_cfg,
        vault_cfg,
    })
}

fn other_repo_uses_vault_id(
    local_cfg: &LocalConfig,
    active_canon: &Path,
    target_vid: &str,
) -> bool {
    for (_label, cand_path) in local_cfg.candidate_repos_with_cwd() {
        if canonical_or_raw(&cand_path) == active_canon {
            continue;
        }
        let manifest = cand_path.join("dotler.toml");
        if let Ok(cfg) = RepoConfig::load_without_vault_check(&manifest)
            && cfg.vault.as_ref().is_some_and(|v| v.vault_id == target_vid)
        {
            return true;
        }
    }
    false
}

fn scan_candidate_repos_for_vault_id(
    local_cfg: &LocalConfig,
    active: &VaultIdTargetRepo,
    active_canon: &Path,
) -> (Vec<VaultIdTargetRepo>, Vec<String>) {
    let target_vid = &active.vault_cfg.vault_id;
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
            Some(vcfg) if vcfg.vault_id == *target_vid => targets.push(VaultIdTargetRepo {
                label,
                repo_path: cand_path,
                manifest_path: manifest,
                repo_cfg: cfg,
                vault_cfg: vcfg,
            }),
            _ => skipped_repos.push(label),
        }
    }

    if !seen_paths.contains(active_canon) {
        targets.push(active.clone());
    }
    skipped_repos.sort();
    (targets, skipped_repos)
}

pub(super) fn collect_repos_sharing_vault_id(
    local_cfg: &LocalConfig,
    requested_label: Option<&str>,
) -> Result<(VaultIdTargetRepo, Vec<VaultIdTargetRepo>, Vec<String>, bool), EngineError> {
    let active = load_active_vault_target(local_cfg, requested_label)?;
    let active_canon = canonical_or_raw(&active.repo_path);

    if requested_label.is_some() {
        let other_uses_vid =
            other_repo_uses_vault_id(local_cfg, &active_canon, &active.vault_cfg.vault_id);
        let targets = vec![active.clone()];
        return Ok((active, targets, Vec::new(), other_uses_vid));
    }

    let (targets, skipped_repos) =
        scan_candidate_repos_for_vault_id(local_cfg, &active, &active_canon);
    Ok((active, targets, skipped_repos, false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::state::write_file_safe;
    use crate::crypto::keyring::PASSPHRASE_ENV_VAR;
    use crate::crypto::vault::init_vault;

    #[test]
    fn plain_only_repo_skips_vault_unlock() {
        let repo_cfg = RepoConfig::default();
        assert!(!has_encrypted_rules(&repo_cfg));
        let res = unlock_vault_if_needed(&repo_cfg, false, false, false).unwrap();
        assert!(res.is_none());
    }

    #[test]
    fn test_rotate_commands_respect_use_keyring_false_and_fail_fast_on_wrong_old_pass() {
        let _guard = crate::crypto::keyring::MockKeyringGuard::new();
        unsafe {
            std::env::remove_var(PASSPHRASE_ENV_VAR);
        }
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("sec")).unwrap();

        let pass_v1 = SecretString::new("kr-off-pass-111".to_string());
        let (vcfg, vkey, _) = init_vault(&pass_v1).unwrap();
        write_file_safe(
            &repo.join("sec/item.dotler.enc"),
            &vkey.encrypt_file(b"secret-body").unwrap().to_bytes(),
        )
        .unwrap();
        write_file_safe(
            &repo.join("dotler.toml"),
            format!(
                "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[sec]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nfiles = \"* enc\"\n",
                vcfg.vault_id, vcfg.password_slot, vcfg.recovery_slot
            )
            .as_bytes(),
        )
        .unwrap();

        let mut local_cfg = LocalConfig {
            default_repo: Some("main".to_string()),
            use_keyring: false,
            ..Default::default()
        };
        local_cfg
            .repos
            .insert("main".to_string(), repo.to_string_lossy().to_string());

        // Populate OS keyring with pass_v1; use_keyring=false must ignore and never modify it
        OsKeyring::set(&pass_v1).unwrap();
        OsKeyring::set_for_vault(&vcfg.vault_id, &pass_v1).unwrap();

        // Non-interactive unlock_vault_if_needed gives use_keyring=false hint (not `dotler vault init`)
        let repo_cfg = RepoConfig::load(&repo.join("dotler.toml")).unwrap();
        let locked_err = unlock_vault_if_needed(&repo_cfg, false, false, true).unwrap_err();
        assert!(locked_err.hint().contains("use_keyring = false"));
        assert!(!locked_err.hint().contains("dotler vault init"));

        // Interactive wrong old passphrase fails immediately before prompting for new passphrase
        OsKeyring::push_mock_prompt_reply("wrong-pass");
        OsKeyring::push_mock_prompt_reply("should-not-be-consumed");
        assert!(rotate_vault_passphrases(&local_cfg, Some("main"), false, None, true).is_err());
        assert_eq!(
            OsKeyring::take_mock_prompt_reply().as_deref(),
            Some("should-not-be-consumed")
        );

        // 1. rotate password interactively with use_keyring=false -> keyring_updated=false
        OsKeyring::push_mock_prompt_reply("kr-off-pass-111");
        OsKeyring::push_mock_prompt_reply("kr-off-pass-222");
        let pw_report =
            rotate_vault_passphrases(&local_cfg, Some("main"), false, None, true).unwrap();
        assert!(!pw_report.keyring_updated);
        assert_eq!(
            OsKeyring::get_for_vault(&vcfg.vault_id)
                .unwrap()
                .unwrap()
                .expose_secret(),
            "kr-off-pass-111"
        );

        // 2. rotate recovery interactively with use_keyring=false
        OsKeyring::push_mock_prompt_reply("kr-off-pass-222");
        let rec_report = rotate_vault_recovery(&local_cfg, Some("main"), false, true).unwrap();
        assert_eq!(rec_report.status, "recovery_rotated");

        // 3. rotate key interactively with use_keyring=false -> keyring_updated=false & old slot untouched
        OsKeyring::push_mock_prompt_reply("kr-off-pass-222");
        OsKeyring::push_mock_prompt_reply("kr-off-pass-333");
        let key_report = rotate_vault_key(&local_cfg, Some("main"), false, None, true).unwrap();
        assert!(!key_report.keyring_updated);
        assert_eq!(key_report.rekeyed_files, 1);
        assert!(
            OsKeyring::get_for_vault(&key_report.vault_id)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            OsKeyring::get_for_vault(&vcfg.vault_id)
                .unwrap()
                .unwrap()
                .expose_secret(),
            "kr-off-pass-111"
        );
    }
}
