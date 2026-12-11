//! Local dotfile collection (`import`) pipeline implementation.

use std::fs;
use std::path::PathBuf;

use crate::config::repo::{
    group_repo_dir, is_symlink, prune_empty_parent_dirs, unrender_home_template,
    validate_os_target_path_with_home, validate_repo_target_disjointness,
};
use crate::config::state::{DotlerLockGuard, write_file_safe};
use crate::core::context::CoreContext;
use crate::core::vault_loader::{
    has_encrypted_repo_files_for_groups, has_encrypted_rules_for_groups, unlock_vault_if_needed,
};
use crate::crypto::ExposeSecret;
use crate::crypto::vault::{
    CONTENT_ENC_SUFFIX, EncryptedFile, FULL_ENC_SUFFIX, FullEncryptedFile,
    LEGACY_CONTENT_ENC_SUFFIX, LEGACY_FULL_ENC_SUFFIX, is_legacy_dotler_archive_bytes,
};
use crate::engine::EngineError;
use crate::engine::check::{FileActionPlan, FileSyncStatus};
use crate::engine::observer::{
    CommandObserver, NoopObserver, PlanActionKind, PlanDirection, PlanPreviewEntry,
};

use super::{SyncEngine, SyncReport, collect_group_plans};

struct PreparedImport<'p> {
    plan: &'p FileActionPlan,
    op: PreparedImportOp,
}

enum PreparedImportOp {
    Write {
        repo_payload_bytes: Vec<u8>,
        os_hash: String,
        file_size: u64,
        can_skip: bool,
    },
    PruneDeleted {
        repo_paths_to_remove: Vec<PathBuf>,
    },
}

impl<'a> SyncEngine<'a> {
    /// Collects OS dotfiles into the repository using [`NoopObserver`].
    pub fn import_files(
        &self,
        plans: &[FileActionPlan],
        lock: &DotlerLockGuard,
        dry_run: bool,
    ) -> Result<SyncReport, EngineError> {
        let mut obs = NoopObserver;
        self.import_files_with_observer(plans, lock, dry_run, &mut obs)
    }

    /// Collects OS dotfiles into the repository with a [`CommandObserver`].
    pub fn import_files_with_observer(
        &self,
        plans: &[FileActionPlan],
        lock: &DotlerLockGuard,
        dry_run: bool,
        observer: &mut dyn CommandObserver,
    ) -> Result<SyncReport, EngineError> {
        self.import_files_with_options(plans, lock, false, dry_run, observer)
    }

    /// Collects OS dotfiles into the repository with explicit `force` and [`CommandObserver`].
    pub fn import_files_with_options(
        &self,
        plans: &[FileActionPlan],
        _lock: &DotlerLockGuard,
        force: bool,
        dry_run: bool,
        observer: &mut dyn CommandObserver,
    ) -> Result<SyncReport, EngineError> {
        let home_dir = self.effective_home_dir();
        let mut prepared: Vec<PreparedImport> = Vec::new();
        let mut preview_entries: Vec<PlanPreviewEntry> = Vec::new();

        for plan in plans {
            if is_symlink(&plan.repo_file_path) {
                return Err(EngineError::HardBlockedPath {
                    path: plan.repo_file_path.clone(),
                    reason: "symbolic links are prohibited inside a dotler repository".to_string(),
                });
            }
            let group_boundary = self.boundary_for_group(&plan.group_name)?;
            validate_os_target_path_with_home(&plan.target_os_path, &group_boundary, &home_dir)?;
            validate_repo_target_disjointness(
                &self.repo_dir,
                self.repo_config.groups.keys().map(String::as_str),
                &plan.target_os_path,
            )?;
            if is_symlink(&plan.target_os_path) && !plan.target_os_path.is_file() {
                return Err(EngineError::HardBlockedPath {
                    path: plan.target_os_path.clone(),
                    reason: "broken symbolic link at OS target path cannot be imported".to_string(),
                });
            }
            if !plan.target_os_path.is_file() {
                if !plan.target_os_path.exists()
                    && !is_symlink(&plan.target_os_path)
                    && plan.status == FileSyncStatus::MissingLocally
                    && plan.db_hash.is_some()
                {
                    let counterparts = all_repo_paths_for_plan(self, plan);
                    let mut repo_paths_to_remove = Vec::new();
                    for candidate in
                        std::iter::once(&plan.repo_file_path).chain(counterparts.iter())
                    {
                        if is_symlink(candidate) {
                            return Err(EngineError::HardBlockedPath {
                                path: candidate.clone(),
                                reason: "symbolic links are prohibited inside a dotler repository"
                                    .to_string(),
                            });
                        }
                        if candidate.is_file() && !repo_paths_to_remove.contains(candidate) {
                            repo_paths_to_remove.push(candidate.clone());
                        }
                    }
                    if !repo_paths_to_remove.is_empty() {
                        let direction = if plan.is_encrypted {
                            PlanDirection::EncryptToRepo
                        } else {
                            PlanDirection::PlainToRepo
                        };
                        preview_entries.push(PlanPreviewEntry {
                            group_name: plan.group_name.clone(),
                            os_path: plan.target_os_path.clone(),
                            os_action: PlanActionKind::Okay,
                            repo_path: repo_paths_to_remove[0].clone(),
                            repo_action: PlanActionKind::Delete,
                            direction,
                        });
                    }
                    prepared.push(PreparedImport {
                        plan,
                        op: PreparedImportOp::PruneDeleted {
                            repo_paths_to_remove,
                        },
                    });
                }
                continue;
            }

            let os_bytes = fs::read(&plan.target_os_path)?;
            let file_size = os_bytes.len() as u64;
            let os_hash = blake3::hash(&os_bytes).to_hex().to_string();
            let repo_payload_bytes = if plan.is_template {
                unrender_home_template(&os_bytes, &home_dir, &plan.relative_path)?
            } else {
                os_bytes
            };
            let repo_payload_hash = blake3::hash(&repo_payload_bytes).to_hex().to_string();
            let can_skip = can_skip_import(self, plan, &os_hash, &repo_payload_hash, force)?;
            let counterparts = all_repo_paths_for_plan(self, plan);

            let repo_action = if can_skip {
                PlanActionKind::Okay
            } else if plan.repo_file_path.is_file() || counterparts.iter().any(|p| p.is_file()) {
                PlanActionKind::Overwrite
            } else {
                PlanActionKind::Create
            };
            let direction = if plan.is_encrypted {
                PlanDirection::EncryptToRepo
            } else {
                PlanDirection::PlainToRepo
            };

            preview_entries.push(PlanPreviewEntry {
                group_name: plan.group_name.clone(),
                os_path: plan.target_os_path.clone(),
                os_action: PlanActionKind::Okay,
                repo_path: plan.repo_file_path.clone(),
                repo_action,
                direction,
            });
            prepared.push(PreparedImport {
                plan,
                op: PreparedImportOp::Write {
                    repo_payload_bytes,
                    os_hash,
                    file_size,
                    can_skip,
                },
            });
        }

        let has_updates = preview_entries.iter().any(|e| e.is_update());
        let approved = observer.confirm_plan(&preview_entries, dry_run)?;
        if dry_run {
            let mut sim = SyncReport::default();
            for item in &prepared {
                match &item.op {
                    PreparedImportOp::Write { can_skip: true, .. } => sim.skipped += 1,
                    PreparedImportOp::Write {
                        can_skip: false, ..
                    } => sim.processed += 1,
                    PreparedImportOp::PruneDeleted {
                        repo_paths_to_remove,
                    } if !repo_paths_to_remove.is_empty() => sim.processed += 1,
                    PreparedImportOp::PruneDeleted { .. } => {}
                }
            }
            return Ok(sim);
        }
        if has_updates && !approved {
            return Ok(SyncReport::default());
        }

        let mut report = SyncReport::default();
        for item in prepared {
            let plan = item.plan;
            match item.op {
                PreparedImportOp::Write {
                    repo_payload_bytes,
                    os_hash,
                    file_size,
                    can_skip,
                } => {
                    if can_skip {
                        self.record_synced_file(plan, os_hash)?;
                        report.skipped += 1;
                        continue;
                    }
                    write_import_payload(self, plan, &repo_payload_bytes)?;
                    self.record_synced_file(plan, os_hash)?;

                    report.processed += 1;
                    let group_base = self.group_base_for(&plan.group_name);
                    observer.on_file_progress(
                        &plan.group_name,
                        &group_base,
                        &plan.relative_path,
                        Some(file_size),
                    );
                }
                PreparedImportOp::PruneDeleted {
                    repo_paths_to_remove,
                } => {
                    let has_repo_files = !repo_paths_to_remove.is_empty();
                    let g_repo_dir = group_repo_dir(&self.repo_dir, &plan.group_name);
                    for repo_path in &repo_paths_to_remove {
                        if repo_path.is_file() {
                            fs::remove_file(repo_path)?;
                        }
                        prune_empty_parent_dirs(repo_path, &g_repo_dir);
                    }
                    self.state_db
                        .remove_synced_file(&plan.target_os_path.to_string_lossy())?;

                    if has_repo_files {
                        report.processed += 1;
                        let group_base = self.group_base_for(&plan.group_name);
                        observer.on_file_progress(
                            &plan.group_name,
                            &group_base,
                            &plan.relative_path,
                            None,
                        );
                    }
                }
            }
        }

        if has_updates {
            observer.finish_progress();
        }
        Ok(report)
    }
}

fn all_repo_paths_for_plan(engine: &SyncEngine, plan: &FileActionPlan) -> Vec<PathBuf> {
    let g_repo_dir = group_repo_dir(&engine.repo_dir, &plan.group_name);
    let mut paths = vec![
        g_repo_dir.join(&plan.relative_path),
        g_repo_dir.join(format!("{}{CONTENT_ENC_SUFFIX}", plan.relative_path)),
    ];
    let expected_vid = engine
        .repo_config
        .vault
        .as_ref()
        .map(|v| v.vault_id.as_str());
    let legacy_enc = g_repo_dir.join(format!("{}{LEGACY_CONTENT_ENC_SUFFIX}", plan.relative_path));
    if legacy_enc != plan.repo_file_path
        && legacy_enc.is_file()
        && fs::read(&legacy_enc)
            .map(|b| is_legacy_dotler_archive_bytes(&b, expected_vid))
            .unwrap_or(false)
    {
        paths.push(legacy_enc);
    }
    if let Some(key) = engine.vault_key {
        let fenc_name = key.derive_full_enc_filename(&plan.relative_path);
        paths.push(g_repo_dir.join(&fenc_name));
        if let Some(stem) = fenc_name.strip_suffix(FULL_ENC_SUFFIX) {
            let legacy_fenc = g_repo_dir.join(format!("{stem}{LEGACY_FULL_ENC_SUFFIX}"));
            if legacy_fenc.is_file()
                && fs::read(&legacy_fenc)
                    .map(|b| is_legacy_dotler_archive_bytes(&b, expected_vid))
                    .unwrap_or(false)
            {
                paths.push(legacy_fenc);
            }
        }
    }
    paths
}

fn can_skip_import(
    engine: &SyncEngine,
    plan: &FileActionPlan,
    os_hash: &str,
    repo_payload_hash: &str,
    force: bool,
) -> Result<bool, EngineError> {
    if plan.is_encrypted {
        let vault_key = engine.vault_key.ok_or_else(|| EngineError::VaultLocked {
            reason: "encrypted files detected but no vault key was provided".into(),
        })?;
        if force || !plan.repo_file_path.is_file() {
            return Ok(false);
        }
        if plan.db_hash.as_deref() == Some(os_hash) {
            return Ok(true);
        }
        if plan.is_full_encrypted {
            if let Some(fname) = plan.repo_file_path.file_name().and_then(|s| s.to_str())
                && let Ok(fenc_bytes) = fs::read(&plan.repo_file_path)
                && let Ok(fenc_file) = FullEncryptedFile::from_bytes(&fenc_bytes)
                && let Ok((dec_rel, decrypted)) = vault_key.decrypt_full_file(fname, &fenc_file)
                && dec_rel == plan.relative_path
            {
                return Ok(blake3::hash(decrypted.expose_secret()).to_hex().to_string()
                    == repo_payload_hash);
            }
            return Ok(false);
        }
        if let Ok(enc_bytes) = fs::read(&plan.repo_file_path)
            && let Ok(enc_file) = EncryptedFile::from_bytes(&enc_bytes)
            && let Ok(decrypted) = vault_key.decrypt_file(&enc_file)
        {
            return Ok(
                blake3::hash(decrypted.expose_secret()).to_hex().to_string() == repo_payload_hash
            );
        }
        return Ok(false);
    }

    if force {
        return Ok(false);
    }
    if plan.repo_file_path.is_file()
        && let Ok(existing_bytes) = fs::read(&plan.repo_file_path)
    {
        return Ok(blake3::hash(&existing_bytes).to_hex().to_string() == repo_payload_hash);
    }
    Ok(false)
}

fn write_import_payload(
    engine: &SyncEngine,
    plan: &FileActionPlan,
    repo_payload_bytes: &[u8],
) -> Result<(), EngineError> {
    let counterparts = all_repo_paths_for_plan(engine, plan);
    if plan.is_full_encrypted {
        let vault_key = engine.vault_key.ok_or_else(|| EngineError::VaultLocked {
            reason: "encrypted files detected but no vault key was provided".into(),
        })?;
        let (_, fenc) = vault_key.encrypt_full_file(&plan.relative_path, repo_payload_bytes)?;
        write_file_safe(&plan.repo_file_path, &fenc.to_bytes())?;
    } else if plan.is_encrypted {
        let vault_key = engine.vault_key.ok_or_else(|| EngineError::VaultLocked {
            reason: "encrypted files detected but no vault key was provided".into(),
        })?;
        let enc = vault_key.encrypt_file(repo_payload_bytes)?;
        write_file_safe(&plan.repo_file_path, &enc.to_bytes())?;
    } else {
        write_file_safe(&plan.repo_file_path, repo_payload_bytes)?;
    }

    let g_repo_dir = group_repo_dir(&engine.repo_dir, &plan.group_name);
    for other in counterparts {
        if other != plan.repo_file_path && other.is_file() {
            let _ = fs::remove_file(&other);
            prune_empty_parent_dirs(&other, &g_repo_dir);
        }
    }
    Ok(())
}

/// Unified `import` command entry point shared by CLI (`dotler import`) and MCP (`dotler_import`).
pub fn run_import(
    ctx: &CoreContext,
    groups: &[String],
    force: bool,
    dry_run: bool,
    lock: &DotlerLockGuard,
    observer: &mut dyn CommandObserver,
) -> Result<SyncReport, EngineError> {
    let local_cfg = ctx.local_config.get()?;
    let resolved = ctx.resolve_repo()?;
    let state_db = ctx.state_db.get()?;

    let needs_vault = !ctx.skip_encrypted
        && (has_encrypted_rules_for_groups(&resolved.repo_config, groups)
            || has_encrypted_repo_files_for_groups(
                &resolved.repo_path,
                &resolved.repo_config,
                groups,
            ));
    let vault_key = if needs_vault {
        unlock_vault_if_needed(
            &resolved.repo_config,
            local_cfg.use_keyring,
            ctx.is_interactive,
            true,
        )?
    } else {
        None
    };

    let mut sync_engine = SyncEngine::new(
        &resolved.label,
        &resolved.repo_path,
        &resolved.repo_config,
        state_db,
        resolved.devices,
        resolved.os_info,
        vault_key.as_ref(),
    )
    .with_skip_encrypted(ctx.skip_encrypted);
    if let Some(ref cwd) = ctx.cwd_override {
        sync_engine = sync_engine.with_cwd(cwd);
    }

    let mut plans = collect_group_plans(&sync_engine, groups, lock)?;
    let skipped_encrypted = if ctx.skip_encrypted {
        let before = plans.len();
        plans.retain(|p| !p.is_encrypted);
        before - plans.len()
    } else {
        0
    };

    let mut report =
        sync_engine.import_files_with_options(&plans, lock, force, dry_run, observer)?;
    report.skipped += skipped_encrypted;
    report.skipped_encrypted = skipped_encrypted;
    Ok(report)
}

pub fn import_files(
    engine: &SyncEngine,
    plans: &[FileActionPlan],
    lock: &DotlerLockGuard,
    dry_run: bool,
) -> Result<SyncReport, EngineError> {
    engine.import_files(plans, lock, dry_run)
}
