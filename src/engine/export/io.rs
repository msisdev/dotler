//! Per-file export preparation, decryption, conflict checking, and OS write execution.

use std::fs;
use std::path::Path;

use crate::config::repo::{
    is_symlink, render_home_template, validate_os_target_path_with_home,
    validate_repo_target_disjointness,
};
use crate::config::state::write_file_safe;
use crate::crypto::ExposeSecret;
use crate::crypto::vault::{EncryptedFile, FullEncryptedFile};
use crate::engine::EngineError;
use crate::engine::check::{FileActionPlan, FileSyncStatus};
use crate::engine::observer::{CommandObserver, PlanActionKind, PlanDirection, PlanPreviewEntry};
use crate::engine::sync::{SyncEngine, SyncReport};

pub(super) struct PreparedExport<'p> {
    pub(super) plan: &'p FileActionPlan,
    pub(super) plaintext_bytes: Vec<u8>,
    pub(super) repo_hash: String,
    pub(super) can_skip: bool,
}

pub(super) fn prepare_export_plan<'p>(
    engine: &SyncEngine,
    plan: &'p FileActionPlan,
    home_dir: &Path,
    force: bool,
    preview_entries: &mut Vec<PlanPreviewEntry>,
) -> Result<Option<PreparedExport<'p>>, EngineError> {
    if plan.status == FileSyncStatus::Orphaned {
        return Ok(None);
    }
    if is_symlink(&plan.repo_file_path) {
        return Err(EngineError::HardBlockedPath {
            path: plan.repo_file_path.clone(),
            reason: "symbolic links are prohibited inside a dotler repository".to_string(),
        });
    }
    if plan.status == FileSyncStatus::EncryptionMismatch {
        return Err(encryption_mismatch_err(plan));
    }
    if !plan.repo_file_path.is_file() {
        return Ok(None);
    }

    let group_boundary = engine.boundary_for_group(&plan.group_name)?;
    validate_os_target_path_with_home(&plan.target_os_path, &group_boundary, home_dir)?;
    validate_repo_target_disjointness(
        &engine.repo_dir,
        engine.repo_config.groups.keys().map(String::as_str),
        &plan.target_os_path,
    )?;
    let raw_plain_bytes = read_repo_plaintext(engine, plan)?;
    let plaintext_bytes = if plan.is_template {
        render_home_template(&raw_plain_bytes, home_dir, &plan.relative_path)?
    } else {
        raw_plain_bytes
    };
    let repo_hash = blake3::hash(&plaintext_bytes).to_hex().to_string();

    let target_is_symlink = is_symlink(&plan.target_os_path);
    let can_skip = check_export_target_conflict(plan, &repo_hash, target_is_symlink, force)?;

    let os_action = if can_skip {
        PlanActionKind::Okay
    } else if plan.target_os_path.is_file() || target_is_symlink {
        PlanActionKind::Overwrite
    } else {
        PlanActionKind::Create
    };
    let direction = if plan.is_encrypted {
        PlanDirection::DecryptToOs
    } else {
        PlanDirection::PlainToOs
    };

    preview_entries.push(PlanPreviewEntry {
        group_name: plan.group_name.clone(),
        os_path: plan.target_os_path.clone(),
        os_action,
        repo_path: plan.repo_file_path.clone(),
        repo_action: PlanActionKind::Okay,
        direction,
    });
    Ok(Some(PreparedExport {
        plan,
        plaintext_bytes,
        repo_hash,
        can_skip,
    }))
}

pub(super) fn summarize_export_dry_run(prepared: &[PreparedExport<'_>]) -> SyncReport {
    let mut sim = SyncReport::default();
    for item in prepared {
        if item.can_skip {
            sim.skipped += 1;
        } else {
            sim.processed += 1;
        }
    }
    sim
}

pub(super) fn execute_prepared_export(
    engine: &SyncEngine,
    item: PreparedExport<'_>,
    report: &mut SyncReport,
    observer: &mut dyn CommandObserver,
) -> Result<(), EngineError> {
    let plan = item.plan;
    if item.can_skip {
        engine.record_synced_file(plan, item.repo_hash)?;
        report.skipped += 1;
        return Ok(());
    }
    let file_size = item.plaintext_bytes.len() as u64;
    write_file_safe(&plan.target_os_path, &item.plaintext_bytes)?;
    engine.record_synced_file(plan, item.repo_hash)?;

    report.processed += 1;
    let group_base = engine.group_base_for(&plan.group_name);
    observer.on_file_progress(
        &plan.group_name,
        &group_base,
        &plan.relative_path,
        Some(file_size),
    );
    Ok(())
}

fn read_repo_plaintext(engine: &SyncEngine, plan: &FileActionPlan) -> Result<Vec<u8>, EngineError> {
    if !plan.is_encrypted {
        return Ok(fs::read(&plan.repo_file_path)?);
    }
    let vault_key = engine.vault_key.ok_or_else(|| EngineError::VaultLocked {
        reason: "encrypted files detected but no vault key was provided".into(),
    })?;
    let raw_enc = fs::read(&plan.repo_file_path)?;
    if plan.is_full_encrypted {
        let fname = plan
            .repo_file_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let fenc_file = FullEncryptedFile::from_bytes(&raw_enc)?;
        let (dec_rel, plain) = vault_key.decrypt_full_file(fname, &fenc_file)?;
        if dec_rel != plan.relative_path {
            return Err(EngineError::EncryptionMismatch {
                path: plan.repo_file_path.clone(),
                reason: format!(
                    "Decrypted relative path '{dec_rel}' does not match planned path '{}'.",
                    plan.relative_path
                ),
            });
        }
        return Ok(plain.expose_secret().clone());
    }
    let enc_file = EncryptedFile::from_bytes(&raw_enc)?;
    Ok(vault_key.decrypt_file(&enc_file)?.expose_secret().clone())
}

fn check_export_target_conflict(
    plan: &FileActionPlan,
    repo_hash: &str,
    target_is_symlink: bool,
    force: bool,
) -> Result<bool, EngineError> {
    if !plan.target_os_path.is_file() {
        return Ok(false);
    }
    let os_bytes = fs::read(&plan.target_os_path)?;
    let os_hash = blake3::hash(&os_bytes).to_hex().to_string();
    if os_hash == repo_hash && !target_is_symlink {
        return Ok(true);
    }
    if os_hash != repo_hash
        && !force
        && (plan.status == FileSyncStatus::ModifiedLocally
            || plan.status == FileSyncStatus::Conflict
            || (plan.db_hash.is_some() && plan.db_hash.as_deref() != Some(&os_hash)))
    {
        return Err(EngineError::SyncConflict {
            path: plan.target_os_path.clone(),
            reason: "target file was modified locally and does not match repository. Use --force to overwrite."
                .to_string(),
        });
    }
    Ok(false)
}

fn encryption_mismatch_err(plan: &FileActionPlan) -> EngineError {
    EngineError::EncryptionMismatch {
        path: plan.repo_file_path.clone(),
        reason: format!(
            "Repository file '{}' format conflicts with encryption rule in dotler.toml. Run 'dotler tidy' to reconcile format.",
            plan.relative_path
        ),
    }
}
