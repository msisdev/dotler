//! Local dotfile collection (`import`) planning and command entry points.

use std::fs;
use std::path::{Path, PathBuf};

use crate::config::repo::{
    is_symlink, unrender_home_template, validate_os_target_path_with_home,
    validate_repo_target_disjointness,
};
use crate::config::state::DotlerLockGuard;
use crate::core::context::CoreContext;
use crate::engine::EngineError;
use crate::engine::check::{FileActionPlan, FileSyncStatus};
use crate::engine::observer::{
    CommandObserver, NoopObserver, PlanActionKind, PlanDirection, PlanPreviewEntry,
};

use super::import_io::{all_repo_paths_for_plan, can_skip_import, execute_prepared_import};
use super::{SyncEngine, SyncReport, collect_filtered_sync_plans, unlock_vault_for_groups};

pub(super) struct PreparedImport<'p> {
    pub(super) plan: &'p FileActionPlan,
    pub(super) op: PreparedImportOp,
}

pub(super) enum PreparedImportOp {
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
            if let Some(item) =
                prepare_import_plan(self, plan, &home_dir, force, &mut preview_entries)?
            {
                prepared.push(item);
            }
        }

        let has_updates = preview_entries.iter().any(|e| e.is_update());
        let approved = observer.confirm_plan(&preview_entries, dry_run)?;
        if dry_run {
            return Ok(summarize_import_dry_run(&prepared));
        }
        if has_updates && !approved {
            return Ok(SyncReport::default());
        }

        let mut report = SyncReport::default();
        for item in prepared {
            execute_prepared_import(self, item, &mut report, observer)?;
        }

        if has_updates {
            observer.finish_progress();
        }
        Ok(report)
    }
}

fn prepare_import_plan<'p>(
    engine: &SyncEngine,
    plan: &'p FileActionPlan,
    home_dir: &Path,
    force: bool,
    preview_entries: &mut Vec<PlanPreviewEntry>,
) -> Result<Option<PreparedImport<'p>>, EngineError> {
    if plan.status == FileSyncStatus::Orphaned {
        return Ok(None);
    }
    if is_symlink(&plan.repo_file_path) {
        return Err(EngineError::HardBlockedPath {
            path: plan.repo_file_path.clone(),
            reason: "symbolic links are prohibited inside a dotler repository".to_string(),
        });
    }
    let group_boundary = engine.boundary_for_group(&plan.group_name)?;
    validate_os_target_path_with_home(&plan.target_os_path, &group_boundary, home_dir)?;
    validate_repo_target_disjointness(
        &engine.repo_dir,
        engine.repo_config.groups.keys().map(String::as_str),
        &plan.target_os_path,
    )?;
    if is_symlink(&plan.target_os_path) && !plan.target_os_path.is_file() {
        return Err(EngineError::HardBlockedPath {
            path: plan.target_os_path.clone(),
            reason: "broken symbolic link at OS target path cannot be imported".to_string(),
        });
    }
    if !plan.target_os_path.is_file() {
        return prepare_prune_deleted_plan(engine, plan, preview_entries);
    }
    prepare_write_plan(engine, plan, home_dir, force, preview_entries).map(Some)
}

fn prepare_prune_deleted_plan<'p>(
    engine: &SyncEngine,
    plan: &'p FileActionPlan,
    preview_entries: &mut Vec<PlanPreviewEntry>,
) -> Result<Option<PreparedImport<'p>>, EngineError> {
    if plan.target_os_path.exists()
        || is_symlink(&plan.target_os_path)
        || plan.status != FileSyncStatus::MissingLocally
        || plan.db_hash.is_none()
    {
        return Ok(None);
    }

    let counterparts = all_repo_paths_for_plan(engine, plan);
    let mut repo_paths_to_remove = Vec::new();
    for candidate in std::iter::once(&plan.repo_file_path).chain(counterparts.iter()) {
        if is_symlink(candidate) {
            return Err(EngineError::HardBlockedPath {
                path: candidate.clone(),
                reason: "symbolic links are prohibited inside a dotler repository".to_string(),
            });
        }
        if candidate.is_file() && !repo_paths_to_remove.contains(candidate) {
            repo_paths_to_remove.push(candidate.clone());
        }
    }
    if !repo_paths_to_remove.is_empty() {
        preview_entries.push(PlanPreviewEntry {
            group_name: plan.group_name.clone(),
            os_path: plan.target_os_path.clone(),
            os_action: PlanActionKind::Okay,
            repo_path: repo_paths_to_remove[0].clone(),
            repo_action: PlanActionKind::Delete,
            direction: import_direction(plan.is_encrypted),
        });
    }
    Ok(Some(PreparedImport {
        plan,
        op: PreparedImportOp::PruneDeleted {
            repo_paths_to_remove,
        },
    }))
}

fn prepare_write_plan<'p>(
    engine: &SyncEngine,
    plan: &'p FileActionPlan,
    home_dir: &Path,
    force: bool,
    preview_entries: &mut Vec<PlanPreviewEntry>,
) -> Result<PreparedImport<'p>, EngineError> {
    let os_bytes = fs::read(&plan.target_os_path)?;
    let file_size = os_bytes.len() as u64;
    let os_hash = blake3::hash(&os_bytes).to_hex().to_string();
    let repo_payload_bytes = if plan.is_template {
        unrender_home_template(&os_bytes, home_dir, &plan.relative_path)?
    } else {
        os_bytes
    };
    let repo_payload_hash = blake3::hash(&repo_payload_bytes).to_hex().to_string();
    let can_skip = can_skip_import(engine, plan, &os_hash, &repo_payload_hash, force)?;
    let counterparts = all_repo_paths_for_plan(engine, plan);

    let repo_action = if can_skip {
        PlanActionKind::Okay
    } else if plan.repo_file_path.is_file() || counterparts.iter().any(|p| p.is_file()) {
        PlanActionKind::Overwrite
    } else {
        PlanActionKind::Create
    };
    preview_entries.push(PlanPreviewEntry {
        group_name: plan.group_name.clone(),
        os_path: plan.target_os_path.clone(),
        os_action: PlanActionKind::Okay,
        repo_path: plan.repo_file_path.clone(),
        repo_action,
        direction: import_direction(plan.is_encrypted),
    });
    Ok(PreparedImport {
        plan,
        op: PreparedImportOp::Write {
            repo_payload_bytes,
            os_hash,
            file_size,
            can_skip,
        },
    })
}

fn import_direction(is_encrypted: bool) -> PlanDirection {
    if is_encrypted {
        PlanDirection::EncryptToRepo
    } else {
        PlanDirection::PlainToRepo
    }
}

fn summarize_import_dry_run(prepared: &[PreparedImport<'_>]) -> SyncReport {
    let mut sim = SyncReport::default();
    for item in prepared {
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
    sim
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
    let vault_key =
        unlock_vault_for_groups(ctx, &resolved, groups, local_cfg.use_keyring, true, false)?;

    let sync_engine = SyncEngine::from_resolved(ctx, &resolved, state_db, vault_key.as_ref());
    let (plans, skipped_encrypted) =
        collect_filtered_sync_plans(&sync_engine, groups, lock, ctx.skip_encrypted)?;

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
