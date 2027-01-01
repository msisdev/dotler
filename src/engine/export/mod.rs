//! Dotfile deployment (`export`) engine from repository to OS paths.

mod io;
#[cfg(test)]
mod tests;

use crate::config::state::DotlerLockGuard;
use crate::core::context::CoreContext;
use crate::engine::EngineError;
use crate::engine::check::FileActionPlan;
use crate::engine::observer::{CommandObserver, NoopObserver, PlanPreviewEntry};
use crate::engine::sync::{
    SyncEngine, SyncReport, collect_filtered_sync_plans, unlock_vault_for_groups,
};

use io::{PreparedExport, execute_prepared_export, prepare_export_plan, summarize_export_dry_run};

impl<'a> SyncEngine<'a> {
    /// Deploys repository dotfiles to the OS filesystem using [`NoopObserver`].
    pub fn export_files(
        &self,
        plans: &[FileActionPlan],
        lock: &DotlerLockGuard,
        force: bool,
        dry_run: bool,
    ) -> Result<SyncReport, EngineError> {
        let mut obs = NoopObserver;
        self.export_files_with_observer(plans, lock, force, dry_run, &mut obs)
    }

    /// Deploys repository dotfiles to the OS filesystem with a [`CommandObserver`].
    pub fn export_files_with_observer(
        &self,
        plans: &[FileActionPlan],
        _lock: &DotlerLockGuard,
        force: bool,
        dry_run: bool,
        observer: &mut dyn CommandObserver,
    ) -> Result<SyncReport, EngineError> {
        let home_dir = self.effective_home_dir();
        let mut prepared: Vec<PreparedExport> = Vec::new();
        let mut preview_entries: Vec<PlanPreviewEntry> = Vec::new();

        for plan in plans {
            if let Some(item) =
                prepare_export_plan(self, plan, &home_dir, force, &mut preview_entries)?
            {
                prepared.push(item);
            }
        }

        let has_updates = preview_entries.iter().any(|e| e.is_update());
        let approved = observer.confirm_plan(&preview_entries, dry_run)?;
        if dry_run {
            return Ok(summarize_export_dry_run(&prepared));
        }
        if has_updates && !approved {
            return Ok(SyncReport::default());
        }

        let mut report = SyncReport::default();
        for item in prepared {
            execute_prepared_export(self, item, &mut report, observer)?;
        }

        if has_updates {
            observer.finish_progress();
        }
        Ok(report)
    }
}

/// Unified `export` command entry point shared by CLI (`dotler export`) and MCP (`dotler_export`).
pub fn run_export(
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
        sync_engine.export_files_with_observer(&plans, lock, force, dry_run, observer)?;
    report.skipped += skipped_encrypted;
    report.skipped_encrypted = skipped_encrypted;
    Ok(report)
}

pub fn export_files(
    engine: &SyncEngine,
    plans: &[FileActionPlan],
    lock: &DotlerLockGuard,
    force: bool,
    dry_run: bool,
) -> Result<SyncReport, EngineError> {
    engine.export_files(plans, lock, force, dry_run)
}
