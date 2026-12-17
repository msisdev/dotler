//! Execution and dotfile synchronization engine.
//!
//! Provides 3-way synchronization, atomic staging, sequential write-ahead logging (WAL),
//! in-place format tidying, observer callbacks, and remote Git operations.

mod error;

pub mod check;
pub mod export;
pub mod git_clone;
pub mod git_install;
pub mod git_transport;
pub mod observer;
pub mod remote;
pub mod status;
pub mod sync;
pub mod tidy;

pub use check::{
    CheckReport, FileActionPlan, FileSyncStatus, InitParams, InitReport, plan, run_check, run_init,
    run_status,
};
pub use error::EngineError;
pub use observer::{
    CommandObserver, NoopObserver, PlanActionKind, PlanDirection, PlanPreviewEntry,
};
pub use remote::{
    BACKUPS_DIR_NAME, CloneReport, CloneRequest, GroupSelector, InstallReport, InstallRequest,
    REMOTE_TOML_FETCH_MAX_BYTES, RemoteGroupInfo, RemoteManifestSummary, RemoteRepoSummary,
    RemoteRepoUrl, STAGING_CLONE_PREFIX, UninstallReport, clone_repo, clone_repo_with_observer,
    clone_repo_with_request, install_remote, install_remote_with_observer,
    install_remote_with_options, install_remote_with_request, list_remote, parse_url,
    run_git_clone, run_git_install, run_git_ls, run_git_uninstall, uninstall_remote,
    uninstall_remote_with_observer,
};
pub use sync::{
    ATOMIC_REPLACE_RETRIES, SyncEngine, SyncReport, TMP_FILE_PREFIX, export_files, import_files,
    run_export, run_import, write_file_safe,
};
pub use tidy::{
    TidyOrphanPolicy, TidyReport, run_tidy, tidy, tidy_groups, tidy_groups_with_observer,
};
