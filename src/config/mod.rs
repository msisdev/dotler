pub mod cascade;
pub mod errors;
pub mod local;
pub mod lock;
pub mod path_security;
pub mod repo;
pub mod selection;
pub mod state;
pub mod template;

pub mod resource {
    pub use crate::core::resource::Resource;
}

pub use errors::{ConfigError, LockError, StateError};
pub use local::{
    LOCAL_CONFIG_DIR, LOCAL_CONFIG_FILE, LocalConfig, RESERVED_OS_PREFIX, find_ancestor_repo_dir,
    get_local_config, resolve_repo_path_from_dir, resolve_repo_path_with_cwd,
};
pub use repo::{
    GroupConfig, OsInfo, RepoConfig, SelectionMode, SelectionRule, VaultConfig, get_repo_config,
    group_matches_filter, group_repo_dir, group_repo_rel_path, is_delegated_to_subgroup,
    is_sub_group_name, render_home_template, split_group_root_and_subpath, unrender_home_template,
};
pub use resource::Resource;
pub use state::{
    ATOMIC_REPLACE_RETRIES, BACKUPS_DIR_PATH, DOTLER_LOCK_PATH, DOTLER_LOCK_POLL_INTERVAL_MS,
    DOTLER_LOCK_TIMEOUT_MS, DotlerLock, DotlerLockGuard, InstalledFileRecord,
    SQLITE_BUSY_TIMEOUT_MS, SQLITE_JOURNAL_MODE, SQLITE_SYNCHRONOUS, STATE_DB_PATH,
    STATE_DB_SCHEMA_VERSION, StateDb, SyncedFileRecord, TMP_FILE_PREFIX, get_lock, get_state_db,
    write_file_safe,
};
