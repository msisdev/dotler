//! Dynamic agent briefing and onboarding hint definitions.
//!
//! Renders structured operational manuals for AI coding agents (`dotler ai`) and provides
//! standardized onboarding hints embedded in `dotler.toml` and `dotler init` output.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::config::local::LocalConfig;
use crate::config::repo::OsInfo;

/// Snapshot of the local system configuration and OS environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentSnapshot {
    pub os_family: String,
    pub os_distro: Option<String>,
    pub default_devices: Vec<String>,
    pub registered_repos: BTreeMap<String, String>,
    pub use_keyring: bool,
    pub keyring_ready: bool,
}

impl EnvironmentSnapshot {
    pub fn capture(local_config: &LocalConfig, os_info: &OsInfo, keyring_ready: bool) -> Self {
        Self {
            os_family: os_info.family.clone(),
            os_distro: if os_info.distro.is_empty() || os_info.distro == "unknown" {
                None
            } else {
                Some(os_info.distro.clone())
            },
            default_devices: local_config.default_devices.clone(),
            registered_repos: local_config.repos.clone(),
            use_keyring: local_config.use_keyring,
            keyring_ready,
        }
    }
}

/// Official online documentation URL for Dotler.
pub const OFFICIAL_MANUAL_URL: &str = "https://msisdev.github.io/dotler/";

/// Top-of-file comment banner placed in `dotler.toml` to direct AI coding agents to `dotler ai`.
pub const DOTLER_TOML_AI_HINT: &str = r#"#       _       _   _
#    __| | ___ | |_| | ___ _ __
#   / _` |/ _ \| __| |/ _ \ '__|   https://msisdev.github.io/dotler/
#  | (_| | (_) | |_| |  __/ |      AI Hint: Run 'dotler ai'
#   \__,_|\___/ \__|_|\___|_|
# ──────────────────────────────────────────────────────────────────
"#;

/// Default `dotler.toml` scaffold embedded at compile time from the repository root template.
pub const DEFAULT_DOTLER_TOML: &str =
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/dotler.example.toml"));

/// Onboarding hint returned by `dotler init` (both inline terminal output and `--json` `hint` field).
pub const INIT_AI_HINT: &str = "Run 'dotler ai' for AI context.";

/// Shared static operational guide embedded in `dotler ai` (`render_briefing`).
pub const SHARED_OPERATIONAL_GUIDE: &str = r#"## 2. Group Layout & Selection Rules (dotler.toml)
- Official Documentation: https://msisdev.github.io/dotler/
- Group Path & Hierarchy Rule: All dotfile target paths MUST start with `~` / `~/` (home directory, e.g. `~`, `~/.config/nvim`) or `.` / `./` (current working directory, e.g. `.`, `./config`). Directory traversal (`..`), backslashes, and shell variables (`$HOME`, `%VAR%`) are strictly prohibited. When `dotler.toml` lives inside a project directory using `.`, do NOT set a target path inside `<repo>/<group>/` (rename the group if needed). Dotted sub-groups (`[vault.sleep]`, `[vault.problems.work]`) map to nested repository directories (`vault/sleep/`, `vault/problems/work/`) and derive their OS paths from the top-level `[vault]` group (`<root_path>/sleep`); NEVER define `os-*` or device path keys inside sub-groups—define paths ONLY on the top-level group (`[vault]` takes all non-delegated files when `files` is set, or serves purely as a path anchor when `files` is omitted; passing `vault` on the CLI selects the entire `vault.*` subtree).
- Selection Rules (Allowlist by Default, Last-Match-Wins):
  - Unmatched files are ignored by default. Do NOT prepend `!*` when picking specific files, and NEVER use `*` on `~`.
  - `<pattern>`: Include matching file or directory as plaintext.
  - `<pattern> enc` (or `<pattern> enc=cont`): Include matching file or directory with content-only XChaCha20-Poly1305 encryption (`<rel_path>.dotler.enc`).
  - `<pattern> enc=full`: Include matching file or directory with full path + content encryption (`<group>/<32-hex>.dotler.fenc`), hiding subdirectory and file names in the repository (prefer wildcard or directory patterns so literal filenames are not exposed in `dotler.toml`).
  - `<pattern> tpl`: Include matching UTF-8 text file or directory with bidirectional `{{ $HOME }}` <-> OS home directory substitution (`import` replaces home path with `{{ $HOME }}`; `export` and `git install` render `{{ $HOME }}` to the target home path).
  - `<pattern> enc tpl` / `<pattern> enc=cont tpl` / `<pattern> enc=full tpl` (order-independent): Combine `{{ $HOME }}` template substitution with content-only (`.dotler.enc`) or full path+content (`.dotler.fenc`) encryption.
  - `!<pattern>`: Exclude matching file or directory (used to carve out exceptions after a broader rule like `*` or a directory name).
  - Sequential line-by-line evaluation: rules appearing later override earlier declarations.
- Manifest Examples:

```text
# Pattern A: Select specific files only (no `*` or `!*` needed)
[shell]
os-nux = "~"
os-mac = "~"
files = """
.zshrc
.gitconfig tpl
.netrc enc
"""

# Pattern B: Track an entire app directory, then override specific files
[gh]
os-nux = "~/.config/gh"
os-mac = "~/.config/gh"
files = """
*
hosts.yml enc
!*.log
"""

# Pattern C: Encrypt project-local files in current working directory
[secrets]
os-nux = "."
os-mac = "."
os-win = "."
files = """
.env enc
.env.* enc=full
"""

# Pattern D: Partition subfolders via dotted sub-groups (paths defined on top-level only)
[vault]
os-nux = "./notes"
os-mac = "./notes"
os-win = "./notes"
files = "* enc=full"

[vault.sleep]
files = "* enc=full"
```

## 3. Standard Operational Guidelines & Command Cheatsheet
Always follow the deterministic 5-step agent execution loop:
1. Inspect or edit `dotler.toml` and dotfiles.
2. Statically validate configuration: `dotler check --json`
3. Reconcile formats, relocate files across parent/sub-groups, prune locally deleted repo copies, and clean orphans: `dotler tidy --json` (use `dotler tidy --purge --json` to permanently delete orphaned OS files)
4. Pre-simulate operations without disk modification:
   - For collection & deletion pruning: `dotler import --dry-run --json`
   - For deployment: `dotler export --dry-run --json`
5. Perform atomic synchronized operations:
   - `dotler import --json`
   - `dotler export --json`

MCP Equivalent Tools:
- `dotler_briefing`: Fetch this briefing and environment status (accepts optional `cwd` for ancestor `dotler.toml` discovery).
- `dotler_check`: Perform static manifest, path safety, and warning checks (accepts optional `cwd`).
- `dotler_status`: Reconcile 3-way synchronization state (accepts optional `cwd` and `skip_encrypted`).
- `dotler_import`: Ingest OS files into repository and prune tracked files deleted locally with atomic staging (accepts optional `cwd` and `skip_encrypted`).
- `dotler_export`: Deploy repository files with conflict protection (accepts optional `cwd` and `skip_encrypted`).
- `dotler_tidy`: Reconcile file formats, prune locally deleted tracked files from repository, and clean untracked orphans (`purge: false` by default; accepts optional `cwd` and `skip_encrypted`).
- `dotler_git_ls`: Inspect remote Git repositories before cloning.
- `dotler_vault_ls`: Read-only inspection of registered and working-directory repository vaults and OS keyring status (`vault_id`, `vault_hint`, `keyring_status`) without exposing secrets (accepts optional `cwd`).
- Plaintext-Only & Mixed-Vault Sync: Filtering to plaintext-only groups automatically skips vault unlocking. To operate on plaintext files across mixed or locked repositories without unlocking the vault, pass `--skip-encrypted` (CLI `status`/`import`/`export`/`tidy`) or `skip_encrypted: true` (MCP).

## 4. Security Guardrails & Prohibitions (Zero Secret Leakage)
- ZERO SECRET LEAKAGE: NEVER ask the user in chat for master passphrases or 12-word recovery mnemonics, and NEVER run commands that display or read 12-word recovery mnemonics (`dotler vault init`, `dotler vault rotate recovery`, `dotler vault rotate key`, `dotler vault recover`) or interactive passphrases (`dotler vault from`, `dotler vault rotate password`) inside an agent shell where secrets could enter LLM context. Instruct the user to run those directly in their local terminal (passphrases and mnemonics are read via hidden TTY prompts, and recovery mnemonics are displayed only to the user).
- Keyring & Multi-Vault Inspection: You CAN safely run `dotler vault ls --json` (or MCP `dotler_vault_ls`) non-interactively without exposing secrets to inspect `vault_id`, `vault_hint`, `keyring_status` (`vault_slot`, `default_fallback`, `mismatch`, `locked`, `no_vault`, `disabled`, `missing_repo`), and `default_slot_set` across registered repositories. If `use_keyring` is `false` (`keyring_status` is `disabled`), OS keyring storage is intentionally disabled—do NOT ask the user to register keys with `dotler vault init`; instruct them to supply `DOTLER_PASSPHRASE` or run interactively in their terminal (or pass `--skip-encrypted` / `skip_encrypted: true` for plaintext-only sync). Otherwise, if `keyring_ready` is `false` (or `keyring_status` is `locked` / `mismatch`), instruct the user to run `dotler vault init` (or `dotler init`) once in their local terminal.
- Vault Lifecycle Commands: Instruct the user to run `dotler vault init` to initialize a brand-new vault (or register an existing vault's passphrase in the OS keyring), `dotler vault from <file <repo|path> | git <url> | url <url>>` to share/import an existing vault across repositories or devices (automatically re-keying existing `.dotler.enc` / `.dotler.fenc` files in memory when aligning an already-encrypted repository), `dotler vault rotate password` to rotate the passphrase across all matching locally registered repositories and update the OS keyring without re-encrypting files, `dotler vault rotate recovery` to reissue a fresh 12-word recovery mnemonic across repositories sharing the active `vault_id` without re-encrypting files, and `dotler vault rotate key` to replace the master vault key and re-encrypt all encrypted files across sharing repositories in one shot.
- Symbolic links are strictly prohibited inside the repository (exit code 3). On the OS side, symlinks pointing to regular files inside the group boundary (`~` or `.`) are dereferenced on `import` and materialized into standalone regular files on `export`.
- Directory traversal (`..`), symlinks escaping the group boundary (`~` or `.`), overlapping `<repo>/<group>/` storage paths, and environment variable expansions are blocked by path safety invariants (exit code 3).
- Never overwrite locally modified files without explicit `--force` user authorization.
"#;

/// Generates the one-shot markdown briefing for AI agents (`dotler ai`).
pub fn render_briefing(
    local_config: &LocalConfig,
    os_info: &OsInfo,
    keyring_ready: bool,
) -> String {
    let snapshot = EnvironmentSnapshot::capture(local_config, os_info, keyring_ready);
    let mut out = String::new();

    out.push_str("# Dotler Agent Briefing\n\n");

    // Section 1: System Overview & Active Device Profile
    out.push_str("## 1. System Overview & Active Device Profile\n");
    out.push_str(&format!("- OS Family: `{}`\n", snapshot.os_family));
    if let Some(ref distro) = snapshot.os_distro {
        out.push_str(&format!("- OS Distro: `{}`\n", distro));
        out.push_str(&format!(
            "- Matching OS Keys: `os-{}`, `os-{}`\n",
            distro, snapshot.os_family
        ));
    } else {
        out.push_str(&format!(
            "- Matching OS Keys: `os-{}`\n",
            snapshot.os_family
        ));
    }
    out.push_str(&format!(
        "- Default Devices Priority: {:?}\n",
        snapshot.default_devices
    ));
    out.push_str("- Registered Repositories:\n");
    if snapshot.registered_repos.is_empty() {
        out.push_str("  - (None configured in ~/.config/dotler/config.toml)\n");
    } else {
        for (label, path) in &snapshot.registered_repos {
            out.push_str(&format!("  - `{}`: `{}`\n", label, path));
        }
    }
    out.push_str(&format!(
        "- OS Keyring Master Password Status: `keyring_ready: {}` (`use_keyring: {}`)\n\n",
        snapshot.keyring_ready, snapshot.use_keyring
    ));

    out.push_str(SHARED_OPERATIONAL_GUIDE);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_onboarding_ai_hints() {
        assert!(DOTLER_TOML_AI_HINT.starts_with("# "));
        assert!(DOTLER_TOML_AI_HINT.contains("dotler ai"));
        assert!(DEFAULT_DOTLER_TOML.starts_with(DOTLER_TOML_AI_HINT));
        for key in crate::config::repo::RECOGNIZED_OS_KEYS {
            assert!(
                DEFAULT_DOTLER_TOML.contains(key),
                "DEFAULT_DOTLER_TOML should document reserved OS key `{key}`"
            );
        }
        assert!(INIT_AI_HINT.contains("dotler ai"));
        assert!(DEFAULT_DOTLER_TOML.contains("[vault.sleep]"));
    }

    #[test]
    fn test_render_briefing_sections() {
        let cfg = LocalConfig::default();
        let os_info = OsInfo::new("ubuntu", "nux");
        let briefing = render_briefing(&cfg, &os_info, true);

        assert!(briefing.contains("## 1. System Overview & Active Device Profile"));
        assert!(briefing.contains("## 2. Group Layout & Selection Rules"));
        assert!(briefing.contains("Unmatched files are ignored by default"));
        assert!(briefing.contains("# Pattern A: Select specific files only"));
        assert!(briefing.contains("# Pattern B: Track an entire app directory"));
        assert!(briefing.contains("# Pattern D: Partition subfolders via dotted sub-groups"));
        assert!(briefing.contains("## 3. Standard Operational Guidelines & Command Cheatsheet"));
        assert!(briefing.contains("## 4. Security Guardrails & Prohibitions"));
        assert!(briefing.contains("keyring_ready: true"));
        assert!(briefing.contains("use_keyring: true"));

        let disabled_cfg = LocalConfig {
            use_keyring: false,
            ..Default::default()
        };
        let disabled_briefing = render_briefing(&disabled_cfg, &os_info, false);
        assert!(disabled_briefing.contains("keyring_ready: false"));
        assert!(disabled_briefing.contains("use_keyring: false"));
    }

    #[test]
    fn test_render_briefing_zero_secret_leakage() {
        let _guard = crate::crypto::keyring::MOCK_KEYRING_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cfg = LocalConfig::default();
        let os_info = OsInfo::new("debian", "nux");
        let secret = "my_super_secret_password_never_leak_me";

        crate::crypto::keyring::OsKeyring::enable_mock();
        crate::crypto::keyring::OsKeyring::set(&crate::crypto::SecretString::new(
            secret.to_string(),
        ))
        .unwrap();

        let briefing = render_briefing(&cfg, &os_info, true);

        assert!(!briefing.contains(secret));
        assert!(briefing.contains("keyring_ready: true"));

        crate::crypto::keyring::OsKeyring::disable_mock();
    }

    #[test]
    fn test_environment_snapshot_capture() {
        let mut cfg = LocalConfig {
            default_devices: vec!["workstation".to_string()],
            ..Default::default()
        };
        cfg.repos
            .insert("dotfiles".to_string(), "/home/user/dotfiles".to_string());

        let os_info = OsInfo::new("darwin", "mac");
        let snap = EnvironmentSnapshot::capture(&cfg, &os_info, false);

        assert_eq!(snap.os_family, "mac");
        assert_eq!(snap.default_devices, vec!["workstation"]);
        assert_eq!(snap.registered_repos.len(), 1);
        assert!(!snap.keyring_ready);
    }
}
