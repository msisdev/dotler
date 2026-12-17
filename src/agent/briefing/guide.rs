//! Static onboarding hints, default `dotler.toml` scaffold, and agent operational guide.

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
