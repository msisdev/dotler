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
- Docs: https://msisdev.github.io/dotler/
- Path Prefixes: Group paths must start with `~` / `~/` (home) or `.` / `./` (current dir). No `..`, `\`, `$VAR`, `%VAR%`, `.git`, or `~/.config/dotler`. Target paths cannot overlap `<repo>/dotler.toml` or `<repo>/<group>/`.
- Path Cascade (first match wins; unmatched groups are skipped):
  1. Custom device (`-d` / `default_devices` in `~/.config/dotler/config.toml`)
  2. Specific OS/distro: `os-arch`, `os-debian`, `os-ubuntu`, `os-fedora`, `os-nixos`, `os-alpine`, `os-freebsd`, `os-openbsd`
  3. OS family fallback: `os-nux`, `os-mac`, `os-win`, `os-bsd`
- Dotted Sub-Groups: `[vault.sleep]` stores under `vault/sleep/` and derives `<root_path>/sleep`. Define path keys ONLY on top-level `[vault]` (`files` is optional on root). Passing `vault` on CLI targets `vault` and all `vault.*` sub-groups.
- Selection Rules (Allowlist by Default, Last-Match-Wins, 2-column `<mode> <pattern>`):
  - Unmatched files are ignored by default. Do not prepend `- *` for single files, and never use `+ *` on `~`.
  - `+ <pattern>`: plaintext (`<group>/<rel_path>`)
  - `+t <pattern>`: UTF-8 `{{ $HOME }}` <-> OS home path template (`<group>/<rel_path>`)
  - `+e <pattern>`: content-encrypted (`<group>/<rel_path>.e.dotler`)
  - `+et <pattern>` / `+te <pattern>`: content-encrypted + template (`<group>/<rel_path>.e.dotler`)
  - `+ee <pattern>`: path+content full-encrypted (`<group>/<32-hex>.ee.dotler`; prefer wildcards so filenames stay out of `dotler.toml`)
  - `+eet <pattern>` / `+tee <pattern>`: full-encrypted + template (`<group>/<32-hex>.ee.dotler`)
  - `- <pattern>`: exclude (no modifiers allowed after `-`; later lines override earlier lines)

```text
# Pattern A: Select specific files only (no `+ *` or `- *` needed)
[shell]
os-nux = "~"
os-mac = "~"
files = """
+  .zshrc
+t .gitconfig
+e .netrc
"""

# Pattern B: Track an entire app directory, then override specific files
[gh]
os-nux = "~/.config/gh"
os-mac = "~/.config/gh"
files = """
+  *
+e hosts.yml
-  *.log
"""

# Pattern C: Encrypt project-local files in current working directory
[secrets]
os-nux = "."
os-mac = "."
os-win = "."
files = """
+e  .env
+ee .env.*
"""

# Pattern D: Partition subfolders via dotted sub-groups (paths on top-level only)
[vault]
os-nux = "./notes"
os-mac = "./notes"
os-win = "./notes"
files = "+ee *"

[vault.sleep]
files = "+ee *"
```

## 3. Standard Operational Guidelines & Command Cheatsheet
Follow the 5-step execution loop:
1. Initialize or edit `dotler.toml` (`dotler init [--label <name>] [-d <device>] [--repo-path <dir>]`) and target files.
2. Validate config and inspect 3-way status: `dotler check --json` and `dotler status [groups...] --json`
3. Reconcile formats, sub-group moves, and orphans: `dotler tidy [groups...] --json` (pass `--purge` only when explicitly asked to delete orphaned OS files)
4. Simulate without writes: `dotler import --dry-run --json` or `dotler export --dry-run --json` (returns aggregate `SyncReport` counts; use `dotler status --json` for per-file paths)
5. Apply changes: `dotler import [groups...] --json` or `dotler export [groups...] --json`

- Additional Top-Level Commands: `dotler ai` (this briefing), `dotler mcp` (built-in `stdio` JSON-RPC 2.0 MCP server, stateless idle), `dotler update [--check] [--version <tag>] [-f] [-y]` (release check / SHA-256 verified self-update or package-manager upgrade hint).
- Global & Sync Flags: `-j`/`--json`, `-d <device>`, `-r <repo>`, `--dry-run`, `-y`/`--yes` (non-TTY without `--json`), `-f`/`--force` (overwrite conflicts), `-a`/`--all`, `--skip-encrypted` (plaintext-only without unlocking vault; plaintext-only groups skip unlock automatically).
- Remote Git (`git` binary not required): `dotler git ls <url> [-b <branch>]`, `dotler git clone <url> [group[:alias]...]`, `dotler git install <url> <groups...> [--path <dir>]`, `dotler git uninstall [groups...]`. Prefixes: `gh:`/`github:`, `gl:`/`gitlab:`, `cb:`/`codeberg:`, `srht:`/`sourcehut:`, `bb:`/`bitbucket:`, HTTPS URLs; subdirectory manifests use `/<subpath>` on `gh:`/`cb:`/`srht:`/`bb:` or `.git/<subpath>` on `gl:`/custom HTTPS.
- Exit Codes: `0` ok, `1` sync conflict or format mismatch (run `tidy`), `2` config/args/IO error, `3` security blocked, `4` auth/lock error.
- MCP Equivalent Tools (`cwd` supported on repo/vault tools; `skip_encrypted` on `status`/`import`/`export`/`tidy`):
  - `dotler_briefing`: this briefing and environment snapshot
  - `dotler_check`: validate manifests, path safety, collisions, and warnings
  - `dotler_status`: 3-way sync status (`Synced`, `ModifiedLocally`, `ModifiedInRepo`, `Conflict`, `MissingLocally`, `MissingInRepo`, `EncryptionMismatch`, `Orphaned`)
  - `dotler_import` / `dotler_export` / `dotler_tidy`: atomic sync (`dry_run`, `force` on export, `purge: false` default on tidy)
  - `dotler_git_ls`: inspect remote Git repo manifests (`url`, `branch?`)
  - `dotler_vault_ls`: read-only vault and OS keyring status without secrets

## 4. Security Guardrails & Prohibitions (Zero Secret Leakage)
- Zero Secret Leakage: NEVER ask the user for passphrases or 12-word recovery mnemonics, and NEVER run mutating vault commands (`vault init`, `vault from`, `vault rotate`, `vault recover`) in an agent shell. Have the user run them directly in their own terminal.
- Safe Keyring Inspection: Run `dotler vault ls --json` or `dotler_vault_ls` to check `keyring_status` (`vault_slot`, `default_fallback`, `mismatch`, `locked`, `no_vault`, `disabled`, `missing_repo`).
  - If `use_keyring` is `false` (`disabled`): do NOT ask for `dotler vault init`; instruct the user to run encrypted commands in their terminal or with `DOTLER_PASSPHRASE` (or use `--skip-encrypted` / `skip_encrypted: true` for plaintext files).
  - If `use_keyring` is `true` and status is `locked` or `mismatch`: ask the user to run `dotler vault init` once in their terminal (or use `--skip-encrypted` for plaintext files).
- User-Only Vault Commands (instruct user to run in terminal):
  - `dotler vault init`: create a vault or register an existing vault passphrase in the OS keyring
  - `dotler vault from <file|git|url> <source>`: import/share a vault across repos (re-keys existing encrypted files in memory)
  - `dotler vault rotate password`: change passphrase across matching local repos without re-encrypting files
  - `dotler vault rotate recovery`: reissue a 12-word recovery mnemonic without re-encrypting files
  - `dotler vault rotate key`: generate a new master key and re-encrypt all encrypted files across sharing repos
  - `dotler vault recover`: unlock via 12-word mnemonic, set a new passphrase, and rotate recovery mnemonic
- Filesystem & Conflict Guards: No symlinks inside `<repo>` (exit `3`); OS symlinks inside the group boundary (`~` or `.`) are dereferenced on `import` and materialized as regular files on `export`. Never pass `--force` without explicit user approval.
"#;
