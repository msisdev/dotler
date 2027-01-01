# Changelog

All notable changes to `dotler` are documented in this file.

## [1.0.0]

First stable release of `dotler`, locking Semantic Versioning (`1.x`) guarantees after real-world validation of `v0.11.0`.

### Compatibility & Stability Policy

Starting with `v1.0.0`, Semantic Versioning (`1.x`) guarantees backward compatibility for:

- CLI subcommands, flags, and process exit codes (`0`–`4`)
- Repository manifest (`dotler.toml`), local configuration (`~/.config/dotler/config.toml`), and SQLite ledger (`~/.config/dotler/state.db`) schemas
- Vault encryption formats (`.e.dotler` content-encrypted and `.ee.dotler` full-encrypted files, `vault_id`, `password_slot`, and `recovery_slot`)
- `--json` output envelopes and `dotler mcp` JSON-RPC 2.0 tool schemas

Internal Rust library modules exported from `src/lib.rs` are marked `#[doc(hidden)]` and are implementation details with no public API stability guarantees.

### Changes Since `v0.11.0`

- **Error taxonomy**: Wrapped `CryptoError::Vault` errors now emit canonical `--json` error codes (`INVALID_SECRET`, `VAULT_ID_MISMATCH`, `WEAK_PASSPHRASE`, `INVALID_MNEMONIC`) and actionable remediation hints consistently.
- **Installer & supply-chain hardening**: `install.sh` now fails closed when no SHA-256 verification tool (`sha256sum`, `shasum`, or `openssl`) is available; GitHub Actions workflows pin all external actions to immutable 40-character commit SHAs and serialize `crates.io` publication after GitHub Release completion.
- **Documentation site**: Updated Starlight documentation theme to Nord and promoted release banner to `v1.0.0`.

## [0.11.0]

Pre-1.0 release consolidating the `v1.0.0` CLI, configuration, vault, and MCP contracts for real-world validation prior to locking SemVer `1.x`.

### Planned `v1.0.0` Compatibility & Stability Policy

Starting with `v1.0.0`, Semantic Versioning (`1.x`) guarantees backward compatibility for:

- CLI subcommands, flags, and process exit codes (`0`–`4`)
- Repository manifest (`dotler.toml`), local configuration (`~/.config/dotler/config.toml`), and SQLite ledger (`~/.config/dotler/state.db`) schemas
- Vault encryption formats (`.e.dotler` content-encrypted and `.ee.dotler` full-encrypted files, `vault_id`, `password_slot`, and `recovery_slot`)
- `--json` output envelopes and `dotler mcp` JSON-RPC 2.0 tool schemas

Internal Rust library modules exported from `src/lib.rs` are marked `#[doc(hidden)]` and are implementation details with no public API stability guarantees.

### Breaking Changes from `v0.10.0`

1. **Global `-v` / `--verbose` flag removed**: Use `--json` for structured machine-readable output or `-a` / `--all` on previewable commands (`import`, `export`, `tidy`, `git clone`, `git install`, `git uninstall`) to display every planned file.
2. **`dotler vault rotate` split into explicit subcommands**: Replace legacy rotation invocations with one of:
   - `dotler vault rotate password` — rotate the vault passphrase slot
   - `dotler vault rotate recovery` — rotate the 12-word recovery mnemonic slot
   - `dotler vault rotate key` — generate a new master key and re-encrypt all repository files
3. **`dotler git clone -d` / `--device` removed and rejected**: `dotler git clone` copies remote groups into local management without applying a device override. Use `-d` / `--device` on sync commands (`import`, `export`, `status`, `check`, `tidy`) or `dotler git install`.
4. **`dotler git install -p` / `--path` changed to a single path override**: `-p <PATH>` / `--path <PATH>` now accepts a single target directory path rather than repeatable multi-path overrides.
5. **Consolidated `--json` `error_code` taxonomy**: Error payloads now emit canonical error codes (including `CONFIG_ERROR`, `CRYPTO_ERROR`, `CLI_ARGS_ERROR`, `LOCK_TIMEOUT`, `VAULT_LOCKED`, `VAULT_ID_MISMATCH`, `INVALID_SECRET`, `LOCAL_EDIT_CONFLICT`, `ENCRYPTION_MISMATCH`, `SECURITY_BLOCKED`, and `IO_ERROR`).
6. **`--dry-run` rejected on mutating `init` and `vault` commands**: Passing `--dry-run` to `dotler init` or mutating `dotler vault` subcommands (`init`, `from`, `rotate`, `recover`) now fails with exit code `2` instead of being silently ignored.
7. **2-column `files` rule prefix syntax in `dotler.toml`**: Replaced trailing attributes (`enc`, `enc=cont`, `enc=full`, `tpl`) and `!<pattern>` with explicit mode prefixes separated from the pattern by whitespace: `+`, `+t`, `+e`, `+et`/`+te`, `+ee`, `+eet`/`+tee`, and `-`. Legacy rule lines fail validation with migration hints.
8. **Unified `.e.dotler` / `.ee.dotler` encrypted file extensions**: Content-encrypted files now use `<rel_path>.e.dotler` and full-encrypted files use `<32-hex>.ee.dotler` (1:1 with `+e` / `+ee`). Legacy `.dotler.enc` / `.dotler.fenc` and `.enc` / `.fenc` files migrate automatically via `dotler tidy`.

### Key Improvements & Hardening

- **Cross-platform verification**: Full CI test matrix and live installer / OS keyring smoke tests across Linux, macOS, and Windows (including Windows ConPTY interactive testing).
- **OS keyring & vault hardening**: macOS Keychain UTF-8 ASCII Base64 secret encoding, 15s command timeouts, and strict ACL handling; Windows Credential Manager atomic in-place overwrite and UTF-8 roundtrip support; test/mock hooks gated behind the Cargo `test-hooks` feature so release binaries never honor mock environment overrides.
- **Sync & path security**: Windows NTFS junction and symlink boundary escape protection, native path normalization, strict glob syntax validation, encrypted template validation, orphan detection for full-encrypted files, and deferred `tidy` ledger sync until confirmation.
- **Self-updater & AI/MCP tooling**: Strict SemVer ordering and 30s HTTP timeout in `dotler update`, complete CLI coverage in `dotler ai` briefings, and strict `additionalProperties: false` schema enforcement in `dotler mcp`.
