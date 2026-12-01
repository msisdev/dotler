# Vault & Encryption

Dotler provides built-in end-to-end envelope encryption (`XChaCha20-Poly1305` + `Argon2id`) so you can safely commit sensitive configuration files alongside public dotfiles in the same Git repository.

## 1. Initialize a New Vault

Inside your dotler repository, run:

```sh
dotler vault init

# Optional: store a plaintext passphrase reminder in dotler.toml
dotler vault init --hint "personal master key"
```

- Prompts for a master passphrase (or offers to reuse an existing passphrase from `DOTLER_PASSPHRASE` or your OS keyring; pass `--password-stdin` in scripts).
- Generates a random 256-bit master `VaultKey` and a **12-word BIP-39 recovery mnemonic**.
- Writes `vault_id`, `password_slot`, `recovery_slot`, and optional `vault_hint` to the top of `dotler.toml`.

> **Important**: Store your 12-word recovery mnemonic in a safe place. If you forget your passphrase, `dotler vault recover` is the only way to unlock the vault.

## 2. Share or Align a Vault Across Repositories & Devices (`vault from`)

If you maintain multiple dotler repositories (for example, a public repository and a private work repository, or repositories on separate machines) and want them to share the exact same vault (`vault_id`, `password_slot`, and `recovery_slot`), import the existing vault configuration into the target repository:

### From a Remote Git Repository (`vault from git`)

Fetches `dotler.toml` from a remote Git repository without requiring `git` to be installed on your system:

```sh
# Using shorthand or full provider prefix
dotler vault from git gh:username/dotfiles
dotler vault from git github:username/dotfiles

# Or a full HTTPS URL (with optional subdirectory path)
dotler vault from git https://github.com/username/dotfiles/work
```

### From an HTTP / Self-Hosted Endpoint (`vault from url`)

Fetches vault metadata via `HTTP GET`. Parses as **TOML first** (such as a raw `dotler.toml` URL) and **automatically falls back to JSON**:

```sh
# Raw dotler.toml over HTTPS
dotler vault from url https://raw.githubusercontent.com/username/dotfiles/main/dotler.toml

# Or a minimal self-hosted JSON endpoint
dotler vault from url https://vault.example.com/dotler-vault.json
```

Minimal TOML or JSON payloads only need `password_slot` and `recovery_slot` (`vault_id` is verified if present, or derived automatically from the unwrapped key once your passphrase is verified):

```json
{
  "password_slot": "<base64>",
  "recovery_slot": "<base64>",
  "vault_hint": "optional hint"
}
```

### From a Local Repository Label or File Path (`vault from file`)

Reads vault metadata from another repository registered in `~/.config/dotler/config.toml` or from a local TOML/JSON file or directory path:

```sh
# Registered repository label
dotler vault from file main

# Local directory or file path (TOML or JSON)
dotler vault from file ~/other-dotfiles
dotler vault from file ./vault.json
```

In all three subcommands (`file`, `git`, `url`), any `[<group>]` sections in the source file are ignored (and `--password-stdin` / `--hint "..."` are supported). If `use_keyring = true` and the imported `vault_id` is already registered in your OS keyring, `dotler vault from` unlocks `password_slot` without prompting; otherwise it prompts for the passphrase, verifies `password_slot`, and stores the `vault_id` entry in your OS keyring (when `use_keyring = true`) before writing to `dotler.toml`. If the target repository already has `.dotler.enc` or `.dotler.fenc` files encrypted under a different vault, `dotler vault from` automatically decrypts them with the previous vault key and re-encrypts them in memory under the newly imported vault before atomically updating `dotler.toml`.

## 3. Encrypting & Decrypting Files (`enc` / `enc=cont` & `enc=full`)

Add `enc` (`enc=cont` for content-only encryption) or `enc=full` (to encrypt both file/subdirectory names and file contents) to selection rules in `dotler.toml` (combinable with `tpl` for `{{ $HOME }}` substitution):

```toml
[ssh]
os-nux = "~/.ssh"
os-mac = "~/.ssh"
files = """
* enc=full
id_ed25519 enc=cont
config tpl
*.pub
!known_hosts*
"""
```

- `enc` / `enc=cont` (Content Encryption): Stores `<group>/<rel_path>.dotler.enc` in the repository while keeping relative paths readable.
- `enc=full` (Full Path + Content Encryption): Stores `<group>/<32-hex>.dotler.fenc` flattened at the group root with a keyed `BLAKE3` filename token bound via `XChaCha20-Poly1305` AAD and the original relative path encrypted inside the payload. Prefer wildcard or directory rules such as `* enc=full` or `*.pem enc=full` so literal filenames do not appear in `dotler.toml` (`dotler check` warns if a literal filename is written directly with `enc=full`).
- `dotler import` & `dotler export`: Automatically encrypt and decrypt `.dotler.enc` and `.dotler.fenc` files (restoring original nested subdirectories on `export`).
- `dotler tidy`: Converts existing repository files in place across plaintext, `.dotler.enc`, and `.dotler.fenc` whenever selection rules change (and automatically migrates legacy `.enc` / `.fenc` archives whose header matches `vault_id`), pruning empty subdirectories automatically.

### Project-Local File Encryption (`.` / `./...`)

You can anchor a group path to the current working directory using `.` or `./...` (for example, to encrypt `.env` files inside a project repository while leaving the rest of the project untouched):

```toml
[secrets]
os-nux = "."
os-mac = "."
os-win = "."
files = """
.env enc
config/*.secret enc=full
"""
```

- Paths and symlinks for `.` / `./...` groups are strictly confined within the current working directory (any escape outside `pwd`, into `.git`, or into `<repo>/<group>/` storage is blocked).
- `dotler tidy` only evaluates orphan history within the current working directory so files synced in other projects remain untouched.

### Organizing Encrypted Subfolders (`[vault.<domain>]`)

When tracking a large workspace with `enc=full`, you can split specific domains into dedicated encrypted subdirectories (`vault/problems/`, `vault/sleep/`) using dotted sub-group headers while keeping a top-level `[vault]` fallback for everything else:

```toml
[vault]
os-nux = "./notes"
os-mac = "./notes"
os-win = "./notes"
files = "* enc=full"

[vault.problems]
files = "* enc=full"

[vault.sleep]
files = "* enc=full"
```

- **Root-only paths**: Define `os-*` and device paths **only** on the top-level `[vault]` group. Each `[vault.<sub...>]` sub-group automatically targets `<root_path>/<sub...>` and stores its archives under `<repo>/vault/<sub...>/` (omit `files` on `[vault]` if you only want declared sub-groups synced).
- **Most-specific sub-group wins**: Files under `./notes/sleep` are delegated to `[vault.sleep]` (`vault/sleep/<32-hex>.dotler.fenc`), while root files and unlisted folders fall back to `[vault]` (`vault/<32-hex>.dotler.fenc`).
- **Subtree commands & in-place relocation**: Running `dotler import vault` or `dotler status vault` targets `[vault]` and all `vault.*` sub-groups together, and running `dotler tidy` after adding or removing a sub-group relocates existing archives across `vault/` and `vault/<sub...>/` without losing data.

## 4. Key Store, Password Files & Passphrase Resolution

By default (`key_store = "keyring"` in `~/.config/dotler/config.toml`), Dotler provisions your master passphrase in your operating system's native credential manager at vault and repository lifecycle boundaries (`dotler init`, `dotler vault init`, `dotler vault from`, `dotler vault rotate <password|recovery|key>`, `dotler vault recover`) so `import`, `export`, and `tidy` run with zero passphrase prompts:

- **macOS**: Keychain (`/usr/bin/security`)
- **Linux / Unix**: Native D-Bus Secret Service (`org.freedesktop.secrets`, e.g., GNOME Keyring / KDE Wallet—zero `secret-tool` binary dependency)
- **Windows**: Windows Credential Manager (`Advapi32`)

Keys are isolated per `vault_id` (`service = "dotler"`, `account = "<vault_id>"`) so multiple independent repositories with distinct passphrases coexist cleanly, with automatic fallback to the `default` slot:

```sh
# Inspect active key_store, vault_id, and unlock readiness across registered repositories
dotler vault ls

# Register an already-initialized repository's vault passphrase in your configured key_store
dotler vault init
```

`dotler vault ls` reports one of the following `keyring_status` values per repository:

| Status | Meaning |
| :--- | :--- |
| `vault_slot` | Dedicated `<vault_id>` slot in the active `key_store` (`keyring` or `file`) unlocks `password_slot` |
| `default_fallback` | Global `default` slot in the active `key_store` unlocks `password_slot` |
| `password_file` | External read-only password file (`--password-file`, `DOTLER_PASSPHRASE_FILE`, or `config.toml password_file`) unlocks `password_slot` |
| `mismatch` | Stored passphrase for `<vault_id>` fails verification against `password_slot` |
| `locked` | No matching passphrase is stored in the active `key_store` (run `dotler vault init`) |
| `disabled` | Persistent key storage is disabled via `key_store = "none"` (or legacy `use_keyring = false`) |
| `no_vault` | Repository has no vault configured in `dotler.toml` |
| `missing_repo` | Registered repository path or `dotler.toml` does not exist on disk |

### Passphrase Supply Priority Order

Whenever Dotler needs to unlock a vault during `import`, `export`, `tidy`, or `status`, it resolves the passphrase in strict priority order:

0. **Explicit CLI `--password-file <path>`**: Single-use read-only override from an external secret file (never auto-cached into `key_store`).
1. **Persistent Local Key Store** (`key_store = "keyring"` or opt-in `key_store = "file"`): `<vault_id>` slot first, then `default` fallback slot.
2. **External / Automation Channels**: `--password-stdin` (on vault/init commands), `DOTLER_PASSPHRASE_FILE`, `password_file` in `config.toml`, or `DOTLER_PASSPHRASE`.
3. **Interactive Terminal Prompt**: `*`-masked hidden TTY prompt (in non-interactive mode without an automated credential source, Dotler exits with code `4`).

### Local Key File Store for Headless Linux / WSL (`key_store = "file"`)

On headless Linux servers, WSL, containers, or minimal window managers where no OS keyring daemon is running, you can explicitly opt in to a local `0600` key file in `~/.config/dotler/config.toml`:

```toml
key_store = "file"
```

- Dotler stores `vault_id` slots and the `default` fallback slot atomically in `~/.config/dotler/keys.toml` with owner-only `0600` permissions (symlinks and group/other permissions are strictly rejected with exit code `3`).
- All vault commands (`vault init`, `vault ls`, `vault from`, `vault rotate password/recovery/key`, `vault recover`) work identically to the OS keyring backend.
- Dotler **never** silently falls back from `key_store = "keyring"` to a plaintext file on disk—file storage is strictly opt-in.

> **Security Note**: Unlike an OS keyring protected by a login unlock or biometric prompt, a local `0600` key file can be read by any process running under the same OS user account. Prefer `key_store = "keyring"` on desktop systems.

### External Read-Only Password Files (`--password-file`, `DOTLER_PASSPHRASE_FILE`, `password_file`)

For Docker secrets, `systemd LoadCredential`, NixOS (`agenix` / `sops-nix`), or CI pipelines, you can supply a single-line passphrase file without exposing secrets in environment variables:

```sh
# Per-command override (highest priority)
dotler --password-file /run/secrets/dotler-pass export -y

# Or via environment variable
export DOTLER_PASSPHRASE_FILE=~/.secrets/dotler.pass
dotler import -y
```

You can also configure a persistent read-only external path in `~/.config/dotler/config.toml`:

```toml
password_file = "~/.secrets/dotler.pass"
```

Every external password file is strictly validated before reading:
- **Owner-only permissions (`0600` / `0400`)**: On Unix, any group or other permission bit (`mode & 0o077 != 0`) is rejected with exit code `3` (`chmod 600 <path>`).
- **Outside dotfile repositories**: Placing a password file inside any registered or active dotfile repository is hard-blocked with exit code `3` to prevent accidental Git commits.
- **Single-line UTF-8**: Trailing `\r\n`/`\n` is trimmed; empty or multi-line files are rejected.

### Disabling Persistent Key Storage (`key_store = "none"`)

On shared hosts or high-security workstations where you never want passphrases cached persistently, set `key_store = "none"` (legacy `use_keyring = false` remains fully supported):

```toml
key_store = "none"
```

When `key_store = "none"`:

- Dotler **never reads from or writes to** the OS keyring or `~/.config/dotler/keys.toml` across any command.
- Interactive commands prompt for your passphrase via hidden TTY input (`*`-masked).
- Non-interactive scripts and CI jobs supply the passphrase via `--password-file`, `--password-stdin`, `DOTLER_PASSPHRASE_FILE`, `config.toml` `password_file`, or `DOTLER_PASSPHRASE`.

## 5. Vault Rotation & Mnemonic Recovery

### Rotate Passphrase (`vault rotate password`)

Re-wraps `password_slot` using your new passphrase without re-encrypting any `.dotler.enc` / `.dotler.fenc` files in the repository. By default, updates all locally registered repositories sharing the current passphrase (pass `-r <repo>` to scope to a single repository) and refreshes the OS keyring when `use_keyring = true`:

```sh
dotler vault rotate password
dotler vault rotate password --hint "new hint"
```

### Reissue Recovery Mnemonic (`vault rotate recovery`)

If you lost your 12-word recovery mnemonic (or suspect it was exposed) while you still know your passphrase, reissue `recovery_slot` with a brand-new 12-word mnemonic without changing your passphrase or re-encrypting any files. By default, all locally registered repositories sharing the active `vault_id` are synchronized together (use `-r <repo>` to target a single repository):

```sh
dotler vault rotate recovery
```

### Rotate Master Vault Key (`vault rotate key`)

If you suspect the master vault key itself may have been compromised, generate a brand-new 256-bit master key (`vault_id`), passphrase slot, and 12-word recovery mnemonic, and automatically re-encrypt all `.dotler.enc` and `.dotler.fenc` files in memory across all locally registered repositories sharing the old `vault_id` before committing atomically to disk:

```sh
dotler vault rotate key
```

### Recover Vault (`vault recover`)

If you lose your passphrase, unlock the vault with your 12-word recovery mnemonic and set a new passphrase. Recovery automatically rotates `recovery_slot` and issues a brand-new 12-word recovery mnemonic (single-use mnemonic rotation):

```sh
# Interactive masked prompts for 12-word mnemonic and new passphrase
dotler vault recover

# Or pass mnemonic / new passphrase non-interactively
printf '%s\n' "$NEW_PASS" | dotler vault recover --mnemonic "word1 word2 ... word12" --password-stdin
```
