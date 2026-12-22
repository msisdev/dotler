---
title: Keyring & Vault Sharing
description: OS keyring integration, passphrase resolution order, opting out with use_keyring = false, and sharing vaults across repositories with vault from.
---

## OS keyring integration

By default (`use_keyring = true` in `~/.config/dotler/config.toml`), `dotler` stores your master passphrase in your OS credential manager during vault and repository setup (`dotler init`, `dotler vault init`, `dotler vault from`, `dotler vault rotate`, `dotler vault recover`) so `import`, `export`, and `tidy` run without prompting every time:

- **macOS**: Keychain (`/usr/bin/security`)
- **Linux / Unix**: Native D-Bus Secret Service (`org.freedesktop.secrets`, such as GNOME Keyring or KDE Wallet — no `secret-tool` binary required)
- **Windows**: Windows Credential Manager (`Advapi32`)

Entries are isolated by `vault_id` (`service = "dotler"`, `account = "<vault_id>"`), so multiple repositories with different passphrases coexist without collision, with fallback to the `default` slot.

```sh
# Check vault_id and OS keyring status across registered repositories
dotler vault ls

# Register an existing repository's vault passphrase in your OS keyring
dotler vault init
```

### `dotler vault ls` keyring statuses

| Status | Meaning |
| :--- | :--- |
| `vault_slot` | Dedicated `<vault_id>` slot in the OS keyring unlocks `password_slot` |
| `default_fallback` | Global `default` keyring slot unlocks `password_slot` |
| `mismatch` | Keyring holds an outdated passphrase for `<vault_id>` |
| `locked` | No matching passphrase is stored in the OS keyring (run `dotler vault init`) |
| `disabled` | OS keyring usage is turned off (`use_keyring = false` in `config.toml`) |
| `no_vault` | Repository has no vault configured in `dotler.toml` |
| `missing_repo` | Registered repository path or `dotler.toml` does not exist on disk |

## Passphrase resolution order

When unlocking a vault during `import`, `export`, `tidy`, `git clone`, or `git install`, `dotler` checks sources in this order:

1. **OS keyring** (only when `use_keyring = true`): `<vault_id>` slot first, then `default`.
2. **Standard input / environment**: `--password-stdin` (on vault/init commands) or `DOTLER_PASSPHRASE`.
3. **Interactive TTY prompt**: `*`-masked terminal input. In non-interactive mode without Tier 1 or Tier 2, `dotler` exits with code `4`.

## Disabling the OS keyring

On shared hosts, headless servers, or machines where you do not want passphrases stored in an OS keyring, disable it in `~/.config/dotler/config.toml`:

```toml title="~/.config/dotler/config.toml"
use_keyring = false
```

When `use_keyring = false`:

- `dotler` never reads from or writes to the OS keyring across any command.
- Interactive commands prompt via hidden TTY input (`*`-masked).
- Non-interactive scripts and CI jobs supply the passphrase via `DOTLER_PASSPHRASE` or `--password-stdin`.

## Sharing a vault across repositories (`dotler vault from`)

To reuse the same vault (`vault_id`, `password_slot`, `recovery_slot`) across multiple repositories or machines, import its slots into the target repository:

### From a remote Git repository (`vault from git`)

Fetches `dotler.toml` directly without requiring a `git` binary:

```sh
dotler vault from git gh:username/dotfiles
dotler vault from git github:username/dotfiles
dotler vault from git https://github.com/username/dotfiles/work
```

### From an HTTP endpoint (`vault from url`)

Fetches vault metadata via `HTTP GET`, parsing as TOML first and falling back to JSON:

```sh
# Raw dotler.toml over HTTPS
dotler vault from url https://raw.githubusercontent.com/username/dotfiles/main/dotler.toml

# Or a minimal JSON endpoint
dotler vault from url https://vault.example.com/dotler-vault.json
```

Minimal TOML or JSON payloads only need `password_slot` and `recovery_slot` (`vault_id` is verified if present, or derived after verifying your passphrase):

```json title="dotler-vault.json"
{
  "password_slot": "<base64>",
  "recovery_slot": "<base64>",
  "vault_hint": "optional hint"
}
```

### From a local repository or file (`vault from file`)

Reads vault metadata from a registered repository label or a local TOML/JSON file or directory:

```sh
dotler vault from file main
dotler vault from file ~/other-dotfiles
dotler vault from file ./vault.json
```

### How `vault from` behaves

- Any `[<group>]` sections in the source file are ignored (`--password-stdin` and `--hint "..."` are supported on all three subcommands).
- If `use_keyring = true` and the imported `vault_id` is already in your OS keyring, `vault from` unlocks it without prompting; otherwise it prompts, verifies `password_slot`, and saves the entry to the keyring (when `use_keyring = true`) before writing `dotler.toml`.
- If the target repository already contains `.dotler.enc` or `.dotler.fenc` files encrypted under a different vault, `vault from` decrypts them with the previous key and re-encrypts them in memory under the imported vault before updating `dotler.toml`.
