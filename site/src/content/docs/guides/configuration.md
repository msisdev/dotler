---
title: Configuration
description: Structure of dotler.toml and ~/.config/dotler/config.toml, path resolution, and dotted sub-groups.
---

`dotler` splits configuration across two TOML files:

- **`<repo>/dotler.toml`**: Version-controlled repository manifest defining optional vault slots, dotfile groups, target paths, and file selection rules.
- **`~/.config/dotler/config.toml`**: Machine-local settings defining device profile names, registered repository paths, and OS keyring preferences.

## Repository manifest (`dotler.toml`)

```toml title="dotler.toml"
# Optional root vault keys (created by `dotler vault init` or `dotler vault from`)
vault_id = "0123456789abcdef"
password_slot = "BASE64_SLOT..."
recovery_slot = "BASE64_SLOT..."
vault_hint = "personal"

[nvim]
laptop = "~/.config/nvim-laptop"
os-arch = "~/.config/nvim"
os-nux = "~/.config/nvim"
os-mac = "~/.config/nvim"
os-win = "~/AppData/Local/nvim"
files = """
init.lua
lua/
!lua/local_debug.lua
"""
```

### Target path boundaries (`~` and `.`)

Every group path in `dotler.toml` must use forward slashes (`/`) and begin with one of two prefixes:

- **Home directory (`~` or `~/...`)**: Anchored to your OS home directory (for example, `~`, `~/.config/ghostty`, `~/AppData/Roaming/Code/User`).
- **Current working directory (`.` or `./...`)**: Anchored to the directory where `dotler` is invoked (for example, `.`, `./config`, `./notes`). Useful for tracking project-local `.env` files or secrets in place.

### Device and OS path resolution order

For each `[<group>]`, `dotler` resolves the target directory in three tiers:

1. **Custom device profile**: Checks `-d` / `--device <name>` if passed on the CLI; otherwise checks entries in `default_devices` (from `~/.config/dotler/config.toml`) in order. Any key other than `files`, `vault`, or `os-*` can be used as a device name (for example, `laptop`, `workstation`, `default`).
2. **Specific OS or Linux distribution (`os-<distro>`)**: Matches the detected OS or `/etc/os-release` `ID` on Linux/BSD.
3. **OS family fallback (`os-<family>`)**: Matches the broad OS family.

If a group has no key matching the current machine (for example, a macOS-only `[aerospace]` group on Linux), `dotler` skips it without error.

#### Recognized `os-*` keys

Unknown `os-*` keys are rejected by `dotler check` to catch typos early. The 12 valid `os-*` keys are:

| Tier | Key | Matches |
| :--- | :--- | :--- |
| **Tier 2 (OS / Distro)** | `os-arch` | Arch Linux (`ID=arch`) |
| | `os-debian` | Debian (`ID=debian`) |
| | `os-ubuntu` | Ubuntu (`ID=ubuntu`) |
| | `os-fedora` | Fedora (`ID=fedora`) |
| | `os-nixos` | NixOS (`ID=nixos`) |
| | `os-alpine` | Alpine Linux (`ID=alpine`) |
| | `os-freebsd` | FreeBSD |
| | `os-openbsd` | OpenBSD |
| **Tier 3 (OS Family)** | `os-nux` | Any Linux distribution |
| | `os-mac` | macOS (`Darwin`) |
| | `os-win` | Windows |
| | `os-bsd` | FreeBSD, OpenBSD, NetBSD |

### Dotted sub-groups (`[<group>.<sub...>]`)

You can split a directory tree into nested repository folders (`<repo>/<group>/<sub...>/`) using unquoted dotted TOML table headers:

```toml title="dotler.toml"
[vault]
os-nux = "./notes"
os-mac = "./notes"
os-win = "./notes"
files = "* enc=full"

[vault.work]
files = "* enc=full"

[vault.work.clients]
files = "* enc=full"
```

- **Root-only paths**: Define `os-*` and custom device paths only on the top-level `[vault]` table. Sub-groups derive `<root_path>/<sub...>` automatically (for example, `[vault.work.clients]` targets `./notes/work/clients` and stores files in `<repo>/vault/work/clients/`). Path keys inside sub-groups are rejected.
- **Anchor-only root groups**: You can omit `files` on the top-level `[vault]` table if you only want declared `[vault.*]` sub-groups synced.
- **Most-specific sub-group wins**: Each file belongs to the deepest matching `[vault.<sub...>]` group. Unmatched subfolders fall back to `[vault]` when `files` is set.
- **Subtree CLI targeting**: Passing a parent group name (such as `dotler import vault`, `dotler status vault`, or `dotler tidy vault`) targets `vault` and all `vault.*` descendants.

## Machine-local configuration (`~/.config/dotler/config.toml`)

```toml title="~/.config/dotler/config.toml"
# Priority-ordered device profile names for path matching
default_devices = ["laptop", "default"]

# Default repository label used when --repo is omitted
default_repo = "dotfiles"

# Store and retrieve vault passphrases via OS keyring
use_keyring = true

# Registered dotfile repositories (<label> = "~/path")
[repos]
dotfiles = "~/dotfiles"
work = "~/work-dotfiles"
```

- `default_devices`: Priority-ordered list of custom device keys for Tier 1 path resolution (overridden per command by `-d` / `--device`).
- `default_repo`: Label from `[repos]` used when `-r` / `--repo` is omitted and the current directory is not inside a dotler repository.
- `use_keyring`: Enables or disables OS keyring integration (`true` by default). Set `use_keyring = false` to keep passphrases out of the OS keyring. See [Keyring & Vault Sharing](/dotler/vault/keyring-and-sharing/#disabling-the-os-keyring).
- `[repos]`: Map of `<label> = "~/..."` paths. Labels allow ASCII letters, digits, `-`, and `_`; paths must live inside `~`.

### Active repository resolution order

When a command runs, `dotler` selects the target repository in this order:

1. Explicit `-r <label>` / `--repo <label>` flag.
2. Nearest `dotler.toml` in the current working directory or any parent directory.
3. `default_repo` in `~/.config/dotler/config.toml`.
4. The only entry in `[repos]` if exactly one repository is registered.
