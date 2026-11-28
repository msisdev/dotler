# Configuration & Selection Rules

Dotler uses two TOML files with strictly separated responsibilities:

- **`<repo>/dotler.toml`**: Shared, version-controlled repository manifest defining optional vault slots, dotfile groups, target paths, and file selection rules.
- **`~/.config/dotler/config.toml`**: Machine-local configuration defining active device profile names, registered repository paths, and OS keyring preferences.

---

## 1. Repository Manifest (`dotler.toml`)

```toml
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

### Target Path Boundaries (`~` and `.`)

Every group path in `dotler.toml` must use forward slashes (`/`) and start with one of two explicit prefixes:

- **Home directory (`~` or `~/...`)**: Anchored to your OS home directory (e.g., `~`, `~/.config/ghostty`, `~/AppData/Roaming/Code/User`).
- **Current working directory (`.` or `./...`)**: Anchored to the directory from which you invoke `dotler` (e.g., `.`, `./config`, `./notes`), ideal for encrypting `.env` or project-local secrets in place.

### 3-Tier Device & OS Target Path Cascade

When resolving the target directory for a `[<group>]` on the current machine, Dotler evaluates path keys in strict priority order:

1. **Custom Device Profile**: Checks `-d` / `--device <name>` if passed on the CLI; otherwise checks each entry in `default_devices` (from `~/.config/dotler/config.toml`) in order. Any identifier that is not `files`, `vault`, or prefixed with `os-` can be used as a custom device key (e.g., `laptop`, `workstation`, `default`).
2. **Specific OS / Distribution (`os-<distro>`)**: Matches the detected OS or `/etc/os-release` `ID` on Linux/BSD.
3. **OS Family Fallback (`os-<family>`)**: Matches the broad operating system family.

If a group defines **no** key matching the current machine (for example, a macOS-only `[aerospace]` group with only `os-mac` when running on Linux), Dotler **automatically skips** that group without error.

#### Recognized `os-*` Keys

Unknown `os-*` keys are rejected by `dotler check` to catch typos early. Only the following 12 reserved `os-*` keys are valid:

| Tier | Key | Matches |
| :--- | :--- | :--- |
| **Tier 2 (Specific OS / Distro)** | `os-arch` | Arch Linux (`ID=arch`) |
| | `os-debian` | Debian (`ID=debian`) |
| | `os-ubuntu` | Ubuntu (`ID=ubuntu`) |
| | `os-fedora` | Fedora (`ID=fedora`) |
| | `os-nixos` | NixOS (`ID=nixos`) |
| | `os-alpine` | Alpine Linux (`ID=alpine`) |
| | `os-freebsd` | FreeBSD |
| | `os-openbsd` | OpenBSD |
| **Tier 3 (OS Family Fallback)** | `os-nux` | Any Linux distribution |
| | `os-mac` | macOS (`Darwin`) |
| | `os-win` | Windows |
| | `os-bsd` | FreeBSD, OpenBSD, NetBSD |

### Dotted Sub-Groups (`[<group>.<sub...>]`)

You can partition a directory tree into nested repository folders (`<repo>/<group>/<sub...>/`) using unquoted dotted TOML table headers:

```toml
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

- **Root-Only Path Rule**: Define `os-*` and custom device paths **only** on the top-level `[vault]` table. Sub-groups automatically derive `<root_path>/<sub...>` (for example, `[vault.work.clients]` targets `./notes/work/clients` and stores files in `<repo>/vault/work/clients/`). Defining path keys inside a sub-group is rejected.
- **Anchor-Only Root Groups**: You may omit `files` on the top-level `[vault]` table if you want `[vault]` to act purely as a base-path anchor and sync only explicitly declared `[vault.*]` sub-groups.
- **Most-Specific Sub-Group Wins**: Each file is owned by the deepest matching `[vault.<sub...>]` group; non-delegated files fall back to `[vault]` (when `files` is set).
- **Subtree CLI Targeting**: Passing a parent group name on the CLI (e.g., `dotler import vault`, `dotler status vault`, `dotler tidy vault`) automatically selects `vault` and all `vault.*` descendants.

---

## 2. File Selection Rules (`files`)

Each group's `files` string is evaluated line by line using **Allowlist-by-Default** and **Last-Match-Wins** semantics:

- Unmatched files are **ignored by default**—do **not** start with `!*` when picking individual files, and never write `*` on `~`.
- Blank lines and `#` comment lines are ignored.
- Later rules override earlier rules, allowing broad rules followed by targeted overrides or exclusions.

### Rule Syntax & Inline Attributes

| Rule Syntax | Effect | Repository Storage |
| :--- | :--- | :--- |
| `<pattern>` | Include as plaintext | `<group>/<rel_path>` |
| `<pattern> enc` *(or `enc=cont`)* | Include with content encryption | `<group>/<rel_path>.dotler.enc` |
| `<pattern> enc=full` | Include with path + content encryption | `<group>/<32-hex>.dotler.fenc` |
| `<pattern> tpl` | Include UTF-8 text with `{{ $HOME }}` substitution | `<group>/<rel_path>` |
| `<pattern> enc tpl` *(or `tpl enc`)* | Content encryption + `{{ $HOME }}` template | `<group>/<rel_path>.dotler.enc` |
| `<pattern> enc=full tpl` *(or `tpl enc=full`)* | Full path + content encryption + `{{ $HOME }}` template | `<group>/<32-hex>.dotler.fenc` |
| `!<pattern>` | Exclude matching file or directory | *(excluded)* |

> **Attributes are order-independent**: `config enc tpl` and `config tpl enc` are identical. Exclusions (`!<pattern>`) cannot carry trailing attributes.

### Supported Glob Patterns

Patterns are always relative to the group's target base directory:

- **Exact file**: `.zshrc`, `config/settings.json`
- **Directory prefix**: `lua` or `lua/` matches everything recursively under `lua/`
- **Single-char / wildcard**: `?` (any single character), `*` (any sequence of characters; bare `*` matches all files in the group directory)
- **Recursive globstar**: `**/init.lua`, `themes/**` (`**` must appear as a standalone path segment)
- **Character classes**: `file[0-9].conf`, `k[!e]y.conf`

### Reversible Home Path Templates (`tpl`)

Files marked with `tpl` must be valid UTF-8 text without NUL bytes (binary files are rejected):

- **On `dotler import`**: Occurrences of your current machine's home directory path (including Windows backslash/escaped variants) are normalized to `{{ $HOME }}` inside the repository.
- **On `dotler export` and `dotler git install`**: `{{ $HOME }}` (and `{{$HOME}}`) tokens are rendered to the target machine's normalized home path (`/`-separated). Other braces such as `{{ OTHER }}` are left untouched.

---

## 3. Path Security & Collision Guardrails

Dotler enforces strict path invariants before touching the filesystem (violations exit with code `3`):

- **Blocked path constructs**: Directory traversal (`..`), backslashes (`\`), environment variables (`$HOME`, `%APPDATA%`), `.git` segments, and `~/.config/dotler` paths are hard-blocked.
- **Boundary confinement**: Resolved paths and OS symlinks cannot escape `~` (for `~` groups) or the current working directory (for `.` groups).
- **Repository storage disjointness**: When `dotler.toml` lives inside a project directory using `.`, target files cannot overlap `<repo>/dotler.toml` or any `<repo>/<group>/` archive folder.
- **Zero symlinks in repository**: Symbolic links inside `<repo>` are strictly prohibited.
- **Cross-group collision detection**: Two independent groups cannot claim the same resolved OS file path unless disambiguated with an exclusion rule (`!<pattern>`).

---

## 4. Machine-Local Configuration (`~/.config/dotler/config.toml`)

```toml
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

- `default_devices`: Priority-ordered list of custom device keys checked during Tier 1 path resolution (overridden per command by `-d` / `--device`).
- `default_repo`: Repository label in `[repos]` used when `-r` / `--repo` is omitted and the current working directory is not inside a dotler repository.
- `use_keyring`: Controls OS keyring usage (`true` by default). Set `use_keyring = false` to prevent Dotler from reading or writing passphrases in the OS keyring (see [Vault & Encryption](./vault-and-encryption.md#disabling-os-keyring-use_keyring--false)).
- `[repos]`: Map of `<label> = "~/..."` paths (labels allow ASCII letters, digits, `-`, and `_`; paths must reside inside `~`).

### How Dotler Selects the Active Repository

When a command runs, Dotler resolves the target repository in this order:

1. Explicit `-r <label>` / `--repo <label>` flag.
2. Nearest `dotler.toml` found in the current working directory or any of its parent directories (enabling in-place project workflows without `-r`).
3. `default_repo` in `~/.config/dotler/config.toml`.
4. The sole entry in `[repos]` if exactly one repository is registered.
