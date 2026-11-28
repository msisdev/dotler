# Quick Start

## 1. Initialize a Repository

Create a directory inside your home directory for your dotfiles and initialize it:

```sh
mkdir ~/dotfiles && cd ~/dotfiles
dotler init
```

`dotler init` creates `dotler.toml` (existing manifests are never overwritten), registers the repository and default device profile in `~/.config/dotler/config.toml`, and prints an onboarding hint for `dotler ai`.

## 2. Configure `dotler.toml`

Select the dotfiles to track in `dotler.toml`:

```toml
[shell]
os-nux = "~"
os-mac = "~"
files = """
.zshrc
.gitconfig tpl
.netrc enc
"""
```

Group target paths can start with `~` / `~/...` (home directory) or `.` / `./...` (current working directory, useful for project-local `.env` or secret files kept inside a project repository without escaping the current directory):

```toml
[secrets]
os-nux = "."
os-mac = "."
os-win = "."
files = """
.env enc
"""
```

If any rule uses `enc` (`enc=cont`) or `enc=full`, initialize a vault once before importing:

```sh
dotler vault init
```

Key selection rules (see [Configuration & Selection Rules](../guide/configuration.md) for the full syntax):

- `<pattern>`: Include matching file or directory as plaintext.
- `<pattern> enc` (or `<pattern> enc=cont`): Include with content-only encryption (`<rel_path>.dotler.enc`).
- `<pattern> enc=full`: Include with full path + content encryption (`<group>/<32-hex>.dotler.fenc`), hiding subdirectory and file names in the repository.
- `<pattern> tpl`: Include UTF-8 text file with reversible `{{ $HOME }}` <-> OS home directory substitution.
- `<pattern> enc tpl` / `<pattern> enc=full tpl`: Combine encryption with `{{ $HOME }}` template substitution.
- `!<pattern>`: Exclude matching file or directory (later lines override earlier lines).
- `[<group>.<sub...>]`: Organize nested subdirectories into `<group>/<sub...>/` while defining `os-*` / device paths only on the top-level `[<group>]` section.

## 3. Validate & Check Status

Verify `dotler.toml` syntax, path security, and cross-group collisions, then inspect sync status:

```sh
dotler check
dotler status
```

## 4. Import & Export

Copy the selected dotfiles from your system into the repository:

```sh
dotler import
```

Deploy the repository dotfiles back to your system paths (for example, on another machine):

```sh
dotler export
```

Interactive commands display an inline change preview and prompt for confirmation (`yes`) before modifying files. Pass `--dry-run` to simulate without writing changes, `-a` (`--all`) to expand all files in the preview, or `-y` (`--yes`) to skip confirmation.

## 5. Reconcile Rules & Clean Up Orphans (`tidy`)

Whenever you change `enc` / `enc=full` / `tpl` attributes, reorganize `[<group>.<sub...>]` sections, or remove files from `dotler.toml`, run:

```sh
# Reconcile repository formats and untrack orphans (keeps OS files intact)
dotler tidy

# Also delete orphaned files from the OS filesystem
dotler tidy --purge
```

See [Syncing, Status & Tidy](../guide/sync-and-tidy.md) and [Vault & Encryption](../guide/vault-and-encryption.md) for complete workflows.
