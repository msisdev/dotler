---
title: Git & Remote Sharing
description: Inspect, clone, and install dotfiles from remote Git repositories without a git binary.
---

`dotler` embeds a pure-Rust Git and HTTP client (`gix` + `ureq`). You can inspect, clone, and install dotfiles from remote Git repositories even when the `git` CLI is not installed.

## Supported URL formats and provider prefixes

`dotler git <ls|clone|install>` and `dotler vault from git <url>` accept full URLs (`https://`, `http://`, `file://`, local Git paths) or provider prefixes:

| Provider | Shorthand | Full Prefix | Example | Expands To |
| :--- | :--- | :--- | :--- | :--- |
| **GitHub** | `gh:` | `github:` | `gh:user/dots` | `https://github.com/user/dots.git` |
| **GitLab** | `gl:` | `gitlab:` | `gl:user/dots` | `https://gitlab.com/user/dots.git` |
| **Codeberg** | `cb:` | `codeberg:` | `cb:user/dots` | `https://codeberg.org/user/dots.git` |
| **SourceHut** | `srht:` | `sourcehut:` | `srht:~user/dots` | `https://git.sr.ht/~user/dots` |
| **Bitbucket** | `bb:` | `bitbucket:` | `bb:user/dots` | `https://bitbucket.org/user/dots.git` |

### Subdirectory and branch targeting

`dotler` recognizes `dotler.toml` at any depth in a repository. Append `/<subpath>` to target a subdirectory in a monorepo, and pass `-b` / `--branch` for a specific branch:

```sh
dotler git ls github:user/dots/profiles/work -b macos-theme
```

## Inspect a remote repository (`dotler git ls`)

Preview remote `dotler.toml` manifests, group names, target paths, and vault status without writing anything to disk:

```sh
dotler git ls gh:user/dotfiles
dotler git ls gh:user/dotfiles -b laptop --json
```

## Clone into local management (`dotler git clone`)

Clone a remote repository (or selected groups/subtrees) into `./<repo-name>` inside your current directory (must be under `~`) and register it in `~/.config/dotler/config.toml`:

```sh
# Clone all groups into ./dotfiles
dotler git clone gh:user/dotfiles

# Clone selected groups, renaming 'nvim' to 'my-nvim'
dotler git clone gh:user/dotfiles nvim:my-nvim zsh

# Preview from a specific branch without writing
dotler git clone gh:user/dotfiles -b minimal --dry-run
```

- **Group aliasing (`<remote>:<local>`)**: Renames both the `[<group>]` section in `dotler.toml` and its `<group>/` folder in the cloned repository.
- **Cross-vault re-keying**: When cloning encrypted `.dotler.enc` / `.dotler.fenc` files into an existing local repository (`-r <label>`) that uses a different vault, `dotler git clone` decrypts them with the source passphrase and re-encrypts them under the local vault key in memory.

## Install directly to your system (`git install` & `git uninstall`)

Deploy specific remote groups straight to your OS paths without keeping a local dotler repository:

```sh
# Install selected groups (or dotted subtrees)
dotler git install gh:user/dotfiles nvim ghostty

# Override destination path, branch, or device profile
dotler git install gh:user/dotfiles nvim --path ~/.config/nvim-test -b nightly -d laptop
```

- **Encrypted and templated files**: If selected groups use `.dotler.enc` / `.dotler.fenc` or `tpl`, `dotler git install` unlocks the remote vault in memory and renders `{{ $HOME }}` for the local machine.
- **Automatic backups**: Before overwriting an existing OS file, `dotler git install` saves a copy in `~/.config/dotler/backups/` and records the install in `~/.config/dotler/state.db`.

Remove installed files and restore original backups:

```sh
# Roll back specific installed groups (or omit groups to roll back all)
dotler git uninstall nvim
dotler git uninstall
```
