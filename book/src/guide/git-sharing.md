# Git & Remote Sharing

Dotler includes a pure-Rust remote Git and HTTP engine (`gix` + `ureq`). You can inspect, clone, and install dotfiles from remote Git repositories **even on machines where the `git` CLI is not installed**.

## 1. Supported URL Formats & Provider Prefixes

Both `dotler git <ls|clone|install>` and `dotler vault from git <url>` share the same URL parser. You can pass full URLs (`https://`, `http://`, `file://`, or local Git paths) or provider prefixes (both shorthand and full names are supported):

| Provider | Shorthand Prefix | Full Name Prefix | Example | Expands To |
| :--- | :--- | :--- | :--- | :--- |
| **GitHub** | `gh:` | `github:` | `gh:user/dots` or `github:user/dots` | `https://github.com/user/dots.git` |
| **GitLab** | `gl:` | `gitlab:` | `gl:user/dots` or `gitlab:user/dots` | `https://gitlab.com/user/dots.git` |
| **Codeberg** | `cb:` | `codeberg:` | `cb:user/dots` or `codeberg:user/dots` | `https://codeberg.org/user/dots.git` |
| **SourceHut** | `srht:` | `sourcehut:` | `srht:~user/dots` or `sourcehut:~user/dots` | `https://git.sr.ht/~user/dots` |
| **Bitbucket** | `bb:` | `bitbucket:` | `bb:user/dots` or `bitbucket:user/dots` | `https://bitbucket.org/user/dots.git` |

### Subdirectory & Branch Targeting

If a monorepo contains multiple `dotler.toml` manifests in subdirectories, append `/<subpath>` to the repository URL, and use `-b` / `--branch` to target a specific Git branch:

```sh
dotler git ls github:user/dots/profiles/work -b macos-theme
```

## 2. Inspect a Remote Repository (`git ls`)

Preview the `dotler.toml` manifests, group names, target paths, and vault status of a remote repository without modifying your system:

```sh
dotler git ls gh:user/dotfiles
dotler git ls gh:user/dotfiles -b laptop --json
```

## 3. Clone into Local Management (`git clone`)

Clone a remote dotler repository (or selected groups/subtrees) into `./<repo-name>` in your current directory (inside `~`) and automatically register it in `~/.config/dotler/config.toml`:

```sh
# Clone all groups into ./dotfiles
dotler git clone gh:user/dotfiles

# Clone only specific groups, renaming 'nvim' to 'my-nvim' locally
dotler git clone gh:user/dotfiles nvim:my-nvim zsh

# Preview clone plan from a specific branch without writing changes
dotler git clone gh:user/dotfiles -b minimal --dry-run
```

- **Group aliasing (`<remote_group>:<local_alias>`)**: Renames both the `[<group>]` section in `dotler.toml` and its `<group>/` directory inside the cloned repository.
- **Cross-vault re-keying**: If the remote repository contains encrypted `.dotler.enc` or `.dotler.fenc` files under a different vault and you specify `-r <local_repo>` pointing to a local vault, `dotler git clone` decrypts them in memory using the source vault passphrase and re-encrypts them under the local vault key without writing intermediate plaintext to disk.

## 4. Install Directly to Your System (`git install` & `git uninstall`)

Deploy specific dotfile groups from a remote repository directly to your OS paths without keeping a local dotler repository:

```sh
# Install specific groups (or dotted subtrees) from a remote repository
dotler git install gh:user/dotfiles nvim ghostty

# Override the destination directory or target branch/device profile
dotler git install gh:user/dotfiles nvim --path ~/.config/nvim-test -b nightly -d laptop
```

- **Encrypted & templated remote files**: If the selected remote groups contain `.dotler.enc` / `.dotler.fenc` archives or `tpl` rules, `dotler git install` unlocks the remote vault in memory and renders `{{ $HOME }}` to your local home directory during installation.
- **Write-ahead backups**: Before overwriting any existing file on your system, `dotler git install` snapshots the original file into `~/.config/dotler/backups/` and records the installation in `~/.config/dotler/state.db`.

To remove installed remote files and restore your original backups:

```sh
# Roll back specific installed groups (or omit groups to roll back all installed groups)
dotler git uninstall nvim
dotler git uninstall
```
