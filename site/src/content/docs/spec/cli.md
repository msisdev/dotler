---
title: CLI & URLs
description: Specification for all dotler CLI flags, subcommands, and remote URL prefixes.
---

## Global flags

Valid before or after any subcommand:

| Flag | Effect |
| :--- | :--- |
| `-j`, `--json` | ANSI-free single-line JSON on `stdout`; disables prompts (ignored by `mcp`) |
| `-d`, `--device <DEVICE>` | Tier 1 device override (rejected on `dotler git clone`) |
| `-r`, `--repo <LABEL>` | Registered repo label override |
| `--dry-run` | Simulate without disk or `state.db` writes (`import`, `export`, `tidy`, `git clone/install/uninstall`, and `update`; rejected with exit code `2` on mutating `init` and `vault` commands; ignored by read-only commands and `mcp`) |
| `-h`, `--help` | Print help |
| `-V`, `--version` | Print version |

## Shared mutating preview flags

Supported on `import`, `export`, `tidy`, `git clone`, `git install`, `git uninstall`:

| Flag | Effect |
| :--- | :--- |
| `--dry-run` | Preview only; zero writes |
| `-a`, `--all` | Show all planned files in preview |
| `-y`, `--yes` | Skip confirmation prompt |

## Repository & sync commands

| Command | Options |
| :--- | :--- |
| `dotler init` | `[--label <LABEL>] [-d <DEVICE>] [--repo-path <PATH>] [--password-stdin]` |
| `dotler check` | `[GROUPS...]` |
| `dotler status` | `[GROUPS...] [--skip-encrypted]` |
| `dotler import` | `[GROUPS...] [-f\|--force] [-y\|--yes] [-a\|--all] [--skip-encrypted]` |
| `dotler export` | `[GROUPS...] [-f\|--force] [-y\|--yes] [-a\|--all] [--skip-encrypted]` |
| `dotler tidy` | `[GROUPS...] [--purge] [-y\|--yes] [-a\|--all] [--skip-encrypted]` |

```sh
dotler check shell nvim
dotler status --skip-encrypted --json
dotler import shell -y
dotler export --force -y
dotler tidy --purge -y
```

## Vault commands (`dotler vault`)

| Command | Options |
| :--- | :--- |
| `dotler vault init` | `[--password-stdin] [--hint <HINT>]` |
| `dotler vault ls` | *(global flags only)* |
| `dotler vault from file <REPO_OR_PATH>` | `[--password-stdin] [--hint <HINT>]` |
| `dotler vault from git <URL>` | `[--password-stdin] [--hint <HINT>]` |
| `dotler vault from url <URL>` | `[--password-stdin] [--hint <HINT>]` |
| `dotler vault rotate password` | `[--password-stdin] [--hint <HINT>]` |
| `dotler vault rotate recovery` | `[--password-stdin]` |
| `dotler vault rotate key` | `[--password-stdin] [--hint <HINT>]` |
| `dotler vault recover` | `[--mnemonic <12_WORDS>] [--password-stdin] [--hint <HINT>]` |

```sh
dotler vault init --hint "personal"
dotler vault from git gh:user/dotfiles
dotler vault from url https://example.com/dotler-vault.json
dotler vault from file ~/other-dotfiles
dotler vault rotate password
dotler vault rotate recovery
dotler vault rotate key
printf '%s\n' "$NEW_PASS" | dotler vault recover --mnemonic "w1 ... w12" --password-stdin
```

## Remote Git commands (`dotler git`)

| Command | Options |
| :--- | :--- |
| `dotler git ls <URL>` | `[-b\|--branch <BRANCH>]` |
| `dotler git clone <URL> [GROUP[:ALIAS]...]` | `[-b <BRANCH>] [-r <LABEL>] [-y] [-a]` |
| `dotler git install <URL> <GROUPS...>` | `[-p\|--path <PATH>] [-b <BRANCH>] [-d <DEVICE>] [-y] [-a]` |
| `dotler git uninstall [GROUPS...]` | `[-y] [-a]` |

Passing `-r <LABEL>` to `dotler git clone` targets an existing registered repository and automatically re-keys encrypted files when the remote and destination vaults differ.

```sh
dotler git ls gh:user/dots/work -b main
dotler git clone gh:user/dotfiles nvim:my-nvim zsh
dotler git install gh:user/dotfiles nvim --path ~/.config/nvim-test
dotler git uninstall nvim
```

## AI & self-update commands

| Command | Options |
| :--- | :--- |
| `dotler ai` | *(global flags only)* |
| `dotler mcp` | *(stdio JSON-RPC 2.0 server)* |
| `dotler update` | `[--check] [--version <TAG>] [-f\|--force] [-y\|--yes]` |

```sh
dotler ai
dotler update --check
dotler update -y --version v1.0.0
```

## Remote URL prefixes

Accepted by `dotler git <ls|clone|install>` and `dotler vault from git`:

| Provider | Short | Full | Example | Expanded URL |
| :--- | :--- | :--- | :--- | :--- |
| GitHub | `gh:` | `github:` | `gh:user/dots` | `https://github.com/user/dots.git` |
| GitLab | `gl:` | `gitlab:` | `gl:user/dots` | `https://gitlab.com/user/dots.git` |
| Codeberg | `cb:` | `codeberg:` | `cb:user/dots` | `https://codeberg.org/user/dots.git` |
| SourceHut | `srht:` | `sourcehut:` | `srht:~user/dots` | `https://git.sr.ht/~user/dots` |
| Bitbucket | `bb:` | `bitbucket:` | `bb:user/dots` | `https://bitbucket.org/user/dots.git` |

Also accepted: `https://`, `http://`, `file://`, and local Git paths. For subdirectory manifests, append `/<subpath>` on two-segment hosts (`gh:`/`github:`, `cb:`/`codeberg:`, `srht:`/`sourcehut:`, `bb:`/`bitbucket:` and their HTTPS hosts), or `.git/<subpath>` on `gl:`/`gitlab:` and custom multi-segment HTTPS hosts.
