---
title: Sharing with Git
description: Inspect, clone, and install dotfiles from remote Git repositories without a git binary.
---

`dotler` has a built-in Git and HTTP client. You can share or pull dotfiles even on a fresh machine that does not have `git` installed.

## Works without `git` installed

Use short prefixes or full HTTPS URLs for GitHub (`gh:`), GitLab (`gl:`), Codeberg (`cb:`), SourceHut (`srht:`), and Bitbucket (`bb:`):

```sh
dotler git ls gh:user/dotfiles
```

If a repo keeps multiple `dotler.toml` files in subdirectories, append the subpath (`gh:user/dots/work`) and optionally pick a branch (`-b`).

## Look before downloading

`dotler git ls` shows a remote repo's groups, target paths, and whether it uses a vault—without writing anything to your disk.

## Copy only what you want

`dotler git clone` copies a remote repo into local management and registers it in `~/.config/dotler/config.toml`.

- Clone everything, or pick only the groups you want (`nvim zsh`).
- Rename a group on the way in (`nvim:my-nvim`).
- When cloning encrypted groups into a local repo with a different vault (`-r`), `dotler` decrypts and re-encrypts them under your local vault key in memory.

## Try configs with automatic backup

Want to test someone's config without keeping a whole repo? `dotler git install` copies selected groups straight to your OS paths:

- Existing files on your system are backed up to `~/.config/dotler/backups/` first.
- Encrypted files and `{{ $HOME }}` templates are handled automatically on install.
- Run `dotler git uninstall` anytime to remove the installed files and restore your backups.

See [CLI & URLs Spec](/dotler/spec/cli/) for exact commands and URL prefixes.
