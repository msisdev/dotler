---
title: Sharing with Git
description: Inspect, clone, and install dotfiles from remote Git repositories without a git binary.
---

`dotler` has a built-in Git and HTTP client. You can share or pull dotfiles even on a fresh machine that does not have `git` installed.

## Works without `git` installed

Point `dotler` at GitHub, GitLab, Codeberg, SourceHut, Bitbucket, or any HTTPS Git URL. It also finds `dotler.toml` files nested inside monorepo subdirectories.

## Preview and copy only what you want

- **Look first**: Inspect a remote repo's groups, target paths, and vault status without writing anything to disk.
- **Selective clone**: Clone an entire repo, or pick only the groups you want and rename them locally.
- **Cross-vault cloning**: Pass `-r <repo>` when cloning encrypted groups to re-encrypt them in memory under that local repo's vault key and save the result into a new cloned directory.

## Try configs with automatic backup

Want to test someone's config without keeping a whole repo? Install selected groups straight to your OS paths:

- Existing files on your system are backed up before anything is overwritten.
- Encrypted files and `{{ $HOME }}` templates are handled automatically.
- Uninstall anytime to remove the installed files and restore your original backups.

See [CLI & URLs Spec](/dotler/spec/cli/) for exact commands and URL prefixes.
