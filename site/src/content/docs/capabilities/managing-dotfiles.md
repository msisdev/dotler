---
title: Managing Dotfiles
description: What dotler can do for cross-machine dotfiles, project files, templates, and cleanup.
---

Once your rules are in `dotler.toml`, you (or your AI) do not have to manage paths and file copies by hand.

## One repo for every machine

Keep Linux, macOS, Windows, and per-device paths in a single `dotler.toml`:

```toml title="dotler.toml"
[nvim]
laptop = "~/.config/nvim-laptop"
os-arch = "~/.config/nvim"
os-nux = "~/.config/nvim"
os-mac = "~/.config/nvim"
os-win = "~/AppData/Local/nvim"
files = """
+ init.lua
+ lua/
- lua/local_debug.lua
"""
```

- `dotler` picks the most specific match: custom device name first, then Linux/BSD distro, then OS family.
- Groups with no path for the current OS are skipped quietly.
- Local edits are protected: if a file changed on both sides, `dotler` stops instead of overwriting your work.

## Home configs and project files

Groups can start with `~` (home directory) or `.` (current working directory).

- Use `~` for dotfiles like `.zshrc` or `~/.config/ghostty`.
- Use `.` to track project files like `.env` inside a project folder without leaving that folder.

## Subfolders, home paths, and cleanup

- **Subfolders (`[vault.work]`)**: Split a large directory into nested folders in your repo. Define the OS path once on the top group, and sub-groups derive their paths automatically.
- **Portable home paths (`+t`)**: Mark text files with `+t` (or `+et` / `+eet`) so home paths are saved as `{{ $HOME }}` in Git and turned back into the right home path on every machine.
- **Cleanup (`tidy`)**: When you change rules, move sub-groups, or stop tracking a file, `dotler tidy` updates the repo and cleans up old entries without deleting your OS files by default.

See [`dotler.toml` Spec](/dotler/spec/dotler-toml/) for the full syntax.
