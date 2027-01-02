---
title: Overview
description: What dotler is and how it manages dotfiles.
---

**dotler** is a dotfile manager.

A dotfile manager collects configuration files (`dotfiles`) scattered across your file system into a single Git repository so you can version, share, and deploy them across your machines.

## Core ideas

### Configuration & sync

```toml title="dotler.toml"
[ghostty]
os-nux = "~/.config/ghostty"
os-mac = "~/.config/ghostty"
os-win = "~/.config/ghostty"
files = """
+ *
- *.log
"""
```

- Select dotfiles in `./dotler.toml` (shared in Git) using device/OS target paths and 2-column prefix rules (`+` / `-` with `e` / `ee` / `t` modifiers).
- Machine-local settings (registered repositories, active device profiles, and keyring toggle) live separately in `~/.config/dotler/config.toml`, alongside the local SQLite ledger (`~/.config/dotler/state.db`) that `dotler status` and `dotler tidy` use to catch conflicts and clean up orphans.
- `dotler import` copies dotfiles from your system into the dotler repository.
- `dotler export` copies dotfiles from the repository back to your system as regular files (no symlinks).

See [Managing Dotfiles](/dotler/capabilities/managing-dotfiles/), [`dotler.toml` Spec](/dotler/spec/dotler-toml/), and [`config.toml` & Local Files](/dotler/spec/config-and-state/).

### Selective encryption & templates

```toml title="dotler.toml"
vault_id = "26ef..."
password_slot = "L0OX..."
recovery_slot = "1UKW..."

[gh]
os-nux = "~/.config/gh"
os-mac = "~/.config/gh"
os-win = "~/AppData/Roaming/GitHub CLI"
files = """
+t  config.yml
+e  hosts.yml
+ee tokens/*
"""
```

- Protect sensitive files with a passphrase and a 12-word recovery mnemonic (`XChaCha20-Poly1305` + `Argon2id`).
- Mark rules with `+e` (content encryption, `.e.dotler`) or `+ee` (path + content encryption, `.ee.dotler`).
- Mark UTF-8 text files with `+t` (or combine with `+et` / `+eet`) for reversible `{{ $HOME }}` home-path substitution across machines.
- `dotler import` and `dotler export` encrypt and decrypt matching files automatically.

See [Encrypting Files](/dotler/capabilities/encrypting-files/).

### Git sharing

- Publish your dotler repository to Git (GitHub, GitLab, Codeberg, SourceHut, Bitbucket, or any HTTPS URL).
- `dotler git ls` inspects remote `dotler.toml` files at any directory depth.
- `dotler git clone` copies remote dotfiles into your local dotler management.
- `dotler git install` deploys remote dotfiles directly to your OS paths with automatic backups (`dotler git uninstall` restores them).
- Works without a `git` CLI binary installed.

See [Sharing with Git](/dotler/capabilities/sharing-with-git/).

### AI & MCP tooling

- `dotler ai` prints a one-shot briefing of your environment, active OS keys, and `dotler.toml` syntax.
- `dotler init` embeds a short AI hint comment in `dotler.toml`.
- Commands support `--json` (and `--dry-run` on sync, remote Git, and `update` operations) with predictable exit codes (`0`–`4`).
- `dotler mcp` runs a built-in `stdio` Model Context Protocol server without exposing vault secrets.

See [How AI Learns dotler](/dotler/ai/how-ai-works/) and [Keeping Secrets Safe](/dotler/ai/keeping-secrets-safe/).

---

*This project was generated with AI.*
