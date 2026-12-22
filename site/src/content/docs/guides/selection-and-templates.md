---
title: Selection Rules & Templates
description: File matching rules, inline attributes (enc, enc=full, tpl), home-path templates, and path security guardrails.
---

Each group's `files` string is evaluated line by line using **allowlist-by-default** and **last-match-wins** rules:

- Unmatched files are ignored by default. Do not start with `!*` when picking individual files, and avoid `*` on `~`.
- Blank lines and `#` comments are ignored.
- Later lines override earlier lines, so you can write a broad rule followed by specific attributes or exclusions.

## Rule syntax and inline attributes

```toml title="dotler.toml"
[ssh]
os-nux = "~/.ssh"
os-mac = "~/.ssh"
files = """
* enc=full
id_ed25519 enc=cont
config tpl
*.pub
!known_hosts*
"""
```

| Syntax | Effect | Repository Storage |
| :--- | :--- | :--- |
| `<pattern>` | Plaintext file | `<group>/<rel_path>` |
| `<pattern> enc` *(or `enc=cont`)* | Content encryption | `<group>/<rel_path>.dotler.enc` |
| `<pattern> enc=full` | Path + content encryption | `<group>/<32-hex>.dotler.fenc` |
| `<pattern> tpl` | UTF-8 text with `{{ $HOME }}` substitution | `<group>/<rel_path>` |
| `<pattern> enc tpl` *(or `tpl enc`)* | Content encryption + `{{ $HOME }}` template | `<group>/<rel_path>.dotler.enc` |
| `<pattern> enc=full tpl` *(or `tpl enc=full`)* | Path + content encryption + `{{ $HOME }}` template | `<group>/<32-hex>.dotler.fenc` |
| `!<pattern>` | Exclude matching file or directory | *(excluded)* |

:::note
Attributes are order-independent: `config enc tpl` and `config tpl enc` behave identically. Exclusion rules (`!<pattern>`) cannot carry attributes.
:::

## Supported glob patterns

All patterns are relative to the group's target base directory:

- **Exact path**: `.zshrc`, `config/settings.json`
- **Directory prefix**: `lua` or `lua/` matches everything recursively under `lua/`
- **Wildcards**: `?` matches one character, `*` matches any sequence (bare `*` matches all files in the group directory)
- **Globstar**: `**/init.lua`, `themes/**` (`**` must be a standalone path segment)
- **Character classes**: `file[0-9].conf`, `k[!e]y.conf`

## Home path templates (`tpl`)

Files marked with `tpl` must be valid UTF-8 text without NUL bytes (binary files are rejected):

- **On `dotler import`**: Occurrences of the current machine's home directory path (including Windows backslash and escaped variants) are normalized to `{{ $HOME }}` in the repository.
- **On `dotler export` and `dotler git install`**: `{{ $HOME }}` (and `{{$HOME}}`) is rendered to the target machine's home path using `/` separators. Other braces such as `{{ OTHER }}` are left unchanged.

## Path security and collision guardrails

`dotler` checks path safety before modifying disk (violations exit with code `3`):

- **Blocked constructs**: Directory traversal (`..`), backslashes (`\`), environment variables (`$HOME`, `%APPDATA%`), `.git` segments, and `~/.config/dotler` paths are blocked.
- **Boundary confinement**: Resolved paths and OS symlinks cannot escape `~` (for `~` groups) or the current working directory (for `.` groups).
- **Storage disjointness**: In project-local `.` groups, target files cannot overlap `<repo>/dotler.toml` or any `<repo>/<group>/` folder.
- **No symlinks in repository**: Symbolic links inside `<repo>` are rejected.
- **Cross-group collision check**: Two groups cannot claim the same resolved OS file unless disambiguated with an exclusion rule (`!<pattern>`).
