---
title: dotler.toml
description: Specification for repository manifest dotler.toml.
---

## Root vault keys

| Key | Type | Required | Format |
| :--- | :--- | :--- | :--- |
| `vault_id` | `string` | When encrypted rules exist | 16-char lowercase hex |
| `password_slot` | `string` | When encrypted rules exist | Base64 wrapped key slot |
| `recovery_slot` | `string` | When encrypted rules exist | Base64 wrapped key slot |
| `vault_hint` | `string` | No | Plaintext reminder |

## Groups & sub-groups

- Top-level table: `[<group>]` → repository directory `<repo>/<group>/`
- Dotted sub-group: `[<group>.<sub...>]` → repository directory `<repo>/<group>/<sub...>/`
- Path keys (`os-*`, custom device keys) are valid only on top-level `[<group>]`.
- Sub-groups derive `<root_path>/<sub...>` automatically.
- `files` may be omitted on top-level `[<group>]` (anchor-only root).
- Deepest matching sub-group owns each file; non-delegated files fall back to `[<group>]`.
- Passing `<group>` on the CLI matches `<group>` and all `<group>.*` descendants.

## Target path prefixes & cascade

| Prefix | Anchor |
| :--- | :--- |
| `~` or `~/...` | OS home directory |
| `.` or `./...` | Current working directory |

Resolution order (first match wins; unmatched group is skipped):

1. **Tier 1 (Device)**: `-d` / `--device <name>` (prepended first when passed), followed by `default_devices` in [`~/.config/dotler/config.toml`](/dotler/spec/config-and-state/) in order. Any non-empty key without whitespace, `/`, or `\`—other than `files`, `vault`, and `os-*`—is valid.
2. **Tier 2 (OS / Distro)**: Detected OS or `/etc/os-release` `ID`.
3. **Tier 3 (OS Family)**: Broad OS family fallback.

| Tier | Key | Matches |
| :--- | :--- | :--- |
| Tier 2 | `os-arch` | Arch Linux (`ID=arch`) |
| Tier 2 | `os-debian` | Debian (`ID=debian`) |
| Tier 2 | `os-ubuntu` | Ubuntu (`ID=ubuntu`) |
| Tier 2 | `os-fedora` | Fedora (`ID=fedora`) |
| Tier 2 | `os-nixos` | NixOS (`ID=nixos`) |
| Tier 2 | `os-alpine` | Alpine Linux (`ID=alpine`) |
| Tier 2 | `os-freebsd` | FreeBSD |
| Tier 2 | `os-openbsd` | OpenBSD |
| Tier 3 | `os-nux` | Linux |
| Tier 3 | `os-mac` | macOS (`Darwin`) |
| Tier 3 | `os-win` | Windows |
| Tier 3 | `os-bsd` | FreeBSD, OpenBSD, NetBSD |

Unknown `os-*` keys fail validation (exit code `2`).

## `files` selection rules

- Default: allowlist (unmatched files ignored).
- Precedence: sequential line-by-line, last-match-wins.
- Ignored lines: blank lines, `#` comments.
- Format: 2-column `<mode> <pattern>` separated by ASCII whitespace (spaces or tabs).
- Modifier order on `+`: `t` may precede or follow `e`/`ee` (`+et` == `+te`, `+eet` == `+tee`).
- Validation: 3+ `e` (`+eee`), split `e` (`+ete`), duplicate `t` (`+tt`), unknown modifier characters, or modifiers on `-` (`-e`, `-t`, `-ee`) fail with exit code `2`.

| Syntax | Mode | Repo Path |
| :--- | :--- | :--- |
| `+ <pattern>` | Plaintext | `<group>/<rel_path>` |
| `+t <pattern>` | UTF-8 `{{ $HOME }}` template | `<group>/<rel_path>` |
| `+e <pattern>` | Content encryption | `<group>/<rel_path>.e.dotler` |
| `+et <pattern>` / `+te <pattern>` | Content encryption + template | `<group>/<rel_path>.e.dotler` |
| `+ee <pattern>` | Path + content encryption | `<group>/<32-hex>.ee.dotler` |
| `+eet <pattern>` / `+tee <pattern>` | Full encryption + template | `<group>/<32-hex>.ee.dotler` |
| `- <pattern>` | Exclude | *(none)* |

### Glob patterns

| Pattern | Matches |
| :--- | :--- |
| `.zshrc`, `a/b.json` | Exact relative path |
| `lua`, `lua/` | Directory recursively |
| `?` | Single character |
| `*` | Any character sequence (`*` alone matches all files in group dir) |
| `**/init.lua`, `themes/**` | Recursive globstar (`**` as standalone segment) |
| `file[0-9].conf`, `k[!e]y.conf` | Character class / negated class |

### `+t` template rules

- Input requirement: valid UTF-8, no NUL bytes.
- `import`: OS home path (including Windows `\` / escaped variants) → `{{ $HOME }}`.
- `export` / `git install`: `{{ $HOME }}` and `{{$HOME}}` → target home path with `/` separators.
- Other `{{ ... }}` tokens: unchanged.

## Path security rules

Violations exit with code `3`:

- Forbidden constructs: `..`, `\`, `$VAR`, `%VAR%`, `.git`, `~/.config/dotler`.
- Boundary: resolved paths and OS symlinks must stay inside `~` (for `~` groups) or `cwd` (for `.` groups).
- Repo symlinks: forbidden inside `<repo>`.
- Storage overlap: target paths cannot overlap `<repo>/dotler.toml` or `<repo>/<group>/`.

Cross-group file collisions exit with code `2`:

- Two groups cannot resolve to the same OS file without `- <pattern>` disambiguation.

## Example

```toml title="dotler.toml"
vault_id = "0123456789abcdef"
password_slot = "BASE64_SLOT..."
recovery_slot = "BASE64_SLOT..."
vault_hint = "personal"

[shell]
laptop = "~"
os-nux = "~"
os-mac = "~"
files = """
+  .zshrc
+t .gitconfig
+e .netrc
"""

[ssh]
os-nux = "~/.ssh"
os-mac = "~/.ssh"
files = """
+ee *
+t  config
+   *.pub
-   known_hosts*
"""

[secrets]
os-nux = "."
os-mac = "."
os-win = "."
files = """
+e .env
"""

[vault]
os-nux = "./notes"
os-mac = "./notes"
os-win = "./notes"
files = "+ee *"

[vault.work]
files = "+ee *"
```
