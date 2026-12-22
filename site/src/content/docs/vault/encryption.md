---
title: File Encryption
description: Initialize a vault, choose content or full path encryption, and encrypt project-local or nested files.
---

`dotler` uses envelope encryption (`XChaCha20-Poly1305` + `Argon2id`) so sensitive files can live alongside plaintext dotfiles in the same Git repository.

## Initialize a vault (`dotler vault init`)

Inside your repository, run:

```sh
dotler vault init

# Optional: store a plaintext passphrase reminder in dotler.toml
dotler vault init --hint "personal master key"
```

- Prompts for a master passphrase (or offers to reuse one from `DOTLER_PASSPHRASE` or your OS keyring; pass `--password-stdin` in scripts).
- Generates a random 256-bit master `VaultKey` and a **12-word BIP-39 recovery mnemonic**.
- Writes `vault_id`, `password_slot`, `recovery_slot`, and optional `vault_hint` at the top of `dotler.toml`.

:::caution[Save your 12-word recovery mnemonic]
Store the 12-word mnemonic in a safe place. If you lose your passphrase, `dotler vault recover` is the only way to unlock the vault.
:::

## Content encryption vs. full encryption

Add `enc` (`enc=cont`) or `enc=full` to rules in `dotler.toml` (combinable with `tpl`):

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

| Attribute | Repository File Format | What Is Encrypted |
| :--- | :--- | :--- |
| `enc` *(or `enc=cont`)* | `<group>/<rel_path>.dotler.enc` | File contents only (relative path stays readable in Git) |
| `enc=full` | `<group>/<32-hex>.dotler.fenc` | Both relative path and file contents (flattened at group root with a keyed `BLAKE3` token bound via AAD) |

- With `enc=full`, prefer wildcard or directory rules (`* enc=full`, `*.pem enc=full`) so literal filenames do not appear in `dotler.toml`. `dotler check` warns when a literal filename is paired with `enc=full`.
- `dotler import` and `dotler export` encrypt and decrypt matching files automatically, restoring nested directories on export.
- `dotler tidy` converts existing repository files in place across plaintext, `.dotler.enc`, and `.dotler.fenc` when rules change (and migrates legacy `.enc` / `.fenc` files matching `vault_id`).

## Skipping vault unlock for plaintext files

- Filtering to plaintext-only groups (for example, `dotler export nvim`) skips vault unlocking automatically.
- Passing `--skip-encrypted` on `status`, `import`, `export`, or `tidy` operates only on plaintext targets without unlocking the vault or touching encrypted files.

## Project-local encryption (`.` / `./...`)

Anchor a group to the current working directory to encrypt project files such as `.env` in place:

```toml title="dotler.toml"
[secrets]
os-nux = "."
os-mac = "."
os-win = "."
files = """
.env enc
config/*.secret enc=full
"""
```

- Paths and symlinks are confined to the current working directory (escapes outside `pwd`, into `.git`, or into `<repo>/<group>/` are blocked).
- `dotler tidy` evaluates orphan history only within the current working directory.

## Organizing encrypted subfolders (`[vault.<sub...>]`)

When tracking a larger directory with `enc=full`, you can split domains into dedicated folders using dotted sub-groups while keeping a top-level fallback:

```toml title="dotler.toml"
[vault]
os-nux = "./notes"
os-mac = "./notes"
os-win = "./notes"
files = "* enc=full"

[vault.problems]
files = "* enc=full"

[vault.sleep]
files = "* enc=full"
```

- Define `os-*` and device paths only on the top-level `[vault]` table. Sub-groups target `<root_path>/<sub...>` and store archives under `<repo>/vault/<sub...>/`.
- Files under `./notes/sleep` go to `[vault.sleep]` (`vault/sleep/<32-hex>.dotler.fenc`); unlisted folders fall back to `[vault]`.
- `dotler import vault` or `dotler status vault` targets `[vault]` and all `vault.*` sub-groups. Running `dotler tidy` after adding or removing a sub-group relocates existing archives in place.
