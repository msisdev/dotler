---
title: Vault & Encryption
description: Specification for dotler encryption primitives, archive formats, keyring slots, and vault import payloads.
---

## Cryptographic primitives

| Component | Specification |
| :--- | :--- |
| Symmetric cipher | `XChaCha20-Poly1305` (AEAD) |
| Key derivation | `Argon2id` |
| Master key | Random 256-bit `VaultKey` |
| Content hash / filename token | `BLAKE3` (keyed `BLAKE3` + AAD for `enc=full`) |
| Recovery phrase | 12-word BIP-39 mnemonic (single-use rotation on `vault recover`) |

## Encrypted file formats

| Rule | Repo Path | Encrypted Data |
| :--- | :--- | :--- |
| `enc` / `enc=cont` | `<group>/<rel_path>.dotler.enc` | File contents |
| `enc=full` | `<group>/<32-hex>.dotler.fenc` | Relative path + file contents (flattened at group root) |

Legacy `.enc` / `.fenc` files matching `vault_id` migrate automatically on `dotler tidy`.

## Passphrase lookup order

| Tier | Source | Condition |
| :--- | :--- | :--- |
| 1 | OS keyring (`<vault_id>` slot, then `default`) | `use_keyring = true` |
| 2 | `--password-stdin` or `DOTLER_PASSPHRASE` | Non-empty stdin / env |
| 3 | Interactive `*`-masked TTY prompt | Interactive terminal (else exit code `4`) |

## OS keyring backends & slots

- Service: `"dotler"`
- Account: `"<vault_id>"` (fallback: `"default"`)

| OS | Backend |
| :--- | :--- |
| macOS | Keychain (`/usr/bin/security`) |
| Linux / Unix | Native D-Bus Secret Service (`org.freedesktop.secrets`) |
| Windows | Windows Credential Manager (`Advapi32`) |

## `vault ls` keyring status values

| Status | Meaning |
| :--- | :--- |
| `vault_slot` | `<vault_id>` slot unlocks `password_slot` |
| `default_fallback` | `default` slot unlocks `password_slot` |
| `mismatch` | Stored passphrase for `<vault_id>` fails verification |
| `locked` | No matching passphrase in OS keyring |
| `disabled` | `use_keyring = false` in `config.toml` |
| `no_vault` | No vault keys in `dotler.toml` |
| `missing_repo` | Registered repo path or `dotler.toml` missing on disk |

## `vault from` payload schemas

`vault from url` parses TOML first, then JSON. `vault_id` is optional (derived after verifying `password_slot`). `[<group>]` tables are ignored.

### Minimal JSON

```json title="dotler-vault.json"
{
  "password_slot": "<base64>",
  "recovery_slot": "<base64>",
  "vault_hint": "optional hint"
}
```

### Minimal TOML

```toml title="dotler.toml"
vault_id = "0123456789abcdef"
password_slot = "<base64>"
recovery_slot = "<base64>"
vault_hint = "optional hint"
```
