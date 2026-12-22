---
title: Rotation & Recovery
description: Rotate passphrases, reissue recovery mnemonics, rotate the master vault key, or recover a locked vault.
---

## Rotate passphrase (`vault rotate password`)

Re-wraps `password_slot` with a new passphrase without re-encrypting any `.dotler.enc` or `.dotler.fenc` files:

```sh
dotler vault rotate password
dotler vault rotate password --hint "new hint"
```

By default, this updates all locally registered repositories sharing the current passphrase and refreshes the OS keyring when `use_keyring = true`. Pass `-r <label>` to scope to a single repository.

## Reissue recovery mnemonic (`vault rotate recovery`)

If you lost your 12-word recovery mnemonic (or think it was exposed) while you still know your passphrase, reissue `recovery_slot` with a new 12-word mnemonic without changing your passphrase or re-encrypting files:

```sh
dotler vault rotate recovery
```

By default, all locally registered repositories sharing the active `vault_id` are updated together. Pass `-r <label>` to target a single repository.

## Rotate master vault key (`vault rotate key`)

If the master vault key itself may have been compromised, generate a new 256-bit master key (`vault_id`), passphrase slot, and 12-word recovery mnemonic:

```sh
dotler vault rotate key
```

`dotler` decrypts all `.dotler.enc` and `.dotler.fenc` files across all locally registered repositories sharing the old `vault_id`, re-encrypts them in memory under the new key, and commits the updated files and `dotler.toml` atomically.

## Recover vault (`vault recover`)

If you forget your passphrase, unlock the vault with your 12-word recovery mnemonic and set a new passphrase. Recovery automatically rotates `recovery_slot` and prints a brand-new 12-word recovery mnemonic (single-use rotation):

```sh
# Interactive masked prompts for the 12-word mnemonic and new passphrase
dotler vault recover

# Non-interactive recovery
printf '%s\n' "$NEW_PASS" | dotler vault recover \
  --mnemonic "word1 word2 ... word12" \
  --password-stdin
```
