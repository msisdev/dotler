---
title: Encrypting Files
description: Keep sensitive files in the same Git repository with selective encryption, OS keyring support, and vault sharing.
---

You do not need a separate private repo just to store a few sensitive configs. `dotler` lets you encrypt only the files you choose.

## Mix plain and encrypted files in one repo

Add `enc` or `enc=full` to any rule in `dotler.toml`:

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

- **`enc` (or `enc=cont`)**: Encrypts the file contents (`.dotler.enc`) while keeping the relative file path readable in Git.
- **`enc=full`**: Encrypts both the file path and contents (`<32-hex>.dotler.fenc`) so filenames and folder names stay hidden in the repo.
- **Clean Git diffs**: If an encrypted file's content has not changed, `dotler import` skips re-encrypting it so Git diffs stay clean.
- **Rule changes**: Switching a file between plain, `enc`, and `enc=full` is handled in place by `dotler tidy`.

## No password prompt every time (or turn it off)

By default (`use_keyring = true`), `dotler` stores your vault passphrase in your OS keyring (macOS Keychain, Linux Secret Service, Windows Credential Manager).

- Daily `import`, `export`, and `tidy` commands run without asking for your password.
- Each vault is stored under its own `vault_id`, so multiple repos with different passwords do not clash.
- On shared servers or machines where you do not want keyring storage, set `use_keyring = false` in `~/.config/dotler/config.toml`. `dotler` will never read or write the OS keyring and will use terminal prompts or `DOTLER_PASSPHRASE` instead.

## Share one vault across devices

If you keep multiple dotfile repos (such as personal and work) or set up a new machine, you can import an existing vault with `dotler vault from`:

- From another local repo or file (`vault from file`)
- From a remote Git repo (`vault from git`)
- From an HTTPS URL serving TOML or JSON (`vault from url`)

If the target repo already has encrypted files under an older vault, `dotler` re-encrypts them under the new vault in memory.

## Change passwords and recover

- **Change password (`vault rotate password`)**: Updates your passphrase across matching local repos without re-encrypting files.
- **New recovery words (`vault rotate recovery`)**: Replaces your 12-word recovery phrase if you lost it while you still know your password.
- **New master key (`vault rotate key`)**: Generates a new 256-bit key and re-encrypts all encrypted files across repos sharing that vault.
- **Forgot password (`vault recover`)**: Unlocks the vault with your 12-word phrase, lets you set a new password, and issues a fresh 12-word phrase.

See [Vault & Encryption Spec](/dotler/spec/vault/) for crypto details and formats.
