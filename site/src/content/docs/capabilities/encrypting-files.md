---
title: Encrypting Files
description: Keep sensitive files in the same Git repository with selective encryption, OS keyring support, and vault sharing.
---

You do not need a separate private repo just to store a few sensitive configs. `dotler` lets you encrypt only the files you choose.

## Mix plain and encrypted files in one repo

Prefix any rule with `+e` or `+ee` in `dotler.toml`:

```toml title="dotler.toml"
[ssh]
os-nux = "~/.ssh"
os-mac = "~/.ssh"
files = """
+ee *
+e  id_ed25519
+t  config
+   *.pub
-   known_hosts*
"""
```

- **`+e`**: Encrypts file contents (`.e.dotler`) while keeping the relative path readable in Git.
- **`+ee`**: Encrypts both the file path and contents (`.ee.dotler`) so filenames and folder names stay hidden in the repo.
- **Clean Git diffs**: Unchanged encrypted files are not re-encrypted on import.
- **Rule changes**: Switching a file between plain (`+`), `+e`, and `+ee` is converted in place by `dotler tidy`.

## No password prompt every time (or turn it off)

- By default, `dotler` stores your vault passphrase in your OS keyring so daily syncs run without prompts.
- Each vault is stored separately, so multiple repos with different passwords do not clash.
- On shared servers, headless hosts, or CI where you do not want keyring storage, set `use_keyring = false` in [`~/.config/dotler/config.toml`](/dotler/spec/config-and-state/) and use terminal prompts or `DOTLER_PASSPHRASE` instead.

## Share one vault across devices

You can reuse the same vault across multiple repos or a new machine by importing it from another local repo, a remote Git repo, or an HTTPS URL. If the target repo already has encrypted files under an older vault, `dotler` re-encrypts them under the imported vault automatically.

## Change passwords and recover

- **Change password**: Update your passphrase across matching local repos without re-encrypting files.
- **New recovery words**: Reissue your 12-word recovery phrase if you lost it while you still know your password.
- **New master key**: Generate a fresh key and re-encrypt all encrypted files across repos sharing that vault.
- **Forgot password**: Unlock the vault with your 12-word phrase, set a new password, and get a fresh 12-word phrase.

See [Vault & Encryption Spec](/dotler/spec/vault/) for crypto details, formats, and commands.
