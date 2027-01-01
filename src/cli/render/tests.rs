use super::*;
use std::path::PathBuf;

pub(crate) fn strip_ansi(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for ch in chars.by_ref() {
                    if ch.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn mk_update(
    status: &str,
    check_only: bool,
    ver: &str,
    target: &str,
    cmd: Option<&str>,
) -> UpdateReport {
    UpdateReport {
        status: status.to_string(),
        check_only,
        version: ver.to_string(),
        target_version: Some(target.to_string()),
        install_method: Some(
            if cmd.is_some() {
                "homebrew-tap"
            } else {
                "standalone"
            }
            .to_string(),
        ),
        upgrade_command: cmd.map(str::to_string),
    }
}

#[test]
fn test_inline_render_formats_and_emoji_rules() {
    let init_rep = crate::engine::check::InitReport {
        label: "main".into(),
        device: "default".into(),
        repo_path: PathBuf::from("/home/user/dotfiles"),
        hint: "Run 'dotler ai'".into(),
    };
    let init_raw = init_rep.render_inline();
    assert!(init_raw.contains("\x1b[38;5;12m") && !init_raw.contains("☀️"));
    assert_eq!(
        strip_ansi(&init_raw),
        "Init done. ('main' at '/home/user/dotfiles', device: default)\nHint: Run 'dotler ai'"
    );

    let check_rep = crate::engine::check::CheckReport {
        status: "valid".into(),
        groups_checked: 3,
        warnings: vec![],
    };
    assert_eq!(check_rep.render_inline(), "☀️ Config is ok. (3 groups)");

    let sync_rep = crate::engine::sync::SyncReport {
        processed: 12,
        skipped: 3,
        skipped_encrypted: 0,
        conflicts: vec![],
    };
    assert_eq!(
        sync_rep.render_inline(),
        "☀️ Import done. (12 imported, 3 skipped)"
    );
    assert_eq!(
        ExportReport(sync_rep).render_inline(),
        "☀️ Export done. (12 exported, 3 skipped)"
    );

    let tidy_rep = crate::engine::sync::TidyReport {
        encrypted_in_repo: 2,
        decrypted_in_repo: 1,
        removed_from_repo: 3,
        removed_os_orphans: vec![PathBuf::from("a")],
        untracked_kept_orphans: vec![PathBuf::from("b"), PathBuf::from("c")],
    };
    assert_eq!(
        tidy_rep.render_inline(),
        "☀️ Tidy done. (2 encrypted, 1 decrypted, 3 removed, 1 purged, 2 untracked)"
    );

    let clone_rep = crate::engine::remote::CloneReport {
        repo_url: "gh:u/r".into(),
        destination: PathBuf::from("/tmp/dots"),
        cloned_groups: vec!["nvim".into(), "zsh".into()],
    };
    assert_eq!(
        clone_rep.render_inline(),
        "☀️ Clone done. (2 groups, '/tmp/dots')"
    );

    let install_rep = crate::engine::remote::InstallReport {
        installed_files: vec![PathBuf::from("a"), PathBuf::from("b")],
        backed_up_files: vec![PathBuf::from("c")],
    };
    assert_eq!(
        install_rep.render_inline(),
        "☀️ Install done. (2 installed, 1 backed up)"
    );

    let uninstall_rep = crate::engine::remote::UninstallReport {
        removed_files: vec![PathBuf::from("a")],
        restored_backups: vec![PathBuf::from("b"), PathBuf::from("c")],
    };
    assert_eq!(
        uninstall_rep.render_inline(),
        "☀️ Uninstall done. (1 removed, 2 restored)"
    );

    let rule = "────────────────────────────────────────";
    let vinit = VaultInitReport {
        vault_id: "vid-123".into(),
        mnemonic: Some("word1 word2".into()),
        hint: Some("first pet".into()),
    };
    let vinit_raw = vinit.render_inline();
    let vinit_block = vinit_raw
        .split(&format!("{rule}\n"))
        .nth(1)
        .expect("note block delimiter");
    assert!(
        !vinit_block.contains("\x1b["),
        "copyable note block must not contain ANSI escapes: {vinit_block:?}"
    );
    assert!(vinit_raw.contains("\x1b[38;5;12m\x1b[1mHint:\x1b[0m"));
    assert_eq!(
        strip_ansi(&vinit_raw),
        format!(
            concat!(
                "Vault init done. (id: vid-123)\n\n",
                "{rule}\n",
                "Dotler Vault\n\n",
                "Vault ID\n",
                "vid-123\n\n",
                "Password Hint\n",
                "first pet\n\n",
                "Recovery Mnemonic\n",
                "word1 word2\n\n",
                "Recover\n",
                "dotler vault recover\n",
                "{rule}\n",
                "Hint: Save the block above to your personal notes and keep the recovery mnemonic private."
            ),
            rule = rule
        )
    );
    let vinit_imp = VaultInitReport {
        vault_id: "vid-123".into(),
        mnemonic: None,
        hint: None,
    };
    assert_eq!(vinit_imp.render_inline(), "Vault init done. (id: vid-123)");

    let vfrom_plain = VaultFromReport {
        vault_id: "vid-123".into(),
        rekeyed_files: 0,
        hint: None,
    };
    assert_eq!(
        vfrom_plain.render_inline(),
        "Vault from done. (id: vid-123)"
    );
    let vfrom_rekeyed = VaultFromReport {
        vault_id: "vid-123".into(),
        rekeyed_files: 2,
        hint: None,
    };
    assert_eq!(
        vfrom_rekeyed.render_inline(),
        "☀️ Vault from done. (id: vid-123, 2 re-keyed)"
    );

    let vrotate = VaultRotateReport {
        status: "password_rotated".into(),
        rotated_repos: vec!["a".into(), "b".into()],
        skipped_repos: vec!["c".into()],
        keyring_updated: true,
        already_synced_repos: vec![],
        vault_id: Some("vid-123".into()),
    };
    assert_eq!(
        vrotate.render_inline(),
        "☀️ Passphrase rotation done. (2 rotated, 1 skipped)"
    );

    let vrotate_rec = VaultRotateRecoveryReport {
        status: "recovery_rotated".into(),
        vault_id: "vid-123".into(),
        rotated_repos: vec!["a".into(), "b".into()],
        skipped_repos: vec!["c".into()],
        new_mnemonic: "alpha beta".into(),
        hint: Some("shared hint".into()),
    };
    assert_eq!(
        strip_ansi(&vrotate_rec.render_inline()),
        format!(
            concat!(
                "☀️ Recovery mnemonic rotation done. (id: vid-123, 2 rotated, 1 skipped)\n\n",
                "{rule}\n",
                "Dotler Vault\n\n",
                "Vault ID\n",
                "vid-123\n\n",
                "Password Hint\n",
                "shared hint\n\n",
                "Recovery Mnemonic\n",
                "alpha beta\n\n",
                "Recover\n",
                "dotler vault recover\n",
                "{rule}\n",
                "Hint: Update your personal notes with the block above; the previous recovery mnemonic is now invalid."
            ),
            rule = rule
        )
    );

    let vrotate_key = VaultRotateKeyReport {
        status: "key_rotated".into(),
        old_vault_id: "vid-old".into(),
        vault_id: "vid-new".into(),
        rotated_repos: vec!["a".into()],
        skipped_repos: vec![],
        rekeyed_files: 3,
        keyring_updated: true,
        new_mnemonic: "gamma delta".into(),
        hint: None,
    };
    assert_eq!(
        strip_ansi(&vrotate_key.render_inline()),
        format!(
            concat!(
                "☀️ Master key rotation done. (id: vid-old -> vid-new, 1 rotated, 3 re-keyed)\n\n",
                "{rule}\n",
                "Dotler Vault\n\n",
                "Vault ID\n",
                "vid-new\n\n",
                "Recovery Mnemonic\n",
                "gamma delta\n\n",
                "Recover\n",
                "dotler vault recover\n",
                "{rule}\n",
                "Hint: Update your personal notes with the block above; the previous recovery mnemonic is now invalid."
            ),
            rule = rule
        )
    );

    let vrec = VaultRecoverReport {
        vault_id: "vid-999".into(),
        status: "recovered".into(),
        new_mnemonic: "new1 new2".into(),
        hint: None,
    };
    assert_eq!(
        strip_ansi(&vrec.render_inline()),
        format!(
            concat!(
                "☀️ Vault recovery done. (id: vid-999)\n\n",
                "{rule}\n",
                "Dotler Vault\n\n",
                "Vault ID\n",
                "vid-999\n\n",
                "Recovery Mnemonic\n",
                "new1 new2\n\n",
                "Recover\n",
                "dotler vault recover\n",
                "{rule}\n",
                "Hint: Update your personal notes with the block above; the previous recovery mnemonic is now invalid."
            ),
            rule = rule
        )
    );

    assert_eq!(
        mk_update("up_to_date", true, "0.1.0", "0.1.0", None).render_inline(),
        "Update check done. (v0.1.0, up to date)"
    );
    assert_eq!(
        mk_update("updated", false, "0.1.0", "0.2.0", None).render_inline(),
        "☀️ Update done. (v0.1.0 -> v0.2.0)"
    );
    assert_eq!(
        strip_ansi(
            &mk_update(
                "managed_by_package_manager",
                false,
                "0.1.0",
                "0.2.0",
                Some("brew upgrade msisdev/tap/dotler")
            )
            .render_inline()
        ),
        "Update delegated to homebrew-tap. (v0.1.0 -> v0.2.0)\nHint: Run 'brew upgrade msisdev/tap/dotler' to update, or 'dotler update --force' to replace the binary directly."
    );
    let migrate_cmd =
        "brew uninstall msisdev/tap/dotler && brew untap msisdev/tap && brew install dotler";
    assert_eq!(
        strip_ansi(
            &mk_update(
                "managed_by_package_manager",
                false,
                "0.2.0",
                "1.0.0",
                Some(migrate_cmd)
            )
            .render_inline()
        ),
        "Update delegated to homebrew-tap. (v0.2.0 -> v1.0.0)\nHint: 'dotler' is now in official homebrew-core! Migrate with 'brew uninstall msisdev/tap/dotler && brew untap msisdev/tap && brew install dotler', or run 'dotler update --force' to replace the binary directly."
    );
}
