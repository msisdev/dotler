use super::*;

#[test]
fn test_parse_tidy_purge_and_reject_removed_flags() {
    let default_cli = Cli::try_parse_from(["dotler", "tidy"]).expect("bare tidy must parse");
    assert!(matches!(default_cli.command, Command::Tidy(a) if !a.purge));

    let purge_cli = Cli::try_parse_from(["dotler", "tidy", "--purge"]).unwrap();
    assert!(matches!(purge_cli.command, Command::Tidy(a) if a.purge));

    assert!(Cli::try_parse_from(["dotler", "tidy", "--rm"]).is_err());
    assert!(Cli::try_parse_from(["dotler", "tidy", "--keep"]).is_err());
}

#[test]
fn test_parse_6_mutating_commands_yes_all_dry_run_flags() {
    let imp = Cli::try_parse_from(["dotler", "import", "-y", "-a", "--dry-run"]).unwrap();
    assert!(imp.dry_run && matches!(imp.command, Command::Import(a) if a.yes && a.all));

    let exp = Cli::try_parse_from(["dotler", "export", "-y", "-a", "--dry-run", "-f"]).unwrap();
    assert!(exp.dry_run && matches!(exp.command, Command::Export(a) if a.yes && a.all && a.force));

    let tidy = Cli::try_parse_from(["dotler", "tidy", "-y", "-a", "--dry-run", "--purge"]).unwrap();
    assert!(tidy.dry_run && matches!(tidy.command, Command::Tidy(a) if a.yes && a.all && a.purge));

    let clone =
        Cli::try_parse_from(["dotler", "git", "clone", "gh:u/r", "-y", "-a", "--dry-run"]).unwrap();
    assert!(
        clone.dry_run
            && matches!(clone.command, Command::Git { command: GitCommand::Clone(a) } if a.yes && a.all)
    );

    let install = Cli::try_parse_from([
        "dotler",
        "git",
        "install",
        "gh:u/r",
        "nvim",
        "-y",
        "-a",
        "--dry-run",
    ])
    .unwrap();
    assert!(
        install.dry_run
            && matches!(install.command, Command::Git { command: GitCommand::Install(a) } if a.yes && a.all)
    );

    let uninstall =
        Cli::try_parse_from(["dotler", "git", "uninstall", "-y", "-a", "--dry-run"]).unwrap();
    assert!(
        uninstall.dry_run
            && matches!(uninstall.command, Command::Git { command: GitCommand::Uninstall(a) } if a.yes && a.all)
    );
}

#[test]
fn test_parse_11_subcommands_syntax() {
    for argv in [
        vec!["dotler", "init"],
        vec!["dotler", "git", "ls", "gh:user/dot"],
        vec!["dotler", "check"],
        vec!["dotler", "check", "shell", "nvim"],
        vec!["dotler", "status"],
        vec!["dotler", "status", "shell", "nvim"],
        vec!["dotler", "import"],
        vec!["dotler", "export"],
        vec!["dotler", "tidy"],
        vec!["dotler", "vault", "init"],
        vec!["dotler", "vault", "ls"],
        vec!["dotler", "vault", "from", "file", "main"],
        vec!["dotler", "vault", "rotate", "password"],
        vec!["dotler", "vault", "rotate", "recovery"],
        vec!["dotler", "vault", "rotate", "key"],
        vec!["dotler", "ai"],
        vec!["dotler", "mcp"],
        vec!["dotler", "update"],
    ] {
        assert!(Cli::try_parse_from(&argv).is_ok(), "failed: {argv:?}");
    }

    let parsed = Cli::try_parse_from([
        "dotler",
        "update",
        "--check",
        "--version",
        "v0.3.0",
        "--force",
        "-y",
    ])
    .expect("dotler update flags must parse");
    match parsed.command {
        Command::Update(u) => {
            assert!(u.check && u.force && u.yes);
            assert_eq!(u.version.as_deref(), Some("v0.3.0"));
        }
        other => panic!("Unexpected command: {other:?}"),
    }
}

#[test]
fn test_vault_from_subcommands_parsing() {
    let g = Cli::try_parse_from([
        "dotler",
        "vault",
        "from",
        "git",
        "github:user/dots",
        "--password-stdin",
        "--hint",
        "work",
    ])
    .unwrap();
    assert!(matches!(
        g.command,
        Command::Vault {
            command: VaultCommand::From {
                command: VaultFromCommand::Git(a)
            }
        } if a.source == "github:user/dots" && a.password_stdin && a.hint.as_deref() == Some("work")
    ));

    let u = Cli::try_parse_from([
        "dotler",
        "vault",
        "from",
        "url",
        "https://example.com/vault.json",
    ])
    .unwrap();
    assert!(matches!(
        u.command,
        Command::Vault {
            command: VaultCommand::From {
                command: VaultFromCommand::Url(a)
            }
        } if a.source == "https://example.com/vault.json" && !a.password_stdin && a.hint.is_none()
    ));

    let f = Cli::try_parse_from(["dotler", "vault", "from", "file", "main"]).unwrap();
    assert!(matches!(
        f.command,
        Command::Vault {
            command: VaultCommand::From {
                command: VaultFromCommand::File(a)
            }
        } if a.source == "main"
    ));

    assert!(Cli::try_parse_from(["dotler", "vault", "from"]).is_err());
    assert!(Cli::try_parse_from(["dotler", "vault", "from", "file"]).is_err());
    assert!(Cli::try_parse_from(["dotler", "vault", "import"]).is_err());
    assert!(Cli::try_parse_from(["dotler", "vault", "import", "--file", "main"]).is_err());
    assert!(Cli::try_parse_from(["dotler", "vault", "init", "--git", "gh:u/r"]).is_err());
    assert!(Cli::try_parse_from(["dotler", "vault", "init", "--file", "main"]).is_err());
}

#[test]
fn test_reject_removed_commands_and_group_flags() {
    assert!(Cli::try_parse_from(["dotler", "key", "ls"]).is_err());
    assert!(Cli::try_parse_from(["dotler", "key", "set"]).is_err());
    assert!(Cli::try_parse_from(["dotler", "key", "del"]).is_err());
    assert!(Cli::try_parse_from(["dotler", "vault", "set"]).is_err());
    assert!(Cli::try_parse_from(["dotler", "vault", "del"]).is_err());
    assert!(Cli::try_parse_from(["dotler", "vault", "passwd"]).is_err());
    assert!(Cli::try_parse_from(["dotler", "vault", "rotate"]).is_err());
    assert!(Cli::try_parse_from(["dotler", "check", "-g", "shell"]).is_err());
    assert!(Cli::try_parse_from(["dotler", "status", "-g", "shell"]).is_err());
    assert!(Cli::try_parse_from(["dotler", "import", "-g", "shell"]).is_err());
    assert!(Cli::try_parse_from(["dotler", "export", "-g", "shell"]).is_err());
    assert!(Cli::try_parse_from(["dotler", "tidy", "-g", "shell"]).is_err());
}

#[test]
fn test_vault_rotate_subcommands_parsing() {
    let p = Cli::try_parse_from([
        "dotler",
        "vault",
        "rotate",
        "password",
        "--password-stdin",
        "--hint",
        "new-hint",
    ])
    .expect("vault rotate password must parse");
    match p.command {
        Command::Vault {
            command:
                VaultCommand::Rotate {
                    command: VaultRotateCommand::Password(a),
                },
        } => {
            assert!(a.password_stdin);
            assert_eq!(a.hint.as_deref(), Some("new-hint"));
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let r = Cli::try_parse_from(["dotler", "vault", "rotate", "recovery", "--password-stdin"])
        .expect("vault rotate recovery must parse");
    match r.command {
        Command::Vault {
            command:
                VaultCommand::Rotate {
                    command: VaultRotateCommand::Recovery(a),
                },
        } => {
            assert!(a.password_stdin);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let k = Cli::try_parse_from([
        "dotler",
        "vault",
        "rotate",
        "key",
        "--password-stdin",
        "--hint",
        "fresh-key",
    ])
    .expect("vault rotate key must parse");
    match k.command {
        Command::Vault {
            command:
                VaultCommand::Rotate {
                    command: VaultRotateCommand::Key(a),
                },
        } => {
            assert!(a.password_stdin);
            assert_eq!(a.hint.as_deref(), Some("fresh-key"));
        }
        other => panic!("unexpected command: {other:?}"),
    }

    assert!(Cli::try_parse_from(["dotler", "vault", "rotate", "recovery", "--hint", "x"]).is_err());
}

#[test]
fn test_parse_skip_encrypted_flag() {
    let status = Cli::try_parse_from(["dotler", "status", "--skip-encrypted"]).unwrap();
    assert!(matches!(status.command, Command::Status(a) if a.skip_encrypted));

    let imp = Cli::try_parse_from(["dotler", "import", "shell", "--skip-encrypted"]).unwrap();
    assert!(
        matches!(imp.command, Command::Import(a) if a.skip_encrypted && a.groups == vec!["shell"])
    );

    let exp = Cli::try_parse_from(["dotler", "export", "--skip-encrypted"]).unwrap();
    assert!(matches!(exp.command, Command::Export(a) if a.skip_encrypted));

    let tidy = Cli::try_parse_from(["dotler", "tidy", "--skip-encrypted", "--purge"]).unwrap();
    assert!(matches!(tidy.command, Command::Tidy(a) if a.skip_encrypted && a.purge));
}

#[test]
fn test_git_install_single_path_override_and_reject_duplicate() {
    let single = Cli::try_parse_from([
        "dotler",
        "git",
        "install",
        "gh:u/r",
        "nvim",
        "-p",
        "~/custom/nvim",
    ])
    .unwrap();
    assert!(matches!(
        single.command,
        Command::Git {
            command: GitCommand::Install(ref a)
        } if a.path.as_deref() == Some(std::path::Path::new("~/custom/nvim"))
    ));

    // Passing -p twice must fail instead of silently dropping the second override
    assert!(
        Cli::try_parse_from([
            "dotler", "git", "install", "gh:u/r", "nvim", "-p", "~/first", "-p", "~/second",
        ])
        .is_err()
    );
}
