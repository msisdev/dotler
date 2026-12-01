//! Command-line argument structures and subcommand definitions powered by `clap`.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

#[derive(Parser, Debug, Clone)]
#[command(
    name = "dotler",
    version,
    about = "Privacy-first, zero-trace dotfile management engine",
    long_about = None
)]
pub struct Cli {
    #[arg(
        short = 'j',
        long = "json",
        global = true,
        help = "Output structured JSON"
    )]
    pub json: bool,

    #[arg(
        short = 'd',
        long = "device",
        global = true,
        help = "Target device profile override"
    )]
    pub device: Option<String>,

    #[arg(
        short = 'r',
        long = "repo",
        global = true,
        help = "Repository label override"
    )]
    pub repo: Option<String>,

    #[arg(
        long = "dry-run",
        global = true,
        help = "Simulate operations without writing changes"
    )]
    pub dry_run: bool,

    #[arg(
        long = "password-file",
        global = true,
        value_name = "PATH",
        help = "Read vault passphrase from an external read-only file (0600/0400, outside dotfile repos)"
    )]
    pub password_file: Option<PathBuf>,

    #[arg(
        short = 'v',
        long = "verbose",
        global = true,
        help = "Enable verbose output"
    )]
    pub verbose: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Initialize a dotler repository and register device/repo in config.toml (run 'dotler ai' for AI context)
    Init(InitArgs),

    /// Remote Git repository operations (ls, clone, install, uninstall)
    Git {
        #[command(subcommand)]
        command: GitCommand,
    },

    /// Validate configuration syntax and path security
    Check(CheckArgs),

    /// Display 3-way synchronization status
    Status(StatusArgs),

    /// Import files from OS into dotfile repository
    Import(ImportArgs),

    /// Export files from dotfile repository to OS
    Export(ExportArgs),

    /// Format conversion (foo <-> foo.dotler.enc / <token>.dotler.fenc) and orphan cleanup
    Tidy(TidyArgs),

    /// Manage repository encryption vault slots and OS keyring readiness
    Vault {
        #[command(subcommand)]
        command: VaultCommand,
    },

    /// Render one-shot AI briefing markdown
    Ai(AiArgs),

    /// Start stdio JSON-RPC 2.0 Model Context Protocol server
    Mcp(McpArgs),

    /// Check for updates or update repository
    Update(UpdateArgs),
}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct InitArgs {
    #[arg(long, help = "Repository label for local registration")]
    pub label: Option<String>,

    #[arg(short, long, help = "Primary device name to register")]
    pub device: Option<String>,

    #[arg(
        long = "repo-path",
        help = "Target directory path for repository initialization"
    )]
    pub repo_path: Option<PathBuf>,

    #[arg(
        long = "password-stdin",
        conflicts_with = "password_file",
        help = "Read passphrase from standard input when registering an existing vault"
    )]
    pub password_stdin: bool,
}

#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum GitCommand {
    /// Inspect remote repository groups and configuration
    Ls(GitLsArgs),

    /// Clone remote repository into local management
    Clone(GitCloneArgs),

    /// Install remote dotfiles with write-ahead backups without cloning
    Install(GitInstallArgs),

    /// Restore backed-up original files and remove installed dotfiles
    Uninstall(GitUninstallArgs),
}

#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct GitLsArgs {
    #[arg(help = "Remote repository URL or shorthand (gh:, gl:, cb:, srht:, bb:)")]
    pub url: String,

    #[arg(short, long, help = "Remote branch name")]
    pub branch: Option<String>,
}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct GitCloneArgs {
    #[arg(help = "Remote repository URL or shorthand")]
    pub url: String,

    #[arg(help = "Groups to clone, with optional alias (e.g. nvim:my-nvim)")]
    pub groups: Vec<String>,

    #[arg(short, long, help = "Remote branch name")]
    pub branch: Option<String>,

    #[arg(short, long, help = "Target device profile for group resolution")]
    pub device: Option<String>,

    #[arg(short = 'y', long = "yes", help = "Skip confirmation prompt")]
    pub yes: bool,

    #[arg(short = 'a', long = "all", help = "Show all files in preview")]
    pub all: bool,
}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct GitInstallArgs {
    #[arg(help = "Remote repository URL or shorthand")]
    pub url: String,

    #[arg(required = true, help = "Groups to install")]
    pub groups: Vec<String>,

    #[arg(
        short,
        long,
        help = "Custom target path override (e.g. group=~/custom/path)"
    )]
    pub path: Vec<String>,

    #[arg(short, long, help = "Remote branch name")]
    pub branch: Option<String>,

    #[arg(short, long, help = "Target device profile for group resolution")]
    pub device: Option<String>,

    #[arg(short = 'y', long = "yes", help = "Skip confirmation prompt")]
    pub yes: bool,

    #[arg(short = 'a', long = "all", help = "Show all files in preview")]
    pub all: bool,
}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct GitUninstallArgs {
    #[arg(help = "Groups to uninstall (all if empty)")]
    pub groups: Vec<String>,

    #[arg(short = 'y', long = "yes", help = "Skip confirmation prompt")]
    pub yes: bool,

    #[arg(short = 'a', long = "all", help = "Show all files in preview")]
    pub all: bool,
}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct CheckArgs {
    #[arg(help = "Positional group names to validate")]
    pub groups: Vec<String>,
}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct StatusArgs {
    #[arg(help = "Positional group names to inspect")]
    pub groups: Vec<String>,
}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct ImportArgs {
    #[arg(help = "Positional group names to import")]
    pub groups: Vec<String>,

    #[arg(short, long, help = "Force overwrite repository files")]
    pub force: bool,

    #[arg(short = 'y', long = "yes", help = "Skip confirmation prompt")]
    pub yes: bool,

    #[arg(short = 'a', long = "all", help = "Show all files in preview")]
    pub all: bool,
}

impl ImportArgs {
    pub fn resolved_groups(&self) -> Vec<String> {
        self.groups.clone()
    }
}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct ExportArgs {
    #[arg(help = "Positional group names to export")]
    pub groups: Vec<String>,

    #[arg(short, long, help = "Force overwrite conflicting OS files")]
    pub force: bool,

    #[arg(short = 'y', long = "yes", help = "Skip confirmation prompt")]
    pub yes: bool,

    #[arg(short = 'a', long = "all", help = "Show all files in preview")]
    pub all: bool,
}

impl ExportArgs {
    pub fn resolved_groups(&self) -> Vec<String> {
        self.groups.clone()
    }
}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct TidyArgs {
    #[arg(help = "Positional group names to tidy")]
    pub groups: Vec<String>,

    #[arg(long, help = "Permanently delete orphaned files from OS filesystem")]
    pub purge: bool,

    #[arg(short = 'y', long = "yes", help = "Skip confirmation prompt")]
    pub yes: bool,

    #[arg(short = 'a', long = "all", help = "Show all files in preview")]
    pub all: bool,
}

impl TidyArgs {
    pub fn resolved_groups(&self) -> Vec<String> {
        self.groups.clone()
    }
}

#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum VaultCommand {
    /// Initialize vault slots and generate 12-word recovery mnemonic
    Init(VaultInitArgs),

    /// List registered repository vaults and OS keyring readiness status
    Ls(VaultLsArgs),

    /// Import existing vault slots from an external source or registered repository
    From {
        #[command(subcommand)]
        command: VaultFromCommand,
    },

    /// Rotate vault password slot, recovery mnemonic slot, or master vault key
    Rotate {
        #[command(subcommand)]
        command: VaultRotateCommand,
    },

    /// Recover vault using 12-word mnemonic and issue new recovery mnemonic
    Recover(VaultRecoverArgs),
}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct VaultLsArgs {}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct VaultInitArgs {
    #[arg(
        long = "password-stdin",
        conflicts_with = "password_file",
        help = "Read passphrase from standard input"
    )]
    pub password_stdin: bool,

    #[arg(long, help = "Optional plaintext password hint stored in dotler.toml")]
    pub hint: Option<String>,
}

#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum VaultFromCommand {
    /// Import existing vault metadata from a local path or registered repository label (TOML or JSON)
    File(VaultFromSourceArgs),

    /// Import existing vault metadata from a remote Git repository
    Git(VaultFromSourceArgs),

    /// Import existing vault metadata via HTTP GET (TOML or JSON)
    Url(VaultFromSourceArgs),
}

impl VaultFromCommand {
    pub fn source_args(&self) -> &VaultFromSourceArgs {
        match self {
            Self::File(a) | Self::Git(a) | Self::Url(a) => a,
        }
    }
}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct VaultFromSourceArgs {
    #[arg(help = "Source path, registered repository label, Git URL/shorthand, or HTTP(S) URL")]
    pub source: String,

    #[arg(
        long = "password-stdin",
        conflicts_with = "password_file",
        help = "Read imported vault passphrase from stdin (export DOTLER_PASSPHRASE for existing vault when re-keying)"
    )]
    pub password_stdin: bool,

    #[arg(long, help = "Optional plaintext password hint stored in dotler.toml")]
    pub hint: Option<String>,
}

#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum VaultRotateCommand {
    /// Rotate password slot across matching repositories without re-encrypting files
    Password(VaultRotatePasswordArgs),

    /// Reissue 12-word recovery mnemonic slot across repositories sharing the active vault_id
    Recovery(VaultRotateRecoveryArgs),

    /// Generate a new master vault key and re-encrypt all encrypted files across sharing repositories
    Key(VaultRotateKeyArgs),
}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct VaultRotatePasswordArgs {
    #[arg(
        long = "password-stdin",
        conflicts_with = "password_file",
        help = "Read new passphrase from standard input"
    )]
    pub password_stdin: bool,

    #[arg(long, help = "Optional plaintext password hint stored in dotler.toml")]
    pub hint: Option<String>,
}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct VaultRotateRecoveryArgs {
    #[arg(
        long = "password-stdin",
        conflicts_with = "password_file",
        help = "Read current passphrase from standard input"
    )]
    pub password_stdin: bool,
}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct VaultRotateKeyArgs {
    #[arg(
        long = "password-stdin",
        conflicts_with = "password_file",
        help = "Read new passphrase from standard input"
    )]
    pub password_stdin: bool,

    #[arg(long, help = "Optional plaintext password hint stored in dotler.toml")]
    pub hint: Option<String>,
}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct VaultRecoverArgs {
    #[arg(long, help = "12-word recovery mnemonic phrase")]
    pub mnemonic: Option<String>,

    #[arg(
        long = "password-stdin",
        conflicts_with = "password_file",
        help = "Read new passphrase from standard input"
    )]
    pub password_stdin: bool,

    #[arg(long, help = "Optional plaintext password hint stored in dotler.toml")]
    pub hint: Option<String>,
}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct AiArgs {}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct McpArgs {}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct UpdateArgs {
    #[arg(long, help = "Check for updates without replacing the executable")]
    pub check: bool,

    #[arg(long, help = "Target release version or tag (e.g. v0.2.0)")]
    pub version: Option<String>,

    #[arg(
        short = 'f',
        long = "force",
        help = "Force binary replacement even if up-to-date or managed by a package manager"
    )]
    pub force: bool,

    #[arg(short = 'y', long = "yes", help = "Skip confirmation prompt")]
    pub yes: bool,
}

#[cfg(test)]
mod tests {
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
        assert!(
            exp.dry_run && matches!(exp.command, Command::Export(a) if a.yes && a.all && a.force)
        );

        let tidy =
            Cli::try_parse_from(["dotler", "tidy", "-y", "-a", "--dry-run", "--purge"]).unwrap();
        assert!(
            tidy.dry_run && matches!(tidy.command, Command::Tidy(a) if a.yes && a.all && a.purge)
        );

        let clone =
            Cli::try_parse_from(["dotler", "git", "clone", "gh:u/r", "-y", "-a", "--dry-run"])
                .unwrap();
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

        assert!(
            Cli::try_parse_from(["dotler", "vault", "rotate", "recovery", "--hint", "x"]).is_err()
        );
    }

    #[test]
    fn test_parse_global_password_file_and_stdin_conflict() {
        let parsed = Cli::try_parse_from([
            "dotler",
            "--password-file",
            "/run/secrets/dotler",
            "export",
            "-y",
        ])
        .expect("global --password-file must parse before subcommand");
        assert_eq!(
            parsed.password_file.as_deref(),
            Some(std::path::Path::new("/run/secrets/dotler"))
        );

        let after_sub = Cli::try_parse_from([
            "dotler",
            "vault",
            "init",
            "--password-file",
            "~/.secrets/dotler.pass",
        ])
        .expect("global --password-file must parse after subcommand");
        assert_eq!(
            after_sub.password_file.as_deref(),
            Some(std::path::Path::new("~/.secrets/dotler.pass"))
        );

        assert!(
            Cli::try_parse_from([
                "dotler",
                "vault",
                "init",
                "--password-file",
                "~/.secrets/dotler.pass",
                "--password-stdin",
            ])
            .is_err(),
            "--password-file and --password-stdin must conflict"
        );
    }
}
