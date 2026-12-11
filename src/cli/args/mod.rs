//! Command-line argument structures and subcommand definitions powered by `clap`.

#[cfg(test)]
mod tests;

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

    #[arg(
        long = "skip-encrypted",
        help = "Skip encrypted files and vault unlocking, showing only plaintext targets"
    )]
    pub skip_encrypted: bool,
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

    #[arg(
        long = "skip-encrypted",
        help = "Skip encrypted files and vault unlocking, importing only plaintext targets"
    )]
    pub skip_encrypted: bool,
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

    #[arg(
        long = "skip-encrypted",
        help = "Skip encrypted files and vault unlocking, exporting only plaintext targets"
    )]
    pub skip_encrypted: bool,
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

    #[arg(
        long = "skip-encrypted",
        help = "Skip encrypted files and vault unlocking, tidying only plaintext targets"
    )]
    pub skip_encrypted: bool,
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
    #[arg(long = "password-stdin", help = "Read passphrase from standard input")]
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
        help = "Read current passphrase from standard input"
    )]
    pub password_stdin: bool,
}

#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct VaultRotateKeyArgs {
    #[arg(
        long = "password-stdin",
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
