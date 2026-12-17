//! Command-line argument structures and subcommand definitions powered by `clap`.

mod git;
mod sync;
mod vault;

#[cfg(test)]
mod tests;

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

pub use git::{GitCloneArgs, GitCommand, GitInstallArgs, GitLsArgs, GitUninstallArgs};
pub use sync::{CheckArgs, ExportArgs, ImportArgs, StatusArgs, TidyArgs};
pub use vault::{
    VaultCommand, VaultFromCommand, VaultFromSourceArgs, VaultInitArgs, VaultLsArgs,
    VaultRecoverArgs, VaultRotateCommand, VaultRotateKeyArgs, VaultRotatePasswordArgs,
    VaultRotateRecoveryArgs,
};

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
