//! Git subcommand argument definitions for `dotler git`.

use std::path::PathBuf;

use clap::{Args, Subcommand};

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
        help = "Custom target directory path override (e.g. ~/custom/path)"
    )]
    pub path: Option<PathBuf>,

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
