//! Sync and inspection subcommand argument definitions (`check`, `status`, `import`, `export`, `tidy`).

use clap::Args;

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
