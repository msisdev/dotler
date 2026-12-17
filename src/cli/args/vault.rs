//! Vault subcommand argument definitions for `dotler vault`.

use clap::{Args, Subcommand};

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
