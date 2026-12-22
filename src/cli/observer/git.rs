//! Git subcommand dispatch (`dotler git <ls|clone|install|uninstall>`) with observer injection.

use std::io::Write;

use super::{ObserverOptions, execute_with_observer};
use crate::cli::args::{
    Cli, GitCloneArgs, GitCommand, GitInstallArgs, GitLsArgs, GitUninstallArgs,
};
use crate::cli::output::render_success_to;
use crate::config::ConfigError;
use crate::config::local::{LOCAL_CONFIG_FILE, expand_tilde};
use crate::config::state::DotlerLockGuard;
use crate::core::context::CoreContext;
use crate::engine::EngineError;
use crate::engine::remote::{
    GroupSelector, run_git_clone, run_git_install, run_git_ls, run_git_uninstall,
};

pub(super) fn derive_clone_repo_name(clone_url: &str) -> &str {
    clone_url
        .trim_end_matches(['/', '\\'])
        .trim_end_matches(".git")
        .rsplit(['/', '\\'])
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or("dotfiles")
}

/// Dispatches `dotler git <ls|clone|install|uninstall>` subcommands with observer injection.
pub(crate) fn handle_git<W: Write>(
    cmd: &GitCommand,
    cli: &Cli,
    is_interactive: bool,
    stdout: &mut W,
    lock: &DotlerLockGuard,
) -> Result<i32, EngineError> {
    match cmd {
        GitCommand::Ls(args) => handle_git_ls(args, cli, stdout, lock),
        GitCommand::Clone(args) => handle_git_clone(args, cli, is_interactive, stdout, lock),
        GitCommand::Install(args) => handle_git_install(args, cli, is_interactive, stdout, lock),
        GitCommand::Uninstall(args) => {
            handle_git_uninstall(args, cli, is_interactive, stdout, lock)
        }
    }
}

fn handle_git_ls<W: Write>(
    args: &GitLsArgs,
    cli: &Cli,
    stdout: &mut W,
    lock: &DotlerLockGuard,
) -> Result<i32, EngineError> {
    let summary = run_git_ls(&args.url, args.branch.as_deref(), lock)?;
    Ok(render_success_to(stdout, "git ls", &summary, cli.json))
}

fn handle_git_clone<W: Write>(
    args: &GitCloneArgs,
    cli: &Cli,
    is_interactive: bool,
    stdout: &mut W,
    lock: &DotlerLockGuard,
) -> Result<i32, EngineError> {
    if cli.device.is_some() {
        return Err(EngineError::Config(ConfigError::UnknownField {
            field: "--device".to_string(),
            hint: "The '--device' flag does not apply to 'dotler git clone' because cloning copies repository groups without deploying to OS paths. Omit '--device' when cloning, then use 'dotler export -d <device>'.".to_string(),
        }));
    }
    let ctx = CoreContext::new(cli.repo.clone(), None, is_interactive);
    let parsed_url = crate::engine::remote::parse_url(&args.url)?;
    let selectors: Vec<GroupSelector> = args
        .groups
        .iter()
        .map(|s| GroupSelector::parse(s))
        .collect();
    let repo_name = derive_clone_repo_name(&parsed_url.clone_url);
    let dest = std::env::current_dir()?.join(repo_name);
    let cfg_path = expand_tilde(LOCAL_CONFIG_FILE);
    let dry_run = cli.dry_run;
    execute_with_observer(
        stdout,
        ObserverOptions::from_cli("git clone", cli, args.all, args.yes, is_interactive),
        |obs| {
            run_git_clone(
                &ctx,
                &args.url,
                &selectors,
                args.branch.as_deref(),
                &dest,
                Some(&cfg_path),
                lock,
                dry_run,
                obs,
            )
        },
        |r| r,
    )
}

fn handle_git_install<W: Write>(
    args: &GitInstallArgs,
    cli: &Cli,
    is_interactive: bool,
    stdout: &mut W,
    lock: &DotlerLockGuard,
) -> Result<i32, EngineError> {
    let dev_override = args.device.clone().or_else(|| cli.device.clone());
    let ctx = CoreContext::new(cli.repo.clone(), dev_override, is_interactive);
    let override_path = args.path.as_deref();
    let dry_run = cli.dry_run;
    execute_with_observer(
        stdout,
        ObserverOptions::from_cli("git install", cli, args.all, args.yes, is_interactive),
        |obs| {
            run_git_install(
                &ctx,
                &args.url,
                &args.groups,
                override_path,
                args.branch.as_deref(),
                lock,
                dry_run,
                obs,
            )
        },
        |r| r,
    )
}

fn handle_git_uninstall<W: Write>(
    args: &GitUninstallArgs,
    cli: &Cli,
    is_interactive: bool,
    stdout: &mut W,
    lock: &DotlerLockGuard,
) -> Result<i32, EngineError> {
    let ctx = CoreContext::new(cli.repo.clone(), cli.device.clone(), is_interactive);
    let dry_run = cli.dry_run;
    execute_with_observer(
        stdout,
        ObserverOptions::from_cli("git uninstall", cli, args.all, args.yes, is_interactive),
        |obs| run_git_uninstall(&ctx, &args.groups, lock, dry_run, obs),
        |r| r,
    )
}
