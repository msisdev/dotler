//! Interactive CLI observer bridging `engine::observer::CommandObserver` with `tui::*`.

use std::io::Write;
use std::path::Path;

use serde::Serialize;

use crate::cli::args::{
    Cli, GitCloneArgs, GitCommand, GitInstallArgs, GitLsArgs, GitUninstallArgs,
};
use crate::cli::output::{EXIT_SUCCESS, InlineRender, render_success_to};
use crate::config::ConfigError;
use crate::config::local::{LOCAL_CONFIG_FILE, expand_tilde};
use crate::config::state::DotlerLockGuard;
use crate::core::context::CoreContext;
use crate::engine::EngineError;
use crate::engine::observer::{
    CommandObserver, NoopObserver, PlanActionKind, PlanDirection, PlanPreviewEntry,
};
use crate::engine::remote::{
    GroupSelector, run_git_clone, run_git_install, run_git_ls, run_git_uninstall,
};
use crate::tui::confirm::{ConfirmError, ConfirmPrompt, DEFAULT_CONFIRM_TITLE, confirm_proceed_to};
use crate::tui::preview::{BadgeOp, PreviewArrow, PreviewItem, render_preview_to};
use crate::tui::progress::ProgressReporter;

/// Interactive terminal observer bridging `engine::observer::CommandObserver` with `tui::*`.
pub(crate) struct TuiObserver<'a, W: Write> {
    pub(crate) writer: &'a mut W,
    pub(crate) command_name: &'static str,
    pub(crate) view_all: bool,
    pub(crate) yes: bool,
    pub(crate) is_interactive: bool,
    pub(crate) approved: bool,
    pub(crate) progress: Option<ProgressReporter>,
}

impl<'a, W: Write> TuiObserver<'a, W> {
    pub(crate) fn new(
        writer: &'a mut W,
        command_name: &'static str,
        view_all: bool,
        yes: bool,
        is_interactive: bool,
    ) -> Self {
        Self {
            writer,
            command_name,
            view_all,
            yes,
            is_interactive,
            approved: false,
            progress: None,
        }
    }
}

/// Configuration options controlling observer mode and TUI prompts.
pub(crate) struct ObserverOptions {
    pub(crate) command_name: &'static str,
    pub(crate) json_mode: bool,
    pub(crate) view_all: bool,
    pub(crate) yes: bool,
    pub(crate) is_interactive: bool,
}

impl ObserverOptions {
    pub(crate) fn from_cli(
        command_name: &'static str,
        cli: &Cli,
        view_all: bool,
        yes: bool,
        is_interactive: bool,
    ) -> Self {
        Self {
            command_name,
            json_mode: cli.json,
            view_all,
            yes,
            is_interactive,
        }
    }
}

pub(crate) fn map_badge(kind: PlanActionKind) -> BadgeOp {
    match kind {
        PlanActionKind::Okay => BadgeOp::Okay,
        PlanActionKind::Skip => BadgeOp::Skip,
        PlanActionKind::Create => BadgeOp::Create,
        PlanActionKind::Overwrite => BadgeOp::Overwrite,
        PlanActionKind::Delete => BadgeOp::Delete,
        PlanActionKind::Untrack => BadgeOp::Untrack,
    }
}

pub(crate) fn map_arrow(dir: PlanDirection) -> PreviewArrow {
    match dir {
        PlanDirection::PlainToRepo => PreviewArrow::PlainToRepo,
        PlanDirection::EncryptToRepo => PreviewArrow::EncryptToRepo,
        PlanDirection::PlainToOs => PreviewArrow::PlainToOs,
        PlanDirection::DecryptToOs => PreviewArrow::DecryptToOs,
        PlanDirection::DecryptInRepo => PreviewArrow::DecryptInRepo,
    }
}

impl<W: Write> CommandObserver for TuiObserver<'_, W> {
    fn confirm_plan(
        &mut self,
        entries: &[PlanPreviewEntry],
        dry_run: bool,
    ) -> Result<bool, EngineError> {
        let items: Vec<PreviewItem> = entries
            .iter()
            .map(|e| PreviewItem {
                group_name: e.group_name.clone(),
                os_path: e.os_path.clone(),
                os_op: map_badge(e.os_action),
                repo_path: e.repo_path.clone(),
                repo_op: map_badge(e.repo_action),
                arrow: map_arrow(e.direction),
            })
            .collect();

        let counts = render_preview_to(self.writer, &items, self.view_all)?;
        let total_updates = counts.total_updates();
        if total_updates == 0 || dry_run {
            return Ok(false);
        }

        if self.yes {
            self.approved = true;
            self.progress = Some(ProgressReporter::new(total_updates, self.is_interactive));
            return Ok(true);
        }

        if !self.is_interactive && !ConfirmPrompt::has_mock_or_env_input() {
            return Err(EngineError::NonInteractiveConfirmationRequired {
                command: self.command_name.to_string(),
            });
        }

        let approved = match confirm_proceed_to(self.writer, DEFAULT_CONFIRM_TITLE) {
            Ok(val) => val,
            Err(ConfirmError::NonTtyError) => {
                return Err(EngineError::NonInteractiveConfirmationRequired {
                    command: self.command_name.to_string(),
                });
            }
            Err(ConfirmError::TerminalIoError(e)) => return Err(EngineError::Io(e)),
        };

        if approved {
            self.approved = true;
            self.progress = Some(ProgressReporter::new(total_updates, self.is_interactive));
        }

        Ok(approved)
    }

    fn on_file_progress(
        &mut self,
        group_name: &str,
        group_base_path: &Path,
        relative_path: &str,
        file_size: Option<u64>,
    ) {
        if let Some(ref mut prog) = self.progress {
            let _ = prog.inc_to(
                self.writer,
                group_name,
                group_base_path,
                relative_path,
                file_size,
            );
        }
    }

    fn finish_progress(&mut self) {
        if let Some(ref mut prog) = self.progress {
            if prog.interactive {
                let _ = prog.finish_to(self.writer);
            } else if prog.total > 0 {
                let _ = writeln!(self.writer, "{}", prog.format_done_line());
            }
        }
    }
}

/// Runs an engine workflow with either a silent `NoopObserver` (JSON) or `TuiObserver` (interactive).
pub(crate) fn execute_with_observer<W, R, O, F>(
    stdout: &mut W,
    opts: ObserverOptions,
    op: F,
    to_render: impl FnOnce(R) -> O,
) -> Result<i32, EngineError>
where
    W: Write,
    O: Serialize + InlineRender,
    F: FnOnce(&mut dyn CommandObserver) -> Result<R, EngineError>,
{
    if opts.json_mode {
        let mut obs = NoopObserver;
        let report = op(&mut obs)?;
        return Ok(render_success_to(
            stdout,
            opts.command_name,
            &to_render(report),
            true,
        ));
    }

    let mut obs = TuiObserver::new(
        stdout,
        opts.command_name,
        opts.view_all,
        opts.yes,
        opts.is_interactive,
    );
    let report = op(&mut obs)?;
    let approved = obs.approved;
    if approved {
        render_success_to(stdout, opts.command_name, &to_render(report), false);
    }
    Ok(EXIT_SUCCESS)
}

fn derive_clone_repo_name(clone_url: &str) -> &str {
    clone_url
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .rsplit('/')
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn observer_dry_run_never_approves_or_mutates() {
        let mut out = Vec::new();
        let mut obs = TuiObserver::new(&mut out, "import", false, true, true);
        let entry = PlanPreviewEntry {
            group_name: "shell".to_string(),
            os_path: PathBuf::from("/tmp/.bashrc"),
            os_action: PlanActionKind::Okay,
            repo_path: PathBuf::from("/tmp/repo/.bashrc"),
            repo_action: PlanActionKind::Create,
            direction: PlanDirection::PlainToRepo,
        };
        assert!(!obs.confirm_plan(&[entry], true).unwrap());
        assert!(!obs.approved);
        assert_eq!(map_badge(PlanActionKind::Create), BadgeOp::Create);
        assert_eq!(
            map_arrow(PlanDirection::DecryptToOs),
            PreviewArrow::DecryptToOs
        );
    }

    #[test]
    fn test_derive_clone_repo_name_handles_urls_and_suffixes() {
        assert_eq!(
            derive_clone_repo_name("https://github.com/alice/my-dots.git"),
            "my-dots"
        );
        assert_eq!(
            derive_clone_repo_name("https://github.com/alice/my-dots/"),
            "my-dots"
        );
        assert_eq!(
            derive_clone_repo_name("https://example.com/"),
            "example.com"
        );
        assert_eq!(derive_clone_repo_name(""), "dotfiles");
    }

    #[test]
    fn observer_non_tty_yes_emits_no_ansi_cursor_escapes() {
        let mut out = Vec::new();
        let mut obs = TuiObserver::new(&mut out, "import", false, true, false);
        let entry = PlanPreviewEntry {
            group_name: "shell".to_string(),
            os_path: PathBuf::from("/tmp/.bashrc"),
            os_action: PlanActionKind::Okay,
            repo_path: PathBuf::from("/tmp/repo/.bashrc"),
            repo_action: PlanActionKind::Create,
            direction: PlanDirection::PlainToRepo,
        };
        assert!(obs.confirm_plan(&[entry], false).unwrap());
        assert!(obs.approved);
        obs.on_file_progress("shell", Path::new("/tmp"), ".bashrc", Some(42));
        obs.finish_progress();

        let rendered = String::from_utf8(out).unwrap();
        assert!(
            !rendered.contains("\x1b[1A")
                && !rendered.contains("\x1b[2K")
                && !rendered.contains('\r'),
            "non-TTY -y must not emit ANSI cursor escapes: {rendered:?}"
        );
        let plain = crate::cli::render::tests::strip_ansi(&rendered);
        assert!(plain.contains("1/1  Done"), "plain:\n{plain}");
    }

    #[test]
    fn test_git_clone_rejects_global_device_override_with_hint() {
        use crate::cli::args::Command;
        let tmp = tempfile::tempdir().unwrap();
        let lock_res = crate::config::state::get_lock(tmp.path().join("dotler.lock"));
        let lock_guard = lock_res.get().unwrap();
        let cli = Cli {
            json: true,
            device: Some("laptop".to_string()),
            repo: None,
            dry_run: true,
            verbose: false,
            command: Command::Git {
                command: GitCommand::Clone(GitCloneArgs {
                    url: "gh:alice/dots".to_string(),
                    ..Default::default()
                }),
            },
        };
        let err = handle_git(
            &GitCommand::Clone(GitCloneArgs {
                url: "gh:alice/dots".to_string(),
                ..Default::default()
            }),
            &cli,
            false,
            &mut Vec::new(),
            lock_guard,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            EngineError::Config(ConfigError::UnknownField { ref field, ref hint })
                if field == "--device" && hint.contains("dotler git clone")
        ));
    }
}
