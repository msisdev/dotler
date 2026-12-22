use std::path::{Path, PathBuf};

use super::git::derive_clone_repo_name;
use super::*;
use crate::cli::args::{Command, GitCloneArgs, GitCommand};
use crate::config::ConfigError;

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
    assert_eq!(
        derive_clone_repo_name(r"file://C:\Users\alice\bare_repo.git"),
        "bare_repo"
    );
    assert_eq!(
        derive_clone_repo_name(r"C:\Users\alice\my-dots\"),
        "my-dots"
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
        !rendered.contains("\x1b[1A") && !rendered.contains("\x1b[2K") && !rendered.contains('\r'),
        "non-TTY -y must not emit ANSI cursor escapes: {rendered:?}"
    );
    let plain = crate::cli::render::tests::strip_ansi(&rendered);
    assert!(plain.contains("1/1  Done"), "plain:\n{plain}");
}

#[test]
fn test_git_clone_rejects_global_device_override_with_hint() {
    let tmp = tempfile::tempdir().unwrap();
    let lock_res = crate::config::state::get_lock(tmp.path().join("dotler.lock"));
    let lock_guard = lock_res.get().unwrap();
    let cli = Cli {
        json: true,
        device: Some("laptop".to_string()),
        repo: None,
        dry_run: true,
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
