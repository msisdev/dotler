use super::*;
use crate::crypto::keyring::MockKeyringGuard;
use std::ffi::OsString;
use std::fs;
use std::path::Path;

struct HomeEnvGuard {
    prev_home: Option<OsString>,
    prev_userprofile: Option<OsString>,
}

impl HomeEnvGuard {
    fn set(path: &Path) -> Self {
        let prev_home = std::env::var_os("HOME");
        let prev_userprofile = std::env::var_os("USERPROFILE");
        unsafe {
            std::env::set_var("HOME", path);
            std::env::set_var("USERPROFILE", path);
        }
        Self {
            prev_home,
            prev_userprofile,
        }
    }
}

impl Drop for HomeEnvGuard {
    fn drop(&mut self) {
        match &self.prev_home {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        match &self.prev_userprofile {
            Some(v) => unsafe { std::env::set_var("USERPROFILE", v) },
            None => unsafe { std::env::remove_var("USERPROFILE") },
        }
    }
}

fn make_cli(command: Command, json: bool, dry_run: bool) -> Cli {
    Cli {
        json,
        device: None,
        repo: None,
        dry_run,
        command,
    }
}

#[test]
fn test_dispatch_init_check_status_and_ai_json() {
    let _mock = MockKeyringGuard::new();
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let repo_dir = home_dir.join("dotfiles");
    fs::create_dir_all(&repo_dir).unwrap();
    let _home = HomeEnvGuard::set(&home_dir);

    let init_cli = make_cli(
        Command::Init(InitArgs {
            label: Some("main".to_string()),
            device: Some("devbox".to_string()),
            repo_path: Some(repo_dir.clone()),
            password_stdin: false,
        }),
        true,
        false,
    );
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = dispatch(&init_cli, false, &mut out, &mut err).unwrap();
    assert_eq!(code, EXIT_SUCCESS);
    let init_json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(init_json["ok"], true);
    assert_eq!(init_json["command"], "init");
    assert_eq!(init_json["data"]["label"], "main");
    assert!(repo_dir.join("dotler.toml").is_file());

    fs::create_dir_all(repo_dir.join("shell")).unwrap();
    fs::write(
        repo_dir.join("dotler.toml"),
        "[shell]\nos-nux = \"~/.config/shell\"\nos-mac = \"~/.config/shell\"\nos-win = \"~/.config/shell\"\nfiles = \"+ *\"\n",
    )
    .unwrap();

    let check_cli = make_cli(
        Command::Check(CheckArgs {
            groups: vec!["shell".to_string()],
        }),
        true,
        false,
    );
    let (mut check_out, mut check_err) = (Vec::new(), Vec::new());
    assert_eq!(
        dispatch(&check_cli, false, &mut check_out, &mut check_err).unwrap(),
        EXIT_SUCCESS
    );
    let check_json: serde_json::Value = serde_json::from_slice(&check_out).unwrap();
    assert_eq!(check_json["command"], "check");
    assert_eq!(check_json["data"]["groups_checked"], 1);

    let status_cli = make_cli(Command::Status(StatusArgs::default()), true, false);
    let (mut status_out, mut status_err) = (Vec::new(), Vec::new());
    assert_eq!(
        dispatch(&status_cli, false, &mut status_out, &mut status_err).unwrap(),
        EXIT_SUCCESS
    );
    let status_json: serde_json::Value = serde_json::from_slice(&status_out).unwrap();
    assert_eq!(status_json["command"], "status");
    assert!(status_json["data"].is_array());

    let ai_cli = make_cli(Command::Ai(AiArgs::default()), true, false);
    let (mut ai_out, mut ai_err) = (Vec::new(), Vec::new());
    assert_eq!(
        dispatch(&ai_cli, false, &mut ai_out, &mut ai_err).unwrap(),
        EXIT_SUCCESS
    );
    let ai_json: serde_json::Value = serde_json::from_slice(&ai_out).unwrap();
    assert_eq!(ai_json["command"], "ai");
    assert!(
        ai_json["data"]
            .as_str()
            .is_some_and(|s| s.contains("dotler"))
    );
}

#[test]
fn test_dispatch_import_export_tidy_dry_run_and_json_reports() {
    let _mock = MockKeyringGuard::new();
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let repo_dir = home_dir.join("dotfiles");
    let os_shell = home_dir.join(".config/shell");
    fs::create_dir_all(repo_dir.join("shell")).unwrap();
    fs::create_dir_all(&os_shell).unwrap();
    fs::write(os_shell.join("rc"), b"export PATH=$PATH\n").unwrap();
    let _home = HomeEnvGuard::set(&home_dir);

    let init_cli = make_cli(
        Command::Init(InitArgs {
            label: Some("main".to_string()),
            device: Some("devbox".to_string()),
            repo_path: Some(repo_dir.clone()),
            password_stdin: false,
        }),
        true,
        false,
    );
    dispatch(&init_cli, false, &mut Vec::new(), &mut Vec::new()).unwrap();
    fs::write(
        repo_dir.join("dotler.toml"),
        "[shell]\nos-nux = \"~/.config/shell\"\nos-mac = \"~/.config/shell\"\nos-win = \"~/.config/shell\"\nfiles = \"+ *\"\n",
    )
    .unwrap();

    let imp_dry = make_cli(
        Command::Import(ImportArgs {
            yes: true,
            ..Default::default()
        }),
        true,
        true,
    );
    dispatch(&imp_dry, false, &mut Vec::new(), &mut Vec::new()).unwrap();
    assert!(!repo_dir.join("shell/rc").exists());

    let imp_cli = make_cli(
        Command::Import(ImportArgs {
            yes: true,
            ..Default::default()
        }),
        true,
        false,
    );
    dispatch(&imp_cli, false, &mut Vec::new(), &mut Vec::new()).unwrap();
    assert!(repo_dir.join("shell/rc").is_file());

    let exp_cli = make_cli(
        Command::Export(ExportArgs {
            yes: true,
            ..Default::default()
        }),
        true,
        false,
    );
    let mut exp_out = Vec::new();
    dispatch(&exp_cli, false, &mut exp_out, &mut Vec::new()).unwrap();
    let exp_json: serde_json::Value = serde_json::from_slice(&exp_out).unwrap();
    assert_eq!(exp_json["command"], "export");
    assert!(exp_json["data"].get("processed").is_some());

    let tidy_cli = make_cli(
        Command::Tidy(TidyArgs {
            yes: true,
            ..Default::default()
        }),
        true,
        false,
    );
    let mut tidy_out = Vec::new();
    dispatch(&tidy_cli, false, &mut tidy_out, &mut Vec::new()).unwrap();
    let tidy_json: serde_json::Value = serde_json::from_slice(&tidy_out).unwrap();
    assert_eq!(tidy_json["command"], "tidy");
    assert!(tidy_json["data"].get("encrypted_in_repo").is_some());
}
