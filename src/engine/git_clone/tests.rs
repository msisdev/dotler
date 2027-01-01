//! Unit tests for remote Git staging clone, group selection, and vault re-keying (`git clone`).

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use super::*;
use crate::config::repo::RepoConfig;
use crate::config::state::DotlerLock;
use crate::crypto::vault::{EncryptedFile, init_vault};
use crate::crypto::{ExposeSecret, SecretString};

fn create_test_bare_repo(
    dotler_toml: &str,
    files: &[(&str, &[u8])],
) -> (tempfile::TempDir, String) {
    let tmp = tempfile::tempdir().unwrap();
    let wt = tmp.path().join("wt");
    let bare = tmp.path().join("bare.git");
    fs::create_dir_all(&wt).unwrap();
    let run = |args: &[&str], dir: &Path| {
        let st = Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .unwrap();
        assert!(st.success(), "git {:?} failed", args);
    };
    run(&["init", "-b", "main"], &wt);
    run(&["config", "user.name", "Tester"], &wt);
    run(&["config", "user.email", "test@dotler.dev"], &wt);
    fs::write(wt.join("dotler.toml"), dotler_toml).unwrap();
    for (rel, body) in files {
        let p = wt.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, body).unwrap();
    }
    run(&["add", "."], &wt);
    run(&["commit", "-m", "seed"], &wt);
    run(
        &[
            "clone",
            "--bare",
            wt.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
        tmp.path(),
    );
    (tmp, format!("file://{}", bare.display()))
}

#[test]
fn group_selector_parse_handles_plain_and_aliased_inputs() {
    assert_eq!(
        GroupSelector::parse("shell"),
        GroupSelector {
            remote_group: "shell".to_string(),
            local_alias: None,
        }
    );
    assert_eq!(
        GroupSelector::parse(" nvim : my-nvim "),
        GroupSelector {
            remote_group: "nvim".to_string(),
            local_alias: Some("my-nvim".to_string()),
        }
    );
}

#[test]
fn clone_with_local_config_rejects_outside_home_before_network() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let dotler_dir = home.join(".config").join("dotler");
    fs::create_dir_all(&dotler_dir).unwrap();
    let cfg_path = dotler_dir.join("config.toml");
    let outside_dest = tmp.path().join("outside").join("cloned");

    let lock = DotlerLock::new(dotler_dir.join("dotler.lock"))
        .acquire(Duration::from_millis(500), Duration::from_millis(10))
        .unwrap();
    let url = parse_url("file:///nonexistent/repo.git").unwrap();

    let err = clone_repo(
        &url,
        &[],
        None,
        &outside_dest,
        Some(&cfg_path),
        None,
        None,
        &lock,
    )
    .unwrap_err();
    assert_eq!(err.error_code(), "CONFIG_ERROR");
    assert!(!outside_dest.exists());
}

#[test]
fn clone_repo_inner_with_local_vault_target_rekeys_enc_and_updates_manifest() {
    let _mock = crate::crypto::keyring::MockKeyringGuard::new();
    unsafe {
        std::env::remove_var(crate::crypto::keyring::PASSPHRASE_ENV_VAR);
    }

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let dotler_dir = home.join(".config").join("dotler");
    let clone_dest = home.join("cloned-dots");
    fs::create_dir_all(&dotler_dir).unwrap();

    let pass_local = SecretString::new("local-clone-pass-111".to_string());
    let pass_remote = SecretString::new("remote-clone-pass-222".to_string());
    let (vcfg_local, vkey_local, _) = init_vault(&pass_local).unwrap();
    let (vcfg_remote, vkey_remote, _) = init_vault(&pass_remote).unwrap();

    let cfg_path = dotler_dir.join("config.toml");
    crate::crypto::keyring::OsKeyring::set_for_vault(&vcfg_local.vault_id, &pass_local).unwrap();
    crate::crypto::keyring::OsKeyring::set_for_vault(&vcfg_remote.vault_id, &pass_remote).unwrap();

    let enc_payload = vkey_remote
        .encrypt_file(b"TOKEN=from_remote\n")
        .unwrap()
        .to_bytes();
    let remote_toml = format!(
        "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[sec]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nos-bsd = \"~\"\nfiles = \"+e .token\"\n",
        vcfg_remote.vault_id, vcfg_remote.password_slot, vcfg_remote.recovery_slot
    );
    let (_git_tmp, bare_url) =
        create_test_bare_repo(&remote_toml, &[("sec/.token.e.dotler", &enc_payload)]);

    let lock = DotlerLock::new(dotler_dir.join("dotler.lock"))
        .acquire(Duration::from_millis(500), Duration::from_millis(10))
        .unwrap();
    let url = parse_url(&bare_url).unwrap();
    let mut obs = NoopObserver;
    let req = CloneRequest {
        url: &url,
        selectors: &[],
        branch: None,
        target_dir: &clone_dest,
        local_config_path: Some(&cfg_path),
        remote_vault_key: None,
        local_vault_key: None,
        dry_run: false,
    };
    let rep = clone_repo_inner(
        &req,
        Some(LocalVaultRekeyTarget {
            config: &vcfg_local,
            use_keyring: true,
            is_interactive: false,
        }),
        &lock,
        &mut obs,
    )
    .unwrap();
    assert_eq!(rep.destination, clone_dest);

    let cloned_enc =
        EncryptedFile::from_bytes(&fs::read(clone_dest.join("sec/.token.e.dotler")).unwrap())
            .unwrap();
    assert_eq!(cloned_enc.vault_id, vkey_local.vault_id_bytes());
    assert_eq!(
        vkey_local
            .decrypt_file(&cloned_enc)
            .unwrap()
            .expose_secret(),
        b"TOKEN=from_remote\n"
    );
    let cloned_manifest = RepoConfig::load(&clone_dest.join("dotler.toml")).unwrap();
    assert_eq!(cloned_manifest.vault.unwrap().vault_id, vcfg_local.vault_id);
    let reloaded_cfg = LocalConfig::load(&cfg_path).unwrap();
    assert_eq!(
        reloaded_cfg.repos.get("cloned-dots").map(String::as_str),
        Some("~/cloned-dots")
    );
}

#[test]
fn resolve_selected_pairs_rejects_traversal_dotgit_empty_and_duplicate_aliases() {
    let repo_cfg = RepoConfig::parse(
        "[a]\nos-nux = \"~/.a\"\nfiles = \"+ a.conf\"\n\n[b]\nos-nux = \"~/.b\"\nfiles = \"+ b.conf\"\n",
    )
    .unwrap();

    for bad in [
        "a:../escape",
        "a:sub/dir",
        "a:sub\\dir",
        "a:/abs",
        "a:",
        "a:.git",
        "a:.hidden",
    ] {
        let sel = [GroupSelector::parse(bad)];
        let err = resolve_selected_pairs(&repo_cfg, &sel).unwrap_err();
        assert_eq!(
            err.error_code(),
            "SECURITY_BLOCKED",
            "expected SECURITY_BLOCKED for selector '{bad}', got {err}"
        );
    }

    let dup = [
        GroupSelector::parse("a:shared"),
        GroupSelector::parse("b:shared"),
    ];
    let err = resolve_selected_pairs(&repo_cfg, &dup).unwrap_err();
    assert_eq!(err.error_code(), "CONFIG_ERROR");
}

#[test]
fn clone_supports_chained_and_cyclic_group_renames() {
    let remote_toml = "\
[a]
os-nux = \"~/.a\"
os-mac = \"~/.a\"
os-win = \"~/.a\"
os-bsd = \"~/.a\"
files = \"+ a.conf\"

[b]
os-nux = \"~/.b\"
os-mac = \"~/.b\"
os-win = \"~/.b\"
os-bsd = \"~/.b\"
files = \"+ b.conf\"
";
    let (_git_tmp, bare_url) = create_test_bare_repo(
        remote_toml,
        &[("a/a.conf", b"from-a\n"), ("b/b.conf", b"from-b\n")],
    );

    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("swapped");
    let lock = DotlerLock::new(tmp.path().join("dotler.lock"))
        .acquire(Duration::from_millis(500), Duration::from_millis(10))
        .unwrap();
    let url = parse_url(&bare_url).unwrap();
    let selectors = [GroupSelector::parse("a:b"), GroupSelector::parse("b:a")];

    let rep = clone_repo(&url, &selectors, None, &dest, None, None, None, &lock).unwrap();
    assert_eq!(rep.cloned_groups, vec!["b".to_string(), "a".to_string()]);
    assert_eq!(
        fs::read_to_string(dest.join("b/a.conf")).unwrap(),
        "from-a\n"
    );
    assert_eq!(
        fs::read_to_string(dest.join("a/b.conf")).unwrap(),
        "from-b\n"
    );
    let manifest = RepoConfig::load(&dest.join("dotler.toml")).unwrap();
    assert!(manifest.groups.contains_key("a"));
    assert!(manifest.groups.contains_key("b"));
}
