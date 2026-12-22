//! Unit tests for remote Git URL parsing and manifest discovery (`git ls`).

use super::*;

#[test]
fn test_shorthand_prefix_url_normalization() {
    let gh = parse_url("gh:user/repo").unwrap();
    assert_eq!(gh.clone_url, "https://github.com/user/repo.git");
    assert_eq!(gh.subpath, None);

    assert_eq!(
        parse_url("github:user/repo").unwrap().clone_url,
        "https://github.com/user/repo.git"
    );
    assert_eq!(
        parse_url("gl:user/repo").unwrap().clone_url,
        "https://gitlab.com/user/repo.git"
    );
    assert_eq!(
        parse_url("gitlab:user/repo").unwrap().clone_url,
        "https://gitlab.com/user/repo.git"
    );
    assert_eq!(
        parse_url("cb:user/repo").unwrap().clone_url,
        "https://codeberg.org/user/repo.git"
    );
    assert_eq!(
        parse_url("codeberg:user/repo").unwrap().clone_url,
        "https://codeberg.org/user/repo.git"
    );
    assert_eq!(
        parse_url("srht:~user/repo").unwrap().clone_url,
        "https://git.sr.ht/~user/repo"
    );
    assert_eq!(
        parse_url("sourcehut:~user/repo").unwrap().clone_url,
        "https://git.sr.ht/~user/repo"
    );
    assert_eq!(
        parse_url("bb:user/repo").unwrap().clone_url,
        "https://bitbucket.org/user/repo.git"
    );
    assert_eq!(
        parse_url("bitbucket:user/repo").unwrap().clone_url,
        "https://bitbucket.org/user/repo.git"
    );

    assert!(parse_url("").is_err());
    assert!(parse_url("invalid:scheme").is_err());
}

#[test]
fn parse_http_and_gitlab_urls_preserve_sourcehut_and_multilevel_subgroups() {
    let srht_https = parse_url("https://git.sr.ht/~user/repo").unwrap();
    assert_eq!(srht_https.clone_url, "https://git.sr.ht/~user/repo");
    assert_eq!(srht_https.subpath, None);

    let srht_sub = parse_url("https://git.sr.ht/~user/repo/work/dotler.toml").unwrap();
    assert_eq!(srht_sub.clone_url, "https://git.sr.ht/~user/repo");
    assert_eq!(srht_sub.subpath.as_deref(), Some("work"));

    let gl_sub_short = parse_url("gl:org/team/sub/repo/dotler.toml").unwrap();
    assert_eq!(
        gl_sub_short.clone_url,
        "https://gitlab.com/org/team/sub/repo.git"
    );
    assert_eq!(gl_sub_short.subpath.as_deref(), Some(""));

    let gl_sub_https = parse_url("https://gitlab.com/org/team/sub/repo/dotler.toml").unwrap();
    assert_eq!(
        gl_sub_https.clone_url,
        "https://gitlab.com/org/team/sub/repo.git"
    );
    assert_eq!(gl_sub_https.subpath.as_deref(), Some(""));

    let gl_sub_explicit_git =
        parse_url("https://gitlab.com/org/team/sub/repo.git/nested/dotler.toml").unwrap();
    assert_eq!(
        gl_sub_explicit_git.clone_url,
        "https://gitlab.com/org/team/sub/repo.git"
    );
    assert_eq!(gl_sub_explicit_git.subpath.as_deref(), Some("nested"));
}

#[test]
fn test_parse_url_supports_windows_drive_paths_and_file_uris() {
    let win_backslash = parse_url(r"C:\Users\alice\dotfiles").unwrap();
    assert_eq!(win_backslash.clone_url, r"C:\Users\alice\dotfiles");
    assert_eq!(win_backslash.subpath, None);

    let win_forward = parse_url("C:/Users/alice/dotfiles").unwrap();
    assert_eq!(win_forward.clone_url, "C:/Users/alice/dotfiles");
    assert_eq!(win_forward.subpath, None);

    let win_explicit_toml = parse_url(r"C:\Users\alice\dotfiles\dotler.toml").unwrap();
    assert_eq!(win_explicit_toml.clone_url, r"C:\Users\alice\dotfiles");
    assert_eq!(win_explicit_toml.subpath.as_deref(), Some(""));

    let win_file_uri = parse_url("file:///C:/Users/alice/dotfiles").unwrap();
    assert_eq!(win_file_uri.clone_url, "file:///C:/Users/alice/dotfiles");
    assert_eq!(win_file_uri.subpath, None);
}
