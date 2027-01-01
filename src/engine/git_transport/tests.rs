//! Unit tests for pure-Rust Git HTTP transport, bounded text fetching, and `TempDirGuard`.

use std::fs;
use std::io::{Read, Write};

use super::*;

#[test]
fn test_ureq_git_http_get_and_post_headers_do_not_deadlock() {
    use gix_transport::client::blocking_io::http::{Http, PostBodyDataKind};
    use std::io::BufRead;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            let mut header_end = None;
            while header_end.is_none() {
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
                header_end = req.windows(4).position(|w| w == b"\r\n\r\n");
            }
            if let Some(end) = header_end {
                let header_str = String::from_utf8_lossy(&req[..end]);
                let content_len: usize = header_str
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                let body_start = end + 4;
                while req.len() < body_start + content_len {
                    let n = stream.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&buf[..n]);
                }
            }
            let response = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Type: application/x-git-upload-pack-advertisement\r\n",
                "Cache-Control: no-cache\r\n",
                "X-Custom-Header: value\r\n",
                "Content-Length: 4\r\n",
                "Connection: close\r\n",
                "\r\n",
                "0000"
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.flush().unwrap();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });

    let base_url = format!("http://{addr}/repo.git");
    let get_url = format!("{base_url}/info/refs?service=git-upload-pack");
    let post_url = format!("{base_url}/git-upload-pack");

    let mut http = UreqGitHttp::default();
    let mut get_res = http
        .get(&get_url, &base_url, ["User-Agent: dotler-test"])
        .unwrap();
    let get_headers: Vec<String> = get_res.headers.lines().map(|l| l.unwrap()).collect();
    assert!(
        get_headers
            .iter()
            .any(|h| h.contains("application/x-git-upload-pack-advertisement"))
    );
    let mut get_body = String::new();
    get_res.body.read_to_string(&mut get_body).unwrap();
    assert_eq!(get_body, "0000");

    let mut post_res = http
        .post(
            &post_url,
            &base_url,
            ["Content-Type: application/x-git-upload-pack-request"],
            PostBodyDataKind::BoundedAndFitsIntoMemory,
        )
        .unwrap();
    post_res.post_body.write_all(b"0000").unwrap();
    drop(post_res.post_body);
    let post_headers: Vec<String> = post_res.headers.lines().map(|l| l.unwrap()).collect();
    assert!(
        post_headers
            .iter()
            .any(|h| h.contains("application/x-git-upload-pack-advertisement"))
    );
    let mut post_body = String::new();
    post_res.body.read_to_string(&mut post_body).unwrap();
    assert_eq!(post_body, "0000");

    server.join().unwrap();
}

#[test]
fn temp_dir_guard_cleans_up_on_drop_and_preserves_when_defused() {
    let parent = tempfile::tempdir().unwrap();

    let dropped_path = {
        let guard = TempDirGuard::in_parent(parent.path(), ".dotler-test-").unwrap();
        let p = guard.path().to_path_buf();
        assert!(p.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
        p
    };
    assert!(!dropped_path.exists());

    let defused_path = {
        let mut guard = TempDirGuard::in_parent(parent.path(), ".dotler-keep-").unwrap();
        let p = guard.path().to_path_buf();
        guard.defuse();
        p
    };
    assert!(defused_path.is_dir());
}

#[test]
fn fetch_http_text_reads_file_url_and_rejects_oversized_payload() {
    let tmp = tempfile::tempdir().unwrap();
    let sample = tmp.path().join("dotler.toml");
    fs::write(&sample, "[shell]\nos-nux = \"~\"\nfiles = \"+ .bashrc\"\n").unwrap();
    let url = format!("file://{}", sample.display());

    let text = fetch_http_text(&url, 1024).unwrap();
    assert!(text.contains("[shell]"));

    let err = fetch_http_text(&url, 8).unwrap_err();
    assert_eq!(err.error_code(), "PAYLOAD_EXCEEDED");
}

#[test]
fn ureq_git_http_tracks_redirected_base_url() {
    use gix_transport::client::blocking_io::http::Http;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = std::thread::spawn(move || {
        // First request: 302 redirect from /old.git/... to /new.git/...
        let (mut stream1, _) = listener.accept().unwrap();
        let mut buf = [0u8; 1024];
        let _ = stream1.read(&mut buf);
        let redirect_resp = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{addr}/new.git/info/refs?service=git-upload-pack\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        stream1.write_all(redirect_resp.as_bytes()).unwrap();
        stream1.flush().unwrap();

        // Second request: 200 OK at /new.git/...
        let (mut stream2, _) = listener.accept().unwrap();
        let _ = stream2.read(&mut buf);
        let ok_resp = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: application/x-git-upload-pack-advertisement\r\n",
            "Content-Length: 4\r\n",
            "Connection: close\r\n",
            "\r\n",
            "0000"
        );
        stream2.write_all(ok_resp.as_bytes()).unwrap();
        stream2.flush().unwrap();
    });

    let base_url = format!("http://{addr}/old.git");
    let get_url = format!("{base_url}/info/refs?service=git-upload-pack");
    let mut http = UreqGitHttp::default();
    let mut res = http
        .get(&get_url, &base_url, ["User-Agent: dotler-test"])
        .unwrap();
    let mut body = String::new();
    res.body.read_to_string(&mut body).unwrap();
    assert_eq!(body, "0000");
    assert_eq!(
        http.redirected_base_url().as_deref(),
        Some(format!("http://{addr}/new.git").as_str())
    );
    server.join().unwrap();
}

#[test]
fn clone_shallow_rejects_git_symlink_entries_and_fetch_file_honors_branch() {
    use std::process::Command;

    let tmp = tempfile::tempdir().unwrap();
    let wt = tmp.path().join("wt");
    fs::create_dir_all(&wt).unwrap();
    let run = |args: &[&str]| {
        let st = Command::new("git")
            .args(args)
            .current_dir(&wt)
            .status()
            .unwrap();
        assert!(st.success(), "git {:?} failed", args);
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Tester"]);
    run(&["config", "user.email", "test@dotler.dev"]);
    fs::write(
        wt.join("dotler.toml"),
        "[main_grp]\nos-nux = \"~\"\nfiles = \"+ a\"\n",
    )
    .unwrap();
    run(&["add", "."]);
    run(&["commit", "-m", "main"]);

    run(&["checkout", "-b", "feature"]);
    fs::write(
        wt.join("dotler.toml"),
        "[feature_grp]\nos-nux = \"~\"\nfiles = \"+ b\"\n",
    )
    .unwrap();
    run(&["add", "."]);
    run(&["commit", "-m", "feature"]);

    // Checkout main again so working tree differs from `feature` branch.
    run(&["checkout", "main"]);

    // `fetch_file_shallow` with explicit branch must read `feature`, not working tree (`main`).
    let feature_bytes =
        GitRunner::fetch_file_shallow(wt.to_str().unwrap(), Some("feature"), "dotler.toml", 4096)
            .unwrap();
    assert!(
        String::from_utf8(feature_bytes)
            .unwrap()
            .contains("[feature_grp]")
    );

    // Add a symlink object directly to git index (`120000`) so the test works on any OS.
    let blob_out = Command::new("git")
        .args(["hash-object", "-w", "--stdin"])
        .current_dir(&wt)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(b"/etc/passwd")
                .unwrap();
            child.wait_with_output()
        })
        .unwrap();
    assert!(blob_out.status.success());
    let oid = String::from_utf8(blob_out.stdout)
        .unwrap()
        .trim()
        .to_string();
    run(&[
        "update-index",
        "--add",
        "--cacheinfo",
        &format!("120000,{oid},evil_link"),
    ]);
    run(&["commit", "-m", "add symlink"]);

    let dest = tmp.path().join("cloned");
    let err = GitRunner::clone_shallow(wt.to_str().unwrap(), Some("main"), &dest).unwrap_err();
    assert_eq!(err.error_code(), "SECURITY_BLOCKED");
    assert!(!dest.join("evil_link").exists());
}

#[test]
fn clone_shallow_remote_http_succeeds_without_host_gitconfig_committer() {
    use std::net::TcpListener;
    use std::process::{Command, Stdio};

    let tmp = tempfile::tempdir().unwrap();
    let wt = tmp.path().join("wt");
    let bare = tmp.path().join("remote.git");
    fs::create_dir_all(&wt).unwrap();

    let run = |args: &[&str], dir: &std::path::Path| {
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
    fs::write(
        wt.join("dotler.toml"),
        "[shell]\ndefault = \"~\"\nfiles = \"+ hello.conf\"\n",
    )
    .unwrap();
    fs::create_dir_all(wt.join("shell")).unwrap();
    fs::write(wt.join("shell").join("hello.conf"), "hello = true\n").unwrap();
    run(&["add", "."], &wt);
    run(&["commit", "-m", "initial"], &wt);
    run(
        &[
            "clone",
            "--bare",
            wt.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
        tmp.path(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let bare_srv = bare.clone();
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done_srv = std::sync::Arc::clone(&done);

    let server = std::thread::spawn(move || {
        while !done_srv.load(std::sync::atomic::Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if done_srv.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            let mut header_end = None;
            while header_end.is_none() {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
                header_end = req.windows(4).position(|w| w == b"\r\n\r\n");
            }
            let Some(end) = header_end else {
                continue;
            };
            let header_str = String::from_utf8_lossy(&req[..end]).to_string();
            let first_line = header_str.lines().next().unwrap_or("");
            let content_len: usize = header_str
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())
                        .flatten()
                })
                .unwrap_or(0);
            let git_protocol = header_str.lines().find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("git-protocol")
                    .then(|| v.trim().to_string())
            });

            let body_start = end + 4;
            while req.len() < body_start + content_len {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
            }
            let req_body = &req[body_start..body_start + content_len];

            let (content_type, resp_body) = if first_line.starts_with("GET ") {
                let mut cmd = Command::new("git");
                cmd.args([
                    "upload-pack",
                    "--stateless-rpc",
                    "--advertise-refs",
                    bare_srv.to_str().unwrap(),
                ]);
                if let Some(proto) = &git_protocol {
                    cmd.env("GIT_PROTOCOL", proto);
                }
                let out = cmd.output().unwrap();
                assert!(
                    out.status.success(),
                    "git upload-pack --advertise-refs failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                let mut payload = b"001e# service=git-upload-pack\n0000".to_vec();
                payload.extend_from_slice(&out.stdout);
                ("application/x-git-upload-pack-advertisement", payload)
            } else {
                let mut cmd = Command::new("git");
                cmd.args(["upload-pack", "--stateless-rpc", bare_srv.to_str().unwrap()])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                if let Some(proto) = &git_protocol {
                    cmd.env("GIT_PROTOCOL", proto);
                }
                let mut child = cmd.spawn().unwrap();
                child.stdin.take().unwrap().write_all(req_body).unwrap();
                let out = child.wait_with_output().unwrap();
                assert!(
                    out.status.success(),
                    "git upload-pack --stateless-rpc failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                ("application/x-git-upload-pack-result", out.stdout)
            };

            let resp_head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            let _ = stream.write_all(resp_head.as_bytes());
            let _ = stream.write_all(&resp_body);
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });

    let http_url = format!("http://{addr}/remote.git");

    // 1. Default HEAD clone without branch
    let dest_head = tmp.path().join("cloned_head");
    GitRunner::clone_shallow(&http_url, None, &dest_head).unwrap();
    assert!(dest_head.join("dotler.toml").is_file());
    assert_eq!(
        fs::read_to_string(dest_head.join("shell").join("hello.conf")).unwrap(),
        "hello = true\n"
    );

    // 2. Explicit branch clone
    let dest_main = tmp.path().join("cloned_main");
    GitRunner::clone_shallow(&http_url, Some("main"), &dest_main).unwrap();
    assert!(dest_main.join("dotler.toml").is_file());
    assert_eq!(
        fs::read_to_string(dest_main.join("shell").join("hello.conf")).unwrap(),
        "hello = true\n"
    );

    done.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = std::net::TcpStream::connect(addr);
    server.join().unwrap();
}
