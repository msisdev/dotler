//! Unit tests for pure-Rust Git HTTP transport, bounded text fetching, and `TempDirGuard`.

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
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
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
    fs::write(&sample, "[shell]\nos-nux = \"~\"\nfiles = \".bashrc\"\n").unwrap();
    let url = format!("file://{}", sample.display());

    let text = fetch_http_text(&url, 1024).unwrap();
    assert!(text.contains("[shell]"));

    let err = fetch_http_text(&url, 8).unwrap_err();
    assert_eq!(err.error_code(), "PAYLOAD_EXCEEDED");
}
