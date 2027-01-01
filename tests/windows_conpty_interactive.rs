//! Windows ConPTY integration tests verifying real terminal Raw Mode confirmation prompts
//! (`Esc`, `Ctrl+C`, `Backspace` typo correction, `yes`) and Unicode passphrase `*` masking
//! without `DOTLER_TEST_CONFIRM_INPUT` or stdin-pipe bypasses.

#[cfg(windows)]
mod windows_conpty_tests {
    use std::collections::BTreeMap;
    use std::ffi::c_void;
    use std::fs;
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
    const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
    const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
    const PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE: usize = 0x0002_0016;
    const WAIT_OBJECT_0: u32 = 0x0000_0000;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Coord {
        x: i16,
        y: i16,
    }

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        lp_reserved: *mut u16,
        lp_desktop: *mut u16,
        lp_title: *mut u16,
        dw_x: u32,
        dw_y: u32,
        dw_x_size: u32,
        dw_y_size: u32,
        dw_x_count_chars: u32,
        dw_y_count_chars: u32,
        dw_fill_attribute: u32,
        dw_flags: u32,
        w_show_window: u16,
        cb_reserved2: u16,
        lp_reserved2: *mut u8,
        h_std_input: *mut c_void,
        h_std_output: *mut c_void,
        h_std_error: *mut c_void,
    }

    #[repr(C)]
    struct StartupInfoExW {
        startup_info: StartupInfoW,
        lp_attribute_list: *mut c_void,
    }

    #[repr(C)]
    struct ProcessInformation {
        h_process: *mut c_void,
        h_thread: *mut c_void,
        dw_process_id: u32,
        dw_thread_id: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreatePipe(
            h_read_pipe: *mut *mut c_void,
            h_write_pipe: *mut *mut c_void,
            lp_pipe_attributes: *const SecurityAttributes,
            n_size: u32,
        ) -> i32;
        fn CreatePseudoConsole(
            size: Coord,
            h_input: *mut c_void,
            h_output: *mut c_void,
            dw_flags: u32,
            ph_pc: *mut *mut c_void,
        ) -> i32;
        fn ClosePseudoConsole(h_pc: *mut c_void);
        fn InitializeProcThreadAttributeList(
            lp_attribute_list: *mut c_void,
            dw_attribute_count: u32,
            dw_flags: u32,
            lp_size: *mut usize,
        ) -> i32;
        fn UpdateProcThreadAttribute(
            lp_attribute_list: *mut c_void,
            dw_flags: u32,
            attribute: usize,
            lp_value: *mut c_void,
            cb_size: usize,
            lp_previous_value: *mut c_void,
            lp_return_size: *mut usize,
        ) -> i32;
        fn DeleteProcThreadAttributeList(lp_attribute_list: *mut c_void);
        fn CreateProcessW(
            lp_application_name: *const u16,
            lp_command_line: *mut u16,
            lp_process_attributes: *mut c_void,
            lp_thread_attributes: *mut c_void,
            b_inherit_handles: i32,
            dw_creation_flags: u32,
            lp_environment: *const c_void,
            lp_current_directory: *const u16,
            lp_startup_info: *const StartupInfoExW,
            lp_process_information: *mut ProcessInformation,
        ) -> i32;
        fn ReadFile(
            h_file: *mut c_void,
            lp_buffer: *mut u8,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn WriteFile(
            h_file: *mut c_void,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
        fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
        fn TerminateProcess(h_process: *mut c_void, u_exit_code: u32) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    struct PtyStep<'a> {
        wait_for: &'a str,
        send_bytes: &'a [u8],
    }

    struct PtyResult {
        exit_code: u32,
        timed_out: bool,
        raw_output: String,
        plain_output: String,
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn strip_ansi(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let mut chars = input.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                match chars.peek().copied() {
                    Some('[') => {
                        chars.next();
                        for ch in chars.by_ref() {
                            if ('@'..='~').contains(&ch) {
                                break;
                            }
                        }
                    }
                    Some(']') => {
                        chars.next();
                        while let Some(ch) = chars.next() {
                            if ch == '\x07' {
                                break;
                            }
                            if ch == '\x1b' && chars.peek() == Some(&'\\') {
                                chars.next();
                                break;
                            }
                        }
                    }
                    Some(_) => {
                        chars.next();
                    }
                    None => {}
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    fn build_unicode_env_block(overrides: &[(&str, Option<&str>)]) -> Vec<u16> {
        let mut env_map: BTreeMap<String, (String, String)> = BTreeMap::new();
        for (k, v) in std::env::vars() {
            env_map.insert(k.to_ascii_uppercase(), (k, v));
        }
        for (k, v_opt) in overrides {
            let key_upper = k.to_ascii_uppercase();
            match v_opt {
                Some(v) => {
                    env_map.insert(key_upper, ((*k).to_string(), (*v).to_string()));
                }
                None => {
                    env_map.remove(&key_upper);
                }
            }
        }
        let mut block = Vec::new();
        for (_, (k, v)) in env_map {
            block.extend(k.encode_utf16());
            block.push(b'=' as u16);
            block.extend(v.encode_utf16());
            block.push(0);
        }
        block.push(0);
        block
    }

    fn write_all_handle(handle: *mut c_void, data: &[u8]) {
        let mut offset = 0;
        while offset < data.len() {
            let mut written: u32 = 0;
            let ok = unsafe {
                WriteFile(
                    handle,
                    data[offset..].as_ptr(),
                    (data.len() - offset) as u32,
                    &mut written,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 || written == 0 {
                break;
            }
            offset += written as usize;
        }
    }

    fn send_utf8_codepoints(handle: *mut c_void, bytes: &[u8]) {
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            let len = if (b & 0xE0) == 0xC0 {
                2
            } else if (b & 0xF0) == 0xE0 {
                3
            } else if (b & 0xF8) == 0xF0 {
                4
            } else {
                1
            }
            .min(bytes.len() - i);
            write_all_handle(handle, &bytes[i..i + len]);
            i += len;
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn run_conpty(
        args: &str,
        cwd: &Path,
        home_dir: &Path,
        steps: &[PtyStep<'_>],
        timeout: Duration,
    ) -> PtyResult {
        let exe = env!("CARGO_BIN_EXE_dotler");
        let cmd_line = format!("\"{exe}\" {args}");
        let mut cmd_wide = to_wide_null(&cmd_line);
        let cwd_wide = to_wide_null(&cwd.to_string_lossy());
        let home_str = home_dir.to_string_lossy().to_string();
        let env_wide = build_unicode_env_block(&[
            ("HOME", Some(&home_str)),
            ("USERPROFILE", Some(&home_str)),
            ("DOTLER_MOCK_KEYRING", Some("1")),
            ("DOTLER_PASSPHRASE", None),
            ("DOTLER_TEST_CONFIRM_INPUT", None),
        ]);

        let sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: std::ptr::null_mut(),
            b_inherit_handle: 0,
        };

        let mut h_in_read: *mut c_void = std::ptr::null_mut();
        let mut h_in_write: *mut c_void = std::ptr::null_mut();
        let mut h_out_read: *mut c_void = std::ptr::null_mut();
        let mut h_out_write: *mut c_void = std::ptr::null_mut();
        let mut h_pc: *mut c_void = std::ptr::null_mut();

        unsafe {
            assert_ne!(
                CreatePipe(&mut h_in_read, &mut h_in_write, &sa, 0),
                0,
                "CreatePipe(in) failed"
            );
            assert_ne!(
                CreatePipe(&mut h_out_read, &mut h_out_write, &sa, 0),
                0,
                "CreatePipe(out) failed"
            );
            let hr = CreatePseudoConsole(
                Coord { x: 120, y: 30 },
                h_in_read,
                h_out_write,
                0,
                &mut h_pc,
            );
            assert_eq!(hr, 0, "CreatePseudoConsole failed: 0x{hr:08x}");

            let mut attr_size: usize = 0;
            InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut attr_size);
            let mut attr_buf = vec![0u8; attr_size];
            let attr_ptr = attr_buf.as_mut_ptr().cast::<c_void>();
            assert_ne!(
                InitializeProcThreadAttributeList(attr_ptr, 1, 0, &mut attr_size),
                0,
                "InitializeProcThreadAttributeList failed"
            );
            assert_ne!(
                UpdateProcThreadAttribute(
                    attr_ptr,
                    0,
                    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                    h_pc,
                    std::mem::size_of::<*mut c_void>(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                ),
                0,
                "UpdateProcThreadAttribute failed"
            );

            let mut si_ex: StartupInfoExW = std::mem::zeroed();
            si_ex.startup_info.cb = std::mem::size_of::<StartupInfoExW>() as u32;
            si_ex.startup_info.dw_flags = STARTF_USESTDHANDLES;
            si_ex.lp_attribute_list = attr_ptr;

            let mut pi: ProcessInformation = std::mem::zeroed();
            let created = CreateProcessW(
                std::ptr::null(),
                cmd_wide.as_mut_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                env_wide.as_ptr().cast::<c_void>(),
                cwd_wide.as_ptr(),
                &si_ex,
                &mut pi,
            );
            DeleteProcThreadAttributeList(attr_ptr);
            assert_ne!(
                created,
                0,
                "CreateProcessW failed: {}",
                std::io::Error::last_os_error()
            );

            // Close ConPTY-owned pipe ends in parent immediately.
            CloseHandle(h_in_read);
            CloseHandle(h_out_write);

            let raw_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
            let raw_buf_reader = Arc::clone(&raw_buf);
            let out_read_usize = h_out_read as usize;
            let reader_thread = thread::spawn(move || {
                let handle = out_read_usize as *mut c_void;
                let mut chunk = [0u8; 4096];
                loop {
                    let mut read_bytes: u32 = 0;
                    let ok = ReadFile(
                        handle,
                        chunk.as_mut_ptr(),
                        chunk.len() as u32,
                        &mut read_bytes,
                        std::ptr::null_mut(),
                    );
                    if ok == 0 || read_bytes == 0 {
                        break;
                    }
                    raw_buf_reader
                        .lock()
                        .unwrap()
                        .extend_from_slice(&chunk[..read_bytes as usize]);
                }
            });

            let mut cursor = 0usize;
            for step in steps {
                if !step.wait_for.is_empty() {
                    let deadline = Instant::now() + timeout;
                    let mut matched = false;
                    while Instant::now() < deadline {
                        let plain = {
                            let bytes = raw_buf.lock().unwrap();
                            strip_ansi(&String::from_utf8_lossy(&bytes))
                        };
                        let search_start = cursor.min(plain.len());
                        if let Some(rel_idx) = plain[search_start..].find(step.wait_for) {
                            cursor = search_start + rel_idx + step.wait_for.len();
                            matched = true;
                            break;
                        }
                        if WaitForSingleObject(pi.h_process, 0) == WAIT_OBJECT_0 {
                            break;
                        }
                        thread::sleep(Duration::from_millis(25));
                    }
                    assert!(
                        matched,
                        "timed out waiting for ConPTY prompt {:?}; output so far:\n{}",
                        step.wait_for,
                        strip_ansi(&String::from_utf8_lossy(&raw_buf.lock().unwrap()))
                    );
                }
                thread::sleep(Duration::from_millis(200));
                send_utf8_codepoints(h_in_write, step.send_bytes);
            }

            let wait_res = WaitForSingleObject(pi.h_process, timeout.as_millis() as u32);
            let timed_out = wait_res != WAIT_OBJECT_0;
            if timed_out {
                TerminateProcess(pi.h_process, 137);
                WaitForSingleObject(pi.h_process, 3000);
            }
            let mut exit_code: u32 = 0;
            GetExitCodeProcess(pi.h_process, &mut exit_code);

            thread::sleep(Duration::from_millis(120));
            ClosePseudoConsole(h_pc);
            let _ = reader_thread.join();

            CloseHandle(h_in_write);
            CloseHandle(h_out_read);
            CloseHandle(pi.h_thread);
            CloseHandle(pi.h_process);

            let raw_output = String::from_utf8_lossy(&raw_buf.lock().unwrap()).into_owned();
            let plain_output = strip_ansi(&raw_output);
            PtyResult {
                exit_code,
                timed_out,
                raw_output,
                plain_output,
            }
        }
    }

    fn setup_demo_repo(
        root: &Path,
    ) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        let home = root.join("home");
        let repo = home.join("dotfiles");
        let demo = home.join(".config").join("demo");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&demo).unwrap();

        let init = run_conpty(
            "init --label main",
            &repo,
            &home,
            &[],
            Duration::from_secs(15),
        );
        assert_eq!(init.exit_code, 0, "init failed: {}", init.plain_output);

        fs::write(
            repo.join("dotler.toml"),
            "[demo]\nos-win = \"~/.config/demo\"\nfiles = \"*\"\n",
        )
        .unwrap();
        fs::create_dir_all(repo.join("demo")).unwrap();
        fs::write(repo.join("demo").join("existing.conf"), "old-repo\n").unwrap();
        fs::write(demo.join("existing.conf"), "new-os\n").unwrap();
        fs::write(demo.join("fresh.conf"), "brand-new\n").unwrap();

        (home, repo, demo)
    }

    #[test]
    fn test_windows_conpty_import_esc_and_ctrl_c_cancel_without_mutations() {
        let root = tempfile::tempdir().unwrap();
        let (home, repo, _) = setup_demo_repo(root.path());

        let esc = run_conpty(
            "import",
            &repo,
            &home,
            &[PtyStep {
                wait_for: "Do you want to proceed?",
                send_bytes: &[0x1B],
            }],
            Duration::from_secs(15),
        );
        assert!(!esc.timed_out);
        assert_eq!(esc.exit_code, 0, "output:\n{}", esc.plain_output);
        assert!(!repo.join("demo").join("fresh.conf").exists());
        assert_eq!(
            fs::read_to_string(repo.join("demo").join("existing.conf")).unwrap(),
            "old-repo\n"
        );

        let ctrl_c = run_conpty(
            "import",
            &repo,
            &home,
            &[PtyStep {
                wait_for: "Do you want to proceed?",
                send_bytes: &[0x03],
            }],
            Duration::from_secs(15),
        );
        assert!(!ctrl_c.timed_out);
        assert_eq!(ctrl_c.exit_code, 0, "output:\n{}", ctrl_c.plain_output);
        assert!(!repo.join("demo").join("fresh.conf").exists());
    }

    #[test]
    fn test_windows_conpty_import_backspace_typo_correction_and_yes_proceeds() {
        let root = tempfile::tempdir().unwrap();
        let (home, repo, _) = setup_demo_repo(root.path());

        // Type "yx", delete 'x' with Backspace (0x08), finish "es", then Enter (0x0D).
        let res = run_conpty(
            "import",
            &repo,
            &home,
            &[PtyStep {
                wait_for: "Do you want to proceed?",
                send_bytes: b"yx\x08es\r",
            }],
            Duration::from_secs(15),
        );
        assert!(!res.timed_out);
        assert_eq!(res.exit_code, 0, "output:\n{}", res.plain_output);
        assert!(
            res.plain_output.contains("2/2  Done"),
            "output:\n{}",
            res.plain_output
        );
        assert!(repo.join("demo").join("fresh.conf").is_file());
        assert_eq!(
            fs::read_to_string(repo.join("demo").join("existing.conf")).unwrap(),
            "new-os\n"
        );
    }

    #[test]
    fn test_windows_conpty_vault_init_unicode_emoji_passphrase_masking_and_zero_leak() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        let repo = home.join("dotfiles");
        fs::create_dir_all(&repo).unwrap();

        let init = run_conpty(
            "init --label vmain",
            &repo,
            &home,
            &[],
            Duration::from_secs(15),
        );
        assert_eq!(init.exit_code, 0);

        let passphrase = "테스트-비번-🔑-123!";
        let expected_mask = "*".repeat(passphrase.chars().count());
        let input = format!("{passphrase}\r");

        let res = run_conpty(
            "vault init",
            &repo,
            &home,
            &[PtyStep {
                wait_for: "Enter new vault passphrase:",
                send_bytes: input.as_bytes(),
            }],
            Duration::from_secs(20),
        );
        assert!(!res.timed_out);
        assert_eq!(res.exit_code, 0, "output:\n{}", res.plain_output);
        assert!(
            !res.raw_output.contains(passphrase) && !res.plain_output.contains(passphrase),
            "plaintext passphrase must never appear in ConPTY output"
        );
        assert!(
            res.plain_output.contains(&expected_mask),
            "expected {} masked asterisks in output:\n{}",
            expected_mask.len(),
            res.plain_output
        );
        assert!(
            res.plain_output.contains("Vault init done."),
            "output:\n{}",
            res.plain_output
        );
        assert!(
            res.plain_output.contains("Vault ID: "),
            "output:\n{}",
            res.plain_output
        );
        assert!(
            res.plain_output.contains("Recovery Mnemonic: "),
            "output:\n{}",
            res.plain_output
        );
        assert!(
            res.plain_output.contains("Recover: dotler vault recover"),
            "output:\n{}",
            res.plain_output
        );
    }
}
