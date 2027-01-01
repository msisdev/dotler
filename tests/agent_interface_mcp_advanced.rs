mod common;

use std::fs;
use std::io::{BufRead, BufReader, Write};

use common::AgentTestSandbox;
use serde_json::{Value, json};

fn call_mcp_tool(
    stdin: &mut std::process::ChildStdin,
    reader: &mut BufReader<std::process::ChildStdout>,
    id_val: i64,
    tool_name: &str,
    args: Value,
) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": id_val,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": args
        }
    });
    writeln!(stdin, "{}", serde_json::to_string(&req).unwrap()).unwrap();
    stdin.flush().unwrap();

    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    serde_json::from_str(&line).expect("Valid JSON-RPC response")
}

#[test]
fn test_group_scoped_unlock_and_skip_encrypted_cli_and_mcp() {
    let sandbox = AgentTestSandbox::new();

    let init_out = sandbox
        .bin_cmd()
        .args(["init", "--label", "mixed", "--device", "desktop"])
        .output()
        .unwrap();
    assert_eq!(init_out.status.code(), Some(0));

    let vault_out = sandbox
        .bin_cmd_with_passphrase("super_secret_vault_pass_999")
        .args(["vault", "init", "--hint", "mixed-vault", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        vault_out.status.code(),
        Some(0),
        "vault init failed: {}",
        String::from_utf8_lossy(&vault_out.stderr)
    );

    // Disable keyring so all subsequent commands without DOTLER_PASSPHRASE have zero vault access.
    let cfg_path = sandbox.dotler_dir.join("config.toml");
    let cfg_text = fs::read_to_string(&cfg_path).unwrap();
    fs::write(
        &cfg_path,
        cfg_text.replace("use_keyring = true", "use_keyring = false"),
    )
    .unwrap();

    // Append plaintext group, encrypted group, and mixed group to dotler.toml
    let manifest_path = sandbox.repo_dir.join("dotler.toml");
    let mut manifest = fs::read_to_string(&manifest_path).unwrap();
    manifest.push_str(
        r#"
[nvim]
os-nux = "~/.config/nvim"
os-mac = "~/.config/nvim"
os-win = "~/.config/nvim"
os-bsd = "~/.config/nvim"
files = "init.lua"

[ssh]
os-nux = "~/.ssh"
os-mac = "~/.ssh"
os-win = "~/.ssh"
os-bsd = "~/.ssh"
files = """
id_ed25519 enc
*.key enc=full
"""

[mixed]
os-nux = "~/.config/mixed"
os-mac = "~/.config/mixed"
os-win = "~/.config/mixed"
os-bsd = "~/.config/mixed"
files = """
public.conf
secret.env enc
"""
"#,
    );
    fs::write(&manifest_path, manifest).unwrap();

    // Seed OS files across all three groups
    fs::create_dir_all(sandbox.home_dir.join(".config/nvim")).unwrap();
    fs::create_dir_all(sandbox.home_dir.join(".ssh")).unwrap();
    fs::create_dir_all(sandbox.home_dir.join(".config/mixed")).unwrap();
    fs::write(
        sandbox.home_dir.join(".config/nvim/init.lua"),
        "vim.opt.number = true\n",
    )
    .unwrap();
    fs::write(sandbox.home_dir.join(".ssh/id_ed25519"), "PRIVATE_KEY_1\n").unwrap();
    fs::write(sandbox.home_dir.join(".ssh/prod.key"), "FULL_ENC_KEY_1\n").unwrap();
    fs::write(
        sandbox.home_dir.join(".config/mixed/public.conf"),
        "theme=dark\n",
    )
    .unwrap();
    fs::write(
        sandbox.home_dir.join(".config/mixed/secret.env"),
        "API_TOKEN=xyz\n",
    )
    .unwrap();

    // Seed encrypted files into repo and state.db with passphrase first so we can verify
    // `--skip-encrypted` tidy/import/export never corrupts or orphans encrypted records.
    let initial_imp = sandbox
        .bin_cmd_with_passphrase("super_secret_vault_pass_999")
        .args(["import", "--json"])
        .output()
        .unwrap();
    assert_eq!(initial_imp.status.code(), Some(0));
    assert!(sandbox.repo_dir.join("ssh/id_ed25519.dotler.enc").is_file());
    assert!(
        sandbox
            .repo_dir
            .join("mixed/secret.env.dotler.enc")
            .is_file()
    );

    // 1. Without passphrase: full import without --skip-encrypted must fail with exit code 4 (VAULT_LOCKED).
    let locked_imp = sandbox
        .bin_cmd()
        .args(["import", "--json"])
        .output()
        .unwrap();
    assert_eq!(locked_imp.status.code(), Some(4));

    // 2. Without passphrase: plaintext-only group (`nvim`) works for status/import/export/tidy!
    fs::write(
        sandbox.home_dir.join(".config/nvim/init.lua"),
        "vim.opt.number = false\n",
    )
    .unwrap();
    let nvim_imp = sandbox
        .bin_cmd()
        .args(["import", "nvim", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        nvim_imp.status.code(),
        Some(0),
        "plaintext group import must succeed without vault key: {}",
        String::from_utf8_lossy(&nvim_imp.stdout)
    );
    assert_eq!(
        fs::read_to_string(sandbox.repo_dir.join("nvim/init.lua")).unwrap(),
        "vim.opt.number = false\n"
    );

    fs::write(
        sandbox.repo_dir.join("nvim/init.lua"),
        "vim.opt.relativenumber = true\n",
    )
    .unwrap();
    let nvim_exp = sandbox
        .bin_cmd()
        .args(["export", "nvim", "--json"])
        .output()
        .unwrap();
    assert_eq!(nvim_exp.status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(sandbox.home_dir.join(".config/nvim/init.lua")).unwrap(),
        "vim.opt.relativenumber = true\n"
    );

    let nvim_tidy = sandbox
        .bin_cmd()
        .args(["tidy", "nvim", "--json"])
        .output()
        .unwrap();
    assert_eq!(nvim_tidy.status.code(), Some(0));

    // 3. Without passphrase: `--skip-encrypted` across the whole repo syncs plaintext files
    //    (including `mixed/public.conf`) while leaving encrypted repo archives & state.db intact.
    fs::write(
        sandbox.home_dir.join(".config/mixed/public.conf"),
        "theme=light\n",
    )
    .unwrap();
    let skip_imp = sandbox
        .bin_cmd()
        .args(["import", "--skip-encrypted", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        skip_imp.status.code(),
        Some(0),
        "import --skip-encrypted must succeed without vault key: {}",
        String::from_utf8_lossy(&skip_imp.stdout)
    );
    let skip_imp_json: Value = serde_json::from_slice(&skip_imp.stdout).unwrap();
    assert!(
        skip_imp_json["data"]["skipped_encrypted"]
            .as_u64()
            .unwrap_or(0)
            >= 2
    );
    assert_eq!(
        fs::read_to_string(sandbox.repo_dir.join("mixed/public.conf")).unwrap(),
        "theme=light\n"
    );

    let skip_status = sandbox
        .bin_cmd()
        .args(["status", "--skip-encrypted", "--json"])
        .output()
        .unwrap();
    assert_eq!(skip_status.status.code(), Some(0));
    let status_json: Value = serde_json::from_slice(&skip_status.stdout).unwrap();
    let plans = status_json["data"].as_array().unwrap();
    assert!(
        plans.iter().all(|p| p["is_encrypted"] == json!(false)),
        "status --skip-encrypted must exclude encrypted entries"
    );

    // Tidy --skip-encrypted --purge must NOT touch encrypted files or mark them as orphans!
    let skip_tidy = sandbox
        .bin_cmd()
        .args(["tidy", "--skip-encrypted", "--purge", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        skip_tidy.status.code(),
        Some(0),
        "tidy --skip-encrypted must succeed without vault key: {}",
        String::from_utf8_lossy(&skip_tidy.stdout)
    );
    let tidy_json: Value = serde_json::from_slice(&skip_tidy.stdout).unwrap();
    assert_eq!(
        tidy_json["data"]["removed_os_orphans"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert!(sandbox.home_dir.join(".ssh/id_ed25519").is_file());
    assert!(sandbox.home_dir.join(".ssh/prod.key").is_file());
    assert!(sandbox.home_dir.join(".config/mixed/secret.env").is_file());
    assert!(sandbox.repo_dir.join("ssh/id_ed25519.dotler.enc").is_file());
    assert!(
        sandbox
            .repo_dir
            .join("mixed/secret.env.dotler.enc")
            .is_file()
    );

    // 4. Verify the same guarantees over MCP (no passphrase in env)
    let mut child = sandbox.spawn_mcp();
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    // Plaintext group via MCP succeeds without vault unlock
    let mcp_nvim_export = call_mcp_tool(
        &mut stdin,
        &mut reader,
        1,
        "dotler_export",
        json!({ "groups": ["nvim"], "dry_run": true }),
    );
    assert_eq!(mcp_nvim_export["result"]["isError"], false);

    // Mixed repo with skip_encrypted: true succeeds across status/import/export/tidy
    let mcp_status = call_mcp_tool(
        &mut stdin,
        &mut reader,
        2,
        "dotler_status",
        json!({ "skip_encrypted": true }),
    );
    assert_eq!(mcp_status["result"]["isError"], false);
    let mcp_plans: Value =
        serde_json::from_str(mcp_status["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(
        mcp_plans
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["is_encrypted"] == json!(false))
    );

    fs::write(
        sandbox.repo_dir.join("mixed/public.conf"),
        "theme=solarized\n",
    )
    .unwrap();
    let mcp_export = call_mcp_tool(
        &mut stdin,
        &mut reader,
        3,
        "dotler_export",
        json!({ "skip_encrypted": true }),
    );
    assert_eq!(mcp_export["result"]["isError"], false);
    assert_eq!(
        fs::read_to_string(sandbox.home_dir.join(".config/mixed/public.conf")).unwrap(),
        "theme=solarized\n"
    );

    let mcp_tidy = call_mcp_tool(
        &mut stdin,
        &mut reader,
        4,
        "dotler_tidy",
        json!({ "skip_encrypted": true, "purge": true }),
    );
    assert_eq!(mcp_tidy["result"]["isError"], false);
    assert!(sandbox.home_dir.join(".ssh/prod.key").is_file());

    drop(stdin);
    let _ = child.wait();
}

#[test]
fn test_mcp_cwd_warnings_and_vault_ls() {
    let sandbox = AgentTestSandbox::new();

    // Create an unregistered project repository under home_dir with a `.` group and an enc=full literal warning.
    let project_dir = sandbox.home_dir.join("my-project");
    fs::create_dir_all(&project_dir).unwrap();
    fs::write(project_dir.join("app.conf"), "mode=prod\n").unwrap();
    fs::write(project_dir.join("literal.key"), "secret=1\n").unwrap();

    // Initialize a vault inside project_dir using DOTLER_PASSPHRASE (and mock keyring).
    let (vcfg, _, _) = dotler::crypto::vault::init_vault(&dotler::crypto::SecretString::new(
        "project_vault_secret_777".to_string(),
    ))
    .unwrap();
    let proj_toml = format!(
        r#"vault_id = "{}"
password_slot = "{}"
recovery_slot = "{}"
vault_hint = "proj-hint"

[proj]
os-nux = "."
os-mac = "."
os-win = "."
os-bsd = "."
files = """
app.conf
literal.key enc=full
"""
"#,
        vcfg.vault_id, vcfg.password_slot, vcfg.recovery_slot
    );
    fs::write(project_dir.join("dotler.toml"), proj_toml).unwrap();

    // Spawn `dotler mcp` from home_dir (NOT project_dir) without passphrase.
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_dotler"))
        .env("HOME", &sandbox.home_dir)
        .env("USERPROFILE", &sandbox.home_dir)
        .env("DOTLER_MOCK_KEYRING", "1")
        .env_remove("DOTLER_PASSPHRASE")
        .current_dir(&sandbox.home_dir)
        .arg("mcp")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("Failed to spawn dotler mcp");

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let cwd_str = project_dir.to_string_lossy().to_string();

    // 1. dotler_vault_ls with `cwd` discovers project_dir and reports locked status + vault_hint with zero secrets.
    let vls_resp = call_mcp_tool(
        &mut stdin,
        &mut reader,
        1,
        "dotler_vault_ls",
        json!({ "cwd": cwd_str }),
    );
    assert_eq!(vls_resp["result"]["isError"], false);
    let vls_text = vls_resp["result"]["content"][0]["text"].as_str().unwrap();
    let vls_json: Value = serde_json::from_str(vls_text).unwrap();
    let repos = vls_json["repos"].as_array().unwrap();
    let proj_entry = repos
        .iter()
        .find(|r| r["label"] == "my-project")
        .expect("dotler_vault_ls must discover ancestor repository from cwd");
    assert_eq!(proj_entry["vault_id"], vcfg.vault_id);
    assert_eq!(proj_entry["vault_hint"], "proj-hint");
    assert_eq!(proj_entry["keyring_status"], "locked");

    // 2. dotler_check with `cwd` validates project_dir and exposes `warnings` (literal filename with enc=full).
    let check_resp = call_mcp_tool(
        &mut stdin,
        &mut reader,
        2,
        "dotler_check",
        json!({ "cwd": cwd_str }),
    );
    assert_eq!(check_resp["result"]["isError"], false);
    let check_json: Value =
        serde_json::from_str(check_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let warnings = check_json["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("literal.key")),
        "dotler_check must surface enc=full literal filename warning, got: {warnings:?}"
    );

    // 3. dotler_import with `cwd` and `skip_encrypted: true` imports `.` group plaintext `app.conf`
    //    into `<project_dir>/proj/app.conf` without unlocking the vault.
    let imp_resp = call_mcp_tool(
        &mut stdin,
        &mut reader,
        3,
        "dotler_import",
        json!({ "cwd": cwd_str, "skip_encrypted": true }),
    );
    assert_eq!(imp_resp["result"]["isError"], false);
    let imp_json: Value =
        serde_json::from_str(imp_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(imp_json["processed"], 1);
    assert_eq!(imp_json["skipped_encrypted"], 1);
    assert_eq!(
        fs::read_to_string(project_dir.join("proj/app.conf")).unwrap(),
        "mode=prod\n"
    );

    // 4. dotler_status with `cwd` and `skip_encrypted: true` resolves `.` relative to project_dir.
    let status_resp = call_mcp_tool(
        &mut stdin,
        &mut reader,
        4,
        "dotler_status",
        json!({ "cwd": cwd_str, "skip_encrypted": true }),
    );
    assert_eq!(status_resp["result"]["isError"], false);
    let status_plans: Value = serde_json::from_str(
        status_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let arr = status_plans.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["relative_path"], "app.conf");
    assert_eq!(arr[0]["status"], "Synced");

    drop(stdin);
    let _ = child.wait();
}

#[test]
fn test_mcp_ping_and_null_arguments_over_stdio() {
    let sandbox = AgentTestSandbox::new();
    let mut child = sandbox.spawn_mcp();
    let mut stdin = child.stdin.take().expect("Child stdin unavailable");
    let mut reader = BufReader::new(child.stdout.take().expect("Child stdout unavailable"));

    // 1. MCP ping request with id must return an empty result object
    let ping_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "ping"
    });
    writeln!(stdin, "{}", serde_json::to_string(&ping_req).unwrap()).unwrap();
    stdin.flush().unwrap();

    let mut line = String::new();
    reader
        .read_line(&mut line)
        .expect("Failed to read ping response");
    let ping_resp: Value = serde_json::from_str(&line).expect("Valid JSON-RPC ping response");
    assert_eq!(ping_resp["jsonrpc"], "2.0");
    assert_eq!(ping_resp["id"], 1);
    assert_eq!(ping_resp["result"], json!({}));
    assert!(ping_resp.get("error").is_none());

    // 2. tools/call with explicit `"arguments": null` must normalize to `{}` and succeed
    let null_resp = call_mcp_tool(&mut stdin, &mut reader, 2, "dotler_briefing", Value::Null);
    assert_eq!(null_resp["jsonrpc"], "2.0");
    assert_eq!(null_resp["id"], 2);
    assert_eq!(null_resp["result"]["isError"], false);
    let null_text = null_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("Briefing text content");
    assert!(null_text.contains("Dotler Agent Briefing"));

    // 3. Verify identical output when `"arguments"` is omitted completely
    let omitted_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "dotler_briefing"
        }
    });
    writeln!(stdin, "{}", serde_json::to_string(&omitted_req).unwrap()).unwrap();
    stdin.flush().unwrap();

    line.clear();
    reader
        .read_line(&mut line)
        .expect("Failed to read omitted-arguments response");
    let omitted_resp: Value =
        serde_json::from_str(&line).expect("Valid JSON-RPC omitted-arguments response");
    assert_eq!(omitted_resp["jsonrpc"], "2.0");
    assert_eq!(omitted_resp["id"], 3);
    assert_eq!(omitted_resp["result"], null_resp["result"]);

    drop(stdin);
    let status = child.wait().expect("Failed to wait on dotler mcp child");
    assert!(status.success(), "dotler mcp must exit cleanly on EOF");
}
