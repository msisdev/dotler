mod common;

use std::fs;
use std::io::{BufRead, BufReader, Write};

use common::AgentTestSandbox;
use serde_json::{Value, json};

#[test]
fn test_dotler_init_ai_hint_and_no_skill_md() {
    let sandbox = AgentTestSandbox::new_agent();

    let output = sandbox
        .bin_cmd()
        .args(["init", "--label", "test-repo", "--device", "desktop"])
        .output()
        .expect("Execution of dotler init failed");

    assert_eq!(
        output.status.code(),
        Some(0),
        "dotler init must exit with code 0. Stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_str = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout_str.contains("Hint:") && stdout_str.contains("dotler ai"),
        "dotler init stdout must include an onboarding hint pointing to 'dotler ai'. Got: {stdout_str}"
    );

    // Verify dotler.toml was created with top AI hint comment
    let dotler_toml = sandbox.repo_dir.join("dotler.toml");
    assert!(dotler_toml.is_file(), "dotler.toml must be created");
    let toml_text = fs::read_to_string(&dotler_toml).expect("Failed to read dotler.toml");
    assert!(
        toml_text.starts_with("# ")
            && toml_text.contains("AI Hint: Run 'dotler ai'")
            && toml_text.contains("https://msisdev.github.io/dotler/"),
        "dotler.toml must start with the ASCII header and AI Hint comment pointing to 'dotler ai'"
    );

    // Verify no standalone SKILL.md was generated
    let skill_md = sandbox.repo_dir.join("SKILL.md");
    assert!(
        !skill_md.exists(),
        "dotler init must not pollute the repository with a standalone SKILL.md file"
    );

    // Verify --json output also includes the hint field
    let json_output = sandbox
        .bin_cmd()
        .args([
            "init",
            "--label",
            "test-repo",
            "--device",
            "desktop",
            "--json",
        ])
        .output()
        .expect("Execution of dotler init --json failed");
    assert_eq!(json_output.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&json_output.stdout).unwrap();
    assert_eq!(parsed["ok"], json!(true));
    assert!(
        parsed["data"]["hint"]
            .as_str()
            .unwrap_or_default()
            .contains("dotler ai"),
        "dotler init --json must include 'hint' pointing to 'dotler ai'"
    );
}

#[test]
fn test_dotler_ai_briefing_4_sections_and_zero_secret_leakage() {
    let sandbox = AgentTestSandbox::new_agent();

    // Initialize repo first
    let init_out = sandbox
        .bin_cmd()
        .args(["init", "--label", "work", "--device", "laptop"])
        .output()
        .unwrap();
    assert_eq!(init_out.status.code(), Some(0));

    // Secret password that must NEVER be leaked in briefing output
    let secret_pass = "ultra_confidential_master_passphrase_xyz789";

    // Run dotler ai with passphrase injected into environment
    let output = sandbox
        .bin_cmd_with_passphrase(secret_pass)
        .arg("ai")
        .output()
        .expect("Execution of dotler ai failed");

    assert_eq!(
        output.status.code(),
        Some(0),
        "dotler ai must exit with code 0. Stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);

    // Assert secret passphrase NEVER appears anywhere in output
    assert!(
        !stdout.contains(secret_pass),
        "SECURITY VIOLATION: Master passphrase leaked in dotler ai output!"
    );

    // Assert all 4 mandatory sections exist in sequential order
    let sec1 = stdout.find("## 1. System Overview & Active Device Profile");
    let sec2 = stdout.find("## 2. Group Layout & Selection Rules");
    let sec3 = stdout.find("## 3. Standard Operational Guidelines & Command Cheatsheet");
    let sec4 = stdout.find("## 4. Security Guardrails & Prohibitions");

    assert!(sec1.is_some(), "Section 1 heading missing in briefing");
    assert!(sec2.is_some(), "Section 2 heading missing in briefing");
    assert!(sec3.is_some(), "Section 3 heading missing in briefing");
    assert!(sec4.is_some(), "Section 4 heading missing in briefing");

    assert!(
        sec1.unwrap() < sec2.unwrap()
            && sec2.unwrap() < sec3.unwrap()
            && sec3.unwrap() < sec4.unwrap(),
        "Briefing sections must follow strict sequential order 1 -> 2 -> 3 -> 4"
    );

    // Check specific environment markers
    assert!(
        stdout.contains("keyring_ready:"),
        "keyring status must be reported"
    );
    assert!(
        stdout.contains("Default Devices Priority:"),
        "device priority must be listed"
    );
}

#[test]
fn test_mcp_handshake_and_tool_discovery() {
    let sandbox = AgentTestSandbox::new_agent();
    let mut child = sandbox.spawn_mcp();

    let mut stdin = child.stdin.take().expect("Child stdin unavailable");
    let mut reader = BufReader::new(child.stdout.take().expect("Child stdout unavailable"));

    // 1. Send initialize request
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "clientInfo": { "name": "test-agent", "version": "1.0.0" }
        }
    });
    writeln!(stdin, "{}", serde_json::to_string(&init_req).unwrap()).unwrap();
    stdin.flush().unwrap();

    let mut line = String::new();
    reader
        .read_line(&mut line)
        .expect("Failed to read initialize response");
    let init_resp: Value = serde_json::from_str(&line).expect("Invalid JSON-RPC response");

    assert_eq!(init_resp["jsonrpc"], "2.0");
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "dotler");
    assert_eq!(init_resp["result"]["protocolVersion"], "2024-11-05");

    // 2. Send notifications/initialized
    let init_notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    writeln!(stdin, "{}", serde_json::to_string(&init_notif).unwrap()).unwrap();
    stdin.flush().unwrap();

    // 3. Send tools/list request
    let list_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    });
    writeln!(stdin, "{}", serde_json::to_string(&list_req).unwrap()).unwrap();
    stdin.flush().unwrap();

    line.clear();
    reader
        .read_line(&mut line)
        .expect("Failed to read tools/list response");
    let list_resp: Value = serde_json::from_str(&line).expect("Invalid JSON-RPC response");

    assert_eq!(list_resp["jsonrpc"], "2.0");
    assert_eq!(list_resp["id"], 2);

    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools must be an array");

    // Must expose exactly 8 tools
    assert_eq!(tools.len(), 8, "MCP server must expose exactly 8 tools");

    let expected_tools = [
        "dotler_briefing",
        "dotler_check",
        "dotler_status",
        "dotler_import",
        "dotler_export",
        "dotler_tidy",
        "dotler_git_ls",
        "dotler_vault_ls",
    ];

    let mut found_names: Vec<String> = tools
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    found_names.sort();

    let mut expected_sorted: Vec<String> = expected_tools.iter().map(|s| s.to_string()).collect();
    expected_sorted.sort();

    assert_eq!(
        found_names, expected_sorted,
        "Exposed tools must match the exact 8 tool contracts"
    );

    // Invariant: Zero secret arguments in tool schemas (no passwords, passphrases, or mnemonics)
    for tool in tools {
        let tool_name = tool["name"].as_str().unwrap();
        let schema_str = serde_json::to_string(&tool["inputSchema"])
            .unwrap()
            .to_lowercase();

        assert!(
            !schema_str.contains("password"),
            "Tool '{}' schema must not contain password argument",
            tool_name
        );
        assert!(
            !schema_str.contains("passphrase"),
            "Tool '{}' schema must not contain passphrase argument",
            tool_name
        );
        assert!(
            !schema_str.contains("mnemonic"),
            "Tool '{}' schema must not contain mnemonic argument",
            tool_name
        );
    }

    // Clean shutdown: drop stdin and wait
    drop(stdin);
    let _ = child.wait();
}

#[test]
fn test_mcp_all_8_tools_execution() {
    let sandbox = AgentTestSandbox::new_agent();

    // Initialize local repo
    let init_out = sandbox
        .bin_cmd()
        .args(["init", "--label", "primary", "--device", "desktop"])
        .output()
        .unwrap();
    assert_eq!(init_out.status.code(), Some(0));

    // Configure a sample group in dotler.toml
    let toml_content = r#"[shell]
path = "~"
files = """
*
!*.log
"""
"#;
    fs::write(sandbox.repo_dir.join("dotler.toml"), toml_content).unwrap();

    // Create a dummy dotfile in home directory
    let bashrc = sandbox.home_dir.join(".bashrc");
    fs::write(&bashrc, "export TEST=1\n").unwrap();

    let mut child = sandbox.spawn_mcp_with_passphrase("correct_horse_battery_staple_123");
    let mut stdin = child.stdin.take().expect("Child stdin unavailable");
    let mut reader = BufReader::new(child.stdout.take().expect("Child stdout unavailable"));

    let call_tool = |stdin: &mut std::process::ChildStdin,
                     reader: &mut BufReader<std::process::ChildStdout>,
                     id_val: i64,
                     tool_name: &str,
                     args: Value|
     -> Value {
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
    };

    // Tool 1: dotler_briefing
    let resp1 = call_tool(&mut stdin, &mut reader, 1, "dotler_briefing", json!({}));
    assert_eq!(resp1["jsonrpc"], "2.0");
    assert_eq!(resp1["result"]["isError"], false);
    let text1 = resp1["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text1.contains("Dotler Agent Briefing"));

    // Tool 2: dotler_check
    let resp2 = call_tool(&mut stdin, &mut reader, 2, "dotler_check", json!({}));
    assert_eq!(resp2["jsonrpc"], "2.0");
    assert_eq!(resp2["result"]["isError"], false);
    let check_payload: Value =
        serde_json::from_str(resp2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(
        check_payload["warnings"].is_array(),
        "dotler_check response must include warnings array"
    );

    // Tool 3: dotler_status
    let resp3 = call_tool(&mut stdin, &mut reader, 3, "dotler_status", json!({}));
    assert_eq!(resp3["jsonrpc"], "2.0");
    assert_eq!(resp3["result"]["isError"], false);

    // Tool 4: dotler_import (dry_run)
    let resp4 = call_tool(
        &mut stdin,
        &mut reader,
        4,
        "dotler_import",
        json!({ "dry_run": true }),
    );
    assert_eq!(resp4["jsonrpc"], "2.0");
    assert_eq!(resp4["result"]["isError"], false);

    // Tool 5: dotler_export (dry_run)
    let resp5 = call_tool(
        &mut stdin,
        &mut reader,
        5,
        "dotler_export",
        json!({ "dry_run": true }),
    );
    assert_eq!(resp5["jsonrpc"], "2.0");
    assert_eq!(resp5["result"]["isError"], false);

    // Tool 6: dotler_tidy (dry_run)
    let resp6 = call_tool(
        &mut stdin,
        &mut reader,
        6,
        "dotler_tidy",
        json!({ "dry_run": true }),
    );
    assert_eq!(resp6["jsonrpc"], "2.0");
    assert_eq!(resp6["result"]["isError"], false);

    // Tool 7: dotler_git_ls against local bare repo fixture
    let bare_url = format!("file://{}", sandbox.bare_git_dir.display());
    let resp7 = call_tool(
        &mut stdin,
        &mut reader,
        7,
        "dotler_git_ls",
        json!({ "url": bare_url }),
    );
    assert_eq!(resp7["jsonrpc"], "2.0");
    assert_eq!(resp7["result"]["isError"], false);
    let text7 = resp7["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        text7.contains("shell"),
        "Remote repo inspection must find shell group"
    );

    // Tool 8: dotler_vault_ls
    let resp8 = call_tool(&mut stdin, &mut reader, 8, "dotler_vault_ls", json!({}));
    assert_eq!(resp8["jsonrpc"], "2.0");
    assert_eq!(resp8["result"]["isError"], false);
    let text8 = resp8["result"]["content"][0]["text"].as_str().unwrap();
    let vault_ls: Value = serde_json::from_str(text8).unwrap();
    assert!(vault_ls["repos"].is_array());
    assert!(
        !text8.contains("correct_horse_battery_staple_123"),
        "dotler_vault_ls must never leak passphrases"
    );

    drop(stdin);
    let _ = child.wait();
}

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
