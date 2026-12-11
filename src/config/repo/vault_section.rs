use super::VaultConfig;

pub fn format_vault_root_keys(vault: &VaultConfig) -> String {
    let mut out = format!(
        "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n",
        vault.vault_id, vault.password_slot, vault.recovery_slot
    );
    if let Some(ref h) = vault.vault_hint {
        let escaped = toml::Value::String(h.clone()).to_string();
        out.push_str(&format!("vault_hint = {escaped}\n"));
    }
    out
}

pub fn insert_vault_root_keys(existing_str: &str, new_v: &VaultConfig) -> String {
    let vault_block = format_vault_root_keys(new_v);
    let mut header_end_byte = 0;
    let mut saw_comment = false;

    for line in existing_str.split_inclusive('\n') {
        let trimmed = line.trim();
        if !saw_comment && trimmed.is_empty() {
            header_end_byte += line.len();
            continue;
        }
        if trimmed.starts_with('#') {
            saw_comment = true;
            header_end_byte += line.len();
        } else {
            break;
        }
    }

    let header = existing_str[..header_end_byte].trim_end();
    let rest = existing_str[header_end_byte..].trim_start_matches(['\r', '\n']);

    match (!header.is_empty(), !rest.is_empty()) {
        (true, true) => format!("{header}\n\n{vault_block}\n{rest}"),
        (true, false) => format!("{header}\n\n{vault_block}"),
        (false, true) => format!("{vault_block}\n{rest}"),
        (false, false) => vault_block,
    }
}

fn extract_inline_comment(rhs: &str) -> &str {
    let bytes = rhs.as_bytes();
    let mut i = 0;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut value_end = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
                value_end = i + 1;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
                value_end = i + 1;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b'#' {
            return &rhs[value_end..];
        } else if !b.is_ascii_whitespace() {
            value_end = i + 1;
        }
        i += 1;
    }

    ""
}

fn split_line_ending(line: &str) -> (&str, &str) {
    if let Some(body) = line.strip_suffix("\r\n") {
        (body, "\r\n")
    } else if let Some(body) = line.strip_suffix('\n') {
        (body, "\n")
    } else {
        (line, "")
    }
}

pub fn update_vault_manifest_section(
    manifest_str: &str,
    _old_cfg: &VaultConfig,
    new_cfg: &VaultConfig,
) -> String {
    let mut out_lines: Vec<String> = Vec::new();
    let mut in_root = true;
    let mut hint_written = false;
    let mut recovery_insert: Option<(usize, String, String)> = None;
    let default_eol = if manifest_str.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };

    for line in manifest_str.split_inclusive('\n') {
        if !in_root {
            out_lines.push(line.to_string());
            continue;
        }

        let (body, eol) = split_line_ending(line);
        let indent_len = body.len() - body.trim_start().len();
        let indent = &body[..indent_len];
        let trimmed = &body[indent_len..];

        if trimmed.is_empty() || trimmed.starts_with('#') {
            out_lines.push(line.to_string());
            continue;
        }
        if trimmed.starts_with('[') {
            in_root = false;
            out_lines.push(line.to_string());
            continue;
        }

        if let Some((raw_key, raw_rhs)) = trimmed.split_once('=') {
            let key = raw_key.trim();
            let comment = extract_inline_comment(raw_rhs);
            match key {
                "vault_id" => {
                    let val = toml::Value::String(new_cfg.vault_id.clone()).to_string();
                    out_lines.push(format!("{indent}vault_id = {val}{comment}{eol}"));
                    continue;
                }
                "password_slot" => {
                    let val = toml::Value::String(new_cfg.password_slot.clone()).to_string();
                    out_lines.push(format!("{indent}password_slot = {val}{comment}{eol}"));
                    continue;
                }
                "recovery_slot" => {
                    let val = toml::Value::String(new_cfg.recovery_slot.clone()).to_string();
                    let effective_eol = if eol.is_empty() { default_eol } else { eol };
                    out_lines.push(format!("{indent}recovery_slot = {val}{comment}{eol}"));
                    recovery_insert = Some((
                        out_lines.len(),
                        indent.to_string(),
                        effective_eol.to_string(),
                    ));
                    continue;
                }
                "vault_hint" => {
                    if let Some(ref new_h) = new_cfg.vault_hint {
                        let val = toml::Value::String(new_h.clone()).to_string();
                        out_lines.push(format!("{indent}vault_hint = {val}{comment}{eol}"));
                        hint_written = true;
                    }
                    continue;
                }
                _ => {}
            }
        }

        out_lines.push(line.to_string());
    }

    if let Some(ref new_h) = new_cfg.vault_hint
        && !hint_written
        && let Some((insert_idx, indent, eol)) = recovery_insert
    {
        let val = toml::Value::String(new_h.clone()).to_string();
        if insert_idx > 0 && !out_lines[insert_idx - 1].ends_with('\n') {
            out_lines[insert_idx - 1].push_str(&eol);
            out_lines.insert(insert_idx, format!("{indent}vault_hint = {val}"));
        } else {
            out_lines.insert(insert_idx, format!("{indent}vault_hint = {val}{eol}"));
        }
    }

    out_lines.concat()
}
