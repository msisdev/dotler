use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use zeroize::Zeroize;

use crate::crypto::SecretString;
use crate::crypto::keyring::{KEYRING_DEFAULT_USER, KEYRING_SERVICE_NAME, KeyringError};

const SECURITY_BIN: &str = "/usr/bin/security";
const SECURITY_CMD_TIMEOUT: Duration = Duration::from_secs(15);
const SECURITY_POLL_INTERVAL: Duration = Duration::from_millis(25);

fn run_security(args: &[&str]) -> Result<Output, KeyringError> {
    let mut child = Command::new(SECURITY_BIN)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| KeyringError::BackendError(e.to_string()))?;

    let deadline = Instant::now() + SECURITY_CMD_TIMEOUT;
    loop {
        match child
            .try_wait()
            .map_err(|e| KeyringError::BackendError(e.to_string()))?
        {
            Some(_) => {
                return child
                    .wait_with_output()
                    .map_err(|e| KeyringError::BackendError(e.to_string()));
            }
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(KeyringError::BackendError(
                        "macOS security CLI timed out (keychain may be locked or waiting for GUI approval)"
                            .to_string(),
                    ));
                }
                std::thread::sleep(SECURITY_POLL_INTERVAL);
            }
        }
    }
}

pub fn get_password(account: &str) -> Result<Option<SecretString>, KeyringError> {
    let mut out = run_security(&[
        "find-generic-password",
        "-s",
        KEYRING_SERVICE_NAME,
        "-a",
        account,
        "-w",
    ])?;
    if !out.status.success() {
        out.stdout.zeroize();
        return Ok(None);
    }
    let mut pass = String::from_utf8_lossy(&out.stdout).into_owned();
    out.stdout.zeroize();
    let decoded = super::decode_macos_secret(&pass);
    pass.zeroize();
    Ok(decoded)
}

fn build_set_password_args<'a>(account: &'a str, encoded: &'a str) -> [&'a str; 8] {
    // Omit `-T` when using `-U`: `/usr/bin/security` is trusted by default as the item creator,
    // while pairing `-U` with `-T` attempts an ACL mutation on existing items and triggers a
    // blocking macOS SecurityAgent GUI prompt during in-place updates (such as vault rotation).
    [
        "add-generic-password",
        "-U",
        "-s",
        KEYRING_SERVICE_NAME,
        "-a",
        account,
        "-w",
        encoded,
    ]
}

pub fn set_password(account: &str, secret: &str) -> Result<(), KeyringError> {
    let encoded = super::encode_macos_secret(secret);
    let args = build_set_password_args(account, encoded.as_str());
    let out = run_security(&args)?;
    if out.status.success() {
        Ok(())
    } else {
        Err(KeyringError::BackendError(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ))
    }
}

pub fn delete_password(account: &str) -> Result<(), KeyringError> {
    let _ = run_security(&[
        "delete-generic-password",
        "-s",
        KEYRING_SERVICE_NAME,
        "-a",
        account,
    ])?;
    Ok(())
}

pub fn delete_all_passwords(vault_ids: &[String]) -> Result<(), KeyringError> {
    delete_password(KEYRING_DEFAULT_USER)?;
    for vid in vault_ids {
        let trimmed = vid.trim();
        if !trimmed.is_empty() && trimmed != KEYRING_DEFAULT_USER {
            delete_password(trimmed)?;
        }
    }
    loop {
        let out = run_security(&["delete-generic-password", "-s", KEYRING_SERVICE_NAME])?;
        if !out.status.success() {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_set_password_args_use_update_without_acl_mutation_flags() {
        let args = build_set_password_args("vault-123", "dotler-b64:c2VjcmV0");
        assert_eq!(args[0], "add-generic-password");
        assert!(args.contains(&"-U"));
        assert!(!args.contains(&"-T"));
        assert!(!args.contains(&"-A"));
        assert_eq!(
            args[2..],
            [
                "-s",
                KEYRING_SERVICE_NAME,
                "-a",
                "vault-123",
                "-w",
                "dotler-b64:c2VjcmV0"
            ]
        );
    }
}
