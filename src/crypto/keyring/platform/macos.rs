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

pub fn set_password(account: &str, secret: &str) -> Result<(), KeyringError> {
    let encoded = super::encode_macos_secret(secret);
    let out = run_security(&[
        "add-generic-password",
        "-U",
        "-T",
        SECURITY_BIN,
        "-s",
        KEYRING_SERVICE_NAME,
        "-a",
        account,
        "-w",
        encoded.as_str(),
    ])?;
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
