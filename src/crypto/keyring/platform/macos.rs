use zeroize::Zeroize;

use crate::crypto::SecretString;
use crate::crypto::keyring::{KEYRING_DEFAULT_USER, KEYRING_SERVICE_NAME, KeyringError};

pub(super) fn get_password(account: &str) -> Result<Option<SecretString>, KeyringError> {
    let mut out = std::process::Command::new("/usr/bin/security")
        .args([
            "find-generic-password",
            "-s",
            KEYRING_SERVICE_NAME,
            "-a",
            account,
            "-w",
        ])
        .output()
        .map_err(|e| KeyringError::BackendError(e.to_string()))?;
    if !out.status.success() {
        out.stdout.zeroize();
        return Ok(None);
    }
    let mut pass = String::from_utf8_lossy(&out.stdout).into_owned();
    out.stdout.zeroize();
    let trimmed_len = pass.trim_end_matches(['\r', '\n']).len();
    pass.truncate(trimmed_len);
    if pass.is_empty() {
        pass.zeroize();
        Ok(None)
    } else {
        Ok(Some(SecretString::new(pass)))
    }
}

pub(super) fn set_password(account: &str, secret: &str) -> Result<(), KeyringError> {
    let out = std::process::Command::new("/usr/bin/security")
        .args([
            "add-generic-password",
            "-U",
            "-s",
            KEYRING_SERVICE_NAME,
            "-a",
            account,
            "-w",
            secret,
        ])
        .output()
        .map_err(|e| KeyringError::BackendError(e.to_string()))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(KeyringError::BackendError(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ))
    }
}

pub(super) fn delete_password(account: &str) -> Result<(), KeyringError> {
    let _ = std::process::Command::new("/usr/bin/security")
        .args([
            "delete-generic-password",
            "-s",
            KEYRING_SERVICE_NAME,
            "-a",
            account,
        ])
        .output()
        .map_err(|e| KeyringError::BackendError(e.to_string()))?;
    Ok(())
}

pub(super) fn delete_all_passwords(vault_ids: &[String]) -> Result<(), KeyringError> {
    delete_password(KEYRING_DEFAULT_USER)?;
    for vid in vault_ids {
        let trimmed = vid.trim();
        if !trimmed.is_empty() && trimmed != KEYRING_DEFAULT_USER {
            delete_password(trimmed)?;
        }
    }
    loop {
        let out = std::process::Command::new("/usr/bin/security")
            .args(["delete-generic-password", "-s", KEYRING_SERVICE_NAME])
            .output()
            .map_err(|e| KeyringError::BackendError(e.to_string()))?;
        if !out.status.success() {
            break;
        }
    }
    Ok(())
}
