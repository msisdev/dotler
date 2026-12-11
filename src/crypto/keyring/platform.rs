use super::KeyringError;
#[cfg(any(target_os = "macos", target_os = "windows"))]
use super::{KEYRING_DEFAULT_USER, KEYRING_SERVICE_NAME};
use crate::crypto::SecretString;
#[cfg(target_os = "macos")]
use zeroize::Zeroize;

#[cfg(target_os = "macos")]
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

#[cfg(target_os = "macos")]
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

#[cfg(target_os = "macos")]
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

#[cfg(target_os = "macos")]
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

#[cfg(all(unix, not(target_os = "macos")))]
pub(super) fn get_password(account: &str) -> Result<Option<SecretString>, KeyringError> {
    crate::crypto::secret_service::get_password(account)
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(super) fn set_password(account: &str, secret: &str) -> Result<(), KeyringError> {
    crate::crypto::secret_service::set_password(account, secret)
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(super) fn delete_password(account: &str) -> Result<(), KeyringError> {
    crate::crypto::secret_service::delete_password(account)
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(super) fn delete_all_passwords(vault_ids: &[String]) -> Result<(), KeyringError> {
    crate::crypto::secret_service::delete_all_passwords(vault_ids)
}

#[cfg(target_os = "windows")]
pub(super) fn get_password(account: &str) -> Result<Option<SecretString>, KeyringError> {
    win_cred::read(account)
}

#[cfg(target_os = "windows")]
pub(super) fn set_password(account: &str, secret: &str) -> Result<(), KeyringError> {
    win_cred::write(account, secret)
}

#[cfg(target_os = "windows")]
pub(super) fn delete_password(account: &str) -> Result<(), KeyringError> {
    win_cred::delete(account)
}

#[cfg(target_os = "windows")]
pub(super) fn delete_all_passwords(vault_ids: &[String]) -> Result<(), KeyringError> {
    win_cred::delete(KEYRING_DEFAULT_USER)?;
    for vid in vault_ids {
        let trimmed = vid.trim();
        if !trimmed.is_empty() && trimmed != KEYRING_DEFAULT_USER {
            win_cred::delete(trimmed)?;
        }
    }
    win_cred::delete_all_matching()
}

#[cfg(target_os = "windows")]
mod win_cred {
    use super::{KEYRING_SERVICE_NAME, KeyringError};
    use crate::crypto::SecretString;
    use std::ffi::c_void;
    use zeroize::Zeroizing;

    const CRED_TYPE_GENERIC: u32 = 1;
    const CRED_PERSIST_LOCAL_MACHINE: u32 = 2;

    #[repr(C)]
    struct CredentialW {
        flags: u32,
        cred_type: u32,
        target_name: *mut u16,
        comment: *mut u16,
        last_written: u64,
        credential_blob_size: u32,
        credential_blob: *mut u8,
        persist: u32,
        attribute_count: u32,
        attributes: *mut c_void,
        target_alias: *mut u16,
        user_name: *mut u16,
    }

    #[link(name = "Advapi32")]
    unsafe extern "system" {
        fn CredReadW(
            target_name: *const u16,
            cred_type: u32,
            flags: u32,
            credential: *mut *mut CredentialW,
        ) -> i32;
        fn CredWriteW(credential: *const CredentialW, flags: u32) -> i32;
        fn CredDeleteW(target_name: *const u16, cred_type: u32, flags: u32) -> i32;
        fn CredEnumerateW(
            filter: *const u16,
            flags: u32,
            count: *mut u32,
            credentials: *mut *mut *mut CredentialW,
        ) -> i32;
        fn CredFree(buffer: *mut c_void);
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn target_name(account: &str) -> Vec<u16> {
        to_wide(&format!("{account}.{KEYRING_SERVICE_NAME}"))
    }

    pub fn read(account: &str) -> Result<Option<SecretString>, KeyringError> {
        let target = target_name(account);
        let mut cred_ptr: *mut CredentialW = std::ptr::null_mut();
        let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
        if ok == 0 || cred_ptr.is_null() {
            return Ok(None);
        }
        let pass = unsafe {
            let cred = &*cred_ptr;
            let slice = std::slice::from_raw_parts(
                cred.credential_blob,
                cred.credential_blob_size as usize,
            );
            let s = String::from_utf8_lossy(slice).into_owned();
            CredFree(cred_ptr.cast());
            s
        };
        Ok(Some(SecretString::new(pass)))
    }

    pub fn write(account: &str, secret: &str) -> Result<(), KeyringError> {
        let mut target = target_name(account);
        let mut user = to_wide(account);
        let mut blob = Zeroizing::new(secret.as_bytes().to_vec());
        let cred = CredentialW {
            flags: 0,
            cred_type: CRED_TYPE_GENERIC,
            target_name: target.as_mut_ptr(),
            comment: std::ptr::null_mut(),
            last_written: 0,
            credential_blob_size: blob.len() as u32,
            credential_blob: blob.as_mut_ptr(),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            attribute_count: 0,
            attributes: std::ptr::null_mut(),
            target_alias: std::ptr::null_mut(),
            user_name: user.as_mut_ptr(),
        };
        let ok = unsafe { CredWriteW(&cred, 0) };
        if ok != 0 {
            Ok(())
        } else {
            Err(KeyringError::BackendError(
                std::io::Error::last_os_error().to_string(),
            ))
        }
    }

    pub fn delete(account: &str) -> Result<(), KeyringError> {
        let target = target_name(account);
        unsafe {
            let _ = CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0);
        }
        Ok(())
    }

    pub fn delete_all_matching() -> Result<(), KeyringError> {
        let filter = to_wide(&format!("*.{KEYRING_SERVICE_NAME}"));
        let mut count: u32 = 0;
        let mut creds: *mut *mut CredentialW = std::ptr::null_mut();
        let ok = unsafe { CredEnumerateW(filter.as_ptr(), 0, &mut count, &mut creds) };
        if ok == 0 || creds.is_null() {
            return Ok(());
        }
        unsafe {
            let slice = std::slice::from_raw_parts(creds, count as usize);
            for &cred_ptr in slice {
                if !cred_ptr.is_null() {
                    let cred = &*cred_ptr;
                    if !cred.target_name.is_null() {
                        let _ = CredDeleteW(cred.target_name, CRED_TYPE_GENERIC, 0);
                    }
                }
            }
            CredFree(creds.cast());
        }
        Ok(())
    }
}
