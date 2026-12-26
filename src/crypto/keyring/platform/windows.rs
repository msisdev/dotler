use std::ffi::c_void;

use zeroize::Zeroizing;

use crate::crypto::SecretString;
use crate::crypto::keyring::{KEYRING_DEFAULT_USER, KEYRING_SERVICE_NAME, KeyringError};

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

pub fn get_password(account: &str) -> Result<Option<SecretString>, KeyringError> {
    let target = target_name(account);
    let mut cred_ptr: *mut CredentialW = std::ptr::null_mut();
    let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
    if ok == 0 || cred_ptr.is_null() {
        return Ok(None);
    }
    let pass = unsafe {
        let cred = &*cred_ptr;
        let s = if cred.credential_blob.is_null() || cred.credential_blob_size == 0 {
            String::new()
        } else {
            let slice = std::slice::from_raw_parts(
                cred.credential_blob,
                cred.credential_blob_size as usize,
            );
            String::from_utf8_lossy(slice).into_owned()
        };
        CredFree(cred_ptr.cast());
        s
    };
    Ok(Some(SecretString::new(pass)))
}

pub fn set_password(account: &str, secret: &str) -> Result<(), KeyringError> {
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

pub fn delete_password(account: &str) -> Result<(), KeyringError> {
    let target = target_name(account);
    unsafe {
        let _ = CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0);
    }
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
    delete_all_matching()
}

fn delete_all_matching() -> Result<(), KeyringError> {
    let filter = to_wide(&format!("*.{KEYRING_SERVICE_NAME}"));
    let mut count: u32 = 0;
    let mut creds: *mut *mut CredentialW = std::ptr::null_mut();
    let ok = unsafe { CredEnumerateW(filter.as_ptr(), 0, &mut count, &mut creds) };
    if ok == 0 || creds.is_null() {
        return Ok(());
    }
    unsafe {
        if count > 0 {
            let slice = std::slice::from_raw_parts(creds, count as usize);
            for &cred_ptr in slice {
                if !cred_ptr.is_null() {
                    let cred = &*cred_ptr;
                    if !cred.target_name.is_null() {
                        let _ = CredDeleteW(cred.target_name, CRED_TYPE_GENERIC, 0);
                    }
                }
            }
        }
        CredFree(creds.cast());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{delete_password, get_password, set_password};
    use crate::crypto::ExposeSecret;

    #[test]
    fn test_windows_credential_manager_unicode_roundtrip() {
        let account = format!("ci-win-unicode-{}", std::process::id());
        let secret = "비밀번호-🔑-p@ss!";
        set_password(&account, secret).expect("CredWriteW must store Unicode secret");
        let loaded = get_password(&account)
            .expect("CredReadW must succeed")
            .expect("stored credential must be present");
        assert_eq!(loaded.expose_secret(), secret);

        // Verify in-place overwrite (password rotation semantics) with a second Unicode secret.
        let rotated = "새비밀번호-🔐-rotated!";
        set_password(&account, rotated).expect("CredWriteW must overwrite existing credential");
        let loaded_rotated = get_password(&account)
            .expect("CredReadW after overwrite must succeed")
            .expect("overwritten credential must be present");
        assert_eq!(loaded_rotated.expose_secret(), rotated);

        delete_password(&account).expect("CredDeleteW must succeed");
        assert!(
            get_password(&account)
                .expect("post-delete CredReadW must succeed")
                .is_none()
        );
    }
}
