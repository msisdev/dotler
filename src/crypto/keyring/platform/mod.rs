#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(all(unix, not(target_os = "macos")))]
use super::KeyringError;
#[cfg(all(unix, not(target_os = "macos")))]
use crate::crypto::SecretString;

#[cfg(target_os = "macos")]
pub(super) use self::macos::{delete_all_passwords, delete_password, get_password, set_password};

#[cfg(target_os = "windows")]
pub(super) use self::windows::{delete_all_passwords, delete_password, get_password, set_password};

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
