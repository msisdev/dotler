mod platform;

use crate::crypto::{ExposeSecret, SecretString};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

pub use crate::crypto::passphrase::{
    PassphraseSource, ResolvedPassphrase, get_password, get_password_for_vault,
};

pub const KEYRING_SERVICE_NAME: &str = "dotler";
pub const KEYRING_DEFAULT_USER: &str = "default";
pub const PASSPHRASE_ENV_VAR: &str = "DOTLER_PASSPHRASE";

#[derive(Debug)]
pub enum KeyringError {
    BackendError(String),
    PassphraseRequiredInNonInteractiveMode,
    PromptCancelled,
    Io(std::io::Error),
}

impl std::fmt::Display for KeyringError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BackendError(msg) => write!(f, "Keyring backend error: {msg}"),
            Self::PassphraseRequiredInNonInteractiveMode => write!(
                f,
                "Passphrase required in non-interactive mode. Please register password using 'dotler vault init' or export DOTLER_PASSPHRASE"
            ),
            Self::PromptCancelled => write!(f, "Terminal prompt cancelled or unavailable"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for KeyringError {}

impl From<std::io::Error> for KeyringError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl KeyringError {
    pub fn exit_code(&self) -> i32 {
        match self {
            KeyringError::PassphraseRequiredInNonInteractiveMode => 4,
            KeyringError::PromptCancelled => 4,
            _ => 2,
        }
    }
}

static MOCK_KEYRING: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);
static MOCK_EXPLICITLY_DISABLED: AtomicBool = AtomicBool::new(false);
static MOCK_PROMPT_QUEUE: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

pub struct OsKeyring;

impl OsKeyring {
    pub fn enable_mock() {
        let mut lock = MOCK_KEYRING.lock().unwrap();
        MOCK_EXPLICITLY_DISABLED.store(false, Ordering::SeqCst);
        *lock = Some(HashMap::new());
    }

    pub fn disable_mock() {
        let mut lock = MOCK_KEYRING.lock().unwrap();
        MOCK_EXPLICITLY_DISABLED.store(true, Ordering::SeqCst);
        *lock = None;
        Self::clear_mock_prompt_replies();
    }

    fn ensure_env_mock(lock: &mut Option<HashMap<String, String>>) {
        if lock.is_none()
            && !MOCK_EXPLICITLY_DISABLED.load(Ordering::SeqCst)
            && std::env::var_os("DOTLER_MOCK_KEYRING").is_some()
        {
            *lock = Some(HashMap::new());
        }
    }

    pub fn clear_mock() {
        let mut lock = MOCK_KEYRING.lock().unwrap();
        if let Some(map) = lock.as_mut() {
            map.clear();
        }
        Self::clear_mock_prompt_replies();
    }

    pub fn push_mock_prompt_reply(reply: impl Into<String>) {
        MOCK_PROMPT_QUEUE.lock().unwrap().push_back(reply.into());
    }

    pub fn clear_mock_prompt_replies() {
        MOCK_PROMPT_QUEUE.lock().unwrap().clear();
    }

    pub(crate) fn take_mock_prompt_reply() -> Option<String> {
        MOCK_PROMPT_QUEUE.lock().unwrap().pop_front()
    }

    pub fn is_mock_enabled() -> bool {
        let mut lock = MOCK_KEYRING.lock().unwrap();
        Self::ensure_env_mock(&mut lock);
        lock.is_some()
    }

    fn normalize_account(account: Option<&str>) -> &str {
        account
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(KEYRING_DEFAULT_USER)
    }

    pub fn get() -> Result<Option<SecretString>, KeyringError> {
        Self::get_account(None)
    }

    pub fn get_for_vault(vault_id: &str) -> Result<Option<SecretString>, KeyringError> {
        Self::get_account(Some(vault_id))
    }

    pub fn get_account(account: Option<&str>) -> Result<Option<SecretString>, KeyringError> {
        let acct = Self::normalize_account(account);
        let mut lock = MOCK_KEYRING.lock().unwrap();
        Self::ensure_env_mock(&mut lock);
        if let Some(map) = lock.as_ref() {
            let key = format!("{KEYRING_SERVICE_NAME}:{acct}");
            return Ok(map.get(&key).map(|v| SecretString::new(v.clone())));
        }
        drop(lock);

        Ok(platform::get_password(acct)
            .ok()
            .flatten()
            .map(SecretString::new))
    }

    pub fn set(secret: &SecretString) -> Result<(), KeyringError> {
        Self::set_account(None, secret)
    }

    pub fn set_for_vault(vault_id: &str, secret: &SecretString) -> Result<(), KeyringError> {
        Self::set_account(Some(vault_id), secret)
    }

    pub fn set_account(account: Option<&str>, secret: &SecretString) -> Result<(), KeyringError> {
        let acct = Self::normalize_account(account);
        let mut lock = MOCK_KEYRING.lock().unwrap();
        Self::ensure_env_mock(&mut lock);
        if let Some(map) = lock.as_mut() {
            let key = format!("{KEYRING_SERVICE_NAME}:{acct}");
            map.insert(key, secret.expose_secret().to_string());
            return Ok(());
        }
        drop(lock);

        platform::set_password(acct, secret.expose_secret())
    }

    /// Stores the secret in the vault-specific keyring slot when `vault_id` is provided,
    /// and populates the default fallback slot if it is currently empty.
    pub fn set_with_fallback(
        vault_id: Option<&str>,
        secret: &SecretString,
    ) -> Result<(), KeyringError> {
        let trimmed = vault_id.map(str::trim).filter(|s| !s.is_empty());
        match trimmed {
            Some(vid) if vid != KEYRING_DEFAULT_USER => {
                Self::set_for_vault(vid, secret)?;
                if Self::get().ok().flatten().is_none() {
                    let _ = Self::set(secret);
                }
                Ok(())
            }
            _ => Self::set(secret),
        }
    }

    pub fn delete() -> Result<(), KeyringError> {
        Self::delete_account(None)
    }

    pub fn delete_for_vault(vault_id: &str) -> Result<(), KeyringError> {
        Self::delete_account(Some(vault_id))
    }

    pub fn delete_account(account: Option<&str>) -> Result<(), KeyringError> {
        let acct = Self::normalize_account(account);
        let mut lock = MOCK_KEYRING.lock().unwrap();
        Self::ensure_env_mock(&mut lock);
        if let Some(map) = lock.as_mut() {
            let key = format!("{KEYRING_SERVICE_NAME}:{acct}");
            map.remove(&key);
            return Ok(());
        }
        drop(lock);

        platform::delete_password(acct)
    }

    /// Removes all stored keyring entries matching `vault_ids` and the default fallback slot.
    pub fn delete_all(vault_ids: &[String]) -> Result<(), KeyringError> {
        let mut lock = MOCK_KEYRING.lock().unwrap();
        Self::ensure_env_mock(&mut lock);
        if let Some(map) = lock.as_mut() {
            let prefix = format!("{KEYRING_SERVICE_NAME}:");
            map.retain(|k, _| !k.starts_with(&prefix));
            return Ok(());
        }
        drop(lock);

        platform::delete_all_passwords(vault_ids)
    }

    /// Returns `true` if a passphrase exists in either the vault-specific slot or default slot.
    pub fn is_ready_for_vault(vault_id: Option<&str>) -> bool {
        if let Some(vid) = vault_id.map(str::trim).filter(|s| !s.is_empty())
            && Self::get_for_vault(vid).ok().flatten().is_some()
        {
            return true;
        }
        Self::get().ok().flatten().is_some()
    }
}

#[cfg(test)]
pub(crate) static MOCK_KEYRING_TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
pub(crate) struct MockKeyringGuard<'a> {
    _lock: std::sync::MutexGuard<'a, ()>,
}

#[cfg(test)]
impl<'a> MockKeyringGuard<'a> {
    pub(crate) fn new() -> Self {
        let lock = MOCK_KEYRING_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        OsKeyring::enable_mock();
        OsKeyring::clear_mock();
        Self { _lock: lock }
    }
}

#[cfg(test)]
impl<'a> Drop for MockKeyringGuard<'a> {
    fn drop(&mut self) {
        OsKeyring::clear_mock();
        OsKeyring::disable_mock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mock_keyring_set_get_delete() {
        let _guard = MockKeyringGuard::new();

        assert!(OsKeyring::get().unwrap().is_none());

        let secret = SecretString::new("mock-secret-password".to_string());
        OsKeyring::set(&secret).unwrap();

        let retrieved = OsKeyring::get().unwrap().expect("should find password");
        assert_eq!(retrieved.expose_secret(), "mock-secret-password");

        OsKeyring::delete().unwrap();
        assert!(OsKeyring::get().unwrap().is_none());
    }

    #[test]
    fn test_keyring_headless_fallback_returns_none() {
        let _lock = MOCK_KEYRING_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        OsKeyring::disable_mock();
        assert!(OsKeyring::get().is_ok());
        assert!(OsKeyring::get_for_vault("vault-a").is_ok());
    }

    #[test]
    fn test_mock_keyring_multi_vault_isolation_and_delete_all() {
        let _guard = MockKeyringGuard::new();

        let pw_a = SecretString::new("vault-a-pass".to_string());
        let pw_b = SecretString::new("vault-b-pass".to_string());

        // Setting vault A populates vault-a and fills empty default slot
        OsKeyring::set_with_fallback(Some("vault-a"), &pw_a).unwrap();
        assert_eq!(
            OsKeyring::get_for_vault("vault-a")
                .unwrap()
                .unwrap()
                .expose_secret(),
            "vault-a-pass"
        );
        assert_eq!(
            OsKeyring::get().unwrap().unwrap().expose_secret(),
            "vault-a-pass"
        );

        // Setting vault B populates vault-b without overwriting existing default slot
        OsKeyring::set_with_fallback(Some("vault-b"), &pw_b).unwrap();
        assert_eq!(
            OsKeyring::get_for_vault("vault-b")
                .unwrap()
                .unwrap()
                .expose_secret(),
            "vault-b-pass"
        );
        assert_eq!(
            OsKeyring::get().unwrap().unwrap().expose_secret(),
            "vault-a-pass"
        );

        assert!(OsKeyring::is_ready_for_vault(Some("vault-a")));
        assert!(OsKeyring::is_ready_for_vault(Some("vault-b")));
        assert!(OsKeyring::is_ready_for_vault(Some("vault-unregistered")));

        // Delete only vault-a keeps vault-b and default intact
        OsKeyring::delete_for_vault("vault-a").unwrap();
        assert!(OsKeyring::get_for_vault("vault-a").unwrap().is_none());
        assert_eq!(
            OsKeyring::get_for_vault("vault-b")
                .unwrap()
                .unwrap()
                .expose_secret(),
            "vault-b-pass"
        );

        // Delete all clears default and all vault slots
        OsKeyring::delete_all(&["vault-a".to_string(), "vault-b".to_string()]).unwrap();
        assert!(OsKeyring::get().unwrap().is_none());
        assert!(OsKeyring::get_for_vault("vault-b").unwrap().is_none());
        assert!(!OsKeyring::is_ready_for_vault(Some("vault-b")));
    }
}
