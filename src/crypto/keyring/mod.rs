mod platform;
#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "test-hooks"))]
use std::collections::{HashMap, VecDeque};
#[cfg(any(test, feature = "test-hooks"))]
use std::sync::Mutex;
#[cfg(any(test, feature = "test-hooks"))]
use std::sync::atomic::{AtomicBool, Ordering};

use crate::crypto::{ExposeSecret, SecretString};

#[cfg(test)]
pub(crate) use self::tests::{MOCK_KEYRING_TEST_LOCK, MockKeyringGuard};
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

#[cfg(any(test, feature = "test-hooks"))]
static MOCK_KEYRING: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);
#[cfg(any(test, feature = "test-hooks"))]
static MOCK_EXPLICITLY_DISABLED: AtomicBool = AtomicBool::new(false);
#[cfg(any(test, feature = "test-hooks"))]
static MOCK_PROMPT_QUEUE: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

pub struct OsKeyring;

impl OsKeyring {
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn enable_mock() {
        let mut lock = MOCK_KEYRING.lock().unwrap();
        MOCK_EXPLICITLY_DISABLED.store(false, Ordering::SeqCst);
        *lock = Some(HashMap::new());
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub fn disable_mock() {
        let mut lock = MOCK_KEYRING.lock().unwrap();
        MOCK_EXPLICITLY_DISABLED.store(true, Ordering::SeqCst);
        *lock = None;
        Self::clear_mock_prompt_replies();
    }

    #[cfg(any(test, feature = "test-hooks"))]
    fn is_env_mock_requested() -> bool {
        match std::env::var_os("DOTLER_MOCK_KEYRING") {
            Some(val) => {
                let s = val.to_string_lossy();
                let trimmed = s.trim();
                !trimmed.is_empty() && trimmed != "0"
            }
            None => false,
        }
    }

    #[cfg(any(test, feature = "test-hooks"))]
    fn ensure_env_mock(lock: &mut Option<HashMap<String, String>>) {
        if lock.is_none()
            && !MOCK_EXPLICITLY_DISABLED.load(Ordering::SeqCst)
            && Self::is_env_mock_requested()
        {
            *lock = Some(HashMap::new());
        }
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub fn clear_mock() {
        let mut lock = MOCK_KEYRING.lock().unwrap();
        if let Some(map) = lock.as_mut() {
            map.clear();
        }
        Self::clear_mock_prompt_replies();
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub fn push_mock_prompt_reply(reply: impl Into<String>) {
        MOCK_PROMPT_QUEUE.lock().unwrap().push_back(reply.into());
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub fn clear_mock_prompt_replies() {
        MOCK_PROMPT_QUEUE.lock().unwrap().clear();
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn take_mock_prompt_reply() -> Option<String> {
        MOCK_PROMPT_QUEUE.lock().unwrap().pop_front()
    }

    #[cfg(not(any(test, feature = "test-hooks")))]
    pub(crate) fn take_mock_prompt_reply() -> Option<String> {
        None
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub fn is_mock_enabled() -> bool {
        let mut lock = MOCK_KEYRING.lock().unwrap();
        Self::ensure_env_mock(&mut lock);
        lock.is_some()
    }

    #[cfg(not(any(test, feature = "test-hooks")))]
    pub fn is_mock_enabled() -> bool {
        false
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
        #[cfg(any(test, feature = "test-hooks"))]
        {
            let mut lock = MOCK_KEYRING.lock().unwrap();
            Self::ensure_env_mock(&mut lock);
            if let Some(map) = lock.as_ref() {
                let key = format!("{KEYRING_SERVICE_NAME}:{acct}");
                return Ok(map.get(&key).map(|v| SecretString::new(v.clone())));
            }
        }

        Ok(platform::get_password(acct).ok().flatten())
    }

    pub fn set(secret: &SecretString) -> Result<(), KeyringError> {
        Self::set_account(None, secret)
    }

    pub fn set_for_vault(vault_id: &str, secret: &SecretString) -> Result<(), KeyringError> {
        Self::set_account(Some(vault_id), secret)
    }

    pub fn set_account(account: Option<&str>, secret: &SecretString) -> Result<(), KeyringError> {
        let acct = Self::normalize_account(account);
        #[cfg(any(test, feature = "test-hooks"))]
        {
            let mut lock = MOCK_KEYRING.lock().unwrap();
            Self::ensure_env_mock(&mut lock);
            if let Some(map) = lock.as_mut() {
                let key = format!("{KEYRING_SERVICE_NAME}:{acct}");
                map.insert(key, secret.expose_secret().to_string());
                return Ok(());
            }
        }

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
        #[cfg(any(test, feature = "test-hooks"))]
        {
            let mut lock = MOCK_KEYRING.lock().unwrap();
            Self::ensure_env_mock(&mut lock);
            if let Some(map) = lock.as_mut() {
                let key = format!("{KEYRING_SERVICE_NAME}:{acct}");
                map.remove(&key);
                return Ok(());
            }
        }

        platform::delete_password(acct)
    }

    /// Removes all stored keyring entries matching `vault_ids` and the default fallback slot.
    pub fn delete_all(vault_ids: &[String]) -> Result<(), KeyringError> {
        #[cfg(any(test, feature = "test-hooks"))]
        {
            let mut lock = MOCK_KEYRING.lock().unwrap();
            Self::ensure_env_mock(&mut lock);
            if let Some(map) = lock.as_mut() {
                let prefix = format!("{KEYRING_SERVICE_NAME}:");
                map.retain(|k, _| !k.starts_with(&prefix));
                return Ok(());
            }
        }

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
