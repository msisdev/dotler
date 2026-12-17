use std::sync::Mutex;

use super::*;

pub(crate) static MOCK_KEYRING_TEST_LOCK: Mutex<()> = Mutex::new(());

pub(crate) struct MockKeyringGuard<'a> {
    _lock: std::sync::MutexGuard<'a, ()>,
}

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

impl<'a> Drop for MockKeyringGuard<'a> {
    fn drop(&mut self) {
        OsKeyring::clear_mock();
        OsKeyring::disable_mock();
    }
}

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
