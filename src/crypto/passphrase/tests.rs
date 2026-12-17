use super::prompt::{handle_passphrase_key, render_masked_passphrase_line};
use super::*;
use crate::crypto::ExposeSecret;
use crate::crypto::keyring::MockKeyringGuard;

#[test]
fn test_resolved_passphrase_debug_redacted() {
    let resolved = ResolvedPassphrase {
        secret: SecretString::new("super-secret-pw".to_string()),
        source: PassphraseSource::OsKeyring,
    };
    let debug_str = format!("{resolved:?}");
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains("super-secret-pw"));
}

#[test]
fn test_passphrase_supply_tier1_keyring() {
    let _guard = MockKeyringGuard::new();
    OsKeyring::set(&SecretString::new("tier1-keyring-pw".to_string())).unwrap();

    let resolved = OsKeyring::resolve(false, Some("stdin-pw")).unwrap();
    assert_eq!(resolved.source, PassphraseSource::OsKeyring);
    assert_eq!(resolved.secret.expose_secret(), "tier1-keyring-pw");
}

#[test]
fn test_passphrase_supply_tier1_vault_specific_and_default_fallback() {
    let _guard = MockKeyringGuard::new();
    OsKeyring::set(&SecretString::new("default-fallback-pw".to_string())).unwrap();
    OsKeyring::set_for_vault(
        "vault-alpha",
        &SecretString::new("alpha-only-pw".to_string()),
    )
    .unwrap();

    let alpha = OsKeyring::resolve_for_vault(Some("vault-alpha"), false, None).unwrap();
    assert_eq!(alpha.source, PassphraseSource::OsKeyring);
    assert_eq!(alpha.secret.expose_secret(), "alpha-only-pw");

    let beta = OsKeyring::resolve_for_vault(Some("vault-beta"), false, None).unwrap();
    assert_eq!(beta.source, PassphraseSource::OsKeyring);
    assert_eq!(beta.secret.expose_secret(), "default-fallback-pw");
}

#[test]
fn test_passphrase_supply_tier2_stdin() {
    let _guard = MockKeyringGuard::new();
    let resolved = OsKeyring::resolve(false, Some("stdin-pw\n")).unwrap();
    assert_eq!(resolved.source, PassphraseSource::StdinPipe);
    assert_eq!(resolved.secret.expose_secret(), "stdin-pw");
}

#[test]
fn test_passphrase_supply_tier2_env() {
    let _guard = MockKeyringGuard::new();
    unsafe {
        std::env::set_var(PASSPHRASE_ENV_VAR, "env-variable-pw\n");
    }
    let resolved = OsKeyring::resolve(false, None).unwrap();
    assert_eq!(resolved.source, PassphraseSource::EnvVar);
    assert_eq!(resolved.secret.expose_secret(), "env-variable-pw");
    unsafe {
        std::env::remove_var(PASSPHRASE_ENV_VAR);
    }
}

#[test]
fn test_passphrase_supply_tier3_non_interactive_blocked() {
    let _guard = MockKeyringGuard::new();
    unsafe {
        std::env::remove_var(PASSPHRASE_ENV_VAR);
    }
    let result = OsKeyring::resolve(false, None);
    assert!(matches!(
        result,
        Err(KeyringError::PassphraseRequiredInNonInteractiveMode)
    ));
    if let Err(e) = result {
        assert_eq!(e.exit_code(), 4);
    }
}

#[test]
fn test_passphrase_key_event_state_machine() {
    use crate::tui::confirm::PromptAction;
    use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyEventState, KeyModifiers};

    let mut buf = String::new();
    for ch in ['s', 'e', 'c', 'x'] {
        assert_eq!(
            handle_passphrase_key(
                &mut buf,
                KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE)
            ),
            PromptAction::Continue
        );
    }
    assert_eq!(
        handle_passphrase_key(
            &mut buf,
            KeyEvent {
                code: KeyCode::Char('z'),
                modifiers: KeyModifiers::NONE,
                kind: KeyEventKind::Release,
                state: KeyEventState::NONE,
            }
        ),
        PromptAction::Continue
    );
    assert_eq!(
        handle_passphrase_key(
            &mut buf,
            KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE)
        ),
        PromptAction::Continue
    );
    for ch in ['r', 'e', 't', '한', '🔒'] {
        handle_passphrase_key(
            &mut buf,
            KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE),
        );
    }
    handle_passphrase_key(
        &mut buf,
        KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE),
    );
    handle_passphrase_key(
        &mut buf,
        KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE),
    );
    assert_eq!(
        handle_passphrase_key(&mut buf, KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
        PromptAction::Submit(true)
    );
    assert_eq!(buf, "secret");
    assert_eq!(
        render_masked_passphrase_line("Enter dotler vault passphrase: ", &buf),
        "Enter dotler vault passphrase: ******"
    );

    for cancel_event in [
        KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
        KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
        KeyEvent::new(
            KeyCode::Char('C'),
            KeyModifiers::CONTROL | KeyModifiers::SHIFT,
        ),
        KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL),
        KeyEvent::new(
            KeyCode::Char('D'),
            KeyModifiers::CONTROL | KeyModifiers::SHIFT,
        ),
    ] {
        assert_eq!(
            handle_passphrase_key(&mut buf, cancel_event),
            PromptAction::Cancel
        );
    }
}
