use std::path::PathBuf;

use crate::crypto::SecretString;
use crate::crypto::keyfile::{ActiveKeyStore, PASSPHRASE_FILE_ENV_VAR, read_password_file};
use crate::crypto::keyring::{KeyringError, OsKeyring, PASSPHRASE_ENV_VAR};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassphraseSource {
    CliPasswordFile,
    OsKeyring,
    KeyFile,
    StdinPipe,
    EnvPasswordFile,
    ConfigPasswordFile,
    EnvVar,
    TerminalPrompt,
}

/// Options governing multi-tier passphrase resolution across CLI flags, persistent key stores,
/// external password files, environment variables, stdin, and interactive prompts.
#[derive(Debug, Clone)]
pub struct PassphraseOptions {
    pub vault_id: Option<String>,
    pub key_store: ActiveKeyStore,
    pub cli_password_file: Option<PathBuf>,
    pub config_password_file: Option<PathBuf>,
    pub repo_roots: Vec<PathBuf>,
    pub is_interactive: bool,
    pub stdin_passphrase: Option<String>,
    pub prompt_message: Option<String>,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            vault_id: None,
            key_store: ActiveKeyStore::Keyring,
            cli_password_file: None,
            config_password_file: None,
            repo_roots: Vec::new(),
            is_interactive: false,
            stdin_passphrase: None,
            prompt_message: None,
        }
    }
}

pub struct ResolvedPassphrase {
    pub secret: SecretString,
    pub source: PassphraseSource,
}

impl std::fmt::Debug for ResolvedPassphrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedPassphrase")
            .field("secret", &"[REDACTED]")
            .field("source", &self.source)
            .finish()
    }
}

impl OsKeyring {
    pub fn resolve(
        is_interactive: bool,
        stdin_passphrase: Option<&str>,
    ) -> Result<ResolvedPassphrase, KeyringError> {
        Self::resolve_for_vault(None, is_interactive, stdin_passphrase)
    }

    pub fn resolve_for_vault(
        vault_id: Option<&str>,
        is_interactive: bool,
        stdin_passphrase: Option<&str>,
    ) -> Result<ResolvedPassphrase, KeyringError> {
        let opts = PassphraseOptions {
            vault_id: vault_id.map(str::to_string),
            key_store: ActiveKeyStore::Keyring,
            cli_password_file: None,
            config_password_file: None,
            repo_roots: Vec::new(),
            is_interactive,
            stdin_passphrase: stdin_passphrase.map(str::to_string),
            prompt_message: None,
        };
        Self::resolve_with_options(&opts)
    }

    /// Resolves a passphrase following the strict priority order:
    /// 0. Explicit CLI `--password-file`
    /// 1. Active local key store (`key_store = "keyring"` or `"file"`): `<vault_id>` then `"default"`
    /// 2. `stdin_passphrase` -> `DOTLER_PASSPHRASE_FILE` -> `config.toml password_file` -> `DOTLER_PASSPHRASE`
    /// 3. Interactive TTY prompt
    pub fn resolve_with_options(
        opts: &PassphraseOptions,
    ) -> Result<ResolvedPassphrase, KeyringError> {
        // Tier 0: Explicit CLI --password-file override
        if let Some(ref cli_file) = opts.cli_password_file {
            let secret = read_password_file(cli_file, &opts.repo_roots)?;
            return Ok(ResolvedPassphrase {
                secret,
                source: PassphraseSource::CliPasswordFile,
            });
        }

        // Tier 1: Active persistent local key store (OS Keyring or 0600 local key file)
        if opts.key_store.is_enabled() {
            let store_source = match opts.key_store {
                ActiveKeyStore::Keyring => PassphraseSource::OsKeyring,
                ActiveKeyStore::File(_) => PassphraseSource::KeyFile,
                ActiveKeyStore::None => unreachable!(),
            };
            if let Some(vid) = opts
                .vault_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                match opts.key_store.get_for_vault(vid) {
                    Ok(Some(secret)) => {
                        return Ok(ResolvedPassphrase {
                            secret,
                            source: store_source,
                        });
                    }
                    Ok(None) => {}
                    Err(e) if matches!(opts.key_store, ActiveKeyStore::File(_)) => return Err(e),
                    Err(_) => {}
                }
            }
            match opts.key_store.get() {
                Ok(Some(secret)) => {
                    return Ok(ResolvedPassphrase {
                        secret,
                        source: store_source,
                    });
                }
                Ok(None) => {}
                Err(e) if matches!(opts.key_store, ActiveKeyStore::File(_)) => return Err(e),
                Err(_) => {}
            }
        }

        // Tier 2: Stdin pipe, DOTLER_PASSPHRASE_FILE, config password_file, or DOTLER_PASSPHRASE
        if let Some(ref pass) = opts.stdin_passphrase {
            let trimmed = pass.trim_end_matches(['\r', '\n']);
            if !trimmed.is_empty() {
                return Ok(ResolvedPassphrase {
                    secret: SecretString::new(trimmed.to_string()),
                    source: PassphraseSource::StdinPipe,
                });
            }
        }

        if let Ok(env_file) = std::env::var(PASSPHRASE_FILE_ENV_VAR) {
            let trimmed = env_file.trim();
            if !trimmed.is_empty() {
                let secret = read_password_file(std::path::Path::new(trimmed), &opts.repo_roots)?;
                return Ok(ResolvedPassphrase {
                    secret,
                    source: PassphraseSource::EnvPasswordFile,
                });
            }
        }

        if let Some(ref cfg_file) = opts.config_password_file {
            let secret = read_password_file(cfg_file, &opts.repo_roots)?;
            return Ok(ResolvedPassphrase {
                secret,
                source: PassphraseSource::ConfigPasswordFile,
            });
        }

        if let Ok(env_pass) = std::env::var(PASSPHRASE_ENV_VAR) {
            let trimmed = env_pass.trim_end_matches(['\r', '\n']);
            if !trimmed.is_empty() {
                return Ok(ResolvedPassphrase {
                    secret: SecretString::new(trimmed.to_string()),
                    source: PassphraseSource::EnvVar,
                });
            }
        }

        // Tier 3: TTY prompt (only in interactive mode)
        if !opts.is_interactive {
            return Err(KeyringError::PassphraseRequiredInNonInteractiveMode);
        }

        let prompt = opts
            .prompt_message
            .as_deref()
            .unwrap_or("Enter dotler vault passphrase: ");
        Self::prompt_passphrase_with_message(prompt)
    }

    /// Prompts the user on the interactive terminal with echo disabled across Unix and Windows.
    pub fn prompt_passphrase_with_message(
        prompt: &str,
    ) -> Result<ResolvedPassphrase, KeyringError> {
        if let Some(mock_reply) = Self::take_mock_prompt_reply() {
            let trimmed = mock_reply.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                return Err(KeyringError::PromptCancelled);
            }
            return Ok(ResolvedPassphrase {
                secret: SecretString::new(trimmed.to_string()),
                source: PassphraseSource::TerminalPrompt,
            });
        }

        let mut line = read_hidden_passphrase(prompt)?;
        let trimmed_len = line.trim_end_matches(['\r', '\n']).len();
        line.truncate(trimmed_len);
        if line.is_empty() {
            zeroize::Zeroize::zeroize(&mut line);
            Err(KeyringError::PromptCancelled)
        } else {
            Ok(ResolvedPassphrase {
                secret: SecretString::new(line),
                source: PassphraseSource::TerminalPrompt,
            })
        }
    }
}

fn handle_passphrase_key(
    buf: &mut String,
    key: crossterm::event::KeyEvent,
) -> crate::tui::confirm::PromptAction {
    use crate::tui::confirm::PromptAction;
    use crossterm::event::{KeyCode, KeyEventKind, KeyModifiers};

    if key.kind == KeyEventKind::Release {
        return PromptAction::Continue;
    }

    if key.code == KeyCode::Esc
        || (matches!(key.code, KeyCode::Char('c' | 'C' | 'd' | 'D'))
            && key.modifiers.contains(KeyModifiers::CONTROL))
    {
        return PromptAction::Cancel;
    }

    match key.code {
        KeyCode::Enter => PromptAction::Submit(!buf.is_empty()),
        KeyCode::Backspace => {
            buf.pop();
            PromptAction::Continue
        }
        KeyCode::Char(c) => {
            if !key.modifiers.contains(KeyModifiers::CONTROL)
                && !key.modifiers.contains(KeyModifiers::ALT)
            {
                buf.push(c);
            }
            PromptAction::Continue
        }
        _ => PromptAction::Continue,
    }
}

fn render_masked_passphrase_line(prompt: &str, buf: &str) -> String {
    let mask: String = std::iter::repeat_n('*', buf.chars().count()).collect();
    format!("{prompt}{mask}")
}

fn read_hidden_passphrase(prompt: &str) -> Result<String, KeyringError> {
    use crate::tui::confirm::{PromptAction, RawModeGuard};
    use crossterm::event::{self, Event};
    use crossterm::terminal::{Clear, ClearType};
    use std::io::{IsTerminal, Write};

    if !std::io::stdin().is_terminal() {
        return Err(KeyringError::PromptCancelled);
    }

    let mut stderr = std::io::stderr();
    let _guard = RawModeGuard::enter().map_err(|_| KeyringError::PromptCancelled)?;
    let mut buf = zeroize::Zeroizing::new(String::new());

    loop {
        let masked_line = render_masked_passphrase_line(prompt, &buf);
        write!(stderr, "\r{}{}", Clear(ClearType::CurrentLine), masked_line)
            .map_err(|_| KeyringError::PromptCancelled)?;
        stderr.flush().map_err(|_| KeyringError::PromptCancelled)?;

        let ev = match event::read() {
            Ok(ev) => ev,
            Err(_) => {
                let _ = stderr.write_all(b"\r\n");
                let _ = stderr.flush();
                return Err(KeyringError::PromptCancelled);
            }
        };

        if let Event::Key(key_event) = ev {
            match handle_passphrase_key(&mut buf, key_event) {
                PromptAction::Continue => continue,
                PromptAction::Submit(_) => {
                    let _ = stderr.write_all(b"\r\n");
                    let _ = stderr.flush();
                    return Ok(std::mem::take(&mut *buf));
                }
                PromptAction::Cancel => {
                    let _ = stderr.write_all(b"\r\n");
                    let _ = stderr.flush();
                    return Err(KeyringError::PromptCancelled);
                }
            }
        }
    }
}

/// Creates a lazy [`Resource`](crate::config::Resource) for resolving or storing the vault passphrase.
pub fn get_password(
    use_keyring: bool,
    hint: Option<String>,
    is_interactive: bool,
    stdin_passphrase: Option<String>,
) -> crate::config::Resource<SecretString, KeyringError> {
    get_password_for_vault(None, use_keyring, hint, is_interactive, stdin_passphrase)
}

/// Creates a lazy [`Resource`](crate::config::Resource) scoped to an optional `vault_id`
/// for resolving (vault slot then default fallback) or storing the vault passphrase.
pub fn get_password_for_vault(
    vault_id: Option<String>,
    use_keyring: bool,
    hint: Option<String>,
    is_interactive: bool,
    stdin_passphrase: Option<String>,
) -> crate::config::Resource<SecretString, KeyringError> {
    let loader_vid = vault_id.clone();
    let saver_vid = vault_id;
    crate::config::Resource::new(
        move || {
            if use_keyring {
                if let Some(vid) = loader_vid
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && let Ok(Some(secret)) = OsKeyring::get_for_vault(vid)
                {
                    return Ok(secret);
                }
                if let Ok(Some(secret)) = OsKeyring::get() {
                    return Ok(secret);
                }
            }
            if let Some(ref pass) = stdin_passphrase {
                let trimmed = pass.trim_end_matches(['\r', '\n']);
                if !trimmed.is_empty() {
                    return Ok(SecretString::new(trimmed.to_string()));
                }
            }
            if let Ok(env_pass) = std::env::var(PASSPHRASE_ENV_VAR) {
                let trimmed = env_pass.trim_end_matches(['\r', '\n']);
                if !trimmed.is_empty() {
                    return Ok(SecretString::new(trimmed.to_string()));
                }
            }
            if !is_interactive {
                return Err(KeyringError::PassphraseRequiredInNonInteractiveMode);
            }
            let prompt = match hint.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(h) => format!("Enter vault passphrase (hint: {h}): "),
                None => "Enter vault passphrase: ".to_string(),
            };
            Ok(OsKeyring::prompt_passphrase_with_message(&prompt)?.secret)
        },
        move |secret: &SecretString| {
            if use_keyring {
                OsKeyring::set_with_fallback(saver_vid.as_deref(), secret)
            } else {
                Ok(())
            }
        },
    )
}

#[cfg(test)]
mod tests {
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

    #[test]
    fn test_resolve_with_options_full_priority_cascade() {
        let _guard = MockKeyringGuard::new();
        let dir = tempfile::tempdir().unwrap();
        let cli_file = dir.path().join("cli.pass");
        let env_file = dir.path().join("env.pass");
        let cfg_file = dir.path().join("cfg.pass");
        let keys_file = dir.path().join("keys.toml");
        std::fs::write(&cli_file, "cli-file-pw\n").unwrap();
        std::fs::write(&env_file, "env-file-pw\n").unwrap();
        std::fs::write(&cfg_file, "cfg-file-pw\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [&cli_file, &env_file, &cfg_file] {
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
        }

        let store = crate::crypto::keyfile::FileKeyStore::new(keys_file.clone());
        store
            .set_with_fallback(
                Some("vid-1"),
                &SecretString::new("keyfile-slot-pw".to_string()),
            )
            .unwrap();

        // Tier 0: CLI --password-file overrides FileKeyStore
        let t0 = OsKeyring::resolve_with_options(&PassphraseOptions {
            vault_id: Some("vid-1".to_string()),
            key_store: ActiveKeyStore::File(keys_file.clone()),
            cli_password_file: Some(cli_file.clone()),
            config_password_file: Some(cfg_file.clone()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(t0.source, PassphraseSource::CliPasswordFile);
        assert_eq!(t0.secret.expose_secret(), "cli-file-pw");

        // Tier 1: FileKeyStore wins over stdin, env file, config file, and env var
        let t1 = OsKeyring::resolve_with_options(&PassphraseOptions {
            vault_id: Some("vid-1".to_string()),
            key_store: ActiveKeyStore::File(keys_file),
            config_password_file: Some(cfg_file.clone()),
            stdin_passphrase: Some("stdin-pw".to_string()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(t1.source, PassphraseSource::KeyFile);
        assert_eq!(t1.secret.expose_secret(), "keyfile-slot-pw");

        // Tier 2: EnvPasswordFile > ConfigPasswordFile when key_store is None
        unsafe {
            std::env::set_var(PASSPHRASE_FILE_ENV_VAR, &env_file);
        }
        let t2_env = OsKeyring::resolve_with_options(&PassphraseOptions {
            key_store: ActiveKeyStore::None,
            config_password_file: Some(cfg_file.clone()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(t2_env.source, PassphraseSource::EnvPasswordFile);
        assert_eq!(t2_env.secret.expose_secret(), "env-file-pw");
        unsafe {
            std::env::remove_var(PASSPHRASE_FILE_ENV_VAR);
        }

        let t2_cfg = OsKeyring::resolve_with_options(&PassphraseOptions {
            key_store: ActiveKeyStore::None,
            config_password_file: Some(cfg_file),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(t2_cfg.source, PassphraseSource::ConfigPasswordFile);
        assert_eq!(t2_cfg.secret.expose_secret(), "cfg-file-pw");
    }
}
