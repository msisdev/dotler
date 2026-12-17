mod prompt;
#[cfg(test)]
mod tests;

use self::prompt::read_hidden_passphrase;
use crate::crypto::SecretString;
use crate::crypto::keyring::{KeyringError, OsKeyring, PASSPHRASE_ENV_VAR};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassphraseSource {
    OsKeyring,
    EnvVar,
    StdinPipe,
    TerminalPrompt,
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
        resolve_passphrase_cascade(vault_id, true, is_interactive, stdin_passphrase, || {
            "Enter dotler vault passphrase: ".to_string()
        })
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

fn resolve_passphrase_cascade(
    vault_id: Option<&str>,
    use_keyring: bool,
    is_interactive: bool,
    stdin_passphrase: Option<&str>,
    build_prompt: impl FnOnce() -> String,
) -> Result<ResolvedPassphrase, KeyringError> {
    // Tier 1: Vault-specific OS Keyring slot, then default fallback slot
    if use_keyring {
        if let Some(vid) = vault_id.map(str::trim).filter(|s| !s.is_empty())
            && let Ok(Some(secret)) = OsKeyring::get_for_vault(vid)
        {
            return Ok(ResolvedPassphrase {
                secret,
                source: PassphraseSource::OsKeyring,
            });
        }
        if let Ok(Some(secret)) = OsKeyring::get() {
            return Ok(ResolvedPassphrase {
                secret,
                source: PassphraseSource::OsKeyring,
            });
        }
    }

    // Tier 2: Stdin pipe or Environment variable
    if let Some(pass) = stdin_passphrase {
        let trimmed = pass.trim_end_matches(['\r', '\n']);
        if !trimmed.is_empty() {
            return Ok(ResolvedPassphrase {
                secret: SecretString::new(trimmed.to_string()),
                source: PassphraseSource::StdinPipe,
            });
        }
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
    if !is_interactive {
        return Err(KeyringError::PassphraseRequiredInNonInteractiveMode);
    }

    let prompt = build_prompt();
    OsKeyring::prompt_passphrase_with_message(&prompt)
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
            resolve_passphrase_cascade(
                loader_vid.as_deref(),
                use_keyring,
                is_interactive,
                stdin_passphrase.as_deref(),
                || match hint.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(h) => format!("Enter vault passphrase (hint: {h}): "),
                    None => "Enter vault passphrase: ".to_string(),
                },
            )
            .map(|resolved| resolved.secret)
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
