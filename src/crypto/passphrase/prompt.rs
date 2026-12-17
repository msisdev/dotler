use std::io::{IsTerminal, Write};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::terminal::{Clear, ClearType};

use crate::crypto::keyring::KeyringError;
use crate::tui::confirm::{PromptAction, RawModeGuard};

pub(super) fn handle_passphrase_key(buf: &mut String, key: KeyEvent) -> PromptAction {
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

pub(super) fn render_masked_passphrase_line(prompt: &str, buf: &str) -> String {
    let mask: String = std::iter::repeat_n('*', buf.chars().count()).collect();
    format!("{prompt}{mask}")
}

pub(super) fn read_hidden_passphrase(prompt: &str) -> Result<String, KeyringError> {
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
