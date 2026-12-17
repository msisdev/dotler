//! Unit tests for the inline placeholder confirmation prompt state machine.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::*;

#[test]
fn placeholder_renders_when_empty_and_disappears_on_typing() {
    let mut prompt = ConfirmPrompt::new(DEFAULT_CONFIRM_TITLE);
    let (initial_line, initial_col) = prompt.render_input_line();
    assert!(initial_line.contains("yes"));
    assert!(initial_line.contains("\x1b["));
    assert_eq!(initial_col, 0);

    let action = prompt.handle_key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE));
    assert_eq!(action, PromptAction::Continue);
    let (typed_line, typed_col) = prompt.render_input_line();
    assert_eq!(typed_line, "y");
    assert_eq!(typed_col, 1);
}

#[test]
fn char_limit_three_and_backspace_restores_placeholder() {
    let mut prompt = ConfirmPrompt::new(DEFAULT_CONFIRM_TITLE);
    for ch in ['y', 'e', 's', 'x'] {
        prompt.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
    }
    assert_eq!(prompt.buffer, "yes");

    for _ in 0..3 {
        prompt.handle_key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
    }
    assert!(prompt.buffer.is_empty());
    let (line, col) = prompt.render_input_line();
    assert!(line.contains("yes"));
    assert_eq!(col, 0);
}

#[test]
fn only_exact_yes_approves_while_empty_typo_esc_ctrl_c_cancel() {
    // Exact "yes" + Enter -> Submit(true)
    let mut p_yes = ConfirmPrompt::new(DEFAULT_CONFIRM_TITLE);
    for ch in ['y', 'e', 's'] {
        p_yes.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
    }
    assert_eq!(
        p_yes.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
        PromptAction::Submit(true)
    );

    // Empty + Enter -> Submit(false)
    let mut p_empty = ConfirmPrompt::new(DEFAULT_CONFIRM_TITLE);
    assert_eq!(
        p_empty.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
        PromptAction::Submit(false)
    );

    // Partial "y" + Enter -> Submit(false)
    let mut p_partial = ConfirmPrompt::new(DEFAULT_CONFIRM_TITLE);
    p_partial.handle_key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE));
    assert_eq!(
        p_partial.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
        PromptAction::Submit(false)
    );

    // Esc -> Cancel
    let mut p_esc = ConfirmPrompt::new(DEFAULT_CONFIRM_TITLE);
    assert_eq!(
        p_esc.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
        PromptAction::Cancel
    );

    // Ctrl+C -> Cancel
    let mut p_ctrl_c = ConfirmPrompt::new(DEFAULT_CONFIRM_TITLE);
    assert_eq!(
        p_ctrl_c.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
        PromptAction::Cancel
    );

    // Ctrl+D (key event and synthetic \x04) -> Cancel
    let mut p_ctrl_d = ConfirmPrompt::new(DEFAULT_CONFIRM_TITLE);
    assert_eq!(
        p_ctrl_d.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL)),
        PromptAction::Cancel
    );
    let mut p_eval_ctrl_d = ConfirmPrompt::new(DEFAULT_CONFIRM_TITLE);
    assert!(!p_eval_ctrl_d.evaluate_str("yes\x04"));
}

#[test]
fn poisoned_mock_queue_mutex_recovers_gracefully() {
    let _ = std::thread::spawn(|| {
        let _guard = MOCK_CONFIRM_QUEUE.lock().unwrap_or_else(|p| p.into_inner());
        panic!("intentional poison for recovery test");
    })
    .join();

    ConfirmPrompt::clear_mock_inputs();
    ConfirmPrompt::push_mock_input("yes");
    assert!(ConfirmPrompt::has_mock_or_env_input());
    assert_eq!(ConfirmPrompt::take_mock_input().as_deref(), Some("yes"));
}
