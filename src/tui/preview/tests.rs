//! Unit tests for inline badge previews, arrows, visibility filtering, and summary footers.

use std::path::PathBuf;

use crate::tui::strip_ansi;

use super::*;

#[test]
fn group_headers_and_five_column_arrows_render_correctly() {
    let items = vec![
        PreviewItem {
            group_name: "nvim".to_string(),
            os_path: PathBuf::from("~/.config/nvim/init.lua"),
            os_op: BadgeOp::Okay,
            repo_path: PathBuf::from("~/dotfiles/nvim/init.lua"),
            repo_op: BadgeOp::Overwrite,
            arrow: PreviewArrow::PlainToRepo,
        },
        PreviewItem {
            group_name: "bash".to_string(),
            os_path: PathBuf::from("~/.bashrc"),
            os_op: BadgeOp::Okay,
            repo_path: PathBuf::from("~/dotfiles/bash/.bashrc.dotler.enc"),
            repo_op: BadgeOp::Overwrite,
            arrow: PreviewArrow::EncryptToRepo,
        },
        PreviewItem {
            group_name: "zsh".to_string(),
            os_path: PathBuf::from("~/.zshrc"),
            os_op: BadgeOp::Overwrite,
            repo_path: PathBuf::from("~/dotfiles/zsh/.zshrc.dotler.enc"),
            repo_op: BadgeOp::Okay,
            arrow: PreviewArrow::DecryptToOs,
        },
    ];

    let (raw, counts) = format_preview(&items, false);
    let plain = strip_ansi(&raw);

    assert_eq!(counts.overwrite, 3);
    assert!(
        plain.contains("[nvim]\n▐o▌ ~/.config/nvim/init.lua\n───▸ ▐w▌ ~/dotfiles/nvim/init.lua")
    );
    assert!(plain.contains("[bash]\n▐o▌ ~/.bashrc\n──🔒 ▐w▌ ~/dotfiles/bash/.bashrc.dotler.enc"));
    assert!(plain.contains("[zsh]\n▐w▌ ~/.zshrc\n🔑── ▐o▌ ~/dotfiles/zsh/.zshrc.dotler.enc"));
}

#[test]
fn default_mode_filters_to_overwrite_and_delete_and_omits_empty_groups() {
    let items = vec![
        PreviewItem {
            group_name: "git".to_string(),
            os_path: PathBuf::from("~/.gitconfig"),
            os_op: BadgeOp::Okay,
            repo_path: PathBuf::from("~/dotfiles/git/.gitconfig"),
            repo_op: BadgeOp::Create,
            arrow: PreviewArrow::PlainToRepo,
        },
        PreviewItem {
            group_name: "tmux".to_string(),
            os_path: PathBuf::from("~/.tmux.conf"),
            os_op: BadgeOp::Okay,
            repo_path: PathBuf::from("~/dotfiles/tmux/.tmux.conf"),
            repo_op: BadgeOp::Okay,
            arrow: PreviewArrow::PlainToRepo,
        },
        PreviewItem {
            group_name: "nvim".to_string(),
            os_path: PathBuf::from("~/.config/nvim/init.lua"),
            os_op: BadgeOp::Okay,
            repo_path: PathBuf::from("~/dotfiles/nvim/init.lua"),
            repo_op: BadgeOp::Overwrite,
            arrow: PreviewArrow::PlainToRepo,
        },
    ];

    let (raw, counts) = format_preview(&items, false);
    let plain = strip_ansi(&raw);

    assert_eq!(counts.create, 1);
    assert_eq!(counts.overwrite, 1);
    assert_eq!(counts.okay, 1);
    assert_eq!(counts.total_updates(), 2);

    assert!(
        !plain.contains("[git]"),
        "Create-only group must be omitted when view_all = false"
    );
    assert!(
        !plain.contains("[tmux]"),
        "Okay-only group must be omitted when view_all = false"
    );
    assert!(plain.contains("[nvim]"), "Overwrite group must be shown");
    assert!(plain.contains("<Summary>\n▐c▌create 1   ▐w▌overwrite 1   ▐d▌delete 0   ▐o▌okay 1"));
}

#[test]
fn create_only_renders_summary_footer_without_item_lines() {
    let items = vec![PreviewItem {
        group_name: "git".to_string(),
        os_path: PathBuf::from("~/.gitconfig"),
        os_op: BadgeOp::Okay,
        repo_path: PathBuf::from("~/dotfiles/git/.gitconfig"),
        repo_op: BadgeOp::Create,
        arrow: PreviewArrow::PlainToRepo,
    }];

    let (raw, counts) = format_preview(&items, false);
    let plain = strip_ansi(&raw);

    assert_eq!(counts.create, 1);
    assert_eq!(counts.overwrite, 0);
    assert!(counts.total_updates() > 0);
    assert!(!plain.contains("[git]"));
    assert!(!plain.contains("~/.gitconfig"));
    assert!(!plain.contains("╭"));
    assert_eq!(
        plain.trim_end(),
        "<Summary>\n▐c▌create 1   ▐w▌overwrite 0   ▐d▌delete 0   ▐o▌okay 0"
    );
}

#[test]
fn zero_updates_prints_all_ok_message_only() {
    let items = vec![PreviewItem {
        group_name: "git".to_string(),
        os_path: PathBuf::from("~/.gitconfig"),
        os_op: BadgeOp::Okay,
        repo_path: PathBuf::from("~/dotfiles/git/.gitconfig"),
        repo_op: BadgeOp::Okay,
        arrow: PreviewArrow::PlainToRepo,
    }];

    let (raw, counts) = format_preview(&items, false);
    assert_eq!(counts.total_updates(), 0);
    assert_eq!(raw.trim(), ALL_OK_MESSAGE);
}
