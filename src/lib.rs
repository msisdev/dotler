//! `dotler` is a standalone CLI application for deterministic dotfile management
//! with selective encryption, Git sharing, and built-in AI/MCP tooling.
//!
//! SemVer 1.x compatibility guarantees apply exclusively to the CLI interface
//! (subcommands, flags, exit codes), configuration/manifest/vault file formats,
//! and `--json` / MCP contracts. All internal Rust library modules below are
//! `#[doc(hidden)]` implementation details with no public API stability guarantees.

#[doc(hidden)]
pub mod agent;
#[doc(hidden)]
pub mod cli;
#[doc(hidden)]
pub mod config;
#[doc(hidden)]
pub mod core;
#[doc(hidden)]
pub mod crypto;
#[doc(hidden)]
pub mod engine;
#[doc(hidden)]
pub mod tui;
