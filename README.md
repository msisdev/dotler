<h1 align="center">dotler</h1>

`dotler` is a dotfile manager with...
- selective encryption
- git sharing
- built-in AI/MCP tooling

Official documentation & manual: [https://msisdev.github.io/dotler/](https://msisdev.github.io/dotler/)
Release notes & migration guide: [CHANGELOG.md](CHANGELOG.md)

## Installation

### With Script
Linux / macOS

```sh
curl -fsSL https://msisdev.github.io/dotler/install.sh | sh
```

Windows (PowerShell)

```powershell
irm https://msisdev.github.io/dotler/install.ps1 | iex
```

### With Cargo
```sh
# Build latest version
cargo install dotler

# Or build latest main branch from GitHub
cargo install --git https://github.com/msisdev/dotler --locked
```

## Quick Overview

```sh
dotler init
dotler check
dotler status
dotler import
dotler export
dotler tidy [--purge]
dotler vault init
dotler vault from <file | git | url> <source>
dotler vault rotate <password | recovery | key>
dotler vault <ls | recover>
dotler git <ls | clone | install | uninstall>
dotler ai
dotler mcp
dotler update [--check] [--version <tag>] [--force] [-y]
```

---

**Compatibility**: `dotler` is a standalone CLI application. SemVer `1.x` guarantees apply to the CLI interface, configuration/manifest/vault formats, and `--json` / MCP contracts; internal Rust library modules are hidden and unstable.

*This project was generated with AI.*
