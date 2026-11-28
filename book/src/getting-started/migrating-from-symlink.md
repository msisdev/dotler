# Migrating from Symlink

## Why dotler didn't adopt symlink

- **Broken links on atomic save**: Many editors and tools save files by writing a temporary file and renaming it, replacing your symlink with a regular file.
- **Unwanted runtime files in Git**: Symlinking an entire config directory exposes cache, lock, and log files directly inside your Git repository.
- **No per-file encryption or templates**: A symlink must point to a literal plaintext file on disk, so encrypted `.dotler.enc` / `.dotler.fenc` archives and `{{ $HOME }}` templates cannot live directly in the repository without an extra build step.
- **Windows permission issues**: Creating symlinks on Windows requires Administrator privileges or Developer Mode.

## How to Migrate

You do not need to remove your existing symlinks manually before switching to `dotler`:

1. Add your dotfile paths and selection rules to `dotler.toml`.
2. Run `dotler import`: Dotler follows OS symlinks whose resolved targets remain inside the group boundary (`~` for home groups, `.` for current-directory groups) and stores their contents as regular files in your repository (symlinks inside the repository itself or symlinks escaping the boundary are rejected).
3. Run `dotler export`: Dotler atomically replaces the old symlinks on your system with standalone regular files.
