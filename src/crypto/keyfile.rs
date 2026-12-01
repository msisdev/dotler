//! Local `0600` key file store (`~/.config/dotler/keys.toml`) and external read-only
//! password file reader (`--password-file`, `DOTLER_PASSPHRASE_FILE`, `config.toml password_file`).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::config::local::{KeyStore, LOCAL_KEYS_FILE, LocalConfig, expand_tilde};
use crate::config::lock::{ATOMIC_REPLACE_RETRIES, TMP_FILE_PREFIX};
use crate::crypto::keyring::{KEYRING_DEFAULT_USER, KeyringError, OsKeyring};
use crate::crypto::{ExposeSecret, SecretString};

/// Environment variable specifying an external read-only password file path.
pub const PASSPHRASE_FILE_ENV_VAR: &str = "DOTLER_PASSPHRASE_FILE";

/// Maximum accepted byte size for an external password file (64 KiB).
pub const PASSWORD_FILE_MAX_BYTES: usize = 65_536;

/// Required Unix permission mask for local key files (`0600`).
#[cfg(unix)]
pub const LOCAL_KEY_FILE_MODE: u32 = 0o600;

/// Checks that `path` has no group or other permission bits set on Unix (`mode & 0o077 == 0`).
fn verify_strict_permissions(path: &Path, metadata: &fs::Metadata) -> Result<(), KeyringError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(KeyringError::InsecurePasswordFilePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, metadata);
    }
    Ok(())
}

/// Checks whether `target` resides inside any of the supplied dotfile repository roots.
fn ensure_outside_repos(target: &Path, repo_roots: &[PathBuf]) -> Result<(), KeyringError> {
    let canon_target = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    for root in repo_roots {
        if root.as_os_str().is_empty() {
            continue;
        }
        let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        if canon_target.starts_with(&canon_root) {
            return Err(KeyringError::PasswordFileInsideRepo {
                path: target.to_path_buf(),
            });
        }
    }
    Ok(())
}

/// Reads and validates a single-line passphrase from an external read-only password file.
///
/// Security invariants:
/// - Target must exist and resolve to a regular file (symlinks to mounted secrets are allowed).
/// - Canonical target must NOT reside inside any registered or active dotfile repository.
/// - On Unix, group and other permission bits (`0o077`) must all be zero (`0600`/`0400`).
/// - File size is bounded to `PASSWORD_FILE_MAX_BYTES`, trailing `\r`/`\n` is stripped,
///   and empty or multi-line files are rejected.
pub fn read_password_file(
    raw_path: &Path,
    repo_roots: &[PathBuf],
) -> Result<SecretString, KeyringError> {
    let path = expand_tilde(&raw_path.to_string_lossy());
    let metadata = match fs::metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(KeyringError::PasswordFileNotFound(path));
        }
        Err(e) => return Err(KeyringError::Io(e)),
    };

    if !metadata.is_file() {
        return Err(KeyringError::InvalidPasswordFileFormat {
            path,
            reason: "target path is not a regular file".to_string(),
        });
    }

    ensure_outside_repos(&path, repo_roots)?;
    verify_strict_permissions(&path, &metadata)?;

    if metadata.len() > PASSWORD_FILE_MAX_BYTES as u64 {
        return Err(KeyringError::InvalidPasswordFileFormat {
            path,
            reason: format!(
                "password file exceeds maximum allowed size ({PASSWORD_FILE_MAX_BYTES} bytes)"
            ),
        });
    }

    let mut file = fs::File::open(&path)?;
    let mut raw = Zeroizing::new(Vec::new());
    std::io::Read::by_ref(&mut file)
        .take((PASSWORD_FILE_MAX_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > PASSWORD_FILE_MAX_BYTES {
        return Err(KeyringError::InvalidPasswordFileFormat {
            path,
            reason: format!(
                "password file exceeds maximum allowed size ({PASSWORD_FILE_MAX_BYTES} bytes)"
            ),
        });
    }

    let text = Zeroizing::new(String::from_utf8(std::mem::take(&mut *raw)).map_err(|_| {
        KeyringError::InvalidPasswordFileFormat {
            path: path.clone(),
            reason: "password file must contain valid UTF-8 text".to_string(),
        }
    })?);

    let trimmed = text.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err(KeyringError::InvalidPasswordFileFormat {
            path,
            reason: "password file is empty".to_string(),
        });
    }
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(KeyringError::InvalidPasswordFileFormat {
            path,
            reason: "password file must contain a single-line passphrase".to_string(),
        });
    }

    Ok(SecretString::new(trimmed.to_string()))
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFileDocument {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    vaults: BTreeMap<String, String>,
}

impl Drop for KeyFileDocument {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Some(ref mut d) = self.default {
            d.zeroize();
        }
        for v in self.vaults.values_mut() {
            v.zeroize();
        }
    }
}

/// Atomically writes sensitive bytes to `dest` with `0600` permissions from creation on Unix.
fn write_secret_file_atomic(dest: &Path, content: &[u8]) -> Result<(), KeyringError> {
    let parent = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.exists() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    let rand_id: u64 = crate::crypto::random_u64();
    let tmp_path = parent.join(format!("{TMP_FILE_PREFIX}{rand_id:016x}"));

    {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(LOCAL_KEY_FILE_MODE);
        }
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(LOCAL_KEY_FILE_MODE))?;
        }
        if let Err(e) = file.write_all(content).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(KeyringError::Io(e));
        }
    }

    let mut attempts = 0;
    loop {
        match fs::rename(&tmp_path, dest) {
            Ok(()) => break,
            Err(e) => {
                attempts += 1;
                if attempts >= ATOMIC_REPLACE_RETRIES {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(KeyringError::BackendError(format!(
                        "Failed to atomically replace key file {}: {e}",
                        dest.display()
                    )));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    Ok(())
}

/// Persistent `0600` local key file backend (`~/.config/dotler/keys.toml`) with
/// per-`vault_id` isolation and `"default"` fallback parity with [`OsKeyring`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileKeyStore {
    path: PathBuf,
}

impl FileKeyStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn default_store() -> Self {
        Self::new(expand_tilde(LOCAL_KEYS_FILE))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn normalize_account(account: Option<&str>) -> &str {
        account
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(KEYRING_DEFAULT_USER)
    }

    fn verify_existing_keyfile(&self) -> Result<bool, KeyringError> {
        let meta = match fs::symlink_metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(KeyringError::Io(e)),
        };

        if meta.file_type().is_symlink() {
            return Err(KeyringError::InvalidPasswordFileFormat {
                path: self.path.clone(),
                reason: "local key file must not be a symbolic link".to_string(),
            });
        }
        if !meta.is_file() {
            return Err(KeyringError::InvalidPasswordFileFormat {
                path: self.path.clone(),
                reason: "local key file path is not a regular file".to_string(),
            });
        }
        verify_strict_permissions(&self.path, &meta)?;
        Ok(true)
    }

    fn load_doc(&self) -> Result<KeyFileDocument, KeyringError> {
        if !self.verify_existing_keyfile()? {
            return Ok(KeyFileDocument::default());
        }
        let raw = Zeroizing::new(fs::read_to_string(&self.path)?);
        if raw.trim().is_empty() {
            return Ok(KeyFileDocument::default());
        }
        toml::from_str(&raw).map_err(|e| KeyringError::InvalidPasswordFileFormat {
            path: self.path.clone(),
            reason: format!("failed to parse local key file TOML: {e}"),
        })
    }

    fn save_doc(&self, doc: &KeyFileDocument) -> Result<(), KeyringError> {
        if doc.default.is_none() && doc.vaults.is_empty() {
            if self.verify_existing_keyfile()? {
                fs::remove_file(&self.path)?;
            }
            return Ok(());
        }

        let _ = self.verify_existing_keyfile()?;
        let serialized = Zeroizing::new(
            toml::to_string(doc).map_err(|e| KeyringError::BackendError(e.to_string()))?,
        );
        write_secret_file_atomic(&self.path, serialized.as_bytes())
    }

    pub fn get(&self) -> Result<Option<SecretString>, KeyringError> {
        self.get_account(None)
    }

    pub fn get_for_vault(&self, vault_id: &str) -> Result<Option<SecretString>, KeyringError> {
        self.get_account(Some(vault_id))
    }

    pub fn get_account(&self, account: Option<&str>) -> Result<Option<SecretString>, KeyringError> {
        let doc = self.load_doc()?;
        let acct = Self::normalize_account(account);
        let found = if acct == KEYRING_DEFAULT_USER {
            doc.default.as_deref()
        } else {
            doc.vaults.get(acct).map(String::as_str)
        };
        Ok(found
            .filter(|s| !s.is_empty())
            .map(|s| SecretString::new(s.to_string())))
    }

    pub fn set(&self, secret: &SecretString) -> Result<(), KeyringError> {
        self.set_account(None, secret)
    }

    pub fn set_for_vault(&self, vault_id: &str, secret: &SecretString) -> Result<(), KeyringError> {
        self.set_account(Some(vault_id), secret)
    }

    pub fn set_account(
        &self,
        account: Option<&str>,
        secret: &SecretString,
    ) -> Result<(), KeyringError> {
        let mut doc = self.load_doc()?;
        let acct = Self::normalize_account(account);
        if acct == KEYRING_DEFAULT_USER {
            doc.default = Some(secret.expose_secret().to_string());
        } else {
            doc.vaults
                .insert(acct.to_string(), secret.expose_secret().to_string());
        }
        self.save_doc(&doc)
    }

    /// Stores the secret in the vault-specific slot and fills the `"default"` slot if empty.
    pub fn set_with_fallback(
        &self,
        vault_id: Option<&str>,
        secret: &SecretString,
    ) -> Result<(), KeyringError> {
        let mut doc = self.load_doc()?;
        let trimmed = vault_id.map(str::trim).filter(|s| !s.is_empty());
        match trimmed {
            Some(vid) if vid != KEYRING_DEFAULT_USER => {
                doc.vaults
                    .insert(vid.to_string(), secret.expose_secret().to_string());
                if doc.default.as_deref().is_none_or(str::is_empty) {
                    doc.default = Some(secret.expose_secret().to_string());
                }
            }
            _ => {
                doc.default = Some(secret.expose_secret().to_string());
            }
        }
        self.save_doc(&doc)
    }

    pub fn delete(&self) -> Result<(), KeyringError> {
        self.delete_account(None)
    }

    pub fn delete_for_vault(&self, vault_id: &str) -> Result<(), KeyringError> {
        self.delete_account(Some(vault_id))
    }

    pub fn delete_account(&self, account: Option<&str>) -> Result<(), KeyringError> {
        if !self.verify_existing_keyfile()? {
            return Ok(());
        }
        let mut doc = self.load_doc()?;
        let acct = Self::normalize_account(account);
        if acct == KEYRING_DEFAULT_USER {
            doc.default = None;
        } else {
            doc.vaults.remove(acct);
        }
        self.save_doc(&doc)
    }

    pub fn delete_all(&self, _vault_ids: &[String]) -> Result<(), KeyringError> {
        if self.verify_existing_keyfile()? {
            fs::remove_file(&self.path)?;
        }
        Ok(())
    }

    pub fn is_ready_for_vault(&self, vault_id: Option<&str>) -> bool {
        if let Some(vid) = vault_id.map(str::trim).filter(|s| !s.is_empty())
            && self.get_for_vault(vid).ok().flatten().is_some()
        {
            return true;
        }
        self.get().ok().flatten().is_some()
    }
}

/// Active persistent key store backend resolved from [`LocalConfig`].
///
/// Never falls back silently from [`ActiveKeyStore::Keyring`] to [`ActiveKeyStore::File`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActiveKeyStore {
    Keyring,
    File(PathBuf),
    None,
}

impl ActiveKeyStore {
    pub fn from_key_store(ks: KeyStore) -> Self {
        match ks {
            KeyStore::Keyring => Self::Keyring,
            KeyStore::File => Self::File(expand_tilde(LOCAL_KEYS_FILE)),
            KeyStore::None => Self::None,
        }
    }

    pub fn from_local_config(cfg: &LocalConfig) -> Self {
        Self::from_key_store(cfg.effective_key_store())
    }

    pub fn is_enabled(&self) -> bool {
        !matches!(self, Self::None)
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Keyring => "keyring",
            Self::File(_) => "file",
            Self::None => "none",
        }
    }

    pub fn get(&self) -> Result<Option<SecretString>, KeyringError> {
        match self {
            Self::Keyring => OsKeyring::get(),
            Self::File(path) => FileKeyStore::new(path.clone()).get(),
            Self::None => Ok(None),
        }
    }

    pub fn get_for_vault(&self, vault_id: &str) -> Result<Option<SecretString>, KeyringError> {
        match self {
            Self::Keyring => OsKeyring::get_for_vault(vault_id),
            Self::File(path) => FileKeyStore::new(path.clone()).get_for_vault(vault_id),
            Self::None => Ok(None),
        }
    }

    pub fn set(&self, secret: &SecretString) -> Result<(), KeyringError> {
        match self {
            Self::Keyring => OsKeyring::set(secret),
            Self::File(path) => FileKeyStore::new(path.clone()).set(secret),
            Self::None => Ok(()),
        }
    }

    pub fn set_for_vault(&self, vault_id: &str, secret: &SecretString) -> Result<(), KeyringError> {
        match self {
            Self::Keyring => OsKeyring::set_for_vault(vault_id, secret),
            Self::File(path) => FileKeyStore::new(path.clone()).set_for_vault(vault_id, secret),
            Self::None => Ok(()),
        }
    }

    pub fn set_with_fallback(
        &self,
        vault_id: Option<&str>,
        secret: &SecretString,
    ) -> Result<(), KeyringError> {
        match self {
            Self::Keyring => OsKeyring::set_with_fallback(vault_id, secret),
            Self::File(path) => FileKeyStore::new(path.clone()).set_with_fallback(vault_id, secret),
            Self::None => Ok(()),
        }
    }

    pub fn delete_for_vault(&self, vault_id: &str) -> Result<(), KeyringError> {
        match self {
            Self::Keyring => OsKeyring::delete_for_vault(vault_id),
            Self::File(path) => FileKeyStore::new(path.clone()).delete_for_vault(vault_id),
            Self::None => Ok(()),
        }
    }

    pub fn is_ready_for_vault(&self, vault_id: Option<&str>) -> bool {
        match self {
            Self::Keyring => OsKeyring::is_ready_for_vault(vault_id),
            Self::File(path) => FileKeyStore::new(path.clone()).is_ready_for_vault(vault_id),
            Self::None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[cfg(unix)]
    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn test_read_password_file_valid_and_normalization() {
        let dir = tempdir().unwrap();
        let pw_file = dir.path().join("dotler.pass");
        fs::write(&pw_file, "  my secret pass  \r\n").unwrap();
        #[cfg(unix)]
        set_mode(&pw_file, 0o600);

        let secret = read_password_file(&pw_file, &[]).expect("valid 0600 file must succeed");
        assert_eq!(secret.expose_secret(), "  my secret pass  ");

        #[cfg(unix)]
        {
            set_mode(&pw_file, 0o400);
            let ro = read_password_file(&pw_file, &[]).expect("0400 read-only file must succeed");
            assert_eq!(ro.expose_secret(), "  my secret pass  ");
        }
    }

    #[test]
    fn test_read_password_file_rejects_missing_empty_and_multiline() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("missing.pass");
        assert!(matches!(
            read_password_file(&missing, &[]),
            Err(KeyringError::PasswordFileNotFound(_))
        ));

        let empty = dir.path().join("empty.pass");
        fs::write(&empty, "\n\r\n").unwrap();
        #[cfg(unix)]
        set_mode(&empty, 0o600);
        assert!(matches!(
            read_password_file(&empty, &[]),
            Err(KeyringError::InvalidPasswordFileFormat { .. })
        ));

        let multiline = dir.path().join("multi.pass");
        fs::write(&multiline, "line1\nline2\n").unwrap();
        #[cfg(unix)]
        set_mode(&multiline, 0o600);
        assert!(matches!(
            read_password_file(&multiline, &[]),
            Err(KeyringError::InvalidPasswordFileFormat { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn test_read_password_file_rejects_insecure_permissions() {
        let dir = tempdir().unwrap();
        let pw_file = dir.path().join("open.pass");
        fs::write(&pw_file, "secret123\n").unwrap();

        for bad_mode in [0o644, 0o640, 0o604, 0o660] {
            set_mode(&pw_file, bad_mode);
            let err = read_password_file(&pw_file, &[]).unwrap_err();
            assert!(
                matches!(err, KeyringError::InsecurePasswordFilePermissions { mode, .. } if mode == bad_mode),
                "mode {bad_mode:o} must be rejected, got {err:?}"
            );
            assert_eq!(err.exit_code(), 3);
        }
    }

    #[test]
    fn test_read_password_file_blocks_repo_interior_path() {
        let dir = tempdir().unwrap();
        let repo_dir = dir.path().join("my-dotfiles");
        fs::create_dir_all(repo_dir.join("secrets")).unwrap();
        let pw_inside = repo_dir.join("secrets/pass.txt");
        fs::write(&pw_inside, "dont-commit-me\n").unwrap();
        #[cfg(unix)]
        set_mode(&pw_inside, 0o600);

        let err = read_password_file(&pw_inside, &[repo_dir]).unwrap_err();
        assert!(matches!(err, KeyringError::PasswordFileInsideRepo { .. }));
        assert_eq!(err.exit_code(), 3);
    }

    #[test]
    fn test_file_key_store_multi_vault_crud_permissions_and_cleanup() {
        let dir = tempdir().unwrap();
        let keys_path = dir.path().join("dotler").join("keys.toml");
        let store = FileKeyStore::new(keys_path.clone());

        assert!(store.get().unwrap().is_none());
        assert!(!store.is_ready_for_vault(Some("vid-a")));

        let pw_a = SecretString::new("vault-a-secret".to_string());
        let pw_b = SecretString::new("vault-b-secret".to_string());

        store.set_with_fallback(Some("vid-a"), &pw_a).unwrap();
        assert!(keys_path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&keys_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "keys.toml must be created with 0600");
        }
        assert_eq!(
            store
                .get_for_vault("vid-a")
                .unwrap()
                .unwrap()
                .expose_secret(),
            "vault-a-secret"
        );
        assert_eq!(
            store.get().unwrap().unwrap().expose_secret(),
            "vault-a-secret"
        );

        // Second vault preserves existing default slot
        store.set_with_fallback(Some("vid-b"), &pw_b).unwrap();
        assert_eq!(
            store
                .get_for_vault("vid-b")
                .unwrap()
                .unwrap()
                .expose_secret(),
            "vault-b-secret"
        );
        assert_eq!(
            store.get().unwrap().unwrap().expose_secret(),
            "vault-a-secret"
        );

        // Insecure permissions on keys.toml must fail on read and write
        #[cfg(unix)]
        {
            set_mode(&keys_path, 0o644);
            assert!(matches!(
                store.get_for_vault("vid-a"),
                Err(KeyringError::InsecurePasswordFilePermissions { .. })
            ));
            set_mode(&keys_path, 0o600);
        }

        // Delete vid-a keeps vid-b and default
        store.delete_for_vault("vid-a").unwrap();
        assert!(store.get_for_vault("vid-a").unwrap().is_none());
        assert_eq!(
            store
                .get_for_vault("vid-b")
                .unwrap()
                .unwrap()
                .expose_secret(),
            "vault-b-secret"
        );

        // Deleting remaining entries cleans up keys.toml from disk
        store.delete_for_vault("vid-b").unwrap();
        store.delete().unwrap();
        assert!(!keys_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn test_file_key_store_rejects_symlink() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("real.toml");
        fs::write(&target, "default = \"pw\"\n").unwrap();
        set_mode(&target, 0o600);

        let link = dir.path().join("keys.toml");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let store = FileKeyStore::new(link);
        assert!(matches!(
            store.get(),
            Err(KeyringError::InvalidPasswordFileFormat { .. })
        ));
    }
}
