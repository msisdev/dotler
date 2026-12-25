#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(all(unix, not(target_os = "macos")))]
use super::KeyringError;
#[cfg(all(unix, not(target_os = "macos")))]
use crate::crypto::SecretString;

#[cfg(target_os = "macos")]
pub(super) use self::macos::{delete_all_passwords, delete_password, get_password, set_password};

#[cfg(target_os = "windows")]
pub(super) use self::windows::{delete_all_passwords, delete_password, get_password, set_password};

#[cfg(all(unix, not(target_os = "macos")))]
pub(super) fn get_password(account: &str) -> Result<Option<SecretString>, KeyringError> {
    crate::crypto::secret_service::get_password(account)
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(super) fn set_password(account: &str, secret: &str) -> Result<(), KeyringError> {
    crate::crypto::secret_service::set_password(account, secret)
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(super) fn delete_password(account: &str) -> Result<(), KeyringError> {
    crate::crypto::secret_service::delete_password(account)
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(super) fn delete_all_passwords(vault_ids: &[String]) -> Result<(), KeyringError> {
    crate::crypto::secret_service::delete_all_passwords(vault_ids)
}

#[cfg(any(target_os = "macos", test))]
const MACOS_B64_PREFIX: &str = "dotler-b64:";

/// Encodes a passphrase into an ASCII-only Base64 envelope for macOS `/usr/bin/security`.
///
/// Modern macOS `security find-generic-password -w` hex-encodes non-ASCII or control bytes;
/// storing an ASCII-only Base64 envelope avoids silent corruption of UTF-8 passphrases.
#[cfg(any(target_os = "macos", test))]
pub(super) fn encode_macos_secret(secret: &str) -> zeroize::Zeroizing<String> {
    let mut encoded = String::with_capacity(MACOS_B64_PREFIX.len() + secret.len().div_ceil(3) * 4);
    encoded.push_str(MACOS_B64_PREFIX);
    encoded.push_str(&crate::crypto::cipher::base64_encode(secret.as_bytes()));
    zeroize::Zeroizing::new(encoded)
}

/// Decodes a macOS Keychain entry returned by `/usr/bin/security find-generic-password -w`.
///
/// Decodes `dotler-b64:` envelopes back to exact UTF-8 while preserving legacy plain-ASCII entries.
#[cfg(any(target_os = "macos", test))]
pub(super) fn decode_macos_secret(raw: &str) -> Option<crate::crypto::SecretString> {
    use zeroize::Zeroize;

    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return None;
    }
    if let Some(b64) = trimmed.strip_prefix(MACOS_B64_PREFIX)
        && let Ok(mut bytes) = crate::crypto::cipher::base64_decode(b64)
    {
        match String::from_utf8(bytes.clone()) {
            Ok(decoded) => {
                bytes.zeroize();
                return if decoded.is_empty() {
                    None
                } else {
                    Some(crate::crypto::SecretString::new(decoded))
                };
            }
            Err(_) => {
                bytes.zeroize();
            }
        }
    }
    Some(crate::crypto::SecretString::new(trimmed.to_string()))
}

#[cfg(test)]
mod macos_encoding_tests {
    use super::{decode_macos_secret, encode_macos_secret};
    use crate::crypto::ExposeSecret;

    #[test]
    fn test_macos_secret_b64_envelope_roundtrips_utf8_and_special_chars() {
        let cases = [
            "simple-ascii-pass",
            "deadbeef01234567",
            "비밀번호-테스트-🔑",
            " leading and trailing spaces ",
            "line1\nline2\t\"quotes\" 'single' $VAR",
        ];
        for secret in cases {
            let encoded = encode_macos_secret(secret);
            assert!(
                encoded.is_ascii() && !encoded.contains([' ', '\n', '\r', '\t']),
                "encoded macOS keychain value must stay printable ASCII: {}",
                encoded.as_str()
            );
            let mut simulated_stdout = format!("{}\n", encoded.as_str());
            let decoded =
                decode_macos_secret(&simulated_stdout).expect("encoded secret must decode cleanly");
            assert_eq!(decoded.expose_secret(), secret);
            simulated_stdout.clear();
        }
    }

    #[test]
    fn test_macos_secret_decode_preserves_legacy_plain_ascii_and_rejects_empty() {
        let legacy = decode_macos_secret("legacy-plain-pass\n").expect("legacy pass must decode");
        assert_eq!(legacy.expose_secret(), "legacy-plain-pass");
        assert!(decode_macos_secret("").is_none());
        assert!(decode_macos_secret("\r\n").is_none());
    }
}
