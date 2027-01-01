use super::base64::{base64_decode, base64_encode};
use super::*;
use crate::crypto::vault::VaultKey;
use crate::crypto::{ExposeSecret, SecretString};

#[test]
fn test_encrypted_file_roundtrip_and_zero_length() {
    let vault_key = VaultKey::generate().unwrap();
    let plaintext = b"export SECRET_KEY=\"sk_live_1234567890\"\nexport DB_PASSWORD=\"supersecret\"";

    let enc = vault_key.encrypt_file(plaintext).unwrap();
    assert_eq!(enc.vault_id, vault_key.vault_id_bytes());
    assert_eq!(enc.nonce.len(), 24);
    assert_eq!(enc.ciphertext.len(), plaintext.len() + 16);

    let serialized = enc.to_bytes();
    assert_eq!(serialized.len(), 8 + 24 + plaintext.len() + 16);
    let deserialized = EncryptedFile::from_bytes(&serialized).unwrap();
    assert_eq!(enc, deserialized);
    assert_eq!(
        vault_key
            .decrypt_file(&deserialized)
            .unwrap()
            .expose_secret()
            .as_slice(),
        plaintext
    );

    let empty_enc = vault_key.encrypt_file(b"").unwrap();
    assert_eq!(empty_enc.ciphertext.len(), 16);
    let empty_bytes = empty_enc.to_bytes();
    assert_eq!(empty_bytes.len(), 48);
    let empty_dec = vault_key
        .decrypt_file(&EncryptedFile::from_bytes(&empty_bytes).unwrap())
        .unwrap();
    assert_eq!(empty_dec.expose_secret().as_slice(), b"");
}

#[test]
fn test_encrypted_file_tamper_truncation_and_wrong_key_fail() {
    let vault_key1 = VaultKey::generate().unwrap();
    let vault_key2 = VaultKey::generate().unwrap();
    let mut enc = vault_key1.encrypt_file(b"Hello, secret world!").unwrap();

    assert!(matches!(
        vault_key2.decrypt_file(&enc),
        Err(VaultError::VaultIdMismatch { .. })
    ));

    enc.ciphertext[0] ^= 0x01;
    assert!(matches!(
        vault_key1.decrypt_file(&enc),
        Err(VaultError::DecryptionFailed(_))
    ));

    enc.vault_id[0] ^= 0x01;
    assert!(matches!(
        vault_key1.decrypt_file(&enc),
        Err(VaultError::VaultIdMismatch { .. })
    ));

    assert!(matches!(
        EncryptedFile::from_bytes(&[0u8; 47]),
        Err(VaultError::InvalidEncFormat(_))
    ));
}

#[test]
fn test_full_encrypted_file_roundtrip_swap_and_cross_format_rejection() {
    let key1 = VaultKey::generate().unwrap();
    let key2 = VaultKey::generate().unwrap();

    let (fname_a, fenc_a) = key1
        .encrypt_full_file("clients/acme-prod/api.key", b"sk_live_secret")
        .unwrap();
    let (fname_a2, _) = key1
        .encrypt_full_file("./clients/acme-prod/api.key", b"updated")
        .unwrap();
    assert_eq!(fname_a, fname_a2, "path token must be deterministic");
    assert_eq!(
        fname_a.len(),
        FULL_ENC_TOKEN_HEX_LEN + FULL_ENC_SUFFIX.len()
    );
    assert!(fname_a.ends_with(FULL_ENC_SUFFIX));
    assert!(parse_fenc_filename_stem(&fname_a).is_some());
    assert!(!fname_a.contains("acme"));

    let raw_a = fenc_a.to_bytes();
    assert!(!String::from_utf8_lossy(&raw_a).contains("acme"));
    let parsed_a = FullEncryptedFile::from_bytes(&raw_a).unwrap();
    let (dec_rel, dec_plain) = key1.decrypt_full_file(&fname_a, &parsed_a).unwrap();
    assert_eq!(dec_rel, "clients/acme-prod/api.key");
    assert_eq!(dec_plain.expose_secret().as_slice(), b"sk_live_secret");

    // Swapping filename token between two .fenc files must fail AAD authentication
    let (fname_b, _) = key1
        .encrypt_full_file("clients/other/api.key", b"x")
        .unwrap();
    assert_ne!(fname_a, fname_b);
    assert!(matches!(
        key1.decrypt_full_file(&fname_b, &parsed_a),
        Err(VaultError::DecryptionFailed(_))
    ));

    // Cross-format confusion (.enc bytes parsed as .fenc or vice versa) must fail
    let content_enc = key1.encrypt_file(&[0u8; 64]).unwrap().to_bytes();
    let fake_fenc = FullEncryptedFile::from_bytes(&content_enc).unwrap();
    assert!(matches!(
        key1.decrypt_full_file(&fname_a, &fake_fenc),
        Err(VaultError::DecryptionFailed(_))
    ));
    let fake_enc = EncryptedFile::from_bytes(&raw_a).unwrap();
    assert!(matches!(
        key1.decrypt_file(&fake_enc),
        Err(VaultError::DecryptionFailed(_))
    ));

    // Legacy full-encrypted suffixes (.dotler.fenc and .fenc) must also decrypt cleanly
    let stem = parse_fenc_filename_stem(&fname_a).unwrap();
    for legacy_ext in LEGACY_FULL_ENC_SUFFIXES {
        let legacy_name = format!("{stem}{legacy_ext}");
        assert_eq!(parse_legacy_fenc_filename_stem(&legacy_name), Some(stem));
        let (legacy_rel, legacy_plain) = key1.decrypt_full_file(&legacy_name, &parsed_a).unwrap();
        assert_eq!(legacy_rel, "clients/acme-prod/api.key");
        assert_eq!(legacy_plain.expose_secret().as_slice(), b"sk_live_secret");
    }
    assert_eq!(
        strip_legacy_content_enc_suffix("secret.env.dotler.enc"),
        Some("secret.env")
    );
    assert_eq!(
        strip_legacy_content_enc_suffix("secret.env.enc"),
        Some("secret.env")
    );
    assert_eq!(strip_legacy_content_enc_suffix("secret.env.e.dotler"), None);

    // Empty-stem filenames and non-32-hex .fenc names must never be misclassified as encrypted
    for bare in [
        ".e.dotler",
        "dir/.e.dotler",
        ".enc",
        "dir/.enc",
        ".dotler.enc",
        "dir/.dotler.enc",
    ] {
        assert!(!is_content_enc_name(bare), "bare={bare}");
        assert_eq!(strip_content_enc_suffix(bare), None, "bare={bare}");
        assert_eq!(strip_legacy_content_enc_suffix(bare), None, "bare={bare}");
        assert!(!is_legacy_enc_name(bare), "bare={bare}");
    }
    for bad_fenc in [
        "notes.fenc",
        "notes.dotler.fenc",
        "ABCDEF0123456789ABCDEF0123456789.fenc",
        "short1234.dotler.fenc",
    ] {
        assert_eq!(parse_legacy_fenc_filename_stem(bad_fenc), None);
        assert!(!is_legacy_enc_name(bad_fenc));
    }

    // Different vault key produces a different filename token and rejects decryption
    assert_ne!(
        fname_a,
        key2.derive_full_enc_filename("clients/acme-prod/api.key")
    );
    assert!(matches!(
        key2.decrypt_full_file(&fname_a, &parsed_a),
        Err(VaultError::VaultIdMismatch { .. })
    ));
}

#[test]
fn test_vault_slot_wrap_and_unwrap_success() {
    let passphrase = SecretString::new("test-passphrase-123".to_string());
    let vault_key = VaultKey::generate().unwrap();
    let expected_id = vault_key.vault_id();

    let slot = VaultSlot::wrap(&passphrase, &vault_key).unwrap();
    assert_eq!(slot.salt.len(), 16);
    assert_eq!(slot.nonce.len(), 24);
    assert_eq!(slot.ciphertext.len(), 48);
    assert_eq!(slot.to_bytes().len(), 88);

    let recovered = slot.unwrap(&passphrase, Some(&expected_id)).unwrap();
    assert_eq!(recovered.expose(), vault_key.expose());
    assert_eq!(recovered.vault_id(), expected_id);
}

#[test]
fn test_vault_slot_unwrap_wrong_passphrase_and_id_mismatch_fail() {
    let passphrase = SecretString::new("correct-password".to_string());
    let wrong_passphrase = SecretString::new("wrong-password".to_string());
    let vault_key = VaultKey::generate().unwrap();

    let slot = VaultSlot::wrap(&passphrase, &vault_key).unwrap();
    assert!(matches!(
        slot.unwrap(&wrong_passphrase, None),
        Err(VaultError::InvalidSecret)
    ));

    let err = slot
        .unwrap(&passphrase, Some("0123456789abcdef"))
        .unwrap_err();
    assert!(matches!(
        err,
        VaultError::VaultIdMismatch { expected, actual }
            if expected == "0123456789abcdef" && actual == vault_key.vault_id()
    ));
}

#[test]
fn test_vault_slot_base64_roundtrip_and_invalid_inputs() {
    let passphrase = SecretString::new("my-secret-vault".to_string());
    let vault_key = VaultKey::generate().unwrap();
    let slot = VaultSlot::wrap(&passphrase, &vault_key).unwrap();

    let decoded_slot = VaultSlot::from_base64(&slot.to_base64()).unwrap();
    assert_eq!(slot, decoded_slot);
    assert_eq!(
        decoded_slot.unwrap(&passphrase, None).unwrap().expose(),
        vault_key.expose()
    );

    for bad in [
        &base64_encode(&[0u8; 87]),
        &base64_encode(&[0u8; 89]),
        "not-valid-base64!@#$",
    ] {
        assert!(matches!(
            VaultSlot::from_base64(bad),
            Err(VaultError::InvalidSlotFormat(_))
        ));
    }
}

#[test]
fn test_rfc4648_base64_vectors_and_non_canonical_rejection() {
    for &(raw, expected_b64) in &[
        (b"".as_slice(), ""),
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg=="),
        (b"fooba", "Zm9vYmE="),
        (b"foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(base64_encode(raw), expected_b64);
        assert_eq!(base64_decode(expected_b64).unwrap(), raw);
    }
    assert!(base64_decode("Zg=A").is_err());
    assert!(base64_decode("Zm9=").is_err());
    assert!(base64_decode("Zg==Zg==").is_err());
}
