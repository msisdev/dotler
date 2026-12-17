use super::*;

#[test]
fn test_bip39_mnemonic_generation_and_validation() {
    let mnemonic = RecoveryMnemonic::generate().unwrap();
    let words: Vec<&str> = mnemonic.phrase().split_whitespace().collect();
    assert_eq!(words.len(), 12);
    assert!(RecoveryMnemonic::validate(mnemonic.phrase()).is_ok());

    let too_short = words[0..11].join(" ");
    assert!(matches!(
        RecoveryMnemonic::validate(&too_short),
        Err(VaultError::InvalidMnemonic(_))
    ));

    let mut too_long_words = words.clone();
    too_long_words.push(words[0]);
    assert!(matches!(
        RecoveryMnemonic::validate(&too_long_words.join(" ")),
        Err(VaultError::InvalidMnemonic(_))
    ));

    let mut corrupted_words = words;
    corrupted_words[0] = "notaword";
    assert!(matches!(
        RecoveryMnemonic::validate(&corrupted_words.join(" ")),
        Err(VaultError::InvalidMnemonic(_))
    ));
}

#[test]
fn test_recovery_mnemonic_debug_redacted() {
    let mnemonic = RecoveryMnemonic::generate().unwrap();
    let debug_str = format!("{mnemonic:?}");
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains(mnemonic.phrase().split_whitespace().next().unwrap()));
}
