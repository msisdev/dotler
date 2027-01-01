//! Unit tests for D-Bus address parsing, mock Secret Service roundtrips, and live bus access.

use std::io::Write;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;

use crate::crypto::ExposeSecret;

use super::client::DbusClient;
use super::fake_server::spawn_fake_secret_service;
use super::{
    BusSocketEndpoint, connect_session_bus, delete_all_passwords_on_client,
    delete_password_on_client, get_password_on_client, parse_dbus_addresses, percent_decode,
    set_password_on_client,
};

#[test]
fn test_parse_dbus_addresses_and_percent_decoding() {
    let parsed =
        parse_dbus_addresses("tcp:host=127.0.0.1;unix:path=/tmp/my%20bus%2dsock,guid=001122")
            .unwrap();
    assert_eq!(
        parsed,
        vec![BusSocketEndpoint::Path(PathBuf::from("/tmp/my bus-sock"))]
    );
    assert!(parse_dbus_addresses("tcp:host=127.0.0.1").is_err());
    assert!(percent_decode("/tmp/%ZZ").is_err());
}

#[test]
fn test_dbus_secret_service_roundtrip_multi_vault_over_unix_socket() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("bus.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let server_thread = spawn_fake_secret_service(listener);

    let connect_fake = || {
        let stream = UnixStream::connect(&sock_path).unwrap();
        DbusClient::from_stream(stream, false).unwrap()
    };

    let svc = "dotler-mock-svc";
    assert!(
        get_password_on_client(&mut connect_fake(), svc, "default")
            .unwrap()
            .is_none()
    );

    set_password_on_client(&mut connect_fake(), svc, "default", "default-passphrase").unwrap();
    set_password_on_client(
        &mut connect_fake(),
        svc,
        "a1b2c3d4e5f60718",
        "vault-alpha-secret",
    )
    .unwrap();
    set_password_on_client(
        &mut connect_fake(),
        svc,
        "deadbeefcafebabe",
        "vault-beta-secret",
    )
    .unwrap();

    assert_eq!(
        get_password_on_client(&mut connect_fake(), svc, "default")
            .unwrap()
            .as_ref()
            .map(|s| s.expose_secret().as_str()),
        Some("default-passphrase")
    );
    assert_eq!(
        get_password_on_client(&mut connect_fake(), svc, "a1b2c3d4e5f60718")
            .unwrap()
            .as_ref()
            .map(|s| s.expose_secret().as_str()),
        Some("vault-alpha-secret")
    );
    assert_eq!(
        get_password_on_client(&mut connect_fake(), svc, "deadbeefcafebabe")
            .unwrap()
            .as_ref()
            .map(|s| s.expose_secret().as_str()),
        Some("vault-beta-secret")
    );

    // Overwrite in-place via replace=true
    set_password_on_client(
        &mut connect_fake(),
        svc,
        "a1b2c3d4e5f60718",
        "rotated-alpha-secret",
    )
    .unwrap();
    assert_eq!(
        get_password_on_client(&mut connect_fake(), svc, "a1b2c3d4e5f60718")
            .unwrap()
            .as_ref()
            .map(|s| s.expose_secret().as_str()),
        Some("rotated-alpha-secret")
    );

    // Single vault deletion preserves default and other vault
    delete_password_on_client(&mut connect_fake(), svc, "a1b2c3d4e5f60718").unwrap();
    assert!(
        get_password_on_client(&mut connect_fake(), svc, "a1b2c3d4e5f60718")
            .unwrap()
            .is_none()
    );
    assert_eq!(
        get_password_on_client(&mut connect_fake(), svc, "default")
            .unwrap()
            .as_ref()
            .map(|s| s.expose_secret().as_str()),
        Some("default-passphrase")
    );
    assert_eq!(
        get_password_on_client(&mut connect_fake(), svc, "deadbeefcafebabe")
            .unwrap()
            .as_ref()
            .map(|s| s.expose_secret().as_str()),
        Some("vault-beta-secret")
    );

    // Bulk deletion clears remaining entries
    delete_all_passwords_on_client(&mut connect_fake(), svc, &["deadbeefcafebabe".to_string()])
        .unwrap();
    assert!(
        get_password_on_client(&mut connect_fake(), svc, "default")
            .unwrap()
            .is_none()
    );
    assert!(
        get_password_on_client(&mut connect_fake(), svc, "deadbeefcafebabe")
            .unwrap()
            .is_none()
    );

    if let Ok(mut stop_conn) = UnixStream::connect(&sock_path) {
        let _ = stop_conn.write_all(&[1u8]);
    }
    drop(std::fs::remove_file(&sock_path));
    drop(tmp);
    let _ = server_thread.join();
}

#[test]
fn test_live_session_bus_without_external_binaries_when_unlocked() {
    let Ok(stream) = connect_session_bus() else {
        return;
    };
    let Ok(mut client) = DbusClient::from_stream(stream, false) else {
        return;
    };

    let svc = format!("dotler-ephemeral-test-{:016x}", crate::crypto::random_u64());
    let acct = "ephemeral-vault";

    if set_password_on_client(&mut client, &svc, acct, "native-dbus-secret-123").is_ok() {
        let mut reader_client =
            DbusClient::from_stream(connect_session_bus().unwrap(), false).unwrap();
        assert_eq!(
            get_password_on_client(&mut reader_client, &svc, acct)
                .unwrap()
                .as_ref()
                .map(|s| s.expose_secret().as_str()),
            Some("native-dbus-secret-123")
        );

        let mut updater_client =
            DbusClient::from_stream(connect_session_bus().unwrap(), false).unwrap();
        set_password_on_client(&mut updater_client, &svc, acct, "native-dbus-secret-456").unwrap();

        let mut verify_client =
            DbusClient::from_stream(connect_session_bus().unwrap(), false).unwrap();
        assert_eq!(
            get_password_on_client(&mut verify_client, &svc, acct)
                .unwrap()
                .as_ref()
                .map(|s| s.expose_secret().as_str()),
            Some("native-dbus-secret-456")
        );

        let mut del_client =
            DbusClient::from_stream(connect_session_bus().unwrap(), false).unwrap();
        delete_password_on_client(&mut del_client, &svc, acct).unwrap();

        let mut final_client =
            DbusClient::from_stream(connect_session_bus().unwrap(), false).unwrap();
        assert!(
            get_password_on_client(&mut final_client, &svc, acct)
                .unwrap()
                .is_none()
        );
    }
}
