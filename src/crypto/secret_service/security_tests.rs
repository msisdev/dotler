use std::io::Write;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use crate::crypto::ExposeSecret;
use crate::crypto::keyring::KeyringError;

use super::client::{DbusClient, ITEM_IFACE, PROMPT_IFACE, SERVICE_IFACE, SESSION_IFACE};
use super::fake_server::{handle_fake_sasl_handshake, read_server_call, send_return};
use super::wire::{
    DbusReader, DbusWriter, Endian, FIELD_ERROR_NAME, FIELD_INTERFACE, FIELD_MEMBER, FIELD_PATH,
    FIELD_REPLY_SERIAL, FIELD_SIGNATURE, MAX_DBUS_CONTAINER_DEPTH, MSG_ERROR, MSG_SIGNAL,
};
use super::{delete_all_passwords_on_client, get_password_on_client};

fn send_signal(
    stream: &mut UnixStream,
    serial: u32,
    path: &str,
    interface: &str,
    member: &str,
    sig: &str,
    write_body: impl FnOnce(&mut DbusWriter),
) {
    let mut body = DbusWriter::new();
    write_body(&mut body);

    let mut frame = DbusWriter::new();
    frame.buf.extend_from_slice(&[b'l', MSG_SIGNAL, 0, 1]);
    frame.write_u32(body.buf.len() as u32);
    frame.write_u32(serial);
    frame.write_array(8, |hdr| {
        hdr.pad_to(8);
        hdr.write_u8(FIELD_PATH);
        hdr.write_sig("o");
        hdr.write_str(path);

        hdr.pad_to(8);
        hdr.write_u8(FIELD_INTERFACE);
        hdr.write_sig("s");
        hdr.write_str(interface);

        hdr.pad_to(8);
        hdr.write_u8(FIELD_MEMBER);
        hdr.write_sig("s");
        hdr.write_str(member);

        if !sig.is_empty() {
            hdr.pad_to(8);
            hdr.write_u8(FIELD_SIGNATURE);
            hdr.write_sig("g");
            hdr.write_sig(sig);
        }
    });
    frame.pad_to(8);
    frame.buf.extend_from_slice(&body.buf);
    let _ = stream.write_all(&frame.buf);
}

fn send_error(
    stream: &mut UnixStream,
    serial: u32,
    reply_serial: u32,
    error_name: &str,
    detail: &str,
) {
    let mut body = DbusWriter::new();
    body.write_str(detail);

    let mut frame = DbusWriter::new();
    frame.buf.extend_from_slice(&[b'l', MSG_ERROR, 0, 1]);
    frame.write_u32(body.buf.len() as u32);
    frame.write_u32(serial);
    frame.write_array(8, |hdr| {
        hdr.pad_to(8);
        hdr.write_u8(FIELD_ERROR_NAME);
        hdr.write_sig("s");
        hdr.write_str(error_name);

        hdr.pad_to(8);
        hdr.write_u8(FIELD_REPLY_SERIAL);
        hdr.write_sig("u");
        hdr.write_u32(reply_serial);

        hdr.pad_to(8);
        hdr.write_u8(FIELD_SIGNATURE);
        hdr.write_sig("g");
        hdr.write_sig("s");
    });
    frame.pad_to(8);
    frame.buf.extend_from_slice(&body.buf);
    let _ = stream.write_all(&frame.buf);
}

fn spawn_racy_prompt_server(
    listener: UnixListener,
    dismiss_prompt: bool,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        if !handle_fake_sasl_handshake(&mut stream) {
            return;
        }
        let prompt_path = "/org/freedesktop/secrets/prompt/p1";
        let mut server_serial = 200u32;
        while let Ok(call) = read_server_call(&mut stream) {
            match (call.iface.as_str(), call.member.as_str()) {
                ("org.freedesktop.DBus", "Hello") => {
                    send_return(&mut stream, server_serial, call.serial, "s", |w| {
                        w.write_str(":1.99");
                    });
                }
                (SERVICE_IFACE, "OpenSession") => {
                    send_return(&mut stream, server_serial, call.serial, "vo", |w| {
                        w.write_sig("s");
                        w.write_str("");
                        w.write_str("/org/freedesktop/secrets/session/s1");
                    });
                }
                (SESSION_IFACE, "Close") => {
                    send_return(&mut stream, server_serial, call.serial, "", |_| {});
                    break;
                }
                (SERVICE_IFACE, "SearchItems") => {
                    send_return(&mut stream, server_serial, call.serial, "aoao", |w| {
                        w.write_array(4, |_| {});
                        w.write_array(4, |arr| {
                            arr.write_str("/org/freedesktop/secrets/collection/login/locked1");
                        });
                    });
                }
                (SERVICE_IFACE, "Unlock") => {
                    send_return(&mut stream, server_serial, call.serial, "aoo", |w| {
                        w.write_array(4, |_| {});
                        w.write_str(prompt_path);
                    });
                }
                (PROMPT_IFACE, "Prompt") => {
                    // Send Prompt.Completed BEFORE Prompt's METHOD_RETURN to trigger the signal race.
                    send_signal(
                        &mut stream,
                        server_serial,
                        prompt_path,
                        PROMPT_IFACE,
                        "Completed",
                        "bv",
                        |w| {
                            w.write_bool(dismiss_prompt);
                            w.write_sig("s");
                            w.write_str("");
                        },
                    );
                    server_serial += 1;
                    send_return(&mut stream, server_serial, call.serial, "", |_| {});
                }
                (ITEM_IFACE, "GetSecret") => {
                    send_return(&mut stream, server_serial, call.serial, "(oayays)", |w| {
                        w.pad_to(8);
                        w.write_str("/org/freedesktop/secrets/session/s1");
                        w.write_byte_array(&[]);
                        w.write_byte_array(b"racy-unlocked-secret");
                        w.write_str("text/plain");
                    });
                }
                _ => break,
            }
            server_serial += 1;
        }
    })
}

#[test]
fn test_dbus_prompt_completed_signal_before_method_return_no_hang() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_ok = tmp.path().join("racy-ok.sock");
    let listener_ok = UnixListener::bind(&sock_ok).unwrap();
    let handle_ok = spawn_racy_prompt_server(listener_ok, false);

    let mut client = DbusClient::from_stream(UnixStream::connect(&sock_ok).unwrap(), true).unwrap();
    let secret = get_password_on_client(&mut client, "dotler", "default")
        .unwrap()
        .expect("should unlock and return secret without timing out");
    assert_eq!(secret.expose_secret(), "racy-unlocked-secret");
    let debug_out = format!("{secret:?}");
    assert!(debug_out.contains("[REDACTED]"));
    assert!(!debug_out.contains("racy-unlocked-secret"));
    let _ = handle_ok.join();

    // Dismissed prompt arriving before METHOD_RETURN must fail immediately as well
    let sock_dismiss = tmp.path().join("racy-dismiss.sock");
    let listener_dismiss = UnixListener::bind(&sock_dismiss).unwrap();
    let handle_dismiss = spawn_racy_prompt_server(listener_dismiss, true);

    let mut client2 =
        DbusClient::from_stream(UnixStream::connect(&sock_dismiss).unwrap(), true).unwrap();
    let err = client2
        .unlock_objects(&["/org/freedesktop/secrets/collection/login/locked1".to_string()])
        .unwrap_err();
    assert!(
        matches!(err, KeyringError::BackendError(msg) if msg.contains("dismissed")),
        "expected dismissed error"
    );
    let _ = handle_dismiss.join();
}

#[test]
fn test_dbus_wire_skip_signature_rejects_excessive_nesting_depth() {
    let over_limit = MAX_DBUS_CONTAINER_DEPTH + 1;

    // Deeply nested structs: "(((...y...)))"
    let deep_struct = format!("{}y{}", "(".repeat(over_limit), ")".repeat(over_limit));
    let zeros = vec![0u8; 256];
    let mut r = DbusReader::new(&zeros, Endian::Little);
    let err = r.skip_signature(&deep_struct).unwrap_err();
    assert!(matches!(err, KeyringError::BackendError(m) if m.contains("depth")));

    // Deeply nested arrays: "aaaa...y"
    let deep_array = format!("{}y", "a".repeat(over_limit));
    let mut r = DbusReader::new(&zeros, Endian::Little);
    let err = r.skip_signature(&deep_array).unwrap_err();
    assert!(matches!(err, KeyringError::BackendError(m) if m.contains("depth")));

    // Deeply nested variants in wire payload: 65 nested 'v' envelopes
    let mut variant_bytes = Vec::new();
    for _ in 0..over_limit {
        variant_bytes.extend_from_slice(&[1u8, b'v', 0u8]);
    }
    variant_bytes.extend_from_slice(&[1u8, b'y', 0u8, 42u8]);
    let mut r = DbusReader::new(&variant_bytes, Endian::Little);
    let err = r.skip_signature("v").unwrap_err();
    assert!(matches!(err, KeyringError::BackendError(m) if m.contains("depth")));

    // Valid shallow nesting still succeeds
    let valid_variant = [1u8, b'v', 0u8, 1u8, b'y', 0u8, 7u8];
    let mut r = DbusReader::new(&valid_variant, Endian::Little);
    assert!(r.skip_signature("v").is_ok());
}

#[test]
fn test_delete_all_unlocks_locked_items_and_propagates_delete_error() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_ok = tmp.path().join("locked-del-ok.sock");
    let listener_ok = UnixListener::bind(&sock_ok).unwrap();
    let unlocked_flag = Arc::new(AtomicBool::new(false));
    let deleted_flag = Arc::new(AtomicBool::new(false));
    let u_srv = Arc::clone(&unlocked_flag);
    let d_srv = Arc::clone(&deleted_flag);

    let srv_ok = std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener_ok.accept() else {
            return;
        };
        if !handle_fake_sasl_handshake(&mut stream) {
            return;
        }
        let item_path = "/org/freedesktop/secrets/collection/login/locked-item";
        let mut server_serial = 300u32;
        while let Ok(call) = read_server_call(&mut stream) {
            match (call.iface.as_str(), call.member.as_str()) {
                ("org.freedesktop.DBus", "Hello") => {
                    send_return(&mut stream, server_serial, call.serial, "s", |w| {
                        w.write_str(":1.50");
                    });
                }
                (SERVICE_IFACE, "SearchItems") => {
                    send_return(&mut stream, server_serial, call.serial, "aoao", |w| {
                        w.write_array(4, |_| {});
                        w.write_array(4, |arr| {
                            arr.write_str(item_path);
                        });
                    });
                }
                (SERVICE_IFACE, "Unlock") => {
                    u_srv.store(true, Ordering::SeqCst);
                    send_return(&mut stream, server_serial, call.serial, "aoo", |w| {
                        w.write_array(4, |arr| {
                            arr.write_str(item_path);
                        });
                        w.write_str("/");
                    });
                }
                (ITEM_IFACE, "Delete") => {
                    if u_srv.load(Ordering::SeqCst) {
                        d_srv.store(true, Ordering::SeqCst);
                        send_return(&mut stream, server_serial, call.serial, "o", |w| {
                            w.write_str("/");
                        });
                    } else {
                        send_error(
                            &mut stream,
                            server_serial,
                            call.serial,
                            "org.freedesktop.Secret.Error.IsLocked",
                            "Item is locked",
                        );
                    }
                }
                _ => break,
            }
            server_serial += 1;
        }
    });

    let mut client =
        DbusClient::from_stream(UnixStream::connect(&sock_ok).unwrap(), false).unwrap();
    delete_all_passwords_on_client(&mut client, "dotler", &[]).unwrap();
    assert!(unlocked_flag.load(Ordering::SeqCst));
    assert!(deleted_flag.load(Ordering::SeqCst));
    drop(client);
    let _ = srv_ok.join();

    // Propagate delete errors instead of swallowing them
    let sock_err = tmp.path().join("locked-del-err.sock");
    let listener_err = UnixListener::bind(&sock_err).unwrap();
    let srv_err = std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener_err.accept() else {
            return;
        };
        if !handle_fake_sasl_handshake(&mut stream) {
            return;
        }
        let mut server_serial = 400u32;
        while let Ok(call) = read_server_call(&mut stream) {
            match (call.iface.as_str(), call.member.as_str()) {
                ("org.freedesktop.DBus", "Hello") => {
                    send_return(&mut stream, server_serial, call.serial, "s", |w| {
                        w.write_str(":1.51");
                    });
                }
                (SERVICE_IFACE, "SearchItems") => {
                    send_return(&mut stream, server_serial, call.serial, "aoao", |w| {
                        w.write_array(4, |arr| {
                            arr.write_str("/org/freedesktop/secrets/collection/login/fail-item");
                        });
                        w.write_array(4, |_| {});
                    });
                }
                (ITEM_IFACE, "Delete") => {
                    send_error(
                        &mut stream,
                        server_serial,
                        call.serial,
                        "org.freedesktop.Secret.Error.PermissionDenied",
                        "Delete denied",
                    );
                }
                _ => break,
            }
            server_serial += 1;
        }
    });

    let mut client2 =
        DbusClient::from_stream(UnixStream::connect(&sock_err).unwrap(), false).unwrap();
    let err = delete_all_passwords_on_client(&mut client2, "dotler", &[]).unwrap_err();
    assert!(matches!(err, KeyringError::BackendError(m) if m.contains("Delete denied")));
    drop(client2);
    let _ = srv_err.join();
}
