use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::client::{COLLECTION_IFACE, DbusClient, ITEM_IFACE, SERVICE_IFACE, SESSION_IFACE};
use super::wire::{
    DbusReader, DbusWriter, Endian, FIELD_INTERFACE, FIELD_MEMBER, FIELD_PATH, FIELD_REPLY_SERIAL,
    FIELD_SIGNATURE, MSG_METHOD_RETURN,
};
use super::{
    BusSocketEndpoint, connect_session_bus, delete_all_passwords_on_client,
    delete_password_on_client, get_password_on_client, parse_dbus_addresses, percent_decode,
    set_password_on_client,
};

struct FakeSecretItem {
    path: String,
    attrs: HashMap<String, String>,
    secret: Vec<u8>,
}

fn spawn_fake_secret_service(listener: UnixListener) -> std::thread::JoinHandle<()> {
    let store: Arc<Mutex<Vec<FakeSecretItem>>> = Arc::new(Mutex::new(Vec::new()));
    std::thread::spawn(move || {
        let mut next_id = 1usize;
        for incoming in listener.incoming() {
            let Ok(mut stream) = incoming else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut nul = [0u8; 1];
            if stream.read_exact(&mut nul).is_err() || nul[0] != 0 {
                break;
            }
            let Ok(auth_line) = read_line_crlf(&mut stream) else {
                break;
            };
            if !auth_line.starts_with("AUTH EXTERNAL") {
                break;
            }
            if auth_line == "AUTH EXTERNAL" {
                let _ = stream.write_all(b"DATA\r\n");
                let _ = read_line_crlf(&mut stream);
            }
            if stream
                .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                .is_err()
            {
                break;
            }
            let Ok(begin_line) = read_line_crlf(&mut stream) else {
                break;
            };
            if begin_line != "BEGIN" {
                break;
            }

            let mut server_serial = 100u32;
            while let Ok(call) = read_server_call(&mut stream) {
                let call_serial = call.serial;
                let path = call.path;
                let iface = call.iface;
                let member = call.member;
                let body = call.body;
                let endian = call.endian;
                match (iface.as_str(), member.as_str()) {
                    ("org.freedesktop.DBus", "Hello") => {
                        send_return(&mut stream, server_serial, call_serial, "s", |w| {
                            w.write_str(":1.42");
                        });
                    }
                    (SERVICE_IFACE, "OpenSession") => {
                        send_return(&mut stream, server_serial, call_serial, "vo", |w| {
                            w.write_sig("s");
                            w.write_str("");
                            w.write_str("/org/freedesktop/secrets/session/s1");
                        });
                    }
                    (SESSION_IFACE, "Close") => {
                        send_return(&mut stream, server_serial, call_serial, "", |_| {});
                        break;
                    }
                    (SERVICE_IFACE, "ReadAlias") => {
                        send_return(&mut stream, server_serial, call_serial, "o", |w| {
                            w.write_str("/org/freedesktop/secrets/collection/login");
                        });
                    }
                    (SERVICE_IFACE, "Unlock") => {
                        let mut r = DbusReader::new(&body, endian);
                        let paths = r.read_object_path_array().unwrap_or_default();
                        send_return(&mut stream, server_serial, call_serial, "aoo", |w| {
                            w.write_array(4, |arr| {
                                for p in &paths {
                                    arr.write_str(p);
                                }
                            });
                            w.write_str("/");
                        });
                    }
                    (COLLECTION_IFACE, "CreateItem") => {
                        let (attrs, secret_val) = parse_create_item(&body, endian);
                        let mut guard = store.lock().unwrap();
                        let item_path = if let Some(existing) =
                            guard.iter_mut().find(|it| it.attrs == attrs)
                        {
                            existing.secret = secret_val;
                            existing.path.clone()
                        } else {
                            let p = format!("/org/freedesktop/secrets/collection/login/{next_id}");
                            next_id += 1;
                            guard.push(FakeSecretItem {
                                path: p.clone(),
                                attrs,
                                secret: secret_val,
                            });
                            p
                        };
                        send_return(&mut stream, server_serial, call_serial, "oo", |w| {
                            w.write_str(&item_path);
                            w.write_str("/");
                        });
                    }
                    (SERVICE_IFACE, "SearchItems") => {
                        let query = parse_dict_ss(&body, endian);
                        let guard = store.lock().unwrap();
                        let matched: Vec<String> = guard
                            .iter()
                            .filter(|it| {
                                query
                                    .iter()
                                    .all(|(k, v)| it.attrs.get(k).map(String::as_str) == Some(v))
                            })
                            .map(|it| it.path.clone())
                            .collect();
                        send_return(&mut stream, server_serial, call_serial, "aoao", |w| {
                            w.write_array(4, |arr| {
                                for p in &matched {
                                    arr.write_str(p);
                                }
                            });
                            w.write_array(4, |_| {});
                        });
                    }
                    (ITEM_IFACE, "GetSecret") => {
                        let mut r = DbusReader::new(&body, endian);
                        let sess = r.read_str().unwrap_or("/").to_string();
                        let guard = store.lock().unwrap();
                        let secret = guard
                            .iter()
                            .find(|it| it.path == path)
                            .map(|it| it.secret.clone())
                            .unwrap_or_default();
                        send_return(&mut stream, server_serial, call_serial, "(oayays)", |w| {
                            w.pad_to(8);
                            w.write_str(&sess);
                            w.write_byte_array(&[]);
                            w.write_byte_array(&secret);
                            w.write_str("text/plain");
                        });
                    }
                    (ITEM_IFACE, "Delete") => {
                        let mut guard = store.lock().unwrap();
                        guard.retain(|it| it.path != path);
                        send_return(&mut stream, server_serial, call_serial, "o", |w| {
                            w.write_str("/");
                        });
                    }
                    ("STOP", "STOP") => break,
                    _ => break,
                }
                server_serial += 1;
            }
        }
    })
}

fn read_line_crlf(stream: &mut UnixStream) -> std::io::Result<String> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    loop {
        stream.read_exact(&mut b)?;
        out.push(b[0]);
        if out.ends_with(b"\r\n") {
            out.truncate(out.len() - 2);
            return Ok(String::from_utf8_lossy(&out).into_owned());
        }
    }
}

struct ServerCall {
    serial: u32,
    path: String,
    iface: String,
    member: String,
    body: Vec<u8>,
    endian: Endian,
}

fn read_server_call(stream: &mut UnixStream) -> Result<ServerCall, ()> {
    let mut fixed = [0u8; 16];
    stream.read_exact(&mut fixed).map_err(|_| ())?;
    let endian = Endian::from_byte(fixed[0]).map_err(|_| ())?;
    let body_len = endian.read_u32(&fixed[4..8]) as usize;
    let serial = endian.read_u32(&fixed[8..12]);
    let fields_len = endian.read_u32(&fixed[12..16]) as usize;
    let padded = (fields_len + 7) & !7;
    let mut fields = vec![0u8; padded];
    stream.read_exact(&mut fields).map_err(|_| ())?;
    let mut body = vec![0u8; body_len];
    stream.read_exact(&mut body).map_err(|_| ())?;

    let mut r = DbusReader::new(&fields[..fields_len], endian);
    let mut path = String::new();
    let mut iface = String::new();
    let mut member = String::new();
    while r.pos < fields_len {
        r.align_to(8).map_err(|_| ())?;
        if r.pos >= fields_len {
            break;
        }
        let code = r.read_u8().map_err(|_| ())?;
        let sig = r.read_sig().map_err(|_| ())?.to_string();
        match (code, sig.as_str()) {
            (FIELD_PATH, "o") => path = r.read_str().map_err(|_| ())?.to_string(),
            (FIELD_INTERFACE, "s") => iface = r.read_str().map_err(|_| ())?.to_string(),
            (FIELD_MEMBER, "s") => member = r.read_str().map_err(|_| ())?.to_string(),
            _ => r.skip_signature(&sig).map_err(|_| ())?,
        }
    }
    Ok(ServerCall {
        serial,
        path,
        iface,
        member,
        body,
        endian,
    })
}

fn send_return(
    stream: &mut UnixStream,
    serial: u32,
    reply_serial: u32,
    sig: &str,
    write_body: impl FnOnce(&mut DbusWriter),
) {
    let mut body = DbusWriter::new();
    write_body(&mut body);

    let mut frame = DbusWriter::new();
    frame
        .buf
        .extend_from_slice(&[b'l', MSG_METHOD_RETURN, 0, 1]);
    frame.write_u32(body.buf.len() as u32);
    frame.write_u32(serial);
    frame.write_array(8, |hdr| {
        hdr.pad_to(8);
        hdr.write_u8(FIELD_REPLY_SERIAL);
        hdr.write_sig("u");
        hdr.write_u32(reply_serial);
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

fn parse_dict_ss(buf: &[u8], endian: Endian) -> HashMap<String, String> {
    let mut r = DbusReader::new(buf, endian);
    let byte_len = r.read_u32().unwrap_or(0) as usize;
    let _ = r.align_to(8);
    let end = r.pos + byte_len;
    let mut out = HashMap::new();
    while r.pos < end {
        let _ = r.align_to(8);
        if r.pos >= end {
            break;
        }
        let k = r.read_str().unwrap_or("").to_string();
        let v = r.read_str().unwrap_or("").to_string();
        out.insert(k, v);
    }
    out
}

fn parse_create_item(buf: &[u8], endian: Endian) -> (HashMap<String, String>, Vec<u8>) {
    let mut r = DbusReader::new(buf, endian);
    let props_len = r.read_u32().unwrap() as usize;
    r.align_to(8).unwrap();
    let props_end = r.pos + props_len;
    let mut attrs = HashMap::new();
    while r.pos < props_end {
        r.align_to(8).unwrap();
        if r.pos >= props_end {
            break;
        }
        let prop_key = r.read_str().unwrap();
        let var_sig = r.read_sig().unwrap().to_string();
        if prop_key == "org.freedesktop.Secret.Item.Attributes" && var_sig == "a{ss}" {
            let dict_len = r.read_u32().unwrap() as usize;
            r.align_to(8).unwrap();
            let dict_end = r.pos + dict_len;
            while r.pos < dict_end {
                r.align_to(8).unwrap();
                if r.pos >= dict_end {
                    break;
                }
                let k = r.read_str().unwrap().to_string();
                let v = r.read_str().unwrap().to_string();
                attrs.insert(k, v);
            }
        } else {
            r.skip_signature(&var_sig).unwrap();
        }
    }
    r.align_to(8).unwrap();
    let _sess = r.read_str().unwrap();
    let _params = r.read_byte_array().unwrap();
    let secret = r.read_byte_array().unwrap().to_vec();
    let _ctype = r.read_str().unwrap();
    let _replace = r.read_bool().unwrap();
    (attrs, secret)
}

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
    assert_eq!(
        get_password_on_client(&mut connect_fake(), svc, "default").unwrap(),
        None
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
            .as_deref(),
        Some("default-passphrase")
    );
    assert_eq!(
        get_password_on_client(&mut connect_fake(), svc, "a1b2c3d4e5f60718")
            .unwrap()
            .as_deref(),
        Some("vault-alpha-secret")
    );
    assert_eq!(
        get_password_on_client(&mut connect_fake(), svc, "deadbeefcafebabe")
            .unwrap()
            .as_deref(),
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
            .as_deref(),
        Some("rotated-alpha-secret")
    );

    // Single vault deletion preserves default and other vault
    delete_password_on_client(&mut connect_fake(), svc, "a1b2c3d4e5f60718").unwrap();
    assert_eq!(
        get_password_on_client(&mut connect_fake(), svc, "a1b2c3d4e5f60718").unwrap(),
        None
    );
    assert_eq!(
        get_password_on_client(&mut connect_fake(), svc, "default")
            .unwrap()
            .as_deref(),
        Some("default-passphrase")
    );
    assert_eq!(
        get_password_on_client(&mut connect_fake(), svc, "deadbeefcafebabe")
            .unwrap()
            .as_deref(),
        Some("vault-beta-secret")
    );

    // Bulk deletion clears remaining entries
    delete_all_passwords_on_client(&mut connect_fake(), svc, &["deadbeefcafebabe".to_string()])
        .unwrap();
    assert_eq!(
        get_password_on_client(&mut connect_fake(), svc, "default").unwrap(),
        None
    );
    assert_eq!(
        get_password_on_client(&mut connect_fake(), svc, "deadbeefcafebabe").unwrap(),
        None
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
                .as_deref(),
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
                .as_deref(),
            Some("native-dbus-secret-456")
        );

        let mut del_client =
            DbusClient::from_stream(connect_session_bus().unwrap(), false).unwrap();
        delete_password_on_client(&mut del_client, &svc, acct).unwrap();

        let mut final_client =
            DbusClient::from_stream(connect_session_bus().unwrap(), false).unwrap();
        assert_eq!(
            get_password_on_client(&mut final_client, &svc, acct).unwrap(),
            None
        );
    }
}
