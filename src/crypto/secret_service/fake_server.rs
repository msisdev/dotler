//! Reusable mock D-Bus Secret Service Unix-socket server harness for unit tests.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::client::{COLLECTION_IFACE, ITEM_IFACE, SERVICE_IFACE, SESSION_IFACE};
use super::wire::{
    DbusReader, DbusWriter, Endian, FIELD_INTERFACE, FIELD_MEMBER, FIELD_PATH, FIELD_REPLY_SERIAL,
    FIELD_SIGNATURE, MSG_METHOD_RETURN,
};

struct FakeSecretItem {
    path: String,
    attrs: HashMap<String, String>,
    secret: Vec<u8>,
}

pub(super) fn spawn_fake_secret_service(listener: UnixListener) -> std::thread::JoinHandle<()> {
    let store: Arc<Mutex<Vec<FakeSecretItem>>> = Arc::new(Mutex::new(Vec::new()));
    std::thread::spawn(move || {
        let mut next_id = 1usize;
        for incoming in listener.incoming() {
            let Ok(mut stream) = incoming else {
                break;
            };
            if !handle_fake_sasl_handshake(&mut stream) {
                break;
            }
            let mut server_serial = 100u32;
            while let Ok(call) = read_server_call(&mut stream) {
                if !handle_fake_call(&mut stream, &store, &mut next_id, server_serial, call) {
                    break;
                }
                server_serial += 1;
            }
        }
    })
}

pub(super) fn handle_fake_sasl_handshake(stream: &mut UnixStream) -> bool {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut nul = [0u8; 1];
    if stream.read_exact(&mut nul).is_err() || nul[0] != 0 {
        return false;
    }
    let Ok(auth_line) = read_line_crlf(stream) else {
        return false;
    };
    if !auth_line.starts_with("AUTH EXTERNAL") {
        return false;
    }
    if auth_line == "AUTH EXTERNAL" {
        let _ = stream.write_all(b"DATA\r\n");
        let _ = read_line_crlf(stream);
    }
    if stream
        .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
        .is_err()
    {
        return false;
    }
    matches!(read_line_crlf(stream), Ok(line) if line == "BEGIN")
}

fn handle_fake_call(
    stream: &mut UnixStream,
    store: &Arc<Mutex<Vec<FakeSecretItem>>>,
    next_id: &mut usize,
    server_serial: u32,
    call: ServerCall,
) -> bool {
    let call_serial = call.serial;
    let path = call.path;
    let body = call.body;
    let endian = call.endian;
    match (call.iface.as_str(), call.member.as_str()) {
        ("org.freedesktop.DBus", "Hello") => {
            send_return(stream, server_serial, call_serial, "s", |w| {
                w.write_str(":1.42");
            });
        }
        (SERVICE_IFACE, "OpenSession") => {
            send_return(stream, server_serial, call_serial, "vo", |w| {
                w.write_sig("s");
                w.write_str("");
                w.write_str("/org/freedesktop/secrets/session/s1");
            });
        }
        (SESSION_IFACE, "Close") => {
            send_return(stream, server_serial, call_serial, "", |_| {});
            return false;
        }
        (SERVICE_IFACE, "ReadAlias") => {
            send_return(stream, server_serial, call_serial, "o", |w| {
                w.write_str("/org/freedesktop/secrets/collection/login");
            });
        }
        (SERVICE_IFACE, "Unlock") => {
            let mut r = DbusReader::new(&body, endian);
            let paths = r.read_object_path_array().unwrap_or_default();
            send_return(stream, server_serial, call_serial, "aoo", |w| {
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
            let item_path = if let Some(existing) = guard.iter_mut().find(|it| it.attrs == attrs) {
                existing.secret = secret_val;
                existing.path.clone()
            } else {
                let p = format!("/org/freedesktop/secrets/collection/login/{}", *next_id);
                *next_id += 1;
                guard.push(FakeSecretItem {
                    path: p.clone(),
                    attrs,
                    secret: secret_val,
                });
                p
            };
            send_return(stream, server_serial, call_serial, "oo", |w| {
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
            send_return(stream, server_serial, call_serial, "aoao", |w| {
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
            send_return(stream, server_serial, call_serial, "(oayays)", |w| {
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
            send_return(stream, server_serial, call_serial, "o", |w| {
                w.write_str("/");
            });
        }
        ("STOP", "STOP") => return false,
        _ => return false,
    }
    true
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

pub(super) struct ServerCall {
    pub(super) serial: u32,
    pub(super) path: String,
    pub(super) iface: String,
    pub(super) member: String,
    pub(super) body: Vec<u8>,
    pub(super) endian: Endian,
}

pub(super) fn read_server_call(stream: &mut UnixStream) -> Result<ServerCall, ()> {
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

pub(super) fn send_return(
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
