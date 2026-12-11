use std::collections::VecDeque;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use zeroize::Zeroize;

use crate::crypto::SecretString;
use crate::crypto::keyring::KeyringError;

use super::wire::{
    DbusMessage, DbusReader, DbusWriter, Endian, FIELD_DESTINATION, FIELD_ERROR_NAME,
    FIELD_INTERFACE, FIELD_MEMBER, FIELD_PATH, FIELD_REPLY_SERIAL, FIELD_SIGNATURE, MSG_ERROR,
    MSG_METHOD_CALL, MSG_METHOD_RETURN, MSG_SIGNAL,
};

pub const DBUS_IO_TIMEOUT: Duration = Duration::from_secs(2);
const DBUS_PROMPT_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HEADER_FIELDS_LEN: usize = 1_048_576;
const MAX_BODY_LEN: usize = 4_194_304;
const MAX_SASL_LINE_LEN: usize = 512;
const MAX_PENDING_SIGNALS: usize = 64;

const DBUS_BUS_DEST: &str = "org.freedesktop.DBus";
const DBUS_BUS_PATH: &str = "/org/freedesktop/DBus";
const DBUS_BUS_IFACE: &str = "org.freedesktop.DBus";

pub const SECRET_SERVICE_DEST: &str = "org.freedesktop.secrets";
const SECRET_SERVICE_PATH: &str = "/org/freedesktop/secrets";
const DEFAULT_COLLECTION_ALIAS_PATH: &str = "/org/freedesktop/secrets/aliases/default";
pub(super) const SERVICE_IFACE: &str = "org.freedesktop.Secret.Service";
pub(super) const COLLECTION_IFACE: &str = "org.freedesktop.Secret.Collection";
pub(super) const ITEM_IFACE: &str = "org.freedesktop.Secret.Item";
pub(super) const SESSION_IFACE: &str = "org.freedesktop.Secret.Session";
pub(super) const PROMPT_IFACE: &str = "org.freedesktop.Secret.Prompt";

pub(super) struct DbusClient {
    stream: UnixStream,
    next_serial: u32,
    allow_gui_prompt: bool,
    pending_signals: VecDeque<DbusMessage>,
}

impl DbusClient {
    pub(super) fn connect() -> Result<Self, KeyringError> {
        let stream = super::connect_session_bus()?;
        let allow_gui_prompt =
            std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some();
        Self::from_stream(stream, allow_gui_prompt)
    }

    pub(super) fn from_stream(
        stream: UnixStream,
        allow_gui_prompt: bool,
    ) -> Result<Self, KeyringError> {
        stream
            .set_read_timeout(Some(DBUS_IO_TIMEOUT))
            .map_err(|e| KeyringError::BackendError(format!("Failed to set D-Bus timeout: {e}")))?;
        stream
            .set_write_timeout(Some(DBUS_IO_TIMEOUT))
            .map_err(|e| KeyringError::BackendError(format!("Failed to set D-Bus timeout: {e}")))?;

        let mut client = Self {
            stream,
            next_serial: 1,
            allow_gui_prompt,
            pending_signals: VecDeque::new(),
        };
        client.sasl_authenticate()?;
        let _ = client.call(
            DBUS_BUS_DEST,
            DBUS_BUS_PATH,
            DBUS_BUS_IFACE,
            "Hello",
            "",
            |_| {},
        )?;
        Ok(client)
    }

    fn sasl_authenticate(&mut self) -> Result<(), KeyringError> {
        self.stream
            .write_all(&[0u8])
            .map_err(|e| KeyringError::BackendError(format!("D-Bus SASL write failed: {e}")))?;

        let auth_cmd = match super::effective_uid_hex() {
            Some(hex_uid) => format!("AUTH EXTERNAL {hex_uid}\r\n"),
            None => "AUTH EXTERNAL\r\n".to_string(),
        };
        self.stream
            .write_all(auth_cmd.as_bytes())
            .map_err(|e| KeyringError::BackendError(format!("D-Bus AUTH write failed: {e}")))?;

        let mut line = self.read_sasl_line()?;
        if line.starts_with("DATA") {
            self.stream
                .write_all(b"DATA\r\n")
                .map_err(|e| KeyringError::BackendError(format!("D-Bus DATA write failed: {e}")))?;
            line = self.read_sasl_line()?;
        }

        if !line.starts_with("OK ") {
            return Err(KeyringError::BackendError(format!(
                "D-Bus SASL authentication failed: {line}"
            )));
        }

        self.stream
            .write_all(b"BEGIN\r\n")
            .map_err(|e| KeyringError::BackendError(format!("D-Bus BEGIN write failed: {e}")))?;
        Ok(())
    }

    fn read_sasl_line(&mut self) -> Result<String, KeyringError> {
        let mut bytes = Vec::with_capacity(64);
        let mut byte = [0u8; 1];
        while bytes.len() < MAX_SASL_LINE_LEN {
            self.stream
                .read_exact(&mut byte)
                .map_err(|e| KeyringError::BackendError(format!("D-Bus SASL read failed: {e}")))?;
            bytes.push(byte[0]);
            if bytes.ends_with(b"\r\n") {
                bytes.truncate(bytes.len() - 2);
                return Ok(String::from_utf8_lossy(&bytes).into_owned());
            }
        }
        Err(KeyringError::BackendError(
            "D-Bus SASL response line exceeded maximum length".to_string(),
        ))
    }

    pub(super) fn call(
        &mut self,
        destination: &str,
        path: &str,
        interface: &str,
        member: &str,
        signature: &str,
        write_body: impl FnOnce(&mut DbusWriter),
    ) -> Result<DbusMessage, KeyringError> {
        let serial = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);

        let mut body = DbusWriter::new();
        write_body(&mut body);

        let frame = build_method_call_frame(
            serial,
            destination,
            path,
            interface,
            member,
            signature,
            &body.buf,
        );

        self.stream
            .write_all(&frame.buf)
            .map_err(|e| KeyringError::BackendError(format!("D-Bus write failed: {e}")))?;

        loop {
            let msg = self.read_message()?;
            match msg.msg_type {
                MSG_METHOD_RETURN if msg.reply_serial == Some(serial) => return Ok(msg),
                MSG_ERROR if msg.reply_serial == Some(serial) => {
                    return Err(KeyringError::BackendError(format_dbus_error(&msg)));
                }
                MSG_SIGNAL => {
                    if self.pending_signals.len() >= MAX_PENDING_SIGNALS {
                        self.pending_signals.pop_front();
                    }
                    self.pending_signals.push_back(msg);
                }
                _ => {}
            }
        }
    }

    fn read_message(&mut self) -> Result<DbusMessage, KeyringError> {
        let mut fixed = [0u8; 16];
        self.stream
            .read_exact(&mut fixed)
            .map_err(|e| KeyringError::BackendError(format!("D-Bus read failed: {e}")))?;

        let endian = Endian::from_byte(fixed[0])?;
        let msg_type = fixed[1];
        let version = fixed[3];
        if version != 1 {
            return Err(KeyringError::BackendError(format!(
                "Unsupported D-Bus protocol version: {version}"
            )));
        }

        let body_len = endian.read_u32(&fixed[4..8]) as usize;
        let fields_len = endian.read_u32(&fixed[12..16]) as usize;
        if fields_len > MAX_HEADER_FIELDS_LEN || body_len > MAX_BODY_LEN {
            return Err(KeyringError::BackendError(
                "D-Bus message exceeded safety size limit".to_string(),
            ));
        }

        let padded_fields_len = (fields_len + 7) & !7;
        let mut fields_buf = vec![0u8; padded_fields_len];
        self.stream
            .read_exact(&mut fields_buf)
            .map_err(|e| KeyringError::BackendError(format!("D-Bus header read failed: {e}")))?;

        let mut body = vec![0u8; body_len];
        self.stream
            .read_exact(&mut body)
            .map_err(|e| KeyringError::BackendError(format!("D-Bus body read failed: {e}")))?;

        let fields = parse_header_fields(&fields_buf[..fields_len], endian)?;

        Ok(DbusMessage {
            endian,
            msg_type,
            reply_serial: fields.reply_serial,
            path: fields.path,
            interface: fields.interface,
            member: fields.member,
            error_name: fields.error_name,
            signature: fields.signature,
            body,
        })
    }

    pub(super) fn open_plain_session(&mut self) -> Result<String, KeyringError> {
        let reply = self.call(
            SECRET_SERVICE_DEST,
            SECRET_SERVICE_PATH,
            SERVICE_IFACE,
            "OpenSession",
            "sv",
            |w| {
                w.write_str("plain");
                w.write_sig("s");
                w.write_str("");
            },
        )?;
        let mut r = DbusReader::new(&reply.body, reply.endian);
        let _ = r.skip_one_type("v")?;
        Ok(r.read_str()?.to_string())
    }

    pub(super) fn close_session(&mut self, session_path: &str) {
        let _ = self.call(
            SECRET_SERVICE_DEST,
            session_path,
            SESSION_IFACE,
            "Close",
            "",
            |_| {},
        );
    }

    pub(super) fn resolve_default_collection(&mut self) -> Result<String, KeyringError> {
        if let Ok(reply) = self.call(
            SECRET_SERVICE_DEST,
            SECRET_SERVICE_PATH,
            SERVICE_IFACE,
            "ReadAlias",
            "s",
            |w| w.write_str("default"),
        ) {
            let mut r = DbusReader::new(&reply.body, reply.endian);
            if let Ok(path) = r.read_str()
                && !path.is_empty()
                && path != "/"
            {
                return Ok(path.to_string());
            }
        }
        Ok(DEFAULT_COLLECTION_ALIAS_PATH.to_string())
    }

    pub(super) fn search_items(
        &mut self,
        attrs: &[(&str, &str)],
    ) -> Result<(Vec<String>, Vec<String>), KeyringError> {
        let reply = self.call(
            SECRET_SERVICE_DEST,
            SECRET_SERVICE_PATH,
            SERVICE_IFACE,
            "SearchItems",
            "a{ss}",
            |w| w.write_dict_ss(attrs),
        )?;
        let mut r = DbusReader::new(&reply.body, reply.endian);
        let unlocked = r.read_object_path_array()?;
        let locked = r.read_object_path_array()?;
        Ok((unlocked, locked))
    }

    pub(super) fn unlock_objects(&mut self, paths: &[String]) -> Result<Vec<String>, KeyringError> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        let reply = self.call(
            SECRET_SERVICE_DEST,
            SECRET_SERVICE_PATH,
            SERVICE_IFACE,
            "Unlock",
            "ao",
            |w| {
                w.write_array(4, |arr| {
                    for p in paths {
                        arr.write_str(p);
                    }
                });
            },
        )?;
        let mut r = DbusReader::new(&reply.body, reply.endian);
        let mut unlocked = r.read_object_path_array()?;
        let prompt = r.read_str()?.to_string();
        if prompt != "/" && !prompt.is_empty() {
            self.complete_prompt(&prompt)?;
            unlocked.extend_from_slice(paths);
        }
        Ok(unlocked)
    }

    pub(super) fn complete_prompt(&mut self, prompt_path: &str) -> Result<(), KeyringError> {
        if !self.allow_gui_prompt {
            return Err(KeyringError::BackendError(
                "OS keyring collection is locked and no graphical session is available for unlock prompt"
                    .to_string(),
            ));
        }

        let _ = self.call(
            SECRET_SERVICE_DEST,
            prompt_path,
            PROMPT_IFACE,
            "Prompt",
            "s",
            |w| w.write_str(""),
        )?;

        // Check any signals buffered while waiting for the Prompt METHOD_RETURN.
        while let Some(msg) = self.pending_signals.pop_front() {
            if let Some(outcome) = check_prompt_completed_signal(&msg, prompt_path) {
                return outcome;
            }
        }

        let _ = self.stream.set_read_timeout(Some(DBUS_PROMPT_TIMEOUT));
        let outcome = loop {
            let msg = match self.read_message() {
                Ok(m) => m,
                Err(e) => break Err(e),
            };
            if let Some(res) = check_prompt_completed_signal(&msg, prompt_path) {
                break res;
            }
        };
        let _ = self.stream.set_read_timeout(Some(DBUS_IO_TIMEOUT));
        outcome
    }

    pub(super) fn get_item_secret(
        &mut self,
        item_path: &str,
        session_path: &str,
    ) -> Result<Option<SecretString>, KeyringError> {
        let reply = self.call(
            SECRET_SERVICE_DEST,
            item_path,
            ITEM_IFACE,
            "GetSecret",
            "o",
            |w| w.write_str(session_path),
        )?;
        let mut r = DbusReader::new(&reply.body, reply.endian);
        r.align_to(8)?;
        let _ret_session = r.read_str()?;
        let _params = r.read_byte_array()?;
        let value_bytes = r.read_byte_array()?;
        let mut pass = String::from_utf8_lossy(value_bytes).into_owned();
        let trimmed_len = pass.trim_end_matches(['\r', '\n']).len();
        pass.truncate(trimmed_len);
        if pass.is_empty() {
            pass.zeroize();
            Ok(None)
        } else {
            Ok(Some(SecretString::new(pass)))
        }
    }

    pub(super) fn delete_item(&mut self, item_path: &str) -> Result<(), KeyringError> {
        if item_path.is_empty() || item_path == "/" {
            return Ok(());
        }
        let reply = self.call(
            SECRET_SERVICE_DEST,
            item_path,
            ITEM_IFACE,
            "Delete",
            "",
            |_| {},
        )?;
        let mut r = DbusReader::new(&reply.body, reply.endian);
        let prompt = r.read_str()?.to_string();
        if prompt != "/" && !prompt.is_empty() {
            self.complete_prompt(&prompt)?;
        }
        Ok(())
    }
}

fn check_prompt_completed_signal(
    msg: &DbusMessage,
    prompt_path: &str,
) -> Option<Result<(), KeyringError>> {
    if msg.msg_type == MSG_SIGNAL
        && msg.path.as_deref() == Some(prompt_path)
        && msg.interface.as_deref() == Some(PROMPT_IFACE)
        && msg.member.as_deref() == Some("Completed")
    {
        let mut r = DbusReader::new(&msg.body, msg.endian);
        let outcome = match r.read_bool() {
            Ok(true) => Err(KeyringError::BackendError(
                "OS keyring prompt was dismissed".to_string(),
            )),
            Ok(false) => Ok(()),
            Err(e) => Err(e),
        };
        return Some(outcome);
    }
    None
}

#[derive(Default)]
struct ParsedHeaderFields {
    reply_serial: Option<u32>,
    path: Option<String>,
    interface: Option<String>,
    member: Option<String>,
    error_name: Option<String>,
    signature: Option<String>,
}

fn build_method_call_frame(
    serial: u32,
    destination: &str,
    path: &str,
    interface: &str,
    member: &str,
    signature: &str,
    body_bytes: &[u8],
) -> DbusWriter {
    let mut frame = DbusWriter::new();
    frame.buf.extend_from_slice(&[b'l', MSG_METHOD_CALL, 0, 1]);
    frame.write_u32(body_bytes.len() as u32);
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

        hdr.pad_to(8);
        hdr.write_u8(FIELD_DESTINATION);
        hdr.write_sig("s");
        hdr.write_str(destination);

        if !signature.is_empty() {
            hdr.pad_to(8);
            hdr.write_u8(FIELD_SIGNATURE);
            hdr.write_sig("g");
            hdr.write_sig(signature);
        }
    });
    frame.pad_to(8);
    frame.buf.extend_from_slice(body_bytes);
    frame
}

fn format_dbus_error(msg: &DbusMessage) -> String {
    let err_name = msg
        .error_name
        .as_deref()
        .unwrap_or("org.freedesktop.DBus.Error.Failed");
    let detail = if msg.signature.as_deref().is_some_and(|s| s.starts_with('s')) {
        let mut r = DbusReader::new(&msg.body, msg.endian);
        r.read_str().ok().map(str::to_string)
    } else {
        None
    };
    match detail {
        Some(d) if !d.is_empty() => format!("{err_name}: {d}"),
        _ => err_name.to_string(),
    }
}

fn parse_header_fields(
    fields_buf: &[u8],
    endian: Endian,
) -> Result<ParsedHeaderFields, KeyringError> {
    let mut reader = DbusReader::new(fields_buf, endian);
    let mut fields = ParsedHeaderFields::default();

    while reader.pos < fields_buf.len() {
        reader.align_to(8)?;
        if reader.pos >= fields_buf.len() {
            break;
        }
        let code = reader.read_u8()?;
        let field_sig = reader.read_sig()?.to_string();
        match (code, field_sig.as_str()) {
            (FIELD_PATH, "o") => fields.path = Some(reader.read_str()?.to_string()),
            (FIELD_INTERFACE, "s") => fields.interface = Some(reader.read_str()?.to_string()),
            (FIELD_MEMBER, "s") => fields.member = Some(reader.read_str()?.to_string()),
            (FIELD_ERROR_NAME, "s") => fields.error_name = Some(reader.read_str()?.to_string()),
            (FIELD_REPLY_SERIAL, "u") => fields.reply_serial = Some(reader.read_u32()?),
            (FIELD_SIGNATURE, "g") => fields.signature = Some(reader.read_sig()?.to_string()),
            _ => reader.skip_signature(&field_sig)?,
        }
    }

    Ok(fields)
}
