mod frame;
mod rpc;

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use crate::crypto::keyring::KeyringError;

use self::frame::{build_method_call_frame, format_dbus_error, parse_header_fields};
use super::transport::{connect_session_bus, effective_uid_hex};
use super::wire::{DbusMessage, DbusWriter, Endian, MSG_ERROR, MSG_METHOD_RETURN, MSG_SIGNAL};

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
        let stream = connect_session_bus()?;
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

        let auth_cmd = match effective_uid_hex() {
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
}
