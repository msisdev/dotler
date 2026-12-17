use crate::crypto::keyring::KeyringError;

use super::super::wire::{
    DbusMessage, DbusReader, DbusWriter, Endian, FIELD_DESTINATION, FIELD_ERROR_NAME,
    FIELD_INTERFACE, FIELD_MEMBER, FIELD_PATH, FIELD_REPLY_SERIAL, FIELD_SIGNATURE,
    MSG_METHOD_CALL,
};

#[derive(Default)]
pub(super) struct ParsedHeaderFields {
    pub(super) reply_serial: Option<u32>,
    pub(super) path: Option<String>,
    pub(super) interface: Option<String>,
    pub(super) member: Option<String>,
    pub(super) error_name: Option<String>,
    pub(super) signature: Option<String>,
}

pub(super) fn build_method_call_frame(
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

pub(super) fn format_dbus_error(msg: &DbusMessage) -> String {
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

pub(super) fn parse_header_fields(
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
