mod reader;
mod signature;

use zeroize::Zeroize;

use crate::crypto::keyring::KeyringError;

pub(super) use self::reader::DbusReader;

pub(super) const MAX_DBUS_CONTAINER_DEPTH: usize = 64;

pub(super) const MSG_METHOD_CALL: u8 = 1;
pub(super) const MSG_METHOD_RETURN: u8 = 2;
pub(super) const MSG_ERROR: u8 = 3;
pub(super) const MSG_SIGNAL: u8 = 4;

pub(super) const FIELD_PATH: u8 = 1;
pub(super) const FIELD_INTERFACE: u8 = 2;
pub(super) const FIELD_MEMBER: u8 = 3;
pub(super) const FIELD_ERROR_NAME: u8 = 4;
pub(super) const FIELD_REPLY_SERIAL: u8 = 5;
pub(super) const FIELD_DESTINATION: u8 = 6;
pub(super) const FIELD_SIGNATURE: u8 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Endian {
    Little,
    Big,
}

impl Endian {
    pub(super) fn from_byte(b: u8) -> Result<Self, KeyringError> {
        match b {
            b'l' => Ok(Self::Little),
            b'B' => Ok(Self::Big),
            other => Err(KeyringError::BackendError(format!(
                "Unsupported D-Bus endianness byte: {other}"
            ))),
        }
    }

    pub(super) fn read_u16(self, bytes: &[u8]) -> u16 {
        let arr = [bytes[0], bytes[1]];
        match self {
            Self::Little => u16::from_le_bytes(arr),
            Self::Big => u16::from_be_bytes(arr),
        }
    }

    pub(super) fn read_u32(self, bytes: &[u8]) -> u32 {
        let arr = [bytes[0], bytes[1], bytes[2], bytes[3]];
        match self {
            Self::Little => u32::from_le_bytes(arr),
            Self::Big => u32::from_be_bytes(arr),
        }
    }
}

pub(super) struct DbusMessage {
    pub(super) endian: Endian,
    pub(super) msg_type: u8,
    pub(super) reply_serial: Option<u32>,
    pub(super) path: Option<String>,
    pub(super) interface: Option<String>,
    pub(super) member: Option<String>,
    pub(super) error_name: Option<String>,
    pub(super) signature: Option<String>,
    pub(super) body: Vec<u8>,
}

impl Drop for DbusMessage {
    fn drop(&mut self) {
        self.body.zeroize();
    }
}

pub(super) struct DbusWriter {
    pub(super) buf: Vec<u8>,
}

impl Drop for DbusWriter {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

impl DbusWriter {
    pub(super) fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
        }
    }

    pub(super) fn pad_to(&mut self, align: usize) {
        if align <= 1 {
            return;
        }
        let rem = self.buf.len() % align;
        if rem != 0 {
            self.buf.resize(self.buf.len() + (align - rem), 0);
        }
    }

    pub(super) fn write_u8(&mut self, val: u8) {
        self.buf.push(val);
    }

    pub(super) fn write_bool(&mut self, val: bool) {
        self.write_u32(u32::from(val));
    }

    pub(super) fn write_u32(&mut self, val: u32) {
        self.pad_to(4);
        self.buf.extend_from_slice(&val.to_le_bytes());
    }

    pub(super) fn write_str(&mut self, val: &str) {
        self.write_u32(val.len() as u32);
        self.buf.extend_from_slice(val.as_bytes());
        self.buf.push(0);
    }

    pub(super) fn write_sig(&mut self, sig: &str) {
        self.buf.push(sig.len() as u8);
        self.buf.extend_from_slice(sig.as_bytes());
        self.buf.push(0);
    }

    pub(super) fn write_byte_array(&mut self, bytes: &[u8]) {
        self.write_u32(bytes.len() as u32);
        self.buf.extend_from_slice(bytes);
    }

    pub(super) fn write_array(&mut self, elem_align: usize, f: impl FnOnce(&mut Self)) {
        self.pad_to(4);
        let len_pos = self.buf.len();
        self.buf.extend_from_slice(&0u32.to_le_bytes());
        self.pad_to(elem_align);
        let start = self.buf.len();
        f(self);
        let byte_len = (self.buf.len() - start) as u32;
        self.buf[len_pos..len_pos + 4].copy_from_slice(&byte_len.to_le_bytes());
    }

    pub(super) fn write_dict_ss(&mut self, entries: &[(&str, &str)]) {
        self.write_array(8, |w| {
            for (k, v) in entries {
                w.pad_to(8);
                w.write_str(k);
                w.write_str(v);
            }
        });
    }
}
