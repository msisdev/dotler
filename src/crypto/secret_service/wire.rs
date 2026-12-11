use zeroize::Zeroize;

use crate::crypto::keyring::KeyringError;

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

pub(super) struct DbusReader<'a> {
    buf: &'a [u8],
    pub(super) pos: usize,
    endian: Endian,
}

impl<'a> DbusReader<'a> {
    pub(super) fn new(buf: &'a [u8], endian: Endian) -> Self {
        Self {
            buf,
            pos: 0,
            endian,
        }
    }

    pub(super) fn align_to(&mut self, align: usize) -> Result<(), KeyringError> {
        if align <= 1 {
            return Ok(());
        }
        let rem = self.pos % align;
        if rem != 0 {
            let next = self.pos + (align - rem);
            if next > self.buf.len() {
                return Err(KeyringError::BackendError(
                    "Truncated D-Bus alignment padding".to_string(),
                ));
            }
            self.pos = next;
        }
        Ok(())
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], KeyringError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| KeyringError::BackendError("D-Bus length overflow".to_string()))?;
        if end > self.buf.len() {
            return Err(KeyringError::BackendError(
                "Truncated D-Bus payload".to_string(),
            ));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub(super) fn read_u8(&mut self) -> Result<u8, KeyringError> {
        Ok(self.take(1)?[0])
    }

    pub(super) fn read_u16(&mut self) -> Result<u16, KeyringError> {
        self.align_to(2)?;
        Ok(self.endian.read_u16(self.take(2)?))
    }

    pub(super) fn read_u32(&mut self) -> Result<u32, KeyringError> {
        self.align_to(4)?;
        Ok(self.endian.read_u32(self.take(4)?))
    }

    pub(super) fn read_bool(&mut self) -> Result<bool, KeyringError> {
        Ok(self.read_u32()? != 0)
    }

    pub(super) fn read_str(&mut self) -> Result<&'a str, KeyringError> {
        let len = self.read_u32()? as usize;
        let bytes = self.take(len)?;
        let nul = self.read_u8()?;
        if nul != 0 {
            return Err(KeyringError::BackendError(
                "Missing NUL terminator in D-Bus string".to_string(),
            ));
        }
        std::str::from_utf8(bytes)
            .map_err(|e| KeyringError::BackendError(format!("Invalid UTF-8 in D-Bus string: {e}")))
    }

    pub(super) fn read_sig(&mut self) -> Result<&'a str, KeyringError> {
        let len = self.read_u8()? as usize;
        let bytes = self.take(len)?;
        let nul = self.read_u8()?;
        if nul != 0 {
            return Err(KeyringError::BackendError(
                "Missing NUL terminator in D-Bus signature".to_string(),
            ));
        }
        std::str::from_utf8(bytes).map_err(|e| {
            KeyringError::BackendError(format!("Invalid UTF-8 in D-Bus signature: {e}"))
        })
    }

    pub(super) fn read_byte_array(&mut self) -> Result<&'a [u8], KeyringError> {
        let len = self.read_u32()? as usize;
        self.take(len)
    }

    pub(super) fn read_object_path_array(&mut self) -> Result<Vec<String>, KeyringError> {
        let byte_len = self.read_u32()? as usize;
        self.align_to(4)?;
        let end = self
            .pos
            .checked_add(byte_len)
            .ok_or_else(|| KeyringError::BackendError("D-Bus array overflow".to_string()))?;
        if end > self.buf.len() {
            return Err(KeyringError::BackendError(
                "Truncated D-Bus object path array".to_string(),
            ));
        }
        let mut out = Vec::new();
        while self.pos < end {
            out.push(self.read_str()?.to_string());
        }
        Ok(out)
    }

    pub(super) fn skip_signature(&mut self, sig: &str) -> Result<(), KeyringError> {
        self.skip_signature_depth(sig, 0)
    }

    fn skip_signature_depth(&mut self, sig: &str, depth: usize) -> Result<(), KeyringError> {
        let mut rest = sig;
        while !rest.is_empty() {
            rest = self.skip_one_type_depth(rest, depth)?;
        }
        Ok(())
    }

    pub(super) fn skip_one_type<'s>(&mut self, sig: &'s str) -> Result<&'s str, KeyringError> {
        self.skip_one_type_depth(sig, 0)
    }

    fn skip_one_type_depth<'s>(
        &mut self,
        sig: &'s str,
        depth: usize,
    ) -> Result<&'s str, KeyringError> {
        let first = sig.as_bytes()[0];
        match first {
            b'y' => {
                let _ = self.read_u8()?;
                Ok(&sig[1..])
            }
            b'n' | b'q' => {
                let _ = self.read_u16()?;
                Ok(&sig[1..])
            }
            b'b' | b'i' | b'u' | b'h' => {
                let _ = self.read_u32()?;
                Ok(&sig[1..])
            }
            b'x' | b't' | b'd' => {
                self.align_to(8)?;
                let _ = self.take(8)?;
                Ok(&sig[1..])
            }
            b's' | b'o' => {
                let _ = self.read_str()?;
                Ok(&sig[1..])
            }
            b'g' => {
                let _ = self.read_sig()?;
                Ok(&sig[1..])
            }
            b'v' => {
                if depth >= MAX_DBUS_CONTAINER_DEPTH {
                    return Err(KeyringError::BackendError(
                        "D-Bus container nesting depth exceeded limit".to_string(),
                    ));
                }
                let inner_sig = self.read_sig()?.to_string();
                self.skip_signature_depth(&inner_sig, depth + 1)?;
                Ok(&sig[1..])
            }
            b'a' => {
                if depth >= MAX_DBUS_CONTAINER_DEPTH {
                    return Err(KeyringError::BackendError(
                        "D-Bus container nesting depth exceeded limit".to_string(),
                    ));
                }
                let after_elem = split_one_complete_type_depth(&sig[1..], depth + 1)?;
                let elem_sig = &sig[1..sig.len() - after_elem.len()];
                let elem_align = type_alignment(elem_sig)?;
                let byte_len = self.read_u32()? as usize;
                self.align_to(elem_align)?;
                let _ = self.take(byte_len)?;
                Ok(after_elem)
            }
            b'(' => {
                if depth >= MAX_DBUS_CONTAINER_DEPTH {
                    return Err(KeyringError::BackendError(
                        "D-Bus container nesting depth exceeded limit".to_string(),
                    ));
                }
                let after_struct = split_one_complete_type_depth(sig, depth)?;
                let inner = &sig[1..sig.len() - after_struct.len() - 1];
                self.align_to(8)?;
                self.skip_signature_depth(inner, depth + 1)?;
                Ok(after_struct)
            }
            b'{' => {
                if depth >= MAX_DBUS_CONTAINER_DEPTH {
                    return Err(KeyringError::BackendError(
                        "D-Bus container nesting depth exceeded limit".to_string(),
                    ));
                }
                let after_entry = split_one_complete_type_depth(sig, depth)?;
                let inner = &sig[1..sig.len() - after_entry.len() - 1];
                self.align_to(8)?;
                self.skip_signature_depth(inner, depth + 1)?;
                Ok(after_entry)
            }
            other => Err(KeyringError::BackendError(format!(
                "Unsupported D-Bus type signature byte: {other}"
            ))),
        }
    }
}

fn type_alignment(sig: &str) -> Result<usize, KeyringError> {
    let Some(&first) = sig.as_bytes().first() else {
        return Err(KeyringError::BackendError(
            "Empty D-Bus type signature".to_string(),
        ));
    };
    match first {
        b'y' | b'g' | b'v' => Ok(1),
        b'n' | b'q' => Ok(2),
        b'b' | b'i' | b'u' | b'h' | b's' | b'o' | b'a' => Ok(4),
        b'x' | b't' | b'd' | b'(' | b'{' => Ok(8),
        other => Err(KeyringError::BackendError(format!(
            "Unknown D-Bus alignment for signature byte: {other}"
        ))),
    }
}

fn split_one_complete_type_depth(sig: &str, depth: usize) -> Result<&str, KeyringError> {
    let bytes = sig.as_bytes();
    let Some(&first) = bytes.first() else {
        return Err(KeyringError::BackendError(
            "Unexpected end of D-Bus signature".to_string(),
        ));
    };
    match first {
        b'y' | b'b' | b'n' | b'q' | b'i' | b'u' | b'x' | b't' | b'd' | b'h' | b's' | b'o'
        | b'g' | b'v' => Ok(&sig[1..]),
        b'a' => {
            if depth >= MAX_DBUS_CONTAINER_DEPTH {
                return Err(KeyringError::BackendError(
                    "D-Bus container nesting depth exceeded limit".to_string(),
                ));
            }
            split_one_complete_type_depth(&sig[1..], depth + 1)
        }
        b'(' => find_matching_delim(sig, b'(', b')'),
        b'{' => find_matching_delim(sig, b'{', b'}'),
        other => Err(KeyringError::BackendError(format!(
            "Invalid D-Bus signature token: {other}"
        ))),
    }
}

fn find_matching_delim(sig: &str, open: u8, close: u8) -> Result<&str, KeyringError> {
    let mut depth = 0usize;
    for (idx, &b) in sig.as_bytes().iter().enumerate() {
        if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Ok(&sig[idx + 1..]);
            }
        }
    }
    Err(KeyringError::BackendError(format!(
        "Unbalanced D-Bus container signature: {sig}"
    )))
}
