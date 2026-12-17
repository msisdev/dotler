use crate::crypto::keyring::KeyringError;

use super::{DbusReader, MAX_DBUS_CONTAINER_DEPTH};

fn ensure_container_depth(depth: usize) -> Result<(), KeyringError> {
    if depth >= MAX_DBUS_CONTAINER_DEPTH {
        return Err(KeyringError::BackendError(
            "D-Bus container nesting depth exceeded limit".to_string(),
        ));
    }
    Ok(())
}

impl DbusReader<'_> {
    pub(in crate::crypto::secret_service) fn skip_signature(
        &mut self,
        sig: &str,
    ) -> Result<(), KeyringError> {
        self.skip_signature_depth(sig, 0)
    }

    fn skip_signature_depth(&mut self, sig: &str, depth: usize) -> Result<(), KeyringError> {
        let mut rest = sig;
        while !rest.is_empty() {
            rest = self.skip_one_type_depth(rest, depth)?;
        }
        Ok(())
    }

    pub(in crate::crypto::secret_service) fn skip_one_type<'s>(
        &mut self,
        sig: &'s str,
    ) -> Result<&'s str, KeyringError> {
        self.skip_one_type_depth(sig, 0)
    }

    fn skip_delimited_container<'s>(
        &mut self,
        sig: &'s str,
        depth: usize,
    ) -> Result<&'s str, KeyringError> {
        ensure_container_depth(depth)?;
        let after = split_one_complete_type_depth(sig, depth)?;
        let inner = &sig[1..sig.len() - after.len() - 1];
        self.align_to(8)?;
        self.skip_signature_depth(inner, depth + 1)?;
        Ok(after)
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
                ensure_container_depth(depth)?;
                let inner_sig = self.read_sig()?.to_string();
                self.skip_signature_depth(&inner_sig, depth + 1)?;
                Ok(&sig[1..])
            }
            b'a' => {
                ensure_container_depth(depth)?;
                let after_elem = split_one_complete_type_depth(&sig[1..], depth + 1)?;
                let elem_sig = &sig[1..sig.len() - after_elem.len()];
                let elem_align = type_alignment(elem_sig)?;
                let byte_len = self.read_u32()? as usize;
                self.align_to(elem_align)?;
                let _ = self.take(byte_len)?;
                Ok(after_elem)
            }
            b'(' | b'{' => self.skip_delimited_container(sig, depth),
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
            ensure_container_depth(depth)?;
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
