use crate::crypto::keyring::KeyringError;

use super::Endian;

pub(in crate::crypto::secret_service) struct DbusReader<'a> {
    buf: &'a [u8],
    pub(in crate::crypto::secret_service) pos: usize,
    endian: Endian,
}

impl<'a> DbusReader<'a> {
    pub(in crate::crypto::secret_service) fn new(buf: &'a [u8], endian: Endian) -> Self {
        Self {
            buf,
            pos: 0,
            endian,
        }
    }

    pub(in crate::crypto::secret_service) fn align_to(
        &mut self,
        align: usize,
    ) -> Result<(), KeyringError> {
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

    pub(super) fn take(&mut self, n: usize) -> Result<&'a [u8], KeyringError> {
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

    pub(in crate::crypto::secret_service) fn read_u8(&mut self) -> Result<u8, KeyringError> {
        Ok(self.take(1)?[0])
    }

    pub(in crate::crypto::secret_service) fn read_u16(&mut self) -> Result<u16, KeyringError> {
        self.align_to(2)?;
        Ok(self.endian.read_u16(self.take(2)?))
    }

    pub(in crate::crypto::secret_service) fn read_u32(&mut self) -> Result<u32, KeyringError> {
        self.align_to(4)?;
        Ok(self.endian.read_u32(self.take(4)?))
    }

    pub(in crate::crypto::secret_service) fn read_bool(&mut self) -> Result<bool, KeyringError> {
        Ok(self.read_u32()? != 0)
    }

    pub(in crate::crypto::secret_service) fn read_str(&mut self) -> Result<&'a str, KeyringError> {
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

    pub(in crate::crypto::secret_service) fn read_sig(&mut self) -> Result<&'a str, KeyringError> {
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

    pub(in crate::crypto::secret_service) fn read_byte_array(
        &mut self,
    ) -> Result<&'a [u8], KeyringError> {
        let len = self.read_u32()? as usize;
        self.take(len)
    }

    pub(in crate::crypto::secret_service) fn read_object_path_array(
        &mut self,
    ) -> Result<Vec<String>, KeyringError> {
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
}
