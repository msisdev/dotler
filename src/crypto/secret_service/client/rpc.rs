use zeroize::Zeroize;

use crate::crypto::SecretString;
use crate::crypto::keyring::KeyringError;

use super::super::wire::{DbusMessage, DbusReader, MSG_SIGNAL};
use super::{
    DBUS_IO_TIMEOUT, DBUS_PROMPT_TIMEOUT, DEFAULT_COLLECTION_ALIAS_PATH, DbusClient, ITEM_IFACE,
    PROMPT_IFACE, SECRET_SERVICE_DEST, SECRET_SERVICE_PATH, SERVICE_IFACE, SESSION_IFACE,
};

impl DbusClient {
    pub(in crate::crypto::secret_service) fn open_plain_session(
        &mut self,
    ) -> Result<String, KeyringError> {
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

    pub(in crate::crypto::secret_service) fn close_session(&mut self, session_path: &str) {
        let _ = self.call(
            SECRET_SERVICE_DEST,
            session_path,
            SESSION_IFACE,
            "Close",
            "",
            |_| {},
        );
    }

    pub(in crate::crypto::secret_service) fn resolve_default_collection(
        &mut self,
    ) -> Result<String, KeyringError> {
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

    pub(in crate::crypto::secret_service) fn search_items(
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

    pub(in crate::crypto::secret_service) fn unlock_objects(
        &mut self,
        paths: &[String],
    ) -> Result<Vec<String>, KeyringError> {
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

    pub(in crate::crypto::secret_service) fn complete_prompt(
        &mut self,
        prompt_path: &str,
    ) -> Result<(), KeyringError> {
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

    pub(in crate::crypto::secret_service) fn get_item_secret(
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

    pub(in crate::crypto::secret_service) fn delete_item(
        &mut self,
        item_path: &str,
    ) -> Result<(), KeyringError> {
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
