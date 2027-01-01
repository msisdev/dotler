//! Pure-Rust client for the freedesktop.org D-Bus Secret Service (`org.freedesktop.secrets`).
//!
//! Communicates directly over the session D-Bus Unix domain socket using the standard binary
//! wire protocol and `plain` session transport, requiring zero external CLI utilities or C
//! shared libraries.

mod client;
#[cfg(test)]
mod fake_server;
#[cfg(test)]
mod security_tests;
#[cfg(test)]
mod tests;
mod transport;
mod wire;

use crate::crypto::SecretString;
use crate::crypto::keyring::{KEYRING_DEFAULT_USER, KEYRING_SERVICE_NAME, KeyringError};

use self::client::{COLLECTION_IFACE, DbusClient};
#[cfg(test)]
use self::transport::{
    BusSocketEndpoint, connect_session_bus, parse_dbus_addresses, percent_decode,
};
use self::wire::{DbusReader, DbusWriter};

pub use self::client::{DBUS_IO_TIMEOUT, SECRET_SERVICE_DEST};

pub const GENERIC_SCHEMA_VALUE: &str = "org.freedesktop.Secret.Generic";

pub fn get_password(account: &str) -> Result<Option<SecretString>, KeyringError> {
    let Ok(mut client) = DbusClient::connect() else {
        return Ok(None);
    };
    get_password_on_client(&mut client, KEYRING_SERVICE_NAME, account)
}

fn get_password_on_client(
    client: &mut DbusClient,
    service: &str,
    account: &str,
) -> Result<Option<SecretString>, KeyringError> {
    let Ok(session) = client.open_plain_session() else {
        return Ok(None);
    };

    let result = (|| {
        let (unlocked, locked) =
            client.search_items(&[("service", service), ("username", account)])?;
        let target_item = if let Some(first) = unlocked.first() {
            first.clone()
        } else if !locked.is_empty() {
            let newly_unlocked = client.unlock_objects(&locked)?;
            match newly_unlocked.into_iter().next() {
                Some(p) => p,
                None => return Ok(None),
            }
        } else {
            return Ok(None);
        };
        client.get_item_secret(&target_item, &session)
    })();

    client.close_session(&session);
    Ok(result.ok().flatten())
}

pub fn set_password(account: &str, secret: &str) -> Result<(), KeyringError> {
    let mut client = DbusClient::connect()?;
    set_password_on_client(&mut client, KEYRING_SERVICE_NAME, account, secret)
}

fn set_password_on_client(
    client: &mut DbusClient,
    service: &str,
    account: &str,
    secret: &str,
) -> Result<(), KeyringError> {
    let session = client.open_plain_session()?;

    let result = (|| {
        let collection_path = client.resolve_default_collection()?;
        let _ = client.unlock_objects(std::slice::from_ref(&collection_path))?;

        let existing_items = client
            .search_items(&[("service", service), ("username", account)])
            .map(|(mut u, l)| {
                u.extend(l);
                u
            })
            .unwrap_or_default();

        let item_label = if account == KEYRING_DEFAULT_USER {
            service.to_string()
        } else {
            format!("{service}:{account}")
        };

        let reply = client.call(
            SECRET_SERVICE_DEST,
            &collection_path,
            COLLECTION_IFACE,
            "CreateItem",
            "a{sv}(oayays)b",
            |w| write_create_item_body(w, &item_label, service, account, &session, secret),
        )?;

        let mut r = DbusReader::new(&reply.body, reply.endian);
        let mut created_item = r.read_str()?.to_string();
        let prompt = r.read_str()?.to_string();
        if prompt != "/" && !prompt.is_empty() {
            client.complete_prompt(&prompt)?;
            if created_item == "/" {
                created_item.clear();
            }
        }

        if !created_item.is_empty() && created_item != "/" {
            for old_item in existing_items {
                if old_item != created_item {
                    let _ = client.delete_item(&old_item);
                }
            }
        }

        Ok(())
    })();

    client.close_session(&session);
    result
}

fn write_create_item_body(
    w: &mut DbusWriter,
    item_label: &str,
    service: &str,
    account: &str,
    session: &str,
    secret: &str,
) {
    w.write_array(8, |props| {
        props.pad_to(8);
        props.write_str("org.freedesktop.Secret.Item.Label");
        props.write_sig("s");
        props.write_str(item_label);

        props.pad_to(8);
        props.write_str("org.freedesktop.Secret.Item.Attributes");
        props.write_sig("a{ss}");
        props.write_dict_ss(&[
            ("xdg:schema", GENERIC_SCHEMA_VALUE),
            ("service", service),
            ("username", account),
        ]);
    });

    w.pad_to(8);
    w.write_str(session);
    w.write_byte_array(&[]);
    w.write_byte_array(secret.as_bytes());
    w.write_str("text/plain");

    w.write_bool(true);
}

pub fn delete_password(account: &str) -> Result<(), KeyringError> {
    let mut client = DbusClient::connect()?;
    delete_password_on_client(&mut client, KEYRING_SERVICE_NAME, account)
}

fn delete_password_on_client(
    client: &mut DbusClient,
    service: &str,
    account: &str,
) -> Result<(), KeyringError> {
    let (unlocked, locked) = client.search_items(&[("service", service), ("username", account)])?;
    if !locked.is_empty() {
        let _ = client.unlock_objects(&locked)?;
    }
    for item in unlocked.iter().chain(locked.iter()) {
        client.delete_item(item)?;
    }
    Ok(())
}

pub fn delete_all_passwords(vault_ids: &[String]) -> Result<(), KeyringError> {
    let mut client = DbusClient::connect()?;
    delete_all_passwords_on_client(&mut client, KEYRING_SERVICE_NAME, vault_ids)
}

fn delete_all_passwords_on_client(
    client: &mut DbusClient,
    service: &str,
    vault_ids: &[String],
) -> Result<(), KeyringError> {
    let mut unlocked_items = Vec::new();
    let mut locked_items = Vec::new();
    let push_unique = |dest: &mut Vec<String>, items: Vec<String>| {
        for p in items {
            if !dest.contains(&p) {
                dest.push(p);
            }
        }
    };

    for acct in std::iter::once(KEYRING_DEFAULT_USER).chain(
        vault_ids
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != KEYRING_DEFAULT_USER),
    ) {
        if let Ok((u, l)) = client.search_items(&[("service", service), ("username", acct)]) {
            push_unique(&mut unlocked_items, u);
            push_unique(&mut locked_items, l);
        }
    }

    if let Ok((u, l)) = client.search_items(&[("service", service)]) {
        push_unique(&mut unlocked_items, u);
        push_unique(&mut locked_items, l);
    }

    if !locked_items.is_empty() {
        let _ = client.unlock_objects(&locked_items)?;
    }

    let mut deleted = Vec::new();
    for item in unlocked_items.iter().chain(locked_items.iter()) {
        if deleted.contains(item) {
            continue;
        }
        client.delete_item(item)?;
        deleted.push(item.clone());
    }
    Ok(())
}
