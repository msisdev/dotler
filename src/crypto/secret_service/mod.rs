//! Pure-Rust client for the freedesktop.org D-Bus Secret Service (`org.freedesktop.secrets`).
//!
//! Communicates directly over the session D-Bus Unix domain socket using the standard binary
//! wire protocol and `plain` session transport, requiring zero external CLI utilities or C
//! shared libraries.

mod client;
#[cfg(test)]
mod security_tests;
#[cfg(test)]
mod tests;
mod wire;

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use crate::crypto::SecretString;
use crate::crypto::keyring::{KEYRING_DEFAULT_USER, KEYRING_SERVICE_NAME, KeyringError};

use self::client::{COLLECTION_IFACE, DbusClient};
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

#[derive(Debug, PartialEq, Eq)]
enum BusSocketEndpoint {
    Path(PathBuf),
    #[cfg(target_os = "linux")]
    Abstract(Vec<u8>),
}

fn connect_session_bus() -> Result<UnixStream, KeyringError> {
    if let Some(raw_addr) = std::env::var_os("DBUS_SESSION_BUS_ADDRESS") {
        let addr_str = raw_addr.to_string_lossy();
        let trimmed = addr_str.trim();
        if trimmed.is_empty() {
            return Err(KeyringError::BackendError(
                "DBUS_SESSION_BUS_ADDRESS is empty".to_string(),
            ));
        }
        let endpoints = parse_dbus_addresses(trimmed)?;
        let mut last_err = None;
        for ep in endpoints {
            match connect_endpoint(&ep) {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = Some(e),
            }
        }
        return Err(last_err.unwrap_or_else(|| {
            KeyringError::BackendError(
                "No usable Unix socket in DBUS_SESSION_BUS_ADDRESS".to_string(),
            )
        }));
    }

    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR")
        && !xdg.is_empty()
    {
        let fallback_sock = PathBuf::from(xdg).join("bus");
        if fallback_sock.exists() {
            return UnixStream::connect(&fallback_sock).map_err(|e| {
                KeyringError::BackendError(format!(
                    "Failed to connect to fallback D-Bus socket {}: {e}",
                    fallback_sock.display()
                ))
            });
        }
    }

    Err(KeyringError::BackendError(
        "DBUS_SESSION_BUS_ADDRESS is not set".to_string(),
    ))
}

fn connect_endpoint(endpoint: &BusSocketEndpoint) -> Result<UnixStream, KeyringError> {
    match endpoint {
        BusSocketEndpoint::Path(path) => UnixStream::connect(path).map_err(|e| {
            KeyringError::BackendError(format!(
                "Failed to connect to D-Bus socket {}: {e}",
                path.display()
            ))
        }),
        #[cfg(target_os = "linux")]
        BusSocketEndpoint::Abstract(name) => {
            use std::os::linux::net::SocketAddrExt;
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(name).map_err(|e| {
                KeyringError::BackendError(format!("Invalid abstract D-Bus socket name: {e}"))
            })?;
            UnixStream::connect_addr(&addr).map_err(|e| {
                KeyringError::BackendError(format!(
                    "Failed to connect to abstract D-Bus socket: {e}"
                ))
            })
        }
    }
}

fn parse_dbus_addresses(raw: &str) -> Result<Vec<BusSocketEndpoint>, KeyringError> {
    let mut endpoints = Vec::new();
    for entry in raw.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let Some(rest) = entry.strip_prefix("unix:") else {
            continue;
        };
        for kv in rest.split(',') {
            let Some((key, val)) = kv.split_once('=') else {
                continue;
            };
            match key.trim() {
                "path" => {
                    let decoded = percent_decode(val)?;
                    if !decoded.is_empty() {
                        let s = String::from_utf8(decoded).map_err(|e| {
                            KeyringError::BackendError(format!("Invalid D-Bus socket path: {e}"))
                        })?;
                        endpoints.push(BusSocketEndpoint::Path(PathBuf::from(s)));
                    }
                }
                #[cfg(target_os = "linux")]
                "abstract" => {
                    let decoded = percent_decode(val)?;
                    if !decoded.is_empty() {
                        endpoints.push(BusSocketEndpoint::Abstract(decoded));
                    }
                }
                "runtime" if val.trim() == "yes" => {
                    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR")
                        && !xdg.is_empty()
                    {
                        endpoints.push(BusSocketEndpoint::Path(PathBuf::from(xdg).join("bus")));
                    }
                }
                _ => {}
            }
        }
    }
    if endpoints.is_empty() {
        return Err(KeyringError::BackendError(format!(
            "Unsupported or malformed DBUS_SESSION_BUS_ADDRESS: {raw}"
        )));
    }
    Ok(endpoints)
}

fn percent_decode(input: &str) -> Result<Vec<u8>, KeyringError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(KeyringError::BackendError(
                    "Incomplete percent-escape in D-Bus address".to_string(),
                ));
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, KeyringError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(KeyringError::BackendError(
            "Invalid hex digit in D-Bus percent-escape".to_string(),
        )),
    }
}

fn effective_uid_hex() -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let uid = std::fs::metadata(Path::new("/proc/self")).ok()?.uid();
    let uid_decimal = uid.to_string();
    let mut hex = String::with_capacity(uid_decimal.len() * 2);
    for &b in uid_decimal.as_bytes() {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Some(hex)
}
