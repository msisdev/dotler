use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use crate::crypto::keyring::KeyringError;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum BusSocketEndpoint {
    Path(PathBuf),
    #[cfg(target_os = "linux")]
    Abstract(Vec<u8>),
}

pub(super) fn connect_session_bus() -> Result<UnixStream, KeyringError> {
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

pub(super) fn parse_dbus_addresses(raw: &str) -> Result<Vec<BusSocketEndpoint>, KeyringError> {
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

pub(super) fn percent_decode(input: &str) -> Result<Vec<u8>, KeyringError> {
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

pub(super) fn effective_uid_hex() -> Option<String> {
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
