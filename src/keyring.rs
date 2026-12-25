use std::fmt;
use std::fs;
use std::path::Path;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const SECRET_SERVICE: &str = "rocks.zapfast.ZapFast";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyringError {
    CanonicalizeDir,
    CannotConnect,
    NoEntry,
    MultipleEntries,
    Locked,
    ReadFailed,
    InvalidKeyLength,
}

impl KeyringError {
    pub(crate) fn message_for_platform(&self, windows: bool) -> &'static str {
        match self {
            KeyringError::CanonicalizeDir => {
                "could not resolve the ZapFast account state directory; check --state-dir and --account"
            }
            KeyringError::CannotConnect => {
                if windows {
                    "could not access Windows Credential Manager; make sure ZapFast is linked, and run as the same Windows user who uses ZapFast from a normal desktop session (not SSH, a service, a scheduled task, or \"Run as another user\" / an administrator account)"
                } else {
                    "could not connect to the Secret Service keyring; make sure a keyring daemon is running"
                }
            }
            KeyringError::NoEntry => {
                if windows {
                    "no archive key found in Windows Credential Manager for this account; make sure ZapFast is linked, check --state-dir / --account, and run as the same Windows user who uses ZapFast from a normal desktop session (not SSH, a service, a scheduled task, or \"Run as another user\" / an administrator account)"
                } else {
                    "no archive key found in the OS keyring for this account; make sure ZapFast is linked and check --state-dir / --account"
                }
            }
            KeyringError::MultipleEntries => {
                "multiple archive keys found in the OS keyring for this account; expected exactly one"
            }
            KeyringError::Locked => "the OS keyring is locked; unlock it and try again",
            KeyringError::ReadFailed => {
                if windows {
                    "could not read the archive key from Windows Credential Manager; make sure ZapFast is linked, and run as the same Windows user who uses ZapFast from a normal desktop session (not SSH, a service, a scheduled task, or \"Run as another user\" / an administrator account)"
                } else {
                    "could not read the archive key from the OS keyring"
                }
            }
            KeyringError::InvalidKeyLength => {
                "the archive key in the OS keyring is invalid (expected 32 bytes)"
            }
        }
    }
}

impl fmt::Display for KeyringError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message_for_platform(cfg!(windows)))
    }
}

impl std::error::Error for KeyringError {}

fn encode_hex_lower(bytes: &[u8]) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Derive the Secret Service `username` attribute for a ZapFast account state directory
/// (the directory containing `archive.db`): `"archive-"` followed by the lowercase hex
/// SHA-256 digest of the canonicalized directory path's raw encoded bytes.
pub fn derive_keyring_username(account_state_dir: &Path) -> Result<String, KeyringError> {
    let canonical =
        fs::canonicalize(account_state_dir).map_err(|_| KeyringError::CanonicalizeDir)?;
    let digest = Sha256::digest(canonical.as_os_str().as_encoded_bytes());
    let mut username = String::with_capacity("archive-".len() + 64);
    username.push_str("archive-");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in &digest {
        username.push(HEX[(b >> 4) as usize] as char);
        username.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(username)
}

#[cfg(not(windows))]
fn read_secret(username: &str) -> Result<Zeroizing<Vec<u8>>, KeyringError> {
    use std::collections::HashMap;

    use secret_service::EncryptionType;
    use secret_service::blocking::SecretService;

    let ss = SecretService::connect(EncryptionType::Dh).map_err(|_| KeyringError::CannotConnect)?;

    let attrs = HashMap::from([("service", SECRET_SERVICE), ("username", username)]);
    let result = ss
        .search_items(attrs)
        .map_err(|_| KeyringError::CannotConnect)?;

    let total = result.unlocked.len() + result.locked.len();
    if total == 0 {
        return Err(KeyringError::NoEntry);
    }
    if total > 1 {
        return Err(KeyringError::MultipleEntries);
    }
    if !result.locked.is_empty() {
        return Err(KeyringError::Locked);
    }

    let item = &result.unlocked[0];
    Ok(Zeroizing::new(
        item.get_secret().map_err(|_| KeyringError::ReadFailed)?,
    ))
}

/// Build the Windows Credential Manager target name for a ZapFast account username.
#[cfg(windows)]
pub fn windows_target_name(username: &str) -> String {
    format!("{username}.{SECRET_SERVICE}")
}

#[cfg(windows)]
fn read_secret(username: &str) -> Result<Zeroizing<Vec<u8>>, KeyringError> {
    use windows_sys::Win32::Foundation::{
        ERROR_NO_SUCH_LOGON_SESSION, ERROR_NOT_FOUND, GetLastError,
    };
    use windows_sys::Win32::Security::Credentials::{
        CRED_TYPE_GENERIC, CREDENTIALW, CredFree, CredReadW,
    };
    use zeroize::Zeroize;

    let target = windows_target_name(username);
    let target_wide: Vec<u16> = target.encode_utf16().chain(std::iter::once(0)).collect();
    let mut cred_ptr: *mut CREDENTIALW = std::ptr::null_mut();

    // SAFETY: target_wide is NUL-terminated UTF-16; cred_ptr receives an OS-allocated credential.
    let ok = unsafe { CredReadW(target_wide.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
    if ok == 0 {
        // SAFETY: GetLastError is always safe immediately after a failed Win32 call.
        let err = unsafe { GetLastError() };
        return Err(match err {
            ERROR_NOT_FOUND => KeyringError::NoEntry,
            ERROR_NO_SUCH_LOGON_SESSION => KeyringError::CannotConnect,
            _ => KeyringError::ReadFailed,
        });
    }
    if cred_ptr.is_null() {
        return Err(KeyringError::ReadFailed);
    }

    // SAFETY: CredReadW succeeded and returned a valid non-null CREDENTIALW pointer.
    let raw = unsafe {
        let cred = &*cred_ptr;
        let out = if !cred.CredentialBlob.is_null() && cred.CredentialBlobSize > 0 {
            let blob = std::slice::from_raw_parts_mut(
                cred.CredentialBlob,
                cred.CredentialBlobSize as usize,
            );
            let copy = Zeroizing::new(blob.to_vec());
            blob.zeroize();
            copy
        } else {
            Zeroizing::new(Vec::new())
        };
        CredFree(cred_ptr.cast());
        out
    };

    Ok(raw)
}

/// Read the 32-byte archive key from the OS keyring.
/// Never unlocks or triggers prompts; never leaks library error details.
pub fn get_key_hex(account_state_dir: &Path) -> Result<Zeroizing<String>, KeyringError> {
    let username = derive_keyring_username(account_state_dir)?;
    let raw = read_secret(&username)?;

    if raw.len() != 32 {
        return Err(KeyringError::InvalidKeyLength);
    }

    Ok(encode_hex_lower(&raw))
}

/// Test-only helper (under `test-hooks` feature): use `test_key_hex` if provided,
/// otherwise fall back to the OS keyring.
#[cfg(feature = "test-hooks")]
pub fn get_key_hex_with_test_override(
    account_state_dir: &Path,
    test_key_hex: Option<&str>,
) -> Result<Zeroizing<String>, KeyringError> {
    if let Some(env_key) = test_key_hex {
        let trimmed = env_key.trim();
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(KeyringError::InvalidKeyLength);
        }
        let mut z = Zeroizing::new(String::with_capacity(trimmed.len()));
        for b in trimmed.bytes() {
            z.push(b.to_ascii_lowercase() as char);
        }
        return Ok(z);
    }
    get_key_hex(account_state_dir)
}
