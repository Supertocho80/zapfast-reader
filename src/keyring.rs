use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::Path;

use secret_service::EncryptionType;
use secret_service::blocking::SecretService;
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

impl fmt::Display for KeyringError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            KeyringError::CanonicalizeDir => {
                "could not resolve the ZapFast account state directory; check --state-dir and --account"
            }
            KeyringError::CannotConnect => {
                "could not connect to the Secret Service keyring; make sure a keyring daemon is running"
            }
            KeyringError::NoEntry => {
                "no archive key found in the OS keyring for this account; make sure ZapFast is linked and check --state-dir / --account"
            }
            KeyringError::MultipleEntries => {
                "multiple archive keys found in the OS keyring for this account; expected exactly one"
            }
            KeyringError::Locked => "the OS keyring is locked; unlock it and try again",
            KeyringError::ReadFailed => "could not read the archive key from the OS keyring",
            KeyringError::InvalidKeyLength => {
                "the archive key in the OS keyring is invalid (expected 32 bytes)"
            }
        };
        f.write_str(msg)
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

/// Read the 32-byte archive key from Secret Service over D-Bus using a DH-encrypted
/// session. Never unlocks or triggers prompts; never leaks library error details.
pub fn get_key_hex(account_state_dir: &Path) -> Result<Zeroizing<String>, KeyringError> {
    let username = derive_keyring_username(account_state_dir)?;

    let ss = SecretService::connect(EncryptionType::Dh).map_err(|_| KeyringError::CannotConnect)?;

    let attrs = HashMap::from([("service", SECRET_SERVICE), ("username", username.as_str())]);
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
    let raw = Zeroizing::new(item.get_secret().map_err(|_| KeyringError::ReadFailed)?);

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
