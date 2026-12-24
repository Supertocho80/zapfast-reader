use std::collections::HashMap;

use secret_service::EncryptionType;
use secret_service::blocking::SecretService;
use zeroize::Zeroizing;

pub const SECRET_SERVICE: &str = "rocks.zapfast.ZapFast";
pub const SECRET_USER: &str =
    "archive-edb29250350c672c7aeca8c1faa7fccc4ce312ff7f1fa796c62c2de4c9ea0502";

#[derive(Debug)]
pub struct KeyringError(pub &'static str);

fn encode_hex_lower(bytes: &[u8]) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Read the 32-byte archive key from GNOME Keyring / Secret Service over D-Bus
/// using a DH-encrypted session. Never unlocks or triggers prompts; never leaks
/// library error details.
pub fn get_key_hex() -> Result<Zeroizing<String>, KeyringError> {
    #[cfg(feature = "test-hooks")]
    if let Ok(env_key) = std::env::var("ZFR_TEST_KEY_HEX") {
        let mut z = Zeroizing::new(env_key);
        let trimmed = z.trim().to_ascii_lowercase();
        let valid = trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit());
        if !valid {
            return Err(KeyringError("GNOME Keyring: la clave no tiene 32 bytes"));
        }
        *z = trimmed;
        return Ok(z);
    }

    let ss = SecretService::connect(EncryptionType::Dh)
        .map_err(|_| KeyringError("no se pudo acceder a GNOME Keyring"))?;

    let attrs = HashMap::from([("service", SECRET_SERVICE), ("username", SECRET_USER)]);
    let result = ss
        .search_items(attrs)
        .map_err(|_| KeyringError("no se pudo acceder a GNOME Keyring"))?;

    let total = result.unlocked.len() + result.locked.len();
    if total != 1 {
        return Err(KeyringError(
            "GNOME Keyring: se esperaba exactamente una entrada",
        ));
    }

    if !result.locked.is_empty() {
        return Err(KeyringError(
            "el keyring está bloqueado; desbloquéalo y vuelve a intentarlo",
        ));
    }

    let item = &result.unlocked[0];
    let raw = Zeroizing::new(
        item.get_secret()
            .map_err(|_| KeyringError("no se pudo acceder a GNOME Keyring"))?,
    );

    if raw.len() != 32 {
        return Err(KeyringError("GNOME Keyring: la clave no tiene 32 bytes"));
    }

    Ok(encode_hex_lower(&raw))
}
