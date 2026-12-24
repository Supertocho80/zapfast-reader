use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use zapfast_reader::keyring::{KeyringError, SECRET_SERVICE, derive_keyring_username, get_key_hex};

static KEYRING_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

const TEST_SECRET_32: [u8; 32] = [
    0xff, 0xfe, 0x00, 0x01, 0x80, 0x7f, 0xab, 0xcd, 0xef, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70,
    0x81, 0x92, 0xa3, 0xb4, 0xc5, 0xd6, 0xe7, 0xf8, 0x09, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e, 0x6f, 0x99,
];
const EXPECTED_HEX: &str = "fffe0001807fabcdef102030405060708192a3b4c5d6e7f8091a2b3c4d5e6f99";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = KEYRING_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("zfr-keyring-{label}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create keyring temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(windows)]
struct KeyringGuard {
    entry: keyring_core::Entry,
}

#[cfg(windows)]
impl KeyringGuard {
    fn store(username: &str, secret: &[u8]) -> Self {
        let store =
            windows_native_keyring_store::Store::new().expect("create windows keyring store");
        keyring_core::set_default_store(store);
        let entry =
            keyring_core::Entry::new(SECRET_SERVICE, username).expect("create keyring entry");
        entry.set_secret(secret).expect("store secret in keyring");
        Self { entry }
    }

    fn replace(&mut self, secret: &[u8]) {
        self.entry
            .set_secret(secret)
            .expect("replace secret in keyring");
    }
}

#[cfg(windows)]
impl Drop for KeyringGuard {
    fn drop(&mut self) {
        let _ = self.entry.delete_credential();
    }
}

#[cfg(not(windows))]
struct KeyringGuard {
    username: String,
}

#[cfg(not(windows))]
impl KeyringGuard {
    fn store(username: &str, secret: &[u8]) -> Self {
        let guard = Self {
            username: username.to_string(),
        };
        guard.write_item(secret);
        guard
    }

    fn replace(&mut self, secret: &[u8]) {
        self.write_item(secret);
    }

    fn write_item(&self, secret: &[u8]) {
        use std::collections::HashMap;

        use secret_service::EncryptionType;
        use secret_service::blocking::SecretService;

        let ss = SecretService::connect(EncryptionType::Dh).expect("connect to Secret Service");
        let collection = ss
            .get_default_collection()
            .expect("get default Secret Service collection");
        let attrs = HashMap::from([
            ("service", SECRET_SERVICE),
            ("username", self.username.as_str()),
        ]);
        collection
            .create_item(
                "zapfast-reader test",
                attrs,
                secret,
                true,
                "application/octet-stream",
            )
            .expect("create Secret Service item");
    }
}

#[cfg(not(windows))]
impl Drop for KeyringGuard {
    fn drop(&mut self) {
        use std::collections::HashMap;

        use secret_service::EncryptionType;
        use secret_service::blocking::SecretService;

        if let Ok(ss) = SecretService::connect(EncryptionType::Dh) {
            let attrs = HashMap::from([
                ("service", SECRET_SERVICE),
                ("username", self.username.as_str()),
            ]);
            if let Ok(res) = ss.search_items(attrs) {
                for item in res.unlocked {
                    let _ = item.delete();
                }
            }
        }
    }
}

#[test]
#[ignore = "writes to the OS keyring; run in CI"]
fn test_os_keyring_roundtrip() {
    let dir = TempDir::new("acct");
    let other_dir = TempDir::new("other");

    let username = derive_keyring_username(dir.path()).expect("derive username");
    let mut guard = KeyringGuard::store(&username, &TEST_SECRET_32);

    // 1. Stored 32-byte key (including non-UTF-8 bytes) round-trips as lowercase hex.
    let hex = get_key_hex(dir.path()).expect("read stored key");
    assert_eq!(hex.as_str(), EXPECTED_HEX);

    // 2. Different directory yields NoEntry.
    assert_eq!(get_key_hex(other_dir.path()), Err(KeyringError::NoEntry));

    // 3. Stored 31-byte secret yields InvalidKeyLength.
    guard.replace(&TEST_SECRET_32[..31]);
    assert_eq!(get_key_hex(dir.path()), Err(KeyringError::InvalidKeyLength));

    // Guard drop deletes the test credential.
    drop(guard);
    assert_eq!(get_key_hex(dir.path()), Err(KeyringError::NoEntry));
}
