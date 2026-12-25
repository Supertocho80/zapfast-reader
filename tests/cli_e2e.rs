#![cfg(feature = "test-hooks")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::Connection;

const TEST_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static CLI_E2E_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = CLI_E2E_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("zfr-cli-e2e-{label}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create cli e2e temp dir");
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

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_zapfast-reader")
}

#[test]
fn test_cli_version_and_unknown_option() {
    let ver = Command::new(bin())
        .arg("--version")
        .output()
        .expect("run --version");
    assert_eq!(ver.status.code(), Some(0));
    assert!(ver.stderr.is_empty(), "expected empty stderr");
    let stdout = String::from_utf8(ver.stdout).expect("utf8 stdout");
    assert_eq!(
        stdout,
        format!("zapfast-reader {}\n", env!("CARGO_PKG_VERSION"))
    );

    let unknown = Command::new(bin())
        .arg("--definitely-unknown")
        .output()
        .expect("run unknown option");
    assert_eq!(unknown.status.code(), Some(2));
    assert!(unknown.stdout.is_empty(), "expected empty stdout");
    assert!(!unknown.stderr.is_empty(), "expected error on stderr");
}

#[test]
fn test_cli_missing_archive_exits_1() {
    let dir = TempDir::new("missing");
    let empty_state = dir.path().join("empty");
    let cache_dir = dir.path().join("cache");
    fs::create_dir_all(&empty_state).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();

    let out = Command::new(bin())
        .args(["--chats", "--timezone", "UTC", "--cache-dir"])
        .arg(&cache_dir)
        .env("ZFR_TEST_DIR", &empty_state)
        .env("ZFR_TEST_KEY_HEX", TEST_KEY_HEX)
        .output()
        .expect("run --chats on missing archive");

    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "expected empty stdout");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("archive.db not found"),
        "expected missing archive message, got: {stderr}"
    );
}

#[test]
fn test_cli_chats_chat_ambiguous_and_no_match() {
    let dir = TempDir::new("archive");
    let db_dir = dir.path().join("state");
    let cache_dir = dir.path().join("cache");
    fs::create_dir_all(&db_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();

    let db_path = db_dir.join("archive.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(&format!(
            "PRAGMA key = \"x'{TEST_KEY_HEX}'\";
             PRAGMA journal_mode = WAL;
             CREATE TABLE chats (id TEXT PRIMARY KEY, name TEXT, kind TEXT, last_activity INTEGER);
             CREATE TABLE contacts (id TEXT PRIMARY KEY, full_name TEXT, push_name TEXT, first_name TEXT);
             CREATE TABLE messages (chat TEXT, sender TEXT, sender_name TEXT, from_me INTEGER, timestamp INTEGER, content TEXT);"
        ))
        .unwrap();
        conn.execute(
            "INSERT INTO chats VALUES ('c1', 'Café Team 🎉 +34 612 345 678', 'group', 1736935200)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO chats VALUES ('c2', 'Project Alpha', 'direct', 1736931600)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO chats VALUES ('c3', 'Project Beta', 'direct', 1736931700)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO contacts VALUES ('u1', 'María', NULL, NULL)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO messages VALUES ('c1', 'u1', NULL, 0, 1736935200, ?1)",
            [r#"{"kind":"text","text":"Hola Ñandú 🚀 llama al +34 699 888 777"}"#],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO messages VALUES ('c2', 'u1', NULL, 0, 1736931600, ?1)",
            [r#"{"kind":"text","text":"Alpha message"}"#],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO messages VALUES ('c3', 'u1', NULL, 0, 1736931700, ?1)",
            [r#"{"kind":"text","text":"Beta message"}"#],
        )
        .unwrap();
    }

    let run = |extra_args: &[&str]| {
        Command::new(bin())
            .args(extra_args)
            .args(["--timezone", "UTC", "--cache-dir"])
            .arg(&cache_dir)
            .env("ZFR_TEST_DIR", &db_dir)
            .env("ZFR_TEST_KEY_HEX", TEST_KEY_HEX)
            .output()
            .expect("run zapfast-reader")
    };

    // --chats: exit 0, UTF-8 accents + emoji, redacted phone number.
    let chats = run(&["--chats"]);
    assert_eq!(chats.status.code(), Some(0));
    assert!(
        chats.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&chats.stderr)
    );
    let chats_out = String::from_utf8(chats.stdout).expect("utf8 stdout");
    assert!(
        chats_out.contains("Café Team 🎉 [redacted number]"),
        "got: {chats_out}"
    );
    assert!(!chats_out.contains("612 345 678"), "phone leaked");

    // --chat: exit 0, UTF-8 accents + emoji + redacted phone number.
    let chat = run(&["--chat", "cafe"]);
    assert_eq!(chat.status.code(), Some(0));
    assert!(
        chat.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&chat.stderr)
    );
    let chat_out = String::from_utf8(chat.stdout).expect("utf8 stdout");
    assert!(
        chat_out.contains("María: Hola Ñandú 🚀 llama al [redacted number]"),
        "got: {chat_out}"
    );
    assert!(!chat_out.contains("699 888 777"), "phone leaked");

    // Ambiguous chat: exit 2.
    let amb = run(&["--chat", "Project"]);
    assert_eq!(amb.status.code(), Some(2));
    let amb_err = String::from_utf8_lossy(&amb.stderr);
    assert!(amb_err.contains("Project Alpha"), "got: {amb_err}");
    assert!(amb_err.contains("Project Beta"), "got: {amb_err}");

    // No match: exit 1.
    let miss = run(&["--chat", "NoSuchChatAnywhere"]);
    assert_eq!(miss.status.code(), Some(1));
    assert!(!miss.stderr.is_empty(), "expected error on stderr");
}
