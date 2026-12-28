#![cfg(feature = "test-hooks")]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::Connection;
use serde_json::{Value, json};

const TEST_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static E2E_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = E2E_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("zfr-e2e-{label}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create e2e temp dir");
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

fn send_recv(
    stdin: &mut impl Write,
    reader: &mut BufReader<impl std::io::Read>,
    msg: &Value,
) -> Value {
    writeln!(stdin, "{msg}").expect("write request");
    stdin.flush().expect("flush request");
    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("read response");
    assert!(n > 0, "unexpected EOF from zapfast-mcp");
    serde_json::from_str(&line).expect("valid JSON-RPC response")
}

#[test]
fn test_zapfast_mcp_binary_e2e_stdio() {
    let dir = TempDir::new("stdio");
    let db_dir = dir.path().join("state");
    let cache_dir = dir.path().join("cache");
    fs::create_dir_all(&db_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();

    let downloaded = cache_dir.join("doc.pdf");
    fs::write(&downloaded, b"%PDF-1.4").unwrap();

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
            "INSERT INTO chats VALUES ('c1', 'Demo Group +34 612 345 678', 'group', 1736935200)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO contacts VALUES ('u1', 'Alice', NULL, NULL)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO messages VALUES ('c1', 'u1', 'Alice', 0, 1736931600, ?1)",
            [r#"{"kind":"text","text":"Hello from 12345@s.whatsapp.net!"}"#],
        )
        .unwrap();
        let downloaded_json = serde_json::to_string(&downloaded.display().to_string()).unwrap();
        conn.execute(
            "INSERT INTO messages VALUES ('c1', 'me', NULL, 1, 1736935200, ?1)",
            [format!(
                r#"{{"kind":"document","file_name":"notes.pdf","media_key":"SECRET","media":{{"path":{downloaded_json}}}}}"#
            )],
        )
        .unwrap();
    }

    let before_bytes = fs::read(&db_path).unwrap();

    let bin = env!("CARGO_BIN_EXE_zapfast-mcp");
    let mut child = Command::new(bin)
        .args(["--cache-dir"])
        .arg(&cache_dir)
        .args(["--timezone", "UTC"])
        .env("ZFR_TEST_DIR", &db_dir)
        .env("ZFR_TEST_KEY_HEX", TEST_KEY_HEX)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn zapfast-mcp");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    // 1. initialize
    let init = send_recv(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25" }
        }),
    );
    assert_eq!(init["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(init["result"]["serverInfo"]["name"], "zapfast-mcp");

    // 2. initialized notification (must produce no response)
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    )
    .unwrap();
    stdin.flush().unwrap();

    // 3. ping
    let ping = send_recv(
        &mut stdin,
        &mut reader,
        &json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
    );
    assert_eq!(ping["id"], 2);
    assert_eq!(ping["result"], json!({}));

    // 4. tools/list
    let list = send_recv(
        &mut stdin,
        &mut reader,
        &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
    );
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 5);

    // 5. list_chats
    let chats = send_recv(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "list_chats", "arguments": {} }
        }),
    );
    assert_eq!(
        chats["result"]["structuredContent"]["chats"][0]["name"],
        "Demo Group [redacted number]"
    );

    // 6. read_chat
    let read = send_recv(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "read_chat", "arguments": { "chat": "Demo" } }
        }),
    );
    assert_eq!(
        read["result"]["structuredContent"]["messages"][0]["text"],
        "Hello from [redacted]!"
    );

    // 7. list_attachments
    let att = send_recv(
        &mut stdin,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": { "name": "list_attachments", "arguments": {} }
        }),
    );
    let att_str = att.to_string();
    assert!(!att_str.contains("SECRET"));
    assert!(!att_str.contains(&downloaded.to_string_lossy().into_owned()));
    assert_eq!(
        att["result"]["structuredContent"]["attachments"][0]["downloaded"],
        true
    );

    // 8. Request terminated with CRLF ("\r\n") must be answered cleanly.
    write!(
        stdin,
        "{}\r\n",
        json!({"jsonrpc": "2.0", "id": 7, "method": "ping"})
    )
    .expect("write CRLF request");
    stdin.flush().expect("flush CRLF request");
    let mut crlf_line = String::new();
    let n = reader
        .read_line(&mut crlf_line)
        .expect("read CRLF response");
    assert!(n > 0, "unexpected EOF on CRLF request");
    let crlf_resp: Value = serde_json::from_str(&crlf_line).expect("valid JSON-RPC response");
    assert_eq!(crlf_resp["id"], 7);
    assert_eq!(crlf_resp["result"], json!({}));

    // Close stdin -> clean exit on EOF.
    drop(stdin);
    let output = child.wait_with_output().expect("wait for zapfast-mcp");
    assert!(
        output.status.success(),
        "expected exit 0, got {:?}",
        output.status
    );
    assert!(
        output.stderr.is_empty(),
        "expected empty stderr, got: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Source archive file unchanged.
    assert_eq!(fs::read(&db_path).unwrap(), before_bytes);
}

#[test]
fn test_mcp_tool_schema_contract() {
    use std::collections::{BTreeMap, BTreeSet};

    let dir = TempDir::new("schema-contract");
    let bin = env!("CARGO_BIN_EXE_zapfast-mcp");
    let mut child = Command::new(bin)
        .args(["--cache-dir"])
        .arg(dir.path())
        .args(["--timezone", "UTC"])
        .env("ZFR_TEST_DIR", dir.path())
        .env("ZFR_TEST_KEY_HEX", TEST_KEY_HEX)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn zapfast-mcp");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    let list = send_recv(
        &mut stdin,
        &mut reader,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    );
    drop(stdin);
    let output = child.wait_with_output().expect("wait for zapfast-mcp");
    assert!(output.status.success(), "got {:?}", output.status);

    let tools = list["result"]["tools"]
        .as_array()
        .expect("tools must be an array");

    let mut actual: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
    for tool in tools {
        let name = tool["name"].as_str().expect("tool name").to_string();
        let schema = &tool["inputSchema"];
        let required: BTreeSet<String> = schema
            .get("required")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|v| v.as_str().expect("required item").to_string())
                    .collect()
            })
            .unwrap_or_default();
        let props: BTreeSet<String> = schema["properties"]
            .as_object()
            .expect("properties object")
            .keys()
            .cloned()
            .collect();
        actual.insert(name, (required, props));
    }

    let set =
        |items: &[&str]| -> BTreeSet<String> { items.iter().map(|s| (*s).to_string()).collect() };

    let expected: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::from([
        (
            "list_chats".to_string(),
            (set(&[]), set(&["groups_only", "limit"])),
        ),
        (
            "read_chat".to_string(),
            (set(&["chat"]), set(&["chat", "today", "since", "last"])),
        ),
        (
            "search_messages".to_string(),
            (
                set(&["query"]),
                set(&["query", "chat", "today", "since", "last"]),
            ),
        ),
        (
            "list_attachments".to_string(),
            (set(&[]), set(&["chat", "name", "today", "since", "last"])),
        ),
        (
            "download_attachments".to_string(),
            (
                set(&["chat"]),
                set(&["chat", "name", "today", "since", "last"]),
            ),
        ),
    ]);

    assert_eq!(actual, expected);
}
