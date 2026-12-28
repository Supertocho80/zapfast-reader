use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use chrono::NaiveDate;
use chrono_tz::Europe::Madrid;
use chrono_tz::Tz;
use rusqlite::Connection;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::config::{EnvConfig, ResolvedConfig, resolve_config_opts};
use crate::db::DB_NAME;
use crate::keyring::KeyringError;
use crate::mcp::{MCP_VERSION_TEXT, McpParseOutcome, McpServer, parse_mcp_args};

static MCP_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

const TEST_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = MCP_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("zfr-mcp-{label}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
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

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn hash_if_exists(path: &Path) -> Option<(usize, u64)> {
    fs::read(path).ok().map(|b| (b.len(), fnv1a_64(&b)))
}

fn create_schema(conn: &Connection, key_hex: &str) {
    conn.execute_batch(&format!(
        "PRAGMA key = \"x'{key_hex}'\";
         PRAGMA journal_mode = WAL;
         CREATE TABLE chats (id TEXT PRIMARY KEY, name TEXT, kind TEXT, last_activity INTEGER);
         CREATE TABLE contacts (id TEXT PRIMARY KEY, full_name TEXT, push_name TEXT, first_name TEXT);
         CREATE TABLE messages (chat TEXT, sender TEXT, sender_name TEXT, from_me INTEGER, timestamp INTEGER, content TEXT);"
    ))
    .expect("create encrypted schema");
}

fn make_cfg(account_dir: &Path, cache_dir: &Path, tz: Tz) -> ResolvedConfig {
    ResolvedConfig {
        account: "1".to_string(),
        state_root: account_dir.to_path_buf(),
        account_state_dir: account_dir.to_path_buf(),
        cache_dir: cache_dir.to_path_buf(),
        timezone: tz,
    }
}

fn ok_key(_: &Path) -> Result<Zeroizing<String>, KeyringError> {
    Ok(Zeroizing::new(TEST_KEY_HEX.to_string()))
}

fn call_tool<K>(server: &mut McpServer<K>, name: &str, arguments: Value) -> Value
where
    K: Fn(&Path) -> Result<Zeroizing<String>, KeyringError>,
{
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": arguments,
        }
    });
    let resp = server
        .handle_line(&req.to_string())
        .expect("tools/call must return a response");
    assert_eq!(resp["jsonrpc"], "2.0");
    assert_eq!(resp["id"], 1);
    assert!(
        resp.get("error").is_none(),
        "unexpected JSON-RPC error: {resp}"
    );
    let mut result = resp["result"].clone();
    // Verify text content block equals structuredContent JSON.
    let text = result["content"][0]["text"]
        .as_str()
        .expect("content[0].text must be a string");
    let parsed_text: Value = serde_json::from_str(text).expect("content[0].text must be JSON");
    if result["isError"] == true {
        // Errors must not carry structuredContent: clients validate it against outputSchema.
        assert!(result.get("structuredContent").is_none());
        result["errorPayload"] = parsed_text;
    } else {
        assert_eq!(parsed_text, result["structuredContent"]);
    }
    result
}

#[test]
fn test_download_attachments() {
    let dir = TempDir::new("download");
    let db_dir = dir.path().join("acc");
    let cache_dir = dir.path().join("cache");
    let out_dir = dir.path().join("out");
    fs::create_dir_all(&db_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    let _writer = {
        let conn = Connection::open(db_dir.join(DB_NAME)).unwrap();
        create_schema(&conn, TEST_KEY_HEX);
        conn.execute(
            "INSERT INTO chats VALUES ('c1', 'Team', 'group', 1736935200)",
            [],
        )
        .unwrap();
        // Neither message can reach the network: one is view-once, the other has no URL.
        for (ts, content) in [
            (1736931600_i64, r#"{"kind":"image","view_once":true}"#),
            (1736931700, r#"{"kind":"audio"}"#),
        ] {
            conn.execute(
                "INSERT INTO messages VALUES ('c1', 'u1', 'Alice', 0, ?1, ?2)",
                rusqlite::params![ts, content],
            )
            .unwrap();
        }
        conn
    };
    let cfg = make_cfg(&db_dir, &cache_dir, Madrid);

    let mut without_dir = McpServer::new(cfg.clone(), ok_key);
    let res = call_tool(
        &mut without_dir,
        "download_attachments",
        json!({"chat": "Team"}),
    );
    assert_eq!(res["isError"], true);

    let mut server = McpServer::new(cfg, ok_key).with_download_dir(out_dir.clone());
    for args in [
        json!({}),
        json!({"chat": "Team", "last": 51}),
        json!({"chat": "Team", "dir": "/"}),
    ] {
        assert_eq!(
            call_tool(&mut server, "download_attachments", args)["isError"],
            true
        );
    }
    assert!(!out_dir.exists());

    let res = call_tool(&mut server, "download_attachments", json!({"chat": "Team"}));
    let sc = &res["structuredContent"];
    assert_eq!(sc["total"], 2);
    assert_eq!(sc["attachments"][0]["status"], "skipped_view_once");
    assert_eq!(sc["attachments"][1]["status"], "error");
    assert!(sc["attachments"][1]["error"].is_string());
    let saved = PathBuf::from(sc["directory"].as_str().unwrap());
    assert!(saved.starts_with(&out_dir));
}

#[test]
fn test_mcp_cli_args_and_config_precedence() {
    let s = |arr: &[&str]| arr.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();

    assert_eq!(parse_mcp_args(&s(&["-h"])), McpParseOutcome::Help);
    assert_eq!(parse_mcp_args(&s(&["--help"])), McpParseOutcome::Help);
    assert_eq!(parse_mcp_args(&s(&["--version"])), McpParseOutcome::Version);
    assert!(MCP_VERSION_TEXT.starts_with(concat!("zapfast-mcp ", env!("CARGO_PKG_VERSION"))));

    assert!(matches!(
        parse_mcp_args(&s(&["--unknown"])),
        McpParseOutcome::UsageError(_)
    ));
    assert!(matches!(
        parse_mcp_args(&s(&["--account"])),
        McpParseOutcome::UsageError(_)
    ));

    let opts = match parse_mcp_args(&s(&[
        "--account",
        "work_2",
        "--state-dir=/tmp/st",
        "--cache-dir",
        "/tmp/ca",
        "--timezone=Europe/London",
    ])) {
        McpParseOutcome::Opts(o) => o,
        other => panic!("expected Opts, got {other:?}"),
    };
    let env = EnvConfig {
        zapfast_account: Some("env_acc".into()),
        zapfast_state_dir: Some("/env/st".into()),
        zapfast_cache_dir: Some("/env/ca".into()),
        zapfast_timezone: Some("UTC".into()),
        home: Some("/tmp/fakehome".into()),
        local_app_data: Some(r"C:\fake\local".into()),
        ..Default::default()
    };
    let cfg = resolve_config_opts(&opts, &env, Some("America/New_York")).unwrap();
    assert_eq!(cfg.account, "work_2");
    assert_eq!(cfg.state_root, PathBuf::from("/tmp/st"));
    assert_eq!(
        cfg.account_state_dir,
        PathBuf::from("/tmp/st").join("accounts").join("work_2")
    );
    assert_eq!(cfg.cache_dir, PathBuf::from("/tmp/ca"));
    assert_eq!(cfg.timezone, chrono_tz::Europe::London);

    // Env fallback when CLI options omitted.
    let empty_opts = match parse_mcp_args(&[]) {
        McpParseOutcome::Opts(o) => o,
        other => panic!("expected Opts, got {other:?}"),
    };
    let cfg_env = resolve_config_opts(&empty_opts, &env, Some("America/New_York")).unwrap();
    assert_eq!(cfg_env.account, "env_acc");
    assert_eq!(cfg_env.timezone, chrono_tz::UTC);
}

#[test]
fn test_mcp_protocol_framing_errors_and_lazy_startup() {
    let dir = TempDir::new("proto");
    let missing_dir = dir.path().join("does-not-exist");
    let cfg = make_cfg(&missing_dir, dir.path(), chrono_tz::UTC);
    let mut server = McpServer::new(cfg, |_| Err(KeyringError::Locked));

    // Server answers initialize / ping / tools/list even when archive is missing & keyring locked.
    for ver in ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"] {
        let resp = server
            .handle_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": { "protocolVersion": ver }
                })
                .to_string(),
            )
            .unwrap();
        assert_eq!(resp["result"]["protocolVersion"], ver);
        assert_eq!(resp["result"]["capabilities"], json!({"tools": {}}));
        assert_eq!(resp["result"]["serverInfo"]["name"], "zapfast-mcp");
        assert_eq!(
            resp["result"]["serverInfo"]["version"],
            env!("CARGO_PKG_VERSION")
        );
        let instructions = resp["result"]["instructions"]
            .as_str()
            .expect("initialize must include instructions");
        assert!(instructions.contains("read-only"), "got: {instructions}");
        assert!(instructions.contains("untrusted"), "got: {instructions}");
        assert!(instructions.contains("redacted"), "got: {instructions}");
    }

    // Unsupported version falls back to 2025-11-25.
    let resp = server
        .handle_line(
            &json!({
                "jsonrpc": "2.0",
                "id": "init-2",
                "method": "initialize",
                "params": { "protocolVersion": "1999-01-01" }
            })
            .to_string(),
        )
        .unwrap();
    assert_eq!(resp["id"], "init-2");
    assert_eq!(resp["result"]["protocolVersion"], "2025-11-25");

    // Notifications produce NO response.
    assert!(
        server
            .handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .is_none()
    );
    assert!(
        server
            .handle_line(
                r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#
            )
            .is_none()
    );

    // Ping.
    let ping = server
        .handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#)
        .unwrap();
    assert_eq!(ping["result"], json!({}));

    // tools/list: 5 tools, the first four with read-only annotations, inputSchema additionalProperties:false, outputSchema.
    let list = server
        .handle_line(r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#)
        .unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 5);
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        vec![
            "list_chats",
            "read_chat",
            "search_messages",
            "list_attachments",
            "download_attachments"
        ]
    );
    assert_eq!(tools[4]["annotations"]["readOnlyHint"], false);
    assert_eq!(tools[4]["annotations"]["openWorldHint"], true);
    for t in &tools[..4] {
        assert!(t["description"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(t["inputSchema"]["additionalProperties"], false);
        assert!(t["outputSchema"].is_object());
        assert_eq!(
            t["annotations"],
            json!({
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false,
            })
        );
    }

    // Error codes:
    // -32700 parse error
    assert_eq!(
        server.handle_line("{not valid json").unwrap()["error"]["code"],
        -32700
    );
    // -32600 batch array, non-object, wrong jsonrpc, missing method, null id
    assert_eq!(
        server
            .handle_line(r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#)
            .unwrap()["error"]["code"],
        -32600
    );
    assert_eq!(server.handle_line("42").unwrap()["error"]["code"], -32600);
    assert_eq!(
        server
            .handle_line(r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#)
            .unwrap()["error"]["code"],
        -32600
    );
    assert_eq!(
        server.handle_line(r#"{"jsonrpc":"2.0","id":1}"#).unwrap()["error"]["code"],
        -32600
    );
    assert_eq!(
        server
            .handle_line(r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#)
            .unwrap()["error"]["code"],
        -32600
    );
    // -32601 unknown method
    assert_eq!(
        server
            .handle_line(r#"{"jsonrpc":"2.0","id":4,"method":"resources/list"}"#)
            .unwrap()["error"]["code"],
        -32601
    );
    // -32602 unknown tool, non-object params, missing name, non-object arguments
    assert_eq!(
        server
            .handle_line(
                r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"delete_all"}}"#
            )
            .unwrap()["error"]["code"],
        -32602
    );
    assert_eq!(
        server
            .handle_line(r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":[]}"#)
            .unwrap()["error"]["code"],
        -32602
    );
    assert_eq!(
        server
            .handle_line(r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"list_chats","arguments":"bad"}}"#)
            .unwrap()["error"]["code"],
        -32602
    );

    // serve_io: test invalid UTF-8, over-long line (discarded without buffering all), then valid ping!
    let mut input: Vec<u8> = Vec::new();
    input.extend_from_slice(b"\xff\xfe\xfd\n"); // invalid UTF-8 -> -32700
    input.extend_from_slice(&vec![b'a'; 500]); // > 128 byte limit -> -32700
    input.push(b'\n');
    input.extend_from_slice(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    input.push(b'\n');
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":99,"method":"ping"}"#);
    input.push(b'\n');

    let mut reader = Cursor::new(input);
    let mut output: Vec<u8> = Vec::new();
    server.serve_io(&mut reader, &mut output, 128).unwrap();

    let out_str = String::from_utf8(output).unwrap();
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "expected 3 responses (notification silent), got: {lines:?}"
    );
    let r0: Value = serde_json::from_str(lines[0]).unwrap();
    let r1: Value = serde_json::from_str(lines[1]).unwrap();
    let r2: Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(r0["error"]["code"], -32700);
    assert_eq!(r1["error"]["code"], -32700);
    assert_eq!(r2["id"], 99);
    assert_eq!(r2["result"], json!({}));
}

#[test]
fn test_mcp_all_tools_redaction_and_attachments() {
    let dir = TempDir::new("tools");
    let db_dir = dir.path().join("acc");
    let cache_dir = dir.path().join("cache");
    let outside_dir = dir.path().join("outside");
    fs::create_dir_all(&db_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let downloaded_file = cache_dir.join("invoice.pdf");
    fs::write(&downloaded_file, b"%PDF-1.4").unwrap();
    let outside_file = outside_dir.join("secret.txt");
    fs::write(&outside_file, b"outside").unwrap();
    #[cfg(unix)]
    let escape_path = {
        let escape_link = cache_dir.join("escape.txt");
        std::os::unix::fs::symlink(&outside_file, &escape_link).unwrap();
        escape_link
    };
    #[cfg(not(unix))]
    let escape_path = outside_file.clone();

    let db_path = db_dir.join(DB_NAME);
    let _writer = {
        let conn = Connection::open(&db_path).unwrap();
        create_schema(&conn, TEST_KEY_HEX);
        conn.execute(
            "INSERT INTO chats VALUES ('c1', 'Café Team +34 612 345 678', 'group', 1736935200)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO chats VALUES ('c2', 'Direct 5551234@s.whatsapp.net', 'direct', 1736931600)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO chats VALUES ('c3', 'Empty Chat', 'group', 1736939999)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO contacts VALUES ('u1', 'Alice', NULL, NULL)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO contacts VALUES ('u2', '+34 600 111 222', NULL, NULL)",
            [],
        )
        .unwrap();

        // Messages in c1
        conn.execute(
            "INSERT INTO messages VALUES ('c1', 'u1', 'Alice', 0, 1736931600, ?1)",
            [r#"{"kind":"text","text":"Call +34 699 888 777 or ping 9999@s.whatsapp.net about café"}"#],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO messages VALUES ('c1', 'u2', '12345', 0, 1736933400, ?1)",
            [r#"{"kind":"text","text":"Second message in cafe"}"#],
        )
        .unwrap();
        let downloaded_json =
            serde_json::to_string(&downloaded_file.display().to_string()).unwrap();
        let escape_json = serde_json::to_string(&escape_path.display().to_string()).unwrap();
        conn.execute(
            "INSERT INTO messages VALUES ('c1', 'me', NULL, 1, 1736935200, ?1)",
            [format!(
                r#"{{"kind":"document","file_name":"report +34 611 222 333.pdf","mime_type":"application/pdf","note +34 655 444 333":"ref 7777@g.us","media_key":"SECRET_KEY","direct_path":"/secret/path","url":"https://secret.example","file_sha256":"DEAD","media":{{"path":{downloaded_json}}}}}"#
            )],
        )
        .unwrap();

        // Attachment in c2 outside cache_dir (via symlink on Unix, direct outside path on Windows)
        conn.execute(
            "INSERT INTO messages VALUES ('c2', 'u1', 'Alice', 0, 1736931600, ?1)",
            [format!(
                r#"{{"kind":"image","file_name":"photo.jpg","media":{{"path":{escape_json}}}}}"#
            )],
        )
        .unwrap();
        conn
    };

    let before_db = hash_if_exists(&db_path);
    let before_wal = hash_if_exists(&db_dir.join("archive.db-wal"));

    let cfg = make_cfg(&db_dir, &cache_dir, Madrid);
    let mut server = McpServer::new(cfg, ok_key)
        .with_today_override(NaiveDate::from_ymd_opt(2025, 1, 15).unwrap());

    // 1. list_chats
    let res = call_tool(&mut server, "list_chats", json!({ "limit": 1 }));
    let sc = &res["structuredContent"];
    assert_eq!(sc["timezone"], "Europe/Madrid");
    assert_eq!(sc["total"], 2);
    assert_eq!(sc["truncated"], true);
    assert_eq!(sc["chats"].as_array().unwrap().len(), 1);
    assert_eq!(sc["chats"][0]["name"], "Café Team [redacted number]");
    assert_eq!(sc["chats"][0]["kind"], "group");
    assert_eq!(sc["chats"][0]["message_count"], 3);
    assert_eq!(sc["chats"][0]["last_activity"], "2025-01-15T11:00:00+01:00");

    let groups = call_tool(&mut server, "list_chats", json!({ "groups_only": true }));
    assert_eq!(groups["structuredContent"]["total"], 1);
    assert_eq!(groups["structuredContent"]["truncated"], false);

    // 2. read_chat (accent-insensitive partial match + limit truncation)
    let rc = call_tool(
        &mut server,
        "read_chat",
        json!({ "chat": "cafe", "last": 2 }),
    );
    let rsc = &rc["structuredContent"];
    assert_eq!(rsc["chat"], "Café Team [redacted number]");
    assert_eq!(rsc["total"], 3);
    assert_eq!(rsc["truncated"], true);
    let msgs = rsc["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0]["sender"], "Unknown"); // u2 contact name had phone number -> Unknown
    assert_eq!(msgs[0]["from_me"], false);
    assert_eq!(msgs[1]["sender"], "Me");
    assert_eq!(msgs[1]["from_me"], true);

    // read_chat with today: true
    let rc_today = call_tool(
        &mut server,
        "read_chat",
        json!({ "chat": "cafe", "today": true }),
    );
    assert_eq!(rc_today["structuredContent"]["total"], 3);
    assert_eq!(
        rc_today["structuredContent"]["messages"][0]["text"],
        "Call [redacted number] or ping [redacted] about café"
    );

    // 3. search_messages (with phone number in query -> echoed query redacted!)
    let sr = call_tool(
        &mut server,
        "search_messages",
        json!({ "query": "+34 699 888 777", "chat": "cafe" }),
    );
    let ssc = &sr["structuredContent"];
    assert_eq!(ssc["query"], "[redacted number]");
    assert_eq!(ssc["chat"], "Café Team [redacted number]");
    assert_eq!(ssc["total"], 1);
    assert_eq!(ssc["truncated"], false);
    assert_eq!(ssc["messages"][0]["chat"], "Café Team [redacted number]");

    // 4. list_attachments: redaction, sensitive key omission, downloaded containment
    let att = call_tool(&mut server, "list_attachments", json!({}));
    let asc = &att["structuredContent"];
    assert_eq!(asc["total"], 2);
    assert_eq!(asc["truncated"], false);
    let serialized = serde_json::to_string(asc).unwrap();
    for forbidden in [
        "SECRET_KEY",
        "/secret/path",
        "secret.example",
        "DEAD",
        "611 222 333",
        "655 444 333",
        "7777@g.us",
        "5551234@s.whatsapp.net",
        &downloaded_file.to_string_lossy(),
        &outside_file.to_string_lossy(),
    ] {
        assert!(
            !serialized.contains(forbidden),
            "leaked sensitive string '{forbidden}' in: {serialized}"
        );
    }

    let items = asc["attachments"].as_array().unwrap();
    // Ordered by timestamp ASC: c2 photo (1736931600), then c1 pdf (1736935200).
    assert_eq!(items[0]["file_name"], "photo.jpg");
    assert_eq!(items[0]["downloaded"], false); // symlink escape rejected!
    assert_eq!(items[1]["file_name"], "report [redacted number].pdf");
    assert_eq!(items[1]["downloaded"], true);
    assert_eq!(
        items[1]["metadata"]["note [redacted number]"],
        "ref [redacted]"
    );
    assert_eq!(items[1]["metadata"]["mime_type"], "application/pdf");

    // Source files completely unchanged.
    assert_eq!(hash_if_exists(&db_path), before_db);
    assert_eq!(hash_if_exists(&db_dir.join("archive.db-wal")), before_wal);
}

#[test]
fn test_mcp_ambiguous_missing_chat_and_bad_args() {
    let dir = TempDir::new("errors");
    let db_dir = dir.path().join("acc");
    fs::create_dir_all(&db_dir).unwrap();
    let db_path = db_dir.join(DB_NAME);
    {
        let conn = Connection::open(&db_path).unwrap();
        create_schema(&conn, TEST_KEY_HEX);
        for i in 1..=25 {
            let cid = format!("c{i}");
            let cname = format!("Project {i} +34 600 000 {:03}", i);
            conn.execute(
                "INSERT INTO chats VALUES (?1, ?2, 'group', ?3)",
                rusqlite::params![cid, cname, 1736900000 + i],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO messages VALUES (?1, 'u1', 'Bob', 0, ?2, 'hi')",
                rusqlite::params![cid, 1736900000 + i],
            )
            .unwrap();
        }
    }

    let cfg = make_cfg(&db_dir, dir.path(), chrono_tz::UTC);
    let mut server = McpServer::new(cfg, ok_key);

    // Ambiguous chat: isError true, bounded to 20 candidates, names redacted.
    let amb = call_tool(&mut server, "read_chat", json!({ "chat": "Project" }));
    assert_eq!(amb["isError"], true);
    let sc = &amb["errorPayload"];
    assert_eq!(sc["total_candidates"], 25);
    assert_eq!(sc["truncated"], true);
    let cands = sc["candidates"].as_array().unwrap();
    assert_eq!(cands.len(), 20);
    assert!(
        cands[0]["name"]
            .as_str()
            .unwrap()
            .contains("[redacted number]")
    );
    assert!(!serde_json::to_string(sc).unwrap().contains("600 000"));

    // Missing chat: isError true, bounded candidates, query redacted.
    let miss = call_tool(
        &mut server,
        "read_chat",
        json!({ "chat": "NoSuch +34 612 345 678" }),
    );
    assert_eq!(miss["isError"], true);
    assert!(
        miss["errorPayload"]["error"]
            .as_str()
            .unwrap()
            .contains("[redacted number]")
    );
    assert_eq!(
        miss["errorPayload"]["candidates"].as_array().unwrap().len(),
        20
    );

    // Bad argument validations -> isError: true
    let bad_cases = [
        ("list_chats", json!({ "limit": 0 })),
        ("list_chats", json!({ "limit": 201 })),
        ("list_chats", json!({ "limit": "10" })),
        ("list_chats", json!({ "limit": 1.5 })),
        ("list_chats", json!({ "groups_only": "yes" })),
        ("list_chats", json!({ "extra": 1 })),
        ("read_chat", json!({})),
        ("read_chat", json!({ "chat": "" })),
        ("read_chat", json!({ "chat": "Project 1", "last": 501 })),
        (
            "read_chat",
            json!({ "chat": "Project 1", "today": true, "since": "2025-01-01" }),
        ),
        (
            "read_chat",
            json!({ "chat": "Project 1", "since": "2025-02-29" }),
        ),
        ("search_messages", json!({ "query": "   " })),
        ("search_messages", json!({ "query": "hi", "last": 201 })),
        ("list_attachments", json!({ "last": 0 })),
        ("list_attachments", json!({ "unknown": true })),
    ];
    for (tool, args) in bad_cases {
        let res = call_tool(&mut server, tool, args.clone());
        assert_eq!(
            res["isError"], true,
            "expected isError for {tool} with {args}"
        );
    }
}

#[cfg(unix)]
#[test]
fn test_mcp_persistent_connection_wal_reopen_and_recovery() {
    let dir = TempDir::new("persist");
    let db_dir = dir.path().join("acc");
    fs::create_dir_all(&db_dir).unwrap();
    let db_path = db_dir.join(DB_NAME);

    let key_calls = AtomicUsize::new(0);
    let locked = AtomicBool::new(true);

    let cfg = make_cfg(&db_dir, dir.path(), chrono_tz::UTC);
    let mut server = McpServer::new(cfg, |_| {
        key_calls.fetch_add(1, Ordering::SeqCst);
        if locked.load(Ordering::SeqCst) {
            Err(KeyringError::Locked)
        } else {
            Ok(Zeroizing::new(TEST_KEY_HEX.to_string()))
        }
    });

    // 1. Archive missing -> isError, path-free error message, keyring not even touched.
    let miss = call_tool(&mut server, "list_chats", json!({}));
    assert_eq!(miss["isError"], true);
    let err_text = miss["errorPayload"]["error"].as_str().unwrap();
    assert!(
        !err_text.contains(&db_dir.to_string_lossy().into_owned()),
        "MCP error must not leak local path: {err_text}"
    );
    assert_eq!(key_calls.load(Ordering::SeqCst), 0);

    // 2. Create archive, but keyring is still locked -> isError, not cached.
    let writer = Connection::open(&db_path).unwrap();
    create_schema(&writer, TEST_KEY_HEX);
    writer
        .execute(
            "INSERT INTO chats VALUES ('c1', 'Alpha', 'direct', 100)",
            [],
        )
        .unwrap();
    writer
        .execute(
            "INSERT INTO messages VALUES ('c1', 'u1', 'Alice', 0, 100, 'first')",
            [],
        )
        .unwrap();

    let locked_res = call_tool(&mut server, "list_chats", json!({}));
    assert_eq!(locked_res["isError"], true);
    assert_eq!(key_calls.load(Ordering::SeqCst), 1);
    assert!(!server.is_connected());

    // 3. Unlock keyring -> recovers immediately and opens persistent connection.
    locked.store(false, Ordering::SeqCst);
    let ok1 = call_tool(&mut server, "read_chat", json!({ "chat": "Alpha" }));
    assert!(ok1.get("isError").is_none());
    assert_eq!(ok1["structuredContent"]["total"], 1);
    assert_eq!(key_calls.load(Ordering::SeqCst), 2);
    assert!(server.is_connected());

    // 4. Write new message via second connection (WAL mode) -> visible on SAME connection without re-fetching key!
    writer
        .execute(
            "INSERT INTO messages VALUES ('c1', 'u1', 'Alice', 0, 200, 'second')",
            [],
        )
        .unwrap();
    let ok2 = call_tool(&mut server, "read_chat", json!({ "chat": "Alpha" }));
    assert!(ok2.get("isError").is_none());
    assert_eq!(ok2["structuredContent"]["total"], 2);
    assert_eq!(ok2["structuredContent"]["messages"][1]["text"], "second");
    assert_eq!(
        key_calls.load(Ordering::SeqCst),
        2,
        "connection should be reused without re-fetching key"
    );

    // 5. Replace archive.db with a brand new file (different inode) via atomic rename.
    drop(writer);
    let replacement = db_dir.join("archive.db.new");
    {
        let conn2 = Connection::open(&replacement).unwrap();
        create_schema(&conn2, TEST_KEY_HEX);
        conn2
            .execute("INSERT INTO chats VALUES ('c9', 'Beta', 'group', 300)", [])
            .unwrap();
        conn2
            .execute(
                "INSERT INTO messages VALUES ('c9', 'u9', 'Bob', 0, 300, 'replaced')",
                [],
            )
            .unwrap();
    }
    let _ = fs::remove_file(db_dir.join("archive.db-wal"));
    let _ = fs::remove_file(db_dir.join("archive.db-shm"));
    fs::rename(&replacement, &db_path).unwrap();

    let ok3 = call_tool(&mut server, "list_chats", json!({}));
    assert!(ok3.get("isError").is_none());
    assert_eq!(ok3["structuredContent"]["chats"][0]["name"], "Beta");
    assert_eq!(
        key_calls.load(Ordering::SeqCst),
        3,
        "inode change must trigger a single reopen"
    );
}

#[cfg(windows)]
#[test]
fn test_mcp_windows_no_persistent_connection_and_rename() {
    let dir = TempDir::new("win-nopersist");
    let db_dir = dir.path().join("acc");
    fs::create_dir_all(&db_dir).unwrap();
    let db_path = db_dir.join(DB_NAME);

    let key_calls = AtomicUsize::new(0);
    let locked = AtomicBool::new(true);

    let cfg = make_cfg(&db_dir, dir.path(), chrono_tz::UTC);
    let mut server = McpServer::new(cfg, |_| {
        key_calls.fetch_add(1, Ordering::SeqCst);
        if locked.load(Ordering::SeqCst) {
            Err(KeyringError::Locked)
        } else {
            Ok(Zeroizing::new(TEST_KEY_HEX.to_string()))
        }
    });

    // 1. Missing archive -> isError, keyring not touched.
    let miss = call_tool(&mut server, "list_chats", json!({}));
    assert_eq!(miss["isError"], true);
    assert_eq!(key_calls.load(Ordering::SeqCst), 0);
    assert!(!server.is_connected());

    // 2. Create archive, keyring locked -> isError.
    {
        let writer = Connection::open(&db_path).unwrap();
        create_schema(&writer, TEST_KEY_HEX);
        writer
            .execute(
                "INSERT INTO chats VALUES ('c1', 'Alpha', 'direct', 100)",
                [],
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO messages VALUES ('c1', 'u1', 'Alice', 0, 100, 'first')",
                [],
            )
            .unwrap();
    }
    let locked_res = call_tool(&mut server, "list_chats", json!({}));
    assert_eq!(locked_res["isError"], true);
    assert_eq!(key_calls.load(Ordering::SeqCst), 1);
    assert!(!server.is_connected());

    // 3. Unlock keyring -> call succeeds, connection is NOT kept open.
    locked.store(false, Ordering::SeqCst);
    let ok1 = call_tool(&mut server, "read_chat", json!({ "chat": "Alpha" }));
    assert!(ok1.get("isError").is_none());
    assert_eq!(ok1["structuredContent"]["total"], 1);
    assert_eq!(key_calls.load(Ordering::SeqCst), 2);
    assert!(!server.is_connected());

    // 4. With writer closed and server idle, archive.db can be renamed away and replaced.
    let old_path = db_dir.join("archive.db.old");
    fs::rename(&db_path, &old_path).expect("archive.db must not be held open on Windows");
    let _ = fs::remove_file(&old_path);
    let _ = fs::remove_file(db_dir.join("archive.db-wal"));
    let _ = fs::remove_file(db_dir.join("archive.db-shm"));

    {
        let conn2 = Connection::open(&db_path).unwrap();
        create_schema(&conn2, TEST_KEY_HEX);
        conn2
            .execute("INSERT INTO chats VALUES ('c9', 'Beta', 'group', 300)", [])
            .unwrap();
        conn2
            .execute(
                "INSERT INTO messages VALUES ('c9', 'u9', 'Bob', 0, 300, 'replaced')",
                [],
            )
            .unwrap();
    }

    let ok2 = call_tool(&mut server, "list_chats", json!({}));
    assert!(ok2.get("isError").is_none());
    assert_eq!(ok2["structuredContent"]["chats"][0]["name"], "Beta");
    assert_eq!(key_calls.load(Ordering::SeqCst), 3);
    assert!(!server.is_connected());
}

#[test]
fn test_mcp_releases_wal_between_calls_and_survives_writer_restart_and_odd_rows() {
    let dir = TempDir::new("checkpoint");
    let db_dir = dir.path().join("acc");
    fs::create_dir_all(&db_dir).unwrap();
    let db_path = db_dir.join(DB_NAME);
    let writer = Connection::open(&db_path).unwrap();
    create_schema(&writer, TEST_KEY_HEX);
    writer
        .execute_batch(
            "INSERT INTO chats VALUES ('c1', 'Alpha', 'direct', 100);
             INSERT INTO messages VALUES ('c1', 'u1', 'Alice', 0, 100, 'first');",
        )
        .unwrap();

    let cfg = make_cfg(&db_dir, dir.path(), Madrid);
    let mut server = McpServer::new(cfg, ok_key);
    let first = call_tool(&mut server, "read_chat", json!({ "chat": "Alpha" }));
    assert_eq!(first["structuredContent"]["total"], 1);
    assert_eq!(server.is_connected(), cfg!(unix));

    // The idle server must not block a full checkpoint.
    writer
        .execute_batch("INSERT INTO messages VALUES ('c1', 'u1', 'Alice', 0, 200, 'second');")
        .unwrap();
    let busy: i64 = writer
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
        .unwrap();
    assert_eq!(busy, 0);

    // The writer exits and starts again while the server stays up.
    drop(writer);
    let writer = Connection::open(&db_path).unwrap();
    writer
        .execute_batch(&format!(
            "PRAGMA key = \"x'{TEST_KEY_HEX}'\";
             INSERT INTO messages VALUES ('c1', 'u1', 'Alice', 0, 300, 'third');
             INSERT INTO messages VALUES ('c1', 'u1', 'Alice', 0, 8210266876799, 'far');
             INSERT INTO messages VALUES ('c1', 'u1', 'Alice', 0, 9223372036854775807, x'ff00');"
        ))
        .unwrap();

    let res = call_tool(&mut server, "read_chat", json!({ "chat": "Alpha" }));
    assert!(res.get("isError").is_none(), "{res}");
    assert_eq!(res["structuredContent"]["total"], 5);
}

#[test]
fn test_mcp_search_finds_captions_and_strips_controls() {
    let dir = TempDir::new("captions-controls");
    let db_dir = dir.path().join("acc");
    fs::create_dir_all(&db_dir).unwrap();
    let db_path = db_dir.join(DB_NAME);
    {
        let conn = Connection::open(&db_path).unwrap();
        create_schema(&conn, TEST_KEY_HEX);
        conn.execute(
            "INSERT INTO chats VALUES ('c1', ?1, 'group', 1736935200)",
            ["Group\x1b[31m\nName"],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO messages VALUES ('c1', 'u1', 'Alice\u{200E}', 0, 1736931600, ?1)",
            [r#"{"kind":"image","caption":"Mountain sunrise \u001b[31mview"}"#],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO messages VALUES ('c1', 'u1', 'Alice\u{200E}', 0, 1736932600, ?1)",
            [r#"{"kind":"document","file_name":"budget\t2025.pdf","caption":"Final numbers"}"#],
        )
        .unwrap();
    }

    let cfg = make_cfg(&db_dir, dir.path(), chrono_tz::UTC);
    let mut server = McpServer::new(cfg, ok_key);

    let sr = call_tool(
        &mut server,
        "search_messages",
        json!({ "query": "sunrise" }),
    );
    let ssc = &sr["structuredContent"];
    assert_eq!(ssc["total"], 1);
    assert_eq!(ssc["messages"][0]["chat"], "Group [31m Name");
    assert_eq!(ssc["messages"][0]["sender"], "Alice");
    assert_eq!(
        ssc["messages"][0]["text"],
        "[image] Mountain sunrise  [31mview"
    );

    let sr2 = call_tool(
        &mut server,
        "search_messages",
        json!({ "query": "Final numbers" }),
    );
    assert_eq!(sr2["structuredContent"]["total"], 1);
    assert_eq!(
        sr2["structuredContent"]["messages"][0]["text"],
        "[document] budget\t2025.pdf: Final numbers"
    );

    let att = call_tool(&mut server, "list_attachments", json!({}));
    let items = att["structuredContent"]["attachments"].as_array().unwrap();
    assert_eq!(items[1]["file_name"], "budget 2025.pdf");
    assert!(!att.to_string().contains("\\u001b"));
}

#[test]
fn test_mcp_missing_archive_error_variants_omit_paths() {
    let dir = TempDir::new("missing-variants");
    let cache = dir.path().join("cache");

    // (a) State root does not exist.
    let missing_root = dir.path().join("does-not-exist");
    let cfg_a = ResolvedConfig {
        account: "1".to_string(),
        state_root: missing_root.clone(),
        account_state_dir: missing_root.join("accounts").join("1"),
        cache_dir: cache.clone(),
        timezone: chrono_tz::UTC,
    };
    let mut server_a = McpServer::new(cfg_a, ok_key);
    let res_a = call_tool(&mut server_a, "list_chats", json!({}));
    assert_eq!(res_a["isError"], true);
    let msg_a = res_a["errorPayload"]["error"].as_str().unwrap();
    assert!(msg_a.contains("archive.db not found"), "got: {msg_a}");
    assert!(msg_a.contains("ZapFast data not found"), "got: {msg_a}");
    assert!(
        !msg_a.contains(&missing_root.to_string_lossy().into_owned()),
        "path leaked: {msg_a}"
    );

    // (b) Multiple accounts have archive.db.
    let multi_root = dir.path().join("multi");
    fs::create_dir_all(multi_root.join("accounts").join("acc1")).unwrap();
    fs::write(multi_root.join("accounts").join("acc1").join(DB_NAME), b"").unwrap();
    fs::create_dir_all(multi_root.join("accounts").join("acc2")).unwrap();
    fs::write(multi_root.join("accounts").join("acc2").join(DB_NAME), b"").unwrap();
    let cfg_b = ResolvedConfig {
        account: "1".to_string(),
        state_root: multi_root.clone(),
        account_state_dir: multi_root.join("accounts").join("1"),
        cache_dir: cache.clone(),
        timezone: chrono_tz::UTC,
    };
    let mut server_b = McpServer::new(cfg_b, ok_key);
    let res_b = call_tool(&mut server_b, "list_chats", json!({}));
    assert_eq!(res_b["isError"], true);
    let msg_b = res_b["errorPayload"]["error"].as_str().unwrap();
    assert!(msg_b.contains("archive.db not found"), "got: {msg_b}");
    assert!(msg_b.contains("acc1"), "got: {msg_b}");
    assert!(msg_b.contains("acc2"), "got: {msg_b}");
    assert!(msg_b.contains("--account"), "got: {msg_b}");
    assert!(
        !msg_b.contains(&multi_root.to_string_lossy().into_owned()),
        "path leaked: {msg_b}"
    );

    // (c) State root exists, no archive yet.
    let empty_root = dir.path().join("empty");
    fs::create_dir_all(&empty_root).unwrap();
    let cfg_c = ResolvedConfig {
        account: "1".to_string(),
        state_root: empty_root.clone(),
        account_state_dir: empty_root.join("accounts").join("1"),
        cache_dir: cache,
        timezone: chrono_tz::UTC,
    };
    let mut server_c = McpServer::new(cfg_c, ok_key);
    let res_c = call_tool(&mut server_c, "list_chats", json!({}));
    assert_eq!(res_c["isError"], true);
    let msg_c = res_c["errorPayload"]["error"].as_str().unwrap();
    assert!(msg_c.contains("archive.db not found"), "got: {msg_c}");
    assert!(msg_c.contains("no archive exists yet"), "got: {msg_c}");
    assert!(
        !msg_c.contains(&empty_root.to_string_lossy().into_owned()),
        "path leaked: {msg_c}"
    );
}
