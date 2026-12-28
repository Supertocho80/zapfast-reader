use std::collections::HashMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::NaiveDate;
use chrono_tz::Europe::Madrid;
use chrono_tz::Tz;
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::cli::{HELP_TEXT, ParseOutcome, USAGE_TEXT, VERSION_TEXT, parse_args, parse_py_int};
use crate::commands::{
    AppError, MessageRow, fmt_ts, query_attachments, query_search_messages, range_for_date_mode,
    run_command, sender_label, start_of_day,
};
use crate::config::{EnvConfig, resolve_config, resolve_timezone, validate_account_id};
use crate::db::{DB_NAME, OpenRoute, SqlVal, encode_sqlite_uri_path, with_archive};
use crate::json::{PyJson, content_text, parse_json};
use crate::keyring::derive_keyring_username;
use crate::pytext::{
    clean, clean_line, is_windows_reserved, most_common, norm, parse_iso_date, py_float_repr,
    py_strip, redact, safe_name, strip_controls,
};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(label: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("zfr-unit-{label}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create test temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn s(arr: &[&str]) -> Vec<String> {
    arr.iter().map(|x| (*x).to_string()).collect()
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

const INVENTED_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const WRONG_KEY_HEX: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

fn create_encrypted_schema(conn: &Connection, key_hex: &str) {
    conn.execute_batch(&format!(
        "PRAGMA key = \"x'{key_hex}'\";
         PRAGMA journal_mode = WAL;
         CREATE TABLE chats (id TEXT PRIMARY KEY, name TEXT, kind TEXT, last_activity INTEGER);
         CREATE TABLE contacts (id TEXT PRIMARY KEY, full_name TEXT, push_name TEXT, first_name TEXT);
         CREATE TABLE messages (chat TEXT, sender TEXT, sender_name TEXT, from_me INTEGER, timestamp INTEGER, content TEXT);"
    ))
    .expect("init encrypted schema");
}

#[test]
fn test_clean_jids_and_phones_and_py_ws() {
    assert_eq!(
        clean("Hello 12345@s.whatsapp.net and group@g.us and x@lid and y@c.us"),
        "Hello [redacted] and [redacted] and [redacted] and [redacted]"
    );
    // U+001C..U+001F are neutralized to ASCII space before redaction.
    assert_eq!(clean("abc\u{001c}foo@s.whatsapp.net"), "abc [redacted]");
    assert_eq!(clean("Tel: +34 612-345-678!"), "Tel: [redacted number]!");
    assert_eq!(
        clean("Num: 612\u{001f}345\u{001d}678"),
        "Num: [redacted number]"
    );
    // Short numbers (< 9 digits total) are not redacted.
    assert_eq!(clean("Code 12345678"), "Code 12345678");
}

#[test]
fn test_norm_nfkd_combining_and_strip() {
    assert_eq!(norm("  A\u{0301}rbol Cafe\u{0301}  "), "arbol cafe");
    assert_eq!(norm("\u{001c}N\u{0303}andu\u{0301}\u{001f}"), "nandu");
    // Combining class 0 spacing mark (e.g. Devanagari vowel sign U+093E, Mc, ccc=0) is kept,
    // while ccc != 0 combining acute (U+0301) is dropped.
    let s_with_ccc0 = "a\u{0301}\u{093E}";
    assert_eq!(norm(s_with_ccc0), "a\u{093E}");
}

#[test]
fn test_content_text_and_json_edge_cases() {
    assert_eq!(content_text(""), "");
    assert_eq!(content_text("plain hello"), "plain hello");
    assert_eq!(
        content_text(r#"{"kind":"text","text":"Good morning"}"#),
        "Good morning"
    );
    assert_eq!(content_text(r#"{"kind":"image"}"#), "[image]");
    assert_eq!(content_text(r#"{}"#), "[message]");
    assert_eq!(content_text(r#"{"kind":"text","text":null}"#), "");
    // Non-string truthy "text" and "kind" must not panic.
    assert_eq!(content_text(r#"{"text": 42}"#), "42");
    assert_eq!(content_text(r#"{"kind": true}"#), "[True]");
    // Leading U+001C: py_lstrip sees '{', json.loads rejects non-JSON whitespace -> returns raw.
    let raw_fs = "\u{001c}{\"kind\":\"text\",\"text\":\"x\"}";
    assert_eq!(content_text(raw_fs), raw_fs);
    // Duplicate keys keep first position with last value.
    let obj = parse_json(r#"{"a":1,"b":2,"a":3}"#).expect("valid json");
    let entries = obj.as_object().expect("object");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].0, "a");
    assert_eq!(entries[0].1, PyJson::Int("3".to_string()));
    assert_eq!(entries[1].0, "b");
    // NaN / Infinity / -Infinity / big int / -0
    let special = parse_json(
        r#"{"n":NaN,"i":Infinity,"ni":-Infinity,"z":-0,"big":999999999999999999999999999999}"#,
    )
    .expect("special json");
    assert_eq!(special.get("n").unwrap().py_str(), "nan");
    assert_eq!(special.get("i").unwrap().py_str(), "inf");
    assert_eq!(special.get("ni").unwrap().py_str(), "-inf");
    assert_eq!(special.get("z").unwrap().py_str(), "0");
    assert_eq!(
        special.get("big").unwrap().py_str(),
        "999999999999999999999999999999"
    );
    // Lone surrogate -> U+FFFD, valid surrogate pair -> emoji.
    let surr = parse_json(r#"{"lone":"\uD800","pair":"\uD83D\uDE00"}"#).expect("surrogates");
    assert_eq!(surr.get("lone").unwrap().as_str(), Some("\u{FFFD}"));
    assert_eq!(surr.get("pair").unwrap().as_str(), Some("😀"));
    // Strict JSON rejections: unescaped control char, trailing data, excessive depth.
    assert!(parse_json("\"a\nb\"").is_err());
    assert!(parse_json("{} trailing").is_err());
    let deep = format!("{}{}", "[".repeat(600), "]".repeat(600));
    assert!(parse_json(&deep).is_err());
}

#[test]
fn test_safe_name() {
    assert_eq!(safe_name("/etc/passwd"), "passwd");
    assert_eq!(safe_name(r"C:\tmp\photo (1).jpg"), "photo (1).jpg");
    // Leading dot is NOT an extension in os.path.splitext, and leading '.' is stripped by strip(" .").
    assert_eq!(safe_name("..hidden.txt"), "hidden.txt");
    assert_eq!(safe_name(".onlydots"), "onlydots");
    // Combining mark is NOT in Python \w -> replaced with '_'.
    assert_eq!(safe_name("cafe\u{0301}.pdf"), "cafe_.pdf");
    // Codepoint truncation: 120 chars stem + 10 chars ext.
    let long = format!("{}.{}", "a".repeat(130), "x".repeat(15));
    let out = safe_name(&long);
    assert_eq!(out, format!("{}.{}", "a".repeat(120), "x".repeat(9)));
    // Phone number redacted before sanitizing.
    assert_eq!(
        safe_name("note +34 612 345 678.txt"),
        "note [redacted number].txt"
    );
}

#[test]
fn test_sender_label() {
    let mut names = HashMap::new();
    names.insert(SqlVal::Text("u1".into()), "Alice".into());
    names.insert(SqlVal::Text("u2".into()), "+34 600 111 222".into());

    let mk = |from_me: bool, sender: &str, sender_name: Option<&str>| MessageRow {
        chat: SqlVal::Text("c1".into()),
        sender: SqlVal::Text(sender.into()),
        sender_name: sender_name.map(str::to_string),
        from_me,
        timestamp: 0.0,
        content: None,
        raw: None,
    };

    assert_eq!(sender_label(&mk(true, "u1", Some("Other")), &names), "Me");
    assert_eq!(
        sender_label(&mk(false, "u1", Some("  Bob  ")), &names),
        "Bob"
    );
    // Numeric sender_name falls back to contacts map.
    assert_eq!(
        sender_label(&mk(false, "u1", Some("123456")), &names),
        "Alice"
    );
    // Contact name containing phone number is replaced by "Unknown".
    assert_eq!(sender_label(&mk(false, "u2", None), &names), "Unknown");
    assert_eq!(
        sender_label(&mk(false, "u3", Some("   ")), &names),
        "Unknown"
    );
}

#[test]
fn test_date_range_including_dst_and_iso_variants() {
    let tz: Tz = Madrid;

    // Normal winter day in Europe/Madrid: 24 hours.
    let (s1, u1) = range_for_date_mode(
        true,
        None,
        NaiveDate::from_ymd_opt(2025, 1, 15).unwrap(),
        tz,
    )
    .unwrap();
    assert_eq!(u1.unwrap() - s1.unwrap(), 24 * 3600);

    // Spring-forward DST day in Europe/Madrid (2025-03-30): 23 hours!
    let (s2, u2) = range_for_date_mode(
        true,
        None,
        NaiveDate::from_ymd_opt(2025, 3, 30).unwrap(),
        tz,
    )
    .unwrap();
    assert_eq!(u2.unwrap() - s2.unwrap(), 23 * 3600);

    // Fall-back DST day in Europe/Madrid (2025-10-26): 25 hours!
    let (s3, u3) = range_for_date_mode(
        true,
        None,
        NaiveDate::from_ymd_opt(2025, 10, 26).unwrap(),
        tz,
    )
    .unwrap();
    assert_eq!(u3.unwrap() - s3.unwrap(), 25 * 3600);

    // Invalid --since format error names the English option.
    let err = range_for_date_mode(
        false,
        Some("not-a-date"),
        NaiveDate::from_ymd_opt(2025, 1, 15).unwrap(),
        tz,
    )
    .unwrap_err();
    assert!(err.contains("--since"), "got: {err}");

    // Python 3.14 date.fromisoformat variants.
    assert_eq!(
        parse_iso_date("2025-03-30"),
        NaiveDate::from_ymd_opt(2025, 3, 30)
    );
    assert_eq!(
        parse_iso_date("20250330"),
        NaiveDate::from_ymd_opt(2025, 3, 30)
    );
    assert_eq!(
        parse_iso_date("2025-W01-1"),
        NaiveDate::from_ymd_opt(2024, 12, 30)
    );
    assert_eq!(
        parse_iso_date("2025W011"),
        NaiveDate::from_ymd_opt(2024, 12, 30)
    );
    assert_eq!(
        parse_iso_date("2025-W01"),
        NaiveDate::from_ymd_opt(2024, 12, 30)
    );
    assert_eq!(
        parse_iso_date("2025W01"),
        NaiveDate::from_ymd_opt(2024, 12, 30)
    );
    assert!(parse_iso_date("2025-w01-1").is_none());
    assert!(parse_iso_date("2025-02-29").is_none());
}

#[test]
fn test_float_repr_python_parity() {
    assert_eq!(py_float_repr(1.0), "1.0");
    assert_eq!(py_float_repr(0.0), "0.0");
    assert_eq!(py_float_repr(-0.0), "-0.0");
    assert_eq!(py_float_repr(1e15), "1000000000000000.0");
    assert_eq!(py_float_repr(1e16), "1e+16");
    assert_eq!(py_float_repr(1e-4), "0.0001");
    assert_eq!(py_float_repr(1e-5), "1e-05");
    assert_eq!(py_float_repr(1.23e-5), "1.23e-05");
    assert_eq!(py_float_repr(f64::INFINITY), "inf");
    assert_eq!(py_float_repr(f64::NEG_INFINITY), "-inf");
    assert_eq!(py_float_repr(f64::NAN), "nan");
}

#[test]
fn test_most_common_ordering() {
    let res = most_common(["b", "a", "c", "a", "b", "d"]);
    assert_eq!(res, vec![("b", 2), ("a", 2), ("c", 1), ("d", 1)]);
}

#[test]
fn test_argparse_parity_and_version() {
    // Program name in help/usage/version is zapfast-reader.
    assert!(HELP_TEXT.contains("usage: zapfast-reader"));
    assert!(USAGE_TEXT.contains("usage: zapfast-reader"));
    assert!(VERSION_TEXT.starts_with("zapfast-reader "));

    // --version works and rejects explicit argument.
    assert_eq!(parse_args(&s(&["--version"])), ParseOutcome::Version);
    assert!(matches!(
        parse_args(&s(&["--version=1"])),
        ParseOutcome::UsageError(m) if m.contains("argument --version: ignored explicit argument")
    ));

    // Prefix abbreviation & exact match wins.
    assert!(matches!(
        parse_args(&s(&["--ch"])),
        ParseOutcome::UsageError(m) if m.contains("ambiguous option: --ch") && m.contains("zapfast-reader: error:")
    ));
    // Ambiguity detected BEFORE --help!
    assert!(matches!(
        parse_args(&s(&["--ch", "--help"])),
        ParseOutcome::UsageError(m) if m.contains("ambiguous option")
    ));
    // Exact match --chat wins over --chats.
    assert!(matches!(
        parse_args(&s(&["--chat", "Alice"])),
        ParseOutcome::Args(a) if a.chat.as_deref() == Some("Alice")
    ));
    // Unambiguous prefix abbreviation.
    assert!(matches!(
        parse_args(&s(&["--att"])),
        ParseOutcome::Args(a) if a.attachments
    ));
    // --bogus --help exits 0 (help).
    assert_eq!(parse_args(&s(&["--bogus", "--help"])), ParseOutcome::Help);
    // Earlier error before --help wins!
    assert!(matches!(
        parse_args(&s(&["--chats=1", "--help"])),
        ParseOutcome::UsageError(m) if m.contains("ignored explicit argument")
    ));
    // Short -h clusters.
    assert_eq!(parse_args(&s(&["-hh"])), ParseOutcome::Help);
    assert_eq!(parse_args(&s(&["-hfoo"])), ParseOutcome::Help);
    // -- --help is NOT help; it's unrecognized argument.
    assert!(matches!(
        parse_args(&s(&["--", "--help"])),
        ParseOutcome::UsageError(m) if m.contains("unrecognized arguments: --help")
    ));
    // --chat -- fails because `--` is separator, not 'A'.
    assert!(matches!(
        parse_args(&s(&["--chat", "--"])),
        ParseOutcome::UsageError(m) if m.contains("expected one argument")
    ));
    // Value-taking option accepts "-", negative numbers, and unknown token with space.
    assert!(matches!(
        parse_args(&s(&["--chat", "-"])),
        ParseOutcome::Args(a) if a.chat.as_deref() == Some("-")
    ));
    assert!(matches!(
        parse_args(&s(&["--chats", "--limit", "-5"])),
        ParseOutcome::Args(a) if a.limit == -5
    ));
    assert!(matches!(
        parse_args(&s(&["--chat", "-foo bar"])),
        ParseOutcome::Args(a) if a.chat.as_deref() == Some("-foo bar")
    ));
    // Value-taking option rejects option-like token.
    assert!(matches!(
        parse_args(&s(&["--chat", "-foo"])),
        ParseOutcome::UsageError(m) if m.contains("expected one argument")
    ));
    // Mutual exclusion --today / --since even with empty string.
    assert!(matches!(
        parse_args(&s(&["--chats", "--today", "--since", ""])),
        ParseOutcome::UsageError(m) if m.contains("not allowed with argument --today")
    ));
    assert!(matches!(
        parse_args(&s(&["--chats", "--since", "", "--today"])),
        ParseOutcome::UsageError(m) if m.contains("not allowed with argument --since")
    ));
    // Python int parsing: whitespace, +, -, underscores, Unicode digits, huge saturating values.
    assert_eq!(parse_py_int(" \u{001c}+1_000\n"), Some(1000));
    assert_eq!(parse_py_int("-42"), Some(-42));
    assert_eq!(parse_py_int("١٢٣"), Some(123)); // Arabic-Indic digits
    assert_eq!(
        parse_py_int("999999999999999999999999999999"),
        Some(i64::MAX)
    );
    assert_eq!(
        parse_py_int("-999999999999999999999999999999"),
        Some(i64::MIN + 1)
    );
    assert_eq!(parse_py_int("1__0"), None);
    assert_eq!(parse_py_int("_1"), None);
    assert_eq!(parse_py_int("1_"), None);
    // Post-parse validations: empty --chat is falsy so modes == 0.
    assert!(matches!(
        parse_args(&s(&["--chat", ""])),
        ParseOutcome::UsageError(m) if m.contains("choose exactly one")
    ));
    // --attachments --chat "" is allowed.
    assert!(matches!(
        parse_args(&s(&["--attachments", "--chat", ""])),
        ParseOutcome::Args(a) if a.attachments && a.chat.as_deref() == Some("")
    ));
}

#[test]
fn test_hidden_aliases_exact_only_and_english_errors() {
    // Hidden aliases never appear in help or usage.
    for alias in [
        "--grupos",
        "--limite",
        "--buscar",
        "--hoy",
        "--desde",
        "--ultimos",
        "--adjuntos",
        "--extraer",
        "--nombre",
    ] {
        assert!(!HELP_TEXT.contains(alias), "{alias} leaked into HELP_TEXT");
        assert!(
            !USAGE_TEXT.contains(alias),
            "{alias} leaked into USAGE_TEXT"
        );
    }

    // Exact match works for all aliases, including --alias=value form.
    let a1 = match parse_args(&s(&["--chats", "--grupos", "--limite=12"])) {
        ParseOutcome::Args(a) => a,
        other => panic!("unexpected: {other:?}"),
    };
    assert!(a1.chats && a1.groups && a1.limit == 12);

    let a2 = match parse_args(&s(&["--buscar=hello", "--hoy", "--ultimos=7"])) {
        ParseOutcome::Args(a) => a,
        other => panic!("unexpected: {other:?}"),
    };
    assert_eq!(a2.search.as_deref(), Some("hello"));
    assert!(a2.today);
    assert_eq!(a2.last, Some(7));

    let a3 = match parse_args(&s(&[
        "--adjuntos",
        "--chat",
        "Demo",
        "--desde=2025-01-01",
        "--extraer=/tmp/out",
        "--nombre=.pdf",
    ])) {
        ParseOutcome::Args(a) => a,
        other => panic!("unexpected: {other:?}"),
    };
    assert!(a3.attachments);
    assert_eq!(a3.since.as_deref(), Some("2025-01-01"));
    assert_eq!(a3.extract.as_deref(), Some("/tmp/out"));
    assert_eq!(a3.name.as_deref(), Some(".pdf"));

    // Prefix matching does NOT match hidden aliases!
    assert!(matches!(
        parse_args(&s(&["--adj"])),
        ParseOutcome::UsageError(m) if m.contains("unrecognized arguments: --adj")
    ));
    assert!(matches!(
        parse_args(&s(&["--busc", "hi"])),
        ParseOutcome::UsageError(m) if m.contains("unrecognized arguments: --busc")
    ));
    // --g matches --groups unambiguously (does NOT collide with hidden --grupos).
    assert!(matches!(
        parse_args(&s(&["--chats", "--g"])),
        ParseOutcome::Args(a) if a.chats && a.groups
    ));

    // Error messages always name the English option even when invoked via alias.
    assert!(matches!(
        parse_args(&s(&["--chats", "--limite", "abc"])),
        ParseOutcome::UsageError(m) if m.contains("argument --limit: invalid int value")
    ));
    assert!(matches!(
        parse_args(&s(&["--chats", "--grupos=1"])),
        ParseOutcome::UsageError(m) if m.contains("argument --groups: ignored explicit argument")
    ));
    assert!(matches!(
        parse_args(&s(&["--chats", "--hoy", "--desde", "2025-01-01"])),
        ParseOutcome::UsageError(m) if m.contains("argument --since: not allowed with argument --today")
    ));
}

#[test]
fn test_keyring_username_derivation_and_symlink() {
    let dir = TestTempDir::new("keyring-id");
    let real_dir = dir.path().join("state/accounts/1");
    fs::create_dir_all(&real_dir).unwrap();

    let u_real = derive_keyring_username(&real_dir).expect("derive from real dir");

    #[cfg(unix)]
    {
        let link_dir = dir.path().join("account-link");
        symlink(&real_dir, &link_dir).unwrap();
        let u_link = derive_keyring_username(&link_dir).expect("derive from symlink");
        assert_eq!(
            u_real, u_link,
            "symlink must derive the exact same keyring username"
        );
    }

    #[cfg(windows)]
    {
        assert_eq!(
            crate::keyring::windows_target_name(&u_real),
            format!("{u_real}.rocks.zapfast.ZapFast")
        );
    }

    assert!(u_real.starts_with("archive-"));
    assert_eq!(u_real.len(), "archive-".len() + 64);

    // Independently verify SHA-256 of canonical path encoded bytes.
    let canonical = fs::canonicalize(&real_dir).unwrap();
    let digest = Sha256::digest(canonical.as_os_str().as_encoded_bytes());
    let expected = format!(
        "archive-{}",
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    assert_eq!(u_real, expected);

    // Missing directory returns CanonicalizeDir error.
    let missing = dir.path().join("does-not-exist");
    assert!(derive_keyring_username(&missing).is_err());
}

#[test]
fn test_account_validation() {
    for valid in ["1", "2", "work", "Work_2-main", "A_B-09"] {
        assert!(validate_account_id(valid).is_ok(), "should accept {valid}");
    }
    for invalid in [
        "",
        "..",
        "../1",
        "a/b",
        "a\\b",
        "with space",
        "acc.1",
        "caf\u{00e9}",
        "1\n2",
    ] {
        assert!(
            validate_account_id(invalid).is_err(),
            "should reject {invalid:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn test_path_precedence_and_empty_env() {
    let base_args = match parse_args(&s(&["--chats"])) {
        ParseOutcome::Args(a) => a,
        other => panic!("{other:?}"),
    };

    // 1. Default falls back to HOME/.local/state/zapfast and HOME/.cache/zapfast.
    let env_default = EnvConfig {
        home: Some("/tmp/fake-home".into()),
        ..Default::default()
    };
    let cfg = resolve_config(&base_args, &env_default, Some("UTC")).unwrap();
    assert_eq!(cfg.account, "1");
    assert_eq!(
        cfg.state_root,
        PathBuf::from("/tmp/fake-home/.local/state/zapfast")
    );
    assert_eq!(
        cfg.account_state_dir,
        PathBuf::from("/tmp/fake-home/.local/state/zapfast/accounts/1")
    );
    assert_eq!(
        cfg.cache_dir,
        PathBuf::from("/tmp/fake-home/.cache/zapfast")
    );

    // 2. XDG absolute dirs override HOME default; relative XDG dirs are ignored.
    let env_xdg_rel = EnvConfig {
        home: Some("/tmp/fake-home".into()),
        xdg_state_home: Some("relative/state".into()),
        xdg_cache_home: Some("relative/cache".into()),
        ..Default::default()
    };
    let cfg_rel = resolve_config(&base_args, &env_xdg_rel, Some("UTC")).unwrap();
    assert_eq!(
        cfg_rel.state_root,
        PathBuf::from("/tmp/fake-home/.local/state/zapfast")
    );
    assert_eq!(
        cfg_rel.cache_dir,
        PathBuf::from("/tmp/fake-home/.cache/zapfast")
    );

    let env_xdg_abs = EnvConfig {
        home: Some("/tmp/fake-home".into()),
        xdg_state_home: Some("/tmp/xdg-state".into()),
        xdg_cache_home: Some("/tmp/xdg-cache".into()),
        ..Default::default()
    };
    let cfg_xdg = resolve_config(&base_args, &env_xdg_abs, Some("UTC")).unwrap();
    assert_eq!(cfg_xdg.state_root, PathBuf::from("/tmp/xdg-state/zapfast"));
    assert_eq!(
        cfg_xdg.account_state_dir,
        PathBuf::from("/tmp/xdg-state/zapfast/accounts/1")
    );
    assert_eq!(cfg_xdg.cache_dir, PathBuf::from("/tmp/xdg-cache/zapfast"));

    // 3. ZAPFAST_* env vars override XDG; empty env values count as unset.
    #[allow(clippy::needless_update)]
    let env_empty = EnvConfig {
        home: Some("/tmp/fake-home".into()),
        xdg_state_home: Some("/tmp/xdg-state".into()),
        xdg_cache_home: Some("/tmp/xdg-cache".into()),
        zapfast_account: Some(String::new()),
        zapfast_state_dir: Some(String::new()),
        zapfast_cache_dir: Some(String::new()),
        zapfast_timezone: Some(String::new()),
        ..Default::default()
    };
    let cfg_empty = resolve_config(&base_args, &env_empty, Some("Europe/London")).unwrap();
    assert_eq!(cfg_empty.account, "1");
    assert_eq!(
        cfg_empty.state_root,
        PathBuf::from("/tmp/xdg-state/zapfast")
    );
    assert_eq!(cfg_empty.cache_dir, PathBuf::from("/tmp/xdg-cache/zapfast"));
    assert_eq!(cfg_empty.timezone, chrono_tz::Europe::London);

    let env_set = EnvConfig {
        home: Some("/tmp/fake-home".into()),
        xdg_state_home: Some("/tmp/xdg-state".into()),
        xdg_cache_home: Some("/tmp/xdg-cache".into()),
        zapfast_account: Some("work_2".into()),
        zapfast_state_dir: Some("/tmp/env-state".into()),
        zapfast_cache_dir: Some("/tmp/env-cache".into()),
        ..Default::default()
    };
    let cfg_env = resolve_config(&base_args, &env_set, Some("UTC")).unwrap();
    assert_eq!(cfg_env.account, "work_2");
    assert_eq!(cfg_env.state_root, PathBuf::from("/tmp/env-state"));
    assert_eq!(
        cfg_env.account_state_dir,
        PathBuf::from("/tmp/env-state/accounts/work_2")
    );
    assert_eq!(cfg_env.cache_dir, PathBuf::from("/tmp/env-cache"));

    // 4. CLI options override env vars.
    let cli_args = match parse_args(&s(&[
        "--chats",
        "--account",
        "personal",
        "--state-dir",
        "/tmp/cli-state",
        "--cache-dir",
        "/tmp/cli-cache",
    ])) {
        ParseOutcome::Args(a) => a,
        other => panic!("{other:?}"),
    };
    let cfg_cli = resolve_config(&cli_args, &env_set, Some("UTC")).unwrap();
    assert_eq!(cfg_cli.account, "personal");
    assert_eq!(cfg_cli.state_root, PathBuf::from("/tmp/cli-state"));
    assert_eq!(
        cfg_cli.account_state_dir,
        PathBuf::from("/tmp/cli-state/accounts/personal")
    );
    assert_eq!(cfg_cli.cache_dir, PathBuf::from("/tmp/cli-cache"));

    // 5. Invalid account from env or CLI is rejected.
    let env_bad_acc = EnvConfig {
        home: Some("/tmp/fake-home".into()),
        zapfast_account: Some("../escape".into()),
        ..Default::default()
    };
    assert!(resolve_config(&base_args, &env_bad_acc, Some("UTC")).is_err());

    let cli_bad_acc = match parse_args(&s(&["--chats", "--account", "bad/id"])) {
        ParseOutcome::Args(a) => a,
        other => panic!("{other:?}"),
    };
    assert!(resolve_config(&cli_bad_acc, &env_default, Some("UTC")).is_err());
}

#[cfg(windows)]
#[test]
fn test_path_precedence_windows() {
    let base_args = match parse_args(&s(&["--chats"])) {
        ParseOutcome::Args(a) => a,
        other => panic!("{other:?}"),
    };

    // 1. Default uses LocalAppData\paolino\zapfast\{data,cache}.
    let env_default = EnvConfig {
        local_app_data: Some(r"C:\Users\Alice\AppData\Local".into()),
        ..Default::default()
    };
    let cfg = resolve_config(&base_args, &env_default, Some("UTC")).unwrap();
    assert_eq!(cfg.account, "1");
    assert_eq!(
        cfg.state_root,
        PathBuf::from(r"C:\Users\Alice\AppData\Local\paolino\zapfast\data")
    );
    assert_eq!(
        cfg.account_state_dir,
        PathBuf::from(r"C:\Users\Alice\AppData\Local\paolino\zapfast\data\accounts\1")
    );
    assert_eq!(
        cfg.cache_dir,
        PathBuf::from(r"C:\Users\Alice\AppData\Local\paolino\zapfast\cache")
    );

    // 2. XDG vars are ignored on Windows.
    let env_xdg = EnvConfig {
        local_app_data: Some(r"C:\Users\Alice\AppData\Local".into()),
        xdg_state_home: Some(r"C:\xdg\state".into()),
        xdg_cache_home: Some(r"C:\xdg\cache".into()),
        ..Default::default()
    };
    let cfg_xdg = resolve_config(&base_args, &env_xdg, Some("UTC")).unwrap();
    assert_eq!(
        cfg_xdg.state_root,
        PathBuf::from(r"C:\Users\Alice\AppData\Local\paolino\zapfast\data")
    );
    assert_eq!(
        cfg_xdg.cache_dir,
        PathBuf::from(r"C:\Users\Alice\AppData\Local\paolino\zapfast\cache")
    );

    // 3. ZAPFAST_* env vars override defaults; empty env values count as unset.
    #[allow(clippy::needless_update)]
    let env_empty = EnvConfig {
        local_app_data: Some(r"C:\Users\Alice\AppData\Local".into()),
        zapfast_account: Some(String::new()),
        zapfast_state_dir: Some(String::new()),
        zapfast_cache_dir: Some(String::new()),
        zapfast_timezone: Some(String::new()),
        ..Default::default()
    };
    let cfg_empty = resolve_config(&base_args, &env_empty, Some("Europe/London")).unwrap();
    assert_eq!(cfg_empty.account, "1");
    assert_eq!(
        cfg_empty.state_root,
        PathBuf::from(r"C:\Users\Alice\AppData\Local\paolino\zapfast\data")
    );
    assert_eq!(
        cfg_empty.cache_dir,
        PathBuf::from(r"C:\Users\Alice\AppData\Local\paolino\zapfast\cache")
    );
    assert_eq!(cfg_empty.timezone, chrono_tz::Europe::London);

    let env_set = EnvConfig {
        local_app_data: Some(r"C:\Users\Alice\AppData\Local".into()),
        zapfast_account: Some("work_2".into()),
        zapfast_state_dir: Some(r"D:\env-state".into()),
        zapfast_cache_dir: Some(r"D:\env-cache".into()),
        ..Default::default()
    };
    let cfg_env = resolve_config(&base_args, &env_set, Some("UTC")).unwrap();
    assert_eq!(cfg_env.account, "work_2");
    assert_eq!(cfg_env.state_root, PathBuf::from(r"D:\env-state"));
    assert_eq!(
        cfg_env.account_state_dir,
        PathBuf::from(r"D:\env-state\accounts\work_2")
    );
    assert_eq!(cfg_env.cache_dir, PathBuf::from(r"D:\env-cache"));

    // 4. CLI options override env vars.
    let cli_args = match parse_args(&s(&[
        "--chats",
        "--account",
        "personal",
        "--state-dir",
        r"E:\cli-state",
        "--cache-dir",
        r"E:\cli-cache",
    ])) {
        ParseOutcome::Args(a) => a,
        other => panic!("{other:?}"),
    };
    let cfg_cli = resolve_config(&cli_args, &env_set, Some("UTC")).unwrap();
    assert_eq!(cfg_cli.account, "personal");
    assert_eq!(cfg_cli.state_root, PathBuf::from(r"E:\cli-state"));
    assert_eq!(
        cfg_cli.account_state_dir,
        PathBuf::from(r"E:\cli-state\accounts\personal")
    );
    assert_eq!(cfg_cli.cache_dir, PathBuf::from(r"E:\cli-cache"));

    // 5. Missing LocalAppData returns an error when state/cache dir is not overridden.
    let env_no_lad = EnvConfig {
        local_app_data: None,
        ..Default::default()
    };
    let err_state = resolve_config(&base_args, &env_no_lad, Some("UTC")).unwrap_err();
    assert!(err_state.contains("AppData"), "got: {err_state}");

    let env_no_lad_cache = EnvConfig {
        local_app_data: None,
        zapfast_state_dir: Some(r"D:\env-state".into()),
        ..Default::default()
    };
    let err_cache = resolve_config(&base_args, &env_no_lad_cache, Some("UTC")).unwrap_err();
    assert!(err_cache.contains("AppData"), "got: {err_cache}");
}

#[test]
fn test_timezone_resolution_and_formatting() {
    // Precedence: CLI > env > system > UTC.
    assert_eq!(
        resolve_timezone(
            Some("America/New_York"),
            Some("Europe/Berlin"),
            Some("Asia/Tokyo")
        ),
        Ok(chrono_tz::America::New_York)
    );
    assert_eq!(
        resolve_timezone(None, Some("Europe/Berlin"), Some("Asia/Tokyo")),
        Ok(chrono_tz::Europe::Berlin)
    );
    assert_eq!(
        resolve_timezone(None, Some(""), Some("Asia/Tokyo")),
        Ok(chrono_tz::Asia::Tokyo)
    );
    assert_eq!(
        resolve_timezone(None, None, Some("Asia/Tokyo")),
        Ok(chrono_tz::Asia::Tokyo)
    );
    // Unavailable or unparseable system timezone falls back to UTC.
    assert_eq!(resolve_timezone(None, None, None), Ok(chrono_tz::UTC));
    assert_eq!(
        resolve_timezone(None, None, Some("Not/A_Zone")),
        Ok(chrono_tz::UTC)
    );
    // Invalid explicit CLI or env value is an error.
    assert!(resolve_timezone(Some("Mars/Olympus"), None, Some("UTC")).is_err());
    assert!(resolve_timezone(None, Some("Mars/Olympus"), Some("UTC")).is_err());

    // Formatting respects the passed timezone (1735000000 = 2024-12-24 00:26:40 UTC).
    assert_eq!(fmt_ts(1735000000.0, chrono_tz::UTC), "2024-12-24 00:26");
    assert_eq!(fmt_ts(1735000000.0, Madrid), "2024-12-24 01:26");
    assert_eq!(
        fmt_ts(1735000000.0, chrono_tz::America::New_York),
        "2024-12-23 19:26"
    );
}

#[test]
fn test_sqlcipher_live_wal_unchanged_and_visible() {
    let dir = TestTempDir::new("wal-live");
    let db_path = dir.path().join(DB_NAME);
    let key = Zeroizing::new(INVENTED_KEY_HEX.to_string());

    let writer = Connection::open(&db_path).expect("open writer");
    create_encrypted_schema(&writer, INVENTED_KEY_HEX);
    writer
        .execute_batch(
            "PRAGMA wal_autocheckpoint = 0;
             INSERT INTO chats VALUES ('c1', 'Family', 'group', 1735000000);
             INSERT INTO contacts VALUES ('u1', 'Maria', NULL, NULL);
             INSERT INTO messages VALUES ('c1', 'u1', NULL, 0, 1735000000, '{\"kind\":\"text\",\"text\":\"Hello WAL\"}');",
        )
        .expect("insert WAL data");

    // Keep writer open so -wal and -shm are live!
    let wal_path = dir.path().join("archive.db-wal");
    let shm_path = dir.path().join("archive.db-shm");
    assert!(wal_path.exists(), "expected live -wal file");
    assert!(shm_path.exists(), "expected live -shm file");

    let before_db = hash_if_exists(&db_path);
    let before_wal = hash_if_exists(&wal_path);

    let args = match parse_args(&s(&["--chat", "family"])) {
        ParseOutcome::Args(a) => a,
        other => panic!("unexpected parse outcome: {other:?}"),
    };
    let mut out = Vec::new();
    let route = run_command(
        &args,
        None,
        None,
        Madrid,
        dir.path(),
        dir.path(),
        &key,
        &mut out,
    )
    .expect("run_command on live WAL");

    let after_db = hash_if_exists(&db_path);
    let after_wal = hash_if_exists(&wal_path);

    assert_eq!(before_db, after_db, "archive.db must not be modified");
    assert_eq!(before_wal, after_wal, "archive.db-wal must not be modified");

    let text = String::from_utf8(out).expect("utf8 output");
    assert!(text.contains("Family — 1 messages"), "got: {text}");
    assert!(text.contains("Maria: Hello WAL"), "got: {text}");
    assert_eq!(
        route,
        OpenRoute::Direct,
        "live WAL with existing -shm should succeed via Direct route"
    );

    drop(writer);
}

#[test]
fn test_sqlcipher_no_wal_shm_files_unchanged() {
    let dir = TestTempDir::new("no-wal");
    let db_path = dir.path().join(DB_NAME);
    let key = Zeroizing::new(INVENTED_KEY_HEX.to_string());

    {
        let writer = Connection::open(&db_path).expect("open writer");
        create_encrypted_schema(&writer, INVENTED_KEY_HEX);
        writer
            .execute_batch(
                "INSERT INTO chats VALUES ('c1', 'Work', 'direct', 1735000000);
                 INSERT INTO messages VALUES ('c1', 'u1', 'Lucas', 0, 1735000000, 'Checkpointed message');",
            )
            .expect("insert data");
    }
    let wal_path = dir.path().join("archive.db-wal");
    let shm_path = dir.path().join("archive.db-shm");
    assert!(!wal_path.exists(), "expected no -wal after clean close");
    assert!(!shm_path.exists(), "expected no -shm after clean close");

    let before_db = hash_if_exists(&db_path);

    let args = match parse_args(&s(&["--chats"])) {
        ParseOutcome::Args(a) => a,
        other => panic!("unexpected parse outcome: {other:?}"),
    };
    let mut out = Vec::new();
    let route = run_command(
        &args,
        None,
        None,
        Madrid,
        dir.path(),
        dir.path(),
        &key,
        &mut out,
    )
    .expect("run_command without -wal/-shm");

    assert_eq!(route, OpenRoute::Copy);
    assert_eq!(before_db, hash_if_exists(&db_path), "archive.db unchanged");
    assert!(
        !wal_path.exists(),
        "must not create -wal next to source archive"
    );
    assert!(
        !shm_path.exists(),
        "must not create -shm next to source archive"
    );

    let text = String::from_utf8(out).expect("utf8 output");
    assert!(text.contains("Work"), "got: {text}");
    assert!(text.contains("direct"), "got: {text}");
}

#[cfg(unix)]
#[test]
fn test_sqlcipher_readonly_dir_triggers_copy_fallback_with_zero_writes() {
    let dir = TestTempDir::new("ro-fallback");
    let db_path = dir.path().join(DB_NAME);
    let key = Zeroizing::new(INVENTED_KEY_HEX.to_string());

    {
        let writer = Connection::open(&db_path).expect("open writer");
        create_encrypted_schema(&writer, INVENTED_KEY_HEX);
        writer
            .execute_batch(
                "INSERT INTO chats VALUES ('c1', 'ReadOnly', 'direct', 1735000000);
                 INSERT INTO messages VALUES ('c1', 'u1', 'Eve', 0, 1735000000, 'Zero writes');",
            )
            .expect("insert data");
    }

    let before_db = hash_if_exists(&db_path);
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o400)).unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();

    let args = match parse_args(&s(&["--chat", "ReadOnly"])) {
        ParseOutcome::Args(a) => a,
        other => panic!("unexpected parse outcome: {other:?}"),
    };
    let mut out = Vec::new();
    let route_res = run_command(
        &args,
        None,
        None,
        Madrid,
        dir.path(),
        dir.path(),
        &key,
        &mut out,
    );

    // Restore permissions so TestTempDir::drop can clean up.
    let _ = fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700));
    let _ = fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600));

    let route = route_res.expect("copy fallback should succeed on read-only dir");
    assert_eq!(route, OpenRoute::Copy);
    assert_eq!(before_db, hash_if_exists(&db_path));
    assert!(!dir.path().join("archive.db-wal").exists());
    assert!(!dir.path().join("archive.db-shm").exists());
    let text = String::from_utf8(out).expect("utf8 output");
    assert!(text.contains("Eve: Zero writes"), "got: {text}");
}

#[test]
fn test_sqlcipher_wrong_key_and_missing_db() {
    let dir = TestTempDir::new("wrong-key");
    let db_path = dir.path().join(DB_NAME);
    let wrong_key = Zeroizing::new(WRONG_KEY_HEX.to_string());

    // Missing archive.db
    let args = match parse_args(&s(&["--chats"])) {
        ParseOutcome::Args(a) => a,
        _ => unreachable!(),
    };
    let mut out = Vec::new();
    let err = run_command(
        &args,
        None,
        None,
        Madrid,
        dir.path(),
        dir.path(),
        &wrong_key,
        &mut out,
    )
    .expect_err("missing archive.db should fail");
    match err {
        AppError::Fail(msg) => {
            assert!(msg.contains("archive.db not found"), "got: {msg}");
            assert!(msg.contains("--state-dir"), "got: {msg}");
            assert!(msg.contains("--account"), "got: {msg}");
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // Create DB with INVENTED_KEY_HEX, try opening with WRONG_KEY_HEX.
    {
        let writer = Connection::open(&db_path).expect("open writer");
        create_encrypted_schema(&writer, INVENTED_KEY_HEX);
    }
    let res = with_archive(dir.path(), &wrong_key, |conn| {
        let mut stmt = conn.prepare("SELECT count(*) FROM chats")?;
        let n: i64 = stmt.query_row([], |r| r.get(0))?;
        Ok::<i64, crate::db::QueryError<()>>(n)
    });
    match res {
        Err(Err(crate::db::DbError::Sqlite(msg))) => {
            assert!(
                !msg.contains(WRONG_KEY_HEX),
                "key must never appear in error"
            );
            assert!(
                msg.contains("does not open this archive"),
                "expected wrong-key hint, got: {msg}"
            );
        }
        other => panic!("expected Sqlite error on wrong key, got {other:?}"),
    }
}

#[test]
fn test_attachments_extract_and_search_parity() {
    let dir = TestTempDir::new("e2e");
    let db_path = dir.path().join(DB_NAME);
    let cache_dir = dir.path().join("fake-cache");
    let outside_dir = dir.path().join("outside");
    let dest_dir = dir.path().join("dest");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let in_cache_file = cache_dir.join("doc1.pdf");
    let outside_file = outside_dir.join("secret.txt");
    fs::write(&in_cache_file, b"PDFDATA").unwrap();
    fs::write(&outside_file, b"OUTSIDE").unwrap();

    let key = Zeroizing::new(INVENTED_KEY_HEX.to_string());
    {
        let writer = Connection::open(&db_path).expect("open writer");
        create_encrypted_schema(&writer, INVENTED_KEY_HEX);
        let in_cache_json = serde_json::to_string(&in_cache_file.display().to_string()).unwrap();
        let outside_json = serde_json::to_string(&outside_file.display().to_string()).unwrap();
        let j1 = format!(
            r#"{{"kind":"document","file_name":"report.pdf","pages":3,"secret_key":"HIDE","media":{{"path":{in_cache_json}}}}}"#
        );
        let j2 = format!(
            r#"{{"kind":"document","file_name":"report.pdf","media":{{"path":{in_cache_json}}}}}"#
        );
        let j3 = format!(
            r#"{{"kind":"document","file_name":"outside.txt","media":{{"path":{outside_json}}}}}"#
        );
        let j4 = r#"{"kind":"revoked"}"#;
        writer
            .execute(
                "INSERT INTO chats VALUES ('c1', 'Project', 'group', 1735000300)",
                [],
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO messages VALUES ('c1', 'u1', 'Eve', 0, 1735000100, ?1)",
                [j1],
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO messages VALUES ('c1', 'u1', 'Eve', 0, 1735000200, ?1)",
                [j2],
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO messages VALUES ('c1', 'u1', 'Eve', 0, 1735000250, ?1)",
                [j3],
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO messages VALUES ('c1', 'u1', 'Eve', 0, 1735000260, ?1)",
                [j4],
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO messages VALUES ('c1', 'u1', 'Eve', 0, 1735000300, '{\"kind\":\"text\",\"text\":\"hello world\"}')",
                [],
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO messages VALUES ('c1', 'u1', 'Eve', 0, 1735000305, '{\"kind\":\"text\",\"text\":\"another world\"}')",
                [],
            )
            .unwrap();
    }

    // --attachments --chat Project --extract <dest_dir>
    let args = match parse_args(&s(&[
        "--attachments",
        "--chat",
        "project",
        "--extract",
        dest_dir.to_str().unwrap(),
    ])) {
        ParseOutcome::Args(a) => a,
        other => panic!("{other:?}"),
    };
    let mut out = Vec::new();
    run_command(
        &args,
        None,
        None,
        Madrid,
        dir.path(),
        &cache_dir,
        &key,
        &mut out,
    )
    .expect("attachments");
    let text = String::from_utf8(out).unwrap();
    assert!(!text.contains("HIDE"), "sensitive key must be omitted");
    assert!(text.contains("pages=3"), "scalar metadata shown: {text}");
    assert!(text.contains("copied: report.pdf"), "got: {text}");
    assert!(text.contains("copied: report (2).pdf"), "got: {text}");
    assert!(
        text.contains("not downloaded:"),
        "outside file rejected: {text}"
    );
    assert!(
        text.contains("2 copied, 1 not downloaded."),
        "revoked skipped: {text}"
    );

    #[cfg(unix)]
    {
        let dir_mode = fs::metadata(&dest_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        let f1_mode = fs::metadata(dest_dir.join("report.pdf"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(f1_mode, 0o600);
    }
    assert_eq!(fs::read(dest_dir.join("report.pdf")).unwrap(), b"PDFDATA");
    assert_eq!(
        fs::read(dest_dir.join("report (2).pdf")).unwrap(),
        b"PDFDATA"
    );

    // --search repeats day header for each hit (print_messages called once per hit).
    let b_args = match parse_args(&s(&["--search", "world"])) {
        ParseOutcome::Args(a) => a,
        other => panic!("{other:?}"),
    };
    let mut b_out = Vec::new();
    run_command(
        &b_args,
        None,
        None,
        Madrid,
        dir.path(),
        &cache_dir,
        &key,
        &mut b_out,
    )
    .expect("search");
    let b_text = String::from_utf8(b_out).unwrap();
    let header_count = b_text.matches("── 2024-12-24 ──").count();
    assert_eq!(header_count, 2, "day header repeated per hit: {b_text}");
}

#[cfg(feature = "test-hooks")]
#[test]
fn test_hooks_dir_override() {
    let args = match parse_args(&s(&["--chats"])) {
        ParseOutcome::Args(a) => a,
        other => panic!("{other:?}"),
    };
    let env = EnvConfig {
        home: Some("/tmp/fake-home".into()),
        local_app_data: Some(r"C:\fake-local".into()),
        zfr_test_dir: Some("/tmp/custom-test-archive".into()),
        ..Default::default()
    };
    let cfg = resolve_config(&args, &env, Some("UTC")).unwrap();
    assert_eq!(
        cfg.account_state_dir,
        PathBuf::from("/tmp/custom-test-archive")
    );
}

#[test]
fn test_strip_controls_redaction_and_clean_line() {
    // Line ending normalization and C0/DEL/C1 handling.
    assert_eq!(
        strip_controls("a\r\nb\rc\u{0085}d\u{2028}e\u{2029}f\x0bg\x0ch"),
        "a\nb\nc\nd\ne\nf\ng\nh"
    );
    assert_eq!(
        strip_controls("keep\n\tand\x1b[31mred\x00\x7f\u{009b}end"),
        "keep\n\tand [31mred   end"
    );
    // Invisible / bidi evasion chars removed; ZWJ, ZWNJ, variation selectors kept.
    let evasive = "a\u{00AD}\u{200B}\u{200E}\u{200F}\u{061C}\u{202A}\u{202E}\u{2060}\u{2064}\u{2066}\u{2069}\u{FEFF}\u{180E}b\u{200C}\u{200D}\u{FE0F}c";
    assert_eq!(strip_controls(evasive), "ab\u{200C}\u{200D}\u{FE0F}c");
    // clean_line flattens \n and \t.
    assert_eq!(
        clean_line("line1\r\n\tline2\x1b]0;title\x07"),
        "line1  line2 ]0;title "
    );

    // Number split by U+200B is redacted.
    assert_eq!(
        clean("Call +34\u{200B}612\u{200B}345\u{200B}678"),
        "Call [redacted number]"
    );
    assert_eq!(
        clean("Num 612\u{200B}345\u{200B}678"),
        "Num [redacted number]"
    );

    // Expanded JID patterns (case-insensitive, trailing \b).
    assert_eq!(
        clean("A@S.WHATSAPP.NET b@G.US c@HOSTED.LID d@hosted e@LID f@c.us"),
        "[redacted] [redacted] [redacted] [redacted] [redacted] [redacted]"
    );
    assert_eq!(
        clean("status@broadcast 120363_12:34@newsletter 99-1.2@bot 12@call 34@msgr 56@interop"),
        "[redacted] [redacted] [redacted] [redacted] [redacted] [redacted]"
    );
    assert_eq!(
        clean("user@lidbar user@example.com"),
        "user@lidbar user@example.com"
    );

    // Expanded phone number patterns.
    assert_eq!(clean("+(49) 30/123456"), "[redacted number]");
    assert_eq!(clean("+1 (555) 123\u{2013}4567"), "[redacted number]");
    assert_eq!(clean("(+34) 612-345-678"), "[redacted number]");
    assert_eq!(clean("(555) 123-4567"), "[redacted number]");
    assert_eq!(
        clean("555.123.4567 and 612.345.678"),
        "[redacted number] and [redacted number]"
    );
    assert_eq!(clean("06.12.34.56.78"), "[redacted number]");
    assert_eq!(clean("612\u{2010}345\u{2015}678"), "[redacted number]");

    // Must NOT redact common non-phone tokens.
    for safe in [
        "1.5",
        "v1.2.3",
        "10:30",
        "192.168.1.10",
        "12.50 EUR",
        "(2026)",
    ] {
        assert_eq!(clean(safe), safe, "should not redact {safe:?}");
        assert_eq!(redact(safe), safe, "redact should not alter {safe:?}");
    }
}

#[test]
fn test_sender_label_strips_controls_before_redaction_check() {
    let mut names = HashMap::new();
    names.insert(SqlVal::Text("u1".into()), "Alice\u{200E}".into());
    names.insert(SqlVal::Text("u2".into()), "+34\u{200B}600 111 222".into());

    let mk = |sender: &str, sender_name: Option<&str>| MessageRow {
        chat: SqlVal::Text("c1".into()),
        sender: SqlVal::Text(sender.into()),
        sender_name: sender_name.map(str::to_string),
        from_me: false,
        timestamp: 0.0,
        content: None,
        raw: None,
    };

    // Stray U+200E does not turn a valid name into "Unknown".
    assert_eq!(sender_label(&mk("u3", Some("Bob\u{200E}")), &names), "Bob");
    assert_eq!(sender_label(&mk("u1", None), &names), "Alice");
    // Phone split by U+200B is still caught and becomes "Unknown".
    assert_eq!(sender_label(&mk("u2", None), &names), "Unknown");
}

#[test]
fn test_cli_blocks_terminal_escapes_and_finds_captions_and_extracts_long_cjk() {
    let dir = TestTempDir::new("security-captions-cjk");
    let db_path = dir.path().join(DB_NAME);
    let cache_dir = dir.path().join("cache");
    let dest_dir = dir.path().join("dest");
    fs::create_dir_all(&cache_dir).unwrap();

    let cjk_cached = cache_dir.join("cached.pdf");
    fs::write(&cjk_cached, b"CJKPDF").unwrap();
    let long_cjk_name = format!("{}.pdf", "日本語ファイル名".repeat(15)); // 120 chars, 360 bytes

    let key = Zeroizing::new(INVENTED_KEY_HEX.to_string());
    {
        let writer = Connection::open(&db_path).unwrap();
        create_encrypted_schema(&writer, INVENTED_KEY_HEX);
        writer
            .execute(
                "INSERT INTO chats VALUES ('c1', ?1, 'group', 1735000400)",
                ["Chat\x1b]0;pwn\x07Name\nExtra"],
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO messages VALUES ('c1', 'u1', 'Eve', 0, 1735000100, ?1)",
                [r#"{"kind":"text","text":"Hello \u001b[31mred\u001b[0m \u001b]2;osc\u0007 world"}"#],
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO messages VALUES ('c1', 'u1', 'Eve', 0, 1735000200, ?1)",
                [r#"{"kind":"image","caption":"Sunset over Pyrenees"}"#],
            )
            .unwrap();
        let cjk_cached_json = serde_json::to_string(&cjk_cached.display().to_string()).unwrap();
        writer
            .execute(
                "INSERT INTO messages VALUES ('c1', 'u1', 'Eve', 0, 1735000250, ?1)",
                [format!(
                    r#"{{"kind":"document","file_name":"{}","caption":"Quarterly report","media":{{"path":{cjk_cached_json}}}}}"#,
                    long_cjk_name
                )],
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO messages VALUES ('c1', 'u1', 'Eve', 0, 1735000300, ?1)",
                [r#"{"kind":"document","file_name":"bad\u001b[2Jname.pdf"}"#],
            )
            .unwrap();
        writer
            .execute(
                "INSERT INTO messages VALUES ('c1', 'u1', 'Eve', 0, 1735000350, ?1)",
                [r#"{"kind":"poll","question":"Friday dinner?"}"#],
            )
            .unwrap();
    }

    // 1. --chat output contains no ESC or BEL.
    let chat_args = match parse_args(&s(&["--chat", "Chat"])) {
        ParseOutcome::Args(a) => a,
        other => panic!("{other:?}"),
    };
    let mut out = Vec::new();
    run_command(
        &chat_args,
        None,
        None,
        Madrid,
        dir.path(),
        &cache_dir,
        &key,
        &mut out,
    )
    .unwrap();
    let chat_text = String::from_utf8(out).unwrap();
    assert!(!chat_text.contains('\x1b'), "ESC leaked: {chat_text:?}");
    assert!(!chat_text.contains('\x07'), "BEL leaked: {chat_text:?}");
    assert!(
        chat_text.contains("[image] Sunset over Pyrenees"),
        "got: {chat_text}"
    );
    assert!(
        chat_text.contains("[poll] Friday dinner?"),
        "got: {chat_text}"
    );

    // 2. --search finds image caption and document caption.
    let search_args = match parse_args(&s(&["--search", "Pyrenees"])) {
        ParseOutcome::Args(a) => a,
        other => panic!("{other:?}"),
    };
    let mut s_out = Vec::new();
    run_command(
        &search_args,
        None,
        None,
        Madrid,
        dir.path(),
        &cache_dir,
        &key,
        &mut s_out,
    )
    .unwrap();
    let s_text = String::from_utf8(s_out).unwrap();
    assert!(
        s_text.contains("[image] Sunset over Pyrenees"),
        "got: {s_text}"
    );
    assert!(!s_text.contains('\x1b'), "ESC leaked in search: {s_text:?}");

    // 3. --attachments --extract extracts long CJK filename without NAME_MAX failure and leaks no ESC.
    let att_args = match parse_args(&s(&[
        "--attachments",
        "--chat",
        "Chat",
        "--extract",
        dest_dir.to_str().unwrap(),
    ])) {
        ParseOutcome::Args(a) => a,
        other => panic!("{other:?}"),
    };
    let mut a_out = Vec::new();
    run_command(
        &att_args,
        None,
        None,
        Madrid,
        dir.path(),
        &cache_dir,
        &key,
        &mut a_out,
    )
    .unwrap();
    let a_text = String::from_utf8(a_out).unwrap();
    assert!(
        !a_text.contains('\x1b'),
        "ESC leaked in attachments: {a_text:?}"
    );
    assert!(a_text.contains("1 copied"), "got: {a_text}");
    let extracted_files: Vec<_> = fs::read_dir(&dest_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(extracted_files.len(), 1);
    assert!(extracted_files[0].len() <= 255);
    assert!(extracted_files[0].ends_with(".pdf"));
}

#[test]
fn test_json_linear_parse_string_and_big_object() {
    // 200 KB non-ASCII string must parse linearly and quickly.
    let payload = "é".repeat(100_000); // 200 KB UTF-8
    let raw = format!(r#"{{"msg":"{payload}"}}"#);
    let start = std::time::Instant::now();
    let val = parse_json(&raw).expect("valid 200KB non-ASCII JSON");
    let elapsed = start.elapsed();
    assert_eq!(
        val.get("msg").and_then(PyJson::as_str),
        Some(payload.as_str())
    );
    assert!(
        elapsed.as_secs() < 2,
        "parse_string took too long: {elapsed:?}"
    );

    // Big object (>32 keys) with duplicate key preserves first-position / last-value semantics.
    let mut parts = Vec::new();
    for i in 0..200 {
        parts.push(format!(r#""k{i}":{i}"#));
    }
    parts.push(r#""k5":9999"#.to_string());
    let big_json = format!("{{{}}}", parts.join(","));
    let big_obj = parse_json(&big_json).expect("valid big object");
    let entries = big_obj.as_object().unwrap();
    assert_eq!(entries.len(), 200);
    assert_eq!(entries[5].0, "k5");
    assert_eq!(entries[5].1, PyJson::Int("9999".to_string()));
}

#[test]
fn test_content_text_captions_document_and_poll() {
    assert_eq!(
        content_text(r#"{"kind":"image","caption":"some caption"}"#),
        "[image] some caption"
    );
    assert_eq!(
        content_text(r#"{"kind":"document","file_name":"report.pdf"}"#),
        "[document] report.pdf"
    );
    assert_eq!(
        content_text(r#"{"kind":"document","file_name":"report.pdf","caption":"Q4 summary"}"#),
        "[document] report.pdf: Q4 summary"
    );
    assert_eq!(
        content_text(r#"{"kind":"poll","question":"Pizza or sushi?"}"#),
        "[poll] Pizza or sushi?"
    );
    assert_eq!(content_text(r#"{"caption":"orphan"}"#), "[message] orphan");
}

#[test]
fn test_safe_name_byte_limits_for_cjk() {
    let long_cjk = format!("{}.{}", "漢".repeat(120), "字".repeat(20));
    let out = safe_name(&long_cjk);
    let (stem, ext) = crate::pytext::py_splitext(&out);
    assert!(stem.len() <= 200, "stem bytes = {}", stem.len());
    assert!(ext.len() <= 40, "ext bytes = {}", ext.len());
    assert!(out.len() <= 240, "total bytes = {}", out.len());
}

#[test]
fn test_start_of_day_midnight_dst_skip() {
    let santiago = chrono_tz::America::Santiago;
    let d_santiago = NaiveDate::from_ymd_opt(2024, 9, 8).unwrap();
    let sod_s = start_of_day(d_santiago, santiago).expect("Santiago DST skip");
    assert_eq!(
        sod_s.format("%Y-%m-%d %H:%M").to_string(),
        "2024-09-08 01:00"
    );
    let (s, u) = range_for_date_mode(true, None, d_santiago, santiago).unwrap();
    assert_eq!(u.unwrap() - s.unwrap(), 23 * 3600);
    assert!(range_for_date_mode(false, Some("2024-09-08"), d_santiago, santiago).is_ok());

    let cairo = chrono_tz::Africa::Cairo;
    let d_cairo = NaiveDate::from_ymd_opt(2024, 4, 26).unwrap();
    let sod_c = start_of_day(d_cairo, cairo).expect("Cairo DST skip");
    assert_eq!(
        sod_c.format("%Y-%m-%d %H:%M").to_string(),
        "2024-04-26 01:00"
    );
    let (sc, uc) = range_for_date_mode(true, None, d_cairo, cairo).unwrap();
    assert_eq!(uc.unwrap() - sc.unwrap(), 23 * 3600);
    assert!(range_for_date_mode(false, Some("2024-04-26"), d_cairo, cairo).is_ok());
}

#[test]
fn test_streaming_search_and_attachments_ordering_out_of_order_timestamps() {
    let dir = TestTempDir::new("stream-order");
    let db_path = dir.path().join(DB_NAME);
    let conn = Connection::open(&db_path).unwrap();
    create_encrypted_schema(&conn, INVENTED_KEY_HEX);
    conn.execute_batch(
        "INSERT INTO chats VALUES ('c1', 'Alpha', 'group', 300);
         INSERT INTO messages VALUES ('c1', 'u1', 'A', 0, 300, '{\"kind\":\"text\",\"text\":\"needle third\"}');
         INSERT INTO messages VALUES ('c1', 'u1', 'A', 0, 100, '{\"kind\":\"text\",\"text\":\"needle first\"}');
         INSERT INTO messages VALUES ('c1', 'u1', 'A', 0, 200, '{\"kind\":\"text\",\"text\":\"needle tie-1\"}');
         INSERT INTO messages VALUES ('c1', 'u1', 'A', 0, 200, '{\"kind\":\"text\",\"text\":\"needle tie-2\"}');
         INSERT INTO messages VALUES ('c1', 'u1', 'A', 0, 250, '{\"kind\":\"image\",\"file_name\":\"b.jpg\"}');
         INSERT INTO messages VALUES ('c1', 'u1', 'A', 0, 150, '{\"kind\":\"image\",\"file_name\":\"a.jpg\"}');",
    )
    .unwrap();

    let sr = query_search_messages(&conn, "needle", None, None, None)
        .ok()
        .expect("search should succeed");
    let texts: Vec<&str> = sr
        .hits
        .iter()
        .map(|r| r.content.as_deref().unwrap())
        .collect();
    assert_eq!(
        texts,
        vec![
            "needle first",
            "needle tie-1",
            "needle tie-2",
            "needle third"
        ]
    );

    let ar = query_attachments(&conn, None, None, None, None)
        .ok()
        .expect("attachments should succeed");
    let fnames: Vec<&str> = ar
        .hits
        .iter()
        .map(|(_, o)| o.get("file_name").unwrap().as_str().unwrap())
        .collect();
    assert_eq!(fnames, vec!["a.jpg", "b.jpg"]);
}

#[test]
fn test_norm_ascii_fast_path_matches_slow_path() {
    use unicode_normalization::{UnicodeNormalization, char::canonical_combining_class};

    let norm_slow = |text: &str| -> String {
        let stripped: String = text
            .nfkd()
            .filter(|&c| canonical_combining_class(c) == 0)
            .collect();
        let lower = stripped.to_lowercase();
        py_strip(&lower).to_string()
    };

    let samples = [
        "",
        "   ",
        "Hello World!",
        "\t\n\x0b\x0c\r ABC 123 \x1c\x1d\x1e\x1f",
        "\x0bMiddle\x0b",
        "MixedCase_0123456789-+=[]{}",
        "  leading and trailing  ",
        "\x00\x01\x02\x1b[31mRed\x7f",
        "Café Ñandú",
        "  A\u{0301}rbol  ",
    ];
    for s in samples {
        assert_eq!(norm(s), norm_slow(s), "mismatch on {s:?}");
    }
    // Every single ASCII code point individually and surrounded by letters.
    for b in 0u8..=127 {
        let c = b as char;
        let single = c.to_string();
        let wrapped = format!("{c}AbC{c}");
        assert_eq!(norm(&single), norm_slow(&single), "byte {b:#x}");
        assert_eq!(norm(&wrapped), norm_slow(&wrapped), "wrapped {b:#x}");
    }
}

#[test]
fn test_harden_process_runs_safely() {
    crate::platform::harden_process();
}

#[test]
fn test_invisible_characters_cannot_split_numbers_or_jids() {
    use crate::pytext::clean;
    for t in [
        "612\u{200D}345\u{200D}678",
        "612\u{200C}345\u{200C}678",
        "6\u{034F}12 34\u{034F}5 6\u{034F}78",
        "6\u{FE0F}\u{20E3}1\u{FE0F}\u{20E3}2345678",
    ] {
        let out = clean(&format!("a \u{e9} {t} b"));
        assert!(out.starts_with("a \u{e9} [redacted number]"), "{out:?}");
        assert!(out.ends_with(" b"), "{out:?}");
        assert!(!out.contains(|c: char| c.is_ascii_digit()), "{out:?}");
    }
    assert_eq!(clean("+34 612\u{FE0F}345\u{FE0F}678"), "[redacted number]");
    assert_eq!(clean("1234@l\u{200D}id"), "[redacted]");
    assert_eq!(clean("1234567@lid_x"), "[redacted]_x");
    assert_eq!(
        clean("1234567@lid\u{3067}\u{3059}"),
        "[redacted]\u{3067}\u{3059}"
    );
    // Emoji sequences survive.
    let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467} \u{2764}\u{FE0F}";
    assert_eq!(clean(family), family);
}

#[test]
fn test_chat_is_found_by_its_displayed_name() {
    let chats = vec![crate::commands::Chat {
        id: SqlVal::Int(1),
        name: "Ma\u{200B}ria\u{200F}".to_string(),
        kind: None,
        last: 1.0,
        n: 1,
    }];
    assert!(crate::commands::resolve_chat(&chats, "Maria").is_ok());
}

#[test]
fn test_is_windows_reserved_and_safe_name_chars() {
    for reserved in [
        "con",
        "CON",
        "NUL.txt",
        "com1.tar.gz",
        "aux ",
        "LPT\u{00B9}",
        "PRN",
        "CONIN$",
        "CONOUT$",
        "com\u{00B2}",
        "lpt\u{00B3}",
    ] {
        assert!(
            is_windows_reserved(reserved),
            "expected {reserved:?} to be reserved"
        );
    }
    for allowed in ["console.txt", "com10", "nulls", "mycon", "com", "lpt", ""] {
        assert!(
            !is_windows_reserved(allowed),
            "expected {allowed:?} not to be reserved"
        );
    }

    assert_eq!(safe_name("a:b?.pdf"), "a_b_.pdf");
    assert_eq!(safe_name("a<b|c*d\"e>f.txt"), "a_b_c_d_e_f.txt");
    #[cfg(windows)]
    assert_eq!(safe_name("CON.txt"), "_CON.txt");
}

#[test]
fn test_encode_sqlite_uri_path() {
    #[cfg(not(windows))]
    {
        assert_eq!(
            encode_sqlite_uri_path(Path::new("/tmp/a b/c#d%e?f/ñ/archive.db")),
            "/tmp/a b/c%23d%25e%3Ff/%C3%B1/archive.db"
        );
    }
    #[cfg(windows)]
    {
        assert_eq!(encode_sqlite_uri_path(Path::new(r"C:\a b\x")), "/C:/a b/x");
        assert_eq!(encode_sqlite_uri_path(Path::new(r"\\?\C:\x")), "/C:/x");
        assert_eq!(
            encode_sqlite_uri_path(Path::new(r"C:\dir\a#b%c?d\ñ\archive.db")),
            "/C:/dir/a%23b%25c%3Fd/%C3%B1/archive.db"
        );
    }
}

#[test]
fn test_sqlcipher_missing_tables_reports_unrecognized_layout() {
    let dir = TestTempDir::new("missing-tables");
    let db_path = dir.path().join(DB_NAME);
    let key = Zeroizing::new(INVENTED_KEY_HEX.to_string());

    {
        let writer = Connection::open(&db_path).expect("open writer");
        writer
            .execute_batch(&format!(
                "PRAGMA key = \"x'{INVENTED_KEY_HEX}'\";
                 CREATE TABLE unrelated (id INTEGER PRIMARY KEY);"
            ))
            .expect("create unrelated table");
    }

    let args = match parse_args(&s(&["--chats"])) {
        ParseOutcome::Args(a) => a,
        other => panic!("unexpected parse outcome: {other:?}"),
    };
    let mut out = Vec::new();
    let err = run_command(
        &args,
        None,
        None,
        Madrid,
        dir.path(),
        dir.path(),
        &key,
        &mut out,
    )
    .expect_err("missing tables should fail");

    match err {
        AppError::Fail(msg) => {
            assert!(
                msg.contains("archive layout is not recognized"),
                "expected layout error, got: {msg}"
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn test_sqlcipher_special_chars_in_path_opens_direct_with_live_writer() {
    let base = TestTempDir::new("special-path");
    let dir = base.path().join("dir with spaces # % ñ");
    fs::create_dir_all(&dir).expect("create special char dir");
    let db_path = dir.join(DB_NAME);
    let key = Zeroizing::new(INVENTED_KEY_HEX.to_string());

    let writer = Connection::open(&db_path).expect("open writer");
    create_encrypted_schema(&writer, INVENTED_KEY_HEX);
    writer
        .execute_batch(
            "PRAGMA wal_autocheckpoint = 0;
             INSERT INTO chats VALUES ('c1', 'Special', 'direct', 1735000000);
             INSERT INTO messages VALUES ('c1', 'u1', 'Ana', 0, 1735000000, '{\"kind\":\"text\",\"text\":\"Hello special path\"}');",
        )
        .expect("insert data");

    let args = match parse_args(&s(&["--chat", "Special"])) {
        ParseOutcome::Args(a) => a,
        other => panic!("unexpected parse outcome: {other:?}"),
    };
    let mut out = Vec::new();
    let route = run_command(&args, None, None, Madrid, &dir, &dir, &key, &mut out)
        .expect("run_command on special path");

    assert_eq!(route, OpenRoute::Direct);
    let text = String::from_utf8(out).expect("utf8 output");
    assert!(text.contains("Ana: Hello special path"), "got: {text}");

    drop(writer);
}

#[test]
fn test_query_attachments_reads_audio_fallback_from_messages_raw() {
    let dir = TestTempDir::new("query-att-raw");
    let db_path = dir.path().join(DB_NAME);

    let encode_ld = |field_num: u64, payload: &[u8], out: &mut Vec<u8>| {
        let mut v = (field_num << 3) | 2;
        loop {
            let mut b = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
        let mut len = payload.len() as u64;
        loop {
            let mut b = (len & 0x7F) as u8;
            len >>= 7;
            if len != 0 {
                b |= 0x80;
            }
            out.push(b);
            if len == 0 {
                break;
            }
        }
        out.extend_from_slice(payload);
    };

    let mut audio_proto = Vec::new();
    encode_ld(
        1,
        b"https://mmg.whatsapp.net/v/t62/db_synth",
        &mut audio_proto,
    );
    encode_ld(3, &[0x21u8; 32], &mut audio_proto);
    encode_ld(7, &[0x42u8; 32], &mut audio_proto);
    encode_ld(8, &[0x84u8; 32], &mut audio_proto);
    encode_ld(9, b"/v/t62/db_synth", &mut audio_proto);

    let mut raw_blob = Vec::new();
    encode_ld(2, &audio_proto, &mut raw_blob);

    let conn = Connection::open(&db_path).expect("open db");
    conn.execute_batch(&format!(
        "PRAGMA key = \"x'{INVENTED_KEY_HEX}'\";
         PRAGMA journal_mode = WAL;
         CREATE TABLE chats (id TEXT PRIMARY KEY, name TEXT, kind TEXT, last_activity INTEGER);
         CREATE TABLE contacts (id TEXT PRIMARY KEY, full_name TEXT, push_name TEXT, first_name TEXT);
         CREATE TABLE messages (chat TEXT, sender TEXT, sender_name TEXT, from_me INTEGER, timestamp INTEGER, content TEXT, raw BLOB);"
    ))
    .expect("create schema with raw");
    conn.execute(
        "INSERT INTO chats VALUES ('c1', 'AudioChat', 'direct', 1735000200)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO messages VALUES ('c1', 'u1', 'Bob', 0, 1735000100, ?1, ?2)",
        rusqlite::params![
            r#"{"kind":"audio","mimetype":"audio/ogg","media":{"path":"/local/only.ogg"}}"#,
            raw_blob.as_slice()
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO messages VALUES ('c1', 'u1', 'Bob', 0, 1735000150, ?1, ?2)",
        rusqlite::params![
            r#"{"kind":"image","media":{"path":"/local/only.jpg"}}"#,
            raw_blob.as_slice()
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO messages VALUES ('c1', 'u1', 'Bob', 0, 1735000200, ?1, NULL)",
        rusqlite::params![r#"{"kind":"audio","media":{"path":"/local/missing.ogg"}}"#],
    )
    .unwrap();

    let res = query_attachments(&conn, Some("AudioChat"), None, None, None)
        .ok()
        .expect("query_attachments should succeed");
    assert_eq!(res.hits.len(), 3);

    let rec0 =
        crate::media::extract_media_record_with_raw(&res.hits[0].1, res.hits[0].0.raw.as_deref());
    assert_eq!(rec0.direct_path.as_deref(), Some("/v/t62/db_synth"));
    assert!(rec0.raw_candidates.contains(&[0x42u8; 32]));
    assert_eq!(rec0.raw_candidates.len(), 3);

    let rec1 =
        crate::media::extract_media_record_with_raw(&res.hits[1].1, res.hits[1].0.raw.as_deref());
    assert_eq!(rec1.direct_path.as_deref(), Some("/v/t62/db_synth"));
    assert!(rec1.raw_candidates.contains(&[0x42u8; 32]));

    let rec2 =
        crate::media::extract_media_record_with_raw(&res.hits[2].1, res.hits[2].0.raw.as_deref());
    assert!(rec2.direct_path.is_none());
    assert!(rec2.raw_candidates.is_empty());
}

#[test]
fn test_account_auto_detection() {
    use crate::config::{ConfigOpts, resolve_config_opts};

    let base = TestTempDir::new("autodetect");
    let state_root = base.path().join("state");
    let accounts_dir = state_root.join("accounts");
    fs::create_dir_all(accounts_dir.join("work_2")).unwrap();
    fs::write(accounts_dir.join("work_2").join(DB_NAME), b"").unwrap();
    // Invalid account ID directory and empty account directory are ignored.
    fs::create_dir_all(accounts_dir.join("bad id")).unwrap();
    fs::write(accounts_dir.join("bad id").join(DB_NAME), b"").unwrap();
    fs::create_dir_all(accounts_dir.join("empty_acc")).unwrap();

    let base_env = EnvConfig {
        zapfast_state_dir: Some(state_root.to_string_lossy().into_owned()),
        zapfast_cache_dir: Some(base.path().join("cache").to_string_lossy().into_owned()),
        ..Default::default()
    };

    // 1. Neither --account nor ZAPFAST_ACCOUNT set; account 1 missing; exactly one valid other exists.
    let cfg = resolve_config_opts(&ConfigOpts::default(), &base_env, Some("UTC")).unwrap();
    assert_eq!(cfg.account, "work_2");
    assert_eq!(cfg.account_state_dir, accounts_dir.join("work_2"));

    // 2. Explicit --account is never overridden.
    let explicit_opts = ConfigOpts {
        account: Some("custom".to_string()),
        ..Default::default()
    };
    let cfg_explicit = resolve_config_opts(&explicit_opts, &base_env, Some("UTC")).unwrap();
    assert_eq!(cfg_explicit.account, "custom");

    // 3. Explicit ZAPFAST_ACCOUNT is never overridden.
    let mut env_acc = base_env.clone();
    env_acc.zapfast_account = Some("env_only".to_string());
    let cfg_env = resolve_config_opts(&ConfigOpts::default(), &env_acc, Some("UTC")).unwrap();
    assert_eq!(cfg_env.account, "env_only");

    // 4. Two other valid accounts with archive.db -> stay on default "1" (ambiguous).
    fs::create_dir_all(accounts_dir.join("personal")).unwrap();
    fs::write(accounts_dir.join("personal").join(DB_NAME), b"").unwrap();
    let cfg_multi = resolve_config_opts(&ConfigOpts::default(), &base_env, Some("UTC")).unwrap();
    assert_eq!(cfg_multi.account, "1");

    // 5. Account "1" exists alongside another account -> use "1".
    fs::remove_dir_all(accounts_dir.join("personal")).unwrap();
    fs::create_dir_all(accounts_dir.join("1")).unwrap();
    fs::write(accounts_dir.join("1").join(DB_NAME), b"").unwrap();
    let cfg_default = resolve_config_opts(&ConfigOpts::default(), &base_env, Some("UTC")).unwrap();
    assert_eq!(cfg_default.account, "1");
}

#[test]
fn test_missing_archive_messages_cli_and_mcp() {
    use crate::config::{ResolvedConfig, missing_archive_message};

    let base = TestTempDir::new("missing-msgs");
    let missing_root = base.path().join("no-zapfast");
    let cache = base.path().join("cache");

    // (a) State root does not exist.
    let cfg_a = ResolvedConfig {
        account: "1".to_string(),
        state_root: missing_root.clone(),
        account_state_dir: missing_root.join("accounts").join("1"),
        cache_dir: cache.clone(),
        timezone: chrono_tz::UTC,
    };
    let cli_a = missing_archive_message(&cfg_a, true);
    let mcp_a = missing_archive_message(&cfg_a, false);
    for msg in [&cli_a, &mcp_a] {
        assert!(msg.contains("archive.db not found"), "got: {msg}");
        assert!(msg.contains("ZapFast data not found"), "got: {msg}");
        assert!(msg.contains("install ZapFast"), "got: {msg}");
        assert!(msg.contains("same user"), "got: {msg}");
    }
    assert!(
        cli_a.contains(&missing_root.to_string_lossy().into_owned()),
        "CLI should show path: {cli_a}"
    );
    assert!(
        !mcp_a.contains(&missing_root.to_string_lossy().into_owned()),
        "MCP must omit local path: {mcp_a}"
    );

    // (b) Several accounts have archive.db.
    let multi_root = base.path().join("multi");
    fs::create_dir_all(multi_root.join("accounts").join("alpha")).unwrap();
    fs::write(multi_root.join("accounts").join("alpha").join(DB_NAME), b"").unwrap();
    fs::create_dir_all(multi_root.join("accounts").join("beta")).unwrap();
    fs::write(multi_root.join("accounts").join("beta").join(DB_NAME), b"").unwrap();
    let cfg_b = ResolvedConfig {
        account: "1".to_string(),
        state_root: multi_root.clone(),
        account_state_dir: multi_root.join("accounts").join("1"),
        cache_dir: cache.clone(),
        timezone: chrono_tz::UTC,
    };
    let cli_b = missing_archive_message(&cfg_b, true);
    let mcp_b = missing_archive_message(&cfg_b, false);
    for msg in [&cli_b, &mcp_b] {
        assert!(msg.contains("archive.db not found"), "got: {msg}");
        assert!(msg.contains("alpha"), "got: {msg}");
        assert!(msg.contains("beta"), "got: {msg}");
        assert!(msg.contains("--account"), "got: {msg}");
        assert!(
            !msg.contains(&multi_root.to_string_lossy().into_owned()),
            "unexpected path: {msg}"
        );
    }

    // (c) State root exists, no archive yet.
    let empty_root = base.path().join("empty-root");
    fs::create_dir_all(&empty_root).unwrap();
    let cfg_c = ResolvedConfig {
        account: "1".to_string(),
        state_root: empty_root.clone(),
        account_state_dir: empty_root.join("accounts").join("1"),
        cache_dir: cache,
        timezone: chrono_tz::UTC,
    };
    let cli_c = missing_archive_message(&cfg_c, true);
    let mcp_c = missing_archive_message(&cfg_c, false);
    for msg in [&cli_c, &mcp_c] {
        assert!(msg.contains("archive.db not found"), "got: {msg}");
        assert!(msg.contains("no archive exists yet"), "got: {msg}");
        assert!(msg.contains("link an account"), "got: {msg}");
    }
    assert!(
        cli_c.contains(&cfg_c.account_state_dir.to_string_lossy().into_owned()),
        "CLI should show path: {cli_c}"
    );
    assert!(
        !mcp_c.contains(&empty_root.to_string_lossy().into_owned()),
        "MCP must omit local path: {mcp_c}"
    );
}

#[test]
fn test_keyring_error_messages_windows_and_linux() {
    use crate::keyring::KeyringError;

    // Windows messages for NoEntry, ReadFailed, CannotConnect.
    for err in [
        KeyringError::NoEntry,
        KeyringError::ReadFailed,
        KeyringError::CannotConnect,
    ] {
        let msg = err.message_for_platform(true);
        assert!(
            msg.contains("same Windows user who uses ZapFast"),
            "missing user hint in {err:?}: {msg}"
        );
        assert!(
            msg.contains("normal desktop session"),
            "missing session hint in {err:?}: {msg}"
        );
        assert!(msg.contains("SSH"), "missing SSH hint in {err:?}: {msg}");
        assert!(
            msg.contains("service"),
            "missing service hint in {err:?}: {msg}"
        );
        assert!(
            msg.contains("scheduled task"),
            "missing scheduled task hint in {err:?}: {msg}"
        );
        assert!(
            msg.contains("Run as another user"),
            "missing Run as another user hint in {err:?}: {msg}"
        );
        assert!(
            msg.contains("administrator"),
            "missing administrator hint in {err:?}: {msg}"
        );
        assert!(
            msg.contains("ZapFast is linked"),
            "missing linked hint in {err:?}: {msg}"
        );
    }

    // Linux messages unchanged.
    assert_eq!(
        KeyringError::CannotConnect.message_for_platform(false),
        "could not connect to the Secret Service keyring; make sure a keyring daemon is running"
    );
    assert_eq!(
        KeyringError::NoEntry.message_for_platform(false),
        "no archive key found in the OS keyring for this account; make sure ZapFast is linked and check --state-dir / --account"
    );
    assert_eq!(
        KeyringError::ReadFailed.message_for_platform(false),
        "could not read the archive key from the OS keyring"
    );
}

#[cfg(windows)]
#[test]
fn test_windows_create_private_dir_and_file() {
    use std::io::{ErrorKind, Write};

    let base = TestTempDir::new("win-priv-dir");
    let priv_dir = base.path().join("protected");

    crate::platform::create_private_dir(&priv_dir).expect("create_private_dir");
    assert!(priv_dir.is_dir());

    let dup_err = crate::platform::create_private_dir(&priv_dir)
        .expect_err("second create_private_dir must fail");
    assert_eq!(dup_err.kind(), ErrorKind::AlreadyExists);

    let file_path = priv_dir.join("secret.txt");
    {
        let mut f = crate::platform::create_private_file(&file_path).expect("create_private_file");
        f.write_all(b"hello").expect("write");
    }
    assert_eq!(fs::read(&file_path).expect("read"), b"hello");

    fs::remove_file(&file_path).expect("remove file");
    fs::remove_dir(&priv_dir).expect("remove dir");
}
