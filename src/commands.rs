use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use chrono::{DateTime, NaiveDate, Offset, SecondsFormat, TimeZone};
use chrono_tz::Tz;
use regex::Regex;
use rusqlite::Connection;
use rusqlite::types::{Value, ValueRef};
use zeroize::Zeroizing;

use crate::cli::Args;
use crate::db::{DbError, OpenRoute, QueryError, SqlVal, with_archive};
use crate::json::{PyJson, content_text, parse_json};
use crate::media::{MediaKind, prepare_output_dir, process_attachment_with_raw};
use crate::platform;
use crate::pytext::{
    clean, clean_line, expanduser, lexical_abspath, most_common, norm_visible, pad_left, pad_right,
    parse_iso_date, py_isdigit, py_splitext, py_strip, redact, safe_name, strip_controls,
    truncate_bytes, truncate_chars,
};

#[derive(Debug)]
pub enum AppError {
    Fail(String),
    AmbiguousChat(String),
    BrokenPipe,
}

#[derive(Debug, Clone)]
pub enum ChatLookupError {
    NotFound {
        query: String,
        candidates: Vec<Chat>,
    },
    Ambiguous {
        query: String,
        candidates: Vec<Chat>,
    },
}

impl ChatLookupError {
    pub fn into_cli_error(self, tz: Tz) -> AppError {
        match self {
            ChatLookupError::NotFound { query, .. } => {
                AppError::Fail(format!("no chat matches \"{}\"", clean_line(&query)))
            }
            ChatLookupError::Ambiguous { query, candidates } => {
                let mut msg = format!(
                    "\"{}\" matches multiple chats; choose one:\n",
                    clean_line(&query)
                );
                for c in candidates {
                    msg.push_str(&format!(
                        "  - {} ({}, {} messages, last {})\n",
                        clean_line(&c.name),
                        clean_line(kind_label(c.kind.as_deref())),
                        c.n,
                        fmt_ts(c.last, tz)
                    ));
                }
                AppError::AmbiguousChat(msg)
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct ChatMessagesResult {
    pub chat: Chat,
    pub names: HashMap<SqlVal, String>,
    pub rows: Vec<MessageRow>,
    pub total_matches: usize,
}

#[derive(Debug, Clone)]
pub struct SearchResult {
    pub chats: Vec<Chat>,
    pub names: HashMap<SqlVal, String>,
    pub chat: Option<Chat>,
    pub hits: Vec<MessageRow>,
}

#[derive(Debug, Clone)]
pub struct AttachmentsResult {
    pub chats: Vec<Chat>,
    pub names: HashMap<SqlVal, String>,
    pub chat: Option<Chat>,
    pub hits: Vec<(MessageRow, PyJson)>,
}

#[derive(Debug, Clone)]
pub struct Chat {
    pub id: SqlVal,
    pub name: String,
    pub kind: Option<String>,
    pub last: f64,
    pub n: i64,
}

#[derive(Debug, Clone)]
pub struct MessageRow {
    pub chat: SqlVal,
    pub sender: SqlVal,
    pub sender_name: Option<String>,
    pub from_me: bool,
    pub timestamp: f64,
    pub content: Option<String>,
    pub raw: Option<Vec<u8>>,
}

pub fn kind_label(kind: Option<&str>) -> &str {
    match kind {
        Some("group") => "group",
        Some("direct") => "direct",
        Some(other) if !other.is_empty() => other,
        _ => "?",
    }
}

pub fn ts_to_tz(ts: f64, tz: Tz) -> Option<DateTime<Tz>> {
    if !ts.is_finite() {
        return None;
    }
    let floor = ts.floor();
    let mut secs = floor as i64;
    let mut nsecs = ((ts - floor) * 1_000_000_000.0).round() as u32;
    if nsecs >= 1_000_000_000 {
        secs = secs.saturating_add(1);
        nsecs = 0;
    }
    DateTime::from_timestamp(secs, nsecs)
        .map(|dt| dt.with_timezone(&tz))
        // chrono panics when formatting a local time beyond its range.
        .filter(|dt| {
            dt.naive_utc()
                .checked_add_offset(dt.offset().fix())
                .is_some()
        })
}

pub fn fmt_ts(ts: f64, tz: Tz) -> String {
    match ts_to_tz(ts, tz) {
        Some(dt) => dt.format("%Y-%m-%d %H:%M").to_string(),
        None => "-".to_string(),
    }
}

pub fn ts_to_iso8601(ts: f64, tz: Tz) -> Option<String> {
    ts_to_tz(ts, tz).map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, false))
}

pub fn cleaned_message_text(raw: Option<&str>) -> String {
    let raw_text = raw.unwrap_or("");
    let cleaned = clean(&content_text(raw_text));
    let trimmed = py_strip(&cleaned);
    if trimmed.is_empty() {
        "[no text]".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Canonicalize `cache_dir` so attachment paths can be verified as strictly inside it.
pub fn cache_dir_prefix(cache_dir: &Path) -> Option<PathBuf> {
    fs::canonicalize(cache_dir).ok()
}

/// If the attachment's `media.path` resolves to an existing regular file strictly
/// inside `cache_prefix`, return its canonical path.
pub fn attachment_downloaded_path(obj: &PyJson, cache_prefix: Option<&Path>) -> Option<PathBuf> {
    let cache_prefix = cache_prefix?;
    let src = obj
        .get("media")
        .and_then(|m| m.get("path"))
        .and_then(PyJson::as_str)
        .filter(|s| !s.is_empty())?;
    let real = fs::canonicalize(src).ok()?;
    if real == cache_prefix || !real.starts_with(cache_prefix) {
        return None;
    }
    let meta = fs::metadata(&real).ok()?;
    if !meta.is_file() {
        return None;
    }
    Some(real)
}

/// Return whether the attachment has a downloaded regular file strictly inside `cache_prefix`.
pub fn is_attachment_downloaded(obj: &PyJson, cache_prefix: Option<&Path>) -> bool {
    attachment_downloaded_path(obj, cache_prefix).is_some()
}

/// Extract safe scalar metadata `(key, value)` pairs from an attachment JSON object,
/// excluding `"kind"`, sensitive keys, non-scalar values, and values longer than 120 chars.
pub fn safe_scalar_metadata(obj: &PyJson) -> Vec<(String, String)> {
    let key_re = sensitive_key_re();
    let mut out = Vec::new();
    if let Some(entries) = obj.as_object() {
        for (k, v) in entries {
            if k == "kind" {
                continue;
            }
            if v.is_scalar_metadata() && !key_re.is_match(k) {
                let v_str = v.py_str();
                if v_str.chars().count() <= 120 {
                    out.push((k.clone(), v_str));
                }
            }
        }
    }
    out
}

/// First existing local instant at or after midnight on `date` in `tz`
/// (handles DST transitions that skip 00:00, e.g. America/Santiago, Africa/Cairo).
pub fn start_of_day(date: NaiveDate, tz: Tz) -> Option<DateTime<Tz>> {
    let midnight = date.and_hms_opt(0, 0, 0)?;
    for mins in (0..=25 * 60).step_by(15) {
        let candidate = midnight + chrono::TimeDelta::minutes(mins);
        if let Some(dt) = tz.from_local_datetime(&candidate).earliest() {
            return Some(dt);
        }
    }
    None
}

/// Compute `(since, until)` wall-clock Unix timestamps in the given timezone.
pub fn range_for_date_mode(
    today_only: bool,
    since_arg: Option<&str>,
    today: NaiveDate,
    tz: Tz,
) -> Result<(Option<i64>, Option<i64>), String> {
    if today_only {
        let start = start_of_day(today, tz).ok_or_else(|| "invalid date".to_string())?;
        let next_day = today.succ_opt().ok_or_else(|| "invalid date".to_string())?;
        let end = start_of_day(next_day, tz).ok_or_else(|| "invalid date".to_string())?;
        return Ok((Some(start.timestamp()), Some(end.timestamp())));
    }
    if let Some(d_str) = since_arg
        && !d_str.is_empty()
    {
        let d = parse_iso_date(d_str)
            .ok_or_else(|| "--since must use YYYY-MM-DD format".to_string())?;
        let start =
            start_of_day(d, tz).ok_or_else(|| "--since must use YYYY-MM-DD format".to_string())?;
        return Ok((Some(start.timestamp()), None));
    }
    Ok((None, None))
}

pub fn range_from_args(args: &Args, tz: Tz) -> Result<(Option<i64>, Option<i64>), String> {
    let today = chrono::Utc::now().with_timezone(&tz).date_naive();
    range_for_date_mode(args.today, args.since.as_deref(), today, tz)
}

pub fn sender_label(row: &MessageRow, names: &HashMap<SqlVal, String>) -> String {
    if row.from_me {
        return "Me".to_string();
    }
    let mut candidate = row
        .sender_name
        .as_deref()
        .map(|s| {
            let stripped = strip_controls(s);
            py_strip(&stripped).to_string()
        })
        .unwrap_or_default();
    if candidate.is_empty() || py_isdigit(&candidate) {
        candidate = names
            .get(&row.sender)
            .map(|s| {
                let stripped = strip_controls(s);
                py_strip(&stripped).to_string()
            })
            .unwrap_or_default();
    }
    if candidate.is_empty() || redact(&candidate) != candidate {
        return "Unknown".to_string();
    }
    if candidate.bytes().any(|b| b == b'\n' || b == b'\t') {
        candidate.replace(['\n', '\t'], " ")
    } else {
        candidate
    }
}

fn load_chats(conn: &Connection) -> rusqlite::Result<Vec<Chat>> {
    let mut stmt = conn.prepare("SELECT id, name, kind, last_activity FROM chats")?;
    let raw_chats: Vec<(SqlVal, SqlVal, SqlVal, SqlVal)> = stmt
        .query_map([], |row| {
            Ok((
                SqlVal::from_value_ref(row.get_ref(0)?),
                SqlVal::from_value_ref(row.get_ref(1)?),
                SqlVal::from_value_ref(row.get_ref(2)?),
                SqlVal::from_value_ref(row.get_ref(3)?),
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let mut count_stmt =
        conn.prepare("SELECT chat AS id, count(*) AS n FROM messages GROUP BY chat")?;
    let mut count_map: HashMap<SqlVal, i64> = HashMap::new();
    let count_rows = count_stmt.query_map([], |row| {
        Ok((
            SqlVal::from_value_ref(row.get_ref(0)?),
            SqlVal::from_value_ref(row.get_ref(1)?).as_i64_or_zero(),
        ))
    })?;
    for pair in count_rows {
        let (id, n) = pair?;
        count_map.insert(id, n);
    }

    Ok(raw_chats
        .into_iter()
        .map(|(id, name_v, kind_v, last_v)| {
            let name = if name_v.is_truthy() {
                name_v.as_str_or_empty()
            } else {
                "(no name)".to_string()
            };
            let kind = if kind_v.is_truthy() {
                kind_v.as_opt_str()
            } else {
                None
            };
            let last = if last_v.is_truthy() {
                last_v.as_f64_or_zero()
            } else {
                0.0
            };
            let n = count_map.get(&id).copied().unwrap_or(0);
            Chat {
                id,
                name,
                kind,
                last,
                n,
            }
        })
        .collect())
}

fn load_contact_names(conn: &Connection) -> rusqlite::Result<HashMap<SqlVal, String>> {
    let mut stmt = conn.prepare("SELECT id, full_name, push_name, first_name FROM contacts")?;
    let mut names = HashMap::new();
    let rows = stmt.query_map([], |row| {
        let id = SqlVal::from_value_ref(row.get_ref(0)?);
        let full = SqlVal::from_value_ref(row.get_ref(1)?);
        let push = SqlVal::from_value_ref(row.get_ref(2)?);
        let first = SqlVal::from_value_ref(row.get_ref(3)?);
        let chosen = if full.is_truthy() {
            full.as_str_or_empty()
        } else if push.is_truthy() {
            push.as_str_or_empty()
        } else if first.is_truthy() {
            first.as_str_or_empty()
        } else {
            String::new()
        };
        Ok((id, chosen))
    })?;
    for pair in rows {
        let (id, name) = pair?;
        names.insert(id, name);
    }
    Ok(names)
}

pub fn resolve_chat<'a>(chats: &'a [Chat], query: &str) -> Result<&'a Chat, ChatLookupError> {
    let q = norm_visible(query);
    let exact: Vec<&Chat> = chats
        .iter()
        .filter(|c| c.n > 0 && norm_visible(&c.name) == q)
        .collect();
    if exact.len() == 1 {
        return Ok(exact[0]);
    }
    let candidates: Vec<&Chat> = if !exact.is_empty() {
        exact
    } else {
        chats
            .iter()
            .filter(|c| c.n > 0 && !q.is_empty() && norm_visible(&c.name).contains(&q))
            .collect()
    };
    if candidates.len() == 1 {
        return Ok(candidates[0]);
    }
    if candidates.is_empty() {
        let mut active: Vec<Chat> = chats.iter().filter(|c| c.n > 0).cloned().collect();
        active.sort_by(|a, b| b.last.total_cmp(&a.last));
        return Err(ChatLookupError::NotFound {
            query: query.to_string(),
            candidates: active,
        });
    }
    let mut sorted: Vec<Chat> = candidates.into_iter().cloned().collect();
    sorted.sort_by(|a, b| b.last.total_cmp(&a.last));
    Err(ChatLookupError::Ambiguous {
        query: query.to_string(),
        candidates: sorted,
    })
}

/// Shared query: list active chats (`n > 0`), optionally groups only, ordered by most recent activity.
pub fn query_chats(conn: &Connection, groups_only: bool) -> rusqlite::Result<Vec<Chat>> {
    let chats = load_chats(conn)?;
    let mut rows: Vec<Chat> = chats
        .into_iter()
        .filter(|c| c.n > 0 && (!groups_only || c.kind.as_deref() == Some("group")))
        .collect();
    rows.sort_by(|a, b| b.last.total_cmp(&a.last));
    Ok(rows)
}

/// Shared query: read messages from a resolved chat with optional time bounds and tail limit.
pub fn query_chat_messages(
    conn: &Connection,
    chat_q: &str,
    since: Option<i64>,
    until: Option<i64>,
    limit: Option<i64>,
) -> Result<ChatMessagesResult, QueryError<ChatLookupError>> {
    let chats = load_chats(conn)?;
    let names = load_contact_names(conn)?;
    let chat = resolve_chat(&chats, chat_q)
        .map_err(QueryError::App)?
        .clone();

    let mut params: Vec<Value> = vec![chat.id.to_rusqlite_value()];
    let mut where_parts: Vec<String> = vec!["chat = ?1".to_string()];
    if let Some(s) = since {
        params.push(Value::Integer(s));
        where_parts.push(format!("timestamp >= ?{}", params.len()));
    }
    if let Some(u) = until {
        params.push(Value::Integer(u));
        where_parts.push(format!("timestamp < ?{}", params.len()));
    }
    let where_sql = where_parts.join(" AND ");

    let count_sql = format!("SELECT count(*) FROM messages WHERE {where_sql}");
    let total_matches: i64 = conn.query_row(
        &count_sql,
        rusqlite::params_from_iter(params.iter()),
        |row| row.get(0),
    )?;
    let total_matches = usize::try_from(total_matches).unwrap_or(0);

    let is_truthy_limit = limit.is_some_and(|n| n != 0);
    let order = if is_truthy_limit { "DESC" } else { "ASC" };
    let limit_sql = if let Some(n) = limit
        && n != 0
    {
        params.push(Value::Integer(n));
        format!(" LIMIT ?{}", params.len())
    } else {
        String::new()
    };
    let sql = format!(
        "SELECT sender, sender_name, from_me, timestamp, content FROM messages WHERE {where_sql} ORDER BY timestamp {order}{limit_sql}"
    );
    let mut rows = query_messages_for_chat(conn, &sql, &params, &chat.id)?;
    if is_truthy_limit {
        rows.reverse();
    }
    Ok(ChatMessagesResult {
        chat,
        names,
        rows,
        total_matches,
    })
}

/// Shared query: search message text (case-insensitive, accent-insensitive substring match),
/// optionally scoped to a single chat and/or time range.
pub fn query_search_messages(
    conn: &Connection,
    query: &str,
    chat_q: Option<&str>,
    since: Option<i64>,
    until: Option<i64>,
) -> Result<SearchResult, QueryError<ChatLookupError>> {
    let chats = load_chats(conn)?;
    let names = load_contact_names(conn)?;
    let chat = match chat_q {
        Some(q) => Some(resolve_chat(&chats, q).map_err(QueryError::App)?.clone()),
        None => None,
    };

    let mut where_parts: Vec<String> = vec!["content IS NOT NULL".to_string()];
    let mut params: Vec<Value> = Vec::new();
    if let Some(ref c) = chat {
        params.push(c.id.to_rusqlite_value());
        where_parts.push(format!("chat = ?{}", params.len()));
    }
    if let Some(s) = since {
        params.push(Value::Integer(s));
        where_parts.push(format!("timestamp >= ?{}", params.len()));
    }
    if let Some(u) = until {
        params.push(Value::Integer(u));
        where_parts.push(format!("timestamp < ?{}", params.len()));
    }
    let sql = format!(
        "SELECT chat, sender, sender_name, from_me, timestamp, content FROM messages WHERE {}",
        where_parts.join(" AND ")
    );
    let needle = norm_visible(query);
    let mut hits: Vec<MessageRow> = Vec::new();
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(rusqlite::params_from_iter(params.iter()))?;
    while let Some(row) = rows.next()? {
        if needle.is_empty() {
            continue;
        }
        let raw_content = SqlVal::from_value_ref(row.get_ref(5)?).as_opt_str();
        let text = content_text(raw_content.as_deref().unwrap_or(""));
        if norm_visible(&text).contains(&needle) {
            hits.push(MessageRow {
                chat: SqlVal::from_value_ref(row.get_ref(0)?),
                sender: SqlVal::from_value_ref(row.get_ref(1)?),
                sender_name: SqlVal::from_value_ref(row.get_ref(2)?).as_opt_str(),
                from_me: SqlVal::from_value_ref(row.get_ref(3)?).is_truthy(),
                timestamp: SqlVal::from_value_ref(row.get_ref(4)?).as_f64_or_zero(),
                content: Some(text),
                raw: None,
            });
        }
    }
    hits.sort_by(|a, b| a.timestamp.total_cmp(&b.timestamp));

    Ok(SearchResult {
        chats,
        names,
        chat,
        hits,
    })
}

fn messages_has_raw_column(conn: &Connection) -> rusqlite::Result<bool> {
    let mut stmt = conn.prepare("PRAGMA table_info(\"messages\")")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name = SqlVal::from_value_ref(row.get_ref(1)?).as_str_or_empty();
        if name.eq_ignore_ascii_case("raw") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Shared query: list non-text attachments with optional chat, filename, and time filters.
pub fn query_attachments(
    conn: &Connection,
    chat_q: Option<&str>,
    name_filter: Option<&str>,
    since: Option<i64>,
    until: Option<i64>,
) -> Result<AttachmentsResult, QueryError<ChatLookupError>> {
    let chats = load_chats(conn)?;
    let names = load_contact_names(conn)?;
    let chat = match chat_q {
        Some(q) => Some(resolve_chat(&chats, q).map_err(QueryError::App)?.clone()),
        None => None,
    };

    let mut where_parts: Vec<String> = vec![
        "content IS NOT NULL".to_string(),
        "content LIKE '{%'".to_string(),
        "content NOT GLOB '{\"kind\":\"text\",*'".to_string(),
    ];
    let mut params: Vec<Value> = Vec::new();
    if let Some(ref c) = chat {
        params.push(c.id.to_rusqlite_value());
        where_parts.push(format!("chat = ?{}", params.len()));
    }
    if let Some(s) = since {
        params.push(Value::Integer(s));
        where_parts.push(format!("timestamp >= ?{}", params.len()));
    }
    if let Some(u) = until {
        params.push(Value::Integer(u));
        where_parts.push(format!("timestamp < ?{}", params.len()));
    }
    let raw_expr = if messages_has_raw_column(conn)? {
        "raw"
    } else {
        "NULL"
    };
    let sql = format!(
        "SELECT chat, sender, sender_name, from_me, timestamp, content, {raw_expr} FROM messages WHERE {}",
        where_parts.join(" AND ")
    );

    let nf = name_filter.filter(|s| !s.is_empty()).map(norm_visible);
    let mut hits: Vec<(MessageRow, PyJson)> = Vec::new();
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(rusqlite::params_from_iter(params.iter()))?;
    while let Some(row) = rows.next()? {
        let Some(raw) = SqlVal::from_value_ref(row.get_ref(5)?).as_opt_str() else {
            continue;
        };
        let Ok(obj) = parse_json(&raw) else {
            continue;
        };
        if obj.as_object().is_none() {
            continue;
        }
        let kind_val = obj.get("kind");
        let is_excluded_kind = match kind_val {
            None | Some(PyJson::Null) => true,
            Some(PyJson::Str(s)) if s == "text" => true,
            _ => false,
        };
        if is_excluded_kind {
            continue;
        }
        if let Some(ref nf) = nf {
            let fn_str = obj
                .get("file_name")
                .filter(|v| v.is_truthy())
                .map(PyJson::py_str)
                .unwrap_or_default();
            if !norm_visible(&fn_str).contains(nf) {
                continue;
            }
        }
        let is_supported_media = obj
            .get("kind")
            .and_then(PyJson::as_str)
            .and_then(MediaKind::from_attachment_kind)
            .is_some();
        let raw_blob = if is_supported_media {
            match row.get_ref(6)? {
                ValueRef::Blob(bytes) | ValueRef::Text(bytes) if !bytes.is_empty() => {
                    Some(bytes.to_vec())
                }
                _ => None,
            }
        } else {
            None
        };
        let msg = MessageRow {
            chat: SqlVal::from_value_ref(row.get_ref(0)?),
            sender: SqlVal::from_value_ref(row.get_ref(1)?),
            sender_name: SqlVal::from_value_ref(row.get_ref(2)?).as_opt_str(),
            from_me: SqlVal::from_value_ref(row.get_ref(3)?).is_truthy(),
            timestamp: SqlVal::from_value_ref(row.get_ref(4)?).as_f64_or_zero(),
            content: Some(raw),
            raw: raw_blob,
        };
        hits.push((msg, obj));
    }
    hits.sort_by(|a, b| a.0.timestamp.total_cmp(&b.0.timestamp));

    Ok(AttachmentsResult {
        chats,
        names,
        chat,
        hits,
    })
}

/// Python-style slice `items[:limit]`.
fn py_slice_prefix<T>(items: &[T], limit: i64) -> &[T] {
    let len = items.len();
    let end = if limit >= 0 {
        usize::try_from(limit).unwrap_or(usize::MAX).min(len)
    } else {
        let abs = limit.unsigned_abs();
        let abs_usize = usize::try_from(abs).unwrap_or(usize::MAX);
        len.saturating_sub(abs_usize)
    };
    &items[..end]
}

/// Python-style slice `items[-limit_n:]` (where `limit_n` is non-zero).
fn py_slice_tail<T>(items: &[T], limit_n: i64) -> &[T] {
    let len = items.len();
    let start_idx = if limit_n > 0 {
        let n = usize::try_from(limit_n).unwrap_or(usize::MAX);
        len.saturating_sub(n)
    } else {
        let n = usize::try_from(limit_n.unsigned_abs()).unwrap_or(usize::MAX);
        n.min(len)
    };
    &items[start_idx..]
}

fn sensitive_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)key|url|path|sha|hash|enc|thumb|token|jid|link")
            .expect("valid sensitive_key_re")
    })
}

enum LoadedData {
    Chats(Vec<Chat>),
    Attachments(AttachmentsResult),
    ChatMessages(ChatMessagesResult),
    Search(SearchResult),
}

fn query_messages_for_chat(
    conn: &Connection,
    sql: &str,
    params: &[Value],
    chat_id: &SqlVal,
) -> rusqlite::Result<Vec<MessageRow>> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(params.iter()), |row| {
            let sender = SqlVal::from_value_ref(row.get_ref(0)?);
            let sender_name = SqlVal::from_value_ref(row.get_ref(1)?).as_opt_str();
            let from_me = SqlVal::from_value_ref(row.get_ref(2)?).is_truthy();
            let timestamp = SqlVal::from_value_ref(row.get_ref(3)?).as_f64_or_zero();
            let content = SqlVal::from_value_ref(row.get_ref(4)?).as_opt_str();
            Ok(MessageRow {
                chat: chat_id.clone(),
                sender,
                sender_name,
                from_me,
                timestamp,
                content,
                raw: None,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn write_line(out: &mut impl Write, line: &str) -> Result<(), AppError> {
    out.write_all(line.as_bytes())
        .and_then(|()| out.write_all(b"\n"))
        .map_err(|_| AppError::BrokenPipe)
}

fn print_chats(out: &mut impl Write, chats: &[Chat], limit: i64, tz: Tz) -> Result<(), AppError> {
    let rows = py_slice_prefix(chats, limit);
    write_line(
        out,
        &format!(
            "{} {} {}  Last message",
            pad_right("Name", 34),
            pad_right("Type", 11),
            pad_left("Messages", 8)
        ),
    )?;
    for c in rows {
        let cleaned_name = clean_line(&c.name);
        let name = truncate_chars(&cleaned_name, 33);
        let kind = clean_line(kind_label(c.kind.as_deref()));
        let last = if c.last != 0.0 {
            fmt_ts(c.last, tz)
        } else {
            "-".to_string()
        };
        write_line(
            out,
            &format!(
                "{} {} {}  {}",
                pad_right(name, 34),
                pad_right(&kind, 11),
                pad_left(&c.n.to_string(), 8),
                last
            ),
        )?;
    }
    Ok(())
}

fn print_messages(
    out: &mut impl Write,
    rows: &[MessageRow],
    names: &HashMap<SqlVal, String>,
    label: Option<&str>,
    tz: Tz,
) -> Result<(), AppError> {
    let mut last_day: Option<String> = None;
    let prefix = match label {
        Some(l) if !l.is_empty() => format!("[{}] ", clean_line(l)),
        _ => String::new(),
    };
    for r in rows {
        let dt = ts_to_tz(r.timestamp, tz);
        let day = dt
            .map(|d| d.format("%Y-%m-%d").to_string())
            .unwrap_or_default();
        let hm = dt
            .map(|d| d.format("%H:%M").to_string())
            .unwrap_or_default();
        if last_day.as_deref() != Some(day.as_str()) {
            write_line(out, &format!("\n── {day} ──"))?;
            last_day = Some(day);
        }
        let who = sender_label(r, names);
        let text = cleaned_message_text(r.content.as_deref()).replace('\n', "\n      ");
        write_line(out, &format!("{prefix}{hm}  {}: {text}", clean_line(&who)))?;
    }
    Ok(())
}

fn makedirs_leaf_0700(dest: &Path) -> io::Result<()> {
    match fs::metadata(dest) {
        Ok(meta) => {
            if meta.is_dir() {
                return Ok(());
            }
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "destination exists and is not a directory",
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    match platform::create_private_dir(dest) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            if dest.is_dir() {
                Ok(())
            } else {
                Err(e)
            }
        }
        Err(e) => Err(e),
    }
}

fn extract_attachments(
    out: &mut impl Write,
    items: &[(&MessageRow, &PyJson)],
    dest_arg: &str,
    cache_dir: &Path,
    tz: Tz,
) -> Result<(), AppError> {
    let expanded = expanduser(dest_arg);
    let dest = lexical_abspath(&expanded)
        .map_err(|e| AppError::Fail(format!("could not resolve destination directory: {e}")))?;
    makedirs_leaf_0700(&dest)
        .map_err(|e| AppError::Fail(format!("could not create destination directory: {e}")))?;

    let cache_prefix = cache_dir_prefix(cache_dir);

    let mut copied: usize = 0;
    let mut missing: usize = 0;
    write_line(out, &format!("\nExtracting to {}", dest.display()))?;

    for (r, obj) in items {
        let dt = ts_to_tz(r.timestamp, tz);
        let dt_ymd_hm = dt
            .map(|d| d.format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_default();
        let dt_compact = dt
            .map(|d| d.format("%Y%m%d-%H%M").to_string())
            .unwrap_or_default();

        let fn_safe = obj
            .get("file_name")
            .filter(|v| v.is_truthy())
            .map(|v| safe_name(&v.py_str()))
            .unwrap_or_default();
        let label = if !fn_safe.is_empty() {
            fn_safe
        } else {
            let kind_safe = obj
                .get("kind")
                .filter(|v| v.is_truthy())
                .map(|v| safe_name(&v.py_str()))
                .unwrap_or_default();
            let prefix = if kind_safe.is_empty() {
                "attachment"
            } else {
                truncate_bytes(&kind_safe, 100)
            };
            format!("{prefix}-{dt_compact}")
        };

        let Some(real) = attachment_downloaded_path(obj, cache_prefix.as_deref()) else {
            let is_revoked = obj.get("kind").and_then(PyJson::as_str) == Some("revoked");
            if !is_revoked {
                missing += 1;
                write_line(
                    out,
                    &format!(
                        "  not downloaded: {dt_ymd_hm}  {}  (open it in ZapFast)",
                        strip_controls(&label)
                    ),
                )?;
            }
            continue;
        };

        let (stem, ext_from_label) = py_splitext(&label);
        let ext = if !ext_from_label.is_empty() {
            ext_from_label.to_string()
        } else {
            let real_name = real
                .file_name()
                .map(std::ffi::OsStr::to_string_lossy)
                .unwrap_or_default();
            let (_, real_ext) = py_splitext(&real_name);
            truncate_bytes(truncate_chars(real_ext, 10), 40).to_string()
        };

        let mut target = dest.join(format!("{stem}{ext}"));
        let mut n: usize = 1;
        while fs::symlink_metadata(&target).is_ok() {
            n += 1;
            target = dest.join(format!("{stem} ({n}){ext}"));
        }

        let mut fin = fs::File::open(&real)
            .map_err(|e| AppError::Fail(format!("could not read attachment: {e}")))?;
        let mut fout = platform::create_private_file(&target)
            .map_err(|e| AppError::Fail(format!("could not create destination file: {e}")))?;
        io::copy(&mut fin, &mut fout)
            .map_err(|e| AppError::Fail(format!("error copying attachment: {e}")))?;

        copied += 1;
        let target_name = target
            .file_name()
            .map(std::ffi::OsStr::to_string_lossy)
            .unwrap_or_default();
        write_line(out, &format!("  copied: {}", strip_controls(&target_name)))?;
    }
    write_line(out, &format!("{copied} copied, {missing} not downloaded."))?;
    Ok(())
}

/// Run the requested command against `source_dir` with `key_hex`, writing output to `out`.
#[allow(clippy::too_many_arguments)]
pub fn run_command(
    args: &Args,
    since: Option<i64>,
    until: Option<i64>,
    tz: Tz,
    source_dir: &Path,
    cache_dir: &Path,
    key_hex: &Zeroizing<String>,
    out: &mut impl Write,
) -> Result<OpenRoute, AppError> {
    let (loaded, route) = with_archive(source_dir, key_hex, |conn| {
        if args.chats {
            return Ok(LoadedData::Chats(query_chats(conn, args.groups)?));
        }

        if args.attachments || args.download_media.is_some() {
            let res = query_attachments(
                conn,
                args.chat.as_deref(),
                args.name.as_deref(),
                since,
                until,
            )
            .map_err(|e| match e {
                QueryError::Sqlite(s) => QueryError::Sqlite(s),
                QueryError::App(lookup) => QueryError::App(lookup.into_cli_error(tz)),
            })?;
            return Ok(LoadedData::Attachments(res));
        }

        if let Some(ref chat_q) = args.chat {
            let mut limit_n = args.last;
            if limit_n.is_none() && since.is_none() {
                limit_n = Some(50);
            }
            let res = query_chat_messages(conn, chat_q, since, until, limit_n).map_err(|e| {
                match e {
                    QueryError::Sqlite(s) => QueryError::Sqlite(s),
                    QueryError::App(lookup) => QueryError::App(lookup.into_cli_error(tz)),
                }
            })?;
            return Ok(LoadedData::ChatMessages(res));
        }

        // --search
        let query = args.search.as_deref().unwrap_or("");
        let res = query_search_messages(conn, query, None, since, until).map_err(|e| match e {
            QueryError::Sqlite(s) => QueryError::Sqlite(s),
            QueryError::App(lookup) => QueryError::App(lookup.into_cli_error(tz)),
        })?;
        Ok(LoadedData::Search(res))
    })
    .map_err(|err| match err {
        Ok(app_err) => app_err,
        Err(DbError::MissingArchive) => AppError::Fail(format!(
            "archive.db not found in {}; use --state-dir or --account to select a different ZapFast state directory or account",
            source_dir.display()
        )),
        Err(DbError::Sqlite(msg)) | Err(DbError::Io(msg)) => AppError::Fail(msg),
    })?;

    // Connection is now closed; format and print everything from memory.
    let range_label = if args.today {
        "today".to_string()
    } else if let Some(ref d) = args.since
        && !d.is_empty()
    {
        format!("since {}", clean_line(d))
    } else {
        "all history".to_string()
    };

    match loaded {
        LoadedData::Chats(chats) => {
            print_chats(out, &chats, args.limit, tz)?;
        }
        LoadedData::Attachments(AttachmentsResult {
            chats,
            names,
            chat,
            hits: parsed_hits,
        }) => {
            if let Some(ref dest_arg) = args.download_media {
                let expanded = expanduser(dest_arg);
                let dest = lexical_abspath(&expanded).map_err(|e| {
                    AppError::Fail(format!("could not resolve destination directory: {e}"))
                })?;
                prepare_output_dir(&dest).map_err(|e| AppError::Fail(e.to_string()))?;

                let shown = match args.last {
                    Some(n) if n != 0 => py_slice_tail(&parsed_hits, n),
                    _ => &parsed_hits[..],
                };
                for (idx, (row, obj)) in shown.iter().enumerate() {
                    let index = idx + 1;
                    let dt_str = fmt_ts(row.timestamp, tz);
                    match process_attachment_with_raw(index, obj, row.raw.as_deref(), &dest) {
                        Ok(outcome) => {
                            write_line(out, &outcome.format_line(&dt_str))?;
                        }
                        Err(err) => {
                            let kind_label = obj
                                .get("kind")
                                .and_then(PyJson::as_str)
                                .and_then(MediaKind::from_attachment_kind)
                                .map(MediaKind::as_str)
                                .unwrap_or("other");
                            write_line(
                                out,
                                &format!("#{index}  {dt_str}  {kind_label}  error: {err}"),
                            )?;
                        }
                    }
                }
                return Ok(route);
            }

            let chat_names: HashMap<&SqlVal, &str> =
                chats.iter().map(|c| (&c.id, c.name.as_str())).collect();

            let limit_n = match args.last {
                Some(n) if n != 0 => n,
                _ => 50,
            };
            let shown = py_slice_tail(&parsed_hits, limit_n);
            let by_kind = most_common(parsed_hits.iter().map(|(_, o)| {
                o.get("kind")
                    .map(|v| clean_line(&v.py_str()))
                    .unwrap_or_else(|| "None".to_string())
            }));
            let scope = match chat {
                Some(ref c) => clean_line(&c.name),
                None => "all chats".to_string(),
            };
            let kind_summary = by_kind
                .iter()
                .map(|(k, n)| format!("{k}: {n}"))
                .collect::<Vec<_>>()
                .join(", ");
            write_line(
                out,
                &format!(
                    "Attachments — {} ({range_label}, {scope}); {kind_summary}",
                    parsed_hits.len()
                ),
            )?;
            write_line(
                out,
                &format!(
                    "Showing the last {}. Non-scalar metadata fields are omitted.\n",
                    shown.len()
                ),
            )?;

            for (r, obj) in shown {
                let dt_str = fmt_ts(r.timestamp, tz);
                let who = clean_line(&sender_label(r, &names));
                let label = clean_line(chat_names.get(&r.chat).copied().unwrap_or("(no name)"));
                let kind_str = obj
                    .get("kind")
                    .map(|v| clean_line(&v.py_str()))
                    .unwrap_or_else(|| "None".to_string());
                let parts: Vec<String> = safe_scalar_metadata(obj)
                    .into_iter()
                    .map(|(k, v_str)| format!("{}={}", clean_line(&k), clean_line(&v_str)))
                    .collect();
                let mut keys: Vec<String> = obj
                    .as_object()
                    .map(|entries| entries.iter().map(|(k, _)| clean_line(k)).collect())
                    .unwrap_or_default();
                keys.sort();
                write_line(
                    out,
                    &format!(
                        "{dt_str}  [{label}] {who}: {kind_str}  {}",
                        parts.join("  ")
                    ),
                )?;
                write_line(out, &format!("      fields: {}", keys.join(", ")))?;
            }

            if let Some(ref dest_arg) = args.extract {
                let refs: Vec<(&MessageRow, &PyJson)> = shown.iter().map(|(r, o)| (r, o)).collect();
                extract_attachments(out, &refs, dest_arg, cache_dir, tz)?;
            }
        }
        LoadedData::ChatMessages(ChatMessagesResult {
            names, chat, rows, ..
        }) => {
            write_line(
                out,
                &format!(
                    "{} — {} messages ({range_label})",
                    clean_line(&chat.name),
                    rows.len()
                ),
            )?;
            if rows.is_empty() {
                write_line(out, "(no messages in this range)")?;
            } else {
                print_messages(out, &rows, &names, None, tz)?;
            }
        }
        LoadedData::Search(SearchResult {
            chats, names, hits, ..
        }) => {
            let query = args.search.as_deref().unwrap_or("");
            let chat_names: HashMap<&SqlVal, &str> =
                chats.iter().map(|c| (&c.id, c.name.as_str())).collect();
            let by_chat = most_common(hits.iter().map(|r| {
                chat_names
                    .get(&r.chat)
                    .copied()
                    .unwrap_or("(no name)")
                    .to_string()
            }));
            write_line(
                out,
                &format!(
                    "\"{}\" — {} matches ({range_label})",
                    clean_line(query),
                    hits.len()
                ),
            )?;
            for (name, n) in by_chat {
                write_line(out, &format!("  · {}: {n}", clean_line(&name)))?;
            }
            if !hits.is_empty() {
                let limit_n = match args.last {
                    Some(n) if n != 0 => n,
                    _ => 20,
                };
                write_line(out, "\nLatest matches:")?;
                for r in py_slice_tail(&hits, limit_n) {
                    let r_label = chat_names.get(&r.chat).copied().unwrap_or("(no name)");
                    print_messages(out, std::slice::from_ref(r), &names, Some(r_label), tz)?;
                }
            }
        }
    }

    Ok(route)
}
