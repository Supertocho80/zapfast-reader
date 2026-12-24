use std::collections::HashMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use chrono::{DateTime, NaiveDate, TimeZone};
use chrono_tz::Europe::Madrid;
use chrono_tz::Tz;
use regex::Regex;
use rusqlite::Connection;
use rusqlite::types::Value;
use zeroize::Zeroizing;

use crate::cli::Args;
use crate::db::{DbError, OpenRoute, QueryError, SqlVal, with_archive};
use crate::json::{PyJson, content_text, parse_json};
use crate::pytext::{
    clean, expanduser, lexical_abspath, most_common, norm, pad_left, pad_right, parse_iso_date,
    py_basename, py_isdigit, py_splitext, py_strip, safe_name, truncate_chars,
};

pub const TZ: Tz = Madrid;

#[derive(Debug)]
pub enum AppError {
    Fail(String),
    AmbiguousChat(String),
    BrokenPipe,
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
}

pub fn kind_label(kind: Option<&str>) -> &str {
    match kind {
        Some("group") => "grupo",
        Some("direct") => "individual",
        Some(other) if !other.is_empty() => other,
        _ => "?",
    }
}

pub fn ts_to_madrid(ts: f64) -> Option<DateTime<Tz>> {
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
    DateTime::from_timestamp(secs, nsecs).map(|dt| dt.with_timezone(&TZ))
}

pub fn fmt_ts(ts: f64) -> String {
    match ts_to_madrid(ts) {
        Some(dt) => dt.format("%Y-%m-%d %H:%M").to_string(),
        None => "-".to_string(),
    }
}

/// Compute `(since, until)` wall-clock Unix timestamps in `Europe/Madrid`.
pub fn range_for_date_mode(
    hoy: bool,
    desde: Option<&str>,
    today_madrid: NaiveDate,
) -> Result<(Option<i64>, Option<i64>), String> {
    if hoy {
        let start_naive = today_madrid
            .and_hms_opt(0, 0, 0)
            .ok_or_else(|| "fecha inválida".to_string())?;
        let next_day = today_madrid
            .succ_opt()
            .ok_or_else(|| "fecha inválida".to_string())?;
        let end_naive = next_day
            .and_hms_opt(0, 0, 0)
            .ok_or_else(|| "fecha inválida".to_string())?;
        let start = TZ
            .from_local_datetime(&start_naive)
            .earliest()
            .ok_or_else(|| "fecha inválida".to_string())?;
        let end = TZ
            .from_local_datetime(&end_naive)
            .earliest()
            .ok_or_else(|| "fecha inválida".to_string())?;
        return Ok((Some(start.timestamp()), Some(end.timestamp())));
    }
    if let Some(d_str) = desde
        && !d_str.is_empty()
    {
        let d = parse_iso_date(d_str)
            .ok_or_else(|| "--desde debe tener formato AAAA-MM-DD".to_string())?;
        let start_naive = d
            .and_hms_opt(0, 0, 0)
            .ok_or_else(|| "--desde debe tener formato AAAA-MM-DD".to_string())?;
        let start = TZ
            .from_local_datetime(&start_naive)
            .earliest()
            .ok_or_else(|| "--desde debe tener formato AAAA-MM-DD".to_string())?;
        return Ok((Some(start.timestamp()), None));
    }
    Ok((None, None))
}

pub fn range_from_args(args: &Args) -> Result<(Option<i64>, Option<i64>), String> {
    let today = chrono::Utc::now().with_timezone(&TZ).date_naive();
    range_for_date_mode(args.hoy, args.desde.as_deref(), today)
}

pub fn sender_label(row: &MessageRow, names: &HashMap<SqlVal, String>) -> String {
    if row.from_me {
        return "Yo".to_string();
    }
    let mut candidate = row
        .sender_name
        .as_deref()
        .map(py_strip)
        .unwrap_or("")
        .to_string();
    if candidate.is_empty() || py_isdigit(&candidate) {
        candidate = names.get(&row.sender).cloned().unwrap_or_default();
    }
    if candidate.is_empty() || clean(&candidate) != candidate {
        return "Desconocido".to_string();
    }
    candidate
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
                "(sin nombre)".to_string()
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

fn resolve_chat<'a>(chats: &'a [Chat], query: &str) -> Result<&'a Chat, AppError> {
    let q = norm(query);
    let exact: Vec<&Chat> = chats
        .iter()
        .filter(|c| c.n > 0 && norm(&c.name) == q)
        .collect();
    if exact.len() == 1 {
        return Ok(exact[0]);
    }
    let candidates: Vec<&Chat> = if !exact.is_empty() {
        exact
    } else {
        chats
            .iter()
            .filter(|c| c.n > 0 && !q.is_empty() && norm(&c.name).contains(&q))
            .collect()
    };
    if candidates.len() == 1 {
        return Ok(candidates[0]);
    }
    if candidates.is_empty() {
        return Err(AppError::Fail(format!(
            "ningún chat contiene «{}»",
            clean(query)
        )));
    }
    let mut sorted = candidates;
    sorted.sort_by(|a, b| b.last.total_cmp(&a.last));
    let mut msg = format!("«{}» coincide con varios chats; elige uno:\n", clean(query));
    for c in sorted {
        msg.push_str(&format!(
            "  - {} ({}, {} mensajes, último {})\n",
            clean(&c.name),
            kind_label(c.kind.as_deref()),
            c.n,
            fmt_ts(c.last)
        ));
    }
    Err(AppError::AmbiguousChat(msg))
}

/// Python slice `items[:limite]`.
fn py_slice_prefix<T>(items: &[T], limite: i64) -> &[T] {
    let len = items.len();
    let end = if limite >= 0 {
        usize::try_from(limite).unwrap_or(usize::MAX).min(len)
    } else {
        let abs = limite.unsigned_abs();
        let abs_usize = usize::try_from(abs).unwrap_or(usize::MAX);
        len.saturating_sub(abs_usize)
    };
    &items[..end]
}

/// Python slice `items[-limit_n:]` (where `limit_n` is already non-zero, e.g. `args.ultimos or 50`).
fn py_slice_tail<T>(items: &[T], limit_n: i64) -> &[T] {
    let len = items.len();
    // start = -limit_n
    let start_idx = if limit_n > 0 {
        let n = usize::try_from(limit_n).unwrap_or(usize::MAX);
        len.saturating_sub(n)
    } else {
        // -limit_n is positive: skips the first |limit_n| items.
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
    Chats {
        chats: Vec<Chat>,
    },
    Adjuntos {
        chats: Vec<Chat>,
        names: HashMap<SqlVal, String>,
        chat: Option<Chat>,
        rows: Vec<MessageRow>,
    },
    ChatMessages {
        names: HashMap<SqlVal, String>,
        chat: Chat,
        rows: Vec<MessageRow>,
    },
    Buscar {
        chats: Vec<Chat>,
        names: HashMap<SqlVal, String>,
        rows: Vec<MessageRow>,
    },
}

fn query_messages_with_chat(
    conn: &Connection,
    sql: &str,
    params: &[Value],
) -> rusqlite::Result<Vec<MessageRow>> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(params.iter()), |row| {
            let chat = SqlVal::from_value_ref(row.get_ref(0)?);
            let sender = SqlVal::from_value_ref(row.get_ref(1)?);
            let sender_name = SqlVal::from_value_ref(row.get_ref(2)?).as_opt_str();
            let from_me = SqlVal::from_value_ref(row.get_ref(3)?).is_truthy();
            let timestamp = SqlVal::from_value_ref(row.get_ref(4)?).as_f64_or_zero();
            let content = SqlVal::from_value_ref(row.get_ref(5)?).as_opt_str();
            Ok(MessageRow {
                chat,
                sender,
                sender_name,
                from_me,
                timestamp,
                content,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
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

fn print_chats(
    out: &mut impl Write,
    chats: &[Chat],
    limite: i64,
    grupos_only: bool,
) -> Result<(), AppError> {
    let mut rows: Vec<&Chat> = chats
        .iter()
        .filter(|c| c.n > 0 && (!grupos_only || c.kind.as_deref() == Some("group")))
        .collect();
    // Stable sort descending by last activity (matches Python list.sort(reverse=True)).
    rows.sort_by(|a, b| b.last.total_cmp(&a.last));
    let rows = py_slice_prefix(&rows, limite);
    write_line(
        out,
        &format!(
            "{} {} {}  Último mensaje",
            pad_right("Nombre", 34),
            pad_right("Tipo", 11),
            pad_left("Mensajes", 8)
        ),
    )?;
    for c in rows {
        let cleaned_name = clean(&c.name);
        let name = truncate_chars(&cleaned_name, 33);
        let last = if c.last != 0.0 {
            fmt_ts(c.last)
        } else {
            "-".to_string()
        };
        write_line(
            out,
            &format!(
                "{} {} {}  {}",
                pad_right(name, 34),
                pad_right(kind_label(c.kind.as_deref()), 11),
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
) -> Result<(), AppError> {
    let mut last_day: Option<String> = None;
    let prefix = match label {
        Some(l) if !l.is_empty() => format!("[{}] ", clean(l)),
        _ => String::new(),
    };
    for r in rows {
        let dt = ts_to_madrid(r.timestamp);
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
        let raw_text = r.content.as_deref().unwrap_or("");
        let cleaned = clean(&content_text(raw_text));
        let trimmed = py_strip(&cleaned);
        let text = if trimmed.is_empty() {
            "[sin texto]".to_string()
        } else {
            trimmed.replace('\n', "\n      ")
        };
        write_line(out, &format!("{prefix}{hm}  {}: {text}", clean(&who)))?;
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
                "el destino existe y no es una carpeta",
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
    match DirBuilder::new().mode(0o700).create(dest) {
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
    media_dir: &Path,
) -> Result<(), AppError> {
    let expanded = expanduser(dest_arg);
    let dest = lexical_abspath(&expanded)
        .map_err(|e| AppError::Fail(format!("no se pudo resolver la carpeta de destino: {e}")))?;
    makedirs_leaf_0700(&dest)
        .map_err(|e| AppError::Fail(format!("no se pudo crear la carpeta de destino: {e}")))?;

    let cache_prefix = fs::canonicalize(media_dir).ok().map(|p| {
        let s = p.to_string_lossy().into_owned();
        if s.ends_with('/') { s } else { format!("{s}/") }
    });

    let mut copied: usize = 0;
    let mut missing: usize = 0;
    write_line(out, &format!("\nExtrayendo en {}", dest.display()))?;

    for (r, obj) in items {
        let src = obj
            .get("media")
            .and_then(|m| m.get("path"))
            .and_then(PyJson::as_str)
            .filter(|s| !s.is_empty());

        let dt = ts_to_madrid(r.timestamp);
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
        let etiqueta = if !fn_safe.is_empty() {
            fn_safe
        } else {
            let kind_safe = obj
                .get("kind")
                .filter(|v| v.is_truthy())
                .map(|v| safe_name(&v.py_str()))
                .unwrap_or_default();
            let prefix = if kind_safe.is_empty() {
                "adjunto"
            } else {
                &kind_safe
            };
            format!("{prefix}-{dt_compact}")
        };

        let valid_real: Option<PathBuf> = (|| {
            let cache_prefix = cache_prefix.as_deref()?;
            let src = src?;
            let real = fs::canonicalize(src).ok()?;
            let real_str = real.to_string_lossy();
            if !real_str.starts_with(cache_prefix) {
                return None;
            }
            let meta = fs::metadata(&real).ok()?;
            if !meta.is_file() {
                return None;
            }
            Some(real)
        })();

        let Some(real) = valid_real else {
            let is_revoked = obj.get("kind").and_then(PyJson::as_str) == Some("revoked");
            if !is_revoked {
                missing += 1;
                write_line(
                    out,
                    &format!("  no descargado: {dt_ymd_hm}  {etiqueta}  (ábrelo en ZapFast)"),
                )?;
            }
            continue;
        };

        let (stem, ext_from_label) = py_splitext(&etiqueta);
        let real_str = real.to_string_lossy();
        let ext = if !ext_from_label.is_empty() {
            ext_from_label.to_string()
        } else {
            let (_, real_ext) = py_splitext(&real_str);
            truncate_chars(real_ext, 10).to_string()
        };

        let mut target = dest.join(format!("{stem}{ext}"));
        let mut n: usize = 1;
        while fs::symlink_metadata(&target).is_ok() {
            n += 1;
            target = dest.join(format!("{stem} ({n}){ext}"));
        }

        let mut fin = fs::File::open(&real)
            .map_err(|e| AppError::Fail(format!("no se pudo leer el adjunto: {e}")))?;
        let mut fout = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&target)
            .map_err(|e| AppError::Fail(format!("no se pudo crear el archivo de destino: {e}")))?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600))
            .map_err(|e| AppError::Fail(format!("no se pudieron aplicar permisos: {e}")))?;
        io::copy(&mut fin, &mut fout)
            .map_err(|e| AppError::Fail(format!("error al copiar el adjunto: {e}")))?;

        copied += 1;
        let target_str = target.to_string_lossy();
        write_line(out, &format!("  copiado: {}", py_basename(&target_str)))?;
    }
    write_line(out, &format!("{copied} copiados, {missing} sin descargar."))?;
    Ok(())
}

/// Run the requested command against `source_dir` with `key_hex`, writing output to `out`.
pub fn run_command(
    args: &Args,
    since: Option<i64>,
    until: Option<i64>,
    source_dir: &Path,
    media_dir: &Path,
    key_hex: &Zeroizing<String>,
    out: &mut impl Write,
) -> Result<OpenRoute, AppError> {
    let (loaded, route) = with_archive(source_dir, key_hex, |conn| {
        let chats = load_chats(conn)?;

        if args.chats {
            return Ok(LoadedData::Chats { chats });
        }

        let names = load_contact_names(conn)?;

        if args.adjuntos {
            let chat = match args.chat.as_deref() {
                Some(q) => Some(resolve_chat(&chats, q).map_err(QueryError::App)?.clone()),
                None => None,
            };
            let mut where_parts: Vec<String> = vec![
                "content IS NOT NULL".to_string(),
                "content LIKE '{%'".to_string(),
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
            let sql = format!(
                "SELECT chat, sender, sender_name, from_me, timestamp, content FROM messages WHERE {} ORDER BY timestamp ASC",
                where_parts.join(" AND ")
            );
            let rows = query_messages_with_chat(conn, &sql, &params)?;
            return Ok(LoadedData::Adjuntos {
                chats,
                names,
                chat,
                rows,
            });
        }

        if let Some(ref chat_q) = args.chat {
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
            let mut limit_n = args.ultimos;
            if limit_n.is_none() && since.is_none() {
                limit_n = Some(50);
            }
            let is_truthy_limit = limit_n.is_some_and(|n| n != 0);
            let order = if is_truthy_limit { "DESC" } else { "ASC" };
            let limit_sql = if let Some(n) = limit_n
                && n != 0
            {
                params.push(Value::Integer(n));
                format!(" LIMIT ?{}", params.len())
            } else {
                String::new()
            };
            let sql = format!(
                "SELECT sender, sender_name, from_me, timestamp, content FROM messages WHERE {} ORDER BY timestamp {order}{limit_sql}",
                where_parts.join(" AND ")
            );
            let mut rows = query_messages_for_chat(conn, &sql, &params, &chat.id)?;
            if is_truthy_limit {
                rows.reverse();
            }
            return Ok(LoadedData::ChatMessages { names, chat, rows });
        }

        // --buscar
        let mut where_parts: Vec<String> = vec!["content IS NOT NULL".to_string()];
        let mut params: Vec<Value> = Vec::new();
        if let Some(s) = since {
            params.push(Value::Integer(s));
            where_parts.push(format!("timestamp >= ?{}", params.len()));
        }
        if let Some(u) = until {
            params.push(Value::Integer(u));
            where_parts.push(format!("timestamp < ?{}", params.len()));
        }
        let sql = format!(
            "SELECT chat, sender, sender_name, from_me, timestamp, content FROM messages WHERE {} ORDER BY timestamp ASC",
            where_parts.join(" AND ")
        );
        let rows = query_messages_with_chat(conn, &sql, &params)?;
        Ok(LoadedData::Buscar { chats, names, rows })
    })
    .map_err(|err| match err {
        Ok(app_err) => app_err,
        Err(DbError::MissingArchive) => {
            AppError::Fail("no encuentro archive.db en la carpeta de ZapFast".to_string())
        }
        Err(DbError::Sqlite(msg)) | Err(DbError::Io(msg)) => AppError::Fail(msg),
    })?;

    // Connection is now closed; format and print everything from memory.
    let rango_txt = if args.hoy {
        "hoy".to_string()
    } else if let Some(ref d) = args.desde
        && !d.is_empty()
    {
        format!("desde {d}")
    } else {
        "todo el historial".to_string()
    };

    match loaded {
        LoadedData::Chats { chats } => {
            print_chats(out, &chats, args.limite, args.grupos)?;
        }
        LoadedData::Adjuntos {
            chats,
            names,
            chat,
            rows,
        } => {
            let chat_names: HashMap<&SqlVal, &str> =
                chats.iter().map(|c| (&c.id, c.name.as_str())).collect();
            let nombre_filter = args.nombre.as_deref().filter(|s| !s.is_empty()).map(norm);

            let mut parsed_hits: Vec<(&MessageRow, PyJson)> = Vec::new();
            for r in &rows {
                let Some(raw) = r.content.as_deref() else {
                    continue;
                };
                let Ok(obj) = parse_json(raw) else {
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
                if let Some(ref nf) = nombre_filter {
                    let fn_str = obj
                        .get("file_name")
                        .filter(|v| v.is_truthy())
                        .map(PyJson::py_str)
                        .unwrap_or_default();
                    if !norm(&fn_str).contains(nf) {
                        continue;
                    }
                }
                parsed_hits.push((r, obj));
            }

            let limit_n = match args.ultimos {
                Some(n) if n != 0 => n,
                _ => 50,
            };
            let shown = py_slice_tail(&parsed_hits, limit_n);
            let por_tipo = most_common(parsed_hits.iter().map(|(_, o)| {
                o.get("kind")
                    .map(PyJson::py_str)
                    .unwrap_or_else(|| "None".to_string())
            }));
            let ambito = match chat {
                Some(ref c) => clean(&c.name),
                None => "todos los chats".to_string(),
            };
            let tipo_summary = por_tipo
                .iter()
                .map(|(k, n)| format!("{k}: {n}"))
                .collect::<Vec<_>>()
                .join(", ");
            write_line(
                out,
                &format!(
                    "Adjuntos — {} ({rango_txt}, {ambito}); {tipo_summary}",
                    parsed_hits.len()
                ),
            )?;
            write_line(
                out,
                &format!(
                    "Mostrando los últimos {}. Campos que no son metadatos simples se omiten.\n",
                    shown.len()
                ),
            )?;

            let key_re = sensitive_key_re();
            for (r, obj) in shown {
                let dt_str = fmt_ts(r.timestamp);
                let who = clean(&sender_label(r, &names));
                let label = clean(chat_names.get(&r.chat).copied().unwrap_or("(sin nombre)"));
                let kind_str = obj
                    .get("kind")
                    .map(PyJson::py_str)
                    .unwrap_or_else(|| "None".to_string());
                let mut partes: Vec<String> = Vec::new();
                let mut keys: Vec<&str> = Vec::new();
                if let Some(entries) = obj.as_object() {
                    for (k, v) in entries {
                        keys.push(k.as_str());
                        if k == "kind" {
                            continue;
                        }
                        if v.is_scalar_metadata() && !key_re.is_match(k) {
                            let v_str = v.py_str();
                            if v_str.chars().count() <= 120 {
                                partes.push(format!("{k}={}", clean(&v_str)));
                            }
                        }
                    }
                }
                keys.sort();
                write_line(
                    out,
                    &format!(
                        "{dt_str}  [{label}] {who}: {kind_str}  {}",
                        partes.join("  ")
                    ),
                )?;
                write_line(out, &format!("      campos: {}", keys.join(", ")))?;
            }

            if let Some(ref dest_arg) = args.extraer {
                let refs: Vec<(&MessageRow, &PyJson)> =
                    shown.iter().map(|(r, o)| (*r, o)).collect();
                extract_attachments(out, &refs, dest_arg, media_dir)?;
            }
        }
        LoadedData::ChatMessages { names, chat, rows } => {
            write_line(
                out,
                &format!(
                    "{} — {} mensajes ({rango_txt})",
                    clean(&chat.name),
                    rows.len()
                ),
            )?;
            if rows.is_empty() {
                write_line(out, "(sin mensajes en ese rango)")?;
            } else {
                print_messages(out, &rows, &names, None)?;
            }
        }
        LoadedData::Buscar { chats, names, rows } => {
            let query = args.buscar.as_deref().unwrap_or("");
            let needle = norm(query);
            let mut hits: Vec<MessageRow> = Vec::new();
            for mut r in rows {
                let text = content_text(r.content.as_deref().unwrap_or(""));
                if !needle.is_empty() && norm(&text).contains(&needle) {
                    r.content = Some(text);
                    hits.push(r);
                }
            }
            let chat_names: HashMap<&SqlVal, &str> =
                chats.iter().map(|c| (&c.id, c.name.as_str())).collect();
            let por_chat = most_common(hits.iter().map(|r| {
                chat_names
                    .get(&r.chat)
                    .copied()
                    .unwrap_or("(sin nombre)")
                    .to_string()
            }));
            write_line(
                out,
                &format!(
                    "«{}» — {} coincidencias ({rango_txt})",
                    clean(query),
                    hits.len()
                ),
            )?;
            for (name, n) in por_chat {
                write_line(out, &format!("  · {}: {n}", clean(&name)))?;
            }
            if !hits.is_empty() {
                let limit_n = match args.ultimos {
                    Some(n) if n != 0 => n,
                    _ => 20,
                };
                write_line(out, "\nÚltimas coincidencias:")?;
                for r in py_slice_tail(&hits, limit_n) {
                    let r_label = chat_names.get(&r.chat).copied().unwrap_or("(sin nombre)");
                    print_messages(out, std::slice::from_ref(r), &names, Some(r_label))?;
                }
            }
        }
    }

    Ok(route)
}
