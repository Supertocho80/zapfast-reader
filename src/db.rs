use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, ErrorCode, OpenFlags};
use zeroize::Zeroizing;

use crate::keyring::KeyringError;
use crate::platform;
use crate::pytext::py_float_repr;

pub const DB_NAME: &str = "archive.db";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenRoute {
    Direct,
    Copy,
}

#[derive(Debug)]
pub enum DbError {
    MissingArchive,
    Sqlite(String),
    Io(String),
}

/// Error returned from a query closure inside `with_archive`.
pub enum QueryError<E> {
    Sqlite(rusqlite::Error),
    App(E),
}

impl<E> From<rusqlite::Error> for QueryError<E> {
    fn from(e: rusqlite::Error) -> Self {
        QueryError::Sqlite(e)
    }
}

/// SQLite value mapped to Python-like semantics (never panics on NULL, BLOB, or invalid UTF-8).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SqlVal {
    Null,
    Int(i64),
    FloatBits(u64),
    Text(String),
    Blob(Vec<u8>),
}

impl SqlVal {
    pub fn from_value_ref(v: ValueRef<'_>) -> Self {
        match v {
            ValueRef::Null => SqlVal::Null,
            ValueRef::Integer(i) => SqlVal::Int(i),
            ValueRef::Real(f) => SqlVal::FloatBits(f.to_bits()),
            ValueRef::Text(bytes) => SqlVal::Text(String::from_utf8_lossy(bytes).into_owned()),
            ValueRef::Blob(bytes) => SqlVal::Blob(bytes.to_vec()),
        }
    }

    pub fn is_truthy(&self) -> bool {
        match self {
            SqlVal::Null => false,
            SqlVal::Int(i) => *i != 0,
            SqlVal::FloatBits(bits) => f64::from_bits(*bits) != 0.0,
            SqlVal::Text(s) => !s.is_empty(),
            SqlVal::Blob(b) => !b.is_empty(),
        }
    }

    pub fn as_opt_str(&self) -> Option<String> {
        match self {
            SqlVal::Null => None,
            SqlVal::Text(s) => Some(s.clone()),
            SqlVal::Int(i) => Some(i.to_string()),
            SqlVal::FloatBits(bits) => Some(py_float_repr(f64::from_bits(*bits))),
            SqlVal::Blob(b) => Some(String::from_utf8_lossy(b).into_owned()),
        }
    }

    pub fn as_str_or_empty(&self) -> String {
        self.as_opt_str().unwrap_or_default()
    }

    pub fn as_i64_or_zero(&self) -> i64 {
        match self {
            SqlVal::Int(i) => *i,
            SqlVal::FloatBits(bits) => f64::from_bits(*bits) as i64,
            SqlVal::Text(s) => s.trim().parse::<i64>().unwrap_or(0),
            SqlVal::Null | SqlVal::Blob(_) => 0,
        }
    }

    pub fn as_f64_or_zero(&self) -> f64 {
        match self {
            SqlVal::Int(i) => *i as f64,
            SqlVal::FloatBits(bits) => f64::from_bits(*bits),
            SqlVal::Text(s) => s.trim().parse::<f64>().unwrap_or(0.0),
            SqlVal::Null | SqlVal::Blob(_) => 0.0,
        }
    }

    /// Bind value for `WHERE chat = ?1`.
    pub fn to_rusqlite_value(&self) -> rusqlite::types::Value {
        match self {
            SqlVal::Null => rusqlite::types::Value::Null,
            SqlVal::Int(i) => rusqlite::types::Value::Integer(*i),
            SqlVal::FloatBits(bits) => rusqlite::types::Value::Real(f64::from_bits(*bits)),
            SqlVal::Text(s) => rusqlite::types::Value::Text(s.clone()),
            SqlVal::Blob(b) => rusqlite::types::Value::Blob(b.clone()),
        }
    }
}

/// RAII guard for the temporary copy directory: always deleted on drop.
struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create() -> io::Result<Self> {
        let base = std::env::temp_dir();
        for _ in 0..64 {
            let mut rnd = [0u8; 12];
            getrandom::fill(&mut rnd).map_err(io::Error::other)?;
            let mut suffix = String::with_capacity(24);
            for b in rnd {
                suffix.push_str(&format!("{b:02x}"));
            }
            let candidate = base.join(format!("zapfast-reader-{suffix}"));
            match platform::create_private_dir(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not create temporary directory",
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn percent_encode_uri_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 16);
    for &b in bytes {
        match b {
            b'%' => out.push_str("%25"),
            b'?' => out.push_str("%3F"),
            b'#' => out.push_str("%23"),
            0x20..=0x7E => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Percent-encode a filesystem path for use in a `file:` SQLite URI.
#[cfg(not(windows))]
pub(crate) fn encode_sqlite_uri_path(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    percent_encode_uri_bytes(path.as_os_str().as_bytes())
}

/// Percent-encode a Windows filesystem path for use in a `file://` SQLite URI.
#[cfg(windows)]
pub(crate) fn encode_sqlite_uri_path(path: &Path) -> String {
    let abs = if path.is_relative() {
        std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    let s = abs.to_string_lossy();
    let normalized = if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s.into_owned()
    };
    let mut slashed = normalized.replace('\\', "/");
    let bytes = slashed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        slashed.insert(0, '/');
    }
    percent_encode_uri_bytes(slashed.as_bytes())
}

fn is_fallback_eligible(err: &rusqlite::Error) -> bool {
    match err {
        rusqlite::Error::SqliteFailure(ffi_err, _) => matches!(
            ffi_err.code,
            ErrorCode::CannotOpen | ErrorCode::DatabaseBusy | ErrorCode::ReadOnly
        ),
        _ => false,
    }
}

/// Sanitize a rusqlite error without ever exposing the PRAGMA key or raw SQL.
fn sanitize_sqlite_error(err: &rusqlite::Error) -> String {
    const KEY_HINT: &str = "; the key in the OS keyring does not open this archive";
    const SCHEMA_HINT: &str = "; the archive layout is not recognized, this ZapFast version may need a newer zapfast-reader";

    match err {
        rusqlite::Error::SqliteFailure(ffi_err, _) => {
            let base = format!(
                "sqlcipher: error {:?} (code {})",
                ffi_err.code, ffi_err.extended_code
            );
            match ffi_err.code {
                ErrorCode::NotADatabase => format!("{base}{KEY_HINT}"),
                ErrorCode::Unknown if ffi_err.extended_code.get() == 1 => {
                    format!("{base}{SCHEMA_HINT}")
                }
                _ => base,
            }
        }
        rusqlite::Error::SqlInputError { error, .. } => {
            format!(
                "sqlcipher: error {:?} (code {}){SCHEMA_HINT}",
                error.code, error.extended_code
            )
        }
        _ => "sqlcipher: error querying the database".to_string(),
    }
}

fn configure_connection(conn: &Connection, key_hex: &Zeroizing<String>) -> rusqlite::Result<()> {
    const PREFIX: &str = "PRAGMA key = \"x'";
    const SUFFIX: &str = "'\";";
    let mut pragma = Zeroizing::new(String::with_capacity(
        PREFIX.len() + key_hex.len() + SUFFIX.len(),
    ));
    pragma.push_str(PREFIX);
    pragma.push_str(key_hex.as_str());
    pragma.push_str(SUFFIX);
    // SQLCipher otherwise logs a wrong key to stderr on its own.
    let _ = conn.execute_batch("PRAGMA cipher_log_level = NONE;");
    let res = conn.execute_batch(&pragma);
    pragma.clear();
    res?;
    conn.execute_batch("PRAGMA query_only = ON;")?;
    conn.busy_timeout(Duration::from_millis(500))?;
    Ok(())
}

fn run_in_read_tx<T, E, F>(conn: &Connection, f: &F) -> Result<T, QueryError<E>>
where
    F: Fn(&Connection) -> Result<T, QueryError<E>>,
{
    conn.execute_batch("BEGIN DEFERRED;")?;
    let res = f(conn);
    let _ = conn.execute_batch("ROLLBACK;");
    res
}

fn copy_file_private(src: &Path, dst: &Path) -> io::Result<()> {
    let mut fin = fs::File::open(src)?;
    let mut fout = platform::create_private_file(dst)?;
    io::copy(&mut fin, &mut fout)?;
    Ok(())
}

fn open_direct_connection(
    db_path: &Path,
    key_hex: &Zeroizing<String>,
) -> rusqlite::Result<Connection> {
    // Even in read-only mode SQLite creates a missing -wal next to the archive. Without
    // both live sidecar files, report "cannot open" so the caller reads a private copy.
    let sidecar = |suffix: &str| {
        db_path
            .with_file_name(format!("{DB_NAME}{suffix}"))
            .exists()
    };
    if !sidecar("-wal") || !sidecar("-shm") {
        return Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CANTOPEN),
            None,
        ));
    }

    let encoded = encode_sqlite_uri_path(db_path);
    let uri = if cfg!(windows) {
        format!("file://{encoded}?mode=ro&readonly_shm=1")
    } else {
        format!("file:{encoded}?mode=ro&readonly_shm=1")
    };
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(&uri, flags)?;
    configure_connection(&conn, key_hex)?;
    Ok(conn)
}

fn run_copy_fallback<T, E, F>(
    source_dir: &Path,
    key_hex: &Zeroizing<String>,
    f: &F,
) -> Result<(T, OpenRoute), Result<E, DbError>>
where
    F: Fn(&Connection) -> Result<T, QueryError<E>>,
{
    let guard = TempDirGuard::create().map_err(|e| Err(DbError::Io(e.to_string())))?;
    // Copy only archive.db and -wal; SQLite rebuilds -shm from the WAL (and on Windows
    // -shm holds mandatory byte-range locks).
    for suffix in ["", "-wal"] {
        let fname = format!("{DB_NAME}{suffix}");
        let src = source_dir.join(&fname);
        if src.exists() {
            let dst = guard.path().join(&fname);
            copy_file_private(&src, &dst).map_err(|e| Err(DbError::Io(e.to_string())))?;
        }
    }
    let copy_db = guard.path().join(DB_NAME);
    if !copy_db.exists() {
        return Err(Err(DbError::MissingArchive));
    }

    let copy_res: Result<T, QueryError<E>> = (|| {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&copy_db, flags)?;
        configure_connection(&conn, key_hex)?;
        run_in_read_tx(&conn, f)
    })();

    // Ensure connection is dropped before guard cleans up the temp dir.
    drop(guard);

    match copy_res {
        Ok(val) => {
            #[cfg(feature = "test-hooks")]
            if std::env::var("ZFR_TEST_ROUTE").as_deref() == Ok("1") {
                eprintln!("route: copy");
            }
            Ok((val, OpenRoute::Copy))
        }
        Err(QueryError::App(app_err)) => Err(Ok(app_err)),
        Err(QueryError::Sqlite(e)) => Err(Err(DbError::Sqlite(sanitize_sqlite_error(&e)))),
    }
}

/// Execute all queries in a single read transaction against `source_dir/archive.db`.
///
/// Primary route, when `-wal` and `-shm` exist (ZapFast is running): direct read-only URI
/// (`?mode=ro&readonly_shm=1`) without copying.
/// Fallback route (only on CANTOPEN / BUSY / READONLY): copies `archive.db` (+ `-wal`)
/// into a fresh private temp dir, runs queries with `query_only = ON`, and always removes
/// the temp dir via RAII.
pub fn with_archive<T, E, F>(
    source_dir: &Path,
    key_hex: &Zeroizing<String>,
    f: F,
) -> Result<(T, OpenRoute), Result<E, DbError>>
where
    F: Fn(&Connection) -> Result<T, QueryError<E>>,
{
    let db_path = source_dir.join(DB_NAME);
    if !db_path.exists() {
        return Err(Err(DbError::MissingArchive));
    }

    // Primary route: direct read-only open with readonly_shm=1.
    let direct_res: Result<T, QueryError<E>> = (|| {
        let conn = open_direct_connection(&db_path, key_hex)?;
        run_in_read_tx(&conn, &f)
    })();

    match direct_res {
        Ok(val) => {
            #[cfg(feature = "test-hooks")]
            if std::env::var("ZFR_TEST_ROUTE").as_deref() == Ok("1") {
                eprintln!("route: direct");
            }
            return Ok((val, OpenRoute::Direct));
        }
        Err(QueryError::App(app_err)) => return Err(Ok(app_err)),
        Err(QueryError::Sqlite(ref e)) if is_fallback_eligible(e) => {
            // Fall through to encrypted temporary copy route.
        }
        Err(QueryError::Sqlite(e)) => {
            return Err(Err(DbError::Sqlite(sanitize_sqlite_error(&e))));
        }
    }

    run_copy_fallback(source_dir, key_hex, &f)
}

#[derive(Debug)]
pub enum SessionError<E> {
    MissingArchive,
    Keyring(KeyringError),
    Sqlite(String),
    Io(String),
    App(E),
}

const KEEP_OPEN: bool = cfg!(not(windows));

#[cfg(not(windows))]
fn file_id(meta: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

#[cfg(windows)]
fn file_id(_meta: &fs::Metadata) -> (u64, u64) {
    (0, 0)
}

struct OpenDirect {
    conn: Connection,
    dev: u64,
    ino: u64,
}

/// Lazy read-only session over `archive.db` for the MCP server.
///
/// - Opens lazily on the first tool call; never caches failures or retains the key.
/// - On Linux, keeps a direct read-only connection open between calls, running each call
///   in a short `BEGIN DEFERRED` / `ROLLBACK` read transaction so new WAL commits are
///   visible and ZapFast's WAL checkpointing is never blocked, and reopens (at most once
///   per call) if `archive.db`'s `(dev, ino)` changed or the connection errors.
/// - On Windows, opens and closes the connection per call so ZapFast is never blocked
///   from renaming or deleting `archive.db`.
/// - If the direct route needs the encrypted temp-copy fallback, uses it per call and
///   immediately deletes the temporary copy.
#[derive(Default)]
pub struct ArchiveSession {
    direct: Option<OpenDirect>,
}

impl ArchiveSession {
    pub fn new() -> Self {
        Self { direct: None }
    }

    pub fn is_connected(&self) -> bool {
        self.direct.is_some()
    }

    pub fn execute<T, E, K, F>(
        &mut self,
        source_dir: &Path,
        key_provider: K,
        f: F,
    ) -> Result<(T, OpenRoute), SessionError<E>>
    where
        K: FnOnce(&Path) -> Result<Zeroizing<String>, KeyringError>,
        F: Fn(&Connection) -> Result<T, QueryError<E>>,
    {
        let db_path = source_dir.join(DB_NAME);
        let meta = match fs::metadata(&db_path) {
            Ok(m) => m,
            Err(_) => {
                self.direct = None;
                return Err(SessionError::MissingArchive);
            }
        };
        let (dev, ino) = file_id(&meta);

        // Fast path: reuse existing direct connection if (dev, ino) matches.
        if let Some(ref open) = self.direct {
            if open.dev == dev && open.ino == ino {
                match run_in_read_tx(&open.conn, &f) {
                    Ok(val) => return Ok((val, OpenRoute::Direct)),
                    Err(QueryError::App(e)) => return Err(SessionError::App(e)),
                    Err(QueryError::Sqlite(_)) => {
                        // Drop broken connection and fall through to reopen once.
                        self.direct = None;
                    }
                }
            } else {
                // File was replaced; drop stale connection before reopening.
                self.direct = None;
            }
        }

        // Slow path: reopen once for this call.
        let meta = match fs::metadata(&db_path) {
            Ok(m) => m,
            Err(_) => return Err(SessionError::MissingArchive),
        };
        let (dev, ino) = file_id(&meta);

        let key_hex = key_provider(source_dir).map_err(SessionError::Keyring)?;

        let direct_open_res: Result<(Connection, Result<T, QueryError<E>>), rusqlite::Error> =
            open_direct_connection(&db_path, &key_hex).map(|conn| {
                let res = run_in_read_tx(&conn, &f);
                (conn, res)
            });

        match direct_open_res {
            Ok((conn, Ok(val))) => {
                drop(key_hex);
                if KEEP_OPEN {
                    self.direct = Some(OpenDirect { conn, dev, ino });
                }
                return Ok((val, OpenRoute::Direct));
            }
            Ok((conn, Err(QueryError::App(e)))) => {
                drop(key_hex);
                if KEEP_OPEN {
                    self.direct = Some(OpenDirect { conn, dev, ino });
                }
                return Err(SessionError::App(e));
            }
            Ok((_, Err(QueryError::Sqlite(ref e)))) if is_fallback_eligible(e) => {
                // Fall through to per-call encrypted copy fallback.
            }
            Err(ref e) if is_fallback_eligible(e) => {
                // Fall through to per-call encrypted copy fallback.
            }
            Ok((_, Err(QueryError::Sqlite(e)))) | Err(e) => {
                drop(key_hex);
                return Err(SessionError::Sqlite(sanitize_sqlite_error(&e)));
            }
        }

        // Per-call encrypted temporary copy fallback (never retained across calls).
        let fallback_res = run_copy_fallback(source_dir, &key_hex, &f);
        drop(key_hex);

        match fallback_res {
            Ok((val, route)) => Ok((val, route)),
            Err(Ok(app_err)) => Err(SessionError::App(app_err)),
            Err(Err(DbError::MissingArchive)) => Err(SessionError::MissingArchive),
            Err(Err(DbError::Sqlite(msg))) => Err(SessionError::Sqlite(msg)),
            Err(Err(DbError::Io(msg))) => Err(SessionError::Io(msg)),
        }
    }
}
