use std::fs::{self, DirBuilder, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, ErrorCode, OpenFlags};
use zeroize::Zeroizing;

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
            fill_random(&mut rnd)?;
            let mut suffix = String::with_capacity(24);
            for b in rnd {
                suffix.push_str(&format!("{b:02x}"));
            }
            let candidate = base.join(format!("zapfast-reader-{suffix}"));
            match DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no se pudo crear el directorio temporal",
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

fn fill_random(buf: &mut [u8]) -> io::Result<()> {
    // SAFETY: getrandom is a standard Linux syscall exposed via libc.
    let mut filled = 0;
    while filled < buf.len() {
        let ret = unsafe {
            libc::getrandom(
                buf[filled..].as_mut_ptr().cast::<libc::c_void>(),
                buf.len() - filled,
                0,
            )
        };
        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        filled += ret as usize;
    }
    Ok(())
}

/// Percent-encode a filesystem path for use in a `file:` SQLite URI.
fn encode_sqlite_uri_path(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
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
    match err {
        rusqlite::Error::SqliteFailure(ffi_err, _) => {
            format!(
                "sqlcipher: error {:?} (código {})",
                ffi_err.code, ffi_err.extended_code
            )
        }
        _ => "sqlcipher: error al consultar la base de datos".to_string(),
    }
}

fn configure_connection(conn: &Connection, key_hex: &Zeroizing<String>) -> rusqlite::Result<()> {
    let mut pragma = Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", key_hex.as_str()));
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

fn copy_file_0600(src: &Path, dst: &Path) -> io::Result<()> {
    let mut fin = fs::File::open(src)?;
    let mut fout = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dst)?;
    fs::set_permissions(dst, fs::Permissions::from_mode(0o600))?;
    io::copy(&mut fin, &mut fout)?;
    Ok(())
}

/// Execute all queries in a single read transaction against `source_dir/archive.db`.
///
/// Primary route: direct read-only URI (`?mode=ro&readonly_shm=1`) without copying.
/// Fallback route (only on CANTOPEN / BUSY / READONLY): copies `archive.db` (+ `-wal`, `-shm`)
/// into a fresh 0700 temp dir with 0600 files, runs queries with `query_only = ON`,
/// and always removes the temp dir via RAII.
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
        let uri = format!(
            "file:{}?mode=ro&readonly_shm=1",
            encode_sqlite_uri_path(&db_path)
        );
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&uri, flags)?;
        configure_connection(&conn, key_hex)?;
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

    // Fallback route: copy encrypted files into a fresh 0700 temp dir.
    let guard = TempDirGuard::create().map_err(|e| Err(DbError::Io(e.to_string())))?;
    for suffix in ["", "-wal", "-shm"] {
        let fname = format!("{DB_NAME}{suffix}");
        let src = source_dir.join(&fname);
        if src.exists() {
            let dst = guard.path().join(&fname);
            copy_file_0600(&src, &dst).map_err(|e| Err(DbError::Io(e.to_string())))?;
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
        run_in_read_tx(&conn, &f)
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
