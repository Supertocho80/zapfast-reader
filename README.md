# zapfast-reader

Read-only command-line tool in Rust for inspecting ZapFast's SQLCipher-encrypted WhatsApp archive (`archive.db`).

`zapfast-reader` lists chats, reads message history, searches message text, and lists or extracts already-downloaded attachments without modifying the archive or touching your WhatsApp session credentials.

> **Disclaimer:** `zapfast-reader` is an unofficial, independent tool and is not affiliated with, endorsed by, or maintained by ZapFast or WhatsApp.

> **Privacy note:** Everything runs locally on your machine. `zapfast-reader` makes no network requests, never writes to `archive.db`, never opens `session.db`, and redacts WhatsApp JIDs and phone numbers before printing output.

## Requirements

- **OS:** Linux only.
- **ZapFast:** installed and linked with at least one account (`archive.db` present in ZapFast's state directory).
- **OS Keyring:** a running, unlocked Secret Service provider over D-Bus (such as GNOME Keyring or KDE Wallet with Secret Service enabled) containing ZapFast's archive key.
- **Rust toolchain:** Rust **1.89.0 or newer** (edition 2024; required by `rusqlite` 0.44 and `secret-service` 6.0) and Cargo.
- **SQLCipher library** (choose one of the two build options):
  - **System `libsqlcipher` (default):** dynamically links against the system library via `pkg-config`:
    - Arch Linux: `sudo pacman -S sqlcipher pkgconf`
    - Debian / Ubuntu: `sudo apt install libsqlcipher-dev pkg-config`
    - Fedora: `sudo dnf install sqlcipher-devel pkgconf-pkg-config`
  - **Bundled build (`--no-default-features --features bundled`):** compiles SQLCipher and OpenSSL statically from vendored sources. Requires a C compiler (`gcc` or `clang`), `make`, and `perl`.

## Installation

1. Clone the repository:

```bash
git clone https://github.com/Supertocho80/zapfast-reader-rs.git
cd zapfast-reader-rs
```

2. Build the release binary:

```bash
# Using system libsqlcipher (default):
cargo build --release

# Or with statically bundled SQLCipher + OpenSSL:
cargo build --release --no-default-features --features bundled
```

3. Install to `~/.local/bin`:

```bash
install -Dm755 target/release/zapfast-reader ~/.local/bin/zapfast-reader
```

Make sure `~/.local/bin` is on your `PATH`.

4. Verify it works:

```bash
zapfast-reader --chats --limit 5
```

## Usage

```bash
zapfast-reader --chats [--groups] [--limit N]
zapfast-reader --chat "name" [--today | --since YYYY-MM-DD] [--last N]
zapfast-reader --search "text" [--today | --since YYYY-MM-DD] [--last N]
zapfast-reader --attachments [--chat "name"] [--name TEXT] [--today | --since YYYY-MM-DD] [--last N]
zapfast-reader --attachments --chat "name" --extract DIR [--name TEXT] [--today | --since YYYY-MM-DD] [--last N]
```

### Options

| Option | Description |
| --- | --- |
| `-h`, `--help` | Show help message and exit |
| `--version` | Show program version and exit |
| `--chats` | List chats ordered by recent activity |
| `--groups` | With `--chats`: show group chats only |
| `--limit N` | With `--chats`: maximum number of chats to show (default: `40`) |
| `--chat NAME` | Show messages from a chat (case-insensitive, accent-insensitive partial match) |
| `--search TEXT` | Search text across all messages |
| `--today` | Filter to messages from today (in the configured timezone) |
| `--since YYYY-MM-DD` | Filter to messages on or after this date (in the configured timezone) |
| `--last N` | Show the `N` most recent matching messages (defaults: `50` for `--chat` without `--since`/`--today` and for `--attachments`; `20` for `--search`) |
| `--attachments` | List non-text attachments with safe scalar metadata |
| `--extract DIR` | With `--attachments` and `--chat`: copy downloaded attachments into `DIR` |
| `--name TEXT` | With `--attachments`: only include files whose name contains `TEXT` |
| `--account ID` | ZapFast account ID (`[A-Za-z0-9_-]+`, ASCII only) |
| `--state-dir DIR` | ZapFast state root directory |
| `--cache-dir DIR` | ZapFast cache root directory (allowed root for attachment extraction) |
| `--timezone IANA` | IANA timezone name for displaying dates/times and computing `--today`/`--since` |

For backwards compatibility, legacy exact-match Spanish option aliases (`--grupos`, `--limite`, `--buscar`, `--hoy`, `--desde`, `--ultimos`, `--adjuntos`, `--extraer`, `--nombre`) are also accepted.

### Configuration

Precedence is **CLI option > environment variable > default**. Empty environment variable values are treated as unset.

| Setting | CLI option | Environment variable | Default |
| --- | --- | --- | --- |
| Account ID | `--account ID` | `ZAPFAST_ACCOUNT` | `1` |
| State root | `--state-dir DIR` | `ZAPFAST_STATE_DIR` | `$XDG_STATE_HOME/zapfast` (if `XDG_STATE_HOME` is absolute), else `~/.local/state/zapfast` |
| Archive file | *(derived)* | *(derived)* | `<state-dir>/accounts/<account>/archive.db` |
| Cache root | `--cache-dir DIR` | `ZAPFAST_CACHE_DIR` | `$XDG_CACHE_HOME/zapfast` (if `XDG_CACHE_HOME` is absolute), else `~/.cache/zapfast` |
| Timezone | `--timezone IANA` | `ZAPFAST_TIMEZONE` | System IANA timezone, falling back to `UTC` if unavailable |

### Examples

```bash
# List the 20 most recent group chats
zapfast-reader --chats --groups --limit 20

# Read the last 30 messages in a chat
zapfast-reader --chat "Demo Project" --last 30

# Search messages since a given date in a specific timezone
zapfast-reader --search "invoice" --since 2025-01-15 --timezone Europe/London

# List PDF attachments in a chat and extract downloaded files
zapfast-reader --attachments --chat "Demo Project" --name ".pdf" --extract ~/demo-exports

# Inspect a second ZapFast account
zapfast-reader --account 2 --chats --limit 10
```

## Security guarantees

- **In-memory key handling:** the 32-byte archive key is retrieved from Secret Service over D-Bus using a Diffie-Hellman encrypted session (pure-Rust cryptography) under service `rocks.zapfast.ZapFast` and username `archive-<sha256(canonical account state directory)>`. `zapfast-reader` never unlocks the keyring, never triggers interactive prompts, and spawns no external processes.
- **Zeroization:** raw key bytes, the hex-encoded key, and the `PRAGMA key` statement are zeroized in memory after use. The key is never printed, logged, written to disk, or passed in command-line arguments.
- **Never touches `session.db`:** only `<state-dir>/accounts/<account>/archive.db` (and its `-wal`/`-shm` sidecars when present) is read.
- **Redaction:** JIDs (`@s.whatsapp.net`, `@g.us`, `@lid`, `@c.us`) and phone numbers are redacted before printing. Sensitive attachment metadata keys matching `key`, `url`, `path`, `sha`, `hash`, `enc`, `thumb`, `token`, `jid`, or `link` are omitted from output.
- **Safe attachment extraction:** only regular files whose canonical path lies strictly inside the configured cache directory are copied. Destination directories are created with mode `0700`, copied files with mode `0600`, and existing files are never overwritten (collisions get a ` (2)`, ` (3)`, ... suffix).

## How the database is opened

1. **Primary route (direct read-only, no copy):** `archive.db` is opened via SQLite URI `file:<path>?mode=ro&readonly_shm=1` with flags `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_URI | SQLITE_OPEN_NO_MUTEX`, followed by `PRAGMA key`, `PRAGMA query_only = ON`, and a 500 ms `busy_timeout`. All queries execute inside a single `BEGIN DEFERRED` / `ROLLBACK` read transaction, results are collected into memory, and the connection is closed before anything is printed.
2. **Fallback route (temporary encrypted copy):** only if the primary route fails with `CannotOpen`, `DatabaseBusy`, or `ReadOnly` (including extended read-only codes), `archive.db` and any existing `-wal` and `-shm` files are copied into a fresh exclusive `0700` temporary directory (`zapfast-reader-*`) with `0600` file permissions, queried with `PRAGMA query_only = ON`, and unconditionally deleted on drop via RAII. A decrypted database is never written to disk. A wrong key (such as `NotADatabase`) fails immediately without triggering the fallback.

## Troubleshooting

- **`error: archive.db not found in <dir>; use --state-dir or --account to select a different ZapFast state directory or account`**
  ZapFast's archive file was not found at the resolved path. Verify that ZapFast is installed and linked, or pass `--state-dir` / `--account` (or set `ZAPFAST_STATE_DIR` / `ZAPFAST_ACCOUNT`).
- **`error: could not connect to the Secret Service keyring; make sure a keyring daemon is running`**
  No Secret Service provider responded over D-Bus. Make sure your desktop keyring daemon (e.g. GNOME Keyring) is running in the current session.
- **`error: no archive key found in the OS keyring for this account; make sure ZapFast is linked and check --state-dir / --account`**
  The keyring entry for `rocks.zapfast.ZapFast` matching the canonical account state directory was not found. Confirm you are pointing at the exact state directory and account that ZapFast uses.
- **`error: the OS keyring is locked; unlock it and try again`**
  The matching keyring entry exists but is locked. Unlock your OS keyring (for example by logging into your desktop session or unlocking it in your keyring manager) and re-run the command.
- **`error: the archive key in the OS keyring is invalid (expected 32 bytes)`**
  The stored secret does not have the expected 32-byte length.
- **`error: invalid account ID: only ASCII letters, digits, '_' and '-' are allowed`**
  The `--account` option or `ZAPFAST_ACCOUNT` environment variable contains disallowed characters.
- **`error: invalid --timezone value; expected an IANA timezone name (e.g. UTC, Europe/London)`** (or **`invalid ZAPFAST_TIMEZONE value; ...`**)
  Use a valid IANA timezone name such as `UTC`, `Europe/London`, or `America/New_York`.
- **`error: no chat matches "..."`** or **`"..." matches multiple chats; choose one:`**
  Adjust the `--chat` value; use `--chats` to see the available names.
- **`error: sqlcipher: error ...`**
  SQLCipher returned an error opening or reading the archive (for example `NotADatabase` if the keyring key does not match the database).
