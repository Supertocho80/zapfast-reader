# zapfast-reader

Read-only command-line tool (`zapfast-reader`) and local stdio MCP server (`zapfast-mcp`) in Rust for inspecting ZapFast's SQLCipher-encrypted WhatsApp archive (`archive.db`).

`zapfast-reader` lists chats, reads message history, searches message text, and lists or extracts already-downloaded attachments without modifying the archive or touching your WhatsApp session credentials. `zapfast-mcp` exposes the read-only query capabilities over the Model Context Protocol (MCP) on local stdio without any extraction, sending, or writing tools.

> **Disclaimer:** `zapfast-reader` is an unofficial, independent tool and is not affiliated with, endorsed by, or maintained by ZapFast or WhatsApp.

> **Privacy note:** The `zapfast-reader` and `zapfast-mcp` binaries themselves make no network requests, never write to `archive.db`, never open `session.db`, and redact WhatsApp JIDs and phone numbers before returning output. However, when you use `zapfast-mcp` with an AI client, whatever the MCP tools return is sent by that client to its configured AI provider.

## Requirements

- **OS:** Linux only.
- **ZapFast:** installed and linked with at least one account (`archive.db` present in ZapFast's state directory).
- **OS Keyring:** a running, unlocked Secret Service provider over D-Bus (such as GNOME Keyring or KDE Wallet with Secret Service enabled) containing ZapFast's archive key.
- **Building from source only:**
  - **Rust toolchain:** Rust **1.89.0 or newer** (edition 2024; required by `rusqlite` 0.44 and `secret-service` 6.0) and Cargo.
  - **SQLCipher library** (choose one of the two build options):
    - **System `libsqlcipher` (default):** dynamically links against the system library via `pkg-config`:
      - Arch Linux: `sudo pacman -S sqlcipher pkgconf`
      - Debian / Ubuntu: `sudo apt install libsqlcipher-dev pkg-config`
      - Fedora: `sudo dnf install sqlcipher-devel pkgconf-pkg-config`
    - **Bundled build (`--no-default-features --features bundled`):** compiles SQLCipher and OpenSSL statically from vendored sources. Requires a C compiler (`gcc` or `clang`), `make`, and `perl`.

## Installation

### Option 1: Prebuilt release archive (x86_64 Linux)

When a release is available on [GitHub Releases](https://github.com/Supertocho80/zapfast-reader-rs/releases), you can download the `x86_64` Linux tarball (SQLCipher and OpenSSL bundled; needs glibc 2.35 or newer) (`zapfast-reader-<version>-x86_64-linux.tar.gz`) and its `SHA256SUMS` file:

```bash
# Replace VERSION with the release version (for example 0.3.0)
VERSION=0.3.0
BASE_URL="https://github.com/Supertocho80/zapfast-reader-rs/releases/download/v${VERSION}"
ARCHIVE="zapfast-reader-${VERSION}-x86_64-linux.tar.gz"

curl -fsSLO "${BASE_URL}/${ARCHIVE}"
curl -fsSLO "${BASE_URL}/SHA256SUMS"
sha256sum -c SHA256SUMS

tar -xzf "${ARCHIVE}"
install -Dm755 "zapfast-reader-${VERSION}-x86_64-linux/zapfast-reader" ~/.local/bin/zapfast-reader
install -Dm755 "zapfast-reader-${VERSION}-x86_64-linux/zapfast-mcp" ~/.local/bin/zapfast-mcp
```

### Option 2: Build from source

1. Clone the repository:

```bash
git clone https://github.com/Supertocho80/zapfast-reader-rs.git
cd zapfast-reader-rs
```

2. Build both release binaries (`zapfast-reader` and `zapfast-mcp`):

```bash
# Using system libsqlcipher (default):
cargo build --release

# Or with statically bundled SQLCipher + OpenSSL:
cargo build --release --no-default-features --features bundled
```

3. Install both binaries to `~/.local/bin`:

```bash
install -Dm755 target/release/zapfast-reader ~/.local/bin/zapfast-reader
install -Dm755 target/release/zapfast-mcp ~/.local/bin/zapfast-mcp
```

Make sure `~/.local/bin` is on your `PATH`.

4. Verify it works:

```bash
zapfast-reader --chats --limit 5
zapfast-mcp --version
```

## Usage (CLI)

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

Precedence is **CLI option > environment variable > default**. Empty environment variable values are treated as unset. Both `zapfast-reader` and `zapfast-mcp` accept `--account`, `--state-dir`, `--cache-dir`, and `--timezone` with the same environment variables and precedence.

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

## MCP server

`zapfast-mcp` is a local, synchronous, stdio-only MCP server (newline-delimited JSON-RPC 2.0, no network listener). It exposes four read-only tools — all marked with `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, and `openWorldHint: false` — and provides **no** attachment extraction, sending, or writing tools:

- **`list_chats`**: list active chats ordered by recent activity (`groups_only`, `limit` default `40`, max `200`).
- **`read_chat`**: read messages from a chat by partial match (`chat`, `today` or `since`, `last` default `50`, max `500`).
- **`search_messages`**: search message text across all chats or a single chat (`query`, optional `chat`, `today` or `since`, `last` default `20`, max `200`).
- **`list_attachments`**: list non-text attachments with safe scalar metadata (`chat`, `name`, `today` or `since`, `last` default `50`, max `200`). Attachments include only a `downloaded` boolean and never reveal local paths, URLs, keys, or hashes.

Every string returned by `zapfast-mcp` (chat names, senders, message texts, file names, metadata keys and values, candidates, and echoed queries) passes through the same JID and phone-number redaction as the CLI. Error messages returned to the client omit local filesystem paths.

> **PRIVACY WARNING:** Although `zapfast-mcp` itself makes no network requests, **whatever its tools return is sent by your MCP client to that client's AI provider** (for example Anthropic or another configured model host). In addition, WhatsApp messages are **untrusted external text** that may contain prompt-injection attempts — be cautious when combining this server with tools that can take actions on your machine or external accounts.

### Claude Code

Register the server for your user account:

```bash
claude mcp add --scope user zapfast -- "$HOME/.local/bin/zapfast-mcp"
```

To pass an option such as `--timezone` or `--account`, append it after the binary path:

```bash
claude mcp add --scope user zapfast -- "$HOME/.local/bin/zapfast-mcp" --timezone Europe/London
```

Verify and remove:

```bash
claude mcp list
claude mcp remove --scope user zapfast
```

### Claude Desktop

Edit `~/.config/Claude/claude_desktop_config.json` and merge the `"zapfast"` entry into your existing `"mcpServers"` object. An **absolute path** is required (replace `YOUR_USER` with your Linux username):

```json
{
  "mcpServers": {
    "zapfast": {
      "command": "/home/YOUR_USER/.local/bin/zapfast-mcp",
      "args": []
    }
  }
}
```

Restart Claude Desktop after saving the file.

### Other MCP clients

Any MCP client that supports local stdio servers can run:

```bash
/home/YOUR_USER/.local/bin/zapfast-mcp [--account ID] [--state-dir DIR] [--cache-dir DIR] [--timezone IANA]
```

### Example prompts

- *"List my 10 most recent WhatsApp group chats."*
- *"Summarize the messages in the 'Northwind Team' chat from today."*
- *"Search my WhatsApp messages since 2025-01-15 for 'invoice' in the 'Contoso Ops' chat."*
- *"List PDF attachments shared in 'Northwind Team' and tell me which ones are downloaded."*

## Security guarantees

- **In-memory key handling:** the 32-byte archive key is retrieved from Secret Service over D-Bus using a Diffie-Hellman encrypted session (pure-Rust cryptography) under service `rocks.zapfast.ZapFast` and username `archive-<sha256(canonical account state directory)>`. Neither binary ever unlocks the keyring, triggers interactive prompts, or spawns external processes.
- **Zeroization:** raw key bytes, the hex-encoded key, and the `PRAGMA key` statement are zeroized in memory after use. The key is never retained across calls in `zapfast-mcp`, and is never printed, logged, written to disk, or passed in command-line arguments.
- **Never touches `session.db`:** only `<state-dir>/accounts/<account>/archive.db` (and its `-wal`/`-shm` sidecars when present) is read.
- **Redaction:** JIDs (`@s.whatsapp.net`, `@g.us`, `@lid`, `@c.us`) and phone numbers are redacted before output. Sensitive attachment metadata keys matching `key`, `url`, `path`, `sha`, `hash`, `enc`, `thumb`, `token`, `jid`, or `link` are omitted from output.
- **Safe attachment extraction (CLI only):** only regular files whose canonical path lies strictly inside the configured cache directory are copied. Destination directories are created with mode `0700`, copied files with mode `0600`, and existing files are never overwritten (collisions get a ` (2)`, ` (3)`, ... suffix).

## How the database is opened

1. **Primary route (direct read-only, no copy):** `archive.db` is opened via SQLite URI `file:<path>?mode=ro&readonly_shm=1` with flags `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_URI | SQLITE_OPEN_NO_MUTEX`, followed by `PRAGMA key`, `PRAGMA query_only = ON`, and a 500 ms `busy_timeout`.
   - In `zapfast-reader` (CLI), all queries execute inside a single `BEGIN DEFERRED` / `ROLLBACK` read transaction, results are collected into memory, and the connection is closed before anything is printed.
   - In `zapfast-mcp` (MCP server), the direct connection is opened lazily on the first tool call and kept open for the life of the process, running one short `BEGIN DEFERRED` / `ROLLBACK` read transaction per tool call (with no cached/un-finalized statements) so newly committed WAL messages are immediately visible and ZapFast's WAL checkpointing is not held between calls. If `archive.db`'s device/inode changes or the connection errors, the server reopens once for that call.
2. **Fallback route (temporary encrypted copy):** only if the primary route fails with `CannotOpen`, `DatabaseBusy`, or `ReadOnly` (including extended read-only codes), `archive.db` and any existing `-wal` and `-shm` files are copied into a fresh exclusive `0700` temporary directory (`zapfast-reader-*`) with `0600` file permissions, queried with `PRAGMA query_only = ON`, and unconditionally deleted on drop via RAII. In `zapfast-mcp`, the fallback copy is used per call and never retained. A decrypted database is never written to disk. A wrong key (such as `NotADatabase`) fails immediately without triggering the fallback.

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
