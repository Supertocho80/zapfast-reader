# zapfast-reader

[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue.svg)](LICENSE)

Read-only command-line tool (`zapfast-reader`) and local stdio MCP server (`zapfast-mcp`) in Rust for inspecting ZapFast's SQLCipher-encrypted WhatsApp archive (`archive.db`).

`zapfast-reader` lists chats, reads message history, searches message text, and lists or extracts already-downloaded attachments without modifying the archive or touching your WhatsApp session credentials. `zapfast-mcp` exposes the read-only query capabilities over the Model Context Protocol (MCP) on local stdio without any extraction, sending, or writing tools.

> **Disclaimer:** `zapfast-reader` is an unofficial, independent tool and is not affiliated with, endorsed by, or maintained by ZapFast or WhatsApp.

> **Privacy note:** The `zapfast-reader` and `zapfast-mcp` binaries themselves make no network requests, never write to `archive.db`, never open `session.db`, and redact WhatsApp JIDs and phone numbers before returning output. However, when you use `zapfast-mcp` with an AI client, whatever the MCP tools return is sent by that client to its configured AI provider.

**Contents:** [Requirements](#requirements) · [Installation](#installation) · [CLI usage](#usage-cli) · [MCP server](#mcp-server) · [Security](#security) · [Limitations](#limitations) · [Troubleshooting](#troubleshooting) · [Development](#development) · [License](#license)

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

Download the tarball and its `SHA256SUMS` file from [GitHub Releases](https://github.com/Supertocho80/zapfast-reader-rs/releases). SQLCipher and OpenSSL are statically linked; glibc 2.35 or newer is required (Ubuntu 22.04, Debian 12, Fedora 36 or later).

```bash
# Replace VERSION with the release version
VERSION=0.4.0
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
| `--search TEXT` | Search message text, media captions, document file names and poll questions |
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
- **`search_messages`**: search message text, captions, document file names and poll questions across all chats or a single chat (`query`, optional `chat`, `today` or `since`, `last` default `20`, max `200`).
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

To share the configuration through a project instead, put this in the project's `.mcp.json` (Claude Code expands `${HOME}`):

```json
{
  "mcpServers": {
    "zapfast": {
      "type": "stdio",
      "command": "${HOME}/.local/bin/zapfast-mcp",
      "args": ["--timezone", "Europe/London"]
    }
  }
}
```

Verify (inside a session, `/mcp` shows the connection and its tools) and remove:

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
      "args": [],
      "env": {
        "ZAPFAST_ACCOUNT": "1",
        "ZAPFAST_TIMEZONE": "Europe/London"
      }
    }
  }
}
```

`args` and `env` are optional. Restart Claude Desktop after saving the file.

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

## Security

- **Key handling:** the 32-byte archive key is read from Secret Service over D-Bus through a Diffie-Hellman encrypted session, under service `rocks.zapfast.ZapFast` and username `archive-<sha256(canonical account state directory)>`. It is never printed, logged, written to disk, or passed as an argument. Neither binary unlocks the keyring, shows prompts, or starts other processes.
- **Key lifetime:** this program's own copies of the key are zeroized after use. SQLCipher keeps its own copy inside an open connection: for the duration of one command in the CLI, and until the process exits in `zapfast-mcp`.
- **No core dumps:** both binaries mark themselves non-dumpable and disable core files, so a crash does not write the key or messages to disk.
- **Read-only:** only `archive.db` and its `-wal`/`-shm` files are opened. `session.db`, which holds the WhatsApp session, is never touched.
- **Redaction:** WhatsApp JIDs and phone numbers in the usual formats are replaced before output. Attachment metadata whose key contains `key`, `url`, `path`, `sha`, `hash`, `enc`, `thumb`, `token`, `jid`, or `link` is omitted.
- **Terminal safety:** control characters, escape sequences, and invisible or bidirectional formatting characters in messages and names are neutralized, so a message cannot drive your terminal or hide a number from redaction.
- **Attachment extraction (CLI only):** only regular files whose canonical path is inside the cache directory are copied. New destination directories get mode `0700`, files get `0600`, and existing files are never overwritten (` (2)`, ` (3)`, ... is added).
- **MCP surface:** stdio only, no network listener, four read tools, validated arguments, input lines capped at 1 MiB, and error messages without local paths.

What it does **not** protect against: any program running as your user can already ask an unlocked keyring for the same key. Registering `zapfast-mcp` in an AI client gives that client access to your whole archive.

### Installing it on another machine

The tool contains no key and no user-specific data. It only reads the archive of the user who runs it, with the key in that user's own keyring. Copying the binaries, or even someone's `archive.db`, does not give access without that key.

## Limitations

- Linux only; prebuilt binaries are `x86_64` only.
- It sees only what ZapFast has stored locally. It does not download history or media.
- It depends on ZapFast's internal database layout, which can change in any ZapFast update.
- Redaction is pattern-based. Unusual formats, numbers under 9 characters, or numbers written in words can pass, and long numbers that are not phones (order numbers, ISO dates) can be redacted.
- **Archived chats and chats locked in ZapFast are included.** The lock is a ZapFast interface feature, not encryption, and this tool does not apply it.
- Audio, images, and video are not transcribed or described. Reactions, quoted messages, and edit history are not shown.
- Chats are selected by name. Two chats with exactly the same name cannot be told apart.
- If the process is killed during the temporary-copy fallback described below, an encrypted copy can remain in `$TMPDIR/zapfast-reader-*`. It is safe to delete.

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

## Development

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo test --features test-hooks   # adds the end-to-end MCP test
```

Tests use invented data and temporary encrypted databases only. The `test-hooks` feature lets environment variables replace the keyring key and must never be enabled in an installed build.

After changing dependencies, regenerate the third-party notices:

```bash
python3 scripts/third-party-licenses.py > THIRD-PARTY-LICENSES.txt
```

To release, set the version in `Cargo.toml` and push a matching `vX.Y.Z` tag. The release workflow tests, builds, and publishes the tarball with its checksums.

## License

Copyright (C) 2026 Aleix Daroca.

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License, version 3, as published by the Free Software Foundation. It is distributed **without any warranty**. See [LICENSE](LICENSE).

The release binaries include third-party software under its own licenses, listed in [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt).
