# zapfast-reader

[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue.svg)](LICENSE)

Read-only command-line tool (`zapfast-reader`) and local stdio MCP server (`zapfast-mcp`) in Rust for inspecting ZapFast's SQLCipher-encrypted WhatsApp archive (`archive.db`).

`zapfast-reader` lists chats, reads message history, searches message text, and lists or extracts already-downloaded attachments without modifying the archive or touching your WhatsApp session credentials. The only exception is `--download-media`, which makes one anonymous HTTPS GET per attachment to fetch the encrypted file from WhatsApp's CDN. `zapfast-mcp` exposes the read-only query capabilities over the Model Context Protocol (MCP) on local stdio without any extraction, sending, or writing tools.

> **Disclaimer:** `zapfast-reader` is an unofficial, independent tool and is not affiliated with, endorsed by, or maintained by ZapFast or WhatsApp.

> **Privacy note:** Neither binary makes network requests except to download attachments when asked (`--download-media`, or the `download_attachments` MCP tool): an anonymous HTTPS GET to the WhatsApp CDN. Both never write to `archive.db`, never open `session.db`, and redact WhatsApp JIDs and phone numbers before returning output. However, when you use `zapfast-mcp` with an AI client, whatever the MCP tools return is sent by that client to its configured AI provider.

**Contents:** [Requirements](#requirements) · [Installation](#installation) · [CLI usage](#usage-cli) · [MCP server](#mcp-server) · [Security](#security) · [Limitations](#limitations) · [What depends on official ZapFast](#what-depends-on-official-zapfast) · [Troubleshooting](#troubleshooting) · [Development](#development) · [Stability](#stability) · [License](#license)

## Requirements

- **OS:** 64-bit (x86_64) Linux, or Windows 10/11.
- **ZapFast:** installed and linked with at least one account (`archive.db` present in ZapFast's state directory).
- **OS keyring** holding ZapFast's archive key, which ZapFast creates by itself:
  - **Linux:** a running, unlocked Secret Service provider over D-Bus (GNOME Keyring, or KDE Wallet with Secret Service enabled).
  - **Windows:** Credential Manager, available in any normal desktop session.
- **Building from source only:**
  - **Rust toolchain:** Rust **1.89.0 or newer** (edition 2024; required by `rusqlite` 0.44 and `secret-service` 6.0) and Cargo.
  - **SQLCipher library** (choose one of the two build options):
    - **System `libsqlcipher` (default):** dynamically links against the system library via `pkg-config`:
      - Arch Linux: `sudo pacman -S sqlcipher pkgconf`
      - Debian / Ubuntu: `sudo apt install libsqlcipher-dev pkg-config`
      - Fedora: `sudo dnf install sqlcipher-devel pkgconf-pkg-config`
    - **Bundled build (`--no-default-features --features bundled`):** compiles SQLCipher and OpenSSL statically from vendored sources. This is the option for Windows.
      - Linux: a C compiler (`gcc` or `clang`), `make`, and `perl`.
      - Windows: Visual Studio Build Tools (C++ workload) and [Strawberry Perl](https://strawberryperl.com/).

## Installation

### Linux: prebuilt binaries

Download the tarball and its `SHA256SUMS` file from [GitHub Releases](https://github.com/Supertocho80/zapfast-reader/releases). SQLCipher and OpenSSL are statically linked; glibc 2.35 or newer is required (Ubuntu 22.04, Debian 12, Fedora 36 or later).

```bash
# Replace VERSION with the release version
VERSION=1.3.0
BASE_URL="https://github.com/Supertocho80/zapfast-reader/releases/download/v${VERSION}"
ARCHIVE="zapfast-reader-${VERSION}-x86_64-linux.tar.gz"

curl -fsSLO "${BASE_URL}/${ARCHIVE}"
curl -fsSLO "${BASE_URL}/SHA256SUMS"
sha256sum --ignore-missing -c SHA256SUMS

tar -xzf "${ARCHIVE}"
install -Dm755 "zapfast-reader-${VERSION}-x86_64-linux/zapfast-reader" ~/.local/bin/zapfast-reader
install -Dm755 "zapfast-reader-${VERSION}-x86_64-linux/zapfast-mcp" ~/.local/bin/zapfast-mcp
```

Make sure `~/.local/bin` is on your `PATH`, then check it with `zapfast-reader --chats --limit 5`.

### Windows: prebuilt binaries

1. Download `zapfast-reader-<version>-x86_64-windows.zip` from [Releases](https://github.com/Supertocho80/zapfast-reader/releases/latest).
2. Unzip it (right click, *Extract all*).
3. Double-click `install.cmd`. If Windows asks whether to run it, confirm.
4. Open a **new** Command Prompt (`cmd`) window and run `zapfast-reader --chats --limit 5`.

**Use Command Prompt, not PowerShell:** Windows PowerShell 5.1 garbles accents and emoji when it captures or redirects the output (see [Troubleshooting](#troubleshooting)), while `cmd` keeps them as UTF-8.

Alternatively, this single command in `cmd` downloads and installs it:

```bat
powershell -NoProfile -ExecutionPolicy Bypass -c "irm https://github.com/Supertocho80/zapfast-reader/releases/latest/download/install.ps1 | iex"
```

The installer installs the files next to it (or, run on its own, downloads the latest release and verifies `SHA256SUMS`), putting `zapfast-reader.exe` and `zapfast-mcp.exe` in `%LOCALAPPDATA%\Programs\zapfast-reader`, adds that folder to your user `PATH`, and runs a quick check.

Or install manually without the script:

```powershell
# Replace the version with the release version
$Version = "1.3.0"
$Name = "zapfast-reader-$Version-x86_64-windows"
$Base = "https://github.com/Supertocho80/zapfast-reader/releases/download/v$Version"
$Dest = "$env:LOCALAPPDATA\Programs\zapfast-reader"

Set-Location $env:TEMP
Invoke-WebRequest "$Base/$Name.zip" -OutFile "$Name.zip"
Invoke-WebRequest "$Base/SHA256SUMS" -OutFile SHA256SUMS
(Select-String "$Name.zip" SHA256SUMS).Line.Split(" ")[0] -eq (Get-FileHash "$Name.zip").Hash  # must print True
Expand-Archive "$Name.zip" -DestinationPath . -Force
New-Item -ItemType Directory -Force $Dest | Out-Null
Copy-Item "$Name\*" $Dest -Force
& "$Dest\zapfast-reader.exe" --chats --limit 5
```

The binaries need no other runtime. They are not code-signed, so SmartScreen or an antivirus may warn about them; check the hash above, or build from source.

### Build from source

1. Clone the repository:

```bash
git clone https://github.com/Supertocho80/zapfast-reader.git
cd zapfast-reader
```

2. Build both release binaries (`zapfast-reader` and `zapfast-mcp`):

```bash
# Using system libsqlcipher (default):
cargo build --release

# Or with statically bundled SQLCipher + OpenSSL:
cargo build --release --no-default-features --features bundled
```

On Windows use the second command; the binaries are `target\release\zapfast-reader.exe` and `target\release\zapfast-mcp.exe`.

3. Install both binaries. On Linux:

```bash
install -Dm755 target/release/zapfast-reader ~/.local/bin/zapfast-reader
install -Dm755 target/release/zapfast-mcp ~/.local/bin/zapfast-mcp
```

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

| Setting | CLI option | Environment variable |
| --- | --- | --- |
| Account ID (default `1`, or auto-detected if unique) | `--account ID` | `ZAPFAST_ACCOUNT` |
| State root | `--state-dir DIR` | `ZAPFAST_STATE_DIR` |
| Cache root | `--cache-dir DIR` | `ZAPFAST_CACHE_DIR` |
| Timezone (default: the system's, else `UTC`) | `--timezone IANA` | `ZAPFAST_TIMEZONE` |

Default directories, the same ones ZapFast uses:

| | Linux | Windows |
| --- | --- | --- |
| State root | `$XDG_STATE_HOME/zapfast`, else `~/.local/state/zapfast` | `%LOCALAPPDATA%\paolino\zapfast\data` |
| Cache root | `$XDG_CACHE_HOME/zapfast`, else `~/.cache/zapfast` | `%LOCALAPPDATA%\paolino\zapfast\cache` |

The archive is always `<state root>/accounts/<account>/archive.db`. When neither `--account` nor `ZAPFAST_ACCOUNT` is set and account `1` has no `archive.db`, both `zapfast-reader` and `zapfast-mcp` automatically select the account if exactly one other valid account has an `archive.db` (an explicit `--account` or `ZAPFAST_ACCOUNT` is never overridden). The portable ZIP and the installer of ZapFast for Windows use the same directories. If ZapFast runs as a Flatpak, its files are under `~/.var/app/rocks.zapfast.ZapFast/`; pass both directories (for example `--state-dir ~/.var/app/rocks.zapfast.ZapFast/.local/state/zapfast --cache-dir ~/.var/app/rocks.zapfast.ZapFast/cache/zapfast`). The Flatpak setup has not been tested.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success, including empty results |
| `1` | Error: archive, keyring, or database problem, invalid value, or no matching chat |
| `2` | Wrong usage, or the chat name matches several chats |

Results go to stdout; errors go to stderr.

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

### Downloading attachments

`--download-media DIR` downloads and decrypts attachments (audio, image, sticker, video and document) into a new or empty directory. It requires `--chat` or `--today`/`--since`, and accepts `--last`, `--name` and `--attachments`:

```bash
zapfast-reader --download-media DIR --chat "name" [--today | --since YYYY-MM-DD] [--last N] [--name TEXT]
```

- **Network:** unlike the rest of the CLI, `--download-media` **makes an anonymous HTTPS `GET`** to the WhatsApp CDN to fetch the encrypted file, and sends nothing else. The MCP tool `download_attachments` does the same.
- **Storage and output:** on Unix the directory is created with `0700` permissions and files with `0600`. Existing files are never overwritten, names are generated (`media_NNNN.<ext>`) and the extension follows the `mimetype`. Each output line includes the message time.
- **View once:** *view once* attachments are never downloaded; they are reported as `skipped (view-once)`.
- **Metadata and expiry:** metadata is read from the message JSON or, if missing, from the protobuf in the `raw` column. Expired attachments (`404`/`410`) are reported without retrying.

## MCP server

`zapfast-mcp` is a local, synchronous, stdio-only MCP server (newline-delimited JSON-RPC 2.0, no network listener). It exposes five tools. Four are read-only, marked with `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, and `openWorldHint: false` — and provides **no** attachment extraction, sending, or writing tools:

- **`list_chats`**: list active chats ordered by recent activity (`groups_only`, `limit` default `40`, max `200`).
- **`read_chat`**: read messages from a chat by partial match (`chat`, `today` or `since`, `last` default `50`, max `500`).
- **`search_messages`**: search message text, captions, document file names and poll questions across all chats or a single chat (`query`, optional `chat`, `today` or `since`, `last` default `20`, max `200`).
- **`list_attachments`**: list non-text attachments with safe scalar metadata (`chat`, `name`, `today` or `since`, `last` default `50`, max `200`). Attachments include only a `downloaded` boolean and never reveal local paths, URLs, keys, or hashes.
- **`download_attachments`**: download and decrypt a chat's attachments (`chat` required; `name`, `today` or `since`, `last` default `10`, max `50`) and return the file paths. It is the only tool that uses the network and writes files. Each call saves into a new folder under `ZAPFAST_DOWNLOAD_DIR` (default `~/.local/share/zapfast-reader/downloads`, or `%LOCALAPPDATA%\zapfast-reader\downloads` on Windows); the client cannot choose the path. Downloaded files stay on disk until you delete them. Chat messages are untrusted and could try to talk the model into downloading, so keep your client's tool approval on.

Every string returned by `zapfast-mcp` (chat names, senders, message texts, file names, metadata keys and values, candidates, and echoed queries) passes through the same JID and phone-number redaction as the CLI. Error messages returned to the client omit local filesystem paths.

> **PRIVACY WARNING:** Apart from attachment downloads, `zapfast-mcp` makes no network requests, but **whatever its tools return is sent by your MCP client to that client's AI provider** (for example Anthropic or another configured model host). In addition, WhatsApp messages are **untrusted external text** that may contain prompt-injection attempts — be cautious when combining this server with tools that can take actions on your machine or external accounts.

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

On Windows, in PowerShell:

```powershell
claude mcp add --scope user zapfast -- "$env:LOCALAPPDATA\Programs\zapfast-reader\zapfast-mcp.exe"
```

If Claude Code runs inside WSL it is a Linux program: it cannot use the Windows Credential Manager directly. Use Claude Code for Windows instead.

### Claude Desktop

Open **Settings > Developer > Edit Config** (on Linux the file is `~/.config/Claude/claude_desktop_config.json`, on Windows `%APPDATA%\Claude\claude_desktop_config.json`) and merge the `"zapfast"` entry into your existing `"mcpServers"` object. An **absolute path** is required (replace `YOUR_USER` with your Linux username):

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

On Windows, `command` is the path to the `.exe` with doubled backslashes:

```json
"command": "C:\\Users\\YOUR_USER\\AppData\\Local\\Programs\\zapfast-reader\\zapfast-mcp.exe"
```

`args` and `env` are optional. Quit Claude Desktop completely and start it again after saving the file. If the server does not appear on Windows, some Claude Desktop installs [read a different copy](https://github.com/anthropics/claude-code/issues/26073) of that file, under `%LOCALAPPDATA%\Packages\Claude_*\LocalCache\Roaming\Claude\`; make the same change there.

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

- **Key handling:** the 32-byte archive key is read from the OS keyring entry that ZapFast created, with service `rocks.zapfast.ZapFast` and username `archive-<sha256(canonical account state directory)>`: on Linux from Secret Service over D-Bus, through a Diffie-Hellman encrypted session; on Windows from Credential Manager (generic credential `<username>.<service>`). It is never printed, logged, written to disk, or passed as an argument. Neither binary unlocks the keyring, shows prompts, or starts other processes.
- **Key lifetime:** this program's own copies of the key are zeroized after use. SQLCipher keeps its own copy inside an open connection: for the duration of one command in the CLI, and in `zapfast-mcp` until the process exits on Linux or the tool call ends on Windows.
- **No crash dumps:** on Linux both binaries mark themselves non-dumpable and disable core files. On Windows they turn off the crash dialog and exclude the heap from error reports; an administrator can still configure or take full dumps.
- **Read-only:** only `archive.db` and its `-wal`/`-shm` files are opened, and nothing is created next to them. `session.db`, which holds the WhatsApp session, is never touched.
- **Redaction:** WhatsApp JIDs and phone numbers in the usual formats are replaced before output. Attachment metadata whose key contains `key`, `url`, `path`, `sha`, `hash`, `enc`, `thumb`, `token`, `jid`, or `link` is omitted.
- **Terminal safety:** control characters, escape sequences, and invisible or bidirectional formatting characters in messages and names are neutralized, so a message cannot drive your terminal or hide a number from redaction.
- **Attachment extraction (CLI only):** only regular files whose canonical path is inside the cache directory are copied. On Linux new destination directories get mode `0700` and files `0600`; on Windows new destination directories (and temporary copy directories) get an explicit protected DACL restricted to the owner and `SYSTEM`, and files created inside inherit it. Names reserved by Windows are changed, and existing files are never overwritten (` (2)`, ` (3)`, ... is added).
- **MCP surface:** stdio only, no network listener, four read tools and one download tool that saves only under its own download folder, validated arguments, input lines capped at 1 MiB, and error messages without local paths.

What it does **not** protect against: any program running as your user can already ask an unlocked keyring, or Windows Credential Manager, for the same key. Registering `zapfast-mcp` in an AI client gives that client access to your whole archive.

### Installing it on another machine

The tool contains no key and no user-specific data. It only reads the archive of the user who runs it, with the key in that user's own keyring. Copying the binaries, or even someone's `archive.db`, does not give access without that key.

## Limitations

- Linux and Windows only, `x86_64` only. There is no macOS or ARM build.
- On Windows, ZapFast itself needs a graphics driver with OpenGL 2.1 or newer. Without one (typical in virtual machines) it stops before showing the QR code, so there is no archive or key to read.
- On Windows it must run in your own desktop session. Credential Manager can be unavailable over SSH, in services, or in scheduled tasks that run while you are logged out.
- It sees only what ZapFast has stored locally. It does not download history or media: only `zapfast-reader --download-media` fetches already-stored encrypted attachments from the CDN.
- It depends on ZapFast's internal database layout, which can change in any ZapFast update.
- Redaction is pattern-based. Unusual formats, numbers under 9 characters, or numbers written in words can pass, and long numbers that are not phones (order numbers, ISO dates) can be redacted.
- **Archived chats and chats locked in ZapFast are included.** The lock is a ZapFast interface feature, not encryption, and this tool does not apply it.
- Audio, images, and video are not transcribed or described. Reactions, quoted messages, and edit history are not shown.
- Chats are selected by name. Two chats with exactly the same name cannot be told apart.
- If the process is killed while it reads a temporary copy (see below), that encrypted copy can remain in `zapfast-reader-*` under `$TMPDIR`, `/tmp` or `%TEMP%`. It is safe to delete.

## What depends on official ZapFast

`zapfast-reader` and `zapfast-mcp` only read the local archive and keyring entry that official ZapFast creates:

- **OpenGL 2.1 requirement:** ZapFast itself requires OpenGL 2.1, so it does not start on Microsoft Basic Display Adapter or on some VMs and RDP sessions without GPU/OpenGL support.
- **Account setup and sync:** linking WhatsApp by QR code, creating the archive key in the OS keyring, defining the `archive.db` schema/layout, and downloading message history or media are all ZapFast's responsibilities.

## How the database is opened

1. **ZapFast is running (direct read, no copy):** when `archive.db-wal` and `archive.db-shm` exist, `archive.db` is opened with the SQLite URI options `mode=ro&readonly_shm=1`, followed by `PRAGMA key`, `PRAGMA query_only = ON`, and a 500 ms busy timeout. Queries run inside one short read transaction, so new messages are visible and ZapFast is not blocked.
   - The CLI closes the connection before printing anything.
   - `zapfast-mcp` keeps the connection open between calls on Linux, and reopens it if the file is replaced. On Windows it opens and closes it on every call, because an open file there would stop ZapFast from moving or deleting its archive.
2. **ZapFast is closed, or the direct read is not possible (temporary encrypted copy):** `archive.db` and any `-wal` are copied to a new private temporary directory, read there, and deleted afterwards. This avoids creating files next to the archive. A decrypted database is never written to disk. A wrong key fails immediately, without a copy.

## Troubleshooting

- **`error: archive.db not found...`**
  Either ZapFast's state directory does not exist yet (install ZapFast, open it, link WhatsApp, and run as the same user), other accounts have an archive (pass `--account ID`), or ZapFast has not created an archive yet (open ZapFast and link an account). You can also override the location with `--state-dir` / `--account` (or `ZAPFAST_STATE_DIR` / `ZAPFAST_ACCOUNT`).
- **`error: could not connect to the Secret Service keyring; make sure a keyring daemon is running`**
  No Secret Service provider responded over D-Bus. Make sure your desktop keyring daemon (e.g. GNOME Keyring) is running in the current session.
- **`error: ... Windows Credential Manager; ...`**
  Make sure ZapFast is linked, and run as the same Windows user who uses ZapFast from a normal desktop session (not SSH, a service, a scheduled task, or "Run as another user" / an administrator account).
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
  SQLCipher could not open or read the archive. `NotADatabase` means the keyring key does not match it. `the archive layout is not recognized` means a ZapFast update changed its database; look for a newer `zapfast-reader`.
- **Accents or emoji look wrong in Windows PowerShell 5.1**
  Output is UTF-8, but PowerShell 5.1 decodes it with the legacy console code page when piping, capturing or redirecting. Use Command Prompt, or run `[Console]::OutputEncoding = [Text.Encoding]::UTF8` first.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo test --features test-hooks   # adds the end-to-end CLI and MCP tests
```

On Windows add `--no-default-features --features bundled` (or `bundled,test-hooks`). CI runs everything on Linux and Windows, including a round trip through the real keyring of each system (`cargo test --test keyring_roundtrip -- --ignored`, which writes and deletes a test entry).

Tests use invented data and temporary encrypted databases only. The `test-hooks` feature lets environment variables replace the keyring key and must never be enabled in an installed build.

After changing dependencies, regenerate the third-party notices:

```bash
python3 scripts/third-party-licenses.py > THIRD-PARTY-LICENSES.txt
```

To release, set the version in `Cargo.toml` and push a matching `vX.Y.Z` tag. The release workflow tests, builds, and publishes the Linux and Windows archives with their checksums.

## Stability

From 1.0 this project follows semantic versioning. These do not change incompatibly without a new major version: the CLI options, environment variables and exit codes; and the MCP tool names, their arguments and the fields they return. New options, tools and fields may be added. The CLI's text output is meant for people and can change; use the MCP server for structured data. The Rust library interface is internal.

## License

Copyright (C) 2026 Aleix Daroca.

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License, version 3, as published by the Free Software Foundation. It is distributed **without any warranty**. See [LICENSE](LICENSE).

The release binaries include third-party software under its own licenses, listed in [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt).
