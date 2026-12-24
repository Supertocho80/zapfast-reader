# zapfast-reader

## Español

### Qué es

`zapfast-reader` es una herramienta de línea de comandos en Rust, de solo lectura, para consultar el archivo cifrado de WhatsApp de ZapFast (`archive.db`). Es un port fiel del script original en Python, pensado para listar chats, leer mensajes, buscar texto y listar o extraer adjuntos ya descargados sin modificar los datos ni exponer información sensible.

### Requisitos

- Rust (edición 2024) y Cargo.
- Biblioteca del sistema **`libsqlcipher`** instalada con sus cabeceras y fichero `pkg-config` (`sqlcipher.pc`), enlazada dinámicamente.
- Servicio de secretos de escritorio compatible con **Secret Service** (por ejemplo, GNOME Keyring) accesible por D-Bus y desbloqueado.

### Compilación

```bash
cargo build --release
```

El binario resultante se genera en `target/release/zapfast-reader`.

### Uso

```bash
zapfast-reader --chats [--grupos] [--limite N]
zapfast-reader --chat "nombre" [--hoy | --desde AAAA-MM-DD] [--ultimos N]
zapfast-reader --buscar "texto" [--hoy | --desde AAAA-MM-DD] [--ultimos N]
zapfast-reader --adjuntos [--chat "nombre"] [--nombre TEXTO] [--hoy | --desde AAAA-MM-DD] [--ultimos N]
zapfast-reader --adjuntos --chat "nombre" --extraer CARPETA [--nombre TEXTO] [--hoy | --desde AAAA-MM-DD] [--ultimos N]
```

Ejemplos (con nombres inventados):

```bash
zapfast-reader --chats --grupos --limite 20
zapfast-reader --chat "Proyecto Demo" --ultimos 30
zapfast-reader --buscar "reunión" --desde 2025-01-15
zapfast-reader --adjuntos --chat "Proyecto Demo" --nombre ".pdf" --extraer ~/descargas-demo
```

### Garantías de seguridad

- **Clave solo en memoria:** la clave de 32 bytes se obtiene desde Secret Service sobre D-Bus mediante una sesión cifrada con Diffie-Hellman (criptografía en Rust puro). Nunca se desbloquea el llavero ni se lanzan diálogos interactivos, ni se invocan procesos externos.
- **Borrado seguro en memoria:** los bytes de la clave, su representación hexadecimal y la sentencia `PRAGMA key` se limpian con `zeroize` tras su uso. La clave nunca se imprime ni aparece en argumentos, variables de entorno, archivos o mensajes de error.
- **Sin acceso a `session.db`:** únicamente se lee `~/.local/state/zapfast/accounts/1/archive.db`.
- **Ocultación de identificadores:** los JIDs y números de teléfono se reemplazan antes de mostrarse por pantalla; los campos sensibles de metadatos (`key`, `url`, `path`, `sha`, `hash`, `enc`, `thumb`, `token`, `jid`, `link`) se omiten.
- **Extracción segura de adjuntos:** solo se copian ficheros regulares cuya ruta canónica esté dentro de `~/.cache/zapfast/`. La carpeta destino se crea con permisos `0700`, los ficheros con `0600` y nunca se sobrescribe un archivo existente.

### Cómo se abre la base de datos

1. **Ruta principal (directa, sin copia):** se abre `archive.db` mediante URI `file:<ruta>?mode=ro&readonly_shm=1` con `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_URI | SQLITE_OPEN_NO_MUTEX`, `PRAGMA key`, `PRAGMA query_only = ON` y un `busy_timeout` breve (~500 ms). Todas las consultas se ejecutan dentro de una única transacción de lectura, se cargan los resultados en memoria y se cierra la conexión antes de imprimir.
2. **Ruta de respaldo (copia temporal cifrada):** si la ruta directa falla con `SQLITE_CANTOPEN`, `SQLITE_BUSY` o `SQLITE_READONLY` (incluidos códigos extendidos como `READONLY_CANTINIT` o `READONLY_RECOVERY`), se copian `archive.db` y, si existen, `-wal` y `-shm` a un directorio temporal exclusivo `0700` (`zapfast-reader-*`, ficheros `0600`), se consulta la copia con `PRAGMA query_only = ON` y el directorio se elimina siempre al terminar mediante RAII (también en caso de error). Nunca se escribe una base de datos descifrada. Una clave incorrecta (`SQLITE_NOTADB`) produce un error inmediato y no activa el respaldo.

---

## English

### What it is

`zapfast-reader` is a read-only Rust CLI for inspecting ZapFast's encrypted WhatsApp archive (`archive.db`). It is a byte-exact port of the original Python tool, supporting chat listings, message reading, text search, and listing or extracting already-downloaded attachments without modifying user data or exposing sensitive identifiers.

### Requirements

- Rust (2024 edition) and Cargo.
- System **`libsqlcipher`** library with development headers and `pkg-config` metadata (`sqlcipher.pc`), dynamically linked.
- A running, unlocked **Secret Service** provider (such as GNOME Keyring) reachable over D-Bus.

### Build

```bash
cargo build --release
```

The compiled binary is written to `target/release/zapfast-reader`.

### Usage

```bash
zapfast-reader --chats [--grupos] [--limite N]
zapfast-reader --chat "name" [--hoy | --desde YYYY-MM-DD] [--ultimos N]
zapfast-reader --buscar "text" [--hoy | --desde YYYY-MM-DD] [--ultimos N]
zapfast-reader --adjuntos [--chat "name"] [--nombre TEXT] [--hoy | --desde YYYY-MM-DD] [--ultimos N]
zapfast-reader --adjuntos --chat "name" --extraer DIR [--nombre TEXT] [--hoy | --desde YYYY-MM-DD] [--ultimos N]
```

Examples (with invented names):

```bash
zapfast-reader --chats --grupos --limite 20
zapfast-reader --chat "Demo Project" --ultimos 30
zapfast-reader --buscar "meeting" --desde 2025-01-15
zapfast-reader --adjuntos --chat "Demo Project" --nombre ".pdf" --extraer ~/demo-exports
```

### Security guarantees

- **In-memory key handling:** the 32-byte archive key is fetched from Secret Service over D-Bus using a Diffie-Hellman encrypted session (pure-Rust crypto). It never unlocks the keyring, never triggers interactive prompts, and spawns no external processes.
- **Zeroization:** raw secret bytes, the hex-encoded key, and the `PRAGMA key` statement are zeroized after use. The key is never printed and never appears in arguments, environment variables, files, or error messages.
- **Never touches `session.db`:** only `~/.local/state/zapfast/accounts/1/archive.db` is read.
- **Redaction:** JIDs and phone numbers are redacted before output; sensitive attachment metadata keys (`key`, `url`, `path`, `sha`, `hash`, `enc`, `thumb`, `token`, `jid`, `link`) are omitted.
- **Safe attachment extraction:** only regular files whose canonical path lies strictly inside `~/.cache/zapfast/` are copied. Destination directories are created with mode `0700`, files with mode `0600`, and existing files are never overwritten.

### How the database is opened

1. **Primary route (direct, no copy):** opens `archive.db` via URI `file:<path>?mode=ro&readonly_shm=1` with `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_URI | SQLITE_OPEN_NO_MUTEX`, `PRAGMA key`, `PRAGMA query_only = ON`, and a short `busy_timeout` (~500 ms). All queries run inside a single read transaction, data is loaded into memory, and the connection is closed before printing.
2. **Fallback route (temporary encrypted copy):** only if the primary route fails with `SQLITE_CANTOPEN`, `SQLITE_BUSY`, or `SQLITE_READONLY` (including extended codes such as `READONLY_CANTINIT` or `READONLY_RECOVERY`), `archive.db` plus any existing `-wal` and `-shm` files are copied into a fresh exclusive `0700` temp directory (`zapfast-reader-*`, `0600` files), queried with `PRAGMA query_only = ON`, and always deleted on drop via RAII (including on errors). A decrypted database is never written to disk. A wrong key (`SQLITE_NOTADB`) fails immediately without triggering the fallback.
