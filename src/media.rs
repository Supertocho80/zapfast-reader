use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use aes::Aes256;
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::json::PyJson;
use crate::platform;
use crate::raw_media::extract_raw_media;

/// Maximum permitted encrypted attachment download size (64 MiB).
pub const MAX_MEDIA_BYTES: usize = 64 * 1024 * 1024;

const MEDIA_KEY_LEN: usize = 32;
const HKDF_EXPANDED_LEN: usize = 112;
const MAC_LEN: usize = 10;
const AES_BLOCK_LEN: usize = 16;
const SHA256_LEN: usize = 32;
const WHATSAPP_MMG_ORIGIN: &str = "https://mmg.whatsapp.net";

type HmacSha256 = Hmac<Sha256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

/// WhatsApp media category used to select the HKDF-SHA256 `info` label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaKind {
    Audio,
    Image,
    Sticker,
    Video,
    Document,
}

impl MediaKind {
    /// Map a ZapFast attachment `kind` string to a WhatsApp `MediaKind`.
    pub fn from_attachment_kind(kind: &str) -> Option<Self> {
        match kind.to_ascii_lowercase().as_str() {
            "audio" | "ptt" | "voice" => Some(Self::Audio),
            "image" => Some(Self::Image),
            "sticker" => Some(Self::Sticker),
            "video" | "gif" | "ptv" => Some(Self::Video),
            "document" => Some(Self::Document),
            _ => None,
        }
    }

    /// HKDF `info` bytes defined by the WhatsApp media encryption protocol.
    pub fn hkdf_info(self) -> &'static [u8] {
        match self {
            Self::Audio => b"WhatsApp Audio Keys",
            Self::Image | Self::Sticker => b"WhatsApp Image Keys",
            Self::Video => b"WhatsApp Video Keys",
            Self::Document => b"WhatsApp Document Keys",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Audio => "audio",
            Self::Image => "image",
            Self::Sticker => "sticker",
            Self::Video => "video",
            Self::Document => "document",
        }
    }
}

/// Result of verifying an optional SHA-256 hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashCheck {
    Verified,
    Mismatch,
    Missing,
}

impl HashCheck {
    pub fn label(self) -> &'static str {
        match self {
            Self::Verified => "ok",
            Self::Mismatch => "mismatch",
            Self::Missing => "missing",
        }
    }
}

/// Errors produced during media validation, download, decryption, or output writing.
/// Display strings intentionally omit URLs, direct paths, keys, hashes, and JIDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaError {
    UnsupportedKind,
    MissingUrl,
    InvalidUrl,
    MissingMediaKey,
    InvalidMediaKeyLength,
    NoMediaKeyVerified,
    KeyDerivation,
    InvalidCiphertextLength,
    MacMismatch,
    DecryptionFailed,
    EncHashMismatch,
    PlainHashMismatch,
    TooLarge,
    Expired,
    RedirectRejected,
    HttpStatus(u16),
    Network,
    OutputDirNotEmpty,
    OutputDirNotADir,
    FileExists,
    Io(String),
}

impl fmt::Display for MediaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedKind => f.write_str("tipo de adjunto no soportado"),
            Self::MissingUrl => f.write_str("falta direct_path/url"),
            Self::InvalidUrl => f.write_str("URL de adjunto rechazada"),
            Self::MissingMediaKey => f.write_str("falta media_key"),
            Self::InvalidMediaKeyLength => f.write_str("longitud de media_key inválida"),
            Self::NoMediaKeyVerified => f.write_str("no media key verified"),
            Self::KeyDerivation => f.write_str("error derivando claves de descifrado"),
            Self::InvalidCiphertextLength => f.write_str("tamaño de datos cifrados inválido"),
            Self::MacMismatch => f.write_str("verificación MAC fallida"),
            Self::DecryptionFailed => f.write_str("error descifrando adjunto"),
            Self::EncHashMismatch => f.write_str("file_enc_sha256 no coincide"),
            Self::PlainHashMismatch => f.write_str("file_sha256 no coincide"),
            Self::TooLarge => f.write_str("adjunto supera el límite de 64 MiB"),
            Self::Expired => f.write_str("adjunto caducado / no disponible"),
            Self::RedirectRejected => f.write_str("redirección HTTP rechazada"),
            Self::HttpStatus(code) => write!(f, "error HTTP {code}"),
            Self::Network => f.write_str("error de red al descargar adjunto"),
            Self::OutputDirNotEmpty => {
                f.write_str("el directorio de salida ya existe y no está vacío")
            }
            Self::OutputDirNotADir => f.write_str("la ruta de salida existe y no es un directorio"),
            Self::FileExists => f.write_str("el fichero de salida ya existe"),
            Self::Io(msg) => write!(f, "error de E/S: {msg}"),
        }
    }
}

impl std::error::Error for MediaError {}

/// Extracted media fields needed for download and decryption.
/// Sensitive fields are kept in memory only and never logged or formatted.
pub struct MediaRecord {
    pub kind: Option<MediaKind>,
    pub view_once: bool,
    pub direct_path: Option<String>,
    pub url: Option<String>,
    pub media_key: Option<Zeroizing<Vec<u8>>>,
    pub file_enc_sha256: Option<Vec<u8>>,
    pub file_sha256: Option<Vec<u8>>,
    pub mimetype: Option<String>,
    pub raw_candidates: Vec<[u8; 32]>,
}

/// Cryptographically verified role assignment for 32-byte protobuf candidates.
/// Sensitive fields are never printed in `Debug`.
pub struct RoleAssignment {
    pub media_key: Zeroizing<[u8; 32]>,
    pub file_enc_sha256: Option<[u8; 32]>,
    pub file_sha256: Option<[u8; 32]>,
    pub enc_sha256_check: HashCheck,
    pub file_sha256_check: HashCheck,
    pub plaintext: Vec<u8>,
}

impl fmt::Debug for RoleAssignment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoleAssignment")
            .field("enc_sha256_check", &self.enc_sha256_check)
            .field("file_sha256_check", &self.file_sha256_check)
            .field("plaintext_len", &self.plaintext.len())
            .finish()
    }
}

fn lookup_field<'a>(
    obj: &'a PyJson,
    media: Option<&'a PyJson>,
    keys: &[&str],
) -> Option<&'a PyJson> {
    if let Some(m) = media {
        for &k in keys {
            if let Some(v) = m.get(k)
                && !matches!(v, PyJson::Null)
            {
                return Some(v);
            }
        }
    }
    for &k in keys {
        if let Some(v) = obj.get(k)
            && !matches!(v, PyJson::Null)
        {
            return Some(v);
        }
    }
    None
}

fn non_empty_str(v: Option<&PyJson>) -> Option<&str> {
    v.and_then(PyJson::as_str).filter(|s| !s.is_empty())
}

/// Decode a JSON binary field encoded as a byte array, 64-char hex string, or base64 string.
pub fn decode_json_bytes(val: &PyJson) -> Option<Vec<u8>> {
    match val {
        PyJson::Array(arr) => {
            if arr.is_empty() {
                return None;
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let PyJson::Int(s) = item else {
                    return None;
                };
                let b: u8 = s.parse().ok()?;
                out.push(b);
            }
            Some(out)
        }
        PyJson::Str(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return decode_hex(trimmed);
            }
            decode_base64(trimmed)
        }
        _ => None,
    }
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi_c, lo_c] in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(hi_c)?;
        let lo = hex_nibble(lo_c)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3 + 3);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    let mut seen_pad = false;

    for &b in bytes {
        if b == b'=' {
            seen_pad = true;
            continue;
        }
        if seen_pad {
            return None;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    if bits >= 6 {
        return None;
    }
    if bits > 0 && (buf & ((1u32 << bits) - 1)) != 0 {
        return None;
    }
    Some(out)
}

/// Return `true` if the attachment JSON marks the message as view-once (`view_once == true`).
pub fn is_view_once(obj: &PyJson) -> bool {
    let media_obj = obj.get("media").filter(|v| v.as_object().is_some());
    matches!(
        lookup_field(obj, media_obj, &["view_once", "viewOnce"]),
        Some(PyJson::Bool(true))
    )
}

/// Extract media fields from an attachment JSON object for downloading and decryption.
pub fn extract_media_record(obj: &PyJson) -> MediaRecord {
    extract_media_record_with_raw(obj, None)
}

/// Extract media fields from an attachment JSON object (with optional `messages.raw`
/// fallback for any supported media kind) for downloading and decryption.
pub fn extract_media_record_with_raw(obj: &PyJson, raw: Option<&[u8]>) -> MediaRecord {
    let kind = obj
        .get("kind")
        .and_then(PyJson::as_str)
        .and_then(MediaKind::from_attachment_kind);
    let view_once = is_view_once(obj);
    let media_obj = obj.get("media").filter(|v| v.as_object().is_some());

    let mut direct_path =
        non_empty_str(lookup_field(obj, media_obj, &["direct_path", "directPath"]))
            .map(str::to_string);
    let mut url = non_empty_str(lookup_field(obj, media_obj, &["url"])).map(str::to_string);
    let media_key = lookup_field(obj, media_obj, &["media_key", "mediaKey"])
        .and_then(decode_json_bytes)
        .map(Zeroizing::new);
    let file_enc_sha256 = lookup_field(obj, media_obj, &["file_enc_sha256", "fileEncSha256"])
        .and_then(decode_json_bytes);
    let file_sha256 =
        lookup_field(obj, media_obj, &["file_sha256", "fileSha256"]).and_then(decode_json_bytes);
    let mut mimetype = non_empty_str(lookup_field(
        obj,
        media_obj,
        &["mimetype", "mime_type", "mimeType"],
    ))
    .map(str::to_string);

    let needs_raw_fallback =
        kind.is_some() && ((direct_path.is_none() && url.is_none()) || media_key.is_none());
    let mut raw_candidates = Vec::new();

    if needs_raw_fallback
        && let Some(raw_bytes) = raw
        && let Some(extracted) = extract_raw_media(raw_bytes)
    {
        if direct_path.is_none() {
            direct_path = extracted.direct_path;
        }
        if url.is_none() {
            url = extracted.url;
        }
        if mimetype.is_none() {
            mimetype = extracted.mimetype;
        }
        raw_candidates = extracted.bytes_32;
    }

    MediaRecord {
        kind,
        view_once,
        direct_path,
        url,
        media_key,
        file_enc_sha256,
        file_sha256,
        mimetype,
        raw_candidates,
    }
}

/// Validate that a URL uses `https://` and targets a valid subdomain ending strictly
/// in `.whatsapp.net` (rejecting spoofed hosts, userinfo, backslashes, and empty hosts).
pub fn validate_media_url(raw: &str) -> Result<(), MediaError> {
    if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(MediaError::InvalidUrl);
    }
    let rest = raw.strip_prefix("https://").ok_or(MediaError::InvalidUrl)?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('\\')
        || authority.contains('[')
        || authority.contains(']')
    {
        return Err(MediaError::InvalidUrl);
    }

    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(p) = port
        && (p.is_empty()
            || !p.bytes().all(|b| b.is_ascii_digit())
            || p.parse::<u16>().ok() != Some(443))
    {
        return Err(MediaError::InvalidUrl);
    }

    if host.is_empty() || !host.is_ascii() {
        return Err(MediaError::InvalidUrl);
    }
    let host_lower = host.to_ascii_lowercase();
    let Some(prefix) = host_lower.strip_suffix(".whatsapp.net") else {
        return Err(MediaError::InvalidUrl);
    };
    if prefix.is_empty() {
        return Err(MediaError::InvalidUrl);
    }
    for label in prefix.split('.') {
        if label.is_empty()
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(MediaError::InvalidUrl);
        }
    }
    Ok(())
}

/// Resolve and validate the download URL from `direct_path` (preferred) or `url`.
pub fn resolve_media_url(
    direct_path: Option<&str>,
    url: Option<&str>,
) -> Result<String, MediaError> {
    if let Some(dp) = direct_path
        && !dp.is_empty()
    {
        if !dp.starts_with('/')
            || dp.starts_with("//")
            || dp.bytes().any(|b| b <= 0x20 || b == 0x7F)
        {
            return Err(MediaError::InvalidUrl);
        }
        let candidate = format!("{WHATSAPP_MMG_ORIGIN}{dp}");
        validate_media_url(&candidate)?;
        return Ok(candidate);
    }
    if let Some(u) = url
        && !u.is_empty()
    {
        validate_media_url(u)?;
        return Ok(u.to_string());
    }
    Err(MediaError::MissingUrl)
}

/// Derive `(iv, cipher_key, mac_key)` from a 32-byte WhatsApp `media_key` via HKDF-SHA256.
fn derive_keys(
    media_key: &[u8],
    kind: MediaKind,
) -> Result<Zeroizing<[u8; HKDF_EXPANDED_LEN]>, MediaError> {
    if media_key.len() != MEDIA_KEY_LEN {
        return Err(MediaError::InvalidMediaKeyLength);
    }
    let hk = Hkdf::<Sha256>::new(None, media_key);
    let mut expanded = Zeroizing::new([0u8; HKDF_EXPANDED_LEN]);
    hk.expand(kind.hkdf_info(), expanded.as_mut_slice())
        .map_err(|_| MediaError::KeyDerivation)?;
    Ok(expanded)
}

/// Pure WhatsApp media decryption:
/// - Derives `iv`, `cipher_key`, and `mac_key` via HKDF-SHA256 (empty salt, L = 112).
/// - Verifies the trailing 10-byte truncated `HMAC-SHA256(mac_key, iv || ciphertext)` in constant time.
/// - Decrypts `ciphertext` with AES-256-CBC and PKCS#7 unpadding.
pub fn decrypt_media(enc: &[u8], media_key: &[u8], kind: MediaKind) -> Result<Vec<u8>, MediaError> {
    if enc.len() < MAC_LEN + AES_BLOCK_LEN {
        return Err(MediaError::InvalidCiphertextLength);
    }
    let (ciphertext, received_mac) = enc.split_at(enc.len() - MAC_LEN);
    if !ciphertext.len().is_multiple_of(AES_BLOCK_LEN) {
        return Err(MediaError::InvalidCiphertextLength);
    }

    let expanded = derive_keys(media_key, kind)?;
    let iv = &expanded[0..16];
    let cipher_key = &expanded[16..48];
    let mac_key = &expanded[48..80];

    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(mac_key).map_err(|_| MediaError::KeyDerivation)?;
    mac.update(iv);
    mac.update(ciphertext);
    let computed = mac.finalize().into_bytes();

    if !bool::from(computed[..MAC_LEN].ct_eq(received_mac)) {
        return Err(MediaError::MacMismatch);
    }

    let decryptor =
        Aes256CbcDec::new_from_slices(cipher_key, iv).map_err(|_| MediaError::KeyDerivation)?;
    decryptor
        .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|_| MediaError::DecryptionFailed)
}

/// Verify SHA-256 of the downloaded encrypted payload (`ciphertext || mac`) if an expected hash is present.
pub fn verify_enc_sha256(enc: &[u8], expected: Option<&[u8]>) -> Result<HashCheck, MediaError> {
    verify_sha256(enc, expected, MediaError::EncHashMismatch)
}

/// Verify SHA-256 of the decrypted plaintext if an expected hash is present.
pub fn verify_plain_sha256(plain: &[u8], expected: Option<&[u8]>) -> Result<HashCheck, MediaError> {
    verify_sha256(plain, expected, MediaError::PlainHashMismatch)
}

/// Assign `media_key`, `file_enc_sha256`, and `file_sha256` roles from an unordered
/// list of 32-byte protobuf candidates by cryptographic verification:
/// - Each candidate is tried as `media_key` via HKDF(`kind`) + HMAC-SHA256-10 + AES-256-CBC.
/// - Once a candidate verifies the MAC and decrypts, remaining candidates are matched
///   against `SHA-256(enc)` and `SHA-256(plaintext)` in constant time.
/// - If no candidate verifies the MAC, returns `Err(MediaError::NoMediaKeyVerified)`.
pub fn assign_roles(
    enc: &[u8],
    candidates: &[[u8; 32]],
    kind: MediaKind,
) -> Result<RoleAssignment, MediaError> {
    if enc.len() < MAC_LEN + AES_BLOCK_LEN || !(enc.len() - MAC_LEN).is_multiple_of(AES_BLOCK_LEN) {
        return Err(MediaError::InvalidCiphertextLength);
    }
    if candidates.is_empty() {
        return Err(MediaError::NoMediaKeyVerified);
    }

    let mut matched: Option<(usize, [u8; 32], Vec<u8>)> = None;
    for (idx, candidate) in candidates.iter().enumerate() {
        match decrypt_media(enc, candidate, kind) {
            Ok(plain) => {
                matched = Some((idx, *candidate, plain));
                break;
            }
            Err(MediaError::MacMismatch) => continue,
            Err(e) => return Err(e),
        }
    }

    let Some((key_idx, media_key, plaintext)) = matched else {
        return Err(MediaError::NoMediaKeyVerified);
    };

    let enc_digest: [u8; 32] = Sha256::digest(enc).into();
    let plain_digest: [u8; 32] = Sha256::digest(&plaintext).into();

    let mut file_enc_sha256: Option<[u8; 32]> = None;
    let mut file_sha256: Option<[u8; 32]> = None;
    let mut unmatched_others: usize = 0;

    for (idx, candidate) in candidates.iter().enumerate() {
        if idx == key_idx {
            continue;
        }
        if file_enc_sha256.is_none()
            && bool::from(candidate.as_slice().ct_eq(enc_digest.as_slice()))
        {
            file_enc_sha256 = Some(*candidate);
        } else if file_sha256.is_none()
            && bool::from(candidate.as_slice().ct_eq(plain_digest.as_slice()))
        {
            file_sha256 = Some(*candidate);
        } else {
            unmatched_others += 1;
        }
    }

    let enc_sha256_check = if file_enc_sha256.is_some() {
        HashCheck::Verified
    } else if unmatched_others > 0 {
        HashCheck::Mismatch
    } else {
        HashCheck::Missing
    };

    let file_sha256_check = if file_sha256.is_some() {
        HashCheck::Verified
    } else if unmatched_others > 0 {
        HashCheck::Mismatch
    } else {
        HashCheck::Missing
    };

    Ok(RoleAssignment {
        media_key: Zeroizing::new(media_key),
        file_enc_sha256,
        file_sha256,
        enc_sha256_check,
        file_sha256_check,
        plaintext,
    })
}

fn verify_sha256(
    data: &[u8],
    expected: Option<&[u8]>,
    mismatch_err: MediaError,
) -> Result<HashCheck, MediaError> {
    let Some(exp) = expected else {
        return Ok(HashCheck::Missing);
    };
    if exp.len() != SHA256_LEN {
        return Err(mismatch_err);
    }
    let digest = Sha256::digest(data);
    if bool::from(digest.as_slice().ct_eq(exp)) {
        Ok(HashCheck::Verified)
    } else {
        Err(mismatch_err)
    }
}

/// Read at most `max_bytes` from `reader`, returning `MediaError::TooLarge` if more bytes arrive.
pub fn read_bounded<R: Read>(reader: R, max_bytes: usize) -> Result<Vec<u8>, MediaError> {
    let limit = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    reader
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|_| MediaError::Network)?;
    if buf.len() > max_bytes {
        return Err(MediaError::TooLarge);
    }
    Ok(buf)
}

/// Download an encrypted attachment from a validated WhatsApp CDN URL.
/// - Disables HTTP redirects completely (no redirects to any host).
/// - Never retries.
/// - Maps HTTP 404/410 to `MediaError::Expired`.
/// - Enforces `MAX_MEDIA_BYTES` via both `Content-Length` and bounded streaming read.
pub fn download_encrypted_media(url: &str) -> Result<Vec<u8>, MediaError> {
    validate_media_url(url)?;

    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(60))
        .build();

    let resp = match agent.get(url).call() {
        Ok(r) => r,
        Err(ureq::Error::Status(404 | 410, _)) => return Err(MediaError::Expired),
        Err(ureq::Error::Status(code, _)) if (300..400).contains(&code) => {
            return Err(MediaError::RedirectRejected);
        }
        Err(ureq::Error::Status(code, _)) => return Err(MediaError::HttpStatus(code)),
        Err(ureq::Error::Transport(_)) => return Err(MediaError::Network),
    };

    let status = resp.status();
    if (300..400).contains(&status) {
        return Err(MediaError::RedirectRejected);
    }
    if status != 200 {
        return Err(MediaError::HttpStatus(status));
    }

    if let Some(cl_header) = resp.header("content-length")
        && let Ok(cl) = cl_header.trim().parse::<u64>()
        && cl > MAX_MEDIA_BYTES as u64
    {
        return Err(MediaError::TooLarge);
    }

    read_bounded(resp.into_reader(), MAX_MEDIA_BYTES)
}

/// Map a MIME type to a whitelisted file extension (never trusts original filenames or IDs).
pub fn extension_for_mimetype(mimetype: Option<&str>, kind: Option<MediaKind>) -> &'static str {
    if let Some(raw) = mimetype {
        let base = raw
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !base.is_empty() {
            return match base.as_str() {
                "audio/ogg" | "audio/opus" => "ogg",
                "audio/mpeg" => "mp3",
                "audio/mp4" | "audio/aac" => "m4a",
                "image/jpeg" | "image/jpg" => "jpg",
                "image/png" => "png",
                "image/webp" => "webp",
                "image/gif" => "gif",
                "video/mp4" => "mp4",
                "video/3gpp" => "3gp",
                "application/pdf" => "pdf",
                "text/plain" => "txt",
                _ => "bin",
            };
        }
    }
    match kind {
        Some(MediaKind::Audio) => "ogg",
        Some(MediaKind::Image) => "jpg",
        Some(MediaKind::Sticker) => "webp",
        Some(MediaKind::Video) => "mp4",
        Some(MediaKind::Document) | None => "bin",
    }
}

/// Ensure `dest` either does not exist (creating it with mode 0700 on Unix) or exists as an empty directory.
pub fn prepare_output_dir(dest: &Path) -> Result<(), MediaError> {
    match fs::symlink_metadata(dest) {
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(MediaError::OutputDirNotADir);
            }
            let mut entries =
                fs::read_dir(dest).map_err(|e| MediaError::Io(e.kind().to_string()))?;
            if entries.next().is_some() {
                return Err(MediaError::OutputDirNotEmpty);
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = dest.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).map_err(|e| MediaError::Io(e.kind().to_string()))?;
            }
            platform::create_private_dir(dest).map_err(|e| MediaError::Io(e.kind().to_string()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(dest, fs::Permissions::from_mode(0o700))
                    .map_err(|e| MediaError::Io(e.kind().to_string()))?;
            }
            Ok(())
        }
        Err(e) => Err(MediaError::Io(e.kind().to_string())),
    }
}

/// Atomically write `data` to `dir/filename` with permissions 0600 on Unix.
/// Never overwrites an existing file: creates a private temporary file in `dir` with `create_new`,
/// writes and flushes it, links/renames it to `final_path`, and removes the temp file on any error.
pub fn write_private_file_atomic(
    dir: &Path,
    filename: &str,
    data: &[u8],
) -> Result<PathBuf, MediaError> {
    let final_path = dir.join(filename);
    if fs::symlink_metadata(&final_path).is_ok() {
        return Err(MediaError::FileExists);
    }

    let (tmp_path, mut tmp_file) = create_temp_file_in(dir)?;
    let write_res = (|| -> io::Result<()> {
        tmp_file.write_all(data)?;
        tmp_file.sync_all()?;
        Ok(())
    })();
    drop(tmp_file);

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(MediaError::Io(e.kind().to_string()));
    }

    // Prefer hard_link + remove_file so we atomically refuse to overwrite an existing target.
    match fs::hard_link(&tmp_path, &final_path) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp_path);
            Ok(final_path)
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp_path);
            Err(MediaError::FileExists)
        }
        Err(_) => {
            // Fallback for filesystems without hard links.
            if fs::symlink_metadata(&final_path).is_ok() {
                let _ = fs::remove_file(&tmp_path);
                return Err(MediaError::FileExists);
            }
            if let Err(e) = fs::rename(&tmp_path, &final_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(MediaError::Io(e.kind().to_string()));
            }
            Ok(final_path)
        }
    }
}

fn create_temp_file_in(dir: &Path) -> Result<(PathBuf, fs::File), MediaError> {
    for _ in 0..64 {
        let mut rnd = [0u8; 12];
        getrandom::fill(&mut rnd).map_err(|e| MediaError::Io(e.to_string()))?;
        let mut hex = String::with_capacity(24);
        for b in rnd {
            hex.push_str(&format!("{b:02x}"));
        }
        let candidate = dir.join(format!(".tmp-media-{hex}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Err(e) =
                        fs::set_permissions(&candidate, fs::Permissions::from_mode(0o600))
                    {
                        drop(file);
                        let _ = fs::remove_file(&candidate);
                        return Err(MediaError::Io(e.kind().to_string()));
                    }
                }
                return Ok((candidate, file));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(MediaError::Io(e.kind().to_string())),
        }
    }
    Err(MediaError::Io(
        "could not create temporary file".to_string(),
    ))
}

/// Summary of one downloaded and decrypted attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadOutcome {
    pub index: usize,
    pub kind: MediaKind,
    pub size_bytes: usize,
    pub enc_sha256: HashCheck,
    pub file_sha256: HashCheck,
    pub path: PathBuf,
}

impl DownloadOutcome {
    /// Format one user-facing output line (never contains URLs or keys).
    pub fn format_line(&self, timestamp: &str) -> String {
        format!(
            "#{}  {}  {}  {} bytes  enc_sha256={} file_sha256={}  {}",
            self.index,
            timestamp,
            self.kind.as_str(),
            self.size_bytes,
            self.enc_sha256.label(),
            self.file_sha256.label(),
            self.path.display()
        )
    }
}

/// Result of processing a single attachment in `--download-media`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachmentOutcome {
    Downloaded(DownloadOutcome),
    SkippedViewOnce {
        index: usize,
        kind: Option<MediaKind>,
    },
}

impl AttachmentOutcome {
    /// Format one user-facing output line (never contains URLs, keys, or mimetypes).
    pub fn format_line(&self, timestamp: &str) -> String {
        match self {
            Self::Downloaded(outcome) => outcome.format_line(timestamp),
            Self::SkippedViewOnce { index, kind } => {
                let kind_str = kind.map(MediaKind::as_str).unwrap_or("other");
                format!("#{index}  {timestamp}  {kind_str}  omitido (view-once)")
            }
        }
    }
}

/// Download, verify, decrypt, and atomically save a single attachment into `dest_dir`.
pub fn process_attachment(
    index: usize,
    obj: &PyJson,
    dest_dir: &Path,
) -> Result<AttachmentOutcome, MediaError> {
    process_attachment_with_raw(index, obj, None, dest_dir)
}

/// Download, verify, decrypt, and atomically save a single attachment into `dest_dir`,
/// falling back to `messages.raw` for any supported media kind whose JSON lacks media metadata.
pub fn process_attachment_with_raw(
    index: usize,
    obj: &PyJson,
    raw: Option<&[u8]>,
    dest_dir: &Path,
) -> Result<AttachmentOutcome, MediaError> {
    if is_view_once(obj) {
        let kind = obj
            .get("kind")
            .and_then(PyJson::as_str)
            .and_then(MediaKind::from_attachment_kind);
        return Ok(AttachmentOutcome::SkippedViewOnce { index, kind });
    }

    let record = extract_media_record_with_raw(obj, raw);
    let kind = record.kind.ok_or(MediaError::UnsupportedKind)?;
    let url = resolve_media_url(record.direct_path.as_deref(), record.url.as_deref())?;

    let (plain, enc_check, plain_check) = if let Some(media_key) = record.media_key {
        if media_key.len() != MEDIA_KEY_LEN {
            return Err(MediaError::InvalidMediaKeyLength);
        }
        let enc = download_encrypted_media(&url)?;
        let enc_check = verify_enc_sha256(&enc, record.file_enc_sha256.as_deref())?;
        let plain = decrypt_media(&enc, &media_key, kind)?;
        let plain_check = verify_plain_sha256(&plain, record.file_sha256.as_deref())?;
        (plain, enc_check, plain_check)
    } else if !record.raw_candidates.is_empty() {
        let enc = download_encrypted_media(&url)?;
        let assigned = assign_roles(&enc, &record.raw_candidates, kind)?;
        (
            assigned.plaintext,
            assigned.enc_sha256_check,
            assigned.file_sha256_check,
        )
    } else {
        return Err(MediaError::MissingMediaKey);
    };

    let ext = extension_for_mimetype(record.mimetype.as_deref(), Some(kind));
    let filename = format!("media_{index:04}.{ext}");
    let path = write_private_file_atomic(dest_dir, &filename, &plain)?;

    Ok(AttachmentOutcome::Downloaded(DownloadOutcome {
        index,
        kind,
        size_bytes: plain.len(),
        enc_sha256: enc_check,
        file_sha256: plain_check,
        path,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cbc::cipher::BlockEncryptMut;
    use std::io::Cursor;
    use std::sync::atomic::{AtomicU64, Ordering};

    type Aes256CbcEnc = cbc::Encryptor<Aes256>;

    static MEDIA_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = MEDIA_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("zfr-media-test-{label}-{pid}-{id}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    /// Helper: encrypt synthetic plaintext using the exact WhatsApp HKDF + AES-256-CBC + HMAC-SHA256-10 scheme.
    fn encrypt_synthetic(plaintext: &[u8], media_key: &[u8; 32], kind: MediaKind) -> Vec<u8> {
        let expanded = derive_keys(media_key, kind).expect("derive keys");
        let iv = &expanded[0..16];
        let cipher_key = &expanded[16..48];
        let mac_key = &expanded[48..80];

        let encryptor = Aes256CbcEnc::new_from_slices(cipher_key, iv).expect("init encryptor");
        let ciphertext = encryptor.encrypt_padded_vec_mut::<Pkcs7>(plaintext);

        let mut mac = <HmacSha256 as Mac>::new_from_slice(mac_key).expect("init hmac");
        mac.update(iv);
        mac.update(&ciphertext);
        let full_mac = mac.finalize().into_bytes();

        let mut out = Vec::with_capacity(ciphertext.len() + MAC_LEN);
        out.extend_from_slice(&ciphertext);
        out.extend_from_slice(&full_mac[..MAC_LEN]);
        out
    }

    #[test]
    fn test_decrypt_media_synthetic_roundtrip() {
        let media_key = [0x42u8; 32];
        let plaintext = b"Synthetic WhatsApp attachment payload for roundtrip test!";

        for kind in [
            MediaKind::Audio,
            MediaKind::Image,
            MediaKind::Sticker,
            MediaKind::Video,
            MediaKind::Document,
        ] {
            let enc = encrypt_synthetic(plaintext, &media_key, kind);
            let decrypted = decrypt_media(&enc, &media_key, kind).expect("decrypt should succeed");
            assert_eq!(decrypted, plaintext);
        }
    }

    #[test]
    fn test_decrypt_media_altered_mac_fails() {
        let media_key = [0x11u8; 32];
        let plaintext = b"Integrity check payload";
        let mut enc = encrypt_synthetic(plaintext, &media_key, MediaKind::Image);

        let last = enc.len() - 1;
        enc[last] ^= 0x01;

        let err = decrypt_media(&enc, &media_key, MediaKind::Image).unwrap_err();
        assert_eq!(err, MediaError::MacMismatch);
    }

    #[test]
    fn test_decrypt_media_wrong_kind_info_fails_mac() {
        let media_key = [0x22u8; 32];
        let plaintext = b"Audio encrypted, attempted as Image";
        let enc = encrypt_synthetic(plaintext, &media_key, MediaKind::Audio);

        let err = decrypt_media(&enc, &media_key, MediaKind::Image).unwrap_err();
        assert_eq!(err, MediaError::MacMismatch);
    }

    #[test]
    fn test_sha256_verification_ok_mismatch_and_missing() {
        let media_key = [0x33u8; 32];
        let plaintext = b"Verified attachment bytes";
        let enc = encrypt_synthetic(plaintext, &media_key, MediaKind::Document);

        let enc_hash = Sha256::digest(&enc);
        let plain_hash = Sha256::digest(plaintext);

        assert_eq!(
            verify_enc_sha256(&enc, Some(enc_hash.as_slice())),
            Ok(HashCheck::Verified)
        );
        assert_eq!(
            verify_plain_sha256(plaintext, Some(plain_hash.as_slice())),
            Ok(HashCheck::Verified)
        );

        // Missing hashes succeed with HashCheck::Missing.
        assert_eq!(verify_enc_sha256(&enc, None), Ok(HashCheck::Missing));
        assert_eq!(verify_plain_sha256(plaintext, None), Ok(HashCheck::Missing));

        // Altered hashes fail with the corresponding mismatch error.
        let mut bad_enc_hash = enc_hash.to_vec();
        bad_enc_hash[0] ^= 0xFF;
        assert_eq!(
            verify_enc_sha256(&enc, Some(&bad_enc_hash)),
            Err(MediaError::EncHashMismatch)
        );

        let mut bad_plain_hash = plain_hash.to_vec();
        bad_plain_hash[0] ^= 0xFF;
        assert_eq!(
            verify_plain_sha256(plaintext, Some(&bad_plain_hash)),
            Err(MediaError::PlainHashMismatch)
        );
    }

    #[test]
    fn test_url_validation_and_resolution() {
        // Valid hosts accepted.
        assert!(validate_media_url("https://mmg.whatsapp.net/v/t62.7118-24/12345").is_ok());
        assert!(
            validate_media_url("https://media-mad1-1.cdn.whatsapp.net/v/t62.7118-24/abc?ccb=1")
                .is_ok()
        );
        assert_eq!(
            resolve_media_url(Some("/v/t62.7118-24/12345"), Some("https://evil.example/x")),
            Ok("https://mmg.whatsapp.net/v/t62.7118-24/12345".to_string())
        );
        assert_eq!(
            resolve_media_url(None, Some("https://mmg.whatsapp.net/o1/v/t62")),
            Ok("https://mmg.whatsapp.net/o1/v/t62".to_string())
        );

        // Spoofed hosts, http://, empty host, userinfo, and missing URL rejected.
        for bad in [
            "https://whatsapp.net.example.com/v/123",
            "https://evilwhatsapp.net/v/123",
            "https://whatsapp.net/v/123",
            "https://.whatsapp.net/v/123",
            "http://mmg.whatsapp.net/v/123",
            "https:///v/123",
            "https://",
            "",
            "https://mmg.whatsapp.net@evil.com/v/123",
            "https://mmg.whatsapp.net\\@evil.com/v/123",
            "https://mmg.whatsapp.net:8443/v/123",
        ] {
            assert_eq!(
                validate_media_url(bad),
                Err(MediaError::InvalidUrl),
                "should reject {bad:?}"
            );
        }

        // direct_path with protocol-relative // rejected.
        assert_eq!(
            resolve_media_url(Some("//evil.com/x"), None),
            Err(MediaError::InvalidUrl)
        );
        assert_eq!(resolve_media_url(None, None), Err(MediaError::MissingUrl));
    }

    #[test]
    fn test_write_private_file_atomic_no_overwrite_and_permissions() {
        let dir = TempDir::new("atomic");
        let out_dir = dir.path().join("out");
        prepare_output_dir(&out_dir).expect("create fresh output dir");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&out_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
        }

        let path = write_private_file_atomic(&out_dir, "media_0001.ogg", b"hello")
            .expect("first write should succeed");
        assert_eq!(fs::read(&path).unwrap(), b"hello");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600);
        }

        // Second write to the same filename must refuse to overwrite.
        let err = write_private_file_atomic(&out_dir, "media_0001.ogg", b"overwrite").unwrap_err();
        assert_eq!(err, MediaError::FileExists);
        assert_eq!(fs::read(&path).unwrap(), b"hello");

        // Non-empty output directory must be rejected by prepare_output_dir.
        assert_eq!(
            prepare_output_dir(&out_dir),
            Err(MediaError::OutputDirNotEmpty)
        );
    }

    #[test]
    fn test_read_bounded_size_limit() {
        let exact = vec![0xAAu8; 1024];
        let got = read_bounded(Cursor::new(&exact), 1024).expect("exact limit should succeed");
        assert_eq!(got.len(), 1024);

        let over = vec![0xBBu8; 1025];
        let err = read_bounded(Cursor::new(&over), 1024).unwrap_err();
        assert_eq!(err, MediaError::TooLarge);
    }

    #[test]
    fn test_download_outcome_format_line_includes_timestamp() {
        let outcome = DownloadOutcome {
            index: 1,
            kind: MediaKind::Audio,
            size_bytes: 1234,
            enc_sha256: HashCheck::Verified,
            file_sha256: HashCheck::Missing,
            path: PathBuf::from("/tmp/out/media_0001.ogg"),
        };
        let line = outcome.format_line("2024-12-24 01:26");
        assert_eq!(
            line,
            "#1  2024-12-24 01:26  audio  1234 bytes  enc_sha256=ok file_sha256=missing  /tmp/out/media_0001.ogg"
        );
    }

    fn test_encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut byte = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if v == 0 {
                break;
            }
        }
    }

    fn test_encode_ld(field_number: u64, payload: &[u8], out: &mut Vec<u8>) {
        test_encode_varint((field_number << 3) | 2, out);
        test_encode_varint(payload.len() as u64, out);
        out.extend_from_slice(payload);
    }

    /// Synthetic end-to-end test for all supported kinds (`audio`, `image`, `sticker`,
    /// `video`, `document`) wrapped inside an `ephemeralMessage` protobuf envelope with
    /// shuffled 32-byte fields and arbitrary field numbers.
    #[test]
    fn test_assign_roles_all_kinds_wrapped_protobuf_shuffled() {
        let cases: &[(&str, MediaKind, &str, [usize; 3])] = &[
            (
                "audio",
                MediaKind::Audio,
                "audio/ogg; codecs=opus",
                [0, 1, 2],
            ),
            ("image", MediaKind::Image, "image/jpeg", [2, 0, 1]),
            ("sticker", MediaKind::Sticker, "image/webp", [1, 2, 0]),
            ("video", MediaKind::Video, "video/mp4", [2, 1, 0]),
            (
                "document",
                MediaKind::Document,
                "application/pdf",
                [1, 0, 2],
            ),
        ];

        for (i, &(kind_str, kind, mime, perm)) in cases.iter().enumerate() {
            let mut key = [0u8; 32];
            for (b_idx, byte) in key.iter_mut().enumerate() {
                *byte = ((i as u8).wrapping_mul(37))
                    .wrapping_add(b_idx as u8)
                    .wrapping_add(1);
            }
            let plaintext = format!("Synthetic payload for {kind_str} #{i}");
            let enc = encrypt_synthetic(plaintext.as_bytes(), &key, kind);
            let plain_sha: [u8; 32] = Sha256::digest(plaintext.as_bytes()).into();
            let enc_sha: [u8; 32] = Sha256::digest(&enc).into();

            let three = [key, enc_sha, plain_sha];
            let url = format!("https://mmg.whatsapp.net/v/t62.7118-24/synth_{kind_str}_{i}");
            let direct_path = format!("/v/t62.7118-24/synth_{kind_str}_{i}?ccb=11-4");

            // Build inner media node with shuffled 32-byte fields and non-standard field numbers.
            let mut media_node = Vec::new();
            test_encode_ld(15, url.as_bytes(), &mut media_node);
            test_encode_ld(19, mime.as_bytes(), &mut media_node);
            test_encode_ld(21, &three[perm[0]], &mut media_node);
            test_encode_ld(22, &three[perm[1]], &mut media_node);
            test_encode_ld(23, &three[perm[2]], &mut media_node);
            test_encode_ld(29, direct_path.as_bytes(), &mut media_node);

            // Wrap in Message -> ephemeralMessage(40) -> FutureProofMessage(1) -> WebMessageInfo(2).
            let mut inner_msg = Vec::new();
            test_encode_ld(3, &media_node, &mut inner_msg);
            let mut future_proof = Vec::new();
            test_encode_ld(1, &inner_msg, &mut future_proof);
            let mut outer_msg = Vec::new();
            test_encode_ld(40, &future_proof, &mut outer_msg);
            let mut raw_blob = Vec::new();
            test_encode_ld(2, &outer_msg, &mut raw_blob);

            let json_str =
                format!(r#"{{"kind":"{kind_str}","media":{{"path":"/local/cache/x"}}}}"#);
            let obj = crate::json::parse_json(&json_str).unwrap();

            let record = extract_media_record_with_raw(&obj, Some(&raw_blob));
            assert_eq!(record.kind, Some(kind));
            assert_eq!(record.direct_path.as_deref(), Some(direct_path.as_str()));
            assert_eq!(record.url.as_deref(), Some(url.as_str()));
            assert_eq!(record.mimetype.as_deref(), Some(mime));
            assert_eq!(record.raw_candidates.len(), 3);
            assert_eq!(
                resolve_media_url(record.direct_path.as_deref(), record.url.as_deref()),
                Ok(format!("{WHATSAPP_MMG_ORIGIN}{direct_path}"))
            );

            let assigned = assign_roles(&enc, &record.raw_candidates, kind)
                .expect("assign_roles should verify MAC and identify hashes");
            assert_eq!(*assigned.media_key, key);
            assert_eq!(assigned.file_enc_sha256, Some(enc_sha));
            assert_eq!(assigned.file_sha256, Some(plain_sha));
            assert_eq!(assigned.enc_sha256_check, HashCheck::Verified);
            assert_eq!(assigned.file_sha256_check, HashCheck::Verified);
            assert_eq!(assigned.plaintext, plaintext.as_bytes());

            // Redacted Debug never leaks plaintext.
            let dbg = format!("{assigned:?}");
            assert!(!dbg.contains("Synthetic payload"));

            // Missing raw leaves direct_path/url/raw_candidates empty.
            let no_raw = extract_media_record_with_raw(&obj, None);
            assert!(no_raw.direct_path.is_none());
            assert!(no_raw.url.is_none());
            assert!(no_raw.raw_candidates.is_empty());
        }
    }

    #[test]
    fn test_assign_roles_wrong_key_and_hash_states() {
        let key = [0x66u8; 32];
        let plaintext = b"Synthetic bytes for role verification edge cases";
        let enc = encrypt_synthetic(plaintext, &key, MediaKind::Video);
        let plain_sha: [u8; 32] = Sha256::digest(plaintext).into();
        let enc_sha: [u8; 32] = Sha256::digest(&enc).into();

        // Wrong keys fail with NoMediaKeyVerified.
        let wrong_candidates = [[0x01u8; 32], [0x02u8; 32], [0x03u8; 32]];
        let err = assign_roles(&enc, &wrong_candidates, MediaKind::Video).unwrap_err();
        assert_eq!(err, MediaError::NoMediaKeyVerified);
        assert_eq!(err.to_string(), "no media key verified");

        // Empty candidates fail with NoMediaKeyVerified.
        assert_eq!(
            assign_roles(&enc, &[], MediaKind::Video).unwrap_err(),
            MediaError::NoMediaKeyVerified
        );

        // Key alone: MAC verifies, both hashes reported as Missing.
        let only_key = assign_roles(&enc, &[key], MediaKind::Video).expect("key alone verifies");
        assert_eq!(only_key.enc_sha256_check, HashCheck::Missing);
        assert_eq!(only_key.file_sha256_check, HashCheck::Missing);
        assert_eq!(only_key.file_enc_sha256, None);
        assert_eq!(only_key.file_sha256, None);

        // Corrupted enc hash + valid plain hash: enc=Mismatch, plain=Verified.
        let bad_hash = [0xEEu8; 32];
        let enc_bad =
            assign_roles(&enc, &[bad_hash, key, plain_sha], MediaKind::Video).expect("MAC valid");
        assert_eq!(enc_bad.enc_sha256_check, HashCheck::Mismatch);
        assert_eq!(enc_bad.file_sha256_check, HashCheck::Verified);
        assert_eq!(enc_bad.file_sha256, Some(plain_sha));

        // Valid enc hash + corrupted plain hash: enc=Verified, plain=Mismatch.
        let plain_bad =
            assign_roles(&enc, &[enc_sha, bad_hash, key], MediaKind::Video).expect("MAC valid");
        assert_eq!(plain_bad.enc_sha256_check, HashCheck::Verified);
        assert_eq!(plain_bad.file_sha256_check, HashCheck::Mismatch);
        assert_eq!(plain_bad.file_enc_sha256, Some(enc_sha));
    }

    #[test]
    fn test_view_once_is_skipped_without_download() {
        let dir = TempDir::new("view-once");
        let obj = crate::json::parse_json(
            r#"{"kind":"image","view_once":true,"direct_path":"/v/t62/should_not_fetch"}"#,
        )
        .unwrap();
        assert!(is_view_once(&obj));

        let outcome =
            process_attachment_with_raw(3, &obj, None, dir.path()).expect("view-once is not error");
        assert_eq!(
            outcome,
            AttachmentOutcome::SkippedViewOnce {
                index: 3,
                kind: Some(MediaKind::Image),
            }
        );
        assert_eq!(
            outcome.format_line("2024-12-24 01:26"),
            "#3  2024-12-24 01:26  image  omitido (view-once)"
        );
        // No file written to dest dir.
        assert!(fs::read_dir(dir.path()).unwrap().next().is_none());

        let normal = crate::json::parse_json(r#"{"kind":"image","view_once":false}"#).unwrap();
        assert!(!is_view_once(&normal));
    }

    #[test]
    fn test_extension_for_mimetype() {
        assert_eq!(
            extension_for_mimetype(Some("image/jpeg"), Some(MediaKind::Image)),
            "jpg"
        );
        assert_eq!(
            extension_for_mimetype(Some("image/png"), Some(MediaKind::Image)),
            "png"
        );
        assert_eq!(
            extension_for_mimetype(Some("image/webp"), Some(MediaKind::Sticker)),
            "webp"
        );
        assert_eq!(
            extension_for_mimetype(Some("video/mp4"), Some(MediaKind::Video)),
            "mp4"
        );
        assert_eq!(
            extension_for_mimetype(Some("audio/ogg"), Some(MediaKind::Audio)),
            "ogg"
        );
        assert_eq!(
            extension_for_mimetype(Some("audio/ogg; codecs=opus"), Some(MediaKind::Audio)),
            "ogg"
        );
        assert_eq!(
            extension_for_mimetype(Some("application/pdf"), Some(MediaKind::Document)),
            "pdf"
        );
        // Any other mimetype maps to "bin", regardless of kind.
        assert_eq!(
            extension_for_mimetype(Some("application/octet-stream"), Some(MediaKind::Document)),
            "bin"
        );
        assert_eq!(
            extension_for_mimetype(Some("application/zip"), Some(MediaKind::Document)),
            "bin"
        );
        assert_eq!(
            extension_for_mimetype(Some("image/tiff"), Some(MediaKind::Image)),
            "bin"
        );
        // Missing mimetype falls back by kind.
        assert_eq!(extension_for_mimetype(None, Some(MediaKind::Audio)), "ogg");
        assert_eq!(extension_for_mimetype(None, Some(MediaKind::Image)), "jpg");
        assert_eq!(
            extension_for_mimetype(None, Some(MediaKind::Sticker)),
            "webp"
        );
        assert_eq!(extension_for_mimetype(None, Some(MediaKind::Video)), "mp4");
        assert_eq!(
            extension_for_mimetype(None, Some(MediaKind::Document)),
            "bin"
        );
        assert_eq!(extension_for_mimetype(None, None), "bin");
    }
}
