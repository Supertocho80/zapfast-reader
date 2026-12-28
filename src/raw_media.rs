use std::collections::VecDeque;
use std::fmt;

/// Maximum recursion depth for nested protobuf length-delimited submessages.
pub const MAX_PROTO_DEPTH: usize = 8;

/// Maximum protobuf BLOB size (4 MiB) accepted by the minimal parser.
pub const MAX_PROTO_BYTES: usize = 4 * 1024 * 1024;

/// Maximum total protobuf fields parsed across a single extraction call.
pub const MAX_PROTO_FIELDS: usize = 100_000;

/// Maximum valid protobuf field number (29-bit unsigned integer).
const MAX_FIELD_NUMBER: u64 = 0x1FFF_FFFF;

/// Required byte length for `mediaKey`, `fileSha256`, and `fileEncSha256`.
const HASH_OR_KEY_LEN: usize = 32;

/// Media download/decryption metadata extracted from a WhatsApp `WebMessageInfo`
/// protobuf BLOB (`messages.raw`) for any supported media kind (`audio`, `image`,
/// `sticker`, `video`, `document`).
///
/// Reference WAProto field numbers (for documentation only — the parser does NOT
/// rely on field numbers; 32-byte fields are collected in `bytes_32` and their
/// roles `mediaKey` / `fileSha256` / `fileEncSha256` are assigned by cryptographic
/// verification in `media::assign_roles`):
///
/// - `AudioMessage`:
///   1=`url`, 2=`mimetype`, 3=`fileSha256`, 4=`fileLength`, 5=`seconds`, 6=`ptt`,
///   7=`mediaKey`, 8=`fileEncSha256`, 9=`directPath`, 10=`mediaKeyTimestamp`
/// - `ImageMessage`:
///   1=`url`, 2=`mimetype`, 3=`caption`, 4=`fileSha256`, 5=`fileLength`, 6=`height`,
///   7=`width`, 8=`mediaKey`, 9=`fileEncSha256`, 11=`directPath`, 12=`mediaKeyTimestamp`
/// - `StickerMessage`:
///   1=`url`, 2=`fileSha256`, 3=`fileEncSha256`, 4=`mediaKey`, 5=`mimetype`,
///   6=`height`, 7=`width`, 8=`directPath`, 9=`fileLength`, 10=`mediaKeyTimestamp`
/// - `VideoMessage`:
///   1=`url`, 2=`mimetype`, 3=`fileSha256`, 4=`fileLength`, 5=`seconds`, 6=`mediaKey`,
///   7=`caption`, 8=`gifPlayback`, 9=`height`, 10=`width`, 11=`fileEncSha256`,
///   13=`directPath`, 14=`mediaKeyTimestamp`
/// - `DocumentMessage`:
///   1=`url`, 2=`mimetype`, 3=`title`, 4=`fileSha256`, 5=`fileLength`, 6=`pageCount`,
///   7=`mediaKey`, 8=`fileName`, 9=`fileEncSha256`, 10=`directPath`,
///   11=`mediaKeyTimestamp`, 20=`caption`
#[derive(Clone, PartialEq, Eq)]
pub struct RawMedia {
    pub direct_path: Option<String>,
    pub url: Option<String>,
    pub mimetype: Option<String>,
    pub bytes_32: Vec<[u8; 32]>,
}

/// Redacted `Debug` implementation that never prints URLs, paths, mimetypes, keys, or hashes.
impl fmt::Debug for RawMedia {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawMedia")
            .field("has_direct_path", &self.direct_path.is_some())
            .field("has_url", &self.url.is_some())
            .field("has_mimetype", &self.mimetype.is_some())
            .field("bytes_32_count", &self.bytes_32.len())
            .finish()
    }
}

/// Encode a 32-byte key or SHA-256 digest as a 64-character lowercase hex string.
pub fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result: u64 = 0;
    for i in 0..10u32 {
        let &byte = data.get(*pos)?;
        *pos = pos.checked_add(1)?;
        if i == 9 && byte > 1 {
            return None;
        }
        let shift = i.checked_mul(7)?;
        let low = u64::from(byte & 0x7F);
        let shifted = low.checked_shl(shift)?;
        result |= shifted;
        if (byte & 0x80) == 0 {
            return Some(result);
        }
    }
    None
}

fn is_mimetype(s: &str) -> bool {
    let base = s.split(';').next().unwrap_or("").trim();
    let Some((ty, sub)) = base.split_once('/') else {
        return false;
    };
    if ty.is_empty() || sub.is_empty() || sub.contains('/') {
        return false;
    }
    let valid_top = matches!(
        ty.to_ascii_lowercase().as_str(),
        "audio"
            | "image"
            | "video"
            | "application"
            | "text"
            | "font"
            | "model"
            | "multipart"
            | "message"
    );
    if !valid_top {
        return false;
    }
    let mut sub_bytes = sub.bytes();
    let Some(first) = sub_bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    sub_bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-' | b'_'))
}

struct ParsedNode<'a> {
    is_media_node: bool,
    media: RawMedia,
    children: Vec<&'a [u8]>,
}

fn parse_node<'a>(data: &'a [u8], budget: &mut usize) -> Option<ParsedNode<'a>> {
    let mut pos: usize = 0;
    let mut is_media_node = false;
    let mut direct_path: Option<String> = None;
    let mut url: Option<String> = None;
    let mut mimetype: Option<String> = None;
    let mut bytes_32: Vec<[u8; HASH_OR_KEY_LEN]> = Vec::new();
    let mut children: Vec<&'a [u8]> = Vec::new();

    while pos < data.len() {
        *budget = budget.checked_sub(1)?;

        let tag = read_varint(data, &mut pos)?;
        let wire_type = (tag & 0x07) as u8;
        let field_number = tag >> 3;
        if field_number == 0 || field_number > MAX_FIELD_NUMBER {
            return None;
        }

        match wire_type {
            // Varint
            0 => {
                let _ = read_varint(data, &mut pos)?;
            }
            // 64-bit
            1 => {
                let end = pos.checked_add(8)?;
                if end > data.len() {
                    return None;
                }
                pos = end;
            }
            // Length-delimited
            2 => {
                let len_u64 = read_varint(data, &mut pos)?;
                let len = usize::try_from(len_u64).ok()?;
                let end = pos.checked_add(len)?;
                let payload = data.get(pos..end)?;
                pos = end;

                if payload.len() == HASH_OR_KEY_LEN
                    && let Ok(arr) = <[u8; HASH_OR_KEY_LEN]>::try_from(payload)
                {
                    bytes_32.push(arr);
                }

                if let Ok(s) = std::str::from_utf8(payload) {
                    if s.starts_with("/v/t") || s.starts_with("https://mmg.whatsapp.net") {
                        is_media_node = true;
                    }
                    if s.starts_with('/')
                        && !s.starts_with("//")
                        && (direct_path.is_none()
                            || (s.starts_with("/v/t")
                                && !direct_path
                                    .as_deref()
                                    .is_some_and(|p| p.starts_with("/v/t"))))
                    {
                        direct_path = Some(s.to_string());
                    } else if s.starts_with("https://mmg.whatsapp.net") && url.is_none() {
                        url = Some(s.to_string());
                    } else if is_mimetype(s) && mimetype.is_none() {
                        mimetype = Some(s.to_string());
                    }
                }

                if !payload.is_empty() {
                    children.push(payload);
                }
            }
            // 32-bit
            5 => {
                let end = pos.checked_add(4)?;
                if end > data.len() {
                    return None;
                }
                pos = end;
            }
            // Groups (3, 4) and invalid wire types (6, 7) are rejected.
            _ => return None,
        }
    }

    Some(ParsedNode {
        is_media_node,
        media: RawMedia {
            direct_path,
            url,
            mimetype,
            bytes_32,
        },
        children,
    })
}

/// Extract WhatsApp media metadata from a serialized `WebMessageInfo` protobuf BLOB.
///
/// Traverses submessages breadth-first (up to `MAX_PROTO_DEPTH`) and selects the shallowest
/// valid protobuf node (first encountered on ties) containing a UTF-8 string field starting
/// with `"/v/t"` or `"https://mmg.whatsapp.net"`. Works across wrappers (`ephemeralMessage`,
/// `documentWithCaptionMessage`, etc.) without relying on wrapper or payload field numbers.
/// Never panics; returns `None` on malformed, oversized, or non-matching input.
pub fn extract_raw_media(raw: &[u8]) -> Option<RawMedia> {
    if raw.is_empty() || raw.len() > MAX_PROTO_BYTES {
        return None;
    }

    let mut budget = MAX_PROTO_FIELDS;
    let mut queue: VecDeque<(&[u8], usize)> = VecDeque::new();
    queue.push_back((raw, 0));

    while let Some((slice, depth)) = queue.pop_front() {
        let mut node_budget = budget;
        let Some(node) = parse_node(slice, &mut node_budget) else {
            if depth == 0 {
                return None;
            }
            budget = budget.saturating_sub(1);
            if budget == 0 {
                return None;
            }
            continue;
        };
        budget = node_budget;

        if node.is_media_node {
            return Some(node.media);
        }

        if depth < MAX_PROTO_DEPTH {
            let next_depth = depth.checked_add(1)?;
            for child in node.children {
                queue.push_back((child, next_depth));
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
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

    fn encode_tag(field_number: u64, wire_type: u8, out: &mut Vec<u8>) {
        encode_varint((field_number << 3) | u64::from(wire_type), out);
    }

    fn encode_varint_field(field_number: u64, val: u64, out: &mut Vec<u8>) {
        encode_tag(field_number, 0, out);
        encode_varint(val, out);
    }

    fn encode_len_delim_field(field_number: u64, payload: &[u8], out: &mut Vec<u8>) {
        encode_tag(field_number, 2, out);
        encode_varint(payload.len() as u64, out);
        out.extend_from_slice(payload);
    }

    fn encode_fixed64_field(field_number: u64, val: u64, out: &mut Vec<u8>) {
        encode_tag(field_number, 1, out);
        out.extend_from_slice(&val.to_le_bytes());
    }

    fn encode_fixed32_field(field_number: u64, val: u32, out: &mut Vec<u8>) {
        encode_tag(field_number, 5, out);
        out.extend_from_slice(&val.to_le_bytes());
    }

    /// Outer ephemeral wrapper with nested media node containing url, direct_path,
    /// mimetype, and three 32-byte fields regardless of field numbers.
    #[test]
    fn test_extract_raw_media_wrapped_complete() {
        let key = [0x11u8; 32];
        let sha = [0x22u8; 32];
        let enc_sha = [0x33u8; 32];
        let url = "https://mmg.whatsapp.net/v/t62.7118-24/11111_synthetic";
        let direct_path = "/v/t62.7118-24/11111_synthetic?ccb=11-4";
        let mimetype = "image/jpeg";

        let mut img_msg = Vec::new();
        encode_len_delim_field(1, url.as_bytes(), &mut img_msg);
        encode_len_delim_field(2, mimetype.as_bytes(), &mut img_msg);
        encode_len_delim_field(4, &sha, &mut img_msg);
        encode_varint_field(5, 12_345, &mut img_msg);
        encode_len_delim_field(8, &key, &mut img_msg);
        encode_len_delim_field(9, &enc_sha, &mut img_msg);
        encode_len_delim_field(11, direct_path.as_bytes(), &mut img_msg);
        encode_varint_field(12, 1_735_000_000, &mut img_msg);

        // Inner Message -> ephemeralMessage -> FutureProofMessage -> Message -> ImageMessage
        let mut inner_msg = Vec::new();
        encode_len_delim_field(3, &img_msg, &mut inner_msg);
        let mut future_proof = Vec::new();
        encode_len_delim_field(1, &inner_msg, &mut future_proof);
        let mut outer_msg = Vec::new();
        encode_len_delim_field(40, &future_proof, &mut outer_msg);

        // WebMessageInfo outer envelope (includes varint, fixed64, fixed32)
        let mut web_msg = Vec::new();
        encode_varint_field(1, 99, &mut web_msg);
        encode_fixed64_field(3, 0x0102_0304_0506_0708, &mut web_msg);
        encode_fixed32_field(4, 0xAABB_CCDD, &mut web_msg);
        encode_len_delim_field(2, &outer_msg, &mut web_msg);

        let extracted = extract_raw_media(&web_msg).expect("should extract raw media");
        assert_eq!(extracted.url.as_deref(), Some(url));
        assert_eq!(extracted.direct_path.as_deref(), Some(direct_path));
        assert_eq!(extracted.mimetype.as_deref(), Some(mimetype));
        assert_eq!(extracted.bytes_32, vec![sha, key, enc_sha]);

        // Redacted Debug never leaks URLs, paths, mimetype, or key bytes.
        let dbg = format!("{extracted:?}");
        assert!(!dbg.contains("whatsapp.net"));
        assert!(!dbg.contains("11111_synthetic"));
        assert!(!dbg.contains("image/jpeg"));
        assert!(dbg.contains("bytes_32_count: 3"));
    }

    /// Non-32-byte length-delimited fields (31 B, 33 B) are excluded from `bytes_32`.
    #[test]
    fn test_extract_raw_media_invalid_key_length_ignored() {
        let mut msg = Vec::new();
        encode_len_delim_field(1, b"https://mmg.whatsapp.net/v/t62/shortkey", &mut msg);
        encode_len_delim_field(2, b"audio/ogg; codecs=opus", &mut msg);
        encode_len_delim_field(3, &[0xAAu8; 31], &mut msg);
        encode_len_delim_field(7, &[0xBBu8; 31], &mut msg);
        encode_len_delim_field(8, &[0xCCu8; 33], &mut msg);
        encode_len_delim_field(9, b"/v/t62/shortkey", &mut msg);

        let mut outer = Vec::new();
        encode_len_delim_field(2, &msg, &mut outer);

        let extracted = extract_raw_media(&outer).expect("node matches /v/t");
        assert_eq!(extracted.direct_path.as_deref(), Some("/v/t62/shortkey"));
        assert_eq!(
            extracted.url.as_deref(),
            Some("https://mmg.whatsapp.net/v/t62/shortkey")
        );
        assert_eq!(
            extracted.mimetype.as_deref(),
            Some("audio/ogg; codecs=opus")
        );
        assert!(extracted.bytes_32.is_empty());
    }

    /// Two nodes containing "/v/t": the shallower node wins even if it appears later;
    /// at equal depth, the first node wins.
    #[test]
    fn test_extract_raw_media_prefers_shallowest_then_first() {
        let mut deep = Vec::new();
        encode_len_delim_field(9, b"/v/t62/deep", &mut deep);
        encode_len_delim_field(7, &[0xDDu8; 32], &mut deep);

        let mut mid_wrapper = Vec::new();
        encode_len_delim_field(1, &deep, &mut mid_wrapper);

        let mut shallow = Vec::new();
        encode_len_delim_field(9, b"/v/t62/shallow", &mut shallow);
        encode_len_delim_field(7, &[0x11u8; 32], &mut shallow);

        let mut shallow_second = Vec::new();
        encode_len_delim_field(9, b"/v/t62/shallow-second", &mut shallow_second);
        encode_len_delim_field(7, &[0x22u8; 32], &mut shallow_second);

        let mut root = Vec::new();
        encode_len_delim_field(1, &mid_wrapper, &mut root);
        encode_len_delim_field(2, &shallow, &mut root);
        encode_len_delim_field(3, &shallow_second, &mut root);

        let extracted = extract_raw_media(&root).expect("should find shallowest node");
        assert_eq!(extracted.direct_path.as_deref(), Some("/v/t62/shallow"));
        assert_eq!(extracted.bytes_32, vec![[0x11u8; 32]]);
    }

    /// Truncated, malformed, and overflowing-length inputs return None without panicking.
    #[test]
    fn test_extract_raw_media_malformed_and_overflow_never_panic() {
        assert_eq!(extract_raw_media(&[]), None);
        assert_eq!(extract_raw_media(&[0x08, 0x80]), None);
        assert_eq!(
            extract_raw_media(&[
                0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02
            ]),
            None
        );
        assert_eq!(extract_raw_media(&[0x00, 0x01]), None);

        for wt in [3u8, 4, 6, 7] {
            let tag = (1u8 << 3) | wt;
            assert_eq!(extract_raw_media(&[tag]), None);
        }

        assert_eq!(extract_raw_media(&[0x09, 1, 2, 3]), None);
        assert_eq!(extract_raw_media(&[0x0D, 1, 2]), None);
        assert_eq!(extract_raw_media(&[0x12, 0x20, 0xAA, 0xBB]), None);

        let overflow_len = [
            0x12, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01,
        ];
        assert_eq!(extract_raw_media(&overflow_len), None);

        let mut nested = Vec::new();
        encode_len_delim_field(9, b"/v/t62/too-deep", &mut nested);
        for _ in 0..=MAX_PROTO_DEPTH {
            let mut wrap = Vec::new();
            encode_len_delim_field(1, &nested, &mut wrap);
            nested = wrap;
        }
        assert_eq!(extract_raw_media(&nested), None);
    }
}
