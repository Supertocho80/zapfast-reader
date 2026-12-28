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

/// Audio media download/decryption metadata extracted from a WhatsApp
/// `WebMessageInfo` protobuf BLOB (`messages.raw`).
///
/// Field mapping source: WAProto `AudioMessage` protobuf definition:
/// - field 1 (wire type 2, string): `url`
/// - field 2 (wire type 2, string): `mimetype`
/// - field 3 (wire type 2, bytes, 32 B): `fileSha256`
/// - field 4 (wire type 0, varint): `fileLength`
/// - field 5 (wire type 0, varint): `seconds`
/// - field 6 (wire type 0, varint): `ptt`
/// - field 7 (wire type 2, bytes, 32 B): `mediaKey`
/// - field 8 (wire type 2, bytes, 32 B): `fileEncSha256`
/// - field 9 (wire type 2, string): `directPath`
/// - field 10 (wire type 0, varint): `mediaKeyTimestamp`
#[derive(Clone, PartialEq, Eq)]
pub struct RawAudioMedia {
    pub direct_path: Option<String>,
    pub url: Option<String>,
    pub media_key: Option<[u8; 32]>,
    pub file_sha256: Option<[u8; 32]>,
    pub file_enc_sha256: Option<[u8; 32]>,
}

/// Redacted `Debug` implementation that never prints URLs, paths, keys, or hashes.
impl fmt::Debug for RawAudioMedia {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawAudioMedia")
            .field("has_direct_path", &self.direct_path.is_some())
            .field("has_url", &self.url.is_some())
            .field("has_media_key", &self.media_key.is_some())
            .field("has_file_sha256", &self.file_sha256.is_some())
            .field("has_file_enc_sha256", &self.file_enc_sha256.is_some())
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

struct ParsedNode<'a> {
    is_audio_message: bool,
    media: RawAudioMedia,
    children: Vec<&'a [u8]>,
}

fn parse_node<'a>(data: &'a [u8], budget: &mut usize) -> Option<ParsedNode<'a>> {
    let mut pos: usize = 0;
    let mut is_audio_message = false;
    let mut direct_path: Option<String> = None;
    let mut url: Option<String> = None;
    let mut media_key: Option<[u8; HASH_OR_KEY_LEN]> = None;
    let mut file_sha256: Option<[u8; HASH_OR_KEY_LEN]> = None;
    let mut file_enc_sha256: Option<[u8; HASH_OR_KEY_LEN]> = None;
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

                if let Ok(s) = std::str::from_utf8(payload)
                    && (s.starts_with("/v/t") || s.starts_with("https://mmg.whatsapp.net"))
                {
                    is_audio_message = true;
                }

                // WAProto AudioMessage field numbers:
                // 1=url, 3=fileSha256, 7=mediaKey, 8=fileEncSha256, 9=directPath.
                match field_number {
                    1 => {
                        url = std::str::from_utf8(payload)
                            .ok()
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                    }
                    3 => {
                        file_sha256 = <[u8; HASH_OR_KEY_LEN]>::try_from(payload).ok();
                    }
                    7 => {
                        media_key = <[u8; HASH_OR_KEY_LEN]>::try_from(payload).ok();
                    }
                    8 => {
                        file_enc_sha256 = <[u8; HASH_OR_KEY_LEN]>::try_from(payload).ok();
                    }
                    9 => {
                        direct_path = std::str::from_utf8(payload)
                            .ok()
                            .filter(|s| s.starts_with('/'))
                            .map(str::to_string);
                    }
                    _ => {}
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
        is_audio_message,
        media: RawAudioMedia {
            direct_path,
            url,
            media_key,
            file_sha256,
            file_enc_sha256,
        },
        children,
    })
}

/// Extract WhatsApp `AudioMessage` metadata from a serialized `WebMessageInfo` protobuf BLOB.
///
/// Traverses submessages breadth-first (up to `MAX_PROTO_DEPTH`) and selects the shallowest
/// valid protobuf node (first encountered on ties) containing a UTF-8 string field starting
/// with `"/v/t"` or `"https://mmg.whatsapp.net"`. Never panics; returns `None` on malformed,
/// oversized, or non-matching input.
pub fn extract_audio_media(raw: &[u8]) -> Option<RawAudioMedia> {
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

        if node.is_audio_message {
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

    /// (a) Outer wrapper with nested AudioMessage containing url, direct_path,
    /// 32-byte media_key, 32-byte file_sha256, and 32-byte file_enc_sha256.
    #[test]
    fn test_extract_audio_media_wrapped_complete() {
        let key = [0x11u8; 32];
        let sha = [0x22u8; 32];
        let enc_sha = [0x33u8; 32];
        let url = "https://mmg.whatsapp.net/v/t62.7117-24/11111_synthetic";
        let direct_path = "/v/t62.7117-24/11111_synthetic?ccb=11-4";

        // WAProto AudioMessage
        let mut audio_msg = Vec::new();
        encode_len_delim_field(1, url.as_bytes(), &mut audio_msg);
        encode_len_delim_field(2, b"audio/ogg; codecs=opus", &mut audio_msg);
        encode_len_delim_field(3, &sha, &mut audio_msg);
        encode_varint_field(4, 12_345, &mut audio_msg);
        encode_varint_field(5, 7, &mut audio_msg);
        encode_varint_field(6, 1, &mut audio_msg);
        encode_len_delim_field(7, &key, &mut audio_msg);
        encode_len_delim_field(8, &enc_sha, &mut audio_msg);
        encode_len_delim_field(9, direct_path.as_bytes(), &mut audio_msg);
        encode_varint_field(10, 1_735_000_000, &mut audio_msg);

        // WAProto Message wrapper (field 8 = audioMessage)
        let mut message = Vec::new();
        encode_len_delim_field(8, &audio_msg, &mut message);

        // WAProto WebMessageInfo outer envelope (includes varint, fixed64, fixed32)
        let mut web_msg = Vec::new();
        encode_varint_field(1, 99, &mut web_msg);
        encode_fixed64_field(3, 0x0102_0304_0506_0708, &mut web_msg);
        encode_fixed32_field(4, 0xAABB_CCDD, &mut web_msg);
        encode_len_delim_field(2, &message, &mut web_msg);

        let extracted = extract_audio_media(&web_msg).expect("should extract audio media");
        assert_eq!(extracted.url.as_deref(), Some(url));
        assert_eq!(extracted.direct_path.as_deref(), Some(direct_path));
        assert_eq!(extracted.media_key, Some(key));
        assert_eq!(extracted.file_sha256, Some(sha));
        assert_eq!(extracted.file_enc_sha256, Some(enc_sha));

        // Redacted Debug never leaks URLs, paths, or key bytes.
        let dbg = format!("{extracted:?}");
        assert!(!dbg.contains("whatsapp.net"));
        assert!(!dbg.contains("11111_synthetic"));
        assert!(dbg.contains("has_media_key: true"));
    }

    /// (b) media_key of 31 bytes is ignored (None), while valid fields are still extracted.
    #[test]
    fn test_extract_audio_media_invalid_key_length_ignored() {
        let mut audio_msg = Vec::new();
        encode_len_delim_field(
            1,
            b"https://mmg.whatsapp.net/v/t62/shortkey",
            &mut audio_msg,
        );
        encode_len_delim_field(3, &[0xAAu8; 31], &mut audio_msg); // invalid 31B
        encode_len_delim_field(7, &[0xBBu8; 31], &mut audio_msg); // invalid 31B
        encode_len_delim_field(8, &[0xCCu8; 33], &mut audio_msg); // invalid 33B
        encode_len_delim_field(9, b"/v/t62/shortkey", &mut audio_msg);

        let mut outer = Vec::new();
        encode_len_delim_field(2, &audio_msg, &mut outer);

        let extracted = extract_audio_media(&outer).expect("node matches /v/t");
        assert_eq!(extracted.direct_path.as_deref(), Some("/v/t62/shortkey"));
        assert_eq!(
            extracted.url.as_deref(),
            Some("https://mmg.whatsapp.net/v/t62/shortkey")
        );
        assert_eq!(extracted.media_key, None);
        assert_eq!(extracted.file_sha256, None);
        assert_eq!(extracted.file_enc_sha256, None);
    }

    /// (c) Two nodes containing "/v/t": the shallower node wins even if it appears later;
    /// at equal depth, the first node wins.
    #[test]
    fn test_extract_audio_media_prefers_shallowest_then_first() {
        // Deeper node (depth 2) placed in field 1 of root (earlier in byte order).
        let mut deep_audio = Vec::new();
        encode_len_delim_field(9, b"/v/t62/deep", &mut deep_audio);
        encode_len_delim_field(7, &[0xDDu8; 32], &mut deep_audio);

        let mut mid_wrapper = Vec::new();
        encode_len_delim_field(1, &deep_audio, &mut mid_wrapper);

        // Shallower node (depth 1) placed in field 2 of root (later in byte order).
        let mut shallow_audio = Vec::new();
        encode_len_delim_field(9, b"/v/t62/shallow", &mut shallow_audio);
        encode_len_delim_field(7, &[0x11u8; 32], &mut shallow_audio);

        // Second depth-1 node (field 3) to verify first-wins tie-breaking.
        let mut shallow_second = Vec::new();
        encode_len_delim_field(9, b"/v/t62/shallow-second", &mut shallow_second);
        encode_len_delim_field(7, &[0x22u8; 32], &mut shallow_second);

        let mut root = Vec::new();
        encode_len_delim_field(1, &mid_wrapper, &mut root);
        encode_len_delim_field(2, &shallow_audio, &mut root);
        encode_len_delim_field(3, &shallow_second, &mut root);

        let extracted = extract_audio_media(&root).expect("should find shallowest node");
        assert_eq!(extracted.direct_path.as_deref(), Some("/v/t62/shallow"));
        assert_eq!(extracted.media_key, Some([0x11u8; 32]));
    }

    /// (d) Truncated, malformed, and overflowing-length inputs return None without panicking.
    #[test]
    fn test_extract_audio_media_malformed_and_overflow_never_panic() {
        // Empty input
        assert_eq!(extract_audio_media(&[]), None);

        // Truncated varint
        assert_eq!(extract_audio_media(&[0x08, 0x80]), None);

        // Overlong varint (10th byte > 1)
        assert_eq!(
            extract_audio_media(&[
                0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02
            ]),
            None
        );

        // Field number 0 (invalid)
        assert_eq!(extract_audio_media(&[0x00, 0x01]), None);

        // Unsupported wire types (3, 4, 6, 7)
        for wt in [3u8, 4, 6, 7] {
            let tag = (1u8 << 3) | wt;
            assert_eq!(extract_audio_media(&[tag]), None);
        }

        // Truncated fixed64, fixed32, and length-delimited payloads
        assert_eq!(extract_audio_media(&[0x09, 1, 2, 3]), None);
        assert_eq!(extract_audio_media(&[0x0D, 1, 2]), None);
        assert_eq!(extract_audio_media(&[0x12, 0x20, 0xAA, 0xBB]), None);

        // Overflowing length varint (u64::MAX) in length-delimited field
        let overflow_len = [
            0x12, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01,
        ];
        assert_eq!(extract_audio_media(&overflow_len), None);

        // Depth exceeding MAX_PROTO_DEPTH (8) is not descended into
        let mut nested = Vec::new();
        encode_len_delim_field(9, b"/v/t62/too-deep", &mut nested);
        for _ in 0..=MAX_PROTO_DEPTH {
            let mut wrap = Vec::new();
            encode_len_delim_field(1, &nested, &mut wrap);
            nested = wrap;
        }
        assert_eq!(extract_audio_media(&nested), None);
    }
}
