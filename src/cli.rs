use std::sync::OnceLock;

use regex::Regex;

use crate::pytext::py_strip;

pub const VERSION_TEXT: &str = concat!("zapfast-reader ", env!("CARGO_PKG_VERSION"), "\n");

pub const HELP_TEXT: &str = "\
usage: zapfast-reader [-h] [--version] [--chats] [--groups] [--limit LIMIT]
                      [--chat NAME] [--search TEXT]
                      [--today | --since YYYY-MM-DD] [--last LAST]
                      [--attachments] [--extract DIR] [--download-media DIR]
                      [--name TEXT] [--account ID] [--state-dir DIR]
                      [--cache-dir DIR] [--timezone IANA]

Read-only CLI for ZapFast's encrypted WhatsApp archive.

options:
  -h, --help            show this help message and exit
  --version             show program version and exit
  --chats               list chats ordered by recent activity
  --groups              with --chats: show groups only
  --limit LIMIT         with --chats: maximum number of chats to show (40)
  --chat NAME           show messages from a chat (partial match)
  --search TEXT         search text across messages
  --today               only messages from today
  --since YYYY-MM-DD    only messages on or after this date
  --last LAST           show the N most recent messages
  --attachments         list attachments (documents, images, ...) with
                        metadata; supports --chat, --since/--today, --last
  --extract DIR         with --attachments and --chat: copy downloaded
                        attachments to DIR
  --download-media DIR  download and decrypt attachments to a new or empty DIR
                        (requires --chat or --today/--since)
  --name TEXT           with --attachments: only files whose name contains TEXT
  --account ID          ZapFast account ID (env: ZAPFAST_ACCOUNT, default: 1)
  --state-dir DIR       ZapFast state directory (env: ZAPFAST_STATE_DIR)
  --cache-dir DIR       ZapFast cache directory (env: ZAPFAST_CACHE_DIR)
  --timezone IANA       IANA timezone for dates/times (env: ZAPFAST_TIMEZONE)
";

pub const USAGE_TEXT: &str = "\
usage: zapfast-reader [-h] [--version] [--chats] [--groups] [--limit LIMIT]
                      [--chat NAME] [--search TEXT]
                      [--today | --since YYYY-MM-DD] [--last LAST]
                      [--attachments] [--extract DIR] [--download-media DIR]
                      [--name TEXT] [--account ID] [--state-dir DIR]
                      [--cache-dir DIR] [--timezone IANA]
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    pub chats: bool,
    pub groups: bool,
    pub limit: i64,
    pub chat: Option<String>,
    pub search: Option<String>,
    pub today: bool,
    pub since: Option<String>,
    pub last: Option<i64>,
    pub attachments: bool,
    pub extract: Option<String>,
    pub download_media: Option<String>,
    pub name: Option<String>,
    pub account: Option<String>,
    pub state_dir: Option<String>,
    pub cache_dir: Option<String>,
    pub timezone: Option<String>,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            chats: false,
            groups: false,
            limit: 40,
            chat: None,
            search: None,
            today: false,
            since: None,
            last: None,
            attachments: false,
            extract: None,
            download_media: None,
            name: None,
            account: None,
            state_dir: None,
            cache_dir: None,
            timezone: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum ParseOutcome {
    Args(Args),
    Help,
    Version,
    UsageError(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OptId {
    Help,
    Version,
    Chats,
    Groups,
    Limit,
    Chat,
    Search,
    Today,
    Since,
    Last,
    Attachments,
    Extract,
    DownloadMedia,
    Name,
    Account,
    StateDir,
    CacheDir,
    Timezone,
}

struct OptSpec {
    id: OptId,
    long: &'static str,
    display: &'static str,
    takes_value: bool,
}

const OPTS: &[OptSpec] = &[
    OptSpec {
        id: OptId::Help,
        long: "--help",
        display: "-h/--help",
        takes_value: false,
    },
    OptSpec {
        id: OptId::Version,
        long: "--version",
        display: "--version",
        takes_value: false,
    },
    OptSpec {
        id: OptId::Chats,
        long: "--chats",
        display: "--chats",
        takes_value: false,
    },
    OptSpec {
        id: OptId::Groups,
        long: "--groups",
        display: "--groups",
        takes_value: false,
    },
    OptSpec {
        id: OptId::Limit,
        long: "--limit",
        display: "--limit",
        takes_value: true,
    },
    OptSpec {
        id: OptId::Chat,
        long: "--chat",
        display: "--chat",
        takes_value: true,
    },
    OptSpec {
        id: OptId::Search,
        long: "--search",
        display: "--search",
        takes_value: true,
    },
    OptSpec {
        id: OptId::Today,
        long: "--today",
        display: "--today",
        takes_value: false,
    },
    OptSpec {
        id: OptId::Since,
        long: "--since",
        display: "--since",
        takes_value: true,
    },
    OptSpec {
        id: OptId::Last,
        long: "--last",
        display: "--last",
        takes_value: true,
    },
    OptSpec {
        id: OptId::Attachments,
        long: "--attachments",
        display: "--attachments",
        takes_value: false,
    },
    OptSpec {
        id: OptId::Extract,
        long: "--extract",
        display: "--extract",
        takes_value: true,
    },
    OptSpec {
        id: OptId::DownloadMedia,
        long: "--download-media",
        display: "--download-media",
        takes_value: true,
    },
    OptSpec {
        id: OptId::Name,
        long: "--name",
        display: "--name",
        takes_value: true,
    },
    OptSpec {
        id: OptId::Account,
        long: "--account",
        display: "--account",
        takes_value: true,
    },
    OptSpec {
        id: OptId::StateDir,
        long: "--state-dir",
        display: "--state-dir",
        takes_value: true,
    },
    OptSpec {
        id: OptId::CacheDir,
        long: "--cache-dir",
        display: "--cache-dir",
        takes_value: true,
    },
    OptSpec {
        id: OptId::Timezone,
        long: "--timezone",
        display: "--timezone",
        takes_value: true,
    },
];

/// Hidden legacy aliases: exact match only, excluded from prefix matching and help output.
const HIDDEN_ALIASES: &[(&str, OptId)] = &[
    ("--grupos", OptId::Groups),
    ("--limite", OptId::Limit),
    ("--buscar", OptId::Search),
    ("--hoy", OptId::Today),
    ("--desde", OptId::Since),
    ("--ultimos", OptId::Last),
    ("--adjuntos", OptId::Attachments),
    ("--extraer", OptId::Extract),
    ("--nombre", OptId::Name),
];

fn neg_num_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^-\d+$|^-\d*\.\d+$").expect("valid neg_num_re"))
}

fn spec_for(id: OptId) -> &'static OptSpec {
    OPTS.iter().find(|o| o.id == id).expect("known OptId")
}

#[derive(Debug, Clone)]
enum TokenClass {
    Arg,
    DashDash,
    KnownOpt {
        id: OptId,
        explicit_arg: Option<String>,
        is_short: bool,
    },
    UnknownOpt,
}

fn resolve_long_opt(prefix: &str) -> Result<Option<OptId>, String> {
    // Exact match on public options wins immediately.
    if let Some(spec) = OPTS.iter().find(|o| o.long == prefix) {
        return Ok(Some(spec.id));
    }
    // Exact match on hidden aliases (never participates in prefix matching or ambiguity).
    if let Some(&(_, id)) = HIDDEN_ALIASES.iter().find(|&&(alias, _)| alias == prefix) {
        return Ok(Some(id));
    }
    let matches: Vec<&OptSpec> = OPTS.iter().filter(|o| o.long.starts_with(prefix)).collect();
    match matches.len() {
        0 => Ok(None),
        1 => Ok(Some(matches[0].id)),
        _ => {
            let names: Vec<&str> = matches.iter().map(|m| m.long).collect();
            Err(format!(
                "ambiguous option: {prefix} could match {}",
                names.join(", ")
            ))
        }
    }
}

fn classify_token(tok: &str) -> Result<TokenClass, String> {
    if tok.is_empty() || !tok.starts_with('-') || tok == "-" {
        return Ok(TokenClass::Arg);
    }

    // Exact match for -h
    if tok == "-h" {
        return Ok(TokenClass::KnownOpt {
            id: OptId::Help,
            explicit_arg: None,
            is_short: true,
        });
    }

    // Long option (--...)
    if tok.starts_with("--") {
        let (opt_part, explicit) = match tok.split_once('=') {
            Some((l, r)) => (l, Some(r.to_string())),
            None => (tok, None),
        };
        if let Some(id) = resolve_long_opt(opt_part)? {
            return Ok(TokenClass::KnownOpt {
                id,
                explicit_arg: explicit,
                is_short: false,
            });
        }
        // Unknown long option: if it contains a space (without being a known prefix), treat as 'A'.
        if tok.contains(' ') {
            return Ok(TokenClass::Arg);
        }
        return Ok(TokenClass::UnknownOpt);
    }

    // Single-dash token starting with '-' (not "--" and not "-")
    // Short -h cluster: e.g. -hh, -hfoo -> -h is a known short option.
    if let Some(rest) = tok.strip_prefix("-h") {
        return Ok(TokenClass::KnownOpt {
            id: OptId::Help,
            explicit_arg: Some(rest.to_string()),
            is_short: true,
        });
    }

    // Negative numbers look like positional args ('A').
    if neg_num_re().is_match(tok) {
        return Ok(TokenClass::Arg);
    }

    // Unknown token containing a space is treated as 'A'.
    if tok.contains(' ') {
        return Ok(TokenClass::Arg);
    }

    Ok(TokenClass::UnknownOpt)
}

/// Parse Python-style base-10 integers: surrounding whitespace, optional +/-,
/// underscores between digits, Unicode decimal digits. Saturates to
/// `(i64::MIN + 1)..=i64::MAX` so negation never overflows.
pub fn parse_py_int(raw: &str) -> Option<i64> {
    let s = py_strip(raw);
    if s.is_empty() {
        return None;
    }
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    if rest.is_empty() || rest.starts_with('_') || rest.ends_with('_') {
        return None;
    }
    let mut prev_underscore = false;
    let mut has_digit = false;
    let mut acc: u64 = 0;
    let mut overflowed = false;
    for c in rest.chars() {
        if c == '_' {
            if prev_underscore {
                return None;
            }
            prev_underscore = true;
            continue;
        }
        prev_underscore = false;
        let d = unicode_decimal_digit(c)?;
        has_digit = true;
        if !overflowed {
            match acc
                .checked_mul(10)
                .and_then(|v| v.checked_add(u64::from(d)))
            {
                Some(v) => acc = v,
                None => overflowed = true,
            }
        }
    }
    if !has_digit {
        return None;
    }
    const MAX_ABS: u64 = i64::MAX as u64;
    if overflowed || acc >= MAX_ABS {
        if neg {
            Some(i64::MIN + 1)
        } else {
            Some(i64::MAX)
        }
    } else if neg {
        Some(-(acc as i64))
    } else {
        Some(acc as i64)
    }
}

/// Convert a Unicode `Nd` decimal digit character to `0..=9`.
fn unicode_decimal_digit(c: char) -> Option<u8> {
    if c.is_ascii_digit() {
        return Some((c as u8) - b'0');
    }
    // Check common Unicode Nd zero-codepoints (each Nd block is 10 consecutive codepoints).
    let cp = c as u32;
    const ND_ZEROS: &[u32] = &[
        0x0660,  // Arabic-Indic
        0x06F0,  // Extended Arabic-Indic
        0x07C0,  // NKo
        0x0966,  // Devanagari
        0x09E6,  // Bengali
        0x0A66,  // Gurmukhi
        0x0AE6,  // Gujarati
        0x0B66,  // Oriya
        0x0BE6,  // Tamil
        0x0C66,  // Telugu
        0x0CE6,  // Kannada
        0x0D66,  // Malayalam
        0x0DE6,  // Sinhala Lith
        0x0E50,  // Thai
        0x0ED0,  // Lao
        0x0F20,  // Tibetan
        0x1040,  // Myanmar
        0x1090,  // Myanmar Shan
        0x17E0,  // Khmer
        0x1810,  // Mongolian
        0x1946,  // Limbu
        0x19D0,  // New Tai Lue
        0x1A80,  // Tai Tham Hora
        0x1A90,  // Tai Tham Tham
        0x1B50,  // Balinese
        0x1BB0,  // Sundanese
        0x1C40,  // Lepcha
        0x1C50,  // Ol Chiki
        0xA620,  // Vai
        0xA8D0,  // Saurashtra
        0xA900,  // Kayah Li
        0xA9D0,  // Javanese
        0xA9F0,  // Myanmar Tai Laing
        0xAA50,  // Cham
        0xABF0,  // Meetei Mayek
        0xFF10,  // Fullwidth
        0x104A0, // Osmanya
        0x10D30, // Hanifi Rohingya
        0x11066, // Brahmi
        0x110F0, // Sora Sompeng
        0x11136, // Chakma
        0x111D0, // Sharada
        0x112F0, // Khudawadi
        0x11450, // Newa
        0x114D0, // Tirhuta
        0x11650, // Modi
        0x116C0, // Takri
        0x11730, // Ahom
        0x118E0, // Warang Citi
        0x11950, // Dives Akuru
        0x11C50, // Bhaiksuki
        0x11D50, // Masaram Gondi
        0x11DA0, // Gunjala Gondi
        0x11F50, // Kawi
        0x16A60, // Mro
        0x16AC0, // Tangsa
        0x16B50, // Pahawh Hmong
        0x1D7CE, // Mathematical Bold
        0x1D7D8, // Mathematical Double-Struck
        0x1D7E2, // Mathematical Sans-Serif
        0x1D7EC, // Mathematical Sans-Serif Bold
        0x1D7F6, // Mathematical Monospace
        0x1E140, // Nyiakeng Puachue Hmong
        0x1E2F0, // Wancho
        0x1E4F0, // Nag Mundari
        0x1E950, // Adlam
        0x1FBF0, // Segmented
    ];
    for &z in ND_ZEROS {
        if cp >= z && cp < z + 10 {
            return Some((cp - z) as u8);
        }
    }
    None
}

fn format_usage_error(msg: &str) -> String {
    format!("{USAGE_TEXT}zapfast-reader: error: {msg}\n")
}

/// Parse CLI arguments (excluding argv[0]).
pub fn parse_args(argv: &[String]) -> ParseOutcome {
    // Phase 1: Classify every token (detects ambiguity before anything else, handles `--`).
    let mut classes = Vec::with_capacity(argv.len());
    let mut after_dd = false;
    for tok in argv {
        if after_dd {
            classes.push(TokenClass::Arg);
        } else if tok == "--" {
            after_dd = true;
            classes.push(TokenClass::DashDash);
        } else {
            match classify_token(tok) {
                Ok(c) => classes.push(c),
                Err(msg) => return ParseOutcome::UsageError(format_usage_error(&msg)),
            }
        }
    }

    // Phase 2: Consume tokens left-to-right.
    let mut args = Args::default();
    let mut extras: Vec<String> = Vec::new();
    let mut seen_today = false;
    let mut seen_since = false;

    let mut i = 0;
    while i < argv.len() {
        match &classes[i] {
            TokenClass::DashDash => {
                i += 1;
            }
            TokenClass::Arg | TokenClass::UnknownOpt => {
                extras.push(argv[i].clone());
                i += 1;
            }
            TokenClass::KnownOpt {
                id,
                explicit_arg,
                is_short,
            } => {
                let id = *id;
                let spec = spec_for(id);
                let explicit = explicit_arg.clone();
                let is_short = *is_short;
                i += 1;

                if id == OptId::Help {
                    if !is_short && let Some(v) = explicit {
                        return ParseOutcome::UsageError(format_usage_error(&format!(
                            "argument {}: ignored explicit argument '{}'",
                            spec.display, v
                        )));
                    }
                    // For short -h (including -hh / -hfoo), help runs immediately.
                    return ParseOutcome::Help;
                }

                if id == OptId::Version {
                    if let Some(v) = explicit {
                        return ParseOutcome::UsageError(format_usage_error(&format!(
                            "argument {}: ignored explicit argument '{}'",
                            spec.display, v
                        )));
                    }
                    return ParseOutcome::Version;
                }

                if !spec.takes_value {
                    if let Some(v) = explicit {
                        return ParseOutcome::UsageError(format_usage_error(&format!(
                            "argument {}: ignored explicit argument '{}'",
                            spec.display, v
                        )));
                    }
                    match id {
                        OptId::Chats => args.chats = true,
                        OptId::Groups => args.groups = true,
                        OptId::Today => {
                            if seen_since {
                                return ParseOutcome::UsageError(format_usage_error(
                                    "argument --today: not allowed with argument --since",
                                ));
                            }
                            seen_today = true;
                            args.today = true;
                        }
                        OptId::Attachments => args.attachments = true,
                        _ => unreachable!(),
                    }
                } else {
                    let val = if let Some(v) = explicit {
                        v
                    } else if i < argv.len() && matches!(classes[i], TokenClass::Arg) {
                        let v = argv[i].clone();
                        i += 1;
                        v
                    } else {
                        return ParseOutcome::UsageError(format_usage_error(&format!(
                            "argument {}: expected one argument",
                            spec.display
                        )));
                    };

                    match id {
                        OptId::Limit => match parse_py_int(&val) {
                            Some(n) => args.limit = n,
                            None => {
                                return ParseOutcome::UsageError(format_usage_error(&format!(
                                    "argument --limit: invalid int value: '{val}'"
                                )));
                            }
                        },
                        OptId::Last => match parse_py_int(&val) {
                            Some(n) => args.last = Some(n),
                            None => {
                                return ParseOutcome::UsageError(format_usage_error(&format!(
                                    "argument --last: invalid int value: '{val}'"
                                )));
                            }
                        },
                        OptId::Chat => args.chat = Some(val),
                        OptId::Search => args.search = Some(val),
                        OptId::Since => {
                            if seen_today {
                                return ParseOutcome::UsageError(format_usage_error(
                                    "argument --since: not allowed with argument --today",
                                ));
                            }
                            seen_since = true;
                            args.since = Some(val);
                        }
                        OptId::Extract => args.extract = Some(val),
                        OptId::DownloadMedia => args.download_media = Some(val),
                        OptId::Name => args.name = Some(val),
                        OptId::Account => args.account = Some(val),
                        OptId::StateDir => args.state_dir = Some(val),
                        OptId::CacheDir => args.cache_dir = Some(val),
                        OptId::Timezone => args.timezone = Some(val),
                        _ => unreachable!(),
                    }
                }
            }
        }
    }

    // Phase 3: Unknown / positional arguments reported at the end.
    if !extras.is_empty() {
        return ParseOutcome::UsageError(format_usage_error(&format!(
            "unrecognized arguments: {}",
            extras.join(" ")
        )));
    }

    // Phase 4: Post-parse validations.
    let chat_truthy = args.chat.as_deref().is_some_and(|s| !s.is_empty());
    let search_truthy = args.search.as_deref().is_some_and(|s| !s.is_empty());
    let name_truthy = args.name.as_deref().is_some_and(|s| !s.is_empty());
    let since_truthy = args.since.as_deref().is_some_and(|s| !s.is_empty());
    let download_set = args.download_media.is_some();
    let media_mode = args.attachments || download_set;

    if let Some(ref dest) = args.download_media {
        if py_strip(dest).is_empty() {
            return ParseOutcome::UsageError(format_usage_error(
                "--download-media requires a destination directory",
            ));
        }
        if args.extract.is_some() {
            return ParseOutcome::UsageError(format_usage_error(
                "--download-media cannot be combined with --extract",
            ));
        }
        if !(chat_truthy || args.today || since_truthy) {
            return ParseOutcome::UsageError(format_usage_error(
                "--download-media requires --chat or a date range (--today / --since)",
            ));
        }
    }
    if let Some(ref extract) = args.extract
        && !(args.attachments && chat_truthy && !py_strip(extract).is_empty())
    {
        return ParseOutcome::UsageError(format_usage_error(
            "--extract requires --attachments, --chat, and a destination directory",
        ));
    }
    if name_truthy && !media_mode {
        return ParseOutcome::UsageError(format_usage_error(
            "--name can only be used with --attachments",
        ));
    }
    if media_mode {
        if args.chats || search_truthy {
            let msg = if args.attachments {
                "--attachments can only be combined with --chat, --today/--since, and --last"
            } else {
                "--download-media can only be combined with --chat, --today/--since, --last, and --name"
            };
            return ParseOutcome::UsageError(format_usage_error(msg));
        }
    } else {
        let modes = usize::from(args.chats) + usize::from(chat_truthy) + usize::from(search_truthy);
        if modes != 1 {
            return ParseOutcome::UsageError(format_usage_error(
                "choose exactly one: --chats, --chat, --search, or --attachments",
            ));
        }
    }
    if args.groups && !args.chats {
        return ParseOutcome::UsageError(format_usage_error(
            "--groups can only be used with --chats",
        ));
    }

    ParseOutcome::Args(args)
}
