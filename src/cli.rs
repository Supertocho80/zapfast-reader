use std::sync::OnceLock;

use regex::Regex;

use crate::pytext::py_strip;

pub const HELP_TEXT: &str = "\
usage: leer.py [-h] [--chats] [--grupos] [--limite LIMITE] [--chat NOMBRE]
               [--buscar TEXTO] [--hoy | --desde AAAA-MM-DD]
               [--ultimos ULTIMOS] [--adjuntos] [--extraer CARPETA]
               [--nombre TEXTO]

Lector de solo lectura de ZapFast.

options:
  -h, --help          show this help message and exit
  --chats             lista de chats por actividad reciente
  --grupos            con --chats: solo grupos
  --limite LIMITE     con --chats: cuántos mostrar (40)
  --chat NOMBRE       mensajes de un chat (coincidencia parcial)
  --buscar TEXTO      busca texto en los mensajes
  --hoy               solo mensajes de hoy (Europe/Madrid)
  --desde AAAA-MM-DD  desde esa fecha (Europe/Madrid)
  --ultimos ULTIMOS   los N mensajes más recientes
  --adjuntos          lista adjuntos (documentos, imágenes...) con sus
                      metadatos; admite --chat, --desde/--hoy, --ultimos
  --extraer CARPETA   con --adjuntos y --chat: copia a CARPETA los adjuntos
                      listados que ya estén descargados
  --nombre TEXTO      con --adjuntos: solo archivos cuyo nombre contenga TEXTO
";

pub const USAGE_TEXT: &str = "\
usage: leer.py [-h] [--chats] [--grupos] [--limite LIMITE] [--chat NOMBRE]
               [--buscar TEXTO] [--hoy | --desde AAAA-MM-DD]
               [--ultimos ULTIMOS] [--adjuntos] [--extraer CARPETA]
               [--nombre TEXTO]
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    pub chats: bool,
    pub grupos: bool,
    pub limite: i64,
    pub chat: Option<String>,
    pub buscar: Option<String>,
    pub hoy: bool,
    pub desde: Option<String>,
    pub ultimos: Option<i64>,
    pub adjuntos: bool,
    pub extraer: Option<String>,
    pub nombre: Option<String>,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            chats: false,
            grupos: false,
            limite: 40,
            chat: None,
            buscar: None,
            hoy: false,
            desde: None,
            ultimos: None,
            adjuntos: false,
            extraer: None,
            nombre: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseOutcome {
    Args(Args),
    Help,
    UsageError(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OptId {
    Help,
    Chats,
    Grupos,
    Limite,
    Chat,
    Buscar,
    Hoy,
    Desde,
    Ultimos,
    Adjuntos,
    Extraer,
    Nombre,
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
        id: OptId::Chats,
        long: "--chats",
        display: "--chats",
        takes_value: false,
    },
    OptSpec {
        id: OptId::Grupos,
        long: "--grupos",
        display: "--grupos",
        takes_value: false,
    },
    OptSpec {
        id: OptId::Limite,
        long: "--limite",
        display: "--limite",
        takes_value: true,
    },
    OptSpec {
        id: OptId::Chat,
        long: "--chat",
        display: "--chat",
        takes_value: true,
    },
    OptSpec {
        id: OptId::Buscar,
        long: "--buscar",
        display: "--buscar",
        takes_value: true,
    },
    OptSpec {
        id: OptId::Hoy,
        long: "--hoy",
        display: "--hoy",
        takes_value: false,
    },
    OptSpec {
        id: OptId::Desde,
        long: "--desde",
        display: "--desde",
        takes_value: true,
    },
    OptSpec {
        id: OptId::Ultimos,
        long: "--ultimos",
        display: "--ultimos",
        takes_value: true,
    },
    OptSpec {
        id: OptId::Adjuntos,
        long: "--adjuntos",
        display: "--adjuntos",
        takes_value: false,
    },
    OptSpec {
        id: OptId::Extraer,
        long: "--extraer",
        display: "--extraer",
        takes_value: true,
    },
    OptSpec {
        id: OptId::Nombre,
        long: "--nombre",
        display: "--nombre",
        takes_value: true,
    },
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
    // Exact match wins immediately.
    if let Some(spec) = OPTS.iter().find(|o| o.long == prefix) {
        return Ok(Some(spec.id));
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
        // Unknown long option: if it contains a space (without being a known prefix), argparse treats as 'A'.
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

/// Parse Python `int(s)` (base 10): surrounding Python whitespace, optional +/-,
/// underscores between digits, Unicode decimal digits. Saturates to
/// `(i64::MIN + 1)..=i64::MAX` so negation never overflows and slicing/LIMIT match Python.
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
    format!("{USAGE_TEXT}leer.py: error: {msg}\n")
}

/// Parse CLI arguments (excluding argv[0]), replicating Python 3.14 `argparse`
/// and `leer.py`'s post-parse validations.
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
    let mut seen_hoy = false;
    let mut seen_desde = false;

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
                    // For short -h (including -hh / -hfoo), HelpAction runs immediately.
                    return ParseOutcome::Help;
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
                        OptId::Grupos => args.grupos = true,
                        OptId::Hoy => {
                            if seen_desde {
                                return ParseOutcome::UsageError(format_usage_error(
                                    "argument --hoy: not allowed with argument --desde",
                                ));
                            }
                            seen_hoy = true;
                            args.hoy = true;
                        }
                        OptId::Adjuntos => args.adjuntos = true,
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
                        OptId::Limite => match parse_py_int(&val) {
                            Some(n) => args.limite = n,
                            None => {
                                return ParseOutcome::UsageError(format_usage_error(&format!(
                                    "argument --limite: invalid int value: '{val}'"
                                )));
                            }
                        },
                        OptId::Ultimos => match parse_py_int(&val) {
                            Some(n) => args.ultimos = Some(n),
                            None => {
                                return ParseOutcome::UsageError(format_usage_error(&format!(
                                    "argument --ultimos: invalid int value: '{val}'"
                                )));
                            }
                        },
                        OptId::Chat => args.chat = Some(val),
                        OptId::Buscar => args.buscar = Some(val),
                        OptId::Desde => {
                            if seen_hoy {
                                return ParseOutcome::UsageError(format_usage_error(
                                    "argument --desde: not allowed with argument --hoy",
                                ));
                            }
                            seen_desde = true;
                            args.desde = Some(val);
                        }
                        OptId::Extraer => args.extraer = Some(val),
                        OptId::Nombre => args.nombre = Some(val),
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

    // Phase 4: Post-parse validations in exact Python order and truthiness.
    let chat_truthy = args.chat.as_deref().is_some_and(|s| !s.is_empty());
    let buscar_truthy = args.buscar.as_deref().is_some_and(|s| !s.is_empty());
    let nombre_truthy = args.nombre.as_deref().is_some_and(|s| !s.is_empty());

    if let Some(ref extraer) = args.extraer
        && !(args.adjuntos && chat_truthy && !py_strip(extraer).is_empty())
    {
        return ParseOutcome::UsageError(format_usage_error(
            "--extraer necesita --adjuntos, --chat y una carpeta de destino",
        ));
    }
    if nombre_truthy && !args.adjuntos {
        return ParseOutcome::UsageError(format_usage_error("--nombre solo se usa con --adjuntos"));
    }
    if args.adjuntos {
        if args.chats || buscar_truthy {
            return ParseOutcome::UsageError(format_usage_error(
                "--adjuntos solo se combina con --chat, --hoy/--desde y --ultimos",
            ));
        }
    } else {
        let modos = usize::from(args.chats) + usize::from(chat_truthy) + usize::from(buscar_truthy);
        if modos != 1 {
            return ParseOutcome::UsageError(format_usage_error(
                "elige exactamente uno: --chats, --chat, --buscar o --adjuntos",
            ));
        }
    }
    if args.grupos && !args.chats {
        return ParseOutcome::UsageError(format_usage_error("--grupos solo se usa con --chats"));
    }

    ParseOutcome::Args(args)
}
