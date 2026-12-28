use std::fs;
use std::path::{Path, PathBuf};

use chrono_tz::Tz;

use crate::cli::Args;
use crate::db::DB_NAME;
use crate::platform;

pub const DEFAULT_ACCOUNT: &str = "1";

/// Environment inputs required to resolve runtime configuration.
/// Passed explicitly so library callers and tests never mutate process env.
#[derive(Debug, Clone, Default)]
pub struct EnvConfig {
    pub zapfast_account: Option<String>,
    pub zapfast_state_dir: Option<String>,
    pub zapfast_cache_dir: Option<String>,
    pub zapfast_timezone: Option<String>,
    pub zapfast_download_dir: Option<String>,
    pub xdg_state_home: Option<String>,
    pub xdg_cache_home: Option<String>,
    pub home: Option<String>,
    pub local_app_data: Option<String>,
    #[cfg(feature = "test-hooks")]
    pub zfr_test_dir: Option<String>,
    #[cfg(feature = "test-hooks")]
    pub zfr_test_key_hex: Option<String>,
}

impl EnvConfig {
    pub fn from_process_env() -> Self {
        Self {
            zapfast_account: std::env::var("ZAPFAST_ACCOUNT").ok(),
            zapfast_state_dir: std::env::var("ZAPFAST_STATE_DIR").ok(),
            zapfast_cache_dir: std::env::var("ZAPFAST_CACHE_DIR").ok(),
            zapfast_timezone: std::env::var("ZAPFAST_TIMEZONE").ok(),
            zapfast_download_dir: std::env::var("ZAPFAST_DOWNLOAD_DIR").ok(),
            xdg_state_home: std::env::var("XDG_STATE_HOME").ok(),
            xdg_cache_home: std::env::var("XDG_CACHE_HOME").ok(),
            home: platform::home_dir(),
            local_app_data: platform::local_app_data(),
            #[cfg(feature = "test-hooks")]
            zfr_test_dir: std::env::var("ZFR_TEST_DIR").ok(),
            #[cfg(feature = "test-hooks")]
            zfr_test_key_hex: std::env::var("ZFR_TEST_KEY_HEX").ok(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedConfig {
    pub account: String,
    pub state_root: PathBuf,
    pub account_state_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub timezone: Tz,
}

impl ResolvedConfig {
    pub fn archive_db_path(&self) -> PathBuf {
        self.account_state_dir.join(DB_NAME)
    }
}

fn non_empty(val: Option<&str>) -> Option<&str> {
    val.filter(|s| !s.is_empty())
}

/// Validate an account ID: must be non-empty ASCII `[A-Za-z0-9_-]+`.
pub fn validate_account_id(id: &str) -> Result<(), String> {
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(
            "invalid account ID: only ASCII letters, digits, '_' and '-' are allowed".to_string(),
        );
    }
    Ok(())
}

fn expand_tilde(raw: &str, home: Option<&str>) -> PathBuf {
    if let Some(home_str) = home {
        let trimmed = if cfg!(windows) {
            home_str.trim_end_matches(['/', '\\'])
        } else {
            home_str.trim_end_matches('/')
        };
        if raw == "~" {
            return if trimmed.is_empty() {
                PathBuf::from("/")
            } else {
                PathBuf::from(trimmed)
            };
        }
        let rest = raw.strip_prefix("~/").or_else(|| {
            if cfg!(windows) {
                raw.strip_prefix("~\\")
            } else {
                None
            }
        });
        if let Some(rest) = rest {
            return if trimmed.is_empty() {
                PathBuf::from("/").join(rest)
            } else {
                PathBuf::from(trimmed).join(rest)
            };
        }
    }
    PathBuf::from(raw)
}

/// Resolve timezone with precedence: CLI option > `ZAPFAST_TIMEZONE` env > system timezone > UTC.
/// An invalid explicit CLI option or non-empty environment variable returns an error.
pub fn resolve_timezone(
    cli_opt: Option<&str>,
    env_val: Option<&str>,
    system_tz: Option<&str>,
) -> Result<Tz, String> {
    if let Some(opt) = cli_opt {
        return opt.parse::<Tz>().map_err(|_| {
            "invalid --timezone value; expected an IANA timezone name (e.g. UTC, Europe/London)"
                .to_string()
        });
    }
    if let Some(ev) = non_empty(env_val) {
        return ev.parse::<Tz>().map_err(|_| {
            "invalid ZAPFAST_TIMEZONE value; expected an IANA timezone name (e.g. UTC, Europe/London)"
                .to_string()
        });
    }
    if let Some(sys) = system_tz
        && let Ok(tz) = sys.parse::<Tz>()
    {
        return Ok(tz);
    }
    Ok(chrono_tz::UTC)
}

/// Detect the system IANA timezone, returning `None` if unavailable.
pub fn detect_system_timezone() -> Option<String> {
    iana_time_zone::get_timezone().ok()
}

/// Common configuration options accepted by both `zapfast-reader` and `zapfast-mcp`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigOpts {
    pub account: Option<String>,
    pub state_dir: Option<String>,
    pub cache_dir: Option<String>,
    pub timezone: Option<String>,
}

/// Return sorted valid account IDs under `<state_root>/accounts/` that contain `archive.db`.
pub fn find_accounts_with_archive(state_root: &Path) -> Vec<String> {
    let accounts_dir = state_root.join("accounts");
    let Ok(entries) = fs::read_dir(&accounts_dir) else {
        return Vec::new();
    };
    let mut ids = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(id) = name.to_str() else {
            continue;
        };
        if validate_account_id(id).is_ok() && entry.path().join(DB_NAME).exists() {
            ids.push(id.to_string());
        }
    }
    ids.sort();
    ids
}

/// Format a clear error message when `archive.db` is missing for `cfg`.
///
/// When `include_paths` is `false` (used by MCP), local filesystem paths are omitted.
pub fn missing_archive_message(cfg: &ResolvedConfig, include_paths: bool) -> String {
    if !cfg.state_root.exists() {
        if include_paths {
            return format!(
                "archive.db not found: ZapFast data not found in {}; install ZapFast, open it, link WhatsApp, and run as the same user (or pass --state-dir)",
                cfg.state_root.display()
            );
        }
        return "archive.db not found: ZapFast data not found; install ZapFast, open it, link WhatsApp, and run as the same user (or configure --state-dir)".to_string();
    }

    let accounts = find_accounts_with_archive(&cfg.state_root);
    if !accounts.is_empty() {
        return format!(
            "archive.db not found for account '{}'; other accounts have archive.db ({}): use --account to select one",
            cfg.account,
            accounts.join(", ")
        );
    }

    if include_paths {
        format!(
            "archive.db not found in {}; ZapFast data found, but no archive exists yet: open ZapFast and link an account (or use --state-dir / --account)",
            cfg.account_state_dir.display()
        )
    } else {
        "archive.db not found; ZapFast data found, but no archive exists yet: open ZapFast and link an account (or check --state-dir and --account)".to_string()
    }
}

/// Resolve account, paths, and timezone from configuration options, environment, and system timezone.
/// Precedence for all settings: CLI option > environment (empty counts as unset) > default.
pub fn resolve_config_opts(
    opts: &ConfigOpts,
    env: &EnvConfig,
    system_tz: Option<&str>,
) -> Result<ResolvedConfig, String> {
    let explicit_account = if let Some(opt) = opts.account.as_deref() {
        validate_account_id(opt)?;
        Some(opt.to_string())
    } else if let Some(ev) = non_empty(env.zapfast_account.as_deref()) {
        validate_account_id(ev)?;
        Some(ev.to_string())
    } else {
        None
    };

    let home = non_empty(env.home.as_deref());

    let state_root = if let Some(opt) = opts.state_dir.as_deref() {
        if opt.trim().is_empty() {
            return Err("--state-dir cannot be empty".to_string());
        }
        expand_tilde(opt, home)
    } else if let Some(ev) = non_empty(env.zapfast_state_dir.as_deref()) {
        expand_tilde(ev, home)
    } else if cfg!(windows) {
        let lad = non_empty(env.local_app_data.as_deref()).ok_or_else(|| {
            "could not determine the local AppData directory; pass --state-dir or set ZAPFAST_STATE_DIR"
                .to_string()
        })?;
        PathBuf::from(lad)
            .join("paolino")
            .join("zapfast")
            .join("data")
    } else if let Some(xdg) = non_empty(env.xdg_state_home.as_deref())
        && Path::new(xdg).is_absolute()
    {
        PathBuf::from(xdg).join("zapfast")
    } else {
        let h = home.ok_or_else(|| {
            "could not determine home directory; pass --state-dir or set ZAPFAST_STATE_DIR"
                .to_string()
        })?;
        PathBuf::from(h).join(".local/state/zapfast")
    };

    let account = if let Some(acc) = explicit_account {
        acc
    } else if state_root
        .join("accounts")
        .join(DEFAULT_ACCOUNT)
        .join(DB_NAME)
        .exists()
    {
        DEFAULT_ACCOUNT.to_string()
    } else {
        let found = find_accounts_with_archive(&state_root);
        if found.len() == 1 {
            found.into_iter().next().unwrap()
        } else {
            DEFAULT_ACCOUNT.to_string()
        }
    };

    #[allow(unused_mut)]
    let mut account_state_dir = state_root.join("accounts").join(&account);
    #[cfg(feature = "test-hooks")]
    if opts.state_dir.is_none()
        && let Some(test_dir) = non_empty(env.zfr_test_dir.as_deref())
    {
        account_state_dir = PathBuf::from(test_dir);
    }

    let cache_dir = if let Some(opt) = opts.cache_dir.as_deref() {
        if opt.trim().is_empty() {
            return Err("--cache-dir cannot be empty".to_string());
        }
        expand_tilde(opt, home)
    } else if let Some(ev) = non_empty(env.zapfast_cache_dir.as_deref()) {
        expand_tilde(ev, home)
    } else if cfg!(windows) {
        let lad = non_empty(env.local_app_data.as_deref()).ok_or_else(|| {
            "could not determine the local AppData directory; pass --cache-dir or set ZAPFAST_CACHE_DIR"
                .to_string()
        })?;
        PathBuf::from(lad)
            .join("paolino")
            .join("zapfast")
            .join("cache")
    } else if let Some(xdg) = non_empty(env.xdg_cache_home.as_deref())
        && Path::new(xdg).is_absolute()
    {
        PathBuf::from(xdg).join("zapfast")
    } else {
        let h = home.ok_or_else(|| {
            "could not determine home directory; pass --cache-dir or set ZAPFAST_CACHE_DIR"
                .to_string()
        })?;
        PathBuf::from(h).join(".cache/zapfast")
    };

    let timezone = resolve_timezone(
        opts.timezone.as_deref(),
        env.zapfast_timezone.as_deref(),
        system_tz,
    )?;

    Ok(ResolvedConfig {
        account,
        state_root,
        account_state_dir,
        cache_dir,
        timezone,
    })
}

/// Resolve account, paths, and timezone from CLI args, environment, and system timezone.
/// Precedence for all settings: CLI option > environment (empty counts as unset) > default.
pub fn resolve_config(
    args: &Args,
    env: &EnvConfig,
    system_tz: Option<&str>,
) -> Result<ResolvedConfig, String> {
    let opts = ConfigOpts {
        account: args.account.clone(),
        state_dir: args.state_dir.clone(),
        cache_dir: args.cache_dir.clone(),
        timezone: args.timezone.clone(),
    };
    resolve_config_opts(&opts, env, system_tz)
}
