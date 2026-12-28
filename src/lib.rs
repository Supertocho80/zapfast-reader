#[cfg(not(any(target_os = "linux", target_os = "windows")))]
compile_error!("zapfast-reader only supports Linux and Windows");

#[cfg(not(any(feature = "system-sqlcipher", feature = "bundled")))]
compile_error!("enable either the `system-sqlcipher` (default) or the `bundled` feature");

pub mod cli;
pub mod commands;
pub mod config;
pub mod db;
pub mod json;
pub mod keyring;
pub mod mcp;
pub mod media;
pub mod platform;
pub mod pytext;
pub mod raw_media;

#[cfg(test)]
mod mcp_tests;
#[cfg(test)]
mod tests;

use std::io::{self, Write};
use std::process::ExitCode;

use crate::cli::{HELP_TEXT, ParseOutcome, VERSION_TEXT, parse_args};
use crate::commands::{AppError, range_from_args, run_command};
use crate::config::{EnvConfig, detect_system_timezone, resolve_config};
#[cfg(not(feature = "test-hooks"))]
use crate::keyring::get_key_hex;
#[cfg(feature = "test-hooks")]
use crate::keyring::get_key_hex_with_test_override;

/// Execute the CLI with the given raw arguments (excluding argv[0]) and environment.
pub fn run_with_env(raw_args: &[String], env: &EnvConfig, system_tz: Option<&str>) -> ExitCode {
    let args = match parse_args(raw_args) {
        ParseOutcome::Args(a) => a,
        ParseOutcome::Help => {
            let mut stdout = io::stdout().lock();
            if stdout.write_all(HELP_TEXT.as_bytes()).is_err() || stdout.flush().is_err() {
                return ExitCode::from(1);
            }
            return ExitCode::SUCCESS;
        }
        ParseOutcome::Version => {
            let mut stdout = io::stdout().lock();
            if stdout.write_all(VERSION_TEXT.as_bytes()).is_err() || stdout.flush().is_err() {
                return ExitCode::from(1);
            }
            return ExitCode::SUCCESS;
        }
        ParseOutcome::UsageError(msg) => {
            let _ = io::stderr().lock().write_all(msg.as_bytes());
            return ExitCode::from(2);
        }
    };

    let cfg = match resolve_config(&args, env, system_tz) {
        Ok(c) => c,
        Err(msg) => {
            let _ = writeln!(io::stderr().lock(), "error: {msg}");
            return ExitCode::from(1);
        }
    };

    // Validate date range BEFORE checking the archive or touching the keyring.
    let (since, until) = match range_from_args(&args, cfg.timezone) {
        Ok(r) => r,
        Err(msg) => {
            let _ = writeln!(io::stderr().lock(), "error: {msg}");
            return ExitCode::from(1);
        }
    };

    // Verify archive.db exists BEFORE touching the OS keyring.
    let archive_path = cfg.archive_db_path();
    if !archive_path.exists() {
        let _ = writeln!(
            io::stderr().lock(),
            "error: archive.db not found in {}; use --state-dir or --account to select a different ZapFast state directory or account",
            cfg.account_state_dir.display()
        );
        return ExitCode::from(1);
    }

    #[cfg(feature = "test-hooks")]
    let key_res =
        get_key_hex_with_test_override(&cfg.account_state_dir, env.zfr_test_key_hex.as_deref());
    #[cfg(not(feature = "test-hooks"))]
    let key_res = get_key_hex(&cfg.account_state_dir);

    let key_hex = match key_res {
        Ok(k) => k,
        Err(e) => {
            let _ = writeln!(io::stderr().lock(), "error: {e}");
            return ExitCode::from(1);
        }
    };

    let mut stdout = io::BufWriter::new(io::stdout().lock());

    match run_command(
        &args,
        since,
        until,
        cfg.timezone,
        &cfg.account_state_dir,
        &cfg.cache_dir,
        &key_hex,
        &mut stdout,
    ) {
        Ok(_) => {
            if stdout.flush().is_err() {
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        Err(AppError::Fail(msg)) => {
            let _ = stdout.flush();
            let _ = writeln!(io::stderr().lock(), "error: {msg}");
            ExitCode::from(1)
        }
        Err(AppError::AmbiguousChat(msg)) => {
            let _ = stdout.flush();
            let _ = io::stderr().lock().write_all(msg.as_bytes());
            ExitCode::from(2)
        }
        Err(AppError::BrokenPipe) => ExitCode::from(1),
    }
}

/// Collect process arguments (excluding argv[0]), failing cleanly on non-Unicode input.
pub(crate) fn collect_args() -> Result<Vec<String>, ExitCode> {
    let mut args = Vec::new();
    for raw in std::env::args_os().skip(1) {
        match raw.into_string() {
            Ok(s) => args.push(s),
            Err(_) => {
                let _ = writeln!(io::stderr(), "error: arguments must be valid Unicode");
                return Err(ExitCode::from(2));
            }
        }
    }
    Ok(args)
}

/// Entry point for the `zapfast-reader` binary.
pub fn run() -> ExitCode {
    platform::harden_process();
    // The default panic message can quote data; keep stderr free of archive contents.
    std::panic::set_hook(Box::new(|_| {
        let _ = writeln!(io::stderr(), "zapfast-reader: internal error");
    }));
    let raw_args = match collect_args() {
        Ok(a) => a,
        Err(code) => return code,
    };
    let env = EnvConfig::from_process_env();
    let system_tz = detect_system_timezone();
    run_with_env(&raw_args, &env, system_tz.as_deref())
}
