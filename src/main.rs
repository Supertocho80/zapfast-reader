mod cli;
mod commands;
mod db;
mod json;
mod keyring;
mod pytext;

#[cfg(test)]
mod tests;

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use crate::cli::{HELP_TEXT, ParseOutcome, parse_args};
use crate::commands::{AppError, range_from_args, run_command};
use crate::keyring::get_key_hex;
use crate::pytext::expanduser;

fn default_state_dir() -> PathBuf {
    #[cfg(feature = "test-hooks")]
    if let Ok(dir) = std::env::var("ZFR_TEST_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    PathBuf::from(expanduser("~/.local/state/zapfast/accounts/1"))
}

fn default_media_dir() -> PathBuf {
    PathBuf::from(expanduser("~/.cache/zapfast"))
}

fn run() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&raw_args) {
        ParseOutcome::Args(a) => a,
        ParseOutcome::Help => {
            let mut stdout = io::stdout().lock();
            if stdout.write_all(HELP_TEXT.as_bytes()).is_err() || stdout.flush().is_err() {
                return ExitCode::from(1);
            }
            return ExitCode::SUCCESS;
        }
        ParseOutcome::UsageError(msg) => {
            let _ = io::stderr().lock().write_all(msg.as_bytes());
            return ExitCode::from(2);
        }
    };

    // Validate date range BEFORE touching the keyring (matches Python order).
    let (since, until) = match range_from_args(&args) {
        Ok(r) => r,
        Err(msg) => {
            let _ = writeln!(io::stderr().lock(), "error: {msg}");
            return ExitCode::from(1);
        }
    };

    let key_hex = match get_key_hex() {
        Ok(k) => k,
        Err(e) => {
            let _ = writeln!(io::stderr().lock(), "error: {}", e.0);
            return ExitCode::from(1);
        }
    };

    let state_dir = default_state_dir();
    let media_dir = default_media_dir();
    let mut stdout = io::BufWriter::new(io::stdout().lock());

    match run_command(
        &args,
        since,
        until,
        &state_dir,
        &media_dir,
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

fn main() -> ExitCode {
    run()
}
