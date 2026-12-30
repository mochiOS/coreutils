//! Flush specific files using the ordinary filesystem access checks.
use std::{env, fs::File, path::PathBuf, process::ExitCode};

fn main() -> ExitCode {
    let mut paths = env::args_os().skip(1).peekable();
    if paths.peek().is_none() {
        eprintln!("usage: sync FILE...");
        return ExitCode::FAILURE;
    }
    let mut result = ExitCode::SUCCESS;
    for path in paths.map(PathBuf::from) {
        if let Err(error) = File::open(&path).and_then(|file| file.sync_all()) {
            eprintln!("sync: {}: {error}", path.display());
            result = ExitCode::FAILURE;
        }
    }
    result
}
