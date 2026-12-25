#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::ffi::OsString;
use std::path::Path;

fn maybe_dispatch_cli() {
    let args: Vec<OsString> = std::env::args_os().collect();
    if args.get(1).is_some_and(|a| a == "--och-cli") {
        let mut forwarded = Vec::with_capacity(args.len().saturating_sub(1));
        forwarded.push(OsString::from("och"));
        forwarded.extend(args.into_iter().skip(2));
        std::process::exit(och_cli::run_cli_from_args(forwarded));
    }

    let invoked_as_och = args
        .first()
        .and_then(|p| Path::new(p).file_stem())
        .and_then(|s| s.to_str())
        .is_some_and(|stem| stem.eq_ignore_ascii_case("och"));
    if invoked_as_och {
        std::process::exit(och_cli::run_cli_from_args(args));
    }
}

fn main() {
    maybe_dispatch_cli();
    opencharles_desktop_lib::run();
}
