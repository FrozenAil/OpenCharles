fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(och_capture::watchdog::run_watchdog_cli(&args));
}
