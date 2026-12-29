#![forbid(unsafe_code)]

#[cfg(windows)]
fn main() -> std::io::Result<()> {
    gantry_guest_agent::windows_service::run()
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("gantry-guest-service requires Windows");
    std::process::ExitCode::FAILURE
}
