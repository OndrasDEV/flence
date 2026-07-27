use std::process::ExitCode;

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("probe") => {
            let version = flence_protocol::CURRENT_PROTOCOL_VERSION;
            println!("flenced protocol={}.{}", version.major, version.minor);
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("flenced IPC transport is not enabled in this vertical slice; use `probe`");
            ExitCode::FAILURE
        }
    }
}
