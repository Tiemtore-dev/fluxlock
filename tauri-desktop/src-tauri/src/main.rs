// Prevents an extra console window for the GUI on Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
fn main() {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if let Some(code) = fluxlock_lib::autofill::host_relay::maybe_run_native_host_from_env() {
        std::process::exit(code);
    }
    if std::env::args_os().skip(1).any(|arg| arg == "--cli") {
        eprintln!("Utilisez le binaire console fluxlock.");
        std::process::exit(2);
    }
    fluxlock_lib::run();
}
