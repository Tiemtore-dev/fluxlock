// Prevents an extra console window for the GUI on Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
fn main() {
    if std::env::args_os().skip(1).any(|arg| arg == "--cli") {
        eprintln!("Utilisez le binaire console securevault-cli.");
        std::process::exit(2);
    }
    fluxlock_lib::run();
}
