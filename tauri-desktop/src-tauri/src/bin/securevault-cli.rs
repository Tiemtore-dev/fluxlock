//! Sole desktop console entry. Mobile packages must not contain a CLI.
#[cfg(any(target_os = "android", target_os = "ios"))]
compile_error!(
    "securevault-cli est réservé au bureau et ne peut pas être construit pour Android/iOS"
);

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn main() {
    std::process::exit(fluxlock_lib::cli::main(std::env::args_os()) as i32);
}
