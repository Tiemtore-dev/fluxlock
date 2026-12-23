pub mod auth;
pub mod session;
pub mod passwords;
pub mod totp_cmds;
pub mod cards;
pub mod profiles;
pub mod identities;
pub mod passkeys;
pub mod files;
pub mod notes;
pub mod keys;
pub mod sharing;
pub mod security;
pub mod biometric_cmds;
pub mod backup;
pub mod csv_io;
mod import_json;
mod import_archive;
mod import_formats;
pub mod system;

// Re-export all command functions for generate_handler![]
pub use auth::*;
pub use session::*;
pub use passwords::*;
pub use totp_cmds::*;
pub use cards::*;
pub use profiles::*;
pub use identities::*;
pub use passkeys::*;
pub use files::*;
pub use notes::*;
pub use keys::*;
pub use sharing::*;
pub use security::*;
pub use biometric_cmds::*;
pub use backup::*;
pub use csv_io::*;
pub use system::*;

#[cfg(test)]
mod personnel_tests;
