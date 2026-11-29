//! Owner-selected SSH keys and bounded signing permissions (Personnel).
pub(crate) mod commands;
pub(crate) mod git;
mod manager;
mod wire;
pub(crate) use manager::{Configuration, Manager, Status};

mod transport;
pub(crate) use transport::supervise;
#[cfg(test)]
mod tests;
