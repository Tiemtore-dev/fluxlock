//! Keep the OS lock on the catalog's File; never remove the lock file to recover.
use std::fs::{File, TryLockError};

pub(super) fn acquire(file: &File) -> Result<(), String> {
    // Rust 1.91's File::try_lock returns Unsupported on Android, even though
    // Bionic provides flock. Use that API directly without weakening exclusion.
    #[cfg(target_os = "android")]
    let result = try_lock_native(file);
    #[cfg(not(target_os = "android"))]
    let result = file.try_lock();
    result.map_err(lock_error)
}

fn lock_error(error: TryLockError) -> String {
    match error {
        TryLockError::WouldBlock => {
            "FluXlock utilise déjà ces coffres dans une autre instance".into()
        }
        TryLockError::Error(error) => format!("Impossible de verrouiller les coffres : {error}"),
    }
}

// Also compile this branch in Unix tests so the Android algorithm is exercised
// by the host suite, rather than only testing the desktop implementation.
#[cfg(any(target_os = "android", all(test, unix)))]
fn try_lock_native(file: &File) -> Result<(), TryLockError> {
    use std::{io, os::fd::AsRawFd};
    loop {
        // SAFETY: file owns a live descriptor borrowed for this call. flock
        // takes no pointers, does not close it, and uses documented flags.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        match error.kind() {
            io::ErrorKind::Interrupted => continue,
            io::ErrorKind::WouldBlock => return Err(TryLockError::WouldBlock),
            _ => return Err(TryLockError::Error(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_errors_are_not_reported_as_another_instance() {
        for kind in [
            std::io::ErrorKind::Unsupported,
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::Other,
        ] {
            let message = lock_error(TryLockError::Error(std::io::Error::from(kind)));
            assert!(message.starts_with("Impossible de verrouiller les coffres : "));
            assert!(!message.contains("autre instance"));
        }
        assert!(lock_error(TryLockError::WouldBlock).contains("autre instance"));
    }

    #[cfg(unix)]
    #[test]
    fn native_lock_excludes_other_handles_and_reopens_the_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vaults.lock");
        std::fs::write(&path, b"existing lock file").unwrap();
        let owner = File::options().read(true).write(true).open(&path).unwrap();
        let contender = File::options().read(true).write(true).open(&path).unwrap();
        try_lock_native(&owner).unwrap();
        assert!(matches!(
            try_lock_native(&contender),
            Err(TryLockError::WouldBlock)
        ));
        // Closing an unrelated descriptor must not release the owner's lock.
        drop(contender);
        let contender = File::options().read(true).write(true).open(&path).unwrap();
        assert!(matches!(
            try_lock_native(&contender),
            Err(TryLockError::WouldBlock)
        ));
        drop(owner);
        try_lock_native(&contender).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"existing lock file");
    }

    #[cfg(all(unix, not(target_os = "android")))]
    #[test]
    fn native_lock_interoperates_with_standard_file_lock() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let other = file.reopen().unwrap();
        file.as_file().try_lock().unwrap();
        assert!(matches!(
            try_lock_native(&other),
            Err(TryLockError::WouldBlock)
        ));
        file.as_file().unlock().unwrap();
        try_lock_native(&other).unwrap();
        assert!(matches!(
            file.as_file().try_lock(),
            Err(TryLockError::WouldBlock)
        ));
    }
}
