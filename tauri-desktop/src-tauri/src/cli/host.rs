//! Ephemeral process identity. This seed authenticates transport, never a vault.
use crate::secure_key::SecureKey;
use rand::RngCore;
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const FILE: &str = "cli-transport.key";

pub(super) struct Identity {
    pub key: SecureKey,
    path: PathBuf,
}

impl Identity {
    // Only the owner of the catalog/listener may publish a new process identity.
    pub fn publish(root: &Path) -> Result<Self, String> {
        let mut seed = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *seed);
        let mut staged = tempfile::NamedTempFile::new_in(root).map_err(|_| invalid())?;
        staged
            .write_all(&*seed)
            .and_then(|_| staged.as_file().sync_all())
            .map_err(|_| invalid())?;
        let path = root.join(FILE);
        staged.persist(&path).map_err(|_| invalid())?;
        Ok(Self {
            key: SecureKey::from_slice(&*seed),
            path,
        })
    }
}

fn invalid() -> String {
    "Identité du service CLI absente ou non sûre ; relancez FluXlock ou fluxlock serve --unlock".into()
}

pub(super) fn read(root: &Path) -> Result<SecureKey, String> {
    let path = root.join(FILE);
    let metadata = std::fs::symlink_metadata(&path).map_err(|_| invalid())?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(invalid());
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT: inspect the handle, never follow a replacement link.
        options.custom_flags(0x0020_0000);
    }
    let mut file = options.open(&path).map_err(|_| invalid())?;
    let meta = file.metadata().map_err(|_| invalid())?;
    if !meta.is_file() || meta.len() != 32 {
        return Err(invalid());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.uid() != unsafe { libc::geteuid() } || meta.permissions().mode() & 0o077 != 0 {
            return Err(invalid());
        }
    }
    let mut bytes = Zeroizing::new([0u8; 32]);
    file.read_exact(&mut *bytes).map_err(|_| invalid())?;
    Ok(SecureKey::from_slice(&*bytes))
}

impl Drop for Identity {
    fn drop(&mut self) {
        use subtle::ConstantTimeEq;
        // A previous service must never remove a replacement service's identity.
        if let Some(root) = self.path.parent() {
            if let Ok(current) = read(root) {
                let same = self
                    .key
                    .use_key(|a| current.use_key(|b| Ok::<_, String>(bool::from(a.ct_eq(b)))));
                if same == Ok(true) {
                    let _ = std::fs::remove_file(&self.path);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_identity_is_rotated_and_an_old_guard_cannot_remove_its_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let first = Identity::publish(dir.path()).unwrap();
        let second = Identity::publish(dir.path()).unwrap();
        assert!(first
            .key
            .use_key(|a| second.key.use_key(|b| Ok::<_, String>(a != b)))
            .unwrap());
        drop(first);
        assert!(read(dir.path()).is_ok());
        drop(second);
        assert!(!dir.path().join(FILE).exists());
    }

    #[cfg(unix)]
    #[test]
    fn unsafe_or_truncated_process_credentials_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let identity = Identity::publish(dir.path()).unwrap();
        assert_eq!(
            std::fs::metadata(&identity.path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        std::fs::set_permissions(&identity.path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read(dir.path()).is_err());
        std::fs::set_permissions(&identity.path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&identity.path, b"truncated").unwrap();
        assert!(read(dir.path()).is_err());
        std::fs::remove_file(&identity.path).unwrap();
        let target = dir.path().join("elsewhere");
        std::fs::write(&target, [3u8; 32]).unwrap();
        std::os::unix::fs::symlink(&target, &identity.path).unwrap();
        assert!(read(dir.path()).is_err());
        drop(identity);
        assert_eq!(std::fs::read(target).unwrap(), vec![3; 32]);
    }
}
