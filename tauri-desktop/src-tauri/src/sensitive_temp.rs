//! Process-owned private backup scratch. Overwrite is logical: COW/snapshots
//! and process abort remain outside the guarantees of Rust destructors.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

pub(crate) fn overwrite(file: &mut File) -> io::Result<()> {
    let mut left = file.metadata()?.len();
    file.seek(SeekFrom::Start(0))?;
    let zeros = Zeroizing::new([0u8; 65536]);
    while left > 0 {
        let n = left.min(zeros.len() as u64) as usize;
        file.write_all(&zeros[..n])?;
        left -= n as u64;
    }
    file.sync_all()
}

/// Only for files created by this process in a private workspace.
pub(crate) fn erase(path: &Path) -> io::Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if metadata.file_type().is_symlink() {
        return fs::remove_file(path);
    }
    if !metadata.is_file() {
        return Err(io::Error::other("Temporary file is not regular"));
    }
    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("Temporary file is not regular"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if file.metadata()?.nlink() != 1 {
            fs::remove_file(path)?;
            return Err(io::Error::other("Linked temporary file refused"));
        }
    }
    overwrite(&mut file)?;
    drop(file);
    fs::remove_file(path)
}

fn clean(dir: &Path) -> io::Result<()> {
    let mut first = None;
    for entry in fs::read_dir(dir)? {
        let result = entry.and_then(|entry| {
            if entry.file_type()?.is_dir() {
                clean(&entry.path())?;
                fs::remove_dir(entry.path())
            } else {
                erase(&entry.path())
            }
        });
        if let Err(error) = result {
            first.get_or_insert(error);
        }
    }
    first.map_or(Ok(()), Err)
}

pub(crate) struct SensitiveDir(Option<tempfile::TempDir>);
impl SensitiveDir {
    pub(crate) fn new_in(parent: &Path) -> io::Result<Self> {
        Ok(Self(Some(tempfile::tempdir_in(parent)?)))
    }
    pub(crate) fn path(&self) -> &Path {
        self.0.as_ref().expect("live workspace").path()
    }
    pub(crate) fn clean(&self) -> io::Result<()> {
        clean(self.path())
    }
    pub(crate) fn keep(mut self) -> PathBuf {
        self.0.take().expect("live workspace").keep()
    }
}
impl Drop for SensitiveDir {
    fn drop(&mut self) {
        if self.0.is_some() && self.clean().is_err() {
            eprintln!("Échec de l’écrasement de données temporaires de sauvegarde");
        }
    }
}

/// Zero mapped plaintext on all Rust exit paths before unmapping.
pub(crate) struct SensitiveMapping(pub(crate) memmap2::MmapMut);
impl SensitiveMapping {
    pub(crate) fn erase(&mut self) -> io::Result<()> {
        self.0[..].zeroize();
        self.0.flush()
    }
}
impl Drop for SensitiveMapping {
    fn drop(&mut self) {
        if self.erase().is_err() {
            eprintln!("Échec de synchronisation de l’effacement temporaire");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    #[test]
    fn overwrite_preserves_length_and_zeros_every_byte() {
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(&vec![91; 131079]).unwrap();
        overwrite(&mut f).unwrap();
        f.rewind().unwrap();
        let mut bytes = Vec::new();
        f.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes.len(), 131079);
        assert!(bytes.iter().all(|b| *b == 0));
    }
    #[test]
    fn workspace_erases_on_error_and_unwind() {
        let parent = tempfile::tempdir().unwrap();
        for panic in [false, true] {
            let dir = SensitiveDir::new_in(parent.path()).unwrap();
            let name = dir.path().join("snapshot.db");
            fs::write(&name, b"synthetic sensitive data").unwrap();
            #[cfg(unix)]
            let mut witness = File::open(&name).unwrap();
            let result = std::panic::catch_unwind(|| {
                let _owned = dir;
                if panic {
                    panic!("synthetic cancellation");
                }
                Err::<(), _>("synthetic error")
            });
            assert!(result.is_err() == panic);
            assert!(!name.exists());
            #[cfg(unix)]
            {
                let mut bytes = Vec::new();
                witness.read_to_end(&mut bytes).unwrap();
                assert!(!bytes.is_empty());
                assert!(bytes.iter().all(|b| *b == 0));
            }
        }
    }
    #[cfg(unix)]
    #[test]
    fn cleanup_never_overwrites_symlink_or_hardlink_targets() {
        use std::os::unix::fs::symlink;
        let parent = tempfile::tempdir().unwrap();
        let external = parent.path().join("original");
        fs::write(&external, b"preserve source").unwrap();
        let dir = SensitiveDir::new_in(parent.path()).unwrap();
        symlink(&external, dir.path().join("symlink")).unwrap();
        fs::hard_link(&external, dir.path().join("hardlink")).unwrap();
        assert!(dir.clean().is_err());
        assert_eq!(fs::read(&external).unwrap(), b"preserve source");
    }
    #[test]
    fn mapped_plaintext_is_zeroed_before_unmapping_on_error() {
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(b"synthetic plaintext mapping").unwrap();
        let result = (|| {
            // SAFETY: private file, fixed length, no concurrent writer.
            let _mapping =
                SensitiveMapping(unsafe { memmap2::MmapOptions::new().map_mut(&f) }.unwrap());
            Err::<(), _>("synthetic decoding error")
        })();
        assert!(result.is_err());
        f.rewind().unwrap();
        let mut bytes = Vec::new();
        f.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes.len(), 27);
        assert!(bytes.iter().all(|b| *b == 0));
    }
}
