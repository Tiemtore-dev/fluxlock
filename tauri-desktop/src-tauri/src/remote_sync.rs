//! Complete, immutable encrypted backups on a user-selected storage provider.
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    future::Future,
    io::{Read, Write},
    path::{Path, PathBuf},
};

pub(crate) mod commands;
pub(crate) mod envelope;
mod enrollment;
pub(crate) mod provider;

const MAX_OBJECTS: usize = 100_000;

fn invalid() -> String {
    "Archive distante invalide ou modifiée".into()
}
fn storage_error(_: std::io::Error) -> String {
    "Stockage distant inaccessible ou opération refusée".into()
}

fn valid_name(name: &str) -> bool {
    name.strip_suffix(".svbackup").is_some_and(|value| {
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
fn digest(mut reader: impl Read, mut output: impl Write) -> Result<String, String> {
    let mut hash = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buffer).map_err(storage_error)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
        output.write_all(&buffer[..n]).map_err(storage_error)?;
    }
    Ok(format!("{}.svbackup", hex::encode(hash.finalize())))
}
fn open_regular(path: &Path) -> Result<std::fs::File, String> {
    if !std::fs::symlink_metadata(path)
        .map_err(storage_error)?
        .is_file()
    {
        return Err(invalid());
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(storage_error)?;
    if !file.metadata().map_err(storage_error)?.is_file() {
        return Err(invalid());
    }
    Ok(file)
}
fn archive_name(path: &Path) -> Result<String, String> {
    digest(open_regular(path)?, std::io::sink())
}

/// Providers accept complete encrypted files, publish without replacement and
/// report only their own storage result. The engine handles archives/history.
trait Storage: Send + Sync {
    fn list(&self) -> impl Future<Output = Result<BTreeSet<String>, String>> + Send;
    fn read_prefix(
        &self,
        name: &str,
        max: usize,
    ) -> impl Future<Output = Result<Vec<u8>, String>> + Send;
    fn download(
        &self,
        name: &str,
        destination: PathBuf,
        expected: u64,
    ) -> impl Future<Output = Result<(), String>> + Send;
    fn publish(
        &self,
        source: PathBuf,
        name: String,
    ) -> impl Future<Output = Result<(), String>> + Send;
    fn list_blocks(
        &self,
        namespace: &str,
    ) -> impl Future<Output = Result<BTreeSet<String>, String>> + Send;
    fn read_block(
        &self,
        namespace: &str,
        name: &str,
    ) -> impl Future<Output = Result<Vec<u8>, String>> + Send;
    fn create_block(
        &self,
        namespace: &str,
        name: &str,
        bytes: Vec<u8>,
    ) -> impl Future<Output = Result<bool, String>> + Send;
}
struct Folder(PathBuf);
impl Folder {
    fn open(root: PathBuf) -> Result<Self, String> {
        if !root.is_absolute() {
            return Err(invalid());
        }
        check_directory(&root)?;
        Ok(Self(root))
    }
}
fn check_directory(path: &Path) -> Result<(), String> {
    if !std::fs::symlink_metadata(path)
        .map_err(storage_error)?
        .is_dir()
        || path.canonicalize().map_err(storage_error)? != path
    {
        return Err("Le dossier choisi est indisponible ou a changé".into());
    }
    Ok(())
}
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| invalid())?
}
impl Storage for Folder {
    async fn list(&self) -> Result<BTreeSet<String>, String> {
        let path = self.0.clone();
        blocking(move || {
            check_directory(&path)?;
            let mut names = BTreeSet::new();
            for (index, entry) in std::fs::read_dir(path).map_err(storage_error)?.enumerate() {
                if index >= MAX_OBJECTS {
                    return Err("Trop de fichiers dans le dossier de sauvegarde".into());
                }
                let entry = entry.map_err(storage_error)?;
                if let Some(name) = entry.file_name().to_str().filter(|n| valid_name(n)) {
                    if !entry.file_type().map_err(storage_error)?.is_file() {
                        return Err(invalid());
                    }
                    names.insert(name.to_owned());
                }
            }
            Ok(names)
        })
        .await
    }
    async fn read_prefix(&self, name: &str, max: usize) -> Result<Vec<u8>, String> {
        if !valid_name(name) || max > envelope::PREFIX_MAX {
            return Err(invalid());
        }
        let root = self.0.clone();
        let name = name.to_owned();
        blocking(move || {
            check_directory(&root)?;
            let mut bytes = Vec::new();
            open_regular(&root.join(name))?
                .take(max as u64)
                .read_to_end(&mut bytes)
                .map_err(storage_error)?;
            Ok(bytes)
        })
        .await
    }
    async fn download(
        &self,
        name: &str,
        destination: PathBuf,
        expected: u64,
    ) -> Result<(), String> {
        if !valid_name(name) {
            return Err(invalid());
        }
        let root = self.0.clone();
        let name = name.to_owned();
        blocking(move || {
            check_directory(&root)?;
            copy_archive(&root.join(&name), &destination, &name, Some(expected))
        })
        .await
    }
    async fn publish(&self, source: PathBuf, name: String) -> Result<(), String> {
        if !valid_name(&name) {
            return Err(invalid());
        }
        let root = self.0.clone();
        blocking(move || {
            check_directory(&root)?;
            copy_archive(&source, &root.join(&name), &name, None)
        })
        .await
    }
    async fn list_blocks(&self, namespace: &str) -> Result<BTreeSet<String>, String> {
        let root = self.0.clone();
        let namespace = namespace.to_owned();
        blocking(move || {
            use incremental::Blocks;
            incremental::BlockFolder::open_namespace(&root, &namespace, true)?.names()
        })
        .await
    }
    async fn read_block(&self, namespace: &str, name: &str) -> Result<Vec<u8>, String> {
        let root = self.0.clone();
        let namespace = namespace.to_owned();
        let name = name.to_owned();
        blocking(move || {
            use incremental::Blocks;
            incremental::BlockFolder::open_namespace(&root, &namespace, false)?.get(&name)
        })
        .await
    }
    async fn create_block(
        &self,
        namespace: &str,
        name: &str,
        bytes: Vec<u8>,
    ) -> Result<bool, String> {
        let root = self.0.clone();
        let namespace = namespace.to_owned();
        let name = name.to_owned();
        blocking(move || {
            use incremental::Blocks;
            let folder = incremental::BlockFolder::open_namespace(&root, &namespace, true)?;
            let result = folder.put(&name, &bytes)?;
            #[cfg(unix)]
            std::fs::File::open(folder.path(&name)?.parent().ok_or_else(invalid)?)
                .and_then(|f| f.sync_all())
                .map_err(storage_error)?;
            Ok(result)
        })
        .await
    }
}

fn copy_archive(
    source: &Path,
    destination: &Path,
    name: &str,
    expected: Option<u64>,
) -> Result<(), String> {
    let parent = destination.parent().ok_or_else(invalid)?;
    check_directory(parent)?;
    let input = open_regular(source)?;
    let actual = input.metadata().map_err(storage_error)?.len();
    if expected.is_some_and(|size| size != actual) {
        return Err(invalid());
    }
    let limit = actual.checked_add(1).ok_or_else(invalid)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(storage_error)?;
    if digest(input.take(limit), &mut temp)? != name
        || temp.as_file().metadata().map_err(storage_error)?.len() != actual
    {
        return Err(invalid());
    }
    temp.as_file().sync_all().map_err(storage_error)?;
    match temp.persist_noclobber(destination) {
        Ok(_) => {
            #[cfg(unix)]
            std::fs::File::open(parent)
                .and_then(|f| f.sync_all())
                .map_err(storage_error)?;
        }
        Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {
            if archive_name(destination)? != name {
                return Err(invalid());
            }
        }
        Err(e) => return Err(storage_error(e.error)),
    }
    Ok(())
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, tag = "type", rename_all = "snake_case")]
enum Destination {
    Folder { root: PathBuf },
    Direct { settings: provider::Settings },
}
impl Destination {
    async fn open(&self) -> Result<RemoteStorage, String> {
        match self {
            Self::Folder { root } => Ok(RemoteStorage::Folder(Folder::open(root.clone())?)),
            Self::Direct { settings } => Ok(RemoteStorage::Direct(
                provider::Rclone::open(settings.clone()).await?,
            )),
        }
    }
    fn identity(&self) -> Result<String, String> {
        let value = match self {
            Self::Folder { root } => serde_json::to_vec(&("folder", root)),
            Self::Direct { settings } => serde_json::to_vec(&(
                "direct",
                settings.kind,
                &settings.config_file,
                &settings.remote,
                &settings.prefix,
                &settings.credential_id,
            )),
        }
        .map_err(|_| invalid())?;
        Ok(hex::encode(Sha256::digest(value)))
    }
}
enum RemoteStorage {
    Folder(Folder),
    Direct(provider::Rclone),
}
impl Storage for RemoteStorage {
    async fn list(&self) -> Result<BTreeSet<String>, String> {
        match self {
            Self::Folder(p) => p.list().await,
            Self::Direct(p) => p.list().await,
        }
    }
    async fn read_prefix(&self, name: &str, max: usize) -> Result<Vec<u8>, String> {
        match self {
            Self::Folder(p) => p.read_prefix(name, max).await,
            Self::Direct(p) => p.read_prefix(name, max).await,
        }
    }
    async fn download(&self, name: &str, path: PathBuf, expected: u64) -> Result<(), String> {
        match self {
            Self::Folder(p) => p.download(name, path, expected).await,
            Self::Direct(p) => p.download(name, path, expected).await,
        }
    }
    async fn publish(&self, path: PathBuf, name: String) -> Result<(), String> {
        match self {
            Self::Folder(p) => p.publish(path, name).await,
            Self::Direct(p) => p.publish(path, name).await,
        }
    }
    async fn list_blocks(&self, ns: &str) -> Result<BTreeSet<String>, String> {
        match self {
            Self::Folder(p) => p.list_blocks(ns).await,
            Self::Direct(p) => p.list_blocks(ns).await,
        }
    }
    async fn read_block(&self, ns: &str, name: &str) -> Result<Vec<u8>, String> {
        match self {
            Self::Folder(p) => p.read_block(ns, name).await,
            Self::Direct(p) => p.read_block(ns, name).await,
        }
    }
    async fn create_block(&self, ns: &str, name: &str, bytes: Vec<u8>) -> Result<bool, String> {
        match self {
            Self::Folder(p) => p.create_block(ns, name, bytes).await,
            Self::Direct(p) => p.create_block(ns, name, bytes).await,
        }
    }
}

pub(crate) mod incremental;
#[cfg(test)]
mod tests;
