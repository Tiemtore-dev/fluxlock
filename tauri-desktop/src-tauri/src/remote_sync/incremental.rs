//! One-way incremental backup. Each committed manifest describes a complete
//! restorable snapshot; immutable encrypted blocks are reused within one vault.
use super::{envelope, *};
use crate::{backup_manager::BackupMetadata, database::Database, secure_key::SecureKey};
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use zeroize::{Zeroize, Zeroizing};

const BLOCK: usize = 1024 * 1024;
pub(super) const BLOCK_MAX: usize = BLOCK + 40;
const MANIFEST_MAX: usize = 32 * 1024 * 1024;
pub(super) const MAX_BLOCKS: usize = 250_000;

pub(super) fn hash_name(name: &str) -> bool {
    name.len() == 64
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(super) fn valid_namespace(value: &str) -> bool {
    value.strip_prefix("repo-").is_some_and(hash_name)
}

fn derive(key: &SecureKey, domain: &[u8]) -> Result<SecureKey, String> {
    key.use_key(|bytes| {
        secure_vault_crypto::derive_key_hkdf(bytes, None, domain, 32)
            .map(|k| SecureKey::from_slice(k.expose_secret()))
            .map_err(|_| invalid())
    })
}
struct Codec {
    namespace: String,
    names: SecureKey,
    encryption: SecureKey,
}
impl Codec {
    fn new(key: &SecureKey) -> Result<Self, String> {
        let ns = derive(key, b"fluxlock/incremental/1/namespace")?;
        Ok(Self {
            namespace: ns
                .use_key(|bytes| Ok::<_, String>(format!("repo-{}", hex::encode(bytes))))?,
            names: derive(key, b"fluxlock/incremental/1/names")?,
            encryption: derive(key, b"fluxlock/incremental/1/blocks")?,
        })
    }
    fn name(&self, clear: &[u8]) -> Result<String, String> {
        let digest = Sha256::digest(clear);
        self.names.use_key(|key| {
            secure_vault_crypto::compute_header_mac(key.try_into().map_err(|_| invalid())?, &digest)
                .map(hex::encode)
                .map_err(|_| invalid())
        })
    }
    fn aad(&self, name: &str) -> Result<String, String> {
        if !hash_name(name) {
            return Err(invalid());
        }
        Ok(format!("fluxlock/incremental/1/{}/{name}", self.namespace))
    }
    fn seal(&self, name: &str, clear: &[u8]) -> Result<Vec<u8>, String> {
        if clear.is_empty() || clear.len() > BLOCK || self.name(clear)? != name {
            return Err(invalid());
        }
        let mut nonce = [0u8; 24];
        OsRng.try_fill_bytes(&mut nonce).map_err(|_| invalid())?;
        let aad = self.aad(name)?;
        let bytes = self.encryption.use_key(|key| {
            XChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| invalid())?
                .encrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: clear,
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| invalid())
        })?;
        let mut result = nonce.to_vec();
        result.extend(bytes);
        Ok(result)
    }
    fn open(&self, name: &str, cipher: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        if !(41..=BLOCK_MAX).contains(&cipher.len()) {
            return Err(invalid());
        }
        let aad = self.aad(name)?;
        let clear = self.encryption.use_key(|key| {
            XChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| invalid())?
                .decrypt(
                    XNonce::from_slice(&cipher[..24]),
                    Payload {
                        msg: &cipher[24..],
                        aad: aad.as_bytes(),
                    },
                )
                .map(Zeroizing::new)
                .map_err(|_| invalid())
        })?;
        if self.name(&clear)? != name {
            return Err(invalid());
        }
        Ok(clear)
    }
}
/// A provider's block namespace. All names are keyed opaque identifiers.
pub(super) trait Blocks {
    fn names(&self) -> Result<BTreeSet<String>, String>;
    fn get(&self, name: &str) -> Result<Vec<u8>, String>;
    fn put(&self, name: &str, cipher: &[u8]) -> Result<bool, String>;
}
#[derive(Clone)]
pub(super) struct BlockFolder(PathBuf);
impl BlockFolder {
    fn open(root: &Path, codec: &Codec, create: bool) -> Result<Self, String> {
        Self::open_namespace(root, &codec.namespace, create)
    }
    pub(super) fn open_namespace(
        root: &Path,
        namespace: &str,
        create: bool,
    ) -> Result<Self, String> {
        if !namespace.strip_prefix("repo-").is_some_and(hash_name) {
            return Err(invalid());
        }
        check_directory(root)?;
        let root = root.join(namespace);
        if create {
            match std::fs::create_dir(&root) {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(e) => return Err(storage_error(e)),
            }
        }
        check_directory(&root)?;
        Ok(Self(root))
    }
    pub(super) fn path(&self, name: &str) -> Result<PathBuf, String> {
        if !hash_name(name) {
            return Err(invalid());
        }
        Ok(self.0.join(format!("{name}.svchunk")))
    }
}
impl Blocks for BlockFolder {
    fn names(&self) -> Result<BTreeSet<String>, String> {
        check_directory(&self.0)?;
        let mut result = BTreeSet::new();
        for (i, entry) in std::fs::read_dir(&self.0)
            .map_err(storage_error)?
            .enumerate()
        {
            if i >= MAX_BLOCKS {
                return Err("Trop de blocs dans le dépôt incrémental".into());
            }
            let entry = entry.map_err(storage_error)?;
            if let Some(name) = entry
                .file_name()
                .to_str()
                .and_then(|n| n.strip_suffix(".svchunk"))
                .filter(|n| hash_name(n))
            {
                if !entry.file_type().map_err(storage_error)?.is_file() {
                    return Err(invalid());
                }
                result.insert(name.to_owned());
            }
        }
        Ok(result)
    }
    fn get(&self, name: &str) -> Result<Vec<u8>, String> {
        check_directory(&self.0)?;
        let path = self.path(name)?;
        let mut bytes = Vec::new();
        open_regular(&path)?
            .take(BLOCK_MAX as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(storage_error)?;
        if bytes.len() > BLOCK_MAX {
            return Err(invalid());
        }
        Ok(bytes)
    }
    fn put(&self, name: &str, cipher: &[u8]) -> Result<bool, String> {
        check_directory(&self.0)?;
        let path = self.path(name)?;
        if !(41..=BLOCK_MAX).contains(&cipher.len()) {
            return Err(invalid());
        }
        let mut temp = tempfile::NamedTempFile::new_in(&self.0).map_err(storage_error)?;
        temp.write_all(cipher).map_err(storage_error)?;
        temp.as_file().sync_all().map_err(storage_error)?;
        match temp.persist_noclobber(path) {
            Ok(_) => Ok(true),
            Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(storage_error(e.error)),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    size: u64,
    blocks: Vec<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u8,
    metadata: BackupMetadata,
    files: Vec<Entry>,
}
impl Manifest {
    fn validate(&self) -> Result<(), String> {
        if self.version != 1
            || self.files.is_empty()
            || self.files.len()
                != self
                    .metadata
                    .file_count
                    .checked_add(1)
                    .ok_or_else(invalid)?
            || self.files[0].name != "sv.db"
        {
            return Err(invalid());
        }
        let mut names = BTreeSet::new();
        let mut blocks = 0usize;
        for entry in &self.files {
            if !crate::backup_stream::safe_name(&entry.name)
                || !names.insert(&entry.name)
                || entry.blocks.len() as u64 != entry.size.div_ceil(BLOCK as u64)
                || entry.blocks.iter().any(|name| !hash_name(name))
            {
                return Err(invalid());
            }
            blocks = blocks
                .checked_add(entry.blocks.len())
                .filter(|n| *n <= MAX_BLOCKS)
                .ok_or_else(invalid)?;
        }
        Ok(())
    }
    fn blocks(&self) -> BTreeSet<&str> {
        self.files
            .iter()
            .flat_map(|f| f.blocks.iter().map(String::as_str))
            .collect()
    }
}

async fn add_file(
    path: &Path,
    name: String,
    codec: &Codec,
    store: &impl Blocks,
    known: &mut BTreeSet<String>,
) -> Result<Entry, String> {
    let mut file = open_regular(path)?;
    let original = file.metadata().map_err(storage_error)?.len();
    let mut size = 0u64;
    let mut blocks = Vec::new();
    let mut buffer = Zeroizing::new(vec![0u8; BLOCK]);
    while size < original {
        let len = (original - size).min(BLOCK as u64) as usize;
        file.read_exact(&mut buffer[..len]).map_err(storage_error)?;
        let id = codec.name(&buffer[..len])?;
        if !known.contains(&id) {
            let encrypted = codec.seal(&id, &buffer[..len])?;
            if !store.put(&id, &encrypted)?
                && codec.open(&id, &store.get(&id)?)?.as_slice() != &buffer[..len]
            {
                return Err(invalid());
            }
            known.insert(id.clone());
        }
        buffer[..len].zeroize();
        size += len as u64;
        blocks.push(id);
        tokio::task::yield_now().await;
        if blocks.len() > MAX_BLOCKS {
            return Err(invalid());
        }
    }
    if file.read(&mut [0]).map_err(storage_error)? != 0 {
        return Err(invalid());
    }
    Ok(Entry { name, size, blocks })
}

pub(super) async fn build(
    db: &Database,
    key: &SecureKey,
    user: i64,
    files: &Path,
    cache: &Path,
) -> Result<PathBuf, String> {
    let owner = db
        .get_user_by_id(user)
        .await
        .map_err(|_| invalid())?
        .ok_or_else(invalid)?;
    let salt = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &owner.crypto_salt,
    )
    .map_err(|_| invalid())?;
    let codec = Codec::new(key)?;
    let store = BlockFolder::open(cache, &codec, true)?;
    let mut known = store.names()?;
    let staging = crate::sensitive_temp::SensitiveDir::new_in(cache).map_err(storage_error)?;
    let snapshot = staging.path().join("snapshot.db");
    let (password_count, file_count) =
        crate::backup_manager::capture_snapshot(db, files, &snapshot).await?;
    let mut entries = vec![add_file(&snapshot, "sv.db".into(), &codec, &store, &mut known).await?];
    if files.exists() {
        let mut paths = Vec::new();
        for entry in std::fs::read_dir(files).map_err(storage_error)? {
            let entry = entry.map_err(storage_error)?;
            if crate::backup_stream::stored_file(&entry)? {
                paths.push(entry.path());
            }
        }
        paths.sort();
        for path in paths {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(invalid)?
                .to_owned();
            entries.push(add_file(&path, name, &codec, &store, &mut known).await?);
        }
    }
    staging.clean().map_err(storage_error)?;
    #[cfg(unix)]
    std::fs::File::open(&store.0)
        .and_then(|f| f.sync_all())
        .map_err(storage_error)?;
    let metadata = BackupMetadata {
        version: env!("CARGO_PKG_VERSION").into(),
        created_at: chrono::Utc::now().to_rfc3339(),
        username: owner.username,
        device_name: hostname::get()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default(),
        file_count,
        password_count: password_count.try_into().map_err(|_| invalid())?,
        vault_id: None,
        vault_name: None,
    };
    let manifest = Manifest {
        version: 1,
        metadata,
        files: entries,
    };
    manifest.validate()?;
    let clear = Zeroizing::new(serde_json::to_vec(&manifest).map_err(|_| invalid())?);
    if clear.len() > MANIFEST_MAX {
        return Err(invalid());
    }
    let envelope = envelope::Envelope::new_incremental(key, &salt)?;
    let metadata =
        envelope::Metadata::new(Some("Sauvegarde incrémentale"))?.with_size(clear.len() as u64)?;
    let mut output = tempfile::NamedTempFile::new_in(cache).map_err(storage_error)?;
    envelope.seal(&metadata, &mut clear.as_slice(), &mut output)?;
    output.as_file().sync_all().map_err(storage_error)?;
    let path = cache.join(archive_name(output.path())?);
    output
        .persist_noclobber(&path)
        .map_err(|e| storage_error(e.error))?;
    #[cfg(unix)]
    std::fs::File::open(cache)
        .and_then(|f| f.sync_all())
        .map_err(storage_error)?;
    Ok(path)
}

pub(crate) fn is_incremental(path: &Path) -> Result<bool, String> {
    let mut magic = [0u8; 8];
    let mut input = open_regular(path)?;
    Ok(
        input.read(&mut magic).map_err(storage_error)? == 8
            && &magic == envelope::INCREMENTAL_MAGIC,
    )
}
fn read_manifest(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut bytes = Zeroizing::new(Vec::new());
    open_regular(path)?
        .take((MANIFEST_MAX + envelope::PREFIX_MAX + 1024 * 1024) as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(storage_error)?;
    if bytes.len() > MANIFEST_MAX + envelope::PREFIX_MAX + 1024 * 1024
        || !bytes.starts_with(envelope::INCREMENTAL_MAGIC)
    {
        return Err(invalid());
    }
    if let Some(name) = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| valid_name(n))
    {
        if format!("{}.svbackup", hex::encode(Sha256::digest(&*bytes))) != name {
            return Err(invalid());
        }
    }
    Ok(bytes)
}
fn decode_manifest(
    envelope: &envelope::Envelope,
    input: &mut impl Read,
) -> Result<Manifest, String> {
    let mut plaintext = Zeroizing::new(Vec::new());
    envelope.unseal(input, &mut *plaintext)?;
    if plaintext.len() > MANIFEST_MAX {
        return Err(invalid());
    }
    let manifest: Manifest = serde_json::from_slice(&plaintext).map_err(|_| invalid())?;
    manifest.validate()?;
    Ok(manifest)
}
fn read_with_key(path: &Path, key: &SecureKey, salt: &[u8]) -> Result<Manifest, String> {
    let bytes = read_manifest(path)?;
    let mut input = bytes.as_slice();
    let envelope = envelope::Envelope::read_with_key(&mut input, key, salt)?;
    decode_manifest(&envelope, &mut input)
}

/// A publication plan contains only authenticated ciphertext paths, opaque
/// identifiers and ciphertext hashes. It retains no vault key or clear data.
pub(super) struct PreparedDelivery {
    cache: PathBuf,
    pub manifest: PathBuf,
    namespace: String,
    blocks: Vec<(String, [u8; 32])>,
}
pub(super) async fn prepare_delivery(
    cache: &Path,
    path: &Path,
    key: &SecureKey,
    salt: &[u8],
) -> Result<PreparedDelivery, String> {
    let codec = Codec::new(key)?;
    let manifest = read_with_key(path, key, salt)?;
    let local = BlockFolder::open(cache, &codec, false)?;
    let mut blocks = Vec::new();
    for name in manifest.blocks() {
        let bytes = local.get(name)?;
        codec.open(name, &bytes)?;
        blocks.push((name.to_owned(), Sha256::digest(&bytes).into()));
        tokio::task::yield_now().await;
    }
    Ok(PreparedDelivery {
        cache: cache.to_owned(),
        manifest: path.to_owned(),
        namespace: codec.namespace,
        blocks,
    })
}
impl PreparedDelivery {
    pub(super) async fn publish_blocks(
        &self,
        provider: &impl Storage,
        key: Option<&SecureKey>,
    ) -> Result<usize, String> {
        let codec = key.map(Codec::new).transpose()?;
        let verify = |name: &str, expected: &[u8; 32], existing: &[u8]| -> Result<(), String> {
            let actual: [u8; 32] = Sha256::digest(existing).into();
            if &actual == expected {
                return Ok(());
            }
            // A different valid random nonce is possible after a local cache has
            // been rebuilt. Only an unlocked source can authenticate it by AEAD
            // and the keyed plaintext identifier; a locked retry must defer.
            if let Some(codec) = &codec {
                codec.open(name, existing)?;
                return Ok(());
            }
            Err("Bloc distant divergent ; vérification au prochain déverrouillage requise".into())
        };
        let local = BlockFolder::open_namespace(&self.cache, &self.namespace, false)?;
        let mut known = provider.list_blocks(&self.namespace).await?;
        let mut uploaded = 0;
        for (name, hash) in &self.blocks {
            if known.contains(name) {
                let existing = provider.read_block(&self.namespace, name).await?;
                verify(name, hash, &existing)?;
                continue;
            }
            let bytes = local.get(name)?;
            let actual: [u8; 32] = Sha256::digest(&bytes).into();
            if &actual != hash {
                return Err(invalid());
            }
            if provider.create_block(&self.namespace, name, bytes).await? {
                uploaded += 1;
            } else {
                let existing = provider.read_block(&self.namespace, name).await?;
                verify(name, hash, &existing)?;
            }
            known.insert(name.clone());
        }
        Ok(uploaded)
    }
    pub(super) async fn publish(&self, provider: &impl Storage) -> Result<(), String> {
        self.publish_blocks(provider, None).await?;
        let name = self
            .manifest
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| valid_name(n))
            .ok_or_else(invalid)?
            .to_owned();
        provider.publish(self.manifest.clone(), name).await
    }
}

#[cfg(test)]
pub(super) async fn publish_blocks(
    cache: &Path,
    remote: &Path,
    path: &Path,
    key: &SecureKey,
    salt: &[u8],
) -> Result<usize, String> {
    prepare_delivery(cache, path, key, salt)
        .await?
        .publish_blocks(&Folder::open(remote.to_owned())?, Some(key))
        .await
}
pub(super) async fn import_blocks(
    provider: &impl Storage,
    local: &Path,
    manifest_path: &Path,
    key: &SecureKey,
    salt: &[u8],
) -> Result<(), String> {
    let codec = Codec::new(key)?;
    let manifest = read_with_key(manifest_path, key, salt)?;
    let target = BlockFolder::open(local, &codec, true)?;
    let known = target.names()?;
    for name in manifest.blocks() {
        if known.contains(name) {
            codec.open(name, &target.get(name)?)?;
            continue;
        }
        let bytes = provider.read_block(&codec.namespace, name).await?;
        codec.open(name, &bytes)?;
        if !target.put(name, &bytes)? {
            codec.open(name, &target.get(name)?)?;
        }
    }
    #[cfg(unix)]
    std::fs::File::open(&target.0)
        .and_then(|f| f.sync_all())
        .map_err(storage_error)?;
    Ok(())
}
pub(crate) fn extract(
    path: &Path,
    password: &str,
    database: &Path,
    files: &Path,
) -> Result<BackupMetadata, String> {
    let bytes = read_manifest(path)?;
    let mut input = bytes.as_slice();
    let (envelope, key) = envelope::Envelope::recover(&mut input, password)?;
    let manifest = decode_manifest(&envelope, &mut input)?;
    let codec = Codec::new(&key)?;
    let parent = path
        .parent()
        .ok_or_else(invalid)?
        .canonicalize()
        .map_err(storage_error)?;
    let store = BlockFolder::open(&parent, &codec, false)?;
    for (index, entry) in manifest.files.iter().enumerate() {
        let target = if index == 0 {
            database.to_owned()
        } else {
            files.join(&entry.name)
        };
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut output = options.open(target).map_err(storage_error)?;
        let mut remaining = entry.size;
        for name in &entry.blocks {
            let clear = codec.open(name, &store.get(name)?)?;
            let len = remaining.min(BLOCK as u64);
            if clear.len() as u64 != len {
                return Err(invalid());
            }
            output.write_all(&clear).map_err(storage_error)?;
            remaining -= len;
        }
        if remaining != 0 {
            return Err(invalid());
        }
        output.sync_all().map_err(storage_error)?;
    }
    Ok(manifest.metadata)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn changed_database_reuses_unchanged_file_blocks_and_restores_latest_manifest() {
        let local = tempfile::tempdir().unwrap();
        let remote = tempfile::tempdir().unwrap();
        let cache = local.path().join("incremental-cache");
        let files = local.path().join("files");
        std::fs::create_dir(&cache).unwrap();
        std::fs::create_dir(&files).unwrap();
        let cache = cache.canonicalize().unwrap();
        let remote = remote.path().canonicalize().unwrap();
        let source = Database::new(&local.path().join("source.db"))
            .await
            .unwrap();
        source.initialize().await.unwrap();
        let password = "original test vault password";
        let hash = crate::crypto::hash_password(password).unwrap();
        let salt = [19u8; 32];
        let user = source
            .create_user(
                "synthetic user",
                "test@example.test",
                &hash,
                &base64::Engine::encode(&base64::engine::general_purpose::STANDARD, salt),
            )
            .await
            .unwrap();
        let key =
            crate::crypto::derive_encryption_key_from_password_secure(password, &salt).unwrap();
        // The second backup must not resend this multi-block unchanged document.
        let filename = "synthetic-private-document.enc";
        let payload = vec![0x4e; BLOCK * 2 + 37];
        let native = files.join(filename);
        std::fs::write(&native, &payload).unwrap();
        let secret = crate::crypto::encrypt_data_secure("first synthetic password", &key).unwrap();
        source
            .create_password(user, "entry", None, &secret, None, None, None)
            .await
            .unwrap();
        let first = build(&source, &key, user, &files, &cache).await.unwrap();
        let first_manifest = read_with_key(&first, &key, &salt).unwrap();
        let first_count = publish_blocks(&cache, &remote, &first, &key, &salt)
            .await
            .unwrap();
        assert_eq!(first_count, first_manifest.blocks().len());
        let folder = Folder::open(remote.clone()).unwrap();
        let delivery = prepare_delivery(&cache, &first, &key, &salt).await.unwrap();
        // The retry itself accepts no vault key or master password.
        delivery.publish(&folder).await.unwrap();
        let secret = crate::crypto::encrypt_data_secure("next synthetic password", &key).unwrap();
        source
            .create_password(user, "second entry", None, &secret, None, None, None)
            .await
            .unwrap();
        let second = build(&source, &key, user, &files, &cache).await.unwrap();
        let second_manifest = read_with_key(&second, &key, &salt).unwrap();
        assert_eq!(
            first_manifest.files[1].blocks,
            second_manifest.files[1].blocks
        );
        let second_count = publish_blocks(&cache, &remote, &second, &key, &salt)
            .await
            .unwrap();
        assert!(second_count > 0);
        assert!(second_count < second_manifest.blocks().len());
        assert_eq!(
            publish_blocks(&cache, &remote, &second, &key, &salt)
                .await
                .unwrap(),
            0
        );
        // A fresh cache uses different random nonces for content already stored.
        // While unlocked these blocks are authenticated instead of rejected.
        let rebuilt = local.path().join("rebuilt-cache");
        std::fs::create_dir(&rebuilt).unwrap();
        let rebuilt = rebuilt.canonicalize().unwrap();
        let rebuilt_manifest = build(&source, &key, user, &files, &rebuilt).await.unwrap();
        let rebuilt_description = read_with_key(&rebuilt_manifest, &key, &salt).unwrap();
        assert_eq!(
            rebuilt_description.files[1].blocks,
            second_manifest.files[1].blocks
        );
        assert!(
            publish_blocks(&rebuilt, &remote, &rebuilt_manifest, &key, &salt)
                .await
                .unwrap()
                < rebuilt_description.blocks().len()
        );
        let second_name = second.file_name().unwrap().to_str().unwrap().to_owned();
        folder
            .publish(second.clone(), second_name.clone())
            .await
            .unwrap();
        // Cloud file names and encrypted manifests do not expose native paths.
        let ciphertext = std::fs::read(remote.join(&second_name)).unwrap();
        assert!(!ciphertext
            .windows(filename.len())
            .any(|w| w == filename.as_bytes()));
        let recovery = local.path().join("recovery");
        std::fs::create_dir(&recovery).unwrap();
        let recovery = recovery.canonicalize().unwrap();
        let prefix = folder
            .read_prefix(&second_name, envelope::PREFIX_MAX)
            .await
            .unwrap();
        let metadata = envelope::Envelope::listing(&mut prefix.as_slice(), &key, &salt)
            .unwrap()
            .unwrap();
        let imported = recovery.join(&second_name);
        folder
            .download(
                &second_name,
                imported.clone(),
                metadata.encrypted_size().unwrap(),
            )
            .await
            .unwrap();
        import_blocks(&folder, &recovery, &imported, &key, &salt)
            .await
            .unwrap();
        let restored_path = local.path().join("restored.db");
        let restored_files = local.path().join("restored-files");
        std::fs::create_dir(&restored_files).unwrap();
        assert!(crate::backup_manager::restore_backup(
            &remote.join(&second_name),
            "different password",
            &restored_path,
            &restored_files
        )
        .await
        .is_err());
        crate::backup_manager::restore_backup(&imported, password, &restored_path, &restored_files)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(restored_files.join(filename)).unwrap(),
            payload
        );
        let restored = Database::new(&restored_path).await.unwrap();
        assert_eq!(restored.get_passwords(user).await.unwrap().len(), 2);
        restored.pool.close().await;
        // Truncating a block must fail before replacing the target.
        let codec = Codec::new(&key).unwrap();
        let store = BlockFolder::open(&remote, &codec, false).unwrap();
        let chunk = store.path(&second_manifest.files[1].blocks[0]).unwrap();
        std::fs::write(chunk, b"corrupt").unwrap();
        assert!(publish_blocks(&cache, &remote, &second, &key, &salt)
            .await
            .is_err());
        assert!(crate::backup_manager::restore_backup(
            &remote.join(&second_name),
            password,
            &restored_path,
            &restored_files
        )
        .await
        .is_err());
        let preserved = Database::new(&restored_path).await.unwrap();
        assert_eq!(preserved.get_passwords(user).await.unwrap().len(), 2);
    }
}
