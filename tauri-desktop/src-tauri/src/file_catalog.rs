//! Authenticated binding between a catalog record, its metadata and ciphertext.
//! SENC stays the existing versioned container; no new encryption primitive.
use crate::{
    database::{Database, SecureFile},
    secure_key::SecureKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::{BufRead, BufReader, Read},
    path::Path,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;
const PREFIX: &str = "file3:";

pub(crate) async fn repair_legacy_documents(
    db: &Database,
    key: &SecureKey,
    user: i64,
    files: &Path,
) -> Result<usize, String> {
    let mut tx = db.pool.begin().await.map_err(|_| invalid())?;
    let mut after = 0;
    let mut total = 0;
    loop {
        let rows: Vec<SecureFile> = sqlx::query_as("SELECT * FROM secure_files WHERE user_id=? AND id>? AND filename<>'' AND substr(filename,1,6)<>'file3:' ORDER BY id LIMIT 16")
            .bind(user).bind(after).fetch_all(&mut *tx).await.map_err(|_| invalid())?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            after = row.id;
            let old = row.clone();
            let root = files.to_owned();
            let key = key.use_key(|k| Ok::<_, String>(SecureKey::from_slice(k)))?;
            let repaired = tokio::task::spawn_blocking(move || {
                struct Count {
                    bytes: u64,
                    hash: secure_vault_crypto::blake3::Hasher,
                }
                impl std::io::Write for Count {
                    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                        self.bytes = self
                            .bytes
                            .checked_add(bytes.len() as u64)
                            .ok_or_else(|| std::io::Error::other("Document trop volumineux"))?;
                        self.hash.update(bytes);
                        Ok(bytes.len())
                    }
                    fn flush(&mut self) -> std::io::Result<()> {
                        Ok(())
                    }
                }
                let raw = serde_json::to_value(&row).map_err(|_| invalid())?;
                let path = crate::sync_blobs::source_path(&root, &raw)?;
                let mut metadata = read_metadata(&row, &key)?;
                let filename = Zeroizing::new(std::mem::take(&mut metadata.filename));
                let mut sink = Count {
                    bytes: 0,
                    hash: secure_vault_crypto::blake3::Hasher::new(),
                };
                // One handle: the bound ciphertext digest covers precisely the
                // authenticated bytes counted here. No plaintext file or rewrite.
                let digest = decrypt_reader_bound(
                    metadata,
                    crate::backup_stream::open_source(&path)?,
                    &key,
                    &mut sink,
                )?;
                if row.integrity_hash.as_ref().is_some_and(|expected| {
                    !hashes_equal(&hex::encode(sink.hash.finalize().as_bytes()), expected)
                }) {
                    return Err(invalid());
                }
                let mut repaired = row;
                repaired.file_size = i64::try_from(sink.bytes).map_err(|_| invalid())?;
                repaired.file_path = path
                    .canonicalize()
                    .map_err(|_| invalid())?
                    .to_str()
                    .ok_or_else(invalid)?
                    .to_owned();
                repaired.filename = seal(&repaired, &filename, digest, &key)?;
                Ok::<_, String>(repaired)
            })
            .await
            .map_err(|_| invalid())??;
            let changed = sqlx::query("UPDATE secure_files SET filename=?,file_path=?,file_size=? WHERE id=? AND user_id=? AND filename=? AND file_path=? AND file_size=?")
                .bind(&repaired.filename).bind(&repaired.file_path).bind(repaired.file_size)
                .bind(old.id).bind(user).bind(&old.filename).bind(&old.file_path).bind(old.file_size)
                .execute(&mut *tx).await.map_err(|_| invalid())?;
            if changed.rows_affected() != 1 {
                return Err(invalid());
            }
            sqlx::query("UPDATE sync_entities SET conflict_reason=NULL WHERE entity_type='secure_files' AND user_id=? AND local_id=? AND conflict_reason LIKE 'Document ancien : taille historique incohérente.%'")
                .bind(user).bind(old.id).execute(&mut *tx).await.map_err(|_| invalid())?;
            total += 1;
        }
    }
    tx.commit().await.map_err(|_| invalid())?;
    Ok(total)
}

/// Explicit maintenance launch only. Caller holds the authentication lifecycle
/// write lock, after authenticating this vault and before publishing its session.
pub(crate) async fn repair_on_launch(
    state: &crate::AppState,
    db: &Database,
    key: &SecureKey,
    user: i64,
) -> Result<(), String> {
    use std::sync::atomic::{AtomicBool, Ordering};
    static DONE: AtomicBool = AtomicBool::new(false);
    if DONE.load(Ordering::Acquire)
        || !std::env::args_os().any(|a| a == "--repair-legacy-documents-once")
    {
        return Ok(());
    }
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Migration ponctuelle des documents refusée : coffre en lecture seule".into());
    }
    let files = crate::commands::files::files_dir(state).await?;
    let count = repair_legacy_documents(db, key, user, &files).await?;
    DONE.store(true, Ordering::Release);
    eprintln!("Migration ponctuelle des documents : {count} fiches mises à niveau ; fichiers chiffrés conservés.");
    Ok(())
}
/// Cryptographic counter bound of SENC v2 (`u32::MAX` chunks of 64 KiB ≈ 256 TiB).
pub const MAX_STREAM_PLAINTEXT_BYTES: u64 =
    (u32::MAX as u64) * (secure_vault_crypto::DEFAULT_STREAM_CHUNK_SIZE as u64);
fn invalid() -> String {
    "Le document ou ses métadonnées ont été altérés.".into()
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub filename: String,
    pub ciphertext_sha256: Option<String>,
}
fn aad(row: &SecureFile) -> Result<Vec<u8>, String> {
    let basename = row
        .file_path
        .rsplit(['/', '\\'])
        .next()
        .filter(|name| !name.is_empty())
        .ok_or_else(invalid)?;
    if row.id < 1
        || row.user_id < 1
        || row.file_size < 0
        || basename.len() > 256
        || row.mime_type.as_ref().is_some_and(|v| v.len() > 256)
        || row.integrity_hash.as_ref().is_some_and(|v| v.len() > 128)
    {
        return Err(invalid());
    }
    serde_json::to_vec(&(
        "fluxlock/file-catalog/v3",
        row.id,
        row.user_id,
        basename,
        row.file_size,
        &row.mime_type,
        &row.integrity_hash,
    ))
    .map_err(|_| invalid())
}
fn with_metadata_key<T>(
    row: &SecureFile,
    key: &SecureKey,
    call: impl FnOnce(&[u8], &[u8]) -> Result<T, String>,
) -> Result<T, String> {
    let context = aad(row)?;
    key.use_key(|master| {
        let subkey = secure_vault_crypto::derive_key_hkdf(
            master,
            Some(&context),
            b"fluxlock/file-catalog/v3/metadata",
            32,
        )
        .map_err(|_| invalid())?;
        call(subkey.expose_secret(), &context)
    })
}
pub fn read_metadata(row: &SecureFile, key: &SecureKey) -> Result<Metadata, String> {
    let Some(payload) = row.filename.strip_prefix(PREFIX) else {
        let filename =
            crate::crypto::decrypt_data_secure(&row.filename, key).map_err(|_| invalid())?;
        if !crate::commands::files::valid_export_name(&filename) {
            return Err(invalid());
        }
        return Ok(Metadata {
            filename,
            ciphertext_sha256: None,
        });
    };
    if payload.len() > 8192 {
        return Err(invalid());
    }
    let ciphertext = format!("{}{payload}", crate::crypto::V2_AAD_PREFIX);
    let clear = Zeroizing::new(with_metadata_key(row, key, |bytes, aad| {
        crate::crypto::decrypt_data_with_aad(&ciphertext, bytes, aad).map_err(|_| invalid())
    })?);
    let metadata: Metadata = serde_json::from_str(&clear).map_err(|_| invalid())?;
    if !crate::commands::files::valid_export_name(&metadata.filename)
        || !metadata.ciphertext_sha256.as_ref().is_some_and(|hash| {
            hash.len() == 64
                && hash
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
    {
        return Err(invalid());
    }
    Ok(metadata)
}
fn seal(
    row: &SecureFile,
    filename: &str,
    digest: String,
    key: &SecureKey,
) -> Result<String, String> {
    if !crate::commands::files::valid_export_name(filename) {
        return Err(invalid());
    }
    let clear = Zeroizing::new(
        serde_json::to_string(&Metadata {
            filename: filename.into(),
            ciphertext_sha256: Some(digest),
        })
        .map_err(|_| invalid())?,
    );
    let encrypted = with_metadata_key(row, key, |bytes, aad| {
        crate::crypto::encrypt_data_with_aad(&clear, bytes, aad).map_err(|_| invalid())
    })?;
    Ok(format!(
        "{PREFIX}{}",
        encrypted
            .strip_prefix(crate::crypto::V2_AAD_PREFIX)
            .ok_or_else(invalid)?
    ))
}
pub fn ciphertext_digest(path: &Path) -> Result<String, String> {
    let mut file = crate::backup_stream::open_source(path).map_err(|_| invalid())?;
    let mut digest = Sha256::new();
    let mut buf = [0; 65536];
    loop {
        let n = file.read(&mut buf).map_err(|_| invalid())?;
        if n == 0 {
            break;
        }
        digest.update(&buf[..n]);
    }
    Ok(hex::encode(digest.finalize()))
}
/// Called inside the same transaction as the new file and optional parent note.
pub async fn bind_in_transaction(
    connection: &mut sqlx::SqliteConnection,
    key: &SecureKey,
    id: i64,
    user: i64,
    filename: &str,
) -> Result<(), String> {
    let row: SecureFile = sqlx::query_as("SELECT * FROM secure_files WHERE id=? AND user_id=?")
        .bind(id)
        .bind(user)
        .fetch_one(&mut *connection)
        .await
        .map_err(|_| invalid())?;
    let path = row.file_path.clone();
    let digest = tokio::task::spawn_blocking(move || ciphertext_digest(Path::new(&path)))
        .await
        .map_err(|_| invalid())??;
    let metadata = seal(&row, filename, digest, key)?;
    sqlx::query("UPDATE secure_files SET filename=? WHERE id=? AND user_id=?")
        .bind(metadata)
        .bind(id)
        .bind(user)
        .execute(connection)
        .await
        .map_err(|_| invalid())?;
    Ok(())
}
pub async fn create(
    db: &Database,
    key: &SecureKey,
    user: i64,
    filename: &str,
    path: &str,
    size: i64,
    mime: Option<&str>,
    hash: Option<&str>,
) -> Result<i64, String> {
    let mut tx = db.pool.begin().await.map_err(|_| invalid())?;
    let id=sqlx::query("INSERT INTO secure_files(user_id,filename,file_path,file_size,mime_type,integrity_hash) VALUES(?,'',?,?,?,?)").bind(user).bind(path).bind(size).bind(mime).bind(hash).execute(&mut *tx).await.map_err(|_|invalid())?.last_insert_rowid();
    bind_in_transaction(&mut tx, key, id, user, filename).await?;
    tx.commit().await.map_err(|_| invalid())?;
    Ok(id)
}
struct HashReader<R> {
    inner: R,
    digest: Sha256,
}
impl<R: Read> Read for HashReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buffer)?;
        if n > 0 {
            self.digest.update(&buffer[..n]);
        }
        Ok(n)
    }
}
struct DualHashReader<R> {
    inner: R,
    sha256: Sha256,
    blake3: secure_vault_crypto::blake3::Hasher,
}
impl<R: Read> Read for DualHashReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buffer)?;
        if n > 0 {
            self.sha256.update(&buffer[..n]);
            self.blake3.update(&buffer[..n]);
        }
        Ok(n)
    }
}
fn hashes_equal(actual: &str, expected: &str) -> bool {
    actual.len() == expected.len() && bool::from(actual.as_bytes().ct_eq(expected.as_bytes()))
}
/// The same ciphertext bytes are hashed and decrypted; caller publishes only on success.
pub fn decrypt_into(
    row: &SecureFile,
    source: &Path,
    key: &SecureKey,
    output: &mut impl std::io::Write,
) -> Result<(), String> {
    let metadata = read_metadata(row, key)?;
    let file = crate::backup_stream::open_source(source).map_err(|_| invalid())?;
    decrypt_reader_bound(metadata, file, key, output).map(|_| ())
}
fn decrypt_reader_bound(
    metadata: Metadata,
    reader: impl Read,
    key: &SecureKey,
    output: &mut impl std::io::Write,
) -> Result<String, String> {
    let mut input = HashReader {
        inner: reader,
        digest: Sha256::new(),
    };
    {
        let mut buffered = BufReader::with_capacity(65536, &mut input);
        crate::commands::files::decrypt_reader(&mut buffered, key, output)?;
        if !buffered.fill_buf().map_err(|_| invalid())?.is_empty() {
            return Err(invalid());
        }
    }
    let actual_sha256 = hex::encode(input.digest.finalize());
    if metadata
        .ciphertext_sha256
        .as_deref()
        .is_some_and(|expected| !hashes_equal(&actual_sha256, expected))
    {
        return Err(invalid());
    }
    Ok(actual_sha256)
}
/// Verify the note manifest (`BLAKE3`) and catalog binding (`SHA-256`) in a single
/// constant-memory (`64 KiB`) streaming pass over one `O_NOFOLLOW` file handle.
pub fn decrypt_verified_note_into(
    row: &SecureFile,
    source: &Path,
    key: &SecureKey,
    output: &mut impl std::io::Write,
    expected_blake3: &str,
) -> Result<(), String> {
    let metadata = read_metadata(row, key)?;
    let file = crate::backup_stream::open_source(source).map_err(|_| invalid())?;
    let mut input = DualHashReader {
        inner: file,
        sha256: Sha256::new(),
        blake3: secure_vault_crypto::blake3::Hasher::new(),
    };
    {
        let mut buffered = BufReader::with_capacity(65536, &mut input);
        crate::commands::files::decrypt_reader(&mut buffered, key, output)?;
        if !buffered.fill_buf().map_err(|_| invalid())?.is_empty() {
            return Err(invalid());
        }
    }
    let actual_blake3 = hex::encode(input.blake3.finalize().as_bytes());
    if !hashes_equal(&actual_blake3, expected_blake3) {
        return Err(invalid());
    }
    let actual_sha256 = hex::encode(input.sha256.finalize());
    if metadata
        .ciphertext_sha256
        .as_deref()
        .is_some_and(|expected| !hashes_equal(&actual_sha256, expected))
    {
        return Err(invalid());
    }
    Ok(())
}

/// Check modern catalog entries against the staged files before publishing a restore.
pub async fn validate_restored(
    db: &Database,
    key: &SecureKey,
    staged_files: &Path,
) -> Result<(), String> {
    let bad:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM secure_files WHERE filename LIKE 'file3:%' AND (id<1 OR length(filename)>8192 OR length(CAST(file_path AS BLOB))>131072 OR length(mime_type)>256 OR length(integrity_hash)>128))")
        .fetch_one(&db.pool).await.map_err(|_|invalid())?;
    if bad {
        return Err(invalid());
    }
    let mut after = 0i64;
    loop {
        let rows:Vec<SecureFile>=sqlx::query_as("SELECT * FROM secure_files WHERE id>? AND filename LIKE 'file3:%' ORDER BY id LIMIT 32")
            .bind(after).fetch_all(&db.pool).await.map_err(|_|invalid())?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            after = row.id;
            let metadata = read_metadata(&row, key)?;
            let basename = row
                .file_path
                .rsplit(['/', '\\'])
                .next()
                .filter(|name| crate::backup_stream::safe_name(name))
                .ok_or_else(invalid)?;
            let path = staged_files.join(basename);
            let digest = tokio::task::spawn_blocking(move || ciphertext_digest(&path))
                .await
                .map_err(|_| invalid())??;
            if metadata.ciphertext_sha256.as_deref() != Some(digest.as_str()) {
                return Err(invalid());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use std::io::Write;

    #[tokio::test]
    async fn legacy_repair_fixes_stale_paths_and_sizes_without_changing_ciphertext_or_history() {
        let (dir, db, key, modern) = fixture().await;
        let files = dir.path().join("files");
        std::fs::create_dir(&files).unwrap();
        let bytes = b"synthetic legacy bytes preserved exactly";
        let mut ids = Vec::new();
        let mut originals = Vec::new();
        for format in 0..3 {
            let path = files.join(format!("legacy-{format}.enc"));
            let encoded = if format == 0 {
                key.use_key(|k| {
                    let encrypted =
                        secure_vault_crypto::crypto::aes_gcm::encrypt_aes_gcm(bytes, k).unwrap();
                    Ok::<_, String>(
                        base64::engine::general_purpose::STANDARD
                            .encode([encrypted.nonce, encrypted.ciphertext].concat()),
                    )
                })
                .unwrap()
            } else if format == 1 {
                crate::crypto::encrypt_data_bytes_secure(bytes, &key).unwrap()
            } else {
                String::new()
            };
            if format == 2 {
                let mut output = std::fs::File::create(&path).unwrap();
                crate::crypto::encrypt_file_stream_with_hash(
                    &key,
                    &mut std::io::Cursor::new(bytes),
                    &mut output,
                    0,
                )
                .unwrap();
                output.flush().unwrap();
            } else {
                std::fs::write(&path, encoded).unwrap();
            }
            let name = crate::crypto::encrypt_data_secure("legacy.bin", &key).unwrap();
            let stale = format!("/obsolete/device/legacy-{format}.enc");
            ids.push(
                db.create_secure_file(1, &name, &stale, 7, None, None)
                    .await
                    .unwrap(),
            );
            originals.push(std::fs::read(path).unwrap());
        }
        let history: Vec<(String, String)> =
            sqlx::query_as("SELECT op_id,source_snapshot FROM sync_oplog ORDER BY id")
                .fetch_all(&db.pool)
                .await
                .unwrap();
        sqlx::query("UPDATE sync_entities SET conflict_reason='Document ancien : taille historique incohérente. Vérifiez ce document.' WHERE entity_type='secure_files' AND local_id=?").bind(ids[0]).execute(&db.pool).await.unwrap();
        assert_eq!(
            repair_legacy_documents(&db, &key, 1, &files).await.unwrap(),
            3
        );
        let state = crate::vault::tests::state();
        *state.data_dir.lock().await = Some(dir.path().to_owned());
        for (index, id) in ids.into_iter().enumerate() {
            let row = db.get_secure_file(id, 1).await.unwrap().unwrap();
            assert!(row.filename.starts_with(PREFIX));
            assert_eq!(row.file_size, bytes.len() as i64);
            let path = crate::commands::files::encrypted_file_path(&state, &row.file_path)
                .await
                .unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), originals[index]);
            let mut clear = Vec::new();
            decrypt_into(&row, &path, &key, &mut clear).unwrap();
            assert_eq!(clear, bytes);
        }
        assert_eq!(
            db.get_secure_file(modern.id, 1)
                .await
                .unwrap()
                .unwrap()
                .filename,
            modern.filename
        );
        for (id, snapshot) in history {
            let retained: String =
                sqlx::query_scalar("SELECT source_snapshot FROM sync_oplog WHERE op_id=?")
                    .bind(id)
                    .fetch_one(&db.pool)
                    .await
                    .unwrap();
            assert_eq!(snapshot, retained);
        }
        assert_eq!(
            repair_legacy_documents(&db, &key, 1, &files).await.unwrap(),
            0
        );
        let warnings: i64 = sqlx::query_scalar("SELECT count(*) FROM sync_entities WHERE conflict_reason LIKE 'Document ancien : taille historique incohérente.%'").fetch_one(&db.pool).await.unwrap();
        assert_eq!(warnings, 0);
    }

    #[tokio::test]
    async fn legacy_repair_wrong_key_and_later_corruption_roll_back_every_catalog_change() {
        let (dir, db, key, row) = fixture().await;
        let legacy_name = crate::crypto::encrypt_data_secure("legacy.bin", &key).unwrap();
        sqlx::query("UPDATE secure_files SET filename=? WHERE id=?")
            .bind(&legacy_name)
            .bind(row.id)
            .execute(&db.pool)
            .await
            .unwrap();
        let corrupt = dir.path().join("corrupt.enc");
        std::fs::write(&corrupt, "v2:invalid").unwrap();
        db.create_secure_file(1, &legacy_name, corrupt.to_str().unwrap(), 8, None, None)
            .await
            .unwrap();
        let before: Vec<(i64, String, String, i64)> =
            sqlx::query_as("SELECT id,filename,file_path,file_size FROM secure_files ORDER BY id")
                .fetch_all(&db.pool)
                .await
                .unwrap();
        let events: i64 = sqlx::query_scalar("SELECT count(*) FROM sync_oplog")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        for candidate in [&SecureKey::from_slice(&[98; 32]), &key] {
            assert!(repair_legacy_documents(&db, candidate, 1, dir.path())
                .await
                .is_err());
            let after: Vec<(i64, String, String, i64)> = sqlx::query_as(
                "SELECT id,filename,file_path,file_size FROM secure_files ORDER BY id",
            )
            .fetch_all(&db.pool)
            .await
            .unwrap();
            assert_eq!(before, after);
            let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sync_oplog")
                .fetch_one(&db.pool)
                .await
                .unwrap();
            assert_eq!(events, count);
        }
        assert!(std::path::Path::new(&row.file_path).is_file());
    }

    #[tokio::test]
    async fn legacy_repair_never_follows_external_paths_or_symlinks_or_invents_missing_content() {
        let (dir, db, key, row) = fixture().await;
        let files = dir.path().join("files");
        std::fs::create_dir(&files).unwrap();
        let legacy = crate::crypto::encrypt_data_secure("legacy.bin", &key).unwrap();
        let mut paths = vec![row.file_path.clone(), "/obsolete/missing.enc".to_owned()];
        #[cfg(unix)]
        {
            let link = files.join("linked.senc");
            std::os::unix::fs::symlink(&row.file_path, &link).unwrap();
            paths.push(link.to_str().unwrap().to_owned());
        }
        let original = std::fs::read(&row.file_path).unwrap();
        for path in paths {
            sqlx::query("UPDATE secure_files SET filename=?,file_path=? WHERE id=?")
                .bind(&legacy)
                .bind(&path)
                .bind(row.id)
                .execute(&db.pool)
                .await
                .unwrap();
            assert!(repair_legacy_documents(&db, &key, 1, &files).await.is_err());
            let after = db.get_secure_file(row.id, 1).await.unwrap().unwrap();
            assert_eq!(after.filename, legacy);
            assert_eq!(after.file_path, path);
            assert_eq!(std::fs::read(&row.file_path).unwrap(), original);
        }
    }
    #[tokio::test]
    async fn restore_accepts_windows_and_unix_paths_with_the_same_bound_basename() {
        let (dir, db, key, mut row) = fixture().await;
        let basename = Path::new(&row.file_path)
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        row.file_path = format!("C:\\Users\\synthetic\\files\\{basename}");
        assert_eq!(read_metadata(&row, &key).unwrap().filename, "original.txt");
        sqlx::query("UPDATE secure_files SET file_path=? WHERE id=?")
            .bind(&row.file_path)
            .bind(row.id)
            .execute(&db.pool)
            .await
            .unwrap();
        validate_restored(&db, &key, dir.path()).await.unwrap();
        row.file_path = "C:\\Users\\synthetic\\files\\different.senc".into();
        assert!(read_metadata(&row, &key).is_err());
    }
    async fn fixture() -> (tempfile::TempDir, Database, SecureKey, SecureFile) {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::new(&dir.path().join("test.db")).await.unwrap();
        db.initialize().await.unwrap();
        db.create_user(
            "fixture",
            "fixture@example.test",
            "unused-hash",
            "unused-salt",
        )
        .await
        .unwrap();
        let key = SecureKey::from_slice(&[17; 32]);
        let path = dir.path().join("blob.senc");
        let mut source = std::io::Cursor::new(b"first synthetic document");
        let mut output = std::fs::File::create(&path).unwrap();
        crate::crypto::encrypt_file_stream_with_hash(&key, &mut source, &mut output, 0).unwrap();
        drop(output);
        let id = create(
            &db,
            &key,
            1,
            "original.txt",
            path.to_str().unwrap(),
            24,
            Some("text/plain"),
            None,
        )
        .await
        .unwrap();
        let row = db.get_secure_file(id, 1).await.unwrap().unwrap();
        (dir, db, key, row)
    }
    #[tokio::test]
    async fn catalog_binds_record_owner_filename_path_size_and_metadata() {
        let (_dir, _db, key, row) = fixture().await;
        assert_eq!(read_metadata(&row, &key).unwrap().filename, "original.txt");
        for field in 0..7 {
            let mut altered = row.clone();
            match field {
                0 => altered.id += 1,
                1 => altered.user_id += 1,
                2 => altered.file_path.push_str("-other"),
                3 => altered.file_size += 1,
                4 => altered.mime_type = Some("other/type".into()),
                5 => altered.integrity_hash = Some("f".repeat(64)),
                _ => altered.filename = altered.filename.strip_prefix(PREFIX).unwrap().into(),
            }
            assert!(
                read_metadata(&altered, &key).is_err(),
                "accepted altered document binding {field}"
            );
        }
        let mut relocated = row.clone();
        relocated.file_path = format!(
            "/synthetic/restored/{}",
            Path::new(&row.file_path)
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
        );
        assert!(read_metadata(&relocated, &key).is_ok());
    }
    #[tokio::test]
    async fn valid_whole_ciphertext_substitution_and_truncation_never_publish_plaintext() {
        let (dir, _db, key, row) = fixture().await;
        let replacement = dir.path().join("other.senc");
        let mut output = std::fs::File::create(&replacement).unwrap();
        crate::crypto::encrypt_file_stream_with_hash(
            &key,
            &mut std::io::Cursor::new(b"wrong synthetic document"),
            &mut output,
            0,
        )
        .unwrap();
        drop(output);
        // Positive attack control: both ciphertexts legitimately authenticate under the vault key.
        let mut plain = Vec::new();
        crate::commands::files::decrypt_into(&replacement, &key, &mut plain).unwrap();
        assert_eq!(plain, b"wrong synthetic document");
        let destination = dir.path().join("export.txt");
        let result = crate::commands::files::publish_new_file(&destination, |out| {
            decrypt_into(&row, &replacement, &key, out)
        });
        assert!(result.is_err());
        assert!(!destination.exists());
        let original = std::fs::read(&row.file_path).unwrap();
        std::fs::write(&replacement, &original[..original.len() - 1]).unwrap();
        assert!(
            crate::commands::files::publish_new_file(&destination, |out| decrypt_into(
                &row,
                &replacement,
                &key,
                out
            ))
            .is_err()
        );
        assert!(!destination.exists());
        assert_eq!(
            std::fs::read_dir(dir.path())
                .unwrap()
                .filter_map(Result::ok)
                .filter(|f| f.file_name().to_string_lossy().starts_with(".tmp"))
                .count(),
            0
        );
        let mut valid = Vec::new();
        decrypt_into(&row, Path::new(&row.file_path), &key, &mut valid).unwrap();
        assert_eq!(valid, b"first synthetic document");
    }
    #[tokio::test]
    async fn legacy_names_remain_readable_but_are_explicitly_unbound_and_bad_names_fail() {
        let (_dir, _db, key, mut row) = fixture().await;
        row.filename = crate::crypto::encrypt_data_secure("legacy.txt", &key).unwrap();
        let meta = read_metadata(&row, &key).unwrap();
        assert_eq!(meta.filename, "legacy.txt");
        assert!(meta.ciphertext_sha256.is_none());
        row.filename = crate::crypto::encrypt_data_secure("../invalid.txt", &key).unwrap();
        assert!(read_metadata(&row, &key).is_err());
        row.filename = "corrupt".into();
        assert!(read_metadata(&row, &key).is_err());
    }
    #[tokio::test]
    async fn metadata_write_failure_rolls_back_catalog_insertion() {
        let (_dir, db, key, row) = fixture().await;
        sqlx::query("CREATE TRIGGER fail_metadata BEFORE UPDATE ON secure_files BEGIN SELECT RAISE(ABORT,'synthetic disk error'); END").execute(&db.pool).await.unwrap();
        assert!(
            create(&db, &key, 1, "second.txt", &row.file_path, 24, None, None)
                .await
                .is_err()
        );
        assert_eq!(db.get_secure_files(1).await.unwrap().len(), 1);
    }
}
