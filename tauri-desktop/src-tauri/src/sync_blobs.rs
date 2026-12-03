//! Bounded plaintext channels, encrypted per-version chunk retention, and native
//! SENC materialization. No plaintext temporary file and no total-file quota.
use crate::{
    database::{Database, SecureFile},
    secure_key::SecureKey,
    sync_journal::{err, sql},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use tokio::sync::mpsc;
use zeroize::Zeroizing;
pub(crate) const BLOCK: usize = 65536;
pub(crate) enum Piece {
    Data(Zeroizing<Vec<u8>>),
    End,
    Error(String),
}
pub(crate) struct Stream {
    pub rx: mpsc::Receiver<Piece>,
    pub task: tokio::task::JoinHandle<()>,
}
fn copy_key(key: &SecureKey) -> SecureKey {
    key.use_key(|k| Ok::<_, String>(SecureKey::from_slice(k)))
        .expect("copying an owned key")
}
fn chunk_key(key: &SecureKey, id: &str, index: i64) -> Result<SecureKey, String> {
    key.use_key(|k| {
        secure_vault_crypto::derive_key_hkdf(
            k,
            None,
            format!("fluxlock/personnel-sync/blob/1/{id}/{index}").as_bytes(),
            32,
        )
        .map(|v| SecureKey::from_slice(v.expose_secret()))
        .map_err(|_| err())
    })
}
pub(crate) fn source_path(root: &Path, raw: &Value) -> Result<PathBuf, String> {
    let path = raw["file_path"].as_str().ok_or_else(err)?;
    let name = path
        .rsplit(['/', '\\'])
        .next()
        .filter(|n| crate::backup_stream::safe_name(n))
        .ok_or_else(err)?;
    let path = root.join(name);
    let meta =
        std::fs::symlink_metadata(&path).map_err(|_| "Fichier historique absent du coffre")?;
    if !meta.is_file() {
        return Err(err());
    }
    Ok(path)
}
pub(crate) struct CancelWork(pub std::sync::Arc<std::sync::atomic::AtomicBool>);
impl CancelWork {
    pub fn new() -> Self {
        Self(std::sync::Arc::new(std::sync::atomic::AtomicBool::new(
            false,
        )))
    }
}
impl Drop for CancelWork {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
}
struct Producer(tokio::task::JoinHandle<()>);
impl Drop for Producer {
    fn drop(&mut self) {
        self.0.abort();
    }
}
pub(crate) fn native_hash(
    raw: &Value,
    key: &SecureKey,
    root: &Path,
    cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<(String, u64), String> {
    struct Sink {
        hash: Sha256,
        legacy_hash: secure_vault_crypto::blake3::Hasher,
        size: u64,
        cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }
    impl Write for Sink {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            if self.cancelled.load(std::sync::atomic::Ordering::Acquire) {
                return Err(io::Error::other("Sync cancelled"));
            }
            self.hash.update(b);
            self.legacy_hash.update(b);
            self.size = self
                .size
                .checked_add(b.len() as u64)
                .ok_or_else(|| io::Error::other("File too large"))?;
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let file: SecureFile = serde_json::from_value(raw.clone()).map_err(|_| err())?;
    let path = source_path(root, raw)?;
    let mut sink = Sink {
        hash: Sha256::new(),
        legacy_hash: secure_vault_crypto::blake3::Hasher::new(),
        size: 0,
        cancelled,
    };
    crate::file_catalog::decrypt_into(&file, &path, key, &mut sink)?;
    if file
        .integrity_hash
        .as_ref()
        .is_some_and(|expected| expected != &hex::encode(sink.legacy_hash.finalize().as_bytes()))
    {
        return Err("Synchronisation : empreinte historique du document incohérente".into());
    }
    // Old catalog sizes were not authenticated. Replicate exactly the bytes
    // authenticated above, rather than treating that size as a protocol version
    // failure. Bound file3 metadata still requires an exact size match.
    if i64::try_from(sink.size).ok() != Some(file.file_size)
        && crate::file_catalog::read_metadata(&file, key)?
            .ciphertext_sha256
            .is_some()
    {
        return Err("Synchronisation : taille du document lié incohérente".into());
    }
    Ok((hex::encode(sink.hash.finalize()), sink.size))
}
struct ChannelWriter(mpsc::Sender<Piece>);
impl Write for ChannelWriter {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        for block in b.chunks(BLOCK) {
            self.0
                .blocking_send(Piece::Data(Zeroizing::new(block.to_vec())))
                .map_err(|_| io::Error::other("Sync cancelled"))?;
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
pub(crate) async fn start(
    db: &Database,
    id: &str,
    raw: &Value,
    key: &SecureKey,
    root: &Path,
) -> Result<Stream, String> {
    let mut actual = id.to_owned();
    let mut visited = std::collections::HashSet::new();
    loop {
        if !visited.insert(actual.clone()) {
            return Err(err());
        }
        let previous: Option<String> =
            sqlx::query_scalar("SELECT source_op FROM sync_blob_sources WHERE op_id=?")
                .bind(&actual)
                .fetch_optional(&db.pool)
                .await
                .map_err(sql)?;
        match previous {
            Some(previous) if previous != actual => actual = previous,
            Some(_) => return Err(err()),
            None => break,
        }
    }
    let has_chunks: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sync_blob_chunks WHERE op_id=?)")
            .bind(&actual)
            .fetch_one(&db.pool)
            .await
            .map_err(sql)?;
    let (tx, rx) = mpsc::channel(2);
    let key = copy_key(key);
    let task = if has_chunks || raw["file_path"].is_null() {
        let pool = db.pool.clone();
        tokio::spawn(async move {
            let result=async{
                let mut index=0i64;
                loop{
                    let row:Option<(i64,String)>=sqlx::query_as("SELECT size,ciphertext FROM sync_blob_chunks WHERE op_id=? AND chunk_index=?").bind(&actual).bind(index).fetch_optional(&pool).await.map_err(sql)?;
                    let Some((size,cipher))=row else{break;};
                    let sub=chunk_key(&key,&actual,index)?;
                    let bytes=Zeroizing::new(crate::crypto::decrypt_data_bytes_secure(&cipher,&sub).map_err(|_|err())?);
                    if size<0 || bytes.len()!=size as usize || bytes.len()>BLOCK{return Err(err());}
                    tx.send(Piece::Data(bytes)).await.map_err(|_|err())?;index+=1;
                }
                Ok::<_,String>(())
            }.await;
            let message = match result {
                Ok(()) => Piece::End,
                Err(e) => Piece::Error(e),
            };
            let _ = tx.send(message).await;
        })
    } else {
        let raw = raw.clone();
        let root = root.to_owned();
        tokio::task::spawn_blocking(move || {
            let result = (|| {
                let file: SecureFile = serde_json::from_value(raw.clone()).map_err(|_| err())?;
                crate::file_catalog::decrypt_into(
                    &file,
                    &source_path(&root, &raw)?,
                    &key,
                    &mut ChannelWriter(tx.clone()),
                )
            })();
            let _ = tx.blocking_send(match result {
                Ok(()) => Piece::End,
                Err(e) => Piece::Error(e),
            });
        })
    };
    Ok(Stream { rx, task })
}
pub(crate) async fn save_chunk(
    db: &Database,
    id: &str,
    index: i64,
    bytes: &[u8],
    key: &SecureKey,
) -> Result<(), String> {
    if index < 0 || bytes.is_empty() || bytes.len() > BLOCK {
        return Err(err());
    }
    let sub = chunk_key(key, id, index)?;
    let cipher = crate::crypto::encrypt_data_bytes_secure(bytes, &sub).map_err(|_| err())?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sync_blob_chunks WHERE op_id=?")
        .bind(id)
        .fetch_one(&db.pool)
        .await
        .map_err(sql)?;
    if count != index {
        return Err("Position de reprise du fichier invalide".into());
    }
    sqlx::query("INSERT INTO sync_blob_chunks VALUES(?,?,?,?)")
        .bind(id)
        .bind(index)
        .bind(bytes.len() as i64)
        .bind(cipher)
        .execute(&db.pool)
        .await
        .map_err(sql)?;
    Ok(())
}
pub(crate) async fn verify(
    db: &Database,
    id: &str,
    key: &SecureKey,
    size: u64,
    hash: &str,
) -> Result<(), String> {
    let mut stream = start(db, id, &Value::Null, key, Path::new(".")).await?;
    let mut digest = Sha256::new();
    let mut total = 0u64;
    let result = async {
        while let Some(piece) = stream.rx.recv().await {
            match piece {
                Piece::Data(bytes) => {
                    total = total.checked_add(bytes.len() as u64).ok_or_else(err)?;
                    if total > size {
                        return Err(err());
                    }
                    digest.update(&*bytes)
                }
                Piece::End => {
                    if total != size || hex::encode(digest.finalize()) != hash {
                        return Err(err());
                    }
                    return Ok(());
                }
                Piece::Error(e) => return Err(e),
            }
        }
        Err(err())
    }
    .await;
    drop(stream.rx);
    stream.task.await.map_err(|_| err())?;
    result
}
struct Reader {
    rx: mpsc::Receiver<Piece>,
    current: Zeroizing<Vec<u8>>,
    offset: usize,
    ended: bool,
}
impl Read for Reader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.offset == self.current.len() {
            if self.ended {
                return Ok(0);
            }
            match self.rx.blocking_recv() {
                Some(Piece::Data(bytes)) => {
                    self.current = bytes;
                    self.offset = 0;
                }
                Some(Piece::End) => {
                    self.ended = true;
                    return Ok(0);
                }
                Some(Piece::Error(e)) => return Err(io::Error::other(e)),
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Sync cancelled",
                    ))
                }
            }
        }
        let n = out.len().min(self.current.len() - self.offset);
        out[..n].copy_from_slice(&self.current[self.offset..self.offset + n]);
        self.offset += n;
        Ok(n)
    }
}
pub(crate) struct Prepared {
    pub path: PathBuf,
    pub committed: bool,
}
impl Drop for Prepared {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}
pub(crate) async fn materialize(
    db: &Database,
    id: &str,
    key: &SecureKey,
    root: &Path,
    size: u64,
    hash: &str,
) -> Result<Prepared, String> {
    verify(db, id, key, size, hash).await?;
    std::fs::create_dir_all(root).map_err(|e| e.to_string())?;
    let stream = start(db, id, &Value::Null, key, root).await?;
    let mut producer = Producer(stream.task);
    let target = root.join(format!("sync-{}.senc", uuid::Uuid::new_v4()));
    let key = copy_key(key);
    let result = tokio::task::spawn_blocking(move || {
        let mut reader = Reader {
            rx: stream.rx,
            current: Zeroizing::new(Vec::new()),
            offset: 0,
            ended: false,
        };
        let prepared = Prepared {
            path: target.clone(),
            committed: false,
        };
        let count = key.use_key(|k| {
            crate::commands::files::publish_new_file(&target, |out| {
                secure_vault_crypto::encrypt_stream(
                    k.try_into().map_err(|_| err())?,
                    &mut reader,
                    out,
                    BLOCK,
                )
                .map_err(|_| err())
            })
        })?;
        if count != size {
            return Err(err());
        }
        Ok::<_, String>(prepared)
    })
    .await
    .map_err(|_| err())?;
    (&mut producer.0).await.map_err(|_| err())?;
    result
}
