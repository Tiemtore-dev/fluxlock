//! Binary backup v3: bounded header, then independently authenticated SENC v2
//! entries. Total archive size is not capped. Never publish a partial restore.
use super::backup_manager::BackupMetadata;
use crate::secure_key::SecureKey;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use secure_vault_crypto::crypto::stream_cipher::{
    decrypt_stream, encrypt_stream, SENC_HEADER_SIZE,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
};
const MAGIC: &[u8; 8] = b"FLUXBK03";
const CHUNK: u64 = 65_536;
const HEADER_MAX: usize = 65_536;
fn invalid() -> String {
    "Archive de sauvegarde altérée, incomplète ou incompatible".into()
}
fn io(e: std::io::Error) -> String {
    format!("Erreur de lecture/écriture de sauvegarde : {e}")
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    format: String,
    metadata: BackupMetadata,
    salt: String,
    kdf: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    header: Header,
    mac: String,
}
fn config(name: &str) -> Result<secure_vault_crypto::key_derivation::argon2::Argon2Config, String> {
    use secure_vault_crypto::key_derivation::argon2::Argon2Config;
    match name {
        "argon2id-m65536-t3-p4" => Ok(Argon2Config {
            memory_cost: 65536,
            time_cost: 3,
            parallelism: 4,
            output_len: 32,
        }),
        "argon2id-m19456-t4-p2" => Ok(Argon2Config {
            memory_cost: 19456,
            time_cost: 4,
            parallelism: 2,
            output_len: 32,
        }),
        _ => Err(invalid()),
    }
}
fn header_bytes(h: &Header) -> Result<Vec<u8>, String> {
    serde_json::to_vec(h).map_err(|_| invalid())
}
fn key(h: &Header, password: &str) -> Result<SecureKey, String> {
    if h.format != "fluxlock/backup/3" {
        return Err(invalid());
    }
    let salt = STANDARD.decode(&h.salt).map_err(|_| invalid())?;
    if salt.len() != 32 || STANDARD.encode(&salt) != h.salt {
        return Err(invalid());
    }
    crate::crypto::derive_key_with_config(password, &salt, &config(&h.kdf)?).map_err(|_| invalid())
}
fn mac(h: &Header, key: &SecureKey) -> Result<String, String> {
    let bytes = header_bytes(h)?;
    key.use_key(|k| {
        let k: &[u8; 32] = k.try_into().map_err(|_| invalid())?;
        secure_vault_crypto::compute_header_mac(k, &bytes)
            .map(|m| STANDARD.encode(m))
            .map_err(|_| invalid())
    })
}
fn read_header(r: &mut impl Read) -> Result<Envelope, String> {
    let mut magic = [0; 8];
    r.read_exact(&mut magic).map_err(io)?;
    if &magic != MAGIC {
        return Err(invalid());
    }
    let mut len = [0; 4];
    r.read_exact(&mut len).map_err(io)?;
    let len = u32::from_le_bytes(len) as usize;
    if len == 0 || len > HEADER_MAX {
        return Err(invalid());
    }
    let mut bytes = vec![0; len];
    r.read_exact(&mut bytes).map_err(io)?;
    let envelope: Envelope = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    // Validate parameters before any expensive KDF, including metadata previews.
    config(&envelope.header.kdf)?;
    if envelope.header.format != "fluxlock/backup/3" {
        return Err(invalid());
    }
    Ok(envelope)
}
pub fn is_stream(path: &Path) -> Result<bool, String> {
    let mut f = open_source(path)?;
    let mut magic = [0; 8];
    let n = f.read(&mut magic).map_err(io)?;
    Ok(n == 8 && &magic == MAGIC)
}
pub fn metadata(path: &Path) -> Result<BackupMetadata, String> {
    Ok(read_header(&mut open_source(path)?)?.header.metadata)
}
pub(crate) fn safe_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && matches!(stem.as_bytes()[3], b'1'..=b'9'));
    !reserved
        && !name.ends_with(['.', ' '])
        && !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('.')
        && !name.contains("..")
        && !name.contains(['/', '\\', ':'])
        && !name.chars().any(char::is_control)
}
pub fn open_source(path: &Path) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path).map_err(io)?;
    if !file.metadata().map_err(io)?.is_file() {
        return Err("Un fichier ordinaire est requis".into());
    }
    Ok(file)
}
fn create_private(path: &Path) -> Result<File, String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).map_err(io)
}
fn encrypted_size(size: u64) -> Result<u64, String> {
    let chunks = size / CHUNK + u64::from(size % CHUNK != 0);
    let chunks = chunks.max(1);
    // SENC nonce counter exhaustion is a cryptographic bound, not a storage quota.
    if chunks > u64::from(u32::MAX) {
        return Err("Compteur cryptographique SENC épuisé".into());
    }
    size.checked_add(chunks.checked_mul(21).ok_or_else(invalid)?)
        .and_then(|n| n.checked_add(SENC_HEADER_SIZE as u64))
        .ok_or_else(invalid)
}
fn entry_key(
    key: &SecureKey,
    header: &Header,
    index: u64,
    name: &str,
    size: u64,
) -> Result<SecureKey, String> {
    let context = serde_json::to_vec(&(
        "fluxlock/backup/3/entry",
        header_bytes(header)?,
        index,
        name,
        size,
    ))
    .map_err(|_| invalid())?;
    key.use_key(|master| {
        secure_vault_crypto::derive_key_hkdf(master, None, &context, 32)
            .map(|k| SecureKey::new(k.expose_secret().to_vec()))
            .map_err(|_| invalid())
    })
}
fn write_entry(
    out: &mut impl Write,
    source: &Path,
    name: &str,
    index: u64,
    h: &Header,
    key: &SecureKey,
) -> Result<(), String> {
    if !safe_name(name) {
        return Err("Nom de fichier invalide dans la sauvegarde".into());
    }
    let file = open_source(source)?;
    let size = file.metadata().map_err(io)?.len();
    let encrypted = encrypted_size(size)?;
    out.write_all(&(name.len() as u16).to_le_bytes())
        .map_err(io)?;
    out.write_all(name.as_bytes()).map_err(io)?;
    out.write_all(&size.to_le_bytes()).map_err(io)?;
    out.write_all(&encrypted.to_le_bytes()).map_err(io)?;
    let subkey = entry_key(key, h, index, name, size)?;
    let mut input = file.take(size);
    let count = subkey.use_key(|k| {
        encrypt_stream(
            k.try_into().map_err(|_| invalid())?,
            &mut input,
            out,
            CHUNK as usize,
        )
        .map_err(|_| invalid())
    })?;
    if count != size || input.limit() != 0 {
        return Err("Le fichier a changé pendant la sauvegarde".into());
    }
    Ok(())
}
pub(crate) fn stored_file(entry: &fs::DirEntry) -> Result<bool, String> {
    let name = entry.file_name();
    let name = name.to_str().ok_or_else(invalid)?;
    if name.starts_with('.') || super::backup_manager::is_legacy_file_metadata(name) {
        return Ok(false);
    }
    if !entry.file_type().map_err(io)?.is_file() {
        return Err("Entrée non régulière dans le dossier des fichiers".into());
    }
    if !safe_name(name) {
        return Err(invalid());
    }
    Ok(true)
}
pub fn file_count(dir: &Path) -> Result<usize, String> {
    if !dir.exists() {
        return Ok(0);
    }
    let mut count = 0usize;
    for entry in fs::read_dir(dir).map_err(io)? {
        if stored_file(&entry.map_err(io)?)? {
            count = count.checked_add(1).ok_or_else(invalid)?;
        }
    }
    Ok(count)
}
#[cfg(test)]
pub fn write(
    snapshot: &Path, files: &Path, password: &str, metadata: BackupMetadata, out: &mut impl Write,
) -> Result<(), String> {
    write_secret(snapshot, files, zeroize::Zeroizing::new(password.to_owned()), metadata, out)
}

pub fn write_secret(
    snapshot: &Path,
    files: &Path,
    password: zeroize::Zeroizing<String>,
    metadata: BackupMetadata,
    out: &mut impl Write,
) -> Result<(), String> {
    let h = Header {
        format: "fluxlock/backup/3".into(),
        metadata,
        salt: STANDARD.encode(crate::crypto::generate_salt()),
        kdf: if cfg!(target_os = "android") {
            "argon2id-m19456-t4-p2"
        } else {
            "argon2id-m65536-t3-p4"
        }
        .into(),
    };
    let key = key(&h, &password)?;
    drop(password); // KDF complete: retain only the protected derived key.
    let e = Envelope {
        mac: mac(&h, &key)?,
        header: h,
    };
    let bytes = serde_json::to_vec(&e).map_err(|_| invalid())?;
    if bytes.len() > HEADER_MAX {
        return Err("Métadonnées de sauvegarde trop longues".into());
    }
    out.write_all(MAGIC).map_err(io)?;
    out.write_all(&(bytes.len() as u32).to_le_bytes())
        .map_err(io)?;
    out.write_all(&bytes).map_err(io)?;
    write_entry(out, snapshot, "sv.db", 0, &e.header, &key)?;
    // The private snapshot is erased immediately after its entry is encrypted,
    // before processing attachments or publishing the archive.
    crate::sensitive_temp::erase(snapshot).map_err(io)?;
    let mut count = 0usize;
    if files.exists() {
        for entry in fs::read_dir(files).map_err(io)? {
            let entry = entry.map_err(io)?;
            if !stored_file(&entry)? {
                continue;
            }
            count = count.checked_add(1).ok_or_else(invalid)?;
            write_entry(
                out,
                &entry.path(),
                entry.file_name().to_str().ok_or_else(invalid)?,
                count as u64,
                &e.header,
                &key,
            )?;
        }
    }
    if count != e.header.metadata.file_count {
        return Err("Les fichiers ont changé pendant la sauvegarde".into());
    }
    out.flush().map_err(io)
}
pub fn extract(
    path: &Path,
    password: &str,
    database: &Path,
    files: &Path,
) -> Result<BackupMetadata, String> {
    let mut input = std::io::BufReader::new(open_source(path)?);
    let e = read_header(&mut input)?;
    let h = e.header;
    let key = key(&h, password)?;
    let expected = STANDARD.decode(&e.mac).map_err(|_| invalid())?;
    let tag: &[u8; 32] = expected.as_slice().try_into().map_err(|_| invalid())?;
    key.use_key(|k| {
        secure_vault_crypto::verify_header_mac(
            k.try_into().map_err(|_| invalid())?,
            &header_bytes(&h)?,
            tag,
        )
        .map_err(|_| invalid())
    })?;
    for index in 0..=h.metadata.file_count {
        let mut len = [0; 2];
        input.read_exact(&mut len).map_err(io)?;
        let len = u16::from_le_bytes(len) as usize;
        if len == 0 || len > 255 {
            return Err(invalid());
        }
        let mut name = vec![0; len];
        input.read_exact(&mut name).map_err(io)?;
        let name = std::str::from_utf8(&name).map_err(|_| invalid())?;
        if !safe_name(name) || (index == 0 && name != "sv.db") {
            return Err("Nom de fichier invalide dans la sauvegarde".into());
        }
        let mut size = [0; 8];
        input.read_exact(&mut size).map_err(io)?;
        let size = u64::from_le_bytes(size);
        let mut ct = [0; 8];
        input.read_exact(&mut ct).map_err(io)?;
        let ct = u64::from_le_bytes(ct);
        if ct != encrypted_size(size)? {
            return Err(invalid());
        }
        let target = if index == 0 {
            database.to_path_buf()
        } else {
            files.join(name)
        };
        let mut output = create_private(&target)?;
        let subkey = entry_key(&key, &h, index as u64, name, size)?;
        let mut frame = (&mut input).take(ct);
        let count = subkey.use_key(|k| {
            decrypt_stream(
                k.try_into().map_err(|_| invalid())?,
                &mut frame,
                &mut output,
            )
            .map_err(|_| invalid())
        })?;
        if frame.limit() != 0 || count != size {
            return Err(invalid());
        }
        output.sync_all().map_err(io)?;
    }
    let mut extra = [0];
    if input.read(&mut extra).map_err(io)? != 0 {
        return Err(invalid());
    }
    Ok(h.metadata)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn meta(count: usize) -> BackupMetadata {
        BackupMetadata {
            version: "test".into(),
            created_at: "2026-11-27".into(),
            username: "synthetic".into(),
            device_name: "test".into(),
            file_count: count,
            password_count: 1,
            vault_id: None,
            vault_name: None,
        }
    }
    fn fixture() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let files = dir.path().join("files");
        fs::create_dir(&files).unwrap();
        fs::write(dir.path().join("source.db"), b"synthetic database").unwrap();
        fs::write(files.join("first.enc"), b"first encrypted payload").unwrap();
        fs::write(files.join("second.enc"), b"second encrypted payload").unwrap();
        (dir, files)
    }
    #[test]
    fn portable_names_reject_device_names_and_traversal() {
        for name in [
            "../file", "a/b", "a\\b", "CON", "con.txt", "LPT1.enc", "NUL", "name.", "name ",
            "C:device", ".hidden",
        ] {
            assert!(!safe_name(name), "{name}");
        }
        for name in ["sv.db", "file.enc", "document-é.enc"] {
            assert!(safe_name(name));
        }
    }
    #[test]
    fn stream_frames_bind_header_name_order_size_and_reject_truncation() {
        use std::io::{Cursor, Seek, SeekFrom};
        let (dir, files) = fixture();
        let mut archive = Vec::new();
        write(
            &dir.path().join("source.db"),
            &files,
            "synthetic password",
            meta(2),
            &mut archive,
        )
        .unwrap();
        let path = dir.path().join("archive.svbackup");
        fs::write(&path, &archive).unwrap();
        let mut c = Cursor::new(&archive);
        let _ = read_header(&mut c).unwrap();
        let header_end = c.position() as usize;
        let mut frames = vec![];
        for _ in 0..3 {
            let start = c.position() as usize;
            let mut len = [0; 2];
            c.read_exact(&mut len).unwrap();
            c.seek(SeekFrom::Current(i64::from(u16::from_le_bytes(len)) + 8))
                .unwrap();
            let mut ct = [0; 8];
            c.read_exact(&mut ct).unwrap();
            let data = c.position() as usize;
            c.seek(SeekFrom::Current(u64::from_le_bytes(ct) as i64))
                .unwrap();
            frames.push((start, data, c.position() as usize));
        }
        let mut variants = vec![];
        let mut changed_name = archive.clone();
        changed_name[frames[1].0 + 2] ^= 1;
        variants.push(changed_name);
        let mut changed_size = archive.clone();
        changed_size[frames[1].1 - 16] ^= 1;
        variants.push(changed_size);
        let mut swapped = archive[..frames[1].0].to_vec();
        swapped.extend_from_slice(&archive[frames[2].0..frames[2].2]);
        swapped.extend_from_slice(&archive[frames[1].0..frames[1].2]);
        variants.push(swapped);
        let mut extended = archive.clone();
        extended.push(0);
        variants.push(extended);
        variants.push(archive[..archive.len() - 1].to_vec());
        variants.push(archive[..frames[2].0].to_vec());
        let mut forged_header = archive.clone();
        forged_header[header_end - 3] ^= 1;
        variants.push(forged_header);
        let mut changed_cipher = archive.clone();
        changed_cipher[frames[1].2 - 1] ^= 1;
        variants.push(changed_cipher);
        for (i, data) in variants.iter().enumerate() {
            let dest = tempfile::tempdir().unwrap();
            let out = dest.path().join("files");
            fs::create_dir(&out).unwrap();
            fs::write(&path, data).unwrap();
            assert!(
                extract(&path, "synthetic password", &dest.path().join("db"), &out).is_err(),
                "mutation {i} accepted"
            );
        }
        fs::write(&path, &archive).unwrap();
        let dest = tempfile::tempdir().unwrap();
        let out = dest.path().join("files");
        fs::create_dir(&out).unwrap();
        assert!(extract(&path, "wrong password", &dest.path().join("db"), &out).is_err());
        extract(&path, "synthetic password", &dest.path().join("db"), &out).unwrap();
        assert_eq!(
            fs::read(out.join("first.enc")).unwrap(),
            b"first encrypted payload"
        );
    }
    #[cfg(unix)]
    #[test]
    fn snapshot_is_overwritten_before_the_first_attachment_is_written() {
        struct Witness<'a> { snapshot: &'a Path, file: File, observed: bool }
        impl Write for Witness<'_> {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if bytes == b"first.enc" {
                    assert!(!self.snapshot.exists(), "snapshot retained after encryption");
                    use std::io::{Seek, SeekFrom};
                    self.file.seek(SeekFrom::Start(0))?;
                    let mut contents = Vec::new(); self.file.read_to_end(&mut contents)?;
                    assert!(!contents.is_empty()); assert!(contents.iter().all(|b| *b == 0));
                    self.observed = true;
                    return Err(std::io::Error::other("synthetic attachment write failure"));
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
        }
        let (dir, files) = fixture();
        let snapshot = dir.path().join("source.db");
        let mut out = Witness { snapshot: &snapshot, file: File::open(&snapshot).unwrap(), observed: false };
        assert!(write(&snapshot,&files,"synthetic password",meta(2),&mut out).is_err());
        assert!(out.observed); assert!(!snapshot.exists());
    }

    #[test]
    fn failed_stream_publication_leaves_no_archive() {
        use std::io::Error;
        struct FailsAfter {
            left: usize,
        }
        impl Write for FailsAfter {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                if self.left == 0 {
                    return Err(Error::other("synthetic disk full"));
                }
                let n = self.left.min(b.len());
                self.left -= n;
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let (dir, files) = fixture();
        fs::write(files.join("first.enc"), vec![7; 65536]).unwrap();
        let output = dir.path().join("failed.svbackup");
        let result = crate::commands::files::publish_new_file(&output, |_| {
            write(
                &dir.path().join("source.db"),
                &files,
                "synthetic password",
                meta(2),
                &mut FailsAfter { left: 1000 },
            )
        });
        assert!(result.is_err());
        assert!(!output.exists());
    }
}
