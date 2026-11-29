//! Disk-spooled compatibility reader for the historical JSON backup envelope.
//! Large ciphertext strings are never accumulated in a String or Vec. Original
//! MAC canonicalization is preserved; no plaintext is decoded before both MACs.
use crate::{backup_manager::BackupMetadata, secure_key::SecureKey};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use subtle::ConstantTimeEq;
fn invalid() -> String {
    "Ancienne sauvegarde JSON invalide, altérée ou incompatible".into()
}
fn io(e: std::io::Error) -> String {
    format!("Erreur de sauvegarde : {e}")
}
struct Json<R> {
    input: R,
}
impl<R: BufRead> Json<R> {
    fn peek(&mut self) -> Result<Option<u8>, String> {
        Ok(self.input.fill_buf().map_err(io)?.first().copied())
    }
    fn byte(&mut self) -> Result<u8, String> {
        let b = self.peek()?.ok_or_else(invalid)?;
        self.input.consume(1);
        Ok(b)
    }
    fn space(&mut self) -> Result<(), String> {
        while self
            .peek()?
            .is_some_and(|b| matches!(b, b' ' | b'\r' | b'\n' | b'\t'))
        {
            self.input.consume(1);
        }
        Ok(())
    }
    fn expect(&mut self, b: u8) -> Result<(), String> {
        self.space()?;
        if self.byte()? != b {
            return Err(invalid());
        }
        Ok(())
    }
    fn separator(&mut self, end: u8) -> Result<bool, String> {
        self.space()?;
        match self.byte()? {
            b if b == end => Ok(false),
            b',' => {
                self.space()?;
                if self.peek()? == Some(end) {
                    return Err(invalid());
                }
                Ok(true)
            }
            _ => Err(invalid()),
        }
    }
    fn small_string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut raw = vec![b'"'];
        let mut escaped = false;
        loop {
            let b = self.byte()?;
            raw.push(b);
            if raw.len() > 65536 {
                return Err(invalid());
            }
            if b == b'"' && !escaped {
                break;
            }
            escaped = b == b'\\' && !escaped;
        }
        serde_json::from_slice(&raw).map_err(|_| invalid())
    }
    fn metadata(&mut self) -> Result<BackupMetadata, String> {
        self.space()?;
        let mut raw = Vec::new();
        let mut depth = 0usize;
        let mut string = false;
        let mut escaped = false;
        loop {
            let b = self.byte()?;
            raw.push(b);
            if raw.len() > 65536 {
                return Err(invalid());
            }
            if string {
                if b == b'"' && !escaped {
                    string = false;
                }
                escaped = b == b'\\' && !escaped;
            } else {
                match b {
                    b'"' => string = true,
                    b'{' | b'[' => {
                        depth += 1;
                        if depth > 128 {
                            return Err(invalid());
                        }
                    }
                    b'}' | b']' => {
                        depth = depth.checked_sub(1).ok_or_else(invalid)?;
                    }
                    _ => {}
                }
            }
            if depth == 0 {
                break;
            }
        }
        serde_json::from_slice(&raw).map_err(|_| invalid())
    }
    fn number(&mut self) -> Result<i64, String> {
        self.space()?;
        let mut raw = Vec::new();
        while self
            .peek()?
            .is_some_and(|b| b == b'-' || b.is_ascii_digit())
        {
            raw.push(self.byte()?);
            if raw.len() > 32 {
                return Err(invalid());
            }
        }
        serde_json::from_slice(&raw).map_err(|_| invalid())
    }
    fn cipher(&mut self, path: &Path) -> Result<(), String> {
        let mut out = BufWriter::new(File::create(path).map_err(io)?);
        self.cipher_into(&mut out)?;
        out.flush().map_err(io)
    }
    fn cipher_into(&mut self, out: &mut impl Write) -> Result<(), String> {
        self.expect(b'"')?;
        loop {
            let mut b = self.byte()?;
            if b == b'"' {
                break;
            }
            if b == b'\\' {
                b = match self.byte()? {
                    b'/' => b'/',
                    b'u' => {
                        let mut hex = [0; 4];
                        for c in &mut hex {
                            *c = self.byte()?;
                        }
                        let code = u16::from_str_radix(
                            std::str::from_utf8(&hex).map_err(|_| invalid())?,
                            16,
                        )
                        .map_err(|_| invalid())?;
                        u8::try_from(code).map_err(|_| invalid())?
                    }
                    _ => return Err(invalid()),
                };
            }
            if !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b':')) {
                return Err(invalid());
            }
            out.write_all(&[b]).map_err(io)?;
        }
        Ok(())
    }
}
/// Read only bounded metadata. Ciphertext encountered first is discarded as a stream.
pub fn metadata(path: &Path) -> Result<BackupMetadata, String> {
    let mut json = Json {
        input: BufReader::new(crate::backup_stream::open_source(path)?),
    };
    json.expect(b'{')?;
    loop {
        let field = json.small_string()?;
        json.expect(b':')?;
        match field.as_str() {
            "metadata" => return json.metadata(),
            "metadata_mac" | "content_mac" | "backup_salt" => {
                json.small_string()?;
            }
            "database_encrypted" => json.cipher_into(&mut std::io::sink())?,
            "files_encrypted" => {
                json.expect(b'[')?;
                json.space()?;
                if json.peek()? == Some(b']') {
                    json.byte()?;
                } else {
                    loop {
                        json.expect(b'{')?;
                        loop {
                            let name = json.small_string()?;
                            json.expect(b':')?;
                            match name.as_str() {
                                "filename" => {
                                    json.small_string()?;
                                }
                                "size" => {
                                    json.number()?;
                                }
                                "encrypted_content" => json.cipher_into(&mut std::io::sink())?,
                                _ => return Err(invalid()),
                            }
                            if !json.separator(b'}')? {
                                break;
                            }
                        }
                        if !json.separator(b']')? {
                            break;
                        }
                    }
                }
            }
            _ => return Err(invalid()),
        }
        if !json.separator(b'}')? {
            return Err(invalid());
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Entry {
    filename: String,
    size: i64,
    index: u64,
}
struct Parts {
    metadata: BackupMetadata,
    metadata_mac: String,
    content_mac: String,
    salt: String,
    db: PathBuf,
    files: PathBuf,
    entries: PathBuf,
}
fn parse(path: &Path, dir: &Path) -> Result<Parts, String> {
    let mut json = Json {
        input: BufReader::new(crate::backup_stream::open_source(path)?),
    };
    let mut metadata = None;
    let mut metadata_mac = None;
    let mut content_mac = None;
    let mut salt = None;
    let db = dir.join("db.cipher");
    let files = dir.join("files.json");
    let entries = dir.join("entries.jsonl");
    let mut seen = 0u8;
    json.expect(b'{')?;
    loop {
        let name = json.small_string()?;
        json.expect(b':')?;
        let bit = match name.as_str() {
            "metadata" => 1,
            "metadata_mac" => 2,
            "content_mac" => 4,
            "backup_salt" => 8,
            "database_encrypted" => 16,
            "files_encrypted" => 32,
            _ => return Err(invalid()),
        };
        if seen & bit != 0 {
            return Err(invalid());
        }
        seen |= bit;
        match name.as_str() {
            "metadata" => metadata = Some(json.metadata()?),
            "metadata_mac" => metadata_mac = Some(json.small_string()?),
            "content_mac" => content_mac = Some(json.small_string()?),
            "backup_salt" => salt = Some(json.small_string()?),
            "database_encrypted" => json.cipher(&db)?,
            "files_encrypted" => parse_files(&mut json, dir, &files, &entries)?,
            _ => unreachable!(),
        }
        if !json.separator(b'}')? {
            break;
        }
    }
    json.space()?;
    if json.peek()?.is_some() || seen != 63 {
        return Err(invalid());
    }
    Ok(Parts {
        metadata: metadata.ok_or_else(invalid)?,
        metadata_mac: metadata_mac.ok_or_else(invalid)?,
        content_mac: content_mac.ok_or_else(invalid)?,
        salt: salt.ok_or_else(invalid)?,
        db,
        files,
        entries,
    })
}
fn parse_files<R: BufRead>(
    json: &mut Json<R>,
    dir: &Path,
    files: &Path,
    entries: &Path,
) -> Result<(), String> {
    let mut canonical = BufWriter::new(File::create(files).map_err(io)?);
    let mut manifest = BufWriter::new(File::create(entries).map_err(io)?);
    canonical.write_all(b"[").map_err(io)?;
    json.expect(b'[')?;
    json.space()?;
    if json.peek()? == Some(b']') {
        json.byte()?;
        canonical.write_all(b"]").map_err(io)?;
        canonical.flush().map_err(io)?;
        return manifest.flush().map_err(io);
    }
    let mut index = 0u64;
    loop {
        json.expect(b'{')?;
        let mut name = None;
        let mut size = None;
        let mut seen = 0u8;
        let cipher = dir.join(format!("{index}.cipher"));
        loop {
            let key = json.small_string()?;
            json.expect(b':')?;
            let bit = match key.as_str() {
                "filename" => 1,
                "encrypted_content" => 2,
                "size" => 4,
                _ => return Err(invalid()),
            };
            if seen & bit != 0 {
                return Err(invalid());
            }
            seen |= bit;
            match key.as_str() {
                "filename" => name = Some(json.small_string()?),
                "size" => size = Some(json.number()?),
                "encrypted_content" => json.cipher(&cipher)?,
                _ => unreachable!(),
            }
            if !json.separator(b'}')? {
                break;
            }
        }
        if seen != 7 {
            return Err(invalid());
        }
        let entry = Entry {
            filename: name.ok_or_else(invalid)?,
            size: size.ok_or_else(invalid)?,
            index,
        };
        if entry.filename.len() > 255 || entry.size < 0 {
            return Err(invalid());
        }
        if index > 0 {
            canonical.write_all(b",").map_err(io)?;
        }
        canonical.write_all(b"{\"filename\":").map_err(io)?;
        serde_json::to_writer(&mut canonical, &entry.filename).map_err(|_| invalid())?;
        canonical
            .write_all(b",\"encrypted_content\":\"")
            .map_err(io)?;
        std::io::copy(&mut File::open(&cipher).map_err(io)?, &mut canonical).map_err(io)?;
        canonical.write_all(b"\",\"size\":").map_err(io)?;
        serde_json::to_writer(&mut canonical, &entry.size).map_err(|_| invalid())?;
        canonical.write_all(b"}").map_err(io)?;
        serde_json::to_writer(&mut manifest, &entry).map_err(|_| invalid())?;
        manifest.write_all(b"\n").map_err(io)?;
        index = index.checked_add(1).ok_or_else(invalid)?;
        if !json.separator(b']')? {
            break;
        }
    }
    canonical.write_all(b"]").map_err(io)?;
    canonical.flush().map_err(io)?;
    manifest.flush().map_err(io)
}
fn authenticated_key(parts: &Parts, password: &str) -> Result<SecureKey, String> {
    let salt = STANDARD.decode(&parts.salt).map_err(|_| invalid())?;
    if salt.len() != 32 {
        return Err(invalid());
    }
    let metadata = serde_json::to_vec(&parts.metadata).map_err(|_| invalid())?;
    let tag = STANDARD
        .decode(&parts.metadata_mac)
        .map_err(|_| invalid())?;
    let tag: &[u8; 32] = tag.as_slice().try_into().map_err(|_| invalid())?;
    for profile in crate::crypto::supported_argon2_profiles() {
        let key = crate::crypto::derive_key_with_config(password, &salt, &profile)
            .map_err(|_| invalid())?;
        let valid = key.use_key(|k| {
            secure_vault_crypto::verify_header_mac(
                k.try_into().map_err(|_| invalid())?,
                &metadata,
                tag,
            )
            .map_err(|_| invalid())
        });
        if valid.is_ok() {
            let source = File::open(&parts.db)
                .map_err(io)?
                .chain(b"||".as_slice())
                .chain(File::open(&parts.files).map_err(io)?);
            let computed = key.use_key(|k| {
                secure_vault_crypto::crypto::integrity::compute_header_mac_reader(
                    k.try_into().map_err(|_| invalid())?,
                    source,
                )
                .map_err(|_| invalid())
            })?;
            let content = STANDARD.decode(&parts.content_mac).map_err(|_| invalid())?;
            if content.len() != 32 || !bool::from(computed.as_slice().ct_eq(content.as_slice())) {
                return Err(invalid());
            }
            return Ok(key);
        }
    }
    Err(invalid())
}
fn decode(path: &Path, key: &SecureKey, output: &Path, dir: &Path) -> Result<(), String> {
    let mut cipher = File::open(path).map_err(io)?;
    let mut prefix = [0; 3];
    cipher.read_exact(&mut prefix).map_err(io)?;
    let chacha = &prefix == b"v2:";
    if !chacha {
        cipher.seek(SeekFrom::Start(0)).map_err(io)?;
    }
    let mut decoded = tempfile::tempfile_in(dir).map_err(io)?;
    let mut reader = base64::read::DecoderReader::new(BufReader::new(cipher), &STANDARD);
    std::io::copy(&mut reader, &mut decoded).map_err(io)?;
    decoded.flush().map_err(io)?;
    if decoded.metadata().map_err(io)?.len() < 28 {
        return Err(invalid());
    }
    // SAFETY: this is a new, process-private scratch file, not the untrusted input.
    // The handle is not shared; its length stays fixed throughout mapping lifetime.
    let mut mapping = crate::sensitive_temp::SensitiveMapping(unsafe { memmap2::MmapOptions::new().map_mut(&decoded) }.map_err(io)?);
    let range = key.use_key(|k| {
        secure_vault_crypto::crypto::legacy_backup::decrypt_in_place(
            k.try_into().map_err(|_| invalid())?,
            &mut mapping.0,
            chacha,
        )
        .map_err(|_| invalid())
    })?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut out = options.open(output).map_err(io)?;
    // Decode directly from the mapping: DecoderReader would retain a private
    // unprotected copy of the base64 plaintext in its internal read buffer.
    let encoded = &mapping.0[range];
    let mut buffer = zeroize::Zeroizing::new([0u8; 49152]);
    for (index, chunk) in encoded.chunks(65536).enumerate() {
        if (index + 1) * 65536 < encoded.len() && chunk.contains(&b'=') { return Err(invalid()); }
        let n = STANDARD.decode_slice(chunk, &mut buffer[..]).map_err(|_| invalid())?;
        out.write_all(&buffer[..n]).map_err(io)?;
        zeroize::Zeroize::zeroize(&mut buffer[..n]);
    }
    mapping.erase().map_err(io)?;
    out.sync_all().map_err(io)?;
    Ok(())
}
pub fn extract(
    path: &Path,
    password: &str,
    database: &Path,
    files: &Path,
) -> Result<BackupMetadata, String> {
    let scratch = tempfile::tempdir_in(database.parent().ok_or_else(invalid)?).map_err(io)?;
    let parts = parse(path, scratch.path())?;
    let key = authenticated_key(&parts, password)?;
    decode(&parts.db, &key, database, scratch.path())?;
    for line in BufReader::new(File::open(&parts.entries).map_err(io)?).lines() {
        let entry: Entry = serde_json::from_str(&line.map_err(io)?).map_err(|_| invalid())?;
        if crate::backup_manager::is_legacy_file_metadata(&entry.filename) {
            continue;
        }
        let name = &entry.filename;
        if !crate::backup_stream::safe_name(name) {
            return Err("Nom de fichier invalide dans le backup".into());
        }
        let output = files.join(name);
        decode(
            &scratch.path().join(format!("{}.cipher", entry.index)),
            &key,
            &output,
            scratch.path(),
        )?;
        if std::fs::metadata(&output).map_err(io)?.len() != entry.size as u64 {
            return Err(invalid());
        }
    }
    Ok(parts.metadata)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup_manager::FileBackup;
    fn legacy(chacha: bool) -> Vec<u8> {
        let salt = crate::crypto::generate_salt();
        let key =
            crate::crypto::derive_encryption_key_from_password_secure("synthetic password", &salt)
                .unwrap();
        let encrypt = |plain: &[u8]| {
            key.use_key(|k| {
                let encoded = STANDARD.encode(plain);
                if chacha {
                    Ok::<_, String>(crate::crypto::encrypt_data(&encoded, k).unwrap())
                } else {
                    let data = secure_vault_crypto::crypto::aes_gcm::encrypt_aes_gcm(
                        encoded.as_bytes(),
                        k,
                    )
                    .unwrap();
                    let mut bytes = data.nonce;
                    bytes.extend_from_slice(&data.ciphertext);
                    Ok::<_, String>(STANDARD.encode(bytes))
                }
            })
            .unwrap()
        };
        let metadata = BackupMetadata {
            version: "legacy".into(),
            created_at: "2026-11-27".into(),
            username: "synthétique".into(),
            device_name: "test".into(),
            file_count: 1,
            password_count: 0,
            vault_id: None,
            vault_name: None,
        };
        let db = encrypt(b"synthetic database bytes");
        let files = vec![FileBackup {
            filename: "file.enc".into(),
            encrypted_content: encrypt(b"binary\0data"),
            size: 11,
        }];
        let content = format!("{db}||{}", serde_json::to_string(&files).unwrap());
        let mac = |bytes: &[u8]| {
            key.use_key(|k| {
                Ok::<_, String>(STANDARD.encode(
                    secure_vault_crypto::compute_header_mac(k.try_into().unwrap(), bytes).unwrap(),
                ))
            })
            .unwrap()
        };
        serde_json::to_vec(&serde_json::json!({"metadata":metadata,"metadata_mac":mac(&serde_json::to_vec(&metadata).unwrap()),"content_mac":mac(content.as_bytes()),"backup_salt":STANDARD.encode(salt),"database_encrypted":db,"files_encrypted":files})).unwrap()
    }
    #[test]
    fn disk_spooled_json_preserves_chacha_and_aes_and_rejects_unauthenticated_content() {
        for chacha in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let archive = dir.path().join("old.svbackup");
            let bytes = legacy(chacha);
            std::fs::write(&archive, &bytes).unwrap();
            assert_eq!(crate::backup_manager::read_backup_metadata(&archive).unwrap().version,"legacy");
            let files = dir.path().join("files");
            std::fs::create_dir(&files).unwrap();
            let db = dir.path().join("db");
            extract(&archive, "synthetic password", &db, &files).unwrap();
            assert_eq!(std::fs::read(&db).unwrap(), b"synthetic database bytes");
            assert_eq!(
                std::fs::read(files.join("file.enc")).unwrap(),
                b"binary\0data"
            );
            let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            value["database_encrypted"] = serde_json::json!("v2:AAAA");
            std::fs::write(&archive, serde_json::to_vec(&value).unwrap()).unwrap();
            let untouched = dir.path().join("must-not-exist");
            assert!(extract(&archive, "synthetic password", &untouched, &files).is_err());
            assert!(!untouched.exists());
        }
    }
    #[test]
    fn legacy_lexer_accepts_json_escapes_but_rejects_duplicates_and_trailing_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("old.svbackup");
        let encoded = String::from_utf8(legacy(true))
            .unwrap()
            .replace("v2:", "\\u0076\\u0032\\u003a");
        std::fs::write(&archive, &encoded).unwrap();
        let files = dir.path().join("files");
        std::fs::create_dir(&files).unwrap();
        extract(
            &archive,
            "synthetic password",
            &dir.path().join("db"),
            &files,
        )
        .unwrap();
        for malformed in [
            format!("{encoded}garbage"),
            encoded.replacen("{", "{\"backup_salt\":\"AAAA\",", 1),
        ] {
            std::fs::write(&archive, malformed).unwrap();
            let out = dir.path().join("not-created");
            assert!(extract(&archive, "synthetic password", &out, &files).is_err());
            assert!(!out.exists());
        }
    }
}

#[cfg(test)]
mod preview_tests {
    use super::*;
    #[test]
    fn legacy_preview_rejects_oversized_metadata_without_an_archive_quota() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("metadata.svbackup");
        let metadata = BackupMetadata {
            version: "x".repeat(70000),
            created_at: "2026-11-27".into(),
            username: "synthetic".into(),
            device_name: "test".into(),
            file_count: 0,
            password_count: 0,
            vault_id: None,
            vault_name: None,
        };
        std::fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({"metadata":metadata})).unwrap(),
        )
        .unwrap();
        assert!(
            crate::backup_manager::read_backup_metadata(&path).is_err(),
            "Untrusted metadata string was accepted without a bound"
        );
    }
}
