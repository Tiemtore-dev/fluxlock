//! A self-contained encrypted remote backup. The public header contains only
//! the version marker, the source vault KDF salt, a fresh archive salt and MAC.
//! The ordinary backup's metadata, filenames and contents are inside SENC.
use crate::{backup_manager::BackupMetadata, secure_key::SecureKey};
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"FLXRBK01";
pub(super) const INCREMENTAL_MAGIC: &[u8; 8] = b"FLXINC01";
const HEADER: usize = 8 + 32 + 32;
const MAX_METADATA: usize = 4096;
pub(super) const PREFIX_MAX: usize = HEADER + 32 + 4 + MAX_METADATA;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Metadata {
    pub label: String,
    pub created_at: String,
    inner_size: u64,
}
impl Metadata {
    pub fn new(label: Option<&str>) -> Result<Self, String> {
        let created_at = chrono::Utc::now().to_rfc3339();
        let label = label.unwrap_or("Sauvegarde automatique").trim().to_owned();
        let value = Self {
            label,
            created_at,
            inner_size: 0,
        };
        value.validate()?;
        Ok(value)
    }
    pub fn with_size(&self, inner_size: u64) -> Result<Self, String> {
        if inner_size == 0 {
            return Err(invalid());
        }
        let result = Self {
            label: self.label.clone(),
            created_at: self.created_at.clone(),
            inner_size,
        };
        result.encrypted_size()?;
        Ok(result)
    }
    pub fn encrypted_size(&self) -> Result<u64, String> {
        use secure_vault_crypto::crypto::stream_cipher::{
            DEFAULT_STREAM_CHUNK_SIZE, SENC_HEADER_SIZE,
        };
        if self.inner_size == 0 {
            return Err(invalid());
        }
        let count = self.inner_size.div_ceil(DEFAULT_STREAM_CHUNK_SIZE as u64);
        if count > u64::from(u32::MAX) {
            return Err(invalid());
        }
        let prefix = (HEADER
            + 32
            + 4
            + 40
            + serde_json::to_vec(self).map_err(|_| invalid())?.len()
            + SENC_HEADER_SIZE) as u64;
        self.inner_size
            .checked_add(count.checked_mul(21).ok_or_else(invalid)?)
            .and_then(|n| n.checked_add(prefix))
            .ok_or_else(invalid)
    }
    fn validate(&self) -> Result<(), String> {
        if self.label.is_empty()
            || self.label.len() > 256
            || self.label.chars().any(char::is_control)
            || chrono::DateTime::parse_from_rfc3339(&self.created_at).is_err()
        {
            return Err("Le nom de la sauvegarde doit contenir 1 à 256 octets et aucun caractère de contrôle".into());
        }
        Ok(())
    }
}
pub(crate) const PREVIEW_VERSION: &str = "remote-encrypted-v1";

fn invalid() -> String {
    "Sauvegarde distante altérée ou mot de passe incorrect".into()
}
fn io(_: std::io::Error) -> String {
    "Lecture ou écriture de sauvegarde distante impossible".into()
}

fn subkey(vault: &SecureKey, salt: &[u8], domain: &[u8]) -> Result<SecureKey, String> {
    vault.use_key(|key| {
        secure_vault_crypto::derive_key_hkdf(key, Some(salt), domain, 32)
            .map(|value| SecureKey::from_slice(value.expose_secret()))
            .map_err(|_| invalid())
    })
}

pub(super) struct Envelope {
    header: [u8; HEADER],
    key: SecureKey,
    authentication: SecureKey,
    metadata_key: SecureKey,
    pub password: Zeroizing<String>,
}
impl Envelope {
    pub fn new(vault: &SecureKey, vault_salt: &[u8]) -> Result<Self, String> {
        Self::new_format(vault, vault_salt, MAGIC)
    }
    pub(super) fn new_incremental(vault: &SecureKey, vault_salt: &[u8]) -> Result<Self, String> {
        Self::new_format(vault, vault_salt, INCREMENTAL_MAGIC)
    }
    fn new_format(vault: &SecureKey, vault_salt: &[u8], magic: &[u8; 8]) -> Result<Self, String> {
        if vault_salt.len() != 32 || vault.len() != 32 {
            return Err(invalid());
        }
        let mut header = [0u8; HEADER];
        header[..8].copy_from_slice(magic);
        header[8..40].copy_from_slice(vault_salt);
        OsRng
            .try_fill_bytes(&mut header[40..])
            .map_err(|_| invalid())?;
        Self::from_header(vault, header)
    }
    fn from_header(vault: &SecureKey, header: [u8; HEADER]) -> Result<Self, String> {
        let salt = &header[40..];
        let key = subkey(vault, salt, b"fluxlock/remote-backup/1/envelope")?;
        let authentication = subkey(
            vault,
            salt,
            b"fluxlock/remote-backup/1/header-authentication",
        )?;
        let metadata_key = subkey(vault, salt, b"fluxlock/remote-backup/1/metadata")?;
        let password_key = subkey(vault, salt, b"fluxlock/remote-backup/1/archive-password")?;
        let password =
            password_key.use_key(|bytes| Ok::<_, String>(Zeroizing::new(hex::encode(bytes))))?;
        Ok(Self {
            header,
            key,
            authentication,
            metadata_key,
            password,
        })
    }
    fn mac(&self) -> Result<[u8; 32], String> {
        self.authentication.use_key(|bytes| {
            secure_vault_crypto::compute_header_mac(
                bytes.try_into().map_err(|_| invalid())?,
                &self.header,
            )
            .map_err(|_| invalid())
        })
    }
    pub fn seal(
        &self,
        metadata: &Metadata,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<(), String> {
        output.write_all(&self.header).map_err(io)?;
        output.write_all(&self.mac()?).map_err(io)?;
        metadata.validate()?;
        let clear = Zeroizing::new(serde_json::to_vec(metadata).map_err(|_| invalid())?);
        let mut nonce = [0u8; 24];
        OsRng.try_fill_bytes(&mut nonce).map_err(|_| invalid())?;
        let cipher = self.metadata_key.use_key(|key| {
            XChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| invalid())?
                .encrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: &clear,
                        aad: &self.header,
                    },
                )
                .map_err(|_| invalid())
        })?;
        let len = nonce.len() + cipher.len();
        if len > MAX_METADATA {
            return Err(invalid());
        }
        output.write_all(&(len as u32).to_be_bytes()).map_err(io)?;
        output.write_all(&nonce).map_err(io)?;
        output.write_all(&cipher).map_err(io)?;
        let actual = crate::crypto::encrypt_file_stream_secure(&self.key, input, output, 0)
            .map_err(|_| invalid())?;
        if actual != metadata.inner_size {
            return Err(invalid());
        }
        output.flush().map_err(io)
    }
    fn header(input: &mut impl Read) -> Result<([u8; HEADER], [u8; 32]), String> {
        let mut header = [0u8; HEADER];
        let mut mac = [0u8; 32];
        input.read_exact(&mut header).map_err(io)?;
        input.read_exact(&mut mac).map_err(io)?;
        if &header[..8] != MAGIC && &header[..8] != INCREMENTAL_MAGIC {
            return Err(invalid());
        }
        Ok((header, mac))
    }
    fn authenticate(&self, mac: &[u8; 32]) -> Result<bool, String> {
        self.authentication.use_key(|bytes| {
            Ok(secure_vault_crypto::verify_header_mac(
                bytes.try_into().map_err(|_| invalid())?,
                &self.header,
                mac,
            )
            .is_ok())
        })
    }
    fn metadata(&self, input: &mut impl Read) -> Result<Metadata, String> {
        let mut len = [0u8; 4];
        input.read_exact(&mut len).map_err(io)?;
        let len = u32::from_be_bytes(len) as usize;
        if !(40..=MAX_METADATA).contains(&len) {
            return Err(invalid());
        }
        let mut bytes = vec![0u8; len];
        input.read_exact(&mut bytes).map_err(io)?;
        let clear = self.metadata_key.use_key(|key| {
            XChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| invalid())?
                .decrypt(
                    XNonce::from_slice(&bytes[..24]),
                    Payload {
                        msg: &bytes[24..],
                        aad: &self.header,
                    },
                )
                .map(Zeroizing::new)
                .map_err(|_| invalid())
        })?;
        let metadata: Metadata = serde_json::from_slice(&clear).map_err(|_| invalid())?;
        metadata.validate()?;
        metadata.encrypted_size()?;
        Ok(metadata)
    }
    pub(super) fn source_salt(prefix: &[u8]) -> Result<[u8; 32], String> {
        let mut input = prefix;
        let (header, _) = Self::header(&mut input)?;
        header[8..40].try_into().map_err(|_| invalid())
    }
    pub(super) fn listing(
        input: &mut impl Read,
        vault: &SecureKey,
        salt: &[u8],
    ) -> Result<Option<Metadata>, String> {
        let (header, mac) = Self::header(input)?;
        if &header[8..40] != salt {
            return Ok(None);
        }
        let envelope = Self::from_header(vault, header)?;
        if !envelope.authenticate(&mac)? {
            return Err(invalid());
        }
        Ok(Some(envelope.metadata(input)?))
    }
    pub(super) fn read_with_key(
        input: &mut impl Read,
        vault: &SecureKey,
        salt: &[u8],
    ) -> Result<Self, String> {
        let (header, mac) = Self::header(input)?;
        if &header[8..40] != salt {
            return Err(invalid());
        }
        let envelope = Self::from_header(vault, header)?;
        if !envelope.authenticate(&mac)? {
            return Err(invalid());
        }
        envelope.metadata(input)?;
        Ok(envelope)
    }
    pub(super) fn recover(
        input: &mut impl Read,
        master_password: &str,
    ) -> Result<(Self, SecureKey), String> {
        let (header, mac) = Self::header(input)?;
        for profile in crate::crypto::supported_argon2_profiles() {
            let vault =
                crate::crypto::derive_key_with_config(master_password, &header[8..40], &profile)
                    .map_err(|_| invalid())?;
            let envelope = Self::from_header(&vault, header)?;
            if envelope.authenticate(&mac)? {
                envelope.metadata(input)?;
                return Ok((envelope, vault));
            }
        }
        Err(invalid())
    }
    pub(super) fn read(input: &mut impl Read, master_password: &str) -> Result<Self, String> {
        Self::recover(input, master_password).map(|(envelope, _)| envelope)
    }
    pub(super) fn unseal(
        &self,
        input: &mut impl Read,
        output: &mut impl Write,
    ) -> Result<(), String> {
        // Do not accept historical stream framing in this new envelope.
        let mut magic = [0u8; 6];
        input.read_exact(&mut magic).map_err(io)?;
        if &magic != secure_vault_crypto::crypto::stream_cipher::SENC_MAGIC {
            return Err(invalid());
        }
        let mut stream = magic.as_slice().chain(input);
        crate::crypto::decrypt_file_stream_secure(&self.key, &mut stream, output)
            .map_err(|_| invalid())?;
        let mut extra = [0];
        if stream.read(&mut extra).map_err(io)? != 0 {
            return Err(invalid());
        }
        output.flush().map_err(io)
    }
}
pub(crate) fn is_remote(path: &Path) -> Result<bool, String> {
    let mut file = crate::backup_stream::open_source(path)?;
    let mut magic = [0u8; 8];
    Ok(file.read(&mut magic).map_err(io)? == 8 && (&magic == MAGIC || &magic == INCREMENTAL_MAGIC))
}
pub(crate) fn preview(path: &Path) -> Result<BackupMetadata, String> {
    let file = crate::backup_stream::open_source(path)?;
    if file.metadata().map_err(io)?.len() <= (HEADER + 32) as u64 {
        return Err(invalid());
    }
    // Metadata is intentionally unavailable until authenticated decryption.
    Ok(BackupMetadata {
        version: PREVIEW_VERSION.into(),
        created_at: String::new(),
        username: String::new(),
        device_name: String::new(),
        file_count: 0,
        password_count: 0,
        vault_id: None,
        vault_name: None,
    })
}
struct CheckedReader<R> {
    reader: R,
    hash: Sha256,
}
impl<R: Read> Read for CheckedReader<R> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        let n = self.reader.read(output)?;
        self.hash.update(&output[..n]);
        Ok(n)
    }
}

pub(crate) fn extract(
    path: &Path,
    master_password: &str,
    database: &Path,
    files: &Path,
) -> Result<BackupMetadata, String> {
    let mut input = CheckedReader {
        reader: std::io::BufReader::new(crate::backup_stream::open_source(path)?),
        hash: Sha256::new(),
    };
    let envelope = Envelope::read(&mut input, master_password)?;
    let parent = database.parent().ok_or_else(invalid)?;
    let work = crate::sensitive_temp::SensitiveDir::new_in(parent).map_err(io)?;
    let inner_path = work.path().join("archive.svbackup");
    let mut inner = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&inner_path)
        .map_err(io)?;
    envelope.unseal(&mut input, &mut inner)?;
    inner.sync_all().map_err(io)?;
    drop(inner);
    if let Some(name) = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| super::valid_name(n))
    {
        if name != format!("{}.svbackup", hex::encode(input.hash.finalize())) {
            return Err(invalid());
        }
    }
    let metadata = crate::backup_stream::extract(&inner_path, &envelope.password, database, files)?;
    work.clean().map_err(io)?;
    Ok(metadata)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn remote_envelope_uses_master_password_and_hides_metadata() {
        let password = "synthetic source master";
        let salt = [51; 32];
        let key =
            crate::crypto::derive_encryption_key_from_password_secure(password, &salt).unwrap();
        let envelope = Envelope::new(&key, &salt).unwrap();
        let mut bytes = Vec::new();
        envelope
            .seal(
                &Metadata::new(Some("Private archive label"))
                    .unwrap()
                    .with_size(b"secret username and filenames".len() as u64)
                    .unwrap(),
                &mut &b"secret username and filenames"[..],
                &mut bytes,
            )
            .unwrap();
        assert!(!bytes
            .windows(b"secret username".len())
            .any(|part| part == b"secret username"));
        let listed = Envelope::listing(&mut bytes.as_slice(), &key, &salt)
            .unwrap()
            .unwrap();
        assert_eq!(listed.label, "Private archive label");
        assert!(!bytes
            .windows("Private archive label".len())
            .any(|part| part == b"Private archive label"));
        let mut input = bytes.as_slice();
        let recovered = Envelope::read(&mut input, password).unwrap();
        let mut clear = Vec::new();
        recovered.unseal(&mut input, &mut clear).unwrap();
        assert_eq!(clear, b"secret username and filenames");
        assert!(Envelope::read(&mut bytes.as_slice(), "different device password").is_err());
        let mut tampered = bytes;
        let end = tampered.len() - 1;
        tampered[end] ^= 1;
        let mut input = tampered.as_slice();
        let recovered = Envelope::read(&mut input, password).unwrap();
        assert!(recovered.unseal(&mut input, &mut Vec::new()).is_err());
    }
}
