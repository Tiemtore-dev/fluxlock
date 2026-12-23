//! Vault-local sharing identities and signed, encrypted file packages.
use crate::commands::files::{check_cancelled, CancelWriter, StagedOutput};
use crate::{database::Database, record_crypto::Binding, secure_key::SecureKey, AppState};
use base64::{engine::general_purpose::STANDARD, Engine};
use secure_vault_crypto::{
    crypto::xwing, decrypt_with_aad, encrypt_with_aad, sha3_256_hash, verify_ml_dsa, EncryptedBlob,
    MlDsaKeyPair,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use sqlx::{SqliteConnection, SqlitePool};
use std::{
    collections::HashSet,
    io::{Read, Seek, Write},
    path::{Path, PathBuf},
};
use tauri::State;
use zeroize::{Zeroize, Zeroizing};

const CARD_VERSION: u8 = 1;
const LEGACY_FILE_VERSION: u8 = 1;
const LEGACY_ARCHIVE_VERSION: u8 = 2;
const FILE_VERSION: u8 = 3;
const ARCHIVE_VERSION: u8 = 4;
const MAX_CARD: usize = 16 * 1024;
const MAX_RECORDS: usize = 256;
const MAX_RECIPIENTS: usize = 64;
const MAX_HEADER: usize = 256 * 1024;
const MAGIC: &[u8] = b"FLUXSHARE\x01";
const CARD_DOMAIN: &str = "fluxlock/contact-card/v1/xwing-11/mldsa65";
const SHARE_DOMAIN: &str = "fluxlock/file-share/v1";

fn error(_: impl std::fmt::Display) -> String {
    "Partage cryptographique invalide ou indisponible".into()
}
fn invalid() -> String {
    "Partage cryptographique invalide ou indisponible".into()
}
fn json<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    serde_json::to_vec(value).map_err(error)
}
fn digest(data: &[u8]) -> String {
    hex::encode(sha3_256_hash(data))
}
fn decode(value: &str, size: usize) -> Result<Vec<u8>, String> {
    if value.len() > ((size + 2) / 3) * 4 {
        return Err(invalid());
    }
    let bytes = STANDARD.decode(value).map_err(error)?;
    if bytes.len() != size || STANDARD.encode(&bytes) != value {
        return Err(invalid());
    }
    Ok(bytes)
}

fn decode_secret(value: &str, size: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    if value.len() != ((size + 2) / 3) * 4 {
        return Err(invalid());
    }
    let bytes = Zeroizing::new(STANDARD.decode(value).map_err(error)?);
    if bytes.len() != size {
        return Err(invalid());
    }
    Ok(bytes)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardBody {
    version: u8,
    encryption_key: String,
    signing_key: String,
    encryption_fingerprint: String,
    signing_fingerprint: String,
    fingerprint: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactCard {
    body: CardBody,
    signature: String,
}
impl ContactCard {
    fn fingerprint(&self) -> &str {
        &self.body.fingerprint
    }
    fn signing_public(&self) -> Result<Vec<u8>, String> {
        if self.body.signing_key.len() > 4096 {
            return Err(invalid());
        }
        let bytes = STANDARD.decode(&self.body.signing_key).map_err(error)?;
        if STANDARD.encode(&bytes) != self.body.signing_key {
            return Err(invalid());
        }
        Ok(bytes)
    }
    fn encryption_public(&self) -> Result<Vec<u8>, String> {
        decode(&self.body.encryption_key, xwing::PUBLIC_SIZE)
    }
    fn body_for(encryption: &[u8], signing: &[u8]) -> CardBody {
        let keys = [encryption, signing].concat();
        CardBody {
            version: CARD_VERSION,
            encryption_key: STANDARD.encode(encryption),
            signing_key: STANDARD.encode(signing),
            encryption_fingerprint: digest(encryption),
            signing_fingerprint: digest(signing),
            fingerprint: digest(&keys),
        }
    }
    fn validate(&self) -> Result<(), String> {
        let encryption = self.encryption_public()?;
        let signing = self.signing_public()?;
        xwing::validate_public(&encryption).map_err(error)?;
        let expected = Self::body_for(&encryption, &signing);
        if json(&self.body)? != json(&expected)? {
            return Err(invalid());
        }
        let signature = decode(&self.signature, 3309)?;
        if !verify_ml_dsa(&signing, &json(&(CARD_DOMAIN, &self.body))?, &signature)
            .map_err(error)?
        {
            return Err("Signature de carte invalide".into());
        }
        Ok(())
    }
    fn parse(text: &str) -> Result<Self, String> {
        if text.len() > MAX_CARD {
            return Err(invalid());
        }
        let card: Self = serde_json::from_str(text).map_err(error)?;
        card.validate()?;
        Ok(card)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateMaterial {
    kem_seed: String,
    signing_der: String,
}
impl Drop for PrivateMaterial {
    fn drop(&mut self) {
        self.kem_seed.zeroize();
        self.signing_der.zeroize();
    }
}
impl PrivateMaterial {
    fn seed(&self) -> Result<Zeroizing<[u8; 32]>, String> {
        let bytes = decode_secret(&self.kem_seed, 32)?;
        Ok(Zeroizing::new(bytes.as_slice().try_into().map_err(error)?))
    }
    fn signing(&self) -> Result<MlDsaKeyPair, String> {
        let der = Zeroizing::new(STANDARD.decode(&self.signing_der).map_err(error)?);
        MlDsaKeyPair::from_pkcs8_der(&der).map_err(error)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Active,
    Unverified,
    Verified,
    Retired,
    Revoked,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    alias: String,
    card: ContactCard,
    status: Status,
    private: Option<PrivateMaterial>,
}
impl Record {
    fn generate() -> Result<Self, String> {
        let seed = xwing::random_seed().map_err(error)?;
        let signing = MlDsaKeyPair::generate().map_err(error)?;
        let public = xwing::public_key(&seed).map_err(error)?;
        let signing_public = signing.verifying_key_bytes().map_err(error)?;
        let body = ContactCard::body_for(&public, &signing_public);
        let signature =
            STANDARD.encode(signing.sign(&json(&(CARD_DOMAIN, &body))?).map_err(error)?);
        Ok(Self {
            alias: "Mon identité".into(),
            card: ContactCard { body, signature },
            status: Status::Active,
            private: Some(PrivateMaterial {
                kem_seed: STANDARD.encode(&*seed),
                signing_der: STANDARD.encode(&*signing.to_pkcs8_der().map_err(error)?),
            }),
        })
    }
    fn validate(&self) -> Result<(), String> {
        self.card.validate()?;
        if self.alias.trim().is_empty()
            || self.alias.len() > 128
            || self.alias.chars().any(char::is_control)
        {
            return Err(invalid());
        }
        if let Some(private) = &self.private {
            if !matches!(
                self.status,
                Status::Active | Status::Retired | Status::Revoked
            ) || xwing::public_key(&*private.seed()?).map_err(error)?
                != self.card.encryption_public()?
                || private.signing()?.verifying_key_bytes().map_err(error)?
                    != self.card.signing_public()?
            {
                return Err(invalid());
            }
        } else if self.status == Status::Active {
            return Err(invalid());
        }
        Ok(())
    }
}

#[derive(Serialize)]
pub struct PublicRecord {
    id: String,
    alias: String,
    card: ContactCard,
    status: Status,
    own: bool,
}
fn overview(records: &[(String, Record)]) -> Vec<PublicRecord> {
    records
        .iter()
        .map(|(id, r)| PublicRecord {
            id: id.clone(),
            alias: r.alias.clone(),
            card: r.card.clone(),
            status: r.status,
            own: r.private.is_some(),
        })
        .collect()
}

pub(crate) async fn initialize(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query("CREATE TABLE IF NOT EXISTS sharing_identities (
        id TEXT PRIMARY KEY NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        sealed TEXT NOT NULL
    )").execute(pool).await?;
    Ok(())
}

async fn load(
    conn: &mut SqliteConnection,
    key: &SecureKey,
    user: i64,
) -> Result<Vec<(String, Record)>, String> {
    let (root, _) = crate::record_crypto::metadata(conn).await?;
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT id,sealed FROM sharing_identities WHERE user_id=? ORDER BY id LIMIT 257",
    )
    .bind(user)
    .fetch_all(&mut *conn)
    .await
    .map_err(error)?;
    if rows.len() > MAX_RECORDS {
        return Err(invalid());
    }
    let mut records = Vec::with_capacity(rows.len());
    let mut fingerprints = HashSet::new();
    let mut aliases = HashSet::new();
    let mut active = 0;
    for (id, sealed) in rows {
        let binding = Binding {
            vault: &root,
            object: &id,
            user,
            table: "sharing_identities",
        };
        let plain = binding.decrypt(&sealed, "record", key)?;
        let record: Record = serde_json::from_str(&plain).map_err(error)?;
        record.validate()?;
        if !fingerprints.insert(record.card.fingerprint().to_owned()) {
            return Err(invalid());
        }
        if record.status == Status::Active {
            active += 1;
        }
        if matches!(record.status, Status::Verified | Status::Unverified)
            && !aliases.insert(record.alias.to_ascii_lowercase())
        {
            return Err(invalid());
        }
        records.push((id, record));
    }
    if active > 1 {
        return Err(invalid());
    }
    Ok(records)
}

async fn save_record(
    conn: &mut SqliteConnection,
    key: &SecureKey,
    user: i64,
    id: &str,
    record: &Record,
) -> Result<(), String> {
    let (root, _) = crate::record_crypto::metadata(conn).await?;
    let binding = Binding {
        vault: &root,
        object: id,
        user,
        table: "sharing_identities",
    };
    let plain = Zeroizing::new(serde_json::to_string(record).map_err(error)?);
    let sealed = binding.encrypt(&plain, "record", key)?;
    let result = sqlx::query("INSERT INTO sharing_identities(id,user_id,sealed) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET sealed=excluded.sealed WHERE user_id=excluded.user_id")
        .bind(id).bind(user).bind(sealed).execute(conn).await.map_err(error)?;
    if result.rows_affected() != 1 {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) async fn validate_restored(
    db: &Database,
    key: &SecureKey,
    user: i64,
) -> Result<(), String> {
    load(&mut *db.pool.acquire().await.map_err(error)?, key, user).await?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum IdentityAction {
    Generate,
    Rotate {
        id: String,
    },
    Import {
        alias: String,
        card: String,
    },
    Verify {
        id: String,
        fingerprint: String,
    },
    Replace {
        id: String,
        card: String,
        fingerprint: String,
    },
    Revoke {
        id: String,
    },
}
fn compare(card: &ContactCard, fingerprint: &str) -> Result<(), String> {
    if card.fingerprint() != fingerprint.trim().to_ascii_lowercase() {
        return Err("Les empreintes ne correspondent pas".into());
    }
    Ok(())
}
fn check_new(records: &[(String, Record)], card: &ContactCard) -> Result<(), String> {
    if records.len() >= MAX_RECORDS
        || records
            .iter()
            .any(|(_, r)| r.card.fingerprint() == card.fingerprint())
    {
        return Err("Carte déjà connue ou carnet plein".into());
    }
    Ok(())
}
async fn apply_action(
    conn: &mut SqliteConnection,
    key: &SecureKey,
    user: i64,
    action: IdentityAction,
) -> Result<(), String> {
    let mut records = load(conn, key, user).await?;
    let new_record = match action {
        IdentityAction::Generate => {
            if records.iter().any(|(_, r)| r.status == Status::Active) {
                return Err("Une identité existe déjà. Utilisez la rotation.".into());
            }
            Record::generate()?
        }
        IdentityAction::Rotate { id } => {
            let (_, old) = records
                .iter_mut()
                .find(|(rid, r)| {
                    *rid == id
                        && r.private.is_some()
                        && matches!(r.status, Status::Active | Status::Revoked | Status::Retired)
                })
                .ok_or("Identité introuvable")?;
            if old.status == Status::Active {
                old.status = Status::Retired;
            }
            save_record(conn, key, user, &id, old).await?;
            if records.iter().any(|(_, r)| r.status == Status::Active) {
                return Err("Une identité active existe déjà".into());
            }
            Record::generate()?
        }
        IdentityAction::Import { alias, card } => {
            let alias = alias.trim().to_owned();
            if alias.is_empty()
                || alias.len() > 128
                || alias.chars().any(char::is_control)
                || records
                    .iter()
                    .any(|(_, r)| r.private.is_none() && r.alias.eq_ignore_ascii_case(&alias))
            {
                return Err(
                    "Nom invalide ou contact déjà connu. Utilisez le changement de clé.".into(),
                );
            }
            Record {
                alias,
                card: ContactCard::parse(&card)?,
                status: Status::Unverified,
                private: None,
            }
        }
        IdentityAction::Verify { id, fingerprint } => {
            let (_, contact) = records
                .iter_mut()
                .find(|(rid, r)| {
                    *rid == id && r.private.is_none() && r.status == Status::Unverified
                })
                .ok_or("Contact non vérifiable")?;
            compare(&contact.card, &fingerprint)?;
            contact.status = Status::Verified;
            return save_record(conn, key, user, &id, contact).await;
        }
        IdentityAction::Replace {
            id,
            card,
            fingerprint,
        } => {
            let replacement = ContactCard::parse(&card)?;
            compare(&replacement, &fingerprint)?;
            check_new(&records, &replacement)?;
            let (_, old) = records
                .iter_mut()
                .find(|(rid, r)| *rid == id && r.private.is_none() && r.status != Status::Retired)
                .ok_or("Contact introuvable")?;
            let alias = old.alias.clone();
            if records.iter().any(|(rid, r)| {
                *rid != id
                    && r.private.is_none()
                    && r.alias == alias
                    && matches!(r.status, Status::Verified | Status::Unverified)
            }) {
                return Err("Ce contact a déjà une clé active".into());
            }
            let (_, old) = records
                .iter_mut()
                .find(|(rid, _)| *rid == id)
                .ok_or_else(invalid)?;
            if old.status != Status::Revoked {
                old.status = Status::Retired;
            }
            save_record(conn, key, user, &id, old).await?;
            Record {
                alias,
                card: replacement,
                status: Status::Verified,
                private: None,
            }
        }
        IdentityAction::Revoke { id } => {
            let (_, record) = records
                .iter_mut()
                .find(|(rid, _)| *rid == id)
                .ok_or("Identité ou contact introuvable")?;
            record.status = Status::Revoked;
            return save_record(conn, key, user, &id, record).await;
        }
    };
    check_new(&records, &new_record.card)?;
    save_record(
        conn,
        key,
        user,
        &uuid::Uuid::new_v4().to_string(),
        &new_record,
    )
    .await
}

#[tauri::command]
pub async fn sharing_identities(
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<Vec<PublicRecord>, String> {
    let _lease = crate::vault::access(&state, &context).await?;
    let user = crate::validate_session(&state).await?;
    let key = crate::get_or_fetch_vault_key(&state, user).await?;
    let guard = state.db.clone().lock_owned().await;
    let db = guard.as_ref().ok_or_else(invalid)?;
    Ok(overview(
        &load(&mut *db.pool.acquire().await.map_err(error)?, &key, user).await?,
    ))
}
#[tauri::command]
pub async fn sharing_identity_action(
    action: IdentityAction,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<Vec<PublicRecord>, String> {
    let _lease = crate::vault::access(&state, &context).await?;
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Coffre en lecture seule".into());
    }
    let user = crate::validate_session(&state).await?;
    let key = crate::get_or_fetch_vault_key(&state, user).await?;
    let guard = state.db.clone().lock_owned().await;
    let db = guard.as_ref().ok_or_else(invalid)?;
    let mut tx = db.pool.begin().await.map_err(error)?;
    apply_action(&mut tx, &key, user, action).await?;
    let result = overview(&load(&mut tx, &key, user).await?);
    tx.commit().await.map_err(error)?;
    Ok(result)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Recipient {
    fingerprint: String,
    encapsulation: String,
    wrapped_key: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u8,
    sender: ContactCard,
    token_mode: bool,
    recipients: Vec<Recipient>,
    ciphertext_digest: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    manifest: Manifest,
    signature: String,
}
fn wrap_aad(
    version: u8,
    sender: &str,
    recipient: &str,
    encapsulation: &str,
) -> Result<Vec<u8>, String> {
    match version {
        LEGACY_FILE_VERSION | LEGACY_ARCHIVE_VERSION => {
            json(&(SHARE_DOMAIN, "recipient", sender, recipient, encapsulation))
        }
        FILE_VERSION | ARCHIVE_VERSION => json(&(
            SHARE_DOMAIN,
            version,
            "recipient",
            sender,
            recipient,
            encapsulation,
        )),
        _ => Err(invalid()),
    }
}

// Per-recipient KEM -> KDF -> KEK -> CEK, as in RFC 9629 §2 and §5.
// The signed manifest version selects the KDF without any fallback on errors.
fn wrapping_key(
    version: u8,
    secret: &[u8; 32],
    context: &[u8],
) -> Result<Zeroizing<[u8; 32]>, String> {
    match version {
        LEGACY_FILE_VERSION | LEGACY_ARCHIVE_VERSION => {
            let mut key = Zeroizing::new([0u8; 32]);
            hkdf::Hkdf::<Sha256>::new(None, secret)
                .expand(context, &mut *key)
                .map_err(error)?;
            Ok(key)
        }
        FILE_VERSION | ARCHIVE_VERSION => {
            let key =
                secure_vault_crypto::derive_key_hkdf(secret, None, context, 32).map_err(error)?;
            Ok(Zeroizing::new(
                key.expose_secret().try_into().map_err(error)?,
            ))
        }
        _ => Err(invalid()),
    }
}
fn seal_manifest(
    sender: &Record,
    recipients: &[&Record],
    token_mode: bool,
    version: u8,
    encrypt_payload: impl FnOnce(&[u8; 32]) -> Result<String, String>,
) -> Result<(Header, Option<Zeroizing<String>>), String> {
    if !matches!(
        version,
        LEGACY_FILE_VERSION | LEGACY_ARCHIVE_VERSION | FILE_VERSION | ARCHIVE_VERSION
    ) || recipients.len() > MAX_RECIPIENTS
        || token_mode != recipients.is_empty()
        || sender.status != Status::Active
    {
        return Err(invalid());
    }
    let signing = sender.private.as_ref().ok_or_else(invalid)?.signing()?;
    let cek = xwing::random_seed().map_err(error)?;
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    for recipient in recipients {
        if recipient.private.is_some()
            || recipient.status != Status::Verified
            || !seen.insert(recipient.card.fingerprint())
        {
            return Err("Seuls les contacts vérifiés et actifs sont autorisés".into());
        }
        let (secret, ct) =
            xwing::encapsulate(&recipient.card.encryption_public()?).map_err(error)?;
        let encapsulation = STANDARD.encode(ct);
        let aad = wrap_aad(
            version,
            sender.card.fingerprint(),
            recipient.card.fingerprint(),
            &encapsulation,
        )?;
        let kek = wrapping_key(version, &secret, &aad)?;
        let wrapped = encrypt_with_aad(&kek, &*cek, &aad).map_err(error)?;
        entries.push(Recipient {
            fingerprint: recipient.card.fingerprint().to_owned(),
            encapsulation,
            wrapped_key: STANDARD.encode(wrapped.to_bytes()),
        });
    }
    let ciphertext_digest = encrypt_payload(&cek)?;
    let manifest = Manifest {
        version,
        sender: sender.card.clone(),
        token_mode,
        recipients: entries,
        ciphertext_digest,
    };
    let signature = STANDARD.encode(
        signing
            .sign(&json(&(SHARE_DOMAIN, &manifest))?)
            .map_err(error)?,
    );
    let token = token_mode.then(|| Zeroizing::new(STANDARD.encode(&*cek)));
    Ok((
        Header {
            manifest,
            signature,
        },
        token,
    ))
}
fn verify_header(header: &Header) -> Result<(), String> {
    let m = &header.manifest;
    if !matches!(
        m.version,
        LEGACY_FILE_VERSION | LEGACY_ARCHIVE_VERSION | FILE_VERSION | ARCHIVE_VERSION
    ) || m.recipients.len() > MAX_RECIPIENTS
        || m.token_mode != m.recipients.is_empty()
        || m.ciphertext_digest.len() != 128
        || !m
            .ciphertext_digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid());
    }
    m.sender.validate()?;
    let mut seen = HashSet::new();
    for entry in &m.recipients {
        if entry.fingerprint.len() != 64
            || !entry
                .fingerprint
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || !seen.insert(&entry.fingerprint)
        {
            return Err(invalid());
        }
        decode(&entry.encapsulation, xwing::CIPHERTEXT_SIZE)?;
        decode(&entry.wrapped_key, 60)?;
    }
    if !verify_ml_dsa(
        &m.sender.signing_public()?,
        &json(&(SHARE_DOMAIN, m))?,
        &decode(&header.signature, 3309)?,
    )
    .map_err(error)?
    {
        return Err("Signature du fichier invalide".into());
    }
    Ok(())
}
fn recipient_key(
    header: &Header,
    records: &[(String, Record)],
    token: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    verify_header(header)?;
    let manifest = &header.manifest;
    let cek = if manifest.token_mode {
        decode_secret(token.ok_or("Token requis")?, 32)?
    } else {
        if token.is_some() {
            return Err(invalid());
        }
        let (entry, private) = manifest
            .recipients
            .iter()
            .find_map(|entry| {
                records.iter().find_map(|(_, record)| {
                    if record.card.fingerprint() == entry.fingerprint {
                        record.private.as_ref().map(|private| (entry, private))
                    } else {
                        None
                    }
                })
            })
            .ok_or("Aucune de vos identités ne figure parmi les destinataires")?;
        let secret = xwing::decapsulate(
            &*private.seed()?,
            &decode(&entry.encapsulation, xwing::CIPHERTEXT_SIZE)?,
        )
        .map_err(error)?;
        let aad = wrap_aad(
            manifest.version,
            manifest.sender.fingerprint(),
            &entry.fingerprint,
            &entry.encapsulation,
        )?;
        let kek = wrapping_key(manifest.version, &secret, &aad)?;
        decrypt_with_aad(
            &kek,
            &EncryptedBlob::from_bytes(&decode(&entry.wrapped_key, 60)?).map_err(error)?,
            &aad,
        )
        .map_err(error)?
    };
    if cek.len() != 32 {
        return Err(invalid());
    }
    Ok(cek)
}

fn write_package(
    writer: &mut impl Write,
    header: &Header,
    mut ciphertext: impl Read,
) -> Result<(), String> {
    let encoded = json(header)?;
    if encoded.len() > MAX_HEADER {
        return Err(invalid());
    }
    writer.write_all(MAGIC).map_err(error)?;
    writer
        .write_all(&(encoded.len() as u32).to_be_bytes())
        .map_err(error)?;
    writer.write_all(&encoded).map_err(error)?;
    let mut hashed = HashReader::new(&mut ciphertext);
    std::io::copy(&mut hashed, writer).map_err(error)?;
    check_digest(header, hashed.digest)?;
    Ok(())
}
fn read_header(mut reader: impl Read) -> Result<Header, String> {
    let mut magic = [0u8; 10];
    reader.read_exact(&mut magic).map_err(error)?;
    if magic != MAGIC {
        return Err(invalid());
    }
    let mut length = [0u8; 4];
    reader.read_exact(&mut length).map_err(error)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_HEADER {
        return Err(invalid());
    }
    let mut bytes = vec![0; length];
    reader.read_exact(&mut bytes).map_err(error)?;
    let header = serde_json::from_slice(&bytes).map_err(error)?;
    verify_header(&header)?;
    Ok(header)
}

struct HashReader<R> {
    inner: R,
    digest: Sha512,
}
impl<R> HashReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            digest: Sha512::new(),
        }
    }
}
impl<R: Read> Read for HashReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buffer)?;
        self.digest.update(&buffer[..n]);
        Ok(n)
    }
}

fn check_digest(header: &Header, digest: Sha512) -> Result<(), String> {
    if hex::encode(digest.finalize()) != header.manifest.ciphertext_digest {
        return Err("Le contenu chiffré ne correspond pas à la signature".into());
    }
    Ok(())
}

fn inspect_payload(header: &Header, reader: impl Read) -> Result<(), String> {
    let mut reader = HashReader::new(reader);
    let mut magic = [0; 6];
    reader.read_exact(&mut magic).map_err(error)?;
    if &magic != secure_vault_crypto::SENC_MAGIC {
        return Err(invalid());
    }
    std::io::copy(&mut reader, &mut std::io::sink()).map_err(error)?;
    check_digest(header, reader.digest)
}

fn decrypt_payload(
    header: &Header,
    reader: impl Read,
    writer: &mut impl Write,
    records: &[(String, Record)],
    token: Option<&str>,
) -> Result<(), String> {
    let cek = recipient_key(header, records, token)?;
    let key: &[u8; 32] = cek.as_slice().try_into().map_err(error)?;
    let mut hashed = HashReader::new(reader);
    let mut magic = [0; 6];
    hashed.read_exact(&mut magic).map_err(error)?;
    if &magic != secure_vault_crypto::SENC_MAGIC {
        return Err(invalid());
    }
    let mut stream = magic.as_slice().chain(&mut hashed);
    secure_vault_crypto::decrypt_stream(key, &mut stream, writer).map_err(error)?;
    check_digest(header, hashed.digest)
}

#[cfg(test)]
fn seal_package(
    sender: &Record,
    recipients: &[&Record],
    token_mode: bool,
    mut plain: &[u8],
) -> Result<(Header, Vec<u8>, Option<Zeroizing<String>>), String> {
    let mut ciphertext = Vec::new();
    let (header, token) = seal_manifest(sender, recipients, token_mode, FILE_VERSION, |cek| {
        secure_vault_crypto::encrypt_stream(cek, &mut plain, &mut ciphertext, 0).map_err(error)?;
        Ok(hex::encode(Sha512::digest(&ciphertext)))
    })?;
    Ok((header, ciphertext, token))
}
#[cfg(test)]
fn verify_package(header: &Header, ciphertext: &[u8]) -> Result<(), String> {
    verify_header(header)?;
    inspect_payload(header, ciphertext)
}
#[cfg(test)]
fn read_package(mut reader: impl Read) -> Result<(Header, Vec<u8>), String> {
    let header = read_header(&mut reader)?;
    let mut ciphertext = Vec::new();
    reader.read_to_end(&mut ciphertext).map_err(error)?;
    inspect_payload(&header, ciphertext.as_slice())?;
    Ok((header, ciphertext))
}
#[cfg(test)]
fn open_package(
    header: &Header,
    ciphertext: &[u8],
    records: &[(String, Record)],
    token: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut plain = Zeroizing::new(Vec::new());
    decrypt_payload(header, ciphertext, &mut *plain, records, token)?;
    Ok(plain)
}

#[derive(Serialize)]
pub struct SenderInfo {
    fingerprint: String,
    alias: Option<String>,
    trust: &'static str,
    token_mode: bool,
    package_kind: &'static str,
    package_digest: String,
}
fn sender_info(header: &Header, records: &[(String, Record)]) -> SenderInfo {
    let card = &header.manifest.sender;
    let found = records
        .iter()
        .find(|(_, r)| r.card.fingerprint() == card.fingerprint());
    let (alias, trust) = match found {
        Some((_, r)) => (
            Some(r.alias.clone()),
            match r.status {
                Status::Active | Status::Verified => "verified",
                Status::Retired => "retired",
                Status::Revoked => "revoked",
                Status::Unverified => "unverified",
            },
        ),
        None => (None, "unknown"),
    };
    SenderInfo {
        fingerprint: card.fingerprint().to_owned(),
        alias,
        trust,
        token_mode: header.manifest.token_mode,
        package_kind: if matches!(
            header.manifest.version,
            LEGACY_ARCHIVE_VERSION | ARCHIVE_VERSION
        ) {
            "archive"
        } else {
            "file"
        },
        package_digest: header.manifest.ciphertext_digest.clone(),
    }
}

fn checked_path(app: &tauri::AppHandle, output: Option<String>) -> Result<PathBuf, String> {
    #[cfg(target_os = "android")]
    {
        use tauri::Manager;
        if output.is_some() {
            return Err("Destination Android invalide".into());
        }
        let directory = app.path().app_cache_dir().map_err(error)?.join("exports");
        crate::vault::private_directory(&directory)?;
        Ok(directory.join(uuid::Uuid::new_v4().to_string()))
    }
    #[cfg(not(target_os = "android"))]
    {
        use tauri_plugin_fs::FsExt;
        let path = output.ok_or("Sélectionnez une destination")?;
        let home = dirs::home_dir().ok_or_else(invalid)?;
        let path = crate::path_validator::validate_file_path(&path, Some(&home)).map_err(error)?;
        if !app.fs_scope().is_allowed(&path) {
            return Err("Sélectionnez la destination avec le dialogue de sauvegarde".into());
        }
        Ok(path)
    }
}
#[tauri::command]
pub async fn export_sharing_card(
    id: String,
    output_path: Option<String>,
    state: State<'_, AppState>,
    app_handle: tauri::AppHandle,
    context: crate::vault::VaultContext,
) -> Result<String, String> {
    let _lease = crate::vault::access(&state, &context).await?;
    let user = crate::validate_session(&state).await?;
    let key = crate::get_or_fetch_vault_key(&state, user).await?;
    let guard = state.db.lock().await;
    let db = guard.as_ref().ok_or_else(invalid)?;
    let records = load(&mut *db.pool.acquire().await.map_err(error)?, &key, user).await?;
    let (_, record) = records
        .iter()
        .find(|(rid, r)| *rid == id && r.private.is_some() && r.status == Status::Active)
        .ok_or("Identité active introuvable")?;
    let output = checked_path(&app_handle, output_path)?;
    #[cfg(target_os = "android")]
    let mut staging = state.decrypted_temp_files.lock().await;
    crate::commands::files::publish_new_file(&output, |writer| {
        writer.write_all(&json(&record.card)?).map_err(error)
    })?;
    #[cfg(target_os = "android")]
    staging.push(output.to_string_lossy().into_owned());
    Ok(output.to_string_lossy().into_owned())
}

#[tauri::command]
pub async fn read_sharing_card(
    input_path: String,
    state: State<'_, AppState>,
    app_handle: tauri::AppHandle,
    context: crate::vault::VaultContext,
) -> Result<String, String> {
    let _lease = crate::vault::access(&state, &context).await?;
    let (reader, _, _) =
        crate::commands::files::resolve_picker_file(&app_handle, &input_path, None)?;
    let mut text = String::new();
    reader
        .take((MAX_CARD + 1) as u64)
        .read_to_string(&mut text)
        .map_err(error)?;
    let card = ContactCard::parse(&text)?;
    serde_json::to_string(&card).map_err(error)
}

#[derive(Serialize)]
pub struct ShareResult {
    path: String,
    token: Option<String>,
}
impl Drop for ShareResult {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

fn stage_catalog_share(
    sender: &Record,
    recipients: &[&Record],
    token_mode: bool,
    file: &crate::database::SecureFile,
    source: &Path,
    key: &SecureKey,
    destination: &Path,
    flag: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<(StagedOutput, Option<Zeroizing<String>>), String> {
    let parent = destination.parent().ok_or_else(invalid)?;
    let mut encrypted = tempfile::tempfile_in(parent).map_err(error)?;
    let (header, token) = seal_manifest(sender, recipients, token_mode, FILE_VERSION, |cek| {
        let (mut reader, writer) = std::io::pipe().map_err(error)?;
        std::thread::scope(|scope| {
            let mut pipe = CancelWriter {
                inner: writer,
                flag: flag.clone(),
            };
            let producer = scope
                .spawn(move || crate::file_catalog::decrypt_into(file, source, key, &mut pipe));
            let mut encrypted_writer = CancelWriter {
                inner: &mut encrypted,
                flag: flag.clone(),
            };
            let encrypted_result =
                secure_vault_crypto::encrypt_stream(cek, &mut reader, &mut encrypted_writer, 0)
                    .map_err(error);
            drop(reader);
            producer.join().map_err(|_| invalid())??;
            encrypted_result?;
            Ok::<_, String>(())
        })?;
        encrypted.rewind().map_err(error)?;
        let mut hashed = HashReader::new(&mut encrypted);
        let mut sink = CancelWriter {
            inner: std::io::sink(),
            flag: flag.clone(),
        };
        std::io::copy(&mut hashed, &mut sink).map_err(error)?;
        Ok(hex::encode(hashed.digest.finalize()))
    })?;
    encrypted.rewind().map_err(error)?;
    let mut staged = StagedOutput::new(destination)?;
    let mut writer = CancelWriter {
        inner: staged.file_mut(),
        flag: flag.clone(),
    };
    write_package(&mut writer, &header, &mut encrypted)?;
    check_cancelled(flag)?;
    Ok::<_, String>((staged, token))
}

#[tauri::command]
pub async fn create_identity_share(
    file_id: i64,
    recipients: Vec<String>,
    token_mode: bool,
    output_path: Option<String>,
    app_handle: tauri::AppHandle,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<ShareResult, String> {
    let lease = crate::vault::access_owned(&state, &context).await?;
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Coffre en lecture seule".into());
    }
    if recipients.len() > MAX_RECIPIENTS || token_mode != recipients.is_empty() {
        return Err(invalid());
    }
    let output = checked_path(&app_handle, output_path)?;
    let user = crate::validate_session(&state).await?;
    let key = crate::get_or_fetch_vault_key(&state, user).await?;
    let guard = state.db.clone().lock_owned().await;
    let db = guard.as_ref().ok_or_else(invalid)?;
    let file = db
        .get_secure_file(file_id, user)
        .await
        .map_err(error)?
        .ok_or("Fichier introuvable")?;
    let source = crate::commands::files::encrypted_file_path(&state, &file.file_path).await?;
    let records = load(&mut *db.pool.acquire().await.map_err(error)?, &key, user).await?;
    let cancelled = crate::sync_blobs::CancelWork::new();
    let flag = cancelled.0.clone();
    let destination = output.clone();
    // Move both guards into the worker and back, so cancellation of IPC cannot
    // publish a partial file or race with a contact revocation.
    let (result, _lease, _guard) = tokio::task::spawn_blocking(move || {
        let result = (|| {
            let sender = records
                .iter()
                .find(|(_, r)| r.status == Status::Active && r.private.is_some())
                .ok_or("Créez une identité de partage")?;
            let selected: Vec<&Record> = recipients
                .iter()
                .map(|id| {
                    records
                        .iter()
                        .find(|(rid, _)| rid == id)
                        .map(|(_, r)| r)
                        .ok_or_else(invalid)
                })
                .collect::<Result<_, _>>()?;
            stage_catalog_share(
                &sender.1,
                &selected,
                token_mode,
                &file,
                &source,
                &key,
                &destination,
                &flag,
            )
        })();
        (result, lease, guard)
    })
    .await
    .map_err(error)?;
    let (staged, token) = result?;
    #[cfg(target_os = "android")]
    let mut staging = state.decrypted_temp_files.lock().await;
    check_cancelled(&cancelled.0)?;
    staged.publish(&output)?;
    #[cfg(target_os = "android")]
    staging.push(output.to_string_lossy().into_owned());
    Ok(ShareResult {
        path: output.to_string_lossy().into_owned(),
        token: token.map(|s| s.to_string()),
    })
}

#[tauri::command]
pub async fn inspect_identity_share(
    input_path: String,
    state: State<'_, AppState>,
    app_handle: tauri::AppHandle,
    context: crate::vault::VaultContext,
) -> Result<SenderInfo, String> {
    let lease = crate::vault::access_owned(&state, &context).await?;
    let user = crate::validate_session(&state).await?;
    let key = crate::get_or_fetch_vault_key(&state, user).await?;
    let guard = state.db.clone().lock_owned().await;
    let db = guard.as_ref().ok_or_else(invalid)?;
    let records = load(&mut *db.pool.acquire().await.map_err(error)?, &key, user).await?;
    let (reader, _, _) =
        crate::commands::files::resolve_picker_file(&app_handle, &input_path, None)?;
    tokio::task::spawn_blocking(move || {
        let _lease = lease;
        let mut reader = reader;
        let header = read_header(&mut reader)?;
        inspect_payload(&header, reader)?;
        Ok(sender_info(&header, &records))
    })
    .await
    .map_err(error)?
}

#[tauri::command]
pub async fn decrypt_identity_share(
    input_path: String,
    output_path: Option<String>,
    expected_sender: String,
    allow_unverified: bool,
    token: Option<String>,
    state: State<'_, AppState>,
    app_handle: tauri::AppHandle,
    context: crate::vault::VaultContext,
) -> Result<String, String> {
    let token = token.map(Zeroizing::new);
    let lease = crate::vault::access_owned(&state, &context).await?;
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Coffre en lecture seule".into());
    }
    let user = crate::validate_session(&state).await?;
    let output = checked_path(&app_handle, output_path)?;
    let key = crate::get_or_fetch_vault_key(&state, user).await?;
    let guard = state.db.clone().lock_owned().await;
    let db = guard.as_ref().ok_or_else(invalid)?;
    let records = load(&mut *db.pool.acquire().await.map_err(error)?, &key, user).await?;
    let (reader, _, _) =
        crate::commands::files::resolve_picker_file(&app_handle, &input_path, None)?;
    let cancelled = crate::sync_blobs::CancelWork::new();
    let flag = cancelled.0.clone();
    let destination = output.clone();
    let (result, _lease, _guard) = tokio::task::spawn_blocking(move || {
        let result: Result<StagedOutput, String> = (|| {
            let mut reader = reader;
            let header = read_header(&mut reader)?;
            if !matches!(header.manifest.version, LEGACY_FILE_VERSION | FILE_VERSION) {
                return Err("Utilisez l’importation d’archive du coffre".into());
            }
            let sender = sender_info(&header, &records);
            if sender.fingerprint != expected_sender
                || sender.trust == "revoked"
                || (sender.trust != "verified" && !allow_unverified)
            {
                return Err(
                    "Expéditeur révoqué, non vérifié ou différent de celui présenté".into(),
                );
            }
            let mut output = StagedOutput::new(&destination)?;
            let mut writer = CancelWriter {
                inner: output.file_mut(),
                flag: flag.clone(),
            };
            decrypt_payload(
                &header,
                reader,
                &mut writer,
                &records,
                token.as_ref().map(|s| s.as_str()),
            )?;
            check_cancelled(&flag)?;
            Ok(output)
        })();
        (result, lease, guard)
    })
    .await
    .map_err(error)?;
    #[cfg(target_os = "android")]
    let mut staging = state.decrypted_temp_files.lock().await;
    check_cancelled(&cancelled.0)?;
    result?.publish(&output)?;
    #[cfg(target_os = "android")]
    staging.push(output.to_string_lossy().into_owned());
    Ok(output.to_string_lossy().into_owned())
}

#[tauri::command]
pub async fn list_selective_share_items(
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<Vec<crate::selective_sharing::ShareItem>, String> {
    let _lease = crate::vault::access(&state, &context).await?;
    let user = crate::validate_session(&state).await?;
    let key = crate::get_or_fetch_vault_key(&state, user).await?;
    let guard = state.db.lock().await;
    let db = guard.as_ref().ok_or_else(invalid)?;
    crate::selective_sharing::catalogue(db, &key, user).await
}

fn stage_archive_share(
    sender: &Record,
    recipients: &[&Record],
    token_mode: bool,
    archive: crate::selective_sharing::PreparedArchive,
    destination: &Path,
    flag: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<(StagedOutput, Option<Zeroizing<String>>), String> {
    let parent = destination.parent().ok_or_else(invalid)?;
    let mut encrypted = tempfile::tempfile_in(parent).map_err(error)?;
    let (header, token) = seal_manifest(sender, recipients, token_mode, ARCHIVE_VERSION, |cek| {
        let archive_file = crate::backup_stream::open_source(&archive.path)?;
        let mut input = archive.seed.as_slice().chain(archive_file);
        let mut writer = CancelWriter {
            inner: &mut encrypted,
            flag: flag.clone(),
        };
        secure_vault_crypto::encrypt_stream(cek, &mut input, &mut writer, 0).map_err(error)?;
        encrypted.rewind().map_err(error)?;
        let mut hashed = HashReader::new(&mut encrypted);
        let mut sink = CancelWriter {
            inner: std::io::sink(),
            flag: flag.clone(),
        };
        std::io::copy(&mut hashed, &mut sink).map_err(error)?;
        Ok(hex::encode(hashed.digest.finalize()))
    })?;
    encrypted.rewind().map_err(error)?;
    let mut staged = StagedOutput::new(destination)?;
    let mut writer = CancelWriter {
        inner: staged.file_mut(),
        flag: flag.clone(),
    };
    write_package(&mut writer, &header, &mut encrypted)?;
    check_cancelled(flag)?;
    Ok((staged, token))
}

fn selected_records<'a>(
    records: &'a [(String, Record)],
    recipients: &[String],
    token_mode: bool,
) -> Result<(&'a Record, Vec<&'a Record>), String> {
    if recipients.len() > MAX_RECIPIENTS || token_mode != recipients.is_empty() {
        return Err(invalid());
    }
    let sender = records
        .iter()
        .find(|(_, r)| r.status == Status::Active && r.private.is_some())
        .map(|(_, r)| r)
        .ok_or("Créez une identité de partage")?;
    let mut chosen = Vec::new();
    let mut seen = HashSet::new();
    for id in recipients {
        let record = records
            .iter()
            .find(|(rid, r)| rid == id && r.private.is_none() && r.status == Status::Verified)
            .map(|(_, r)| r)
            .ok_or("Destinataire actif et vérifié requis")?;
        if !seen.insert(id) {
            return Err(invalid());
        }
        chosen.push(record);
    }
    Ok((sender, chosen))
}

#[tauri::command]
pub async fn create_selective_share(
    items: Vec<crate::selective_sharing::Selection>,
    recipients: Vec<String>,
    token_mode: bool,
    output_path: Option<String>,
    app_handle: tauri::AppHandle,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<ShareResult, String> {
    crate::selective_sharing::selection_set(&items)?;
    let lease = crate::vault::access_owned(&state, &context).await?;
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Coffre en lecture seule".into());
    }
    let output = checked_path(&app_handle, output_path)?;
    let user = crate::validate_session(&state).await?;
    let key = crate::get_or_fetch_vault_key(&state, user).await?;
    let guard = state.db.clone().lock_owned().await;
    let worker_state = state.inner().clone();
    let cancelled = crate::sync_blobs::CancelWork::new();
    let flag = cancelled.0.clone();
    let destination = output.clone();
    let task = tokio::spawn(async move {
        let db = guard.as_ref().ok_or_else(invalid)?;
        let records = load(&mut *db.pool.acquire().await.map_err(error)?, &key, user).await?;
        selected_records(&records, &recipients, token_mode)?;
        let files = crate::commands::files::files_dir(&worker_state).await?;
        let parent = files.parent().ok_or_else(invalid)?;
        let archive = crate::selective_sharing::prepare_archive(
            &worker_state,
            db,
            &key,
            user,
            &items,
            parent,
            &flag,
        )
        .await?;
        let result = tokio::task::spawn_blocking(move || {
            let (sender, selected) = selected_records(&records, &recipients, token_mode)?;
            stage_archive_share(sender, &selected, token_mode, archive, &destination, &flag)
        })
        .await
        .map_err(error)??;
        Ok::<_, String>((result, lease, guard))
    });
    let ((staged, token), _lease, _guard) = task.await.map_err(error)??;
    #[cfg(target_os = "android")]
    let mut staging = state.decrypted_temp_files.lock().await;
    check_cancelled(&cancelled.0)?;
    staged.publish(&output)?;
    #[cfg(target_os = "android")]
    staging.push(output.to_string_lossy().into_owned());
    Ok(ShareResult {
        path: output.to_string_lossy().into_owned(),
        token: token.map(|s| s.to_string()),
    })
}

fn receive_archive(
    mut reader: impl Read,
    records: &[(String, Record)],
    expected_sender: &str,
    expected_digest: &str,
    allow_unverified: bool,
    token: Option<&str>,
    archive_path: &Path,
    flag: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<Zeroizing<String>, String> {
    let header = read_header(&mut reader)?;
    if !matches!(
        header.manifest.version,
        LEGACY_ARCHIVE_VERSION | ARCHIVE_VERSION
    ) || header.manifest.ciphertext_digest != expected_digest
    {
        return Err("L’archive a changé depuis la vérification".into());
    }
    let sender = sender_info(&header, records);
    if sender.fingerprint != expected_sender
        || sender.trust == "revoked"
        || (sender.trust != "verified" && !allow_unverified)
    {
        return Err("Expéditeur révoqué, non vérifié ou différent de celui présenté".into());
    }
    let mut staged = StagedOutput::new(archive_path)?;
    // The first 32 clear bytes are the random archive secret, retained in memory.
    // All subsequent bytes are the already encrypted v3 backup.
    let writer = CancelWriter {
        inner: staged.file_mut(),
        flag: flag.clone(),
    };
    let mut split = crate::selective_sharing::ArchiveWriter::new(writer);
    decrypt_payload(&header, reader, &mut split, records, token)?;
    let password = split.password()?;
    drop(split);
    check_cancelled(flag)?;
    staged.publish(archive_path)?;
    Ok(password)
}

#[tauri::command]
pub async fn import_selective_share(
    input_path: String,
    expected_sender: String,
    expected_digest: String,
    allow_unverified: bool,
    token: Option<String>,
    state: State<'_, AppState>,
    app_handle: tauri::AppHandle,
    context: crate::vault::VaultContext,
) -> Result<crate::backup_merge::MergeReport, String> {
    let token = token.map(Zeroizing::new);
    let lease = crate::vault::access_owned(&state, &context).await?;
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Coffre en lecture seule".into());
    }
    let user = crate::validate_session(&state).await?;
    let key = crate::get_or_fetch_vault_key(&state, user).await?;
    let guard = state.db.clone().lock_owned().await;
    let db = guard.as_ref().ok_or_else(invalid)?;
    let records = load(&mut *db.pool.acquire().await.map_err(error)?, &key, user).await?;
    let (reader, _, _) =
        crate::commands::files::resolve_picker_file(&app_handle, &input_path, None)?;
    let files = crate::commands::files::files_dir(&state).await?;
    let scratch = crate::sensitive_temp::SensitiveDir::new_in(files.parent().ok_or_else(invalid)?)
        .map_err(error)?;
    let archive_path = scratch.path().join("incoming.svbackup");
    let cancelled = crate::sync_blobs::CancelWork::new();
    let flag = cancelled.0.clone();
    // A detached task retains the scoped guards and encrypted scratch until
    // cleanup. Cancellation is checked again before the merge transaction commits.
    tokio::spawn(async move {
        let _lease = lease;
        let _scratch = scratch;
        let path = archive_path.clone();
        let receive_flag = flag.clone();
        let password = tokio::task::spawn_blocking(move || {
            receive_archive(
                reader,
                &records,
                &expected_sender,
                &expected_digest,
                allow_unverified,
                token.as_ref().map(|s| s.as_str()),
                &path,
                &receive_flag,
            )
        })
        .await
        .map_err(error)??;
        check_cancelled(&flag)?;
        let db = guard.as_ref().ok_or_else(invalid)?;
        crate::backup_merge::merge_shared(&archive_path, &password, db, &key, user, &files, &flag)
            .await
    })
    .await
    .map_err(error)?
}

/// Recover private identities from an authenticated archive without promoting
/// historical keys to active status or overwriting trust decisions in the target.
pub(crate) async fn recover_from_backup(
    source: &Database,
    source_key: &SecureKey,
    source_user: i64,
    target: &mut SqliteConnection,
    target_key: &SecureKey,
    target_user: i64,
) -> Result<usize, String> {
    let source_records = load(
        &mut *source.pool.acquire().await.map_err(error)?,
        source_key,
        source_user,
    )
    .await?;
    let mut existing = load(target, target_key, target_user).await?;
    let mut imported = 0;
    for (_, mut record) in source_records {
        if record.private.is_none() {
            continue;
        }
        if let Some((_, prior)) = existing
            .iter()
            .find(|(_, r)| r.card.fingerprint() == record.card.fingerprint())
        {
            if prior.private.is_none() {
                return Err(
                    "Une identité de l’archive figure déjà comme contact dans le carnet".into(),
                );
            }
            continue;
        }
        check_new(&existing, &record.card)?;
        if record.status == Status::Active {
            record.status = Status::Retired;
        }
        let id = uuid::Uuid::new_v4().to_string();
        save_record(target, target_key, target_user, &id, &record).await?;
        existing.push((id, record));
        imported += 1;
    }
    Ok(imported)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contact(own: &Record, status: Status) -> Record {
        Record {
            alias: "Contact".into(),
            card: own.card.clone(),
            status,
            private: None,
        }
    }

    #[test]
    fn invalid_cards_and_substitutions_fail() {
        let alice = Record::generate().unwrap();
        let mallory = Record::generate().unwrap();
        assert_ne!(alice.card.fingerprint(), mallory.card.fingerprint());
        assert_ne!(
            alice.card.body.encryption_fingerprint,
            alice.card.body.signing_fingerprint
        );
        alice.card.validate().unwrap();
        let mut card = alice.card.clone();
        card.body.encryption_key = mallory.card.body.encryption_key.clone();
        assert!(card.validate().is_err());
        card = alice.card.clone();
        card.body.signing_key = mallory.card.body.signing_key.clone();
        assert!(card.validate().is_err());
        card = alice.card.clone();
        card.body.version = 2;
        assert!(card.validate().is_err());
        card = alice.card.clone();
        card.signature = mallory.card.signature.clone();
        assert!(card.validate().is_err());
        assert!(ContactCard::parse("{}").is_err());
        // Even a correctly self-signed card must fail the KEM public-key checks.
        let signing = alice.private.as_ref().unwrap().signing().unwrap();
        for invalid_mlkem in [false, true] {
            let mut public = alice.card.encryption_public().unwrap();
            if invalid_mlkem {
                public[..3].fill(0xff); // noncanonical ML-KEM coefficients
            } else {
                public[1184..].fill(0); // non-contributory X25519
            }
            let body = ContactCard::body_for(&public, &alice.card.signing_public().unwrap());
            let signature =
                STANDARD.encode(signing.sign(&json(&(CARD_DOMAIN, &body)).unwrap()).unwrap());
            assert!(ContactCard { body, signature }.validate().is_err());
        }
        let serialized = serde_json::to_string(&alice.card).unwrap();
        assert!(!serialized.contains(&alice.private.as_ref().unwrap().kem_seed));
        assert!(!serialized.contains("signing_der"));
        assert!(compare(&alice.card, mallory.card.fingerprint()).is_err());
    }

    #[test]
    fn sharing_kdf_versions_and_legacy_file_compatibility() {
        let input = [0x42; 32];
        let info = b"fixture-context";
        for (version, expected) in [
            (
                LEGACY_FILE_VERSION,
                "678c3bbe9ea258988d94a507e4c45da079ce9a74cf2eb6b54991b57900ec68de",
            ),
            (
                LEGACY_ARCHIVE_VERSION,
                "678c3bbe9ea258988d94a507e4c45da079ce9a74cf2eb6b54991b57900ec68de",
            ),
            (
                FILE_VERSION,
                "268cbac415463432ff4ebb31c0f828901ce0ae8403d3542947bc0f00f8e30080",
            ),
            (
                ARCHIVE_VERSION,
                "268cbac415463432ff4ebb31c0f828901ce0ae8403d3542947bc0f00f8e30080",
            ),
        ] {
            assert_eq!(
                hex::encode(&*wrapping_key(version, &input, info).unwrap()),
                expected
            );
        }
        assert!(wrapping_key(0, &input, info).is_err());
        assert_eq!(
            wrap_aad(LEGACY_FILE_VERSION, "sender", "recipient", "encap").unwrap(),
            br#"["fluxlock/file-share/v1","recipient","sender","recipient","encap"]"#
        );
        assert_eq!(
            wrap_aad(FILE_VERSION, "sender", "recipient", "encap").unwrap(),
            br#"["fluxlock/file-share/v1",3,"recipient","sender","recipient","encap"]"#
        );
        let alice = Record::generate().unwrap();
        let bob = Record::generate().unwrap();
        let bob_contact = contact(&bob, Status::Verified);
        let records = [("bob".into(), bob)];
        let message = b"legacy file";
        for version in [LEGACY_FILE_VERSION, FILE_VERSION] {
            let mut ct = Vec::new();
            let (mut header, _) = seal_manifest(&alice, &[&bob_contact], false, version, |cek| {
                secure_vault_crypto::encrypt_stream(cek, &mut message.as_slice(), &mut ct, 0)
                    .map_err(error)?;
                Ok(hex::encode(Sha512::digest(&ct)))
            })
            .unwrap();
            assert_eq!(sender_info(&header, &records).package_kind, "file");
            assert_eq!(
                &*open_package(&header, &ct, &records, None).unwrap(),
                message
            );
            // Modifying a version breaks the signature; even an authenticated
            // inconsistent version cannot trigger a fallback to the old KDF.
            header.manifest.version = if version == FILE_VERSION {
                LEGACY_FILE_VERSION
            } else {
                FILE_VERSION
            };
            assert!(verify_header(&header).is_err());
            header.signature = STANDARD.encode(
                alice
                    .private
                    .as_ref()
                    .unwrap()
                    .signing()
                    .unwrap()
                    .sign(&json(&(SHARE_DOMAIN, &header.manifest)).unwrap())
                    .unwrap(),
            );
            verify_header(&header).unwrap();
            assert!(open_package(&header, &ct, &records, None).is_err());
        }
    }

    #[test]
    fn multiple_recipients_signature_token_and_ciphertext_tampering() {
        let alice = Record::generate().unwrap();
        let bob = Record::generate().unwrap();
        let carol = Record::generate().unwrap();
        let mallory = Record::generate().unwrap();
        let bob_contact = contact(&bob, Status::Verified);
        let carol_contact = contact(&carol, Status::Verified);
        let message = b"synthetic document";
        assert!(seal_package(
            &alice,
            &[&contact(&bob, Status::Unverified)],
            false,
            message
        )
        .is_err());
        assert!(seal_package(&alice, &[&bob_contact, &bob_contact], false, message).is_err());
        let (mut header, mut ciphertext, token) =
            seal_package(&alice, &[&bob_contact, &carol_contact], false, message).unwrap();
        assert!(token.is_none());
        let mut wire = Vec::new();
        write_package(&mut wire, &header, ciphertext.as_slice()).unwrap();
        let (parsed, encrypted) = read_package(wire.as_slice()).unwrap();
        assert_eq!(sender_info(&parsed, &[]).trust, "unknown");
        assert_eq!(
            sender_info(&parsed, &[("a".into(), contact(&alice, Status::Verified))]).trust,
            "verified"
        );
        assert_eq!(
            sender_info(&parsed, &[("a".into(), contact(&alice, Status::Revoked))]).trust,
            "revoked"
        );
        let mut bob = bob;
        bob.status = Status::Retired;
        let bob_records = [("bob".into(), bob)];
        assert_eq!(
            &*open_package(&parsed, &encrypted, &bob_records, None).unwrap(),
            message
        );
        assert_eq!(
            &*open_package(&parsed, &encrypted, &[("carol".into(), carol)], None).unwrap(),
            message
        );
        assert!(open_package(&parsed, &encrypted, &[("mallory".into(), mallory)], None).is_err());
        ciphertext[0] ^= 1;
        assert!(verify_package(&header, &ciphertext).is_err());
        ciphertext[0] ^= 1;
        header.manifest.recipients.swap(0, 1);
        assert!(verify_package(&header, &ciphertext).is_err());
        assert!(read_package(&wire[..wire.len() - 1]).is_err());
        header.manifest.recipients.swap(0, 1);
        header.signature = STANDARD.encode([0u8; 3309]);
        assert!(verify_package(&header, &ciphertext).is_err());

        // Even a legitimately signed substitution of the recipient fingerprint
        // cannot make the original encapsulation/wrap decrypt under another key.
        let outsider = Record::generate().unwrap();
        let (mut substituted, encrypted, _) =
            seal_package(&alice, &[&bob_contact], false, message).unwrap();
        substituted.manifest.recipients[0].fingerprint = outsider.card.fingerprint().into();
        substituted.signature = STANDARD.encode(
            alice
                .private
                .as_ref()
                .unwrap()
                .signing()
                .unwrap()
                .sign(&json(&(SHARE_DOMAIN, &substituted.manifest)).unwrap())
                .unwrap(),
        );
        verify_package(&substituted, &encrypted).unwrap();
        assert!(open_package(
            &substituted,
            &encrypted,
            &[("outsider".into(), outsider)],
            None
        )
        .is_err());

        let (token_header, token_ct, token) = seal_package(&alice, &[], true, message).unwrap();
        let token = token.unwrap();
        assert_eq!(
            &*open_package(&token_header, &token_ct, &[], Some(&token)).unwrap(),
            message
        );
        assert!(open_package(
            &token_header,
            &token_ct,
            &[],
            Some(&STANDARD.encode([5; 32]))
        )
        .is_err());
        assert!(open_package(&token_header, &token_ct, &[], None).is_err());
        assert!(!serde_json::to_string(&token_header)
            .unwrap()
            .contains(token.as_str()));
    }

    async fn fixture(path: &std::path::Path, name: &str) -> (Database, i64, SecureKey) {
        let db = Database::new(path).await.unwrap();
        db.initialize().await.unwrap();
        let user = db
            .create_user(name, &format!("{name}@example.test"), "hash", "salt")
            .await
            .unwrap();
        (
            db,
            user,
            SecureKey::from_slice(&[if name == "alice" { 13 } else { 23 }; 32]),
        )
    }

    #[tokio::test]
    async fn selective_archive_roundtrip_and_recipient_authentication() {
        use crate::selective_sharing::{ItemKind as K, Selection};
        use serde_json::json;
        let dir = tempfile::tempdir().unwrap();
        let source_root = dir.path().join("source");
        let files = source_root.join("files");
        std::fs::create_dir_all(&files).unwrap();
        let (db, user, key) = fixture(&source_root.join("vault.db"), "alice").await;
        crate::identity_store::migrate(&db, &key, user)
            .await
            .unwrap();
        let state = AppState::new(&crate::config::Config::default());
        *state.data_dir.lock().await = Some(source_root.clone());
        let mut tx = db.pool.begin().await.unwrap();
        let mut choices = Vec::new();
        for (title, password, choose_password, choose_otp) in [
            ("Both", "both-secret", true, true),
            ("Password only", "password-secret", true, false),
            ("OTP only", "must-not-export", false, true),
            ("Excluded", "excluded-secret", false, false),
        ] {
            let id = crate::sync_portable::write_simple(
                &mut tx,
                "passwords",
                &json!({
                    "title":title,"username":"fixture","password":password,"url":null,
                    "notes":null,"category":null,"totp_secret":"JBSWY3DPEHPK3PXP"
                }),
                &key,
                user,
                None,
            )
            .await
            .unwrap();
            if choose_password {
                choices.push(Selection {
                    kind: K::Passwords,
                    id,
                });
            }
            if choose_otp {
                choices.push(Selection {
                    kind: K::PasswordTotp,
                    id,
                });
            }
        }
        for (kind, table, value) in [
            (
                K::TotpEntries,
                "totp_entries",
                json!({"issuer":"Standalone","account":"synthetic","secret_uri":"otpauth://totp/Standalone:synthetic?secret=JBSWY3DPEHPK3PXP&issuer=Standalone","algorithm":"SHA1","digits":6,"period":30}),
            ),
            (
                K::PaymentCards,
                "payment_cards",
                json!({"title":"Fixture","cardholder_name":"Synthetic","card_number":"4111111111111111","brand":"visa","last4":"1111","exp_month":"12","exp_year":"2030","cvv":"123","notes":null}),
            ),
            (
                K::IdentityDocuments,
                "identity_documents",
                json!({"doc_type":"passport","title":"Fixture","full_name":"Synthetic","document_number":"SYNTHETIC","issuing_authority":null,"issue_date":null,"expiry_date":null,"nationality":null,"birth_date":null,"notes":null,"sd_jwt_credential":null}),
            ),
            (
                K::SecureKeys,
                "secure_keys",
                json!({"key_name":"API fixture","key_type":"symmetric","algorithm":"opaque","key_data":"synthetic-api-key"}),
            ),
            (
                K::AutofillProfiles,
                "autofill_profiles",
                json!({"title":"Profil fixture","given_name":"Synthetic","email":"fixture@example.test"}),
            ),
        ] {
            let id = crate::sync_portable::write_simple(&mut tx, table, &value, &key, user, None)
                .await
                .unwrap();
            choices.push(Selection { kind, id });
        }
        tx.commit().await.unwrap();
        let request = crate::passkey_service::Ceremony {
            mode: "create".into(),
            origin: "https://example.test".into(),
            rp_id: "example.test".into(),
            rp_name: "Fixture".into(),
            challenge: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE".into(),
            user_handle: vec![1, 2, 3],
            user_name: "fixture".into(),
            display_name: "Synthetic".into(),
            algorithm: -8,
            allow: vec![],
            exclude: vec![],
            cred_props: false,
        };
        let registration = crate::passkey_service::prepare_registration(&db, &key, user, &request)
            .await
            .unwrap();
        crate::passkey_service::commit_registration(&db, user, registration)
            .await
            .unwrap();
        let passkey_id: i64 = sqlx::query_scalar("SELECT id FROM passkeys")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        choices.push(Selection {
            kind: K::Passkeys,
            id: passkey_id,
        });
        let mut attachment = 0;
        for (name, payload, selected) in [
            ("selected.txt", b"selected file".as_slice(), true),
            ("second.txt", b"second file".as_slice(), true),
            ("excluded.txt", b"excluded file".as_slice(), false),
        ] {
            let path = files.join(format!("{name}.senc"));
            let mut writer = std::fs::File::create(&path).unwrap();
            let (size, hash) =
                crate::crypto::encrypt_file_stream_with_hash(&key, &mut &*payload, &mut writer, 0)
                    .unwrap();
            let id = crate::file_catalog::create(
                &db,
                &key,
                user,
                name,
                path.to_str().unwrap(),
                size as i64,
                None,
                Some(&hash),
            )
            .await
            .unwrap();
            if selected {
                choices.push(Selection {
                    kind: K::SecureFiles,
                    id,
                });
            }
            if name == "selected.txt" {
                attachment = id;
            }
        }
        let mut tx = db.pool.begin().await.unwrap();
        let note = crate::commands::notes::sync_write(
            &mut tx,
            &key,
            user,
            None,
            "Note fixture",
            "Private body",
            Some(attachment),
        )
        .await
        .unwrap();
        crate::sync_journal::finish_note(&mut tx, user, note)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        choices.push(Selection {
            kind: K::SecureNotes,
            id: note,
        });
        let available = crate::selective_sharing::catalogue(&db, &key, user)
            .await
            .unwrap();
        for choice in &choices {
            assert!(
                available
                    .iter()
                    .any(|item| item.kind == choice.kind && item.id == choice.id && item.available),
                "{choice:?}"
            );
        }
        assert!(crate::selective_sharing::selection_set(&[]).is_err());
        assert!(crate::selective_sharing::selection_set(&[choices[0], choices[0]]).is_err());
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let prepared = crate::selective_sharing::prepare_archive(
            &state,
            &db,
            &key,
            user,
            &choices,
            dir.path(),
            &flag,
        )
        .await
        .unwrap();
        let alice = Record::generate().unwrap();
        let bob = Record::generate().unwrap();
        let carol = Record::generate().unwrap();
        let bob_contact = contact(&bob, Status::Verified);
        let carol_contact = contact(&carol, Status::Verified);
        // Check compatibility with a complete pre-migration archive.
        let mut legacy_ct = Vec::new();
        let (legacy_header, _) = seal_manifest(
            &alice,
            &[&bob_contact],
            false,
            LEGACY_ARCHIVE_VERSION,
            |cek| {
                let file = crate::backup_stream::open_source(&prepared.path)?;
                let mut input = prepared.seed.as_slice().chain(file);
                secure_vault_crypto::encrypt_stream(cek, &mut input, &mut legacy_ct, 0)
                    .map_err(error)?;
                Ok(hex::encode(Sha512::digest(&legacy_ct)))
            },
        )
        .unwrap();
        let mut legacy_wire = Vec::new();
        write_package(&mut legacy_wire, &legacy_header, legacy_ct.as_slice()).unwrap();
        let package = dir.path().join("selected.fluxshare");
        let (staged, token) = stage_archive_share(
            &alice,
            &[&bob_contact, &carol_contact],
            false,
            prepared,
            &package,
            &flag,
        )
        .unwrap();
        assert!(token.is_none());
        staged.publish(&package).unwrap();
        let header = read_header(&mut std::fs::File::open(&package).unwrap()).unwrap();
        assert_eq!(header.manifest.version, ARCHIVE_VERSION);
        let digest = &header.manifest.ciphertext_digest;
        let sender = alice.card.fingerprint();
        let mut bob_records = vec![
            ("bob".into(), bob),
            ("alice".into(), contact(&alice, Status::Verified)),
        ];
        let carol_records = vec![
            ("carol".into(), carol),
            ("alice".into(), contact(&alice, Status::Verified)),
        ];
        let stranger = vec![("stranger".into(), Record::generate().unwrap())];
        for (records, expected, allow) in [
            (&stranger, digest.as_str(), true),
            (&bob_records, "wrong-digest", false),
        ] {
            let rejected = dir.path().join("rejected.svbackup");
            assert!(receive_archive(
                std::fs::File::open(&package).unwrap(),
                records,
                sender,
                expected,
                allow,
                None,
                &rejected,
                &flag
            )
            .is_err());
            assert!(!rejected.exists());
        }
        // A valid recipient must explicitly accept an unknown sender, and
        // locally revoked senders are refused even when consent is supplied.
        // Use the actual recipient identity without the sender contact.
        let unknown_recipient = &bob_records[..1];
        let rejected = dir.path().join("unknown.svbackup");
        assert!(receive_archive(
            std::fs::File::open(&package).unwrap(),
            unknown_recipient,
            sender,
            digest,
            false,
            None,
            &rejected,
            &flag
        )
        .is_err());
        assert!(!rejected.exists());
        bob_records[1].1.status = Status::Revoked;
        assert!(receive_archive(
            std::fs::File::open(&package).unwrap(),
            &bob_records,
            sender,
            digest,
            true,
            None,
            &rejected,
            &flag
        )
        .is_err());
        bob_records[1].1.status = Status::Verified;
        let mut corrupted = std::fs::read(&package).unwrap();
        *corrupted.last_mut().unwrap() ^= 1;
        assert!(receive_archive(
            corrupted.as_slice(),
            &bob_records,
            sender,
            digest,
            false,
            None,
            &rejected,
            &flag
        )
        .is_err());
        assert!(!rejected.exists());
        let incoming = dir.path().join("received.svbackup");
        let password = receive_archive(
            std::fs::File::open(&package).unwrap(),
            &bob_records,
            sender,
            digest,
            false,
            None,
            &incoming,
            &flag,
        )
        .unwrap();
        let other = dir.path().join("second-recipient.svbackup");
        assert_eq!(
            *receive_archive(
                std::fs::File::open(&package).unwrap(),
                &carol_records,
                sender,
                digest,
                false,
                None,
                &other,
                &flag
            )
            .unwrap(),
            *password
        );
        // Inspect the actual transmitted archive before restore rewrites paths.
        let inspection = dir.path().join("inspection");
        std::fs::create_dir(&inspection).unwrap();
        let inspect_db = inspection.join("raw.db");
        let inspect_files = inspection.join("files");
        std::fs::create_dir(&inspect_files).unwrap();
        crate::backup_stream::extract(&incoming, &password, &inspect_db, &inspect_files).unwrap();
        let raw_bytes = std::fs::read(&inspect_db).unwrap();
        let local_path = dir.path().to_str().unwrap().as_bytes();
        assert!(!raw_bytes
            .windows(local_path.len())
            .any(|bytes| bytes == local_path));
        let raw_db = Database::new(&inspect_db).await.unwrap();
        let stored_paths: Vec<String> = sqlx::query_scalar("SELECT file_path FROM secure_files")
            .fetch_all(&raw_db.pool)
            .await
            .unwrap();
        assert!(stored_paths
            .iter()
            .all(|name| crate::backup_stream::safe_name(name)));
        let journal_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sync_oplog")
            .fetch_one(&raw_db.pool)
            .await
            .unwrap();
        assert_eq!(journal_count, 0);
        raw_db.pool.close().await;
        let target_root = dir.path().join("target");
        std::fs::create_dir(&target_root).unwrap();
        let target_files = target_root.join("files");
        let (target, target_user, target_key) = fixture(&target_root.join("vault.db"), "bob").await;
        let report = crate::backup_merge::merge_shared(
            &incoming,
            &password,
            &target,
            &target_key,
            target_user,
            &target_files,
            &flag,
        )
        .await
        .unwrap();
        assert_eq!(report.imported, 12, "{report:?}");
        assert!(report.incompatibilities.is_empty(), "{report:?}");
        let snapshot = crate::sync_journal::snapshot("passwords", "r").unwrap();
        let rows: Vec<String> =
            sqlx::query_scalar(&format!("SELECT {snapshot} FROM passwords r ORDER BY id"))
                .fetch_all(&target.pool)
                .await
                .unwrap();
        assert_eq!(rows.len(), 2);
        for (raw, title, expected_otp, secret) in [
            (&rows[0], "Both", true, "both-secret"),
            (&rows[1], "Password only", false, "password-secret"),
        ] {
            let clear = crate::sync_portable::decode_for_replication(
                "passwords",
                &serde_json::from_str(raw).unwrap(),
                &target_key,
            )
            .unwrap();
            assert_eq!(clear.0["title"], title);
            assert_eq!(clear.0["password"], secret);
            assert_eq!(!clear.0["totp_secret"].is_null(), expected_otp);
        }
        for (table, expected) in [
            ("totp_entries", 2),
            ("secure_files", 2),
            ("secure_notes", 1),
            ("payment_cards", 1),
            ("autofill_profiles", 1),
            ("identity_documents", 1),
            ("secure_keys", 1),
            ("passkeys", 1),
            ("sharing_identities", 0),
        ] {
            let count: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table}"))
                .fetch_one(&target.pool)
                .await
                .unwrap();
            assert_eq!(count, expected, "{table}");
        }
        let target_rows: Vec<crate::database::SecureFile> =
            sqlx::query_as("SELECT * FROM secure_files ORDER BY id")
                .fetch_all(&target.pool)
                .await
                .unwrap();
        for (row, expected_name, expected_content) in [
            (&target_rows[0], "selected.txt", b"selected file".as_slice()),
            (&target_rows[1], "second.txt", b"second file".as_slice()),
        ] {
            let mut clear = Vec::new();
            assert_eq!(
                crate::file_catalog::read_metadata(row, &target_key)
                    .unwrap()
                    .filename,
                expected_name
            );
            crate::file_catalog::decrypt_into(
                row,
                Path::new(&row.file_path),
                &target_key,
                &mut clear,
            )
            .unwrap();
            assert_eq!(clear, expected_content);
        }
        let linked: i64 = sqlx::query_scalar("SELECT file_id FROM note_attachments")
            .fetch_one(&target.pool)
            .await
            .unwrap();
        assert_eq!(linked, target_rows[0].id);
        let legacy_archive = dir.path().join("legacy.svbackup");
        assert_eq!(
            sender_info(&legacy_header, &bob_records).package_kind,
            "archive"
        );
        let legacy_password = receive_archive(
            legacy_wire.as_slice(),
            &bob_records,
            sender,
            &legacy_header.manifest.ciphertext_digest,
            false,
            None,
            &legacy_archive,
            &flag,
        )
        .unwrap();
        assert_eq!(*legacy_password, *password);
        let repeat = crate::backup_merge::merge_shared(
            &legacy_archive,
            &legacy_password,
            &target,
            &target_key,
            target_user,
            &target_files,
            &flag,
        )
        .await
        .unwrap();
        assert_eq!(repeat.imported, 0, "{repeat:?}");
        assert_eq!(repeat.duplicates, 12, "{repeat:?}");
        // A single linked OTP can be shared in token mode independently.
        let otp_choice = choices.iter().find(|c| c.kind == K::PasswordTotp).unwrap();
        let single = crate::selective_sharing::prepare_archive(
            &state,
            &db,
            &key,
            user,
            &[*otp_choice],
            dir.path(),
            &flag,
        )
        .await
        .unwrap();
        let token_package = dir.path().join("token.fluxshare");
        let (stage, token) =
            stage_archive_share(&alice, &[], true, single, &token_package, &flag).unwrap();
        stage.publish(&token_package).unwrap();
        let token = token.unwrap();
        let header = read_header(&mut std::fs::File::open(&token_package).unwrap()).unwrap();
        let token_archive = dir.path().join("token.svbackup");
        assert!(receive_archive(
            std::fs::File::open(&token_package).unwrap(),
            &bob_records,
            sender,
            &header.manifest.ciphertext_digest,
            false,
            Some("wrong"),
            &token_archive,
            &flag
        )
        .is_err());
        let token_password = receive_archive(
            std::fs::File::open(&token_package).unwrap(),
            &bob_records,
            sender,
            &header.manifest.ciphertext_digest,
            false,
            Some(&token),
            &token_archive,
            &flag,
        )
        .unwrap();
        let result = crate::backup_merge::merge_shared(
            &token_archive,
            &token_password,
            &target,
            &target_key,
            target_user,
            &target_files,
            &flag,
        )
        .await
        .unwrap();
        assert_eq!(result.imported, 1);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passwords")
            .fetch_one(&target.pool)
            .await
            .unwrap();
        assert_eq!(count, 2);
    }

    #[tokio::test]
    async fn encrypted_carnet_rotation_revocation_and_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let (db, user, key) = fixture(&dir.path().join("alice.db"), "alice").await;
        let (other, other_user, other_key) = fixture(&dir.path().join("bob.db"), "bob").await;
        let bob = Record::generate().unwrap();
        let replacement = Record::generate().unwrap();
        let bob_card = serde_json::to_string(&bob.card).unwrap();
        let replacement_card = serde_json::to_string(&replacement.card).unwrap();
        let mut tx = db.pool.begin().await.unwrap();
        apply_action(&mut tx, &key, user, IdentityAction::Generate)
            .await
            .unwrap();
        apply_action(
            &mut tx,
            &key,
            user,
            IdentityAction::Import {
                alias: "Bob".into(),
                card: bob_card,
            },
        )
        .await
        .unwrap();
        let records = load(&mut tx, &key, user).await.unwrap();
        let own = records.iter().find(|(_, r)| r.private.is_some()).unwrap();
        let contact = records.iter().find(|(_, r)| r.private.is_none()).unwrap();
        let own_id = own.0.clone();
        let contact_id = contact.0.clone();
        // Same contact name with a different key cannot silently replace the pin.
        assert!(apply_action(
            &mut tx,
            &key,
            user,
            IdentityAction::Import {
                alias: "bob".into(),
                card: replacement_card.clone()
            }
        )
        .await
        .is_err());
        assert!(apply_action(
            &mut tx,
            &key,
            user,
            IdentityAction::Verify {
                id: contact_id.clone(),
                fingerprint: replacement.card.fingerprint().into()
            }
        )
        .await
        .is_err());
        apply_action(
            &mut tx,
            &key,
            user,
            IdentityAction::Verify {
                id: contact_id.clone(),
                fingerprint: bob.card.fingerprint().into(),
            },
        )
        .await
        .unwrap();
        assert!(apply_action(
            &mut tx,
            &key,
            user,
            IdentityAction::Replace {
                id: contact_id.clone(),
                card: replacement_card.clone(),
                fingerprint: bob.card.fingerprint().into()
            }
        )
        .await
        .is_err());
        apply_action(
            &mut tx,
            &key,
            user,
            IdentityAction::Replace {
                id: contact_id.clone(),
                card: replacement_card,
                fingerprint: replacement.card.fingerprint().into(),
            },
        )
        .await
        .unwrap();
        apply_action(
            &mut tx,
            &key,
            user,
            IdentityAction::Rotate { id: own_id.clone() },
        )
        .await
        .unwrap();
        let records = load(&mut tx, &key, user).await.unwrap();
        assert!(records
            .iter()
            .any(|(id, r)| id == &own_id && r.status == Status::Retired));
        assert_eq!(
            records
                .iter()
                .filter(|(_, r)| r.status == Status::Active)
                .count(),
            1
        );
        assert!(records
            .iter()
            .any(|(id, r)| id == &contact_id && r.status == Status::Retired));
        let new_contact = records
            .iter()
            .find(|(_, r)| r.card.fingerprint() == replacement.card.fingerprint())
            .unwrap();
        apply_action(
            &mut tx,
            &key,
            user,
            IdentityAction::Revoke {
                id: new_contact.0.clone(),
            },
        )
        .await
        .unwrap();
        let old_own = records.iter().find(|(id, _)| id == &own_id).unwrap();
        let mut historical = super::tests::contact(&old_own.1, Status::Verified);
        historical.alias = "Alice".into();
        let (header, ct, _) = seal_package(&bob, &[&historical], false, b"old file").unwrap();
        tx.commit().await.unwrap();
        let mut target = other.pool.begin().await.unwrap();
        assert_eq!(
            recover_from_backup(&db, &key, user, &mut target, &other_key, other_user)
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            recover_from_backup(&db, &key, user, &mut target, &other_key, other_user)
                .await
                .unwrap(),
            0
        );
        let recovered = load(&mut target, &other_key, other_user).await.unwrap();
        assert_eq!(
            &*open_package(&header, &ct, &recovered, None).unwrap(),
            b"old file"
        );
        assert!(recovered.iter().all(|(_, r)| r.status == Status::Retired));
        target.commit().await.unwrap();
        let sealed: String = sqlx::query_scalar("SELECT sealed FROM sharing_identities WHERE id=?")
            .bind(&own_id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert!(sealed.starts_with("v3:field:"));
        assert!(!sealed.contains(&old_own.1.private.as_ref().unwrap().kem_seed));
        let mut conn = db.pool.acquire().await.unwrap();
        assert!(load(&mut conn, &other_key, user).await.is_err());
        sqlx::query("UPDATE sharing_identities SET sealed=? WHERE id=?")
            .bind(&sealed)
            .bind(&contact_id)
            .execute(&mut *conn)
            .await
            .unwrap();
        assert!(load(&mut conn, &key, user).await.is_err());
    }
    #[tokio::test]
    async fn native_catalog_stream_and_authenticated_archive_recover_identity() {
        let directory = tempfile::tempdir().unwrap();
        let db_path = directory.path().join("vault.db");
        let db = Database::new(&db_path).await.unwrap();
        db.initialize().await.unwrap();
        let password = "synthetic archive sharing identity password";
        let salt = crate::crypto::generate_salt();
        let user = db
            .create_user(
                "archive",
                "archive@example.test",
                &crate::crypto::hash_password(password).unwrap(),
                &STANDARD.encode(&salt),
            )
            .await
            .unwrap();
        let key =
            crate::crypto::derive_encryption_key_from_password_secure(password, &salt).unwrap();
        let files = directory.path().join("files");
        std::fs::create_dir(&files).unwrap();
        let source = files.join("file.senc");
        let size = 34 * 1024 * 1024u64;
        let mut raw = std::io::repeat(0xa5).take(size);
        let (length, hash) = crate::commands::files::publish_new_file(&source, |writer| {
            crate::crypto::encrypt_file_stream_with_hash(&key, &mut raw, writer, 0).map_err(error)
        })
        .unwrap();
        let id = crate::file_catalog::create(
            &db,
            &key,
            user,
            "synthetic.bin",
            source.to_str().unwrap(),
            length as i64,
            None,
            Some(&hash),
        )
        .await
        .unwrap();
        let file = db.get_secure_file(id, user).await.unwrap().unwrap();
        let mut tx = db.pool.begin().await.unwrap();
        apply_action(&mut tx, &key, user, IdentityAction::Generate)
            .await
            .unwrap();
        let records = load(&mut tx, &key, user).await.unwrap();
        let own = records.iter().find(|(_, r)| r.private.is_some()).unwrap();
        let sender = Record::generate().unwrap();
        let recipient = contact(&own.1, Status::Verified);
        let shared = directory.path().join("document.fluxshare");
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (staged, token) = stage_catalog_share(
            &sender,
            &[&recipient],
            false,
            &file,
            &source,
            &key,
            &shared,
            &flag,
        )
        .unwrap();
        assert!(token.is_none());
        staged.publish(&shared).unwrap();
        let mut reader = std::fs::File::open(&shared).unwrap();
        let header = read_header(&mut reader).unwrap();
        inspect_payload(&header, reader).unwrap();
        apply_action(
            &mut tx,
            &key,
            user,
            IdentityAction::Rotate { id: own.0.clone() },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();

        // Create an authentic complete backup, then restore into a different
        // directory and open the original share with the now historical key.
        let archive = crate::backup_manager::create_backup(
            &db,
            &files,
            password,
            "archive",
            &directory.path().join("archives"),
        )
        .await
        .unwrap();
        let restored_path = directory.path().join("restored.db");
        let restored_files = directory.path().join("restored-files");
        crate::backup_manager::restore_backup(&archive, password, &restored_path, &restored_files)
            .await
            .unwrap();
        let restored = Database::new(&restored_path).await.unwrap();
        let recovered = load(&mut *restored.pool.acquire().await.unwrap(), &key, user)
            .await
            .unwrap();
        assert_eq!(recovered.len(), 2);
        assert!(recovered.iter().any(|(_, r)| r.status == Status::Retired
            && r.card.fingerprint() == recipient.card.fingerprint()));
        let destination = directory.path().join("received.bin");
        let mut reader = std::fs::File::open(&shared).unwrap();
        let header = read_header(&mut reader).unwrap();
        crate::commands::files::publish_new_file(&destination, |writer| {
            decrypt_payload(&header, reader, writer, &recovered, None)
        })
        .unwrap();
        assert_eq!(std::fs::metadata(&destination).unwrap().len(), size);
        let mut received = HashReader::new(std::fs::File::open(&destination).unwrap());
        std::io::copy(&mut received, &mut std::io::sink()).unwrap();
        let mut expected = HashReader::new(std::io::repeat(0xa5).take(size));
        std::io::copy(&mut expected, &mut std::io::sink()).unwrap();
        assert_eq!(received.digest.finalize(), expected.digest.finalize());

        // A truncated package cannot expose an output file, even after valid
        // earlier stream chunks have been authenticated.
        let total = std::fs::metadata(&shared).unwrap().len();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&shared)
            .unwrap()
            .set_len(total - 1)
            .unwrap();
        let mut reader = std::fs::File::open(&shared).unwrap();
        let header = read_header(&mut reader).unwrap();
        let bad = directory.path().join("bad.bin");
        assert!(
            crate::commands::files::publish_new_file(&bad, |writer| decrypt_payload(
                &header, reader, writer, &recovered, None
            ))
            .is_err()
        );
        assert!(!bad.exists());
        // Corrupting the encrypted catalog file also prevents publication.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&source)
            .unwrap()
            .set_len(10)
            .unwrap();
        assert!(stage_catalog_share(
            &sender,
            &[&recipient],
            false,
            &file,
            &source,
            &key,
            &bad,
            &flag
        )
        .is_err());
        assert!(!bad.exists());
    }
}
