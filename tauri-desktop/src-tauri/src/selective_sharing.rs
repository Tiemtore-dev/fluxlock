//! Build a fresh, encrypted backup containing only explicitly selected portable
//! records. The source vault key and administrative state are never exported.
use crate::{
    commands::files::{check_cancelled, CancelWriter},
    database::{Database, SecureFile},
    secure_key::SecureKey,
    sensitive_temp::SensitiveDir,
    sync_portable::{self, SecretValue},
    AppState,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{atomic::AtomicBool, Arc},
};
use zeroize::Zeroizing;

const MAX_SELECTION: usize = 10_000;
pub(crate) const SHARE_OWNER: &str = "fluxlock-share";

fn invalid() -> String {
    "Sélection ou archive de partage invalide".into()
}
fn err(_: impl std::fmt::Display) -> String {
    invalid()
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    Passwords,
    PasswordTotp,
    TotpEntries,
    SecureFiles,
    SecureNotes,
    PaymentCards,
    AutofillProfiles,
    IdentityDocuments,
    SecureKeys,
    Passkeys,
}
impl ItemKind {
    fn table(self) -> &'static str {
        match self {
            Self::Passwords | Self::PasswordTotp => "passwords",
            Self::TotpEntries => "totp_entries",
            Self::SecureFiles => "secure_files",
            Self::SecureNotes => "secure_notes",
            Self::PaymentCards => "payment_cards",
            Self::AutofillProfiles => "autofill_profiles",
            Self::IdentityDocuments => "identity_documents",
            Self::SecureKeys => "secure_keys",
            Self::Passkeys => "passkeys",
        }
    }
}
const SIMPLE: &[ItemKind] = &[
    ItemKind::Passwords,
    ItemKind::TotpEntries,
    ItemKind::PaymentCards,
    ItemKind::AutofillProfiles,
    ItemKind::IdentityDocuments,
    ItemKind::SecureKeys,
    ItemKind::Passkeys,
];

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub kind: ItemKind,
    pub id: i64,
}
#[derive(Serialize)]
pub struct ShareItem {
    pub kind: ItemKind,
    pub id: i64,
    pub title: String,
    pub available: bool,
    pub reason: Option<String>,
}

fn catalogue_item(kind: ItemKind, id: i64, title: String) -> ShareItem {
    ShareItem {
        kind,
        id,
        title,
        available: true,
        reason: None,
    }
}

async fn raw_row(db: &Database, user: i64, selection: Selection) -> Result<Value, String> {
    let table = selection.kind.table();
    let snapshot = crate::sync_journal::snapshot(table, "r")?;
    let raw: Option<String> = sqlx::query_scalar(&format!(
        "SELECT {snapshot} FROM {table} r WHERE user_id=? AND id=?"
    ))
    .bind(user)
    .bind(selection.id)
    .fetch_optional(&db.pool)
    .await
    .map_err(err)?;
    serde_json::from_str(&raw.ok_or("Élément sélectionné introuvable")?).map_err(err)
}

pub(crate) async fn catalogue(
    db: &Database,
    key: &SecureKey,
    user: i64,
) -> Result<Vec<ShareItem>, String> {
    let mut items = Vec::new();
    for kind in SIMPLE
        .iter()
        .copied()
        .chain(std::iter::once(ItemKind::SecureFiles))
    {
        let table = kind.table();
        let snapshot = crate::sync_journal::snapshot(table, "r")?;
        let mut after = 0i64;
        loop {
            let rows: Vec<(i64, Option<String>)> = sqlx::query_as(&format!(
                "SELECT id,{snapshot} FROM {table} r WHERE user_id=? AND id>? ORDER BY id LIMIT 256"
            ))
            .bind(user)
            .bind(after)
            .fetch_all(&db.pool)
            .await
            .map_err(err)?;
            if rows.is_empty() {
                break;
            }
            for (id, raw) in rows {
                after = id;
                let raw: Value = match raw.and_then(|s| serde_json::from_str(&s).ok()) {
                    Some(raw) => raw,
                    None => {
                        items.push(ShareItem {
                            kind,
                            id,
                            title: format!("Fiche {id}"),
                            available: false,
                            reason: Some("Fiche altérée ou incompatible".into()),
                        });
                        continue;
                    }
                };
                // Passkeys require authentication of their private material before
                // divulging even eligibility; only title/eligibility cross IPC.
                let decoded = if kind == ItemKind::Passkeys {
                    sync_portable::decode_for_replication(table, &raw, key)
                } else {
                    sync_portable::decode_metadata(table, &raw, key)
                };
                let decoded = match decoded {
                    Ok(value) => value,
                    Err(_) => {
                        items.push(ShareItem {
                            kind,
                            id,
                            title: if kind == ItemKind::Passkeys {
                                raw["rp_id"].as_str().unwrap_or("Passkey").to_owned()
                            } else {
                                format!("Fiche {id}")
                            },
                            available: false,
                            reason: Some(if kind == ItemKind::Passkeys {
                                "Passkey non réplicable ou illisible".into()
                            } else {
                                "Fiche altérée ou incompatible".into()
                            }),
                        });
                        continue;
                    }
                };
                let v = &decoded.0;
                let title = match kind {
                    ItemKind::TotpEntries => format!(
                        "{} · {}",
                        v["issuer"].as_str().unwrap_or("OTP"),
                        v["account"].as_str().unwrap_or("")
                    ),
                    ItemKind::SecureFiles => v["filename"].as_str().unwrap_or("Fichier").to_owned(),
                    ItemKind::SecureKeys => v["key_name"].as_str().unwrap_or("Clé").to_owned(),
                    ItemKind::Passkeys => format!(
                        "{} · {}",
                        v["rp_id"].as_str().unwrap_or("Passkey"),
                        v["user_name"].as_str().unwrap_or("")
                    ),
                    _ => v["title"].as_str().unwrap_or("Fiche").to_owned(),
                };
                if kind == ItemKind::Passwords
                    && raw["totp_secret"].as_str().is_some_and(|v| !v.is_empty())
                {
                    items.push(catalogue_item(
                        ItemKind::PasswordTotp,
                        id,
                        format!("{} · OTP lié", title),
                    ));
                }
                items.push(catalogue_item(kind, id, title));
            }
        }
    }
    let mut offset = 0;
    loop {
        let page = crate::commands::notes::list_inner(db, key, user, "", offset, 100).await?;
        if page.items.is_empty() {
            break;
        }
        for item in page.items {
            items.push(catalogue_item(
                ItemKind::SecureNotes,
                item.id,
                item.title.clone(),
            ));
            offset += 1;
        }
        if offset >= page.total {
            break;
        }
    }
    Ok(items)
}

pub(crate) fn selection_set(items: &[Selection]) -> Result<HashSet<Selection>, String> {
    let set: HashSet<_> = items.iter().copied().collect();
    if items.is_empty()
        || items.len() > MAX_SELECTION
        || items.len() != set.len()
        || items.iter().any(|item| item.id < 1)
    {
        return Err("Sélection vide, en double ou invalide".into());
    }
    Ok(set)
}

pub(crate) struct PreparedArchive {
    // The directory owns the encrypted archive and all temporary vault data.
    _scratch: SensitiveDir,
    pub seed: Zeroizing<[u8; 32]>,
    pub path: PathBuf,
}

async fn copy_file(
    state: &AppState,
    source: &Database,
    source_key: &SecureKey,
    source_user: i64,
    destination: &Database,
    target_key: &SecureKey,
    target_user: i64,
    files: &Path,
    id: i64,
    flag: &Arc<AtomicBool>,
) -> Result<i64, String> {
    let row = source
        .get_secure_file(id, source_user)
        .await
        .map_err(err)?
        .ok_or("Fichier sélectionné absent")?;
    let name = crate::file_catalog::read_metadata(&row, source_key)?.filename;
    if !crate::commands::files::valid_export_name(&name) {
        return Err(invalid());
    }
    let path = crate::commands::files::encrypted_file_path(state, &row.file_path).await?;
    let output = files.join(format!("{}.senc", uuid::Uuid::new_v4()));
    let (size, hash) = crate::commands::files::publish_new_file(&output, |writer| {
        let (mut reader, producer) = std::io::pipe().map_err(err)?;
        std::thread::scope(|scope| {
            let row = &row;
            let path = &path;
            let mut producer = CancelWriter {
                inner: producer,
                flag: flag.clone(),
            };
            let producer = scope.spawn(move || {
                crate::file_catalog::decrypt_into(row, path, source_key, &mut producer)
            });
            let mut writer = CancelWriter {
                inner: writer,
                flag: flag.clone(),
            };
            let result = crate::crypto::encrypt_file_stream_with_hash(
                target_key,
                &mut reader,
                &mut writer,
                0,
            )
            .map_err(err);
            drop(reader);
            producer.join().map_err(|_| invalid())??;
            result
        })
    })?;
    check_cancelled(flag)?;
    crate::file_catalog::create(
        destination,
        target_key,
        target_user,
        &name,
        output.to_str().ok_or_else(invalid)?,
        i64::try_from(size).map_err(err)?,
        row.mime_type.as_deref(),
        Some(&hash),
    )
    .await
}

fn standalone_otp(password: &Value) -> Result<SecretValue, String> {
    let secret = password["totp_secret"].as_str().ok_or("OTP lié absent")?;
    let mut config = secure_vault_crypto::TotpConfig::parse(secret).map_err(err)?;
    let issuer = config
        .issuer
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| password["title"].as_str().unwrap_or("OTP").to_owned());
    let account = config
        .account
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| password["username"].as_str().unwrap_or("").to_owned());
    config.issuer = Some(issuer.clone());
    config.account = Some(account.clone());
    let uri = config.to_otpauth_uri(&issuer);
    Ok(SecretValue(
        json!({"issuer":issuer,"account":account,"secret_uri":uri.as_str(),"algorithm":config.algorithm.as_str(),"digits":config.digits,"period":config.period}),
    ))
}

// The transport needs only generated blob names. A backup snapshot normally
// retains installation paths and replication history; sharing must not disclose
// the sender's home directory, vault ID, or scratch path to its recipients.
// Rebuild the database after removing both live paths and journal snapshots.
async fn portable_snapshot(snapshot: &Path) -> Result<(), String> {
    let db = Database::new(snapshot).await.map_err(err)?;
    let result = async {
        let mut tx = db.pool.begin().await.map_err(err)?;
        sqlx::query("UPDATE sync_control SET applying=1 WHERE id=1")
            .execute(&mut *tx)
            .await
            .map_err(err)?;
        let paths: Vec<(i64, String)> = sqlx::query_as("SELECT id,file_path FROM secure_files")
            .fetch_all(&mut *tx)
            .await
            .map_err(err)?;
        for (id, path) in paths {
            let name = Path::new(&path)
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| crate::backup_stream::safe_name(name))
                .ok_or_else(invalid)?;
            sqlx::query("UPDATE secure_files SET file_path=? WHERE id=?")
                .bind(name)
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(err)?;
        }
        // All records are freshly created; the receiving restore recreates
        // local synchronization identities and the merge imports content only.
        for statement in [
            "DELETE FROM sync_heads",
            "DELETE FROM sync_oplog",
            "DELETE FROM sync_entities",
        ] {
            sqlx::query(statement)
                .execute(&mut *tx)
                .await
                .map_err(err)?;
        }
        sqlx::query("UPDATE sync_control SET applying=0 WHERE id=1")
            .execute(&mut *tx)
            .await
            .map_err(err)?;
        tx.commit().await.map_err(err)?;
        // VACUUM removes the obsolete page content, including old path strings.
        sqlx::query("VACUUM").execute(&db.pool).await.map_err(err)?;
        Ok::<_, String>(())
    }
    .await;
    db.pool.close().await;
    result
}

pub(crate) async fn prepare_archive(
    state: &AppState,
    source: &Database,
    source_key: &SecureKey,
    source_user: i64,
    items: &[Selection],
    parent: &Path,
    flag: &Arc<AtomicBool>,
) -> Result<PreparedArchive, String> {
    let selected = selection_set(items)?;
    let scratch = SensitiveDir::new_in(parent).map_err(err)?;
    let db_path = scratch.path().join("selected.db");
    let files = scratch.path().join("files");
    crate::vault::private_directory(&files)?;
    let seed = secure_vault_crypto::crypto::xwing::random_seed().map_err(err)?;
    let password = Zeroizing::new(STANDARD.encode(&*seed));
    let salt = secure_vault_crypto::crypto::xwing::random_seed().map_err(err)?;
    let hash = crate::crypto::hash_password(&password).map_err(err)?;
    let target_key = crate::crypto::derive_encryption_key_from_password_secure(&password, &*salt)
        .map_err(err)?;
    let destination = Database::new(&db_path).await.map_err(err)?;
    let result = async {
        destination.initialize().await.map_err(err)?;
        let user = destination
            .create_user(
                SHARE_OWNER,
                "share@invalid.example",
                &hash,
                &STANDARD.encode(&*salt),
            )
            .await
            .map_err(err)?;
        // The new vault begins at legacy identity schema; migrate it before write_simple.
        crate::identity_store::migrate(&destination, &target_key, user).await?;
        // Map selected old IDs to new IDs only, so unrelated links cannot cross.
        let mut mapped = HashMap::<Selection, i64>::new();
        for sel in items.iter().filter(|sel| sel.kind == ItemKind::SecureFiles) {
            check_cancelled(flag)?;
            let id = copy_file(
                state,
                source,
                source_key,
                source_user,
                &destination,
                &target_key,
                user,
                &files,
                sel.id,
                flag,
            )
            .await?;
            mapped.insert(*sel, id);
        }
        let mut tx = destination.pool.begin().await.map_err(err)?;
        for sel in items.iter().filter(|sel| {
            !matches!(
                sel.kind,
                ItemKind::SecureFiles | ItemKind::SecureNotes | ItemKind::PasswordTotp
            )
        }) {
            check_cancelled(flag)?;
            let raw = raw_row(source, source_user, *sel).await?;
            let mut clear =
                sync_portable::decode_for_replication(sel.kind.table(), &raw, source_key)?;
            if sel.kind == ItemKind::Passwords {
                let otp_selected = selected.contains(&Selection {
                    kind: ItemKind::PasswordTotp,
                    id: sel.id,
                });
                if otp_selected && clear.0["totp_secret"].is_null() {
                    return Err("OTP lié absent".into());
                }
                if !otp_selected {
                    crate::sync_journal::wipe_json(&mut clear.0["totp_secret"]);
                    clear.0["totp_secret"] = Value::Null;
                }
            }
            let id = sync_portable::write_simple(
                &mut tx,
                sel.kind.table(),
                &clear.0,
                &target_key,
                user,
                None,
            )
            .await?;
            mapped.insert(*sel, id);
        }
        for sel in items
            .iter()
            .filter(|sel| sel.kind == ItemKind::PasswordTotp)
        {
            check_cancelled(flag)?;
            if selected.contains(&Selection {
                kind: ItemKind::Passwords,
                id: sel.id,
            }) {
                continue;
            }
            let raw = raw_row(source, source_user, *sel).await?;
            let password = sync_portable::decode_for_replication("passwords", &raw, source_key)?;
            let otp = standalone_otp(&password.0)?;
            let id = sync_portable::write_simple(
                &mut tx,
                "totp_entries",
                &otp.0,
                &target_key,
                user,
                None,
            )
            .await?;
            mapped.insert(*sel, id);
        }
        for sel in items.iter().filter(|sel| sel.kind == ItemKind::SecureNotes) {
            check_cancelled(flag)?;
            let detail =
                crate::commands::notes::read_detail(state, source, source_key, source_user, sel.id)
                    .await?;
            let attachment = detail.attachment.as_ref().and_then(|file| {
                mapped
                    .get(&Selection {
                        kind: ItemKind::SecureFiles,
                        id: file.id,
                    })
                    .copied()
            });
            let id = crate::commands::notes::sync_write(
                &mut tx,
                &target_key,
                user,
                None,
                &detail.title,
                &detail.body,
                attachment,
            )
            .await?;
            crate::sync_journal::finish_note(&mut tx, user, id).await?;
            mapped.insert(*sel, id);
        }
        // Preserve authenticated imported attachment links only where both
        // endpoints were selected. A password never implicitly exports a file.
        for sel in items.iter().filter(|sel| sel.kind == ItemKind::SecureFiles) {
            let raw = raw_row(source, source_user, *sel).await?;
            crate::imported_attachments::wire_links(&raw, source_key)?;
            if let Some(links) = raw["__imported_links"].as_array() {
                for link in links {
                    let owner = match (link["password_id"].as_i64(), link["note_id"].as_i64()) {
                        (Some(id), None) => Selection {
                            kind: ItemKind::Passwords,
                            id,
                        },
                        (None, Some(id)) => Selection {
                            kind: ItemKind::SecureNotes,
                            id,
                        },
                        _ => return Err(invalid()),
                    };
                    if let Some(id) = mapped.get(&owner) {
                        let file = *mapped.get(sel).ok_or_else(invalid)?;
                        crate::imported_attachments::link(
                            &mut tx,
                            &target_key,
                            user,
                            file,
                            (owner.kind.table(), *id),
                        )
                        .await?;
                        let row: SecureFile =
                            sqlx::query_as("SELECT * FROM secure_files WHERE id=? AND user_id=?")
                                .bind(file)
                                .bind(user)
                                .fetch_one(&mut *tx)
                                .await
                                .map_err(err)?;
                        let name = crate::file_catalog::read_metadata(&row, &target_key)?.filename;
                        crate::file_catalog::bind_in_transaction(
                            &mut tx,
                            &target_key,
                            file,
                            user,
                            &name,
                        )
                        .await?;
                    }
                }
            }
        }
        check_cancelled(flag)?;
        tx.commit().await.map_err(err)?;
        let snapshot = scratch.path().join("snapshot.db");
        let (password_count, file_count) =
            crate::backup_manager::capture_snapshot(&destination, &files, &snapshot).await?;
        portable_snapshot(&snapshot).await?;
        let metadata = crate::backup_manager::BackupMetadata {
            version: env!("CARGO_PKG_VERSION").into(),
            created_at: chrono::Utc::now().to_rfc3339(),
            username: SHARE_OWNER.into(),
            device_name: "Partage sélectif".into(),
            file_count,
            password_count: usize::try_from(password_count).map_err(err)?,
            vault_id: None,
            vault_name: None,
        };
        let archive = scratch.path().join("package.svbackup");
        crate::commands::files::publish_new_file(&archive, |writer| {
            let mut writer = CancelWriter {
                inner: writer,
                flag: flag.clone(),
            };
            crate::backup_stream::write_secret(
                &snapshot,
                &files,
                Zeroizing::new(password.to_string()),
                metadata,
                &mut writer,
            )
        })?;
        check_cancelled(flag)?;
        Ok::<_, String>(archive)
    }
    .await;
    destination.pool.close().await;
    let path = result?;
    Ok(PreparedArchive {
        _scratch: scratch,
        seed,
        path,
    })
}

/// Retain the random embedded archive password only in memory. The remaining
/// bytes are already a v3 encrypted backup and can safely be staged privately.
pub(crate) struct ArchiveWriter<W> {
    seed: Zeroizing<[u8; 32]>,
    count: usize,
    inner: W,
}
impl<W> ArchiveWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            seed: Zeroizing::new([0; 32]),
            count: 0,
            inner,
        }
    }
    pub fn password(&self) -> Result<Zeroizing<String>, String> {
        if self.count != 32 {
            return Err(invalid());
        }
        Ok(Zeroizing::new(STANDARD.encode(&*self.seed)))
    }
}
impl<W: std::io::Write> std::io::Write for ArchiveWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.count < self.seed.len() {
            let n = bytes.len().min(self.seed.len() - self.count);
            self.seed[self.count..self.count + n].copy_from_slice(&bytes[..n]);
            self.count += n;
            Ok(n)
        } else {
            self.inner.write(bytes)
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
