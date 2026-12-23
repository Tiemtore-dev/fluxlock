//! Merge only authenticated portable records. Destination numeric identities and
//! encryption bindings are allocated anew. A single SQL transaction publishes
//! the records; encrypted blobs are complete before they become referenced.
use crate::{
    database::{Database, SecureFile},
    secure_key::SecureKey,
    sync_portable::SecretValue,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    path::Path,
};
use zeroize::Zeroizing;

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct MergeReport {
    pub imported: usize,
    pub duplicates: usize,
    pub incompatibilities: Vec<String>,
}

fn fingerprint(value: &Value) -> Result<[u8; 32], String> {
    let bytes = Zeroizing::new(serde_json::to_vec(value).map_err(|e| e.to_string())?);
    Ok(Sha256::digest(&*bytes).into())
}

async fn rows(db: &Database, table: &str, user: i64) -> Result<Vec<String>, String> {
    let snapshot = crate::sync_journal::snapshot(table, "r")?;
    sqlx::query_scalar(&format!(
        "SELECT {snapshot} FROM {table} r WHERE user_id=? ORDER BY id"
    ))
    .bind(user)
    .fetch_all(&db.pool)
    .await
    .map_err(|e| e.to_string())
}

pub(crate) async fn merge(
    archive: &Path,
    password: &str,
    destination: &Database,
    target_key: &SecureKey,
    user: i64,
    files: &Path,
) -> Result<(crate::backup_manager::BackupMetadata, MergeReport), String> {
    merge_inner(archive, password, destination, target_key, user, files, None).await
}

/// Authenticated sharing archives are imported as content only. A normal
/// backup retains its historical recovery behavior.
pub(crate) async fn merge_shared(
    archive: &Path,
    password: &str,
    destination: &Database,
    target_key: &SecureKey,
    user: i64,
    files: &Path,
    cancelled: &std::sync::atomic::AtomicBool,
) -> Result<MergeReport, String> {
    if !crate::backup_stream::is_stream(archive)? {
        return Err("Format d’archive de partage invalide".into());
    }
    merge_inner(archive, password, destination, target_key, user, files, Some(cancelled))
        .await.map(|(_, report)| report)
}

async fn merge_inner(
    archive: &Path,
    password: &str,
    destination: &Database,
    target_key: &SecureKey,
    user: i64,
    files: &Path,
    shared: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(crate::backup_manager::BackupMetadata, MergeReport), String> {
    let check = || match shared {
        Some(flag) => crate::commands::files::check_cancelled(flag),
        None => Ok(()),
    };
    check()?;
    let parent = files.parent().ok_or("Répertoire du coffre invalide")?;
    let scratch = crate::sensitive_temp::SensitiveDir::new_in(parent).map_err(|e| e.to_string())?;
    let db_path = scratch.path().join("sv.db");
    let source_files = scratch.path().join("files");
    let metadata =
        crate::backup_manager::restore_backup(archive, password, &db_path, &source_files).await?;
    let source = Database::new(&db_path).await.map_err(|e| e.to_string())?;
    let result = async {
        let owner = source.get_vault_owner().await.map_err(|e| e.to_string())?.ok_or("Compte source absent")?;
        let salt = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &owner.crypto_salt).map_err(|_| "Sel source invalide")?;
        let config = crate::crypto::verified_argon2_config(password, &owner.password_hash).map_err(|_| "Mot de passe source invalide")?;
        let source_key = crate::crypto::derive_key_with_config(password, &salt, &config).map_err(|e| e.to_string())?;
        check()?;
        if shared.is_some() {
            let forbidden: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sharing_identities) OR EXISTS(SELECT 1 FROM vault_folders WHERE id<>'default')")
                .fetch_one(&source.pool).await.map_err(|e| e.to_string())?;
            if forbidden || owner.username != crate::selective_sharing::SHARE_OWNER || metadata.username != crate::selective_sharing::SHARE_OWNER {
                return Err("L’archive de partage contient un état de coffre non autorisé".into());
            }
            let has_documents: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM identity_documents)")
                .fetch_one(&source.pool).await.map_err(|e|e.to_string())?;
            if has_documents { crate::identity_store::migrate(destination, target_key, user).await?; }
        }
        let mut report = MergeReport::default();
        let mut existing = HashMap::new();
        for (table, _) in crate::sync_journal::TABLES {
            if matches!(*table, "secure_files" | "secure_notes") { continue; }
            let mut fingerprints = HashMap::new();
            for raw in rows(destination, table, user).await? {
                let raw: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
                match crate::sync_portable::decode_for_replication(table, &raw, target_key) {
                    Ok(clear) => { fingerprints.insert(fingerprint(&clear.0)?, raw["id"].as_i64().ok_or("Fiche invalide")?); }
                    Err(_) if *table == "passkeys" => {},
                    Err(error) => return Err(error),
                }
            }
            existing.insert(*table, fingerprints);
        }
        let mut known_files = HashMap::new();
        for raw in rows(destination, "secure_files", user).await? {
            let raw: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            let row: SecureFile = serde_json::from_value(raw.clone()).map_err(|e| e.to_string())?;
            let name = crate::file_catalog::read_metadata(&row, target_key)?.filename;
            let (hash, size) = crate::sync_blobs::native_hash(&raw, target_key, files, Default::default())?;
            known_files.insert((name, row.mime_type, hash, size), row.id);
        }
        let mut known_notes = HashMap::new();
        for raw in rows(destination, "secure_notes", user).await? {
            let mut raw: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            let id = raw["id"].as_i64().ok_or("Note invalide")?;
            let attachment = load_note_attachment(destination, user, id, &mut raw).await?;
            let mut clear = SecretValue(crate::commands::notes::sync_plain(&raw, target_key)?);
            clear.0["attachment"] = serde_json::json!(attachment);
            known_notes.insert(fingerprint(&clear.0)?, id);
        }
        let mut transaction = destination.pool.begin().await.map_err(|e| e.to_string())?;
        if shared.is_none() {
            report.imported += crate::identity_sharing::recover_from_backup(&source, &source_key, owner.id, &mut transaction, target_key, user).await?;
        }
        let mut attachment_owners = HashMap::new();
        let folder_mapping = crate::folder_store::merge_tree(&source, &source_key, owner.id, &mut transaction, target_key, user).await?;
        for (table, _) in crate::sync_journal::TABLES {
            if matches!(*table, "secure_files" | "secure_notes") { continue; }
            let known = existing.get_mut(table).ok_or("Type de fiche inconnu")?;
            for raw in rows(&source, table, owner.id).await? {
                check()?;
                let raw: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
                let clear = match crate::sync_portable::decode_for_replication(table, &raw, &source_key) {
                    Ok(value) => value,
                    Err(_) if *table == "passkeys" && shared.is_none() => {
                        report.incompatibilities.push(format!("Passkey source {} non portable", raw["id"]));
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                let fingerprint = fingerprint(&clear.0)?;
                let source_id = raw["id"].as_i64().ok_or("Fiche source invalide")?;
                if let Some(&id) = known.get(&fingerprint) {
                    crate::folder_store::merge_membership(&source, &source_key, owner.id, source_id, &mut transaction, target_key, user, id, table, &folder_mapping).await?;
                    if *table == "passwords" { attachment_owners.insert(("passwords",source_id),id); }
                    report.duplicates += 1;
                    continue;
                }
                if *table == "passkeys" {
                    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM passkeys WHERE credential_id=?)")
                        .bind(clear.0["credential_id"].as_str()).fetch_one(&mut *transaction).await.map_err(|e| e.to_string())?;
                    if exists { report.incompatibilities.push("Passkey déjà présente avec des métadonnées différentes".into()); continue; }
                }
                let id = crate::sync_portable::write_simple(&mut transaction, table, &clear.0, target_key, user, None).await?;
                crate::folder_store::merge_membership(&source, &source_key, owner.id, source_id, &mut transaction, target_key, user, id, table, &folder_mapping).await?;
                if *table == "passwords" { attachment_owners.insert(("passwords",source_id),id); }
                known.insert(fingerprint, id);
                report.imported += 1;
            }
        }
        crate::vault::private_directory(files)?;
        let mut file_ids = HashMap::new();
        for raw in rows(&source, "secure_files", owner.id).await? {
            check()?;
            let raw: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            let row: SecureFile = serde_json::from_value(raw.clone()).map_err(|e| e.to_string())?;
            let name = crate::file_catalog::read_metadata(&row, &source_key)?.filename;
            let path = crate::sync_blobs::source_path(&source_files, &raw)?;
            let (digest, source_size) = crate::sync_blobs::native_hash(&raw, &source_key, &source_files, Default::default())?;
            let identity = (name.clone(), row.mime_type.clone(), digest, source_size);
            if let Some(id) = known_files.get(&identity) {
                file_ids.insert(row.id, *id);
                crate::folder_store::merge_membership(&source, &source_key, owner.id, row.id, &mut transaction, target_key, user, *id, "secure_files", &folder_mapping).await?;
                report.duplicates += 1;
                continue;
            }
            let output = files.join(format!("merge-{}.senc", uuid::Uuid::new_v4()));
            let (size, hash) = crate::commands::files::publish_new_file(&output, |writer| {
                // Pipe plaintext directly between authenticated decryption and
                // encryption; no cleartext intermediate file or large buffer.
                let (mut reader, mut pipe_writer) = std::io::pipe().map_err(|e| e.to_string())?;
                std::thread::scope(|scope| {
                    let (row_ref, path_ref, key_ref) = (&row, &path, &source_key);
                    let producer = scope.spawn(move || crate::file_catalog::decrypt_into(row_ref, path_ref, key_ref, &mut pipe_writer));
                    let encrypted = crate::crypto::encrypt_file_stream_with_hash(target_key, &mut reader, writer, 0).map_err(|e| e.to_string());
                    drop(reader);
                    producer.join().map_err(|_| "Déchiffrement de fichier interrompu")??;
                    encrypted
                })
            })?;
            if size != source_size { return Err("Taille de fichier source incohérente".into()); }
            let id = sqlx::query("INSERT INTO secure_files(user_id,filename,file_path,file_size,mime_type,integrity_hash) VALUES(?,'',?,?,?,?)")
                .bind(user).bind(output.to_str().ok_or("Chemin invalide")?).bind(i64::try_from(size).map_err(|_| "Taille de fichier trop grande")?).bind(&row.mime_type).bind(hash)
                .execute(&mut *transaction).await.map_err(|e| e.to_string())?.last_insert_rowid();
            crate::file_catalog::bind_in_transaction(&mut transaction, target_key, id, user, &name).await?;
            file_ids.insert(row.id, id);
            crate::folder_store::merge_membership(&source, &source_key, owner.id, row.id, &mut transaction, target_key, user, id, "secure_files", &folder_mapping).await?;
            known_files.insert(identity, id);
            report.imported += 1;
        }
        for raw in rows(&source, "secure_notes", owner.id).await? {
            check()?;
            let mut raw: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            let source_id = raw["id"].as_i64().ok_or("Note invalide")?;
            let source_attachment = load_note_attachment(&source, owner.id, source_id, &mut raw).await?;
            let attachment = source_attachment.map(|id| file_ids.get(&id).copied().ok_or("Pièce jointe source manquante")).transpose()?;
            let mut clear = SecretValue(crate::commands::notes::sync_plain(&raw, &source_key)?);
            clear.0["attachment"] = serde_json::json!(attachment);
            let fingerprint = fingerprint(&clear.0)?;
            if let Some(&id) = known_notes.get(&fingerprint) {
                crate::folder_store::merge_membership(&source, &source_key, owner.id, source_id, &mut transaction, target_key, user, id, "secure_notes", &folder_mapping).await?;
                attachment_owners.insert(("secure_notes",source_id),id);
                report.duplicates += 1;
                continue;
            }
            let id = crate::commands::notes::sync_write(&mut transaction, target_key, user, None,
                clear.0["title"].as_str().ok_or("Titre invalide")?, clear.0["body"].as_str().ok_or("Note invalide")?, attachment).await?;
            crate::sync_journal::finish_note(&mut transaction, user, id).await?;
            crate::folder_store::merge_membership(&source, &source_key, owner.id, source_id, &mut transaction, target_key, user, id, "secure_notes", &folder_mapping).await?;
            attachment_owners.insert(("secure_notes",source_id),id);
            known_notes.insert(fingerprint, id);
            report.imported += 1;
        }
        for (source_file,source_owner) in crate::imported_attachments::all(&source,&source_key,owner.id).await? {
            let file=*file_ids.get(&source_file).ok_or("Fichier lié absent de la fusion")?;
            let id=*attachment_owners.get(&source_owner).ok_or("Fiche liée absente de la fusion")?;
            crate::imported_attachments::link(&mut transaction,target_key,user,file,(source_owner.0,id)).await?;
            let row:SecureFile=sqlx::query_as("SELECT * FROM secure_files WHERE user_id=? AND id=?").bind(user).bind(file).fetch_one(&mut *transaction).await.map_err(|e|e.to_string())?;
            let name=crate::file_catalog::read_metadata(&row,target_key)?.filename;
            crate::file_catalog::bind_in_transaction(&mut transaction,target_key,file,user,&name).await?;
        }
        #[cfg(unix)]
        std::fs::File::open(files).and_then(|dir| dir.sync_all()).map_err(|e| e.to_string())?;
        check()?;
        transaction.commit().await.map_err(|e| e.to_string())?;
        Ok(report)
    }.await;
    source.pool.close().await;
    // On failure only unreferenced merge ciphertext is removed. The same
    // recovery runs on mount if the application was interrupted.
    let cleanup = crate::commands::notes::recover_files(destination, files).await;
    result.map(|mut report| {
        if cleanup.is_err() {
            report
                .incompatibilities
                .push("Nettoyage des fichiers orphelins différé".into());
        }
        (metadata, report)
    })
}

async fn load_note_attachment(
    db: &Database,
    user: i64,
    note: i64,
    raw: &mut Value,
) -> Result<Option<i64>, String> {
    let link: Option<(i64, i64)> = sqlx::query_as("SELECT f.id,f.file_size FROM note_attachments a JOIN secure_files f ON f.id=a.file_id AND f.user_id=a.user_id WHERE a.note_id=? AND a.user_id=?")
        .bind(note).bind(user).fetch_optional(&db.pool).await.map_err(|e| e.to_string())?;
    if let Some((id, size)) = link {
        raw["__attachment"] = serde_json::json!({"id":id,"file_size":size});
        raw["__attachment_uuid"] = serde_json::json!(uuid::Uuid::new_v4().to_string());
        Ok(Some(id))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    async fn setup(path: &Path, password: &str) -> (Database, i64, SecureKey) {
        let db = Database::new(path).await.unwrap();
        db.initialize().await.unwrap();
        let salt = crate::crypto::generate_salt();
        let user = db
            .create_user(
                "fixture",
                "fixture@example.test",
                &crate::crypto::hash_password(password).unwrap(),
                &base64::engine::general_purpose::STANDARD.encode(&salt),
            )
            .await
            .unwrap();
        let key =
            crate::crypto::derive_encryption_key_from_password_secure(password, &salt).unwrap();
        (db, user, key)
    }
    #[tokio::test]
    async fn real_archive_merge_reencrypts_files_and_notes_and_is_repeatable() {
        let dir = tempfile::tempdir().unwrap();
        let (source, source_user, source_key) =
            setup(&dir.path().join("source.db"), "source synthetic password").await;
        let (target, target_user, target_key) =
            setup(&dir.path().join("target.db"), "target synthetic password").await;
        let source_files = dir.path().join("source-files");
        std::fs::create_dir(&source_files).unwrap();
        let path = source_files.join("file.enc");
        let (size, hash) = crate::commands::files::publish_new_file(&path, |out| {
            crate::crypto::encrypt_file_stream_with_hash(
                &source_key,
                &mut &b"attachment fixture"[..],
                out,
                0,
            )
            .map_err(|e| e.to_string())
        })
        .unwrap();
        let id = crate::file_catalog::create(
            &source,
            &source_key,
            source_user,
            "attachment.txt",
            path.to_str().unwrap(),
            size as i64,
            None,
            Some(&hash),
        )
        .await
        .unwrap();
        let mut tx = source.pool.begin().await.unwrap();
        let note = crate::commands::notes::sync_write(
            &mut tx,
            &source_key,
            source_user,
            None,
            "Note fixture",
            "body fixture",
            Some(id),
        )
        .await
        .unwrap();
        crate::sync_journal::finish_note(&mut tx, source_user, note)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let request = crate::CreatePasswordRequest {
            title: "login".into(),
            username: None,
            password: "password fixture".into(),
            url: None,
            notes: None,
            category: None,
            totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
        };
        let password_id = crate::password_store::insert(&source, &source_key, source_user, &request)
            .await
            .unwrap();
        let mut tx = source.pool.begin().await.unwrap();
        let folder = crate::folder_store::ensure_path(&mut tx, &source_key, source_user, &["Maison", "Archives"]).await.unwrap().unwrap();
        crate::folder_store::ensure_path(&mut tx, &source_key, source_user, &["Maison", "Vide"]).await.unwrap();
        for (kind, record) in [("passwords", password_id), ("secure_notes", note), ("secure_files", id)] {
            crate::folder_store::assign(&mut tx, &source_key, source_user, kind, record, Some(&folder)).await.unwrap();
        }
        crate::imported_attachments::link(&mut tx,&source_key,source_user,id,("passwords",password_id)).await.unwrap();
        crate::imported_attachments::link(&mut tx,&source_key,source_user,id,("secure_notes",note)).await.unwrap();
        crate::file_catalog::bind_in_transaction(&mut tx,&source_key,id,source_user,"attachment.txt").await.unwrap();
        tx.commit().await.unwrap();
        let archive = crate::backup_manager::create_backup(
            &source,
            &source_files,
            "source synthetic password",
            "fixture",
            &dir.path().join("archives"),
        )
        .await
        .unwrap();
        let files = dir.path().join("target-files");
        assert!(merge(
            &archive,
            "incorrect",
            &target,
            &target_key,
            target_user,
            &files
        )
        .await
        .is_err());
        let (_, report) = merge(
            &archive,
            "source synthetic password",
            &target,
            &target_key,
            target_user,
            &files,
        )
        .await
        .unwrap();
        assert_eq!(report.imported, 3);
        let links=crate::imported_attachments::all(&target,&target_key,target_user).await.unwrap();
        assert_eq!(links.len(),2);
        assert!(links.iter().any(|(_,owner)| owner.0=="passwords"));
        assert!(links.iter().any(|(_,owner)| owner.0=="secure_notes"));
        crate::folder_store::validate_restored(&target, &target_key, target_user).await.unwrap();
        let folder_count: i64 = sqlx::query_scalar("SELECT count(*) FROM vault_folders WHERE id<>'default'").fetch_one(&target.pool).await.unwrap();
        assert_eq!(folder_count, 3);
        let password_folder: String = sqlx::query_scalar("SELECT folder_id FROM passwords").fetch_one(&target.pool).await.unwrap();
        let note_folder: String = sqlx::query_scalar("SELECT folder_id FROM secure_notes").fetch_one(&target.pool).await.unwrap();
        let file_folder: String = sqlx::query_scalar("SELECT folder_id FROM secure_files").fetch_one(&target.pool).await.unwrap();
        assert_eq!(password_folder, note_folder);
        assert_eq!(password_folder, file_folder);
        assert_ne!(password_folder, folder);
        let file: SecureFile = sqlx::query_as("SELECT * FROM secure_files")
            .fetch_one(&target.pool)
            .await
            .unwrap();
        let mut clear = Vec::new();
        crate::file_catalog::decrypt_into(
            &file,
            Path::new(&file.file_path),
            &target_key,
            &mut clear,
        )
        .unwrap();
        assert_eq!(clear, b"attachment fixture");
        let linked: i64 = sqlx::query_scalar("SELECT file_id FROM note_attachments")
            .fetch_one(&target.pool)
            .await
            .unwrap();
        assert_eq!(linked, file.id);
        let (_, again) = merge(
            &archive,
            "source synthetic password",
            &target,
            &target_key,
            target_user,
            &files,
        )
        .await
        .unwrap();
        assert_eq!((again.imported, again.duplicates), (0, 3));
        let folder_count: i64 = sqlx::query_scalar("SELECT count(*) FROM vault_folders WHERE id<>'default'").fetch_one(&target.pool).await.unwrap();
        assert_eq!(folder_count, 3);
    }
}
