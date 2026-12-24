// MODULE DE BACKUP ET RESTAURATION
// Gère l'export et l'import sécurisé des données du coffre-fort

use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
#[cfg(test)]
use std::io::Write;
use std::path::{Path, PathBuf};

#[cfg(test)]
use crate::crypto::{
    derive_encryption_key_from_password_secure, derive_key_with_config, encrypt_data_secure,
    generate_salt, supported_argon2_profiles,
};
#[cfg(test)]
use crate::secure_key::SecureKey;
#[cfg(test)]
use secure_vault_crypto::{compute_header_mac, verify_header_mac};

// Macro pour logger uniquement en mode debug
macro_rules! debug_log {
    ($($arg:tt)*) => {
        if cfg!(debug_assertions) {
            eprintln!($($arg)*);
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BackupMetadata {
    pub version: String,
    pub created_at: String,
    pub username: String,
    pub device_name: String,
    pub file_count: usize,
    pub password_count: usize,
    // Omitted on historical archives to preserve their authenticated serialization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_name: Option<String>,
}

#[cfg(test)]
#[derive(Debug, Serialize, Deserialize)]
pub struct BackupData {
    pub metadata: BackupMetadata,
    /// HMAC-SHA3-256 des métadonnées sérialisées (base64).
    /// Empêche la falsification de file_count/password_count/username.
    /// Absent (default "") pour les backups créés avant cette version.
    #[serde(default)]
    pub metadata_mac: String,
    /// HMAC-SHA3-256 du contenu chiffré complet (database_encrypted + files_encrypted) (base64).
    /// Vérifié AVANT toute tentative de déchiffrement pour éviter les oracles.
    /// Absent (default "") pour les backups créés avant cette version.
    #[serde(default)]
    pub content_mac: String,
    pub backup_salt: String, // Sel cryptographique aléatoire (base64, 32 bytes)
    pub database_encrypted: String, // Base de données SQLite chiffrée
    pub files_encrypted: Vec<FileBackup>, // Fichiers cryptés + métadonnées
}

#[cfg(test)]
#[derive(Debug, Serialize, Deserialize)]
pub struct FileBackup {
    pub filename: String,
    pub encrypted_content: String,
    pub size: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BackupInfo {
    pub path: String,
    pub metadata: BackupMetadata,
}

pub(crate) fn is_legacy_file_metadata(filename: &str) -> bool {
    let stem = filename.strip_prefix('.').unwrap_or(filename);
    let Some(id) = stem.strip_suffix(".enc.metadata") else {
        return false;
    };
    uuid::Uuid::parse_str(id).is_ok_and(|uuid| uuid.hyphenated().to_string() == id)
}

#[cfg(test)]
fn authenticated_backup_key(
    data: &BackupData,
    password: &str,
    salt: &[u8],
) -> Result<SecureKey, String> {
    if salt.len() != 32 {
        return Err("Sel de sauvegarde invalide".into());
    }
    let metadata = serde_json::to_vec(&data.metadata).map_err(|e| e.to_string())?;
    let mac = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &data.metadata_mac,
    )
    .map_err(|e| e.to_string())?;
    let mac: [u8; 32] = mac.try_into().map_err(|_| "MAC de sauvegarde invalide")?;
    for profile in supported_argon2_profiles() {
        let key = derive_key_with_config(password, salt, &profile).map_err(|e| e.to_string())?;
        let authenticated = key.use_key(|bytes| {
            let bytes: &[u8; 32] = bytes.try_into().map_err(|_| "Clé invalide")?;
            Ok::<_, String>(verify_header_mac(bytes, &metadata, &mac).is_ok())
        })?;
        if authenticated {
            return Ok(key);
        }
    }
    Err("Mot de passe de la sauvegarde incorrect ou métadonnées altérées".into())
}

#[cfg(test)]
pub async fn create_backup(
    database: &crate::database::Database,
    files_dir: &Path,
    master_password: &str,
    username: &str,
    backup_dir: &Path,
) -> Result<PathBuf, String> {
    create_backup_for_vault(
        database,
        files_dir,
        master_password,
        username,
        backup_dir,
        None,
    )
    .await
}

/// Crée un backup complet du coffre-fort
pub async fn create_backup_for_vault(
    database: &crate::database::Database,
    files_dir: &Path,
    master_password: impl Into<String>,
    username: &str,
    backup_dir: &Path,
    vault: Option<&crate::vault::VaultDescriptor>,
) -> Result<PathBuf, String> {
    let master_password = zeroize::Zeroizing::new(master_password.into());
    debug_log!("📦 Création du backup...");

    fs::create_dir_all(backup_dir).map_err(|e| e.to_string())?;
    let staging =
        crate::sensitive_temp::SensitiveDir::new_in(backup_dir).map_err(|e| e.to_string())?;
    let snapshot = staging.path().join("snapshot.db");
    let (password_count,file_count)=capture_snapshot(database,files_dir,&snapshot).await?;
    let metadata = BackupMetadata {
        version: env!("CARGO_PKG_VERSION").into(),
        created_at: Utc::now().to_rfc3339(),
        username: username.into(),
        device_name: hostname::get()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "Unknown".into()),
        file_count,
        password_count: usize::try_from(password_count).map_err(|_| "Compteur invalide")?,
        vault_id: vault.map(|v| v.id.clone()),
        vault_name: vault.map(|v| v.name.clone()),
    };
    let backup_path = backup_dir.join(format!(
        "FluXlock_{}_{}.svbackup",
        Utc::now().format("%Y%m%d_%H%M%S"),
        uuid::Uuid::new_v4()
    ));
    crate::commands::files::publish_new_file(&backup_path, |output| {
        crate::backup_stream::write_secret(
            &snapshot,
            files_dir,
            master_password,
            metadata,
            output,
        )?;
        staging
            .clean()
            .map_err(|e| format!("Nettoyage temporaire impossible : {e}"))
    })?;

    debug_log!("✅ Backup créé: {:?}", backup_path);
    debug_log!("📊 {} fichiers sauvegardés", file_count);

    Ok(backup_path)
}

/// Captures the same validated SQLite snapshot for both archive formats.
pub(crate) async fn capture_snapshot(database:&crate::database::Database,files_dir:&Path,snapshot:&Path)->Result<(i64,usize),String>{
    let raw_snapshot = snapshot.to_str().ok_or("Chemin de sauvegarde invalide")?;
    let path = match raw_snapshot.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with(r"UNC\") && rest.as_bytes().get(1) == Some(&b':') => rest,
        _ => raw_snapshot,
    };
    sqlx::query("VACUUM INTO ?")
        .bind(path)
        .execute(&database.pool)
        .await
        .map_err(|e| format!("Capture SQLite impossible: {e}"))?;
    let staged = crate::database::Database::new(&snapshot)
        .await
        .map_err(|e| e.to_string())?;
    let validated = async {
    let invalid_paths:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM secure_files WHERE id<1 OR length(CAST(file_path AS BLOB))>131072)").fetch_one(&staged.pool).await.map_err(|e|e.to_string())?;
    if invalid_paths{return Err("Références de fichiers invalides".into());}
    let mut after=0i64;
    loop {
        let rows:Vec<(i64,String)>=sqlx::query_as("SELECT id,file_path FROM secure_files WHERE id>? ORDER BY id LIMIT 256").bind(after).fetch_all(&staged.pool).await.map_err(|e|e.to_string())?;
        if rows.is_empty(){break;}
        for (id,path) in rows {
            after=id;
            let canonical=std::path::Path::new(&path).canonicalize().map_err(|_|"Un fichier référencé par le coffre est absent ; sauvegarde annulée")?;
            let root=files_dir.canonicalize().map_err(|_|"Dossier des fichiers absent")?;
            if canonical.parent()!=Some(root.as_path()) || !canonical.is_file(){return Err("Référence de fichier hors du coffre ; sauvegarde annulée".into());}
        }
    }
    let file_count = crate::backup_stream::file_count(files_dir)?;
    let password_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passwords")
        .fetch_one(&staged.pool).await.map_err(|e| e.to_string())?;
    Ok::<_, String>((password_count, file_count))
    }.await;
    staged.pool.close().await;
    validated
}

#[cfg(test)]
async fn create_legacy_backup_for_vault(
    database: &crate::database::Database,
    files_dir: &Path,
    master_password: &str,
    username: &str,
    backup_dir: &Path,
    vault: Option<&crate::vault::VaultDescriptor>,
) -> Result<PathBuf, String> {
    debug_log!("📦 Création du backup...");

    fs::create_dir_all(backup_dir).map_err(|e| e.to_string())?;
    let staging =
        crate::sensitive_temp::SensitiveDir::new_in(backup_dir).map_err(|e| e.to_string())?;
    let snapshot = staging.path().join("snapshot.db");
    let raw_snapshot = snapshot.to_str().ok_or("Chemin de sauvegarde invalide")?;
    let path = match raw_snapshot.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with(r"UNC\") && rest.as_bytes().get(1) == Some(&b':') => rest,
        _ => raw_snapshot,
    };
    sqlx::query("VACUUM INTO ?")
        .bind(path)
        .execute(&database.pool)
        .await
        .map_err(|e| format!("Capture SQLite impossible: {e}"))?;
    let db_content = fs::read(snapshot).map_err(|e| e.to_string())?;

    // Générer un sel aléatoire unique pour ce backup (32 bytes CSPRNG)
    let salt = generate_salt();
    let salt_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &salt);
    let encryption_key = derive_encryption_key_from_password_secure(master_password, &salt)
        .map_err(|e| format!("Erreur dérivation clé: {:?}", e))?;

    // Chiffrer la base de données
    let db_base64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &db_content);
    let db_encrypted = encrypt_data_secure(&db_base64, &encryption_key)
        .map_err(|e| format!("Erreur chiffrement DB: {}", e))?;

    // Collecter et chiffrer tous les fichiers
    let mut files_encrypted = Vec::new();
    let mut file_count = 0;

    if files_dir.exists() {
        for entry in fs::read_dir(files_dir)
            .map_err(|e| format!("Erreur lecture dossier fichiers: {}", e))?
        {
            if let Ok(entry) = entry {
                let path = entry.path();
                if entry.file_type().map_err(|e| e.to_string())?.is_file() {
                    if let Some(filename) = path.file_name().filter(|name| {
                        let name = name.to_string_lossy();
                        !name.starts_with('.') && !is_legacy_file_metadata(&name)
                    }) {
                        let content = fs::read(&path).map_err(|e| {
                            format!(
                                "Erreur lecture fichier {}: {}",
                                filename.to_string_lossy(),
                                e
                            )
                        })?;

                        let content_base64 = base64::Engine::encode(
                            &base64::engine::general_purpose::STANDARD,
                            &content,
                        );
                        let encrypted = encrypt_data_secure(&content_base64, &encryption_key)
                            .map_err(|e| format!("Erreur chiffrement fichier: {}", e))?;

                        files_encrypted.push(FileBackup {
                            filename: filename.to_string_lossy().to_string(),
                            encrypted_content: encrypted,
                            size: content.len() as i64,
                        });

                        file_count += 1;
                    }
                }
            }
        }
    }

    // Obtenir le nom de la machine
    let device_name = hostname::get()
        .map(|h| h.to_string_lossy().to_string())
        .unwrap_or_else(|_| "Unknown".to_string());

    // Créer les métadonnées
    let metadata = BackupMetadata {
        vault_id: vault.map(|v| v.id.clone()),
        vault_name: vault.map(|v| v.name.clone()),
        version: env!("CARGO_PKG_VERSION").to_string(),
        created_at: Utc::now().to_rfc3339(),
        username: username.to_string(),
        device_name,
        file_count,
        password_count: 0, // Sera mis à jour par l'appelant si nécessaire
    };

    // Calculer le MAC des métadonnées (anti-falsification F-02)
    let metadata_json = serde_json::to_string(&metadata)
        .map_err(|e| format!("Erreur sérialisation métadonnées: {}", e))?;
    let metadata_mac = encryption_key
        .use_key(|k| {
            let key_arr: &[u8; 32] = k.try_into().map_err(|_| "Clé invalide".to_string())?;
            let mac = compute_header_mac(key_arr, metadata_json.as_bytes())
                .map_err(|e| format!("Erreur calcul MAC métadonnées: {:?}", e))?;
            Ok::<String, String>(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                &mac,
            ))
        })
        .map_err(|e| format!("Erreur MAC: {}", e))?;

    // Calculer le MAC du contenu chiffré (database + fichiers) — vérifié AVANT toute tentative de déchiffrement
    let content_for_mac = {
        let files_json = serde_json::to_string(&files_encrypted)
            .map_err(|e| format!("Erreur sérialisation fichiers pour MAC: {}", e))?;
        format!("{}||{}", db_encrypted, files_json)
    };
    let content_mac = encryption_key
        .use_key(|k| {
            let key_arr: &[u8; 32] = k.try_into().map_err(|_| "Clé invalide".to_string())?;
            let mac = compute_header_mac(key_arr, content_for_mac.as_bytes())
                .map_err(|e| format!("Erreur calcul MAC contenu: {:?}", e))?;
            Ok::<String, String>(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                &mac,
            ))
        })
        .map_err(|e| format!("Erreur MAC contenu: {}", e))?;

    // Créer la structure de backup
    let backup_data = BackupData {
        metadata,
        metadata_mac,
        content_mac,
        backup_salt: salt_b64,
        database_encrypted: db_encrypted,
        files_encrypted,
    };

    // Sérialiser en JSON
    let json = serde_json::to_string_pretty(&backup_data)
        .map_err(|e| format!("Erreur sérialisation: {}", e))?;

    fs::create_dir_all(backup_dir)
        .map_err(|e| format!("Erreur création répertoire backup: {}", e))?;

    let timestamp = Utc::now().format("%Y%m%d_%H%M%S");
    let backup_path = backup_dir.join(format!(
        "FluXlock_{}_{}.svbackup",
        timestamp,
        uuid::Uuid::new_v4()
    ));
    crate::commands::files::publish_new_file(&backup_path, |file| {
        file.write_all(json.as_bytes()).map_err(|e| e.to_string())
    })?;

    debug_log!("✅ Backup créé: {:?}", backup_path);
    debug_log!("📊 {} fichiers sauvegardés", file_count);

    Ok(backup_path)
}

fn is_transient_windows_rename_error(error: &std::io::Error, from: &Path, to: &Path) -> bool {
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    match error.raw_os_error() {
        Some(ERROR_SHARING_VIOLATION) => true,
        // Windows NTFS can transiently return ERROR_ACCESS_DENIED while closing handles
        // or scanning a newly moved directory. Never retry replacing a directory with a file.
        Some(ERROR_ACCESS_DENIED) => !(from.is_file() && to.is_dir()),
        _ => false,
    }
}

fn rename_restore_path_sync(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut result = fs::rename(from, to);
    if cfg!(windows) {
        for delay_ms in [25, 50, 100, 200, 400] {
            if !result
                .as_ref()
                .err()
                .is_some_and(|e| is_transient_windows_rename_error(e, from, to))
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(delay_ms));
            result = fs::rename(from, to);
        }
    }
    result
}

async fn rename_restore_path(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut result = fs::rename(from, to);
    if cfg!(windows) {
        // Windows can temporarily deny rename while another handle is open.
        for delay_ms in [25, 50, 100, 200, 400] {
            if !result
                .as_ref()
                .err()
                .is_some_and(|e| is_transient_windows_rename_error(e, from, to))
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            result = fs::rename(from, to);
        }
    }
    result
}

// The database rename is the commit point. Until then the old database remains
// intact and the old files are retained in a durable recovery directory.
fn sync_directory(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    fs::File::open(path).and_then(|dir| dir.sync_all()).map_err(|e| e.to_string())?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

// FlushFileBuffers on Windows requires a handle with write access. Opening a
// prepared file in write mode without create/truncate preserves its contents.
fn sync_restore_file(path: &Path) -> Result<(), String> {
    fs::OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|file| file.sync_all())
        .map_err(|error| format!("Synchronisation du fichier de restauration impossible : {error}"))
}

pub(crate) fn recover_restore(target_db: &Path, target_files: &Path) -> Result<(), String> {
    let parent = target_db.parent().ok_or("Répertoire du coffre invalide")?;
    let pending = parent.join(".restore-pending");
    if !pending.try_exists().map_err(|e| e.to_string())? { return Ok(()); }
    let marker = fs::read_to_string(pending.join("previous-files-present")).map_err(|e| e.to_string())?;
    if !matches!(marker.as_str(), "yes" | "no") { return Err("Journal de restauration invalide".into()); }
    let old = pending.join("previous-files");
    let staged = pending.join("files");
    if pending.join("staged.db").exists() {
        // Roll back before the database commit, including repeated recovery.
        if old.exists() || marker == "no" {
            if target_files.exists() && !staged.exists() {
                rename_restore_path_sync(target_files, &staged).map_err(|e| e.to_string())?;
            }
            if old.exists() {
                rename_restore_path_sync(&old, target_files).map_err(|e| e.to_string())?;
            }
        }
    } else if !target_db.is_file() || !target_files.is_dir() {
        return Err("Restauration interrompue : données à récupérer dans le journal".into());
    }
    sync_directory(parent)?;
    sync_directory(&pending)?;
    // Remove the active recovery marker atomically before cleaning old data.
    let garbage = parent.join(format!(".restore-clean-{}", uuid::Uuid::new_v4()));
    rename_restore_path_sync(&pending, &garbage).map_err(|e| e.to_string())?;
    sync_directory(parent)?;
    if let Err(error) = fs::remove_dir_all(&garbage) { debug_log!("Nettoyage de restauration différé : {error}"); }
    Ok(())
}

/// Restaure un backup du coffre-fort
pub async fn restore_backup(
    backup_path: &Path,
    master_password: &str,
    target_db_path: &Path,
    target_files_dir: &Path,
) -> Result<BackupMetadata, String> {
    restore_backup_prepared(
        backup_path,
        master_password,
        target_db_path,
        target_files_dir,
        |_| Ok(()),
    )
    .await
}

/// An authenticated archive can still have been created by another party who
/// chose its password. Never run triggers supplied by an imported database.
async fn sanitize_restore_schema(db: &crate::database::Database) -> Result<(), String> {
    let invalid: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pragma_table_list WHERE schema='main' AND type IN ('view','virtual','shadow'))")
        .fetch_one(&db.pool).await.map_err(|e| e.to_string())?;
    if invalid { return Err("Schéma de sauvegarde incompatible".into()); }
    let triggers: Vec<(String, String)> = sqlx::query_as("SELECT name,tbl_name FROM sqlite_schema WHERE type='trigger'")
        .fetch_all(&db.pool).await.map_err(|e| e.to_string())?;
    let mut allowed = std::collections::HashMap::new();
    for (table, _) in crate::sync_journal::TABLES.iter().chain(std::iter::once(&("vault_folders", &[] as &[&str]))) {
        for event in ["INSERT", "UPDATE", "DELETE"] {
            allowed.insert(format!("sync_{table}_{event}_v1"), *table);
        }
    }
    for table in ["users", "passwords", "secure_files", "secure_keys", "file_shares", "payment_cards", "identity_documents", "passkeys", "totp_entries", "autofill_profiles", "secure_notes", "vault_folders", "imported_attachment_links", "sharing_identities"] {
        for event in ["INSERT", "UPDATE", "DELETE"] {
            allowed.insert(format!("remote_backup_revision_{table}_{event}"), table);
        }
    }
    let mut tx = db.pool.begin().await.map_err(|e| e.to_string())?;
    for (name, table) in triggers {
        if allowed.get(&name).copied() != Some(table.as_str()) { return Err("Déclencheur SQLite non reconnu dans la sauvegarde".into()); }
        // Identifier is selected from the fixed allowlist above. Regenerated by
        // Database::initialize or by the remote scheduler on first use.
        sqlx::query(&format!("DROP TRIGGER {name}")).execute(&mut *tx).await.map_err(|e| e.to_string())?;
    }
    tx.commit().await.map_err(|e| e.to_string())
}

pub(crate) async fn restore_backup_prepared<
    F: FnOnce(&crate::secure_key::SecureKey) -> Result<(), String> + Send,
>(
    backup_path: &Path,
    master_password: &str,
    target_db_path: &Path,
    target_files_dir: &Path,
    prepare: F,
) -> Result<BackupMetadata, String> {
    debug_log!("🔄 Restauration du backup: {:?}", backup_path);

    let parent = target_db_path
        .parent()
        .ok_or("Répertoire du coffre invalide")?;
    recover_restore(target_db_path, target_files_dir)?;
    let workspace =
        crate::sensitive_temp::SensitiveDir::new_in(parent).map_err(|e| e.to_string())?;
    let staged_db = workspace.path().join("staged.db");
    let staged_files = workspace.path().join("files");
    fs::create_dir(&staged_files).map_err(|e| e.to_string())?;
    let metadata = if crate::remote_sync::incremental::is_incremental(backup_path)? {
        crate::remote_sync::incremental::extract(backup_path, master_password, &staged_db, &staged_files)?
    } else if crate::remote_sync::envelope::is_remote(backup_path)? {
        crate::remote_sync::envelope::extract(backup_path, master_password, &staged_db, &staged_files)?
    } else if crate::backup_stream::is_stream(backup_path)? {
        crate::backup_stream::extract(backup_path, master_password, &staged_db, &staged_files)?
    } else {
        crate::backup_legacy::extract(backup_path, master_password, &staged_db, &staged_files)?
    };

    let db = crate::database::Database::new(&staged_db)
        .await
        .map_err(|e| e.to_string())?;
    let validated = async {
    let integrity: String = sqlx::query_scalar("PRAGMA quick_check")
        .fetch_one(&db.pool).await.map_err(|e| e.to_string())?;
    if integrity != "ok" || db.get_vault_owner().await.map_err(|e| e.to_string())?.is_none() {
        return Err("Base de données de sauvegarde invalide".into());
    }
    sanitize_restore_schema(&db).await?;
    db.initialize().await.map_err(|e| e.to_string())?;
    let owner = db.get_vault_owner().await.map_err(|e| e.to_string())?.ok_or("Compte absent")?;
    let has_notes: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM secure_notes)").fetch_one(&db.pool).await.map_err(|e| e.to_string())?;
    let has_bound_files: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM secure_files WHERE filename LIKE 'file3:%')").fetch_one(&db.pool).await.map_err(|e| e.to_string())?;
    let has_modern_passkeys:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM passkeys WHERE private_key LIKE 'v3:passkey:%')").fetch_one(&db.pool).await.map_err(|e|e.to_string())?;
    let has_documents:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM identity_documents)").fetch_one(&db.pool).await.map_err(|e|e.to_string())?;
    let salt = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &owner.crypto_salt).map_err(|_| "Sel du coffre invalide")?;
    let config = crate::crypto::verified_argon2_config(master_password, &owner.password_hash).map_err(|_| "Mot de passe du contenu invalide")?;
    let key = crate::crypto::derive_key_with_config(master_password, &salt, &config).map_err(|e| e.to_string())?;
    if has_notes || has_bound_files || has_modern_passkeys || has_documents {
        crate::commands::notes::validate_restored(&db, &key, &staged_files).await?;
        crate::file_catalog::validate_restored(&db,&key,&staged_files).await?;
        if has_modern_passkeys { crate::passkey_service::validate_restored(&db,&key,owner.id).await?; }
        if has_documents { crate::identity_store::validate_restored(&db,&key,owner.id).await?; }
    }
    crate::password_store::validate_restored(&db,&key,owner.id).await?;
    crate::card_store::validate_restored(&db,&key,owner.id).await?;
    crate::profile_store::validate_restored(&db,&key,owner.id).await?;
    crate::key_store::validate_restored(&db,&key,owner.id).await?;
    crate::folder_store::validate_restored(&db, &key, owner.id).await?;
    crate::imported_attachments::all(&db,&key,owner.id).await?;
    crate::identity_sharing::validate_restored(&db,&key,owner.id).await?;
    let broken_relations = sqlx::query("PRAGMA foreign_key_check").fetch_optional(&db.pool).await.map_err(|e| e.to_string())?;
    if broken_relations.is_some() { return Err("Relations invalides dans la sauvegarde".into()); }
    let invalid_paths:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM secure_files WHERE id<1 OR length(CAST(file_path AS BLOB))>131072)").fetch_one(&db.pool).await.map_err(|e|e.to_string())?;
    if invalid_paths{return Err("Références de fichiers invalides".into());}
    // Paths are installation metadata, not user content mutations.
    sqlx::query("UPDATE sync_control SET applying=1 WHERE id=1").execute(&db.pool).await.map_err(|e|e.to_string())?;
    let mut after=0i64;
    loop {
        let paths:Vec<(i64,String)>=sqlx::query_as("SELECT id,file_path FROM secure_files WHERE id>? ORDER BY id LIMIT 256")
            .bind(after).fetch_all(&db.pool).await.map_err(|e|e.to_string())?;
        if paths.is_empty(){break;}
    for (id, path) in paths {
        after=id;
        let name = path.rsplit(['/', '\\']).next().ok_or("Nom absent")?;
        if !staged_files.join(name).is_file() {
            return Err("Un fichier du coffre est absent de la sauvegarde".into());
        }
        sqlx::query("UPDATE secure_files SET file_path = ? WHERE id = ?")
            .bind(target_files_dir.join(name).to_string_lossy().as_ref()).bind(id)
            .execute(&db.pool).await.map_err(|e| e.to_string())?;
    }
    }
    sqlx::query("UPDATE sync_control SET applying=0 WHERE id=1").execute(&db.pool).await.map_err(|e|e.to_string())?;
    sqlx::query("UPDATE sync_schema SET instance_id=? WHERE id=1").bind(uuid::Uuid::new_v4().to_string()).execute(&db.pool).await.map_err(|e|e.to_string())?;
    sqlx::query("DROP TABLE IF EXISTS remote_backup_config").execute(&db.pool).await.map_err(|e|e.to_string())?;
    sqlx::query("DROP TABLE IF EXISTS remote_backup_profiles").execute(&db.pool).await.map_err(|e|e.to_string())?;
    sqlx::query("DELETE FROM sync_progress").execute(&db.pool).await.map_err(|e|e.to_string())?;
    sqlx::query("UPDATE sync_content_peers SET enabled=0").execute(&db.pool).await.map_err(|e|e.to_string())?;
    Ok::<_, String>(key)
    }.await;
    db.pool.close().await;
    let restored_key = validated?;
    prepare(&restored_key)?;
    drop(restored_key);

    let had_files = target_files_dir.exists();
    let marker = workspace.path().join("previous-files-present");
    fs::write(&marker, if had_files { "yes" } else { "no" }).map_err(|e| e.to_string())?;
    sync_restore_file(&marker)?;
    sync_restore_file(&staged_db)?;
    for entry in fs::read_dir(&staged_files).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        sync_restore_file(&entry.path())?;
    }
    sync_directory(&staged_files)?;
    sync_directory(workspace.path())?;
    let pending = parent.join(".restore-pending");
    rename_restore_path(workspace.path(), &pending).await.map_err(|e| e.to_string())?;
    // The workspace is now managed by recovery, including after cancellation.
    drop(workspace.keep());
    sync_directory(parent)?;
    let publication = async {
        if had_files {
            rename_restore_path(target_files_dir, &pending.join("previous-files")).await.map_err(|e| e.to_string())?;
            sync_directory(parent)?;
            sync_directory(&pending)?;
        }
        rename_restore_path(&pending.join("files"), target_files_dir).await.map_err(|e| e.to_string())?;
        sync_directory(parent)?;
        sync_directory(&pending)?;
        rename_restore_path(&pending.join("staged.db"), target_db_path).await.map_err(|e| format!("Impossible de publier la base restaurée : {e}"))?;
        sync_directory(parent)?;
        sync_directory(&pending)?;
        Ok::<(), String>(())
    }.await;
    let committed = !pending.join("staged.db").exists();
    recover_restore(target_db_path, target_files_dir)?;
    if !committed { publication?; }
    Ok(metadata)
}

/// Lit les métadonnées d'un fichier backup sans le déchiffrer complètement
pub fn read_backup_metadata(backup_path: &Path) -> Result<BackupMetadata, String> {
    if crate::remote_sync::envelope::is_remote(backup_path)? {
        return crate::remote_sync::envelope::preview(backup_path);
    }
    if crate::backup_stream::is_stream(backup_path)? {
        return crate::backup_stream::metadata(backup_path);
    }
    crate::backup_legacy::metadata(backup_path)
}

/// Recherche tous les fichiers de backup disponibles
pub fn find_all_backups(extra_dirs: &[PathBuf]) -> Vec<BackupInfo> {
    let mut locations = crate::hidden_storage::get_backup_search_locations();
    locations.extend(extra_dirs.iter().cloned());
    let backup_paths = crate::hidden_storage::search_backup_files(locations);

    let mut backups = Vec::new();
    let mut seen_paths = std::collections::HashSet::new();

    for path in backup_paths {
        // Obtenir le chemin canonique pour dédupliquer
        let canonical_path = if let Ok(canonical) = path.canonicalize() {
            canonical
        } else {
            path.clone()
        };

        // Vérifier si déjà traité
        if !seen_paths.insert(canonical_path.to_string_lossy().to_string()) {
            continue; // Skip les doublons
        }

        if let Ok(metadata) = read_backup_metadata(&path) {
            backups.push(BackupInfo {
                path: path.to_string_lossy().to_string(),
                metadata,
            });
        }
    }

    // Trier par date de création (plus récent en premier)
    backups.sort_by(|a, b| b.metadata.created_at.cmp(&a.metadata.created_at));

    backups
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::Database;
    use base64::{engine::general_purpose::STANDARD, Engine};

    #[test]
    fn restore_sync_preserves_existing_file_and_rejects_missing_file() {
        let workspace = tempfile::tempdir().unwrap();
        let path = workspace.path().join("staged.db");
        fs::write(&path, b"synthetic database").unwrap();
        sync_restore_file(&path).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"synthetic database");
        let missing = workspace.path().join("missing.db");
        assert!(sync_restore_file(&missing).is_err());
        assert!(!missing.exists());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn restore_rename_retries_when_windows_sharing_lock_is_released() {
        use std::os::windows::fs::OpenOptionsExt;
        use std::time::Duration;

        let workspace = tempfile::tempdir().unwrap();
        let source = workspace.path().join("before.db");
        let target = workspace.path().join("after.db");
        fs::write(&source, b"database").unwrap();
        let handle = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&source)
            .unwrap();
        assert_eq!(
            fs::rename(&source, &target).unwrap_err().raw_os_error(),
            Some(32)
        );

        let release = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(75)).await;
            drop(handle);
        });
        rename_restore_path(&source, &target).await.unwrap();
        release.await.unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"database");
        assert!(!source.exists());
    }

    #[test]
    fn transient_windows_rename_classifier_skips_file_over_directory() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("staged.db");
        let dir = root.path().join("blocked.db");
        let other = root.path().join("target.db");
        fs::write(&file, b"db").unwrap();
        fs::create_dir(&dir).unwrap();
        let denied = std::io::Error::from_raw_os_error(5);
        let sharing = std::io::Error::from_raw_os_error(32);
        let missing = std::io::Error::from_raw_os_error(2);
        assert!(is_transient_windows_rename_error(&sharing, &file, &other));
        assert!(is_transient_windows_rename_error(&denied, &file, &other));
        assert!(!is_transient_windows_rename_error(&denied, &file, &dir));
        assert!(!is_transient_windows_rename_error(&missing, &file, &other));
    }

    #[tokio::test]
    async fn restores_legacy_archive_with_platform_metadata_and_rejects_other_hidden_entries() {
        const PASSWORD: &str = "mot de passe de test";
        const FILE: &str = "dc82dc81-76f5-4c20-b2ad-d1b55dc4e91f.enc";
        const SIDECAR: &str = ".dc82dc81-76f5-4c20-b2ad-d1b55dc4e91f.enc.metadata";
        let dir = tempfile::tempdir().unwrap();
        let db = Database::new(&dir.path().join("origin.db")).await.unwrap();
        db.initialize().await.unwrap();
        let hash = crate::crypto::hash_password(PASSWORD).unwrap();
        let salt = STANDARD.encode(generate_salt());
        let user = db
            .create_user("compte-test", "email", &hash, &salt)
            .await
            .unwrap();
        let files = dir.path().join("source-files");
        fs::create_dir(&files).unwrap();
        let source = files.join(FILE);
        let payload = b"encrypted file payload";
        fs::write(&source, payload).unwrap();
        db.create_secure_file(
            user,
            "document.txt",
            source.to_str().unwrap(),
            payload.len() as i64,
            None,
            None,
        )
        .await
        .unwrap();
        crate::platform_security::add_legitimate_encryption_metadata(&source).unwrap();
        let metadata = fs::read(files.join(if cfg!(windows) {
            &SIDECAR[1..]
        } else {
            SIDECAR
        }))
        .unwrap();

        let archive = create_legacy_backup_for_vault(
            &db,
            &files,
            PASSWORD,
            "compte-test",
            &dir.path().join("backup"),
            None,
        )
        .await
        .unwrap();
        let mut data: BackupData =
            serde_json::from_str(&fs::read_to_string(&archive).unwrap()).unwrap();
        assert_eq!(data.metadata.file_count, 1);
        assert_eq!(data.files_encrypted.len(), 1);
        assert_eq!(data.files_encrypted[0].filename, FILE);
        let key = authenticated_backup_key(
            &data,
            PASSWORD,
            &STANDARD.decode(&data.backup_salt).unwrap(),
        )
        .unwrap();
        data.files_encrypted.push(FileBackup {
            filename: SIDECAR.to_string(),
            encrypted_content: encrypt_data_secure(&STANDARD.encode(&metadata), &key).unwrap(),
            size: metadata.len() as i64,
        });
        let write_authenticated_archive = |data: &mut BackupData| {
            let files = serde_json::to_string(&data.files_encrypted).unwrap();
            let content = format!("{}||{}", data.database_encrypted, files);
            data.content_mac = key
                .use_key(|bytes| {
                    compute_header_mac(bytes.try_into().unwrap(), content.as_bytes())
                        .map(|mac| STANDARD.encode(mac))
                })
                .unwrap();
            fs::write(&archive, serde_json::to_vec(data).unwrap()).unwrap();
        };

        let destination = dir.path().join("destination.db");
        let restored_files = dir.path().join("destination-files");
        fs::write(&destination, b"preserved database").unwrap();
        fs::create_dir(&restored_files).unwrap();
        fs::write(restored_files.join("existing.enc"), b"preserved file").unwrap();

        data.files_encrypted.last_mut().unwrap().filename = ".unexpected.metadata".into();
        write_authenticated_archive(&mut data);
        let error = restore_backup(&archive, PASSWORD, &destination, &restored_files)
            .await
            .unwrap_err();
        assert!(error.contains("Nom de fichier invalide"));
        assert_eq!(fs::read(&destination).unwrap(), b"preserved database");
        assert_eq!(
            fs::read(restored_files.join("existing.enc")).unwrap(),
            b"preserved file"
        );

        data.files_encrypted.last_mut().unwrap().filename = SIDECAR.into();
        write_authenticated_archive(&mut data);
        restore_backup(&archive, PASSWORD, &destination, &restored_files)
            .await
            .unwrap();
        assert_eq!(fs::read(restored_files.join(FILE)).unwrap(), payload);
        assert!(!restored_files.join(SIDECAR).exists());
        let restored = Database::new(&destination).await.unwrap();
        let restored_path: String = sqlx::query_scalar("SELECT file_path FROM secure_files")
            .fetch_one(&restored.pool)
            .await
            .unwrap();
        assert_eq!(Path::new(&restored_path), restored_files.join(FILE));
    }

    #[test]
    fn legacy_metadata_names_match_the_platform_convention() {
        assert!(is_legacy_file_metadata(
            ".dc82dc81-76f5-4c20-b2ad-d1b55dc4e91f.enc.metadata"
        ));
        assert!(is_legacy_file_metadata(
            "dc82dc81-76f5-4c20-b2ad-d1b55dc4e91f.enc.metadata"
        ));
        for name in [
            "..dc82dc81-76f5-4c20-b2ad-d1b55dc4e91f.enc.metadata",
            "../dc82dc81-76f5-4c20-b2ad-d1b55dc4e91f.enc.metadata",
            ".dc82dc81-76f5-4c20-b2ad-d1b55dc4e91f.enc.metadata/extra",
            ".document.enc.metadata",
        ] {
            assert!(!is_legacy_file_metadata(name));
        }
    }

    #[tokio::test]
    async fn restore_schema_rejects_unknown_triggers_and_rebuilds_known_ones() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::database::Database::new(&dir.path().join("sv.db")).await.unwrap();
        db.initialize().await.unwrap();
        sqlx::query("CREATE TRIGGER hostile AFTER INSERT ON passwords BEGIN DELETE FROM passwords; END").execute(&db.pool).await.unwrap();
        assert!(sanitize_restore_schema(&db).await.is_err());
        sqlx::query("DROP TRIGGER hostile").execute(&db.pool).await.unwrap();
        sanitize_restore_schema(&db).await.unwrap();
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sqlite_schema WHERE type='trigger'").fetch_one(&db.pool).await.unwrap();
        assert_eq!(count,0);
        db.initialize().await.unwrap();
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sqlite_schema WHERE type='trigger'").fetch_one(&db.pool).await.unwrap();
        assert!(count>0);
    }

    #[test]
    fn interrupted_publication_recovers_files_before_and_after_commit() {
        let root = tempfile::tempdir().unwrap();
        let db = root.path().join("sv.db");
        let files = root.path().join("files");
        let pending = root.path().join(".restore-pending");
        for committed in [false, true] {
            fs::write(&db, if committed { b"new" } else { b"old" }).unwrap();
            fs::create_dir(&files).unwrap();
            fs::write(files.join("new.enc"), b"new").unwrap();
            fs::create_dir_all(pending.join("previous-files")).unwrap();
            fs::write(pending.join("previous-files/old.enc"), b"old").unwrap();
            fs::write(pending.join("previous-files-present"), b"yes").unwrap();
            if !committed { fs::write(pending.join("staged.db"), b"new").unwrap(); }
            recover_restore(&db, &files).unwrap();
            assert_eq!(files.join("new.enc").exists(), committed);
            assert_eq!(files.join("old.enc").exists(), !committed);
            assert!(!pending.exists());
            fs::remove_dir_all(&files).unwrap();
        }
    }

    #[tokio::test]
    async fn snapshots_restore_sqlite_rows_and_wrong_password_preserves_target() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::new(&dir.path().join("origin.db")).await.unwrap();
        db.initialize().await.unwrap();
        let hash = crate::crypto::hash_password("mot de passe de test").unwrap();
        let salt = STANDARD.encode(generate_salt());
        let id = db
            .create_user("compte-test", "email", &hash, &salt)
            .await
            .unwrap();
        let key = crate::crypto::derive_encryption_key_from_password_secure(
            "mot de passe de test",
            &STANDARD.decode(&salt).unwrap(),
        )
        .unwrap();
        let cipher = crate::crypto::encrypt_data_secure("synthetic archived secret", &key).unwrap();
        db.create_password(id, "nom", None, &cipher, None, None, None)
            .await
            .unwrap();
        let files = dir.path().join("source-files");
        let backups = dir.path().join("archives");
        let archive = create_backup(&db, &files, "mot de passe de test", "compte-test", &backups)
            .await
            .unwrap();
        let destination = dir.path().join("destination.db");
        let restored_files = dir.path().join("destination-files");
        fs::write(&destination, b"preserved").unwrap();
        fs::create_dir(&restored_files).unwrap();
        let original_file = restored_files.join("existing.enc");
        fs::write(&original_file, b"original vault file").unwrap();

        assert!(
            restore_backup(&archive, "incorrect", &destination, &restored_files)
                .await
                .is_err()
        );
        assert_eq!(fs::read(&destination).unwrap(), b"preserved");

        let blocked_destination = dir.path().join("blocked.db");
        fs::create_dir(&blocked_destination).unwrap();
        let error = restore_backup(
            &archive,
            "mot de passe de test",
            &blocked_destination,
            &restored_files,
        )
        .await
        .unwrap_err();
        assert!(error.contains("Impossible de publier la base restaurée"));
        assert_eq!(fs::read(&original_file).unwrap(), b"original vault file");

        restore_backup(
            &archive,
            "mot de passe de test",
            &destination,
            &restored_files,
        )
        .await
        .unwrap();
        let restored = Database::new(&destination).await.unwrap();
        assert_eq!(restored.get_passwords(id).await.unwrap().len(), 1);
    }
}
