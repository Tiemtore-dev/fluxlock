use crate::crypto::verify_password;
use crate::database::Database;
use crate::AppState;
use crate::{backup_manager, hidden_storage};
use serde::{Deserialize, Serialize};
use tauri::State;
use zeroize::Zeroize;

// ========== COMMANDES BACKUP & RESTORE ==========

/// Resolves the data directory (Android: app_data_dir stored at init; desktop: hidden storage).
async fn resolve_data_dir(state: &AppState) -> Result<std::path::PathBuf, String> {
    state
        .data_dir
        .lock()
        .await
        .clone()
        .ok_or_else(|| "Aucun coffre sélectionné".into())
}

/// Directory where backups are created. On Android this is a private staging area; the
/// frontend then copies the file to public storage so it survives an uninstall.
pub(crate) async fn resolve_backup_dir(state: &AppState) -> Result<std::path::PathBuf, String> {
    if cfg!(any(target_os = "android", test)) {
        Ok(resolve_data_dir(state).await?.join("backups"))
    } else {
        hidden_storage::get_default_backup_dir()
    }
}

async fn authorize_backup_source<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    state: &AppState,
    path: &std::path::Path,
) -> Result<(), String> {
    use tauri_plugin_fs::FsExt;
    let resolved = path.canonicalize().map_err(|_| "Sauvegarde introuvable")?;
    let internal = resolve_backup_dir(state)
        .await?
        .canonicalize()
        .ok()
        .is_some_and(|dir| resolved.parent() == Some(dir.as_path()));
    if !internal && !app.fs_scope().is_allowed(path) {
        return Err("Sélectionnez cette sauvegarde avec le sélecteur de fichiers".into());
    }
    Ok(())
}

#[derive(Serialize, Deserialize, zeroize::Zeroize)]
#[zeroize(drop)]
pub struct CreateBackupRequest {
    pub master_password: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateBackupResponse {
    pub success: bool,
    pub backup_path: Option<String>,
    pub message: String,
}

#[tauri::command]
pub async fn create_backup(
    request: CreateBackupRequest,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<CreateBackupResponse, String> {
    create_backup_service(request, state.inner(), context).await
}

pub(crate) async fn create_backup_service(
    request: CreateBackupRequest,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<CreateBackupResponse, String> {
    create_backup_at(request,state,None,context).await
}

pub(crate) async fn create_backup_at(mut request:CreateBackupRequest,state:&AppState,directory:Option<std::path::PathBuf>,context:crate::vault::VaultContext)->Result<CreateBackupResponse,String>{
    let _lifecycle = crate::vault::access(&state, &context).await?;
    let user_id = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;

    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;

    // Récupérer le nom d'utilisateur
    let user = db
        .get_user_by_id(user_id)
        .await
        .map_err(|e| format!("Erreur récupération utilisateur: {}", e))?
        .ok_or("Utilisateur non trouvé")?;

    verify_password(&request.master_password, &user.password_hash)
        .map_err(|_| "Mot de passe incorrect")?;

    // Obtenir les chemins
    let data_dir = resolve_data_dir(&state).await?;
    let files_dir = data_dir.join("files");
    let backup_dir=match directory{Some(path)=>path,None=>resolve_backup_dir(state).await?};

    // Créer le backup
    let vault = state
        .selected_vault
        .lock()
        .await
        .as_ref()
        .map(|v| v.descriptor.clone());
    let backup_path = backup_manager::create_backup_for_vault(
        db,
        &files_dir,
        std::mem::take(&mut request.master_password),
        &user.username,
        &backup_dir,
        vault.as_ref(),
    )
    .await?;

    Ok(CreateBackupResponse {
        success: true,
        backup_path: Some(backup_path.to_string_lossy().to_string()),
        message: "Backup créé avec succès".to_string(),
    })
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SearchBackupsResponse {
    pub backups: Vec<backup_manager::BackupInfo>,
}

#[tauri::command]
pub async fn search_backups(
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<SearchBackupsResponse, String> {
    search_backups_service(state.inner(), context).await
}

pub(crate) async fn search_backups_service(
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<SearchBackupsResponse, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    let extra_dirs = vec![resolve_backup_dir(&state).await?];
    let backups = backup_manager::find_all_backups(&extra_dirs);
    Ok(SearchBackupsResponse { backups })
}

// Only opaque handles, bound to the authenticated vault/session, cross IPC.
async fn import_dir(
    state: &AppState,
    context: &crate::vault::VaultContext,
) -> Result<std::path::PathBuf, String> {
    use sha2::{Digest, Sha256};
    let token = context.token.as_deref().ok_or("Session absente")?;
    let stamp =
        Sha256::digest(serde_json::to_vec(&(&context.vault_id, token)).map_err(|e| e.to_string())?);
    Ok(resolve_data_dir(state)
        .await?
        .join("backup-imports")
        .join(hex::encode(stamp)))
}
fn import_path(dir: &std::path::Path, id: &str) -> Result<std::path::PathBuf, String> {
    let uuid = uuid::Uuid::parse_str(id).map_err(|_| "Import inconnu")?;
    if uuid.to_string() != id {
        return Err("Import inconnu".into());
    }
    Ok(dir.join(format!("{id}.part")))
}
#[tauri::command]
pub async fn begin_backup_import(
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<String, String> {
    begin_backup_import_service(state.inner(), context).await
}

pub(crate) async fn begin_backup_import_service(
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<String, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    let dir = import_dir(&state, &context).await?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    let id = uuid::Uuid::new_v4().to_string();
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(import_path(&dir, &id)?)
        .map_err(|e| e.to_string())?;
    Ok(id)
}
#[tauri::command]
pub async fn append_backup_import(
    import_id: String,
    offset: u64,
    data: Vec<u8>,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<u64, String> {
    append_backup_import_service(import_id, offset, data, state.inner(), context).await
}

pub(crate) async fn append_backup_import_service(
    import_id: String,
    offset: u64,
    data: Vec<u8>,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<u64, String> {
    use std::io::Write;
    let _lifecycle = crate::vault::access(&state, &context).await?;
    if data.is_empty() || data.len() > 65536 {
        return Err("Bloc d'import invalide".into());
    }
    let _serial = state.db.lock().await;
    let path = import_path(&import_dir(&state, &context).await?, &import_id)?;
    let mut options = std::fs::OpenOptions::new();
    options.append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path).map_err(|_| "Import inconnu")?;
    if !file.metadata().map_err(|e| e.to_string())?.is_file()
        || file.metadata().map_err(|e| e.to_string())?.len() != offset
    {
        return Err("Position d'import invalide".into());
    }
    let next = offset
        .checked_add(data.len() as u64)
        .ok_or("Taille d'import invalide")?;
    file.write_all(&data).map_err(|e| e.to_string())?;
    Ok(next)
}
#[tauri::command]
pub async fn finish_backup_import(
    import_id: String,
    size: u64,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<String, String> {
    finish_backup_import_service(import_id, size, state.inner(), context).await
}

pub(crate) async fn finish_backup_import_service(
    import_id: String,
    size: u64,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<String, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    let _serial = state.db.lock().await;
    let source = import_path(&import_dir(&state, &context).await?, &import_id)?;
    let mut input = crate::backup_stream::open_source(&source)?;
    if input.metadata().map_err(|e| e.to_string())?.len() != size {
        return Err("Import incomplet".into());
    }
    backup_manager::read_backup_metadata(&source)?;
    let dir = resolve_backup_dir(&state).await?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = dir.join(format!("FluXlock_import_{}.svbackup", uuid::Uuid::new_v4()));
    crate::commands::files::publish_new_file(&path, |out| {
        std::io::copy(&mut input, out).map_err(|e| e.to_string())
    })?;
    std::fs::remove_file(source).map_err(|e| e.to_string())?;
    Ok(path.to_string_lossy().into_owned())
}
#[tauri::command]
pub async fn cancel_backup_import(
    import_id: String,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<(), String> {
    cancel_backup_import_service(import_id, state.inner(), context).await
}

pub(crate) async fn cancel_backup_import_service(
    import_id: String,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<(), String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    let _serial = state.db.lock().await;
    let path = import_path(&import_dir(&state, &context).await?, &import_id)?;
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}
pub(crate) async fn clear_backup_imports(state: &AppState) {
    if let Some(dir) = state.data_dir.lock().await.as_ref() {
        let _ = std::fs::remove_dir_all(dir.join("backup-imports"));
    }
}

/// Writes exported text (e.g. CSV) to the user's Downloads folder (desktop) and returns the path.
#[tauri::command]
pub async fn export_text_to_downloads(
    filename: String,
    content: String,
    state: tauri::State<'_, crate::AppState>,
    context: crate::vault::VaultContext,
) -> Result<String, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    let safe_name: String = filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '_' | '-' | '.'))
        .collect();
    if safe_name.is_empty() || safe_name.starts_with('.') {
        return Err("Nom de fichier invalide".to_string());
    }
    let dir = dirs::download_dir()
        .or_else(dirs::document_dir)
        .ok_or("Dossier Téléchargements introuvable")?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("Erreur création dossier: {}", e))?;

    let (stem, ext) = match safe_name.rsplit_once('.') {
        Some((s, e)) => (s.to_string(), format!(".{}", e)),
        None => (safe_name.clone(), String::new()),
    };
    let mut path = dir.join(&safe_name);
    let mut n = 1;
    while path.exists() {
        path = dir.join(format!("{} ({}){}", stem, n, ext));
        n += 1;
    }

    let content = zeroize::Zeroizing::new(content);
    crate::commands::files::publish_new_file(&path, |file| {
        use std::io::Write;
        file.write_all(content.as_bytes()).map_err(|e| e.to_string())
    })?;

    Ok(path.to_string_lossy().to_string())
}

/// Windows canonicalization yields `\\?\C:\...`; compare drive paths without that prefix.
fn strip_verbatim(path: std::path::PathBuf) -> std::path::PathBuf {
    #[cfg(windows)]
    if let Some(rest) = path.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        if !rest.starts_with(r"UNC\") && rest.as_bytes().get(1) == Some(&b':') {
            return std::path::PathBuf::from(rest);
        }
    }
    path
}

fn authorize_cli_backup_source(
    path: &std::path::Path,
    approved: std::path::PathBuf,
) -> Result<(), String> {
    let resolved = path.canonicalize().map_err(|_| "Sauvegarde introuvable")?;
    // Keep the approved snapshot: resolving it again could authorize a replaced link.
    if strip_verbatim(resolved) != strip_verbatim(approved) {
        return Err("Le chemin de sauvegarde a changé".into());
    }
    Ok(())
}

#[derive(Serialize, Deserialize, zeroize::Zeroize)]
#[zeroize(drop)]
pub struct RestoreBackupRequest {
    #[serde(default)]
    pub mode: RestoreMode,
    #[serde(default)]
    pub new_vault_name: Option<String>,
    pub backup_path: String,
    pub master_password: String,
    pub current_password: String,
}

#[derive(Clone, Copy, Default, Deserialize, Serialize, zeroize::Zeroize, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum RestoreMode {
    #[default]
    Replace,
    Merge,
    NewVault,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RestoreBackupResponse {
    pub success: bool,
    pub message: String,
    pub metadata: Option<backup_manager::BackupMetadata>,
    pub safety_backup_path: Option<String>,
    pub new_vault_id: Option<String>,
    pub merge_report: Option<crate::backup_merge::MergeReport>,
}

#[tauri::command]
pub async fn restore_backup(
    app_handle: tauri::AppHandle,
    request: RestoreBackupRequest,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<RestoreBackupResponse, String> {
    restore_backup_service(request,state.inner(),Some(app_handle),None,context).await
}

pub(crate) async fn restore_backup_service(mut request:RestoreBackupRequest,state:&AppState,app_handle:Option<tauri::AppHandle>,approved_path:Option<std::path::PathBuf>,context:crate::vault::VaultContext)->Result<RestoreBackupResponse,String>{
    let _lifecycle = state.auth_lifecycle.write().await;
    crate::vault::check_context(&state, &context, true).await?;
    let id = crate::validate_session(&state).await?;
    let mut db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;
    let owner = db
        .get_user_by_id(id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("Compte introuvable")?;
    verify_password(&request.current_password, &owner.password_hash)
        .map_err(|_| "Mot de passe actuel incorrect")?;

    let path = std::path::Path::new(&request.backup_path);
    if let Some(app)=app_handle{authorize_backup_source(&app,state,path).await?;}else{
        let approved=approved_path.ok_or("Autorisation du chemin CLI absente")?;
        authorize_cli_backup_source(path, approved)?;
    }
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Restauration refusée : coffre en lecture seule".into());
    }
    if request.mode == RestoreMode::NewVault {
        let (vault, metadata) = crate::vault::restore_independent(state, path, &request.master_password, request.new_vault_name.as_deref().ok_or("Nom du nouveau coffre requis")?).await?;
        return Ok(RestoreBackupResponse { success: true, message: format!("Coffre {} restauré", vault.name), metadata: Some(metadata), safety_backup_path: None, new_vault_id: Some(vault.id), merge_report: None });
    }
    let data_dir = resolve_data_dir(state).await?;
    let db_path = data_dir.join("sv.db");
    let files_dir = data_dir.join("files");
    let descriptor = state.selected_vault.lock().await.as_ref().map(|v| v.descriptor.clone());
    let safety_backup = backup_manager::create_backup_for_vault(db, &files_dir, std::mem::take(&mut request.current_password), &owner.username, &resolve_backup_dir(state).await?, descriptor.as_ref()).await?;
    state.autofill.reset_vault(&context.vault_id).await?;
    crate::remote_sync::commands::cancel_delivery(&context.vault_id).await;
    let old_key=crate::get_or_fetch_vault_key(state,id).await?;
    if request.mode == RestoreMode::Merge {
        let (metadata, report) = crate::backup_merge::merge(path, &request.master_password, db, &old_key, id, &files_dir).await?;
        return Ok(RestoreBackupResponse { success: true, message: format!("Fusion terminée : {} éléments ajoutés, {} doublons, {} incompatibilités", report.imported, report.duplicates, report.incompatibilities.len()), metadata: Some(metadata), safety_backup_path: Some(safety_backup.to_string_lossy().into_owned()), new_vault_id: None, merge_report: Some(report) });
    }
    let cloud_credentials=crate::remote_sync::commands::credentials_for_restore(db,&old_key,&context.vault_id).await.unwrap_or_default();
    super::session::clear_transfer_state(&state).await;
    db.pool.close().await;
    let result =
        backup_manager::restore_backup_prepared(path, &request.master_password, &db_path, &files_dir,
            |new_key|crate::transfer::trust_store::TrustStore::prepare_restore(&data_dir,&old_key,new_key)).await;
    request.master_password.zeroize();

    if let Err(error) = backup_manager::recover_restore(&db_path, &files_dir) {
        drop(db_guard);
        super::session::lock_session(state).await;
        return Err(error);
    }
    let replacement = match Database::new(&db_path).await {
        Ok(db) => db,
        Err(error) => {
            drop(db_guard);
            super::session::lock_session(&state).await;
            return Err(error.to_string());
        }
    };
    // If publication reached the database but returning its status failed,
    // never keep the previous key/session attached to a different account.
    let identity_changed = if result.is_err() {
        replacement.get_vault_owner().await.ok().flatten().is_none_or(|new_owner| new_owner.id != owner.id || new_owner.password_hash != owner.password_hash || new_owner.crypto_salt != owner.crypto_salt)
    } else { false };
    *db_guard = Some(replacement);
    drop(db_guard);
    if identity_changed {
        super::session::lock_session(state).await;
        let _ = crate::biometric::disable_biometric(&data_dir);
        return Err("Publication interrompue après remplacement ; déverrouillez de nouveau le coffre".into());
    }
    let metadata = match result {
        Ok(metadata) => metadata,
        Err(error) => {
            // A rejected archive leaves the original vault and its session usable.
            let key = crate::get_or_fetch_vault_key(&state, id).await?;
            if let Some(manager) = state.transfer_manager.lock().await.as_ref() {
                let _ = manager.trust_store.lock().await.unlock(&key);
            }
            return Err(error);
        }
    };
    super::session::lock_session(&state).await;
    for credential in cloud_credentials {
        if crate::remote_sync::provider::forget_password(&credential).is_err(){
            debug_log!("Identifiant cloud antérieur à retirer du trousseau système");
        }
    }
    let _ = crate::biometric::disable_biometric(&data_dir);

    Ok(RestoreBackupResponse {
        success: true,
        message: format!(
            "Backup restauré avec succès (créé le {})",
            metadata.created_at
        ),
        metadata: Some(metadata),
        safety_backup_path: Some(safety_backup.to_string_lossy().into_owned()),
        new_vault_id: None,
        merge_report: None,
    })
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GetBackupMetadataRequest {
    pub backup_path: String,
}

#[tauri::command]
pub async fn get_backup_metadata(
    app_handle: tauri::AppHandle,
    request: GetBackupMetadataRequest,
    state: tauri::State<'_, crate::AppState>,
    context: crate::vault::VaultContext,
) -> Result<backup_manager::BackupMetadata, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    let backup_path = std::path::PathBuf::from(&request.backup_path);
    authorize_backup_source(&app_handle, &state, &backup_path).await?;
    backup_manager::read_backup_metadata(&backup_path)
}

// ========== COMMANDE RESET VAULT ==========

/// CFG-003: Réinitialisation complète avec vérification du mot de passe
#[tauri::command]
pub async fn reset_vault_completely(
    password: String,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<String, String> {
    let _lifecycle = state.auth_lifecycle.write().await;
    crate::vault::check_context(&state, &context, true).await?;
    debug_log!("⚠️ Réinitialisation complète du coffre-fort demandée");

    // CFG-003: Vérifier l'identité avant la destruction
    let user_id = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié — session requise pour réinitialiser le coffre")?;

    {
        let db_guard = state.db.lock().await;
        let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;
        let user = db
            .get_user_by_id(user_id)
            .await
            .map_err(|e| format!("Erreur récupération utilisateur: {}", e))?
            .ok_or("Utilisateur non trouvé")?;

        verify_password(&password, &user.password_hash)
            .map_err(|_| "Mot de passe incorrect. Réinitialisation refusée.")?;
    }

    crate::remote_sync::commands::cancel_delivery(&context.vault_id).await;
    let dir = resolve_data_dir(&state).await?;
    let key = crate::get_or_fetch_vault_key(&state, user_id).await?;
    let credentials = {
        let guard = state.db.lock().await;
        let db = guard.as_ref().ok_or("Base de données non initialisée")?;
        crate::remote_sync::commands::credentials_for_restore(db, &key, &context.vault_id).await?
    };
    drop(key);
    for credential in credentials {
        crate::remote_sync::provider::forget_password(&credential)?;
    }
    crate::biometric::disable_biometric(&dir)?;
    state.autofill.reset_vault(&context.vault_id).await?;
    super::session::lock_session(&state).await;
    *state.transfer_manager.lock().await = None;
    *state.signed_log_manager.lock().await = None;
    if let Some(db) = state.db.lock().await.take() {
        db.pool.close().await;
    }
    reset_storage(&dir)?;
    let db = Database::new(&dir.join("sv.db"))
        .await
        .map_err(|e| e.to_string())?;
    db.initialize().await.map_err(|e| e.to_string())?;
    *state.db.lock().await = Some(db);
    let selected = state
        .selected_vault
        .lock()
        .await
        .clone()
        .ok_or("Aucun coffre sélectionné")?;
    crate::vault::mount(&state, selected).await?;
    Ok("Le contenu de ce coffre a été effacé".into())
}

/// Never delete a vault's parent directory: the legacy vault shares the catalog root.
pub(crate) fn reset_storage(dir: &std::path::Path) -> Result<(), String> {
    for name in [
        "sv.db",
        "sv.db-wal",
        "sv.db-shm",
        "sv.db-journal",
        "files",
        "signed_logs",
        "trust_store.enc",
        "trust_store.restore.enc",
        ".biometric_enrollment.json",
        "threat_blocked.json",
        "remote-backup-pending",
        "remote-incremental-cache",
        "remote-provider-config",
    ] {
        let path = dir.join(name);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    std::fs::remove_dir_all(&path)
                } else {
                    std::fs::remove_file(&path)
                }
                .map_err(|e| e.to_string())?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod backup_scope_tests {
    use super::*;

    #[test]
    fn cli_backup_source_accepts_the_approved_file_and_rejects_other_or_missing_files() {
        let dir = tempfile::tempdir().unwrap();
        let selected = dir.path().join("selected.svbackup");
        let other = dir.path().join("other.svbackup");
        std::fs::write(&selected, b"selected fixture").unwrap();
        std::fs::write(&other, b"other fixture").unwrap();
        let approved = selected.canonicalize().unwrap();

        assert!(authorize_cli_backup_source(&selected, approved.clone()).is_ok());
        assert_eq!(
            authorize_cli_backup_source(&other, approved.clone()).unwrap_err(),
            "Le chemin de sauvegarde a changé"
        );
        assert_eq!(
            authorize_cli_backup_source(&dir.path().join("missing.svbackup"), approved).unwrap_err(),
            "Sauvegarde introuvable"
        );
    }

    #[cfg(windows)]
    #[test]
    fn cli_backup_source_accepts_windows_canonical_and_drive_paths_for_the_same_file() {
        let dir = tempfile::tempdir().unwrap();
        let selected = dir.path().join("selected.svbackup");
        std::fs::write(&selected, b"fixture").unwrap();
        let canonical = selected.canonicalize().unwrap();
        let drive = std::path::PathBuf::from(
            canonical.to_str().unwrap().strip_prefix(r"\\?\").unwrap(),
        );
        assert!(authorize_cli_backup_source(&drive, drive.clone()).is_ok());
        assert!(authorize_cli_backup_source(&canonical, drive.clone()).is_ok());
        assert!(authorize_cli_backup_source(&drive, canonical).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn cli_backup_source_rejects_a_retargeted_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let selected = dir.path().join("selected.svbackup");
        let other = dir.path().join("other.svbackup");
        let link = dir.path().join("source.svbackup");
        std::fs::write(&selected, b"selected fixture").unwrap();
        std::fs::write(&other, b"other fixture").unwrap();
        std::os::unix::fs::symlink(&selected, &link).unwrap();
        let approved = link.canonicalize().unwrap();
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&other, &link).unwrap();

        assert_eq!(
            authorize_cli_backup_source(&link, approved).unwrap_err(),
            "Le chemin de sauvegarde a changé"
        );
    }

    #[tokio::test]
    async fn backup_paths_require_a_picker_grant_outside_the_backup_directory() {
        use tauri_plugin_fs::FsExt;
        let state = crate::vault::tests::state();
        let dir = tempfile::tempdir().unwrap();
        *state.data_dir.lock().await = Some(dir.path().into());
        let selected = dir.path().join("selected.svbackup");
        let other = dir.path().join("neighbor.svbackup");
        std::fs::write(&selected, b"fixture").unwrap();
        std::fs::write(&other, b"fixture").unwrap();
        let app = tauri::test::mock_builder()
            .plugin(tauri_plugin_fs::init())
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();
        assert!(authorize_backup_source(app.handle(), &state, &selected)
            .await
            .is_err());
        app.fs_scope().allow_file(&selected).unwrap();
        assert!(authorize_backup_source(app.handle(), &state, &selected)
            .await
            .is_ok());
        assert!(authorize_backup_source(app.handle(), &state, &other)
            .await
            .is_err());
    }
}
