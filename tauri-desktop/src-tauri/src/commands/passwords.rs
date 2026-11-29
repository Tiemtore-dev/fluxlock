use crate::database::Password;
use crate::security_monitor::get_security_monitor;
use crate::{AppState, CreatePasswordRequest, UpdatePasswordRequest};
use tauri::State;
use zeroize::Zeroizing;

#[tauri::command]
pub async fn create_password(
    request: CreatePasswordRequest,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<i64, String> {
    create_password_service(request, state.inner(), context).await
}

pub(crate) async fn create_password_service(
    request: CreatePasswordRequest,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<i64, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    let monitor = get_security_monitor();
    if monitor.is_readonly().await {
        return Err("🚨 Système en mode lecture seule (protection ransomware)".to_string());
    }
    let user_id = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;

    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;

    // Récupérer la clé via le cache sécurisé (XOR-masked, TTL 3min, NIST SP 800-57)
    let encryption_key = crate::get_or_fetch_vault_key(&state, user_id).await?;

    let password_id = insert_password(db, &encryption_key, user_id, &request).await?;

    // Log l'action
    let _ = db
        .log_action(user_id, "CREATE", "password", Some(password_id))
        .await;

    Ok(password_id)
}

/// Shared encrypted insertion for GUI and authenticated transfers.
pub(crate) async fn insert_password(
    db: &crate::database::Database,
    encryption_key: &crate::secure_key::SecureKey,
    user_id: i64,
    request: &CreatePasswordRequest,
) -> Result<i64, String> {
    crate::password_store::insert(db, encryption_key, user_id, request).await
}

#[tauri::command]
pub async fn get_passwords(
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<Vec<Password>, String> {
    get_passwords_service(state.inner(), context).await
}

pub(crate) async fn get_passwords_service(
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<Vec<Password>, String> {
    let _lifecycle = crate::vault::access(state, &context).await?;
    let user = crate::validate_session(state).await?;
    let key = crate::get_or_fetch_vault_key(state, user).await?;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    let root = crate::password_store::migrate(db, &key, user).await?;
    let rows = db
        .get_passwords(user)
        .await
        .map_err(|_| crate::password_store::invalid())?;
    rows.into_iter()
        .map(|row| crate::password_store::metadata(row, &root, &key))
        .collect()
}

#[tauri::command]
pub async fn get_password(
    id: i64,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<Option<Password>, String> {
    get_password_service(id, state.inner(), context).await
}

pub(crate) async fn get_password_service(
    id: i64,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<Option<Password>, String> {
    let _lifecycle = crate::vault::access(state, &context).await?;
    let user = crate::validate_session(state).await?;
    let key = crate::get_or_fetch_vault_key(state, user).await?;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    crate::password_store::migrate(db, &key, user).await?;
    db.get_password(id, user)
        .await
        .map_err(|_| crate::password_store::invalid())
}

#[tauri::command]
pub async fn decrypt_password(
    id: i64,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<String, String> {
    decrypt_password_service(id, state.inner(), context).await
}

pub(crate) async fn decrypt_password_service(
    id: i64,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<String, String> {
    let _lifecycle = crate::vault::access(state, &context).await?;
    let user = crate::validate_session(state).await?;
    if id < 1 {
        return Err("Identifiant introuvable".into());
    }
    let key = crate::get_or_fetch_vault_key(state, user).await?;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    let root = crate::password_store::migrate(db, &key, user).await?;
    let row = db
        .get_password(id, user)
        .await
        .map_err(|_| crate::password_store::invalid())?
        .ok_or("Identifiant introuvable")?;
    crate::password_store::decrypt(&row, &root, "password", &row.password, &key)
}

#[tauri::command]
pub async fn update_password(
    request: UpdatePasswordRequest,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    update_password_service(request, state.inner(), context).await
}

pub(crate) async fn update_password_service(
    request: UpdatePasswordRequest,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    let _lifecycle = crate::vault::access(state, &context).await?;
    if get_security_monitor().is_readonly().await {
        return Err("Coffre en lecture seule".into());
    }
    let user = crate::validate_session(state).await?;
    let key = crate::get_or_fetch_vault_key(state, user).await?;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    let updated = crate::password_store::update(db, &key, user, &request).await?;
    let _ = db
        .log_action(user, "UPDATE", "password", Some(request.id))
        .await;
    Ok(updated)
}

/// Génère un code TOTP à 6–8 chiffres (RFC 6238) côté Rust à partir de la graine chiffrée
/// associée à une entrée du coffre, sans jamais exposer la graine Base32 au frontend.
#[derive(Debug, serde::Serialize)]
pub struct PasswordTotpOutput {
    #[serde(flatten)]
    pub output: secure_vault_crypto::TotpOutput,
    pub valid_until_unix: u64,
}

#[tauri::command]
pub async fn generate_password_totp(
    id: i64,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<PasswordTotpOutput, String> {
    generate_password_totp_service(id, state.inner(), context).await
}

pub(crate) async fn generate_password_totp_service(
    id: i64,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<PasswordTotpOutput, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    let user_id = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;

    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;

    let encryption_key = crate::get_or_fetch_vault_key(state, user_id).await?;
    let root = crate::password_store::migrate(db, &encryption_key, user_id).await?;
    let pw = db
        .get_password(id, user_id)
        .await
        .map_err(|e| format!("Erreur récupération entrée: {}", e))?
        .ok_or("Entrée introuvable")?;

    let encrypted_totp = pw
        .totp_secret
        .as_ref()
        .filter(|s| !s.trim().is_empty())
        .ok_or("Aucun secret TOTP configuré pour cet identifiant")?;

    let decrypted_secret = Zeroizing::new(
        crate::password_store::decrypt(&pw, &root, "totp_secret", encrypted_totp, &encryption_key)
            .map_err(|e| format!("Erreur déchiffrement TOTP: {}", e))?,
    );

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("Horloge système invalide: {}", e))?
        .as_secs();

    let output = secure_vault_crypto::generate_totp(&decrypted_secret, now_unix)
        .map_err(|e| format!("Erreur génération TOTP RFC 6238: {}", e))?;
    let valid_until_unix = now_unix
        .checked_add(output.remaining_seconds)
        .ok_or("Fenêtre TOTP hors limites")?;
    Ok(PasswordTotpOutput {
        output,
        valid_until_unix,
    })
}

#[tauri::command]
pub async fn delete_password(
    id: i64,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    delete_password_service(id, state.inner(), context).await
}

pub(crate) async fn delete_password_service(
    id: i64,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    // Protection ransomware
    let monitor = get_security_monitor();
    if monitor.is_readonly().await {
        return Err("🚨 Système en mode lecture seule (protection ransomware)".to_string());
    }

    let user_id = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;

    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;

    let deleted = db
        .delete_password(id, user_id)
        .await
        .map_err(|e| format!("Erreur suppression mot de passe: {}", e))?;

    // Log l'action
    let _ = db.log_action(user_id, "DELETE", "password", Some(id)).await;

    Ok(deleted)
}
