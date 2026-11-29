//! WebAuthn commands share the browser service; no locally invented RP challenge.
use crate::{
    database::Database,
    passkey_service::{self, Ceremony},
    secure_key::SecureKey,
    AppState,
};
use serde::Deserialize;
use tauri::State;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePasskeyRequest {
    pub options_json: String,
    pub origin: String,
    pub password: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatePasskeyRequest {
    pub id: i64,
    pub options_json: String,
    pub origin: String,
    pub password: String,
}
async fn fresh_key(db: &Database, user: i64, password: &str) -> Result<SecureKey, String> {
    let owner = db
        .get_vault_owner()
        .await
        .map_err(|_| "Coffre illisible")?
        .ok_or("Compte absent")?;
    if owner.id != user {
        return Err("Compte différent".into());
    }
    crate::commands::auth::verify_vault_password(db, &owner, password).await
}
#[tauri::command]
pub async fn create_passkey_entry(
    request: CreatePasskeyRequest,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<serde_json::Value, String> {
    create_passkey_entry_service(request, state.inner(), context).await
}

pub(crate) async fn create_passkey_entry_service(
    request: CreatePasskeyRequest,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<serde_json::Value, String> {
    let _life = crate::vault::access(&state, &context).await?;
    let password = Zeroizing::new(request.password);
    let ceremony = Ceremony::parse("create", &request.options_json, &request.origin)?;
    let user = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;
    let guard = state.db.lock().await;
    let db = guard.as_ref().ok_or("Base indisponible")?;
    let key = fresh_key(db, user, &password).await?;
    let prepared = passkey_service::prepare_registration(db, &key, user, &ceremony).await?;
    passkey_service::commit_registration(db, user, prepared).await
}
#[tauri::command]
pub async fn get_passkeys_list(
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<Vec<serde_json::Value>, String> {
    get_passkeys_list_service(state.inner(), context).await
}

pub(crate) async fn get_passkeys_list_service(
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<Vec<serde_json::Value>, String> {
    let _life = crate::vault::access(&state, &context).await?;
    let user = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;
    let guard = state.db.lock().await;
    let db = guard.as_ref().ok_or("Base indisponible")?;
    let key = crate::get_or_fetch_vault_key(&state, user).await?;
    passkey_service::metadata(db, user, &key).await
}
#[tauri::command]
pub async fn authenticate_passkey_entry(
    request: AuthenticatePasskeyRequest,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<serde_json::Value, String> {
    authenticate_passkey_entry_service(request, state.inner(), context).await
}

pub(crate) async fn authenticate_passkey_entry_service(
    request: AuthenticatePasskeyRequest,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<serde_json::Value, String> {
    let _life = crate::vault::access(&state, &context).await?;
    let password = Zeroizing::new(request.password);
    let ceremony = Ceremony::parse("get", &request.options_json, &request.origin)?;
    let user = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;
    let guard = state.db.lock().await;
    let db = guard.as_ref().ok_or("Base indisponible")?;
    let key = fresh_key(db, user, &password).await?;
    passkey_service::authenticate(db, &key, user, &ceremony, request.id, None).await
}
#[tauri::command]
pub async fn delete_passkey_entry(
    id: i64,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    delete_passkey_entry_service(id, state.inner(), context).await
}

pub(crate) async fn delete_passkey_entry_service(
    id: i64,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    let _life = crate::vault::access(&state, &context).await?;
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Coffre en lecture seule".into());
    }
    let user = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;
    let guard = state.db.lock().await;
    let db = guard.as_ref().ok_or("Base indisponible")?;
    let deleted = db
        .delete_passkey(id, user)
        .await
        .map_err(|_| "Suppression Passkey impossible")?;
    if deleted {
        let _ = db.log_action(user, "DELETE", "passkey", Some(id)).await;
    }
    Ok(deleted)
}
