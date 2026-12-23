use super::*;
use tauri::{State, WebviewWindow};

#[derive(Serialize)]
pub struct BridgeStatus {
    pub enabled: bool,
    pub listening: bool,
    pub native_host_installed: bool,
    pub extension_id: String,
    pub profiles: Vec<identity::Profile>,
}
#[tauri::command]
pub async fn autofill_settings(
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<BridgeStatus, String> {
    let _life = crate::vault::access(&state, &context).await?;
    let identity = state.autofill.identity.lock().await;
    let enabled = identity.is_some();
    let mut host_status = super::host_relay::current_status();
    if enabled && !host_status.installed {
        if let Ok(installed) = super::host_relay::ensure_installed(None) {
            host_status = installed;
        }
    }
    Ok(BridgeStatus {
        enabled,
        listening: state.autofill.listening.load(Ordering::SeqCst),
        native_host_installed: host_status.installed,
        extension_id: host_status.extension_id,
        profiles: identity.as_ref().map_or_else(Vec::new, |i| {
            i.profiles
                .iter()
                .filter(|p| p.vault_id == context.vault_id)
                .cloned()
                .collect()
        }),
    })
}
#[tauri::command]
pub async fn autofill_enable(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
    extension_id: Option<String>,
) -> Result<(), String> {
    let _life = crate::vault::access(&state, &context).await?;
    let mut guard = state.autofill.identity.lock().await;
    if guard.is_none() {
        *guard = identity::load(true).await?;
    }
    drop(guard);
    let _ = super::host_relay::ensure_installed(extension_id.as_deref())?;
    ipc::start_listener(app).await
}
#[tauri::command]
pub async fn autofill_start_pairing(
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<(), String> {
    let _life = crate::vault::access(&state, &context).await?;
    if state.autofill.identity.lock().await.is_none() {
        return Err("Activez la passerelle navigateur".into());
    }
    *state.autofill.pairing.lock().await =
        Some((context.vault_id, Instant::now() + Duration::from_secs(60)));
    Ok(())
}
#[tauri::command]
pub async fn autofill_revoke(
    public: String,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<(), String> {
    let _life = state.auth_lifecycle.write().await;
    crate::vault::check_context(&state, &context, true).await?;
    crate::validate_session(&state).await?;
    let mut guard = state.autofill.identity.lock().await;
    let mut next = guard.as_ref().ok_or("Passerelle inactive")?.clone();
    next.profiles
        .retain(|p| !(p.public == public && p.vault_id == context.vault_id));
    identity::save(next.clone()).await?;
    *guard = Some(next);
    drop(guard);
    state.autofill.cancel().await;
    Ok(())
}
fn check_window(p: &Pending, id: &str, window: &WebviewWindow) -> Result<(), String> {
    check_label(p, id, window.label())
}
fn check_label(p: &Pending, id: &str, label: &str) -> Result<(), String> {
    if p.id != id || p.window != label || Instant::now() >= p.expires {
        return Err("Fenêtre ou demande expirée".into());
    }
    Ok(())
}
#[tauri::command]
pub async fn autofill_prompt(
    request_id: String,
    window: WebviewWindow,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let _life = state.auth_lifecycle.read().await;
    let vault_name = state
        .selected_vault
        .lock()
        .await
        .as_ref()
        .map(|v| v.descriptor.name.clone());
    let guard = state.autofill.pending.lock().await;
    let p = guard.as_ref().ok_or("Demande expirée")?;
    check_window(p, &request_id, &window)?;
    let kind = if p.target.is_none() {
        "pair"
    } else if p.history_mode {
        "history"
    } else if p.save_payload.is_some() {
        "save"
    } else if p.passkey_request.is_some() {
        "passkey"
    } else if p.card_mode {
        "fill_card"
    } else if p.totp_mode {
        "fill_totp"
    } else if p.profile_mode {
        "fill_profile"
    } else {
        "fill"
    };
    let save_username = p
        .save_payload
        .as_ref()
        .map(|(u, _)| u.as_str())
        .or_else(|| p.passkey_request.as_ref().map(|r| r.user_name.as_str()))
        .or_else(|| p.preselected_login.as_ref().map(|(_, label)| label.as_str()));
    Ok(
        serde_json::json!({"kind":kind,"vault_name":vault_name,"origin":p.target.as_ref().map(|t|&t.origin),"username":save_username,"fingerprint":p.fingerprint,"browser_confirmed":p.browser_confirmed,"passkey_mode":p.passkey_request.as_ref().map(|r|r.mode.as_str()),"rp_id":p.passkey_request.as_ref().map(|r|r.rp_id.as_str()),"save_review":p.authenticated && p.save_payload.is_some(),"save_candidates":if p.authenticated {p.save_candidates.iter().map(|c|serde_json::json!({"handle":c.handle,"title":c.title,"hint":c.hint})).collect::<Vec<_>>()}else{Vec::new()}}),
    )
}
#[tauri::command]
pub async fn autofill_confirm_pair(
    request_id: String,
    window: WebviewWindow,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let _life = state.auth_lifecycle.write().await;
    let vault = selected(&state).await?;
    crate::validate_session(&state).await?;
    let mut guard = state.autofill.pending.lock().await;
    let p = guard.as_mut().ok_or("Demande absente")?;
    check_window(p, &request_id, &window)?;
    if p.target.is_some() || p.vault_id != vault {
        return Err("Appairage refusé".into());
    }
    p.native_confirmed = true;
    drop(guard);
    state.autofill.finish_pair().await?;
    let _ = window.close();
    Ok(())
}
#[tauri::command]
pub async fn autofill_cancel_native(
    request_id: String,
    window: WebviewWindow,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let _life = state.auth_lifecycle.write().await;
    let mut guard = state.autofill.pending.lock().await;
    let p = guard.as_ref().ok_or("Demande absente")?;
    check_window(p, &request_id, &window)?;
    guard.take();
    state.autofill.busy.store(false, Ordering::SeqCst);
    let _ = window.close();
    Ok(())
}
#[tauri::command]
pub async fn autofill_authenticate(
    request_id: String,
    password: Option<String>,
    save_username: Option<String>,
    window: WebviewWindow,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    authenticate_inner(request_id, password, save_username, window.label().to_owned(), app, &state).await
}

// Shared verifier for the dedicated native window and authenticated browser
// channel. Neither path creates a general application session.
pub(super) async fn authenticate_inner<R: tauri::Runtime>(
    request_id: String,
    password: Option<String>,
    save_username: Option<String>,
    label: String,
    app: tauri::AppHandle<R>,
    state: &AppState,
) -> Result<(), String> {
    let password = password.map(Zeroizing::new);
    let (user, dir, expected_vault, reason) = {
        let _life = state.auth_lifecycle.write().await;
        let vault = selected(&state).await?;
        let mut guard = state.autofill.pending.lock().await;
        let p = guard.as_mut().ok_or("Demande absente")?;
        check_label(p, &request_id, &label)?;
        if p.target.is_none() || p.vault_id != vault || p.authenticated || p.verifying {
            return Err("Authentification refusée".into());
        }
        if let Some(username) = save_username {
            if username.len() > 1024 || username.chars().any(char::is_control) {
                return Err("Identifiant incompatible".into());
            }
            p.save_payload
                .as_mut()
                .ok_or("Cette demande n’est pas un enregistrement")?
                .0 = username.trim().to_owned();
        }
        let action = if p.history_mode { "Autoriser la consultation de l’historique local" } else if p.save_payload.is_some() { "Autoriser l'enregistrement d'un identifiant" }
            else if let Some(request) = &p.passkey_request {
                if request.mode == "create" { "Autoriser la création d'une passkey" } else { "Autoriser une connexion par passkey" }
            } else if p.card_mode { "Autoriser l'accès à une carte" }
            else if p.totp_mode { "Autoriser un code 2FA" }
            else if p.profile_mode { "Autoriser le remplissage d'une adresse" }
            else { "Autoriser le remplissage d'un identifiant" };
        let vault_name = state.selected_vault.lock().await.as_ref()
            .map(|v| v.descriptor.name.chars().filter(|c| !c.is_control()).take(64).collect::<String>())
            .unwrap_or_default();
        let origin = &p.target.as_ref().ok_or("Destination absente")?.origin;
        let account = p.preselected_login.as_ref().map(|(_, label)| format!(" · {label}")).unwrap_or_default();
        let reason = format!("FluXlock · {action} pour {origin}{account} (coffre {vault_name})");
        p.accepted = true;
        p.verifying = true;
        state.autofill.busy.store(true, Ordering::SeqCst);
        crate::commands::session::lock_vault_data(&state).await;
        let db_guard = state.db.lock().await;
        let db = db_guard.as_ref().ok_or("Base indisponible")?;
        let user = db
            .get_vault_owner()
            .await
            .map_err(|e| e.to_string())?
            .ok_or("Compte absent")?;
        let dir = state.data_dir.lock().await.clone().ok_or("Coffre absent")?;
        (user, dir, vault, reason)
    };
    let _ = app.emit("autofill-vault-locked", ());
    // No lifecycle or coordinator mutex is held while the OS waits for the user.
    let verification = async {
        if let Some(password) = password.as_ref() {
            // Bind the verifier's DB reads/writes to the original vault too,
            // not only the eventual key admission after verification.
            let _life = state.auth_lifecycle.read().await;
            if selected(&state).await? != expected_vault {
                return Err("Le coffre a changé".into());
            }
            {
                let pending = state.autofill.pending.lock().await;
                let p = pending.as_ref().ok_or("Demande annulée")?;
                check_label(p, &request_id, &label)?;
                if !p.verifying || p.vault_id != expected_vault {
                    return Err("Demande annulée".into());
                }
            }
            let guard = state.db.lock().await;
            let db = guard.as_ref().ok_or("Base indisponible")?;
            crate::commands::auth::verify_vault_password(db, &user, password).await
        } else {
            {
                let _life = state.auth_lifecycle.read().await;
                if selected(&state).await? != expected_vault {
                    return Err("Le coffre a changé".into());
                }
                {
                    let pending = state.autofill.pending.lock().await;
                    let p = pending.as_ref().ok_or("Demande annulée")?;
                    check_label(p, &request_id, &label)?;
                    if !p.verifying || p.vault_id != expected_vault {
                        return Err("Demande annulée".into());
                    }
                }
                let guard = state.db.lock().await;
                let db = guard.as_ref().ok_or("Base indisponible")?;
                if db
                    .check_account_locked(user.id)
                    .await
                    .map_err(|e| e.to_string())?
                    || crate::commands::auth::login_delay(db, &user).await? > 0
                {
                    return Err("Compte temporairement bloqué".into());
                }
            }
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            {
                let account = user.clone();
                tokio::time::timeout(
                    Duration::from_secs(30),
                    tokio::task::spawn_blocking(move || {
                        let (id, _, bytes) =
                            crate::biometric::biometric_login_with_reason(&dir, &account.username, account.id, &reason)?;
                        let key = SecureKey::new(bytes);
                        crate::commands::biometric_cmds::validate_enrolled_key(&account, id, &key)?;
                        Ok::<_, String>(key)
                    }),
                )
                .await
                .map_err(|_| "Dialogue biométrique expiré")?
                .map_err(|_| "Dialogue biométrique interrompu")?
            }
            #[cfg(any(target_os = "android", target_os = "ios"))]
            {
                let _ = dir;
                Err("L’extension nécessite une authentification de bureau".into())
            }
        }
    }
    .await;
    let _life = state.auth_lifecycle.write().await;
    let vault = selected(&state).await?;
    let mut guard = state.autofill.pending.lock().await;
    let p = guard.as_mut().ok_or("Demande annulée")?;
    check_label(p, &request_id, &label)?;
    if p.vault_id != vault || !p.verifying {
        return Err("Demande annulée".into());
    }
    p.verifying = false;
    let key = verification?;
    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base indisponible")?;
    if p.history_mode {
        p.user = user.id;
        p.authenticated = true;
        p.expires = Instant::now() + Duration::from_secs(30);
        drop(key);
        drop(db_guard);
        drop(guard);
        if let Some(window) = app.get_webview_window(&label) { let _ = window.close(); }
        return Ok(());
    }
    let target_origin = p.target.as_ref().ok_or("Site absent")?.origin.clone();

    if let Some((save_username, _)) = p.save_payload.as_ref() {
        p.save_candidates = save::prepare(db, &key, user.id, &target_origin, save_username).await?;
        check_label(p, &request_id, &label)?;
        let close_window = p.extension_save_review;
        p.user = user.id;
        p.key = Some(key);
        p.authenticated = true;
        p.expires = Instant::now() + Duration::from_secs(30);
        // Captured password is not written yet; legacy migration may have run.
        // When extension_save_review is enabled, close any master-password fallback window
        // immediately so review happens inside the extension without re-opening FluXlock.
        if close_window {
            drop(db_guard);
            drop(guard);
            if let Some(window) = app.get_webview_window(&label) {
                let _ = window.close();
            }
        }
        return Ok(());
    }

    if let Some(request) = p.passkey_request.clone() {
        if request.mode == "create" {
            let prepared =
                crate::passkey_service::prepare_registration(db, &key, user.id, &request).await?;
            check_label(p, &request_id, &label)?;
            p.passkey_result = Some(prepared.credential.clone());
            p.passkey_registration = Some(prepared);
            p.key = None;
        } else {
            let found = crate::passkey_service::candidates(db, &key, user.id, &request).await?;
            check_label(p, &request_id, &label)?;
            p.candidates = found
                .into_iter()
                .map(|candidate| Candidate {
                    handle: token(),
                    id: candidate.id,
                    stamp: candidate.stamp,
                    username: candidate.username,
                    has_totp: false,
                    related_origin: None,
                    updated_at: String::new(),
                })
                .collect();
            p.key = Some(key);
        }
        p.user = user.id;
        p.authenticated = true;
        p.expires = Instant::now() + Duration::from_secs(30);
        drop(db_guard);
        drop(guard);
        if let Some(window) = app.get_webview_window(&label) { let _ = window.close(); }
        return Ok(());
    }

    if p.card_mode {
        let found_cards = super::card_candidates(db, &key, user.id).await?;
        check_label(p, &request_id, &label)?;
        p.card_candidates = found_cards;
    } else if p.profile_mode {
        let found_profiles = super::profile_candidates(db, &key, user.id).await?;
        check_label(p, &request_id, &label)?;
        p.profile_candidates = found_profiles;
    } else if p.totp_mode {
        let found_totp = super::totp_candidates(db, &key, user.id, &target_origin).await?;
        check_label(p, &request_id, &label)?;
        p.candidates = found_totp;
    } else {
        let mut found = candidates(db, &key, user.id, &target_origin).await?;
        if let Some((expected, label)) = p.preselected_login.as_ref() {
            found.retain(|candidate| super::login_hint(&p.vault_id, &p.peer, candidate.id, &candidate.stamp) == *expected
                && super::mask_login(&candidate.username) == *label);
        } else if found.is_empty() {
            found = super::related_candidates(db, &key, user.id, &target_origin).await?;
        }
        check_label(p, &request_id, &label)?;
        p.candidates = found;
    }
    p.user = user.id;
    p.key = Some(key);
    p.authenticated = true;
    p.expires = Instant::now() + Duration::from_secs(30);
    drop(db_guard);
    drop(guard);
    if let Some(window) = app.get_webview_window(&label) { let _ = window.close(); }
    Ok(())
}

// The label is supplied only by the WebviewWindow command boundary. Keeping the
// state transition separate lets tests exercise real SQLite/key lifetime paths.
pub(super) async fn commit_save_inner(
    state: &AppState,
    request_id: &str,
    label: &str,
    selection: &str,
) -> Result<(), String> {
    let _life = state.auth_lifecycle.write().await;
    let vault = selected(state).await?;
    let mut guard = state.autofill.pending.lock().await;
    let current = guard.as_ref().ok_or("Demande expirée")?;
    if current.id == request_id
        && current.window == label
        && (Instant::now() >= current.expires || current.vault_id != vault)
    {
        guard.take();
        state.autofill.busy.store(false, Ordering::SeqCst);
        return Err("Autorisation expirée ou coffre différent".into());
    }
    check_label(current, request_id, label)?;
    if current.vault_id != vault
        || !current.authenticated
        || current.key.is_none()
        || current.save_payload.is_none()
        || current.saved_done
    {
        return Err("Revue native authentifiée requise".into());
    }
    let mut pending = guard.take().ok_or("Demande expirée")?;
    let result = async {
        let db = state.db.lock().await;
        let db = db.as_ref().ok_or("Base indisponible")?;
        let (username, password) = pending.save_payload.as_ref().ok_or("Saisie absente")?;
        save::commit(
            db,
            pending.key.as_ref().ok_or("Clé expirée")?,
            pending.user,
            &pending.target.as_ref().ok_or("Site absent")?.origin,
            username,
            password,
            &pending.save_candidates,
            selection,
            pending.expires,
        )
        .await
    }
    .await;
    pending.key.take();
    pending.save_payload.take();
    pending.save_candidates.clear();
    if result.is_ok() {
        pending.saved_done = true;
        pending.expires = Instant::now() + Duration::from_secs(30);
        *guard = Some(pending);
    } else {
        state.autofill.busy.store(false, Ordering::SeqCst);
    }
    drop(guard);
    crate::commands::session::lock_vault_data(state).await;
    result
}
#[tauri::command]
pub async fn autofill_commit_save(
    request_id: String,
    selection: String,
    window: WebviewWindow,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let result = commit_save_inner(&state, &request_id, window.label(), &selection).await;
    let _ = app.emit("autofill-vault-locked", ());
    if result.is_ok() {
        let _ = window.close();
    }
    result
}
