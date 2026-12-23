use crate::secure_cleanup_decrypted_files;
use crate::AppState;
use tauri::State;

pub(crate) async fn clear_session_key(state: &AppState, user_id: i64) {
    let _ = user_id;
    state.vault_key_cache.lock().await.invalidate();
    state.vault_session.lock().await.take();
}

/// Caller owns the lifecycle write lock: no operation can outlive this cleanup.
pub(crate) async fn lock_session(state: &AppState) {
    state.autofill.cancel().await;
    lock_vault_data(state).await;
}

/// Internal one-shot authentication must clear ordinary sessions without
/// cancelling its own pending native prompt. External locks use lock_session.
pub(crate) async fn lock_vault_data(state: &AppState) {
    #[cfg(desktop)]
    state.ssh_agent.clear().await;
    let id = state.current_user_id.lock().await.take();
    *state.session_token.lock().await = None;
    clear_session_key(state, id.unwrap_or_default()).await;
    secure_cleanup_decrypted_files(&state.decrypted_temp_files).await;
    clear_transfer_state(state).await;
    super::backup::clear_backup_imports(state).await;
}

pub(crate) async fn clear_transfer_state(state: &AppState) {
    state.sync_activity.reset();
    if let Some(manager) = state.transfer_manager.lock().await.as_ref() {
        *manager.visible.lock().await = false;
        manager.stop_offers().await;
        manager.stop_registry_sync().await;
        manager.discovery.stop().await;
        manager.trust_store.lock().await.lock();
        manager.active_transfers.lock().await.clear();
        manager.active_sessions.lock().await.clear();
        manager.pending_pairings.lock().await.clear();
        *manager.visual.lock().await = Default::default();
        manager.active_connections.lock().await.clear();
        manager.transfer_roles.lock().await.clear();
        manager.pending_items.lock().await.clear();
        manager.incoming_items.lock().await.clear();
    }
}

#[tauri::command]
pub async fn local_logout(
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<(), String> {
    let _lifecycle = state.auth_lifecycle.write().await;
    lock_context(&state, context).await
}

pub(crate) async fn lock_context(
    state: &AppState,
    context: crate::vault::VaultContext,
) -> Result<(), String> {
    let mut context = context;
    let authenticated = state.session_token.lock().await.is_some();
    if !authenticated {
        context.token = None;
    }
    crate::vault::check_context(&state, &context, authenticated).await?;
    lock_session(&state).await;
    Ok(())
}

/// Met à jour le timestamp d'activité (appelé par le frontend sur interaction utilisateur)
#[tauri::command]
pub async fn notify_activity(
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<(), String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    *state.last_activity.lock().await = std::time::Instant::now();
    Ok(())
}

/// Configure le délai d'auto-lock en minutes
#[tauri::command]
pub async fn set_auto_lock_timeout(
    minutes: u64,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<(), String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    crate::validate_session(&state).await?;
    if minutes > 60 {
        return Err("Le délai de verrouillage doit être compris entre 0 et 60 minutes".into());
    }
    *state.auto_lock_minutes.lock().await = minutes;
    debug_log!("⏰ Auto-lock configuré à {} minutes", minutes);
    Ok(())
}

/// Vérifie si l'inactivité a dépassé le seuil et verrouille automatiquement
/// Le frontend doit appeler cette commande périodiquement (toutes les 30s)
#[tauri::command]
pub async fn check_auto_lock(
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<serde_json::Value, String> {
    check_auto_lock_service(state.inner(), context).await
}

pub(crate) async fn check_auto_lock_service(
    state: &AppState,
    context: crate::vault::VaultContext,
) -> Result<serde_json::Value, String> {
    auto_lock_status(state, Some(&context)).await
}

/// Trusted native supervisor; the public command still validates its context.
pub(crate) async fn expire_inactive_session(state: &AppState) -> bool {
    auto_lock_status(state, None).await.is_ok_and(|status| {
        status["locked"] == true && status["reason"] == "inactivity"
    })
}

async fn auto_lock_status(
    state: &AppState,
    context: Option<&crate::vault::VaultContext>,
) -> Result<serde_json::Value, String> {
    // A routine status check is not a vault transition. Queuing a writer here
    // cancels in-flight sync/transfer readers through their lock watchdogs.
    let lifecycle = state.auth_lifecycle.read().await;
    let (status, expired) = auto_lock_probe(state, context).await?;
    if expired.is_none() { return Ok(status); }
    drop(lifecycle);

    // Only a real deadline requests exclusive access. A prior in-flight
    // activity update or a vault/session change can win the race: recheck.
    let _exclusive = state.auth_lifecycle.write().await;
    let (status, expired) = auto_lock_probe(state, context).await?;
    if let Some(user_id) = expired {
        lock_session(state).await;
        if let Some(db) = state.db.lock().await.as_ref() {
            let _ = db.log_action(user_id, "AUTO_LOCK", "session", None).await;
        }
    }
    Ok(status)
}

async fn auto_lock_probe(
    state: &AppState,
    context: Option<&crate::vault::VaultContext>,
) -> Result<(serde_json::Value, Option<i64>), String> {
    if let Some(context) = context {
        let authenticated = state.session_token.lock().await.is_some();
        crate::vault::check_context(state, context, authenticated).await?;
    }
    let user = state.current_user_id.lock().await;

    let Some(user_id) = *user else {
        return Ok((serde_json::json!({ "locked": true, "reason": "not_authenticated" }), None));
    };

    let last_activity = *state.last_activity.lock().await;
    let timeout_minutes = *state.auto_lock_minutes.lock().await;

    // 0 = désactivé
    if timeout_minutes == 0 {
        return Ok((serde_json::json!({ "locked": false, "reason": "disabled" }), None));
    }

    let elapsed = last_activity.elapsed();
    let timeout = std::time::Duration::from_secs(timeout_minutes.saturating_mul(60));

    if elapsed >= timeout {
        Ok((serde_json::json!({
            "locked": true,
            "reason": "inactivity",
            "elapsed_minutes": elapsed.as_secs() / 60
        }), Some(user_id)))
    } else {
        let remaining = timeout.saturating_sub(elapsed);
        Ok((serde_json::json!({
            "locked": false,
            "remaining_seconds": remaining.as_secs()
        }), None))
    }
}
