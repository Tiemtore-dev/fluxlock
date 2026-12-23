//! Explicit content consent, real status and recoverable concurrent versions.
use crate::{secure_key::SecureKey, sync_journal as journal, vault::VaultContext, AppState};
use serde::Serialize;
use tauri::State;
#[derive(Serialize)]
pub struct Peer {
    key: String,
    last_success: Option<String>,
    last_error: Option<String>,
    remote_pending: i64,
    remote_conflicts: i64,
}
#[derive(Serialize)]
pub struct Status {
    space: String,
    can_join_group: bool,
    peers: Vec<Peer>,
    versions: i64,
    unprepared: i64,
    pending: i64,
    conflicts: i64,
    receiving: i64,
}
#[tauri::command]
pub async fn content_sync_status(
    state: State<'_, AppState>,
    context: VaultContext,
) -> Result<Status, String> {
    content_sync_status_service(state.inner(), context).await
}

pub(crate) async fn content_sync_status_service(
    state: &crate::AppState,
    context: VaultContext,
) -> Result<Status, String> {
    let _guard = crate::vault::access(&state, &context).await?;
    let session = state.vault_session.lock().await;
    let user = session.as_ref().ok_or("Coffre verrouillé")?.user_id;
    drop(session);
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    let rows:Vec<(String,Option<String>,Option<String>,i64,i64)>=sqlx::query_as("SELECT p.verifying_key,r.last_success,r.last_error,coalesce(r.remote_pending,0),coalesce(r.remote_conflicts,0) FROM sync_content_peers p LEFT JOIN sync_runtime r ON r.peer=p.verifying_key WHERE p.enabled=1 ORDER BY p.verifying_key").fetch_all(&db.pool).await.map_err(journal::sql)?;
    let (versions,unprepared,pending):(i64,i64,i64)=sqlx::query_as("SELECT count(*),coalesce(sum(wire_version=1),0),coalesce(sum(processed=0),0) FROM sync_oplog WHERE user_id=? AND wire_version>0").bind(user).fetch_one(&db.pool).await.map_err(journal::sql)?;
    let conflicts = sqlx::query_scalar(
        "SELECT count(*) FROM sync_entities WHERE user_id=? AND conflict_reason IS NOT NULL",
    )
    .bind(user)
    .fetch_one(&db.pool)
    .await
    .map_err(journal::sql)?;
    let receiving = sqlx::query_scalar("SELECT count(*) FROM sync_incoming")
        .fetch_one(&db.pool)
        .await
        .map_err(journal::sql)?;
    Ok(Status {
        space: journal::space(db).await?,
        can_join_group: !sqlx::query_scalar::<_, bool>(journal::SPACE_STARTED_QUERY)
            .fetch_one(&db.pool)
            .await
            .map_err(journal::sql)?,
        peers: rows
            .into_iter()
            .map(
                |(key, last_success, last_error, remote_pending, remote_conflicts)| Peer {
                    key,
                    last_success,
                    last_error,
                    remote_pending,
                    remote_conflicts,
                },
            )
            .collect(),
        versions,
        unprepared,
        pending,
        conflicts,
        receiving,
    })
}

#[tauri::command]
pub async fn content_sync_activity(
    state: State<'_, AppState>, context: VaultContext,
) -> Result<crate::sync_activity::Snapshot, String> {
    content_sync_activity_service(state.inner(), context).await
}

pub(crate) async fn content_sync_activity_service(
    state: &AppState, context: VaultContext,
) -> Result<crate::sync_activity::Snapshot, String> {
    let _guard = crate::vault::access(&state, &context).await?;
    Ok(state.sync_activity.snapshot())
}
#[tauri::command]
pub async fn configure_content_peer(
    peer: String,
    enabled: bool,
    group: Option<String>,
    state: State<'_, AppState>,
    context: VaultContext,
) -> Result<(), String> {
    configure_content_peer_service(peer, enabled, group, state.inner(), context).await
}

pub(crate) async fn configure_content_peer_service(
    peer: String,
    enabled: bool,
    group: Option<String>,
    state: &crate::AppState,
    context: VaultContext,
) -> Result<(), String> {
    let _guard = crate::vault::access(&state, &context).await?;
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Coffre en lecture seule".into());
    }
    if enabled && *state.isolation_mode.lock().await {
        return Err("Mode isolation activé".into());
    }
    let group = group.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if !enabled && group.is_some() {
        return Err("Désactiver un appareil ne permet pas de rejoindre un groupe".into());
    }
    let db = {
        let database = state.db.lock().await;
        crate::database::Database { pool: database.as_ref().ok_or("Coffre indisponible")?.pool.clone() }
    };
    let manager = state.transfer_manager.lock().await;
    let tm = manager.as_ref().ok_or("Transferts indisponibles")?;
    {
        let store = tm.trust_store.lock().await;
        if !store.is_unlocked()
            || !store
                .list_sync_devices()
                .iter()
                .any(|d| d.verifying_key == peer)
        {
            return Err("Appareil non appairé".into());
        }
        if enabled { crate::sync_group::authorize(&db, &store, &peer).await?; }
    }
    {
        let mut tx = db.pool.begin().await.map_err(journal::sql)?;
        if let Some(group) = group {
            if !journal::valid_id(group) {
                return Err("Identifiant de groupe invalide".into());
            }
            let current: String = sqlx::query_scalar("SELECT space_id FROM sync_schema WHERE id=1")
                .fetch_one(&mut *tx).await.map_err(journal::sql)?;
            if current != group {
                // The public locator is not evidence of a group administrator's approval.
                // Keep existing groups/consents intact until an authenticated
                // administrator decision can be checked by the admission flow.
                return Err("L’adhésion nécessite une approbation vérifiée d’un administrateur du groupe. L’identifiant public seul ne suffit pas.".into());
            }
            journal::join_space_in_transaction(&mut tx, group).await?;
        }
        sqlx::query("INSERT INTO sync_content_peers VALUES(?,?) ON CONFLICT(verifying_key) DO UPDATE SET enabled=excluded.enabled").bind(&peer).bind(enabled).execute(&mut *tx).await.map_err(journal::sql)?;
        tx.commit().await.map_err(journal::sql)?;
    }
    if enabled {
        tm.trust_store.lock().await.set_sync_enabled(true)?;
        tm.discovery.start_mdns_discovery().await?;
        tm.start_registry_sync(&state).await?;
        *tm.visible.lock().await = true;
        tm.discovery.notify_sync();
    }
    Ok(())
}

/// Automatically resumes local mDNS/LAN discovery and registry/content sync after an
/// interactive vault unlock when at least one paired content peer is explicitly enabled
/// and network isolation mode is off.
pub(crate) async fn resume_sync_after_unlock(state: &crate::AppState) {
    let _life = state.auth_lifecycle.read().await;
    if crate::validate_session(state).await.is_err() {
        return;
    }
    if *state.isolation_mode.lock().await {
        return;
    }
    let has_enabled_peer = {
        let database = state.db.lock().await;
        let Some(db) = database.as_ref() else {
            return;
        };
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM sync_content_peers WHERE enabled=1)",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap_or(false)
    };
    if !has_enabled_peer {
        return;
    }
    let manager = state.transfer_manager.lock().await;
    let Some(tm) = manager.as_ref() else {
        return;
    };
    let should_resume = {
        let store = tm.trust_store.lock().await;
        store.is_unlocked() && store.is_sync_enabled() && !store.list_sync_devices().is_empty()
    };
    if !should_resume {
        return;
    }
    if let Err(error) = tm.discovery.start_mdns_discovery().await {
        debug_log!("Découverte mDNS non démarrée au déverrouillage : {error}");
        return;
    }
    if let Err(error) = tm.start_registry_sync(state).await {
        debug_log!("Synchronisation P2P non démarrée au déverrouillage : {error}");
        return;
    }
    *tm.visible.lock().await = true;
    tm.discovery.notify_sync();
}

#[tauri::command]
pub async fn trigger_content_sync(
    state: State<'_, AppState>,
    context: VaultContext,
) -> Result<(), String> {
    trigger_content_sync_service(state.inner(), context).await
}

pub(crate) async fn trigger_content_sync_service(
    state: &crate::AppState,
    context: VaultContext,
) -> Result<(), String> {
    let _guard = crate::vault::access(state, &context).await?;
    if *state.isolation_mode.lock().await {
        return Err("Mode isolation activé — synchronisation réseau désactivée".into());
    }
    crate::validate_session(state).await?;
    let has_enabled_peer: bool = {
        let database = state.db.lock().await;
        let db = database.as_ref().ok_or("Coffre indisponible")?;
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sync_content_peers WHERE enabled=1)")
            .fetch_one(&db.pool)
            .await
            .map_err(journal::sql)?
    };
    if !has_enabled_peer {
        return Err("Autorisez d’abord le contenu pour au moins un appareil appairé".into());
    }
    let manager = state.transfer_manager.lock().await;
    let tm = manager.as_ref().ok_or("Transferts indisponibles")?;
    {
        let mut store = tm.trust_store.lock().await;
        if !store.is_unlocked() || store.list_sync_devices().is_empty() {
            return Err("Aucun appareil appairé disponible".into());
        }
        if !store.is_sync_enabled() {
            store.set_sync_enabled(true)?;
        }
    }
    tm.discovery.start_mdns_discovery().await?;
    tm.start_registry_sync(state).await?;
    *tm.visible.lock().await = true;
    tm.sync_activity.request();
    tm.discovery.notify_sync();
    Ok(())
}
#[derive(Serialize, sqlx::FromRow)]
pub struct Version {
    id: String,
    deleted: bool,
    signer: String,
    created_at: String,
    current: bool,
}
#[derive(Serialize)]
pub struct Conflict {
    object: String,
    table: String,
    reason: String,
    versions: Vec<Version>,
}
#[tauri::command]
pub async fn get_sync_conflicts(
    after: Option<String>,
    state: State<'_, AppState>,
    context: VaultContext,
) -> Result<Vec<Conflict>, String> {
    get_sync_conflicts_service(after, state.inner(), context).await
}

pub(crate) async fn get_sync_conflicts_service(
    after: Option<String>,
    state: &crate::AppState,
    context: VaultContext,
) -> Result<Vec<Conflict>, String> {
    let _guard = crate::vault::access(&state, &context).await?;
    let user = state
        .vault_session
        .lock()
        .await
        .as_ref()
        .ok_or("Coffre verrouillé")?
        .user_id;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    let rows:Vec<(String,String,String)>=sqlx::query_as("SELECT entity_uuid,entity_type,conflict_reason FROM sync_entities WHERE user_id=? AND conflict_reason IS NOT NULL AND entity_uuid>? ORDER BY entity_uuid LIMIT 64").bind(user).bind(after.unwrap_or_default()).fetch_all(&db.pool).await.map_err(journal::sql)?;
    let mut results = Vec::new();
    for (object, table, reason) in rows {
        let versions=sqlx::query_as("SELECT o.op_id AS id,o.op_kind='TOMBSTONE' AS deleted,o.signer_verifying_key AS signer,o.created_at,e.applied_op=o.op_id AS current FROM sync_heads h JOIN sync_oplog o ON o.op_id=h.op_id JOIN sync_entities e ON e.entity_uuid=h.entity_uuid WHERE h.entity_uuid=? AND o.user_id=? ORDER BY o.id").bind(&object).bind(user).fetch_all(&db.pool).await.map_err(journal::sql)?;
        results.push(Conflict {
            object,
            table,
            reason,
            versions,
        });
    }
    Ok(results)
}
#[tauri::command]
pub async fn get_sync_version(
    id: String,
    reveal: bool,
    state: State<'_, AppState>,
    context: VaultContext,
) -> Result<serde_json::Value, String> {
    get_sync_version_service(id, reveal, state.inner(), context).await
}

pub(crate) async fn get_sync_version_service(
    id: String,
    reveal: bool,
    state: &crate::AppState,
    context: VaultContext,
) -> Result<serde_json::Value, String> {
    let _guard = crate::vault::access(&state, &context).await?;
    let (key, user) = {
        let session = state.vault_session.lock().await;
        let session = session.as_ref().ok_or("Coffre verrouillé")?;
        (
            session
                .key
                .use_key(|k| Ok::<_, String>(SecureKey::from_slice(k)))?,
            session.user_id,
        )
    };
    let trust = {
        let manager = state.transfer_manager.lock().await;
        manager
            .as_ref()
            .ok_or("Transferts indisponibles")?
            .trust_store
            .clone()
    };
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sync_oplog WHERE op_id=? AND user_id=?)")
            .bind(&id)
            .bind(user)
            .fetch_one(&db.pool)
            .await
            .map_err(journal::sql)?;
    if !exists {
        return Err(journal::err());
    }
    journal::prepare(
        db,
        &key,
        &*trust.lock().await,
        user,
        &crate::commands::files::files_dir(&state).await?,
    )
    .await?;
    let mut op = journal::read_op(db, &key, &id).await?;
    if !reveal {
        for field in [
            "password",
            "totp_secret",
            "secret_uri",
            "card_number",
            "cvv",
            "document_number",
            "key_data",
            "private_key",
            "body",
            "notes",
            "user_handle",
            "sd_jwt_credential",
        ] {
            if op.payload.get(field).is_some() {
                journal::wipe_json(&mut op.payload[field]);
                op.payload[field] = serde_json::json!("[masqué]");
            }
        }
    }
    Ok(std::mem::take(&mut op.payload))
}
#[tauri::command]
pub async fn resolve_sync_conflict(
    object: String,
    chosen: String,
    state: State<'_, AppState>,
    context: VaultContext,
) -> Result<(), String> {
    resolve_sync_conflict_service(object, chosen, state.inner(), context).await
}

pub(crate) async fn resolve_sync_conflict_service(
    object: String,
    chosen: String,
    state: &crate::AppState,
    context: VaultContext,
) -> Result<(), String> {
    let _guard = crate::vault::access(&state, &context).await?;
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Coffre en lecture seule".into());
    }
    let (key, user) = {
        let session = state.vault_session.lock().await;
        let session = session.as_ref().ok_or("Coffre verrouillé")?;
        (
            session
                .key
                .use_key(|k| Ok::<_, String>(SecureKey::from_slice(k)))?,
            session.user_id,
        )
    };
    let manager = state.transfer_manager.lock().await;
    let tm = manager.as_ref().ok_or("Transferts indisponibles")?;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    let result = journal::resolve(
        db,
        &key,
        &*tm.trust_store.lock().await,
        user,
        &object,
        &chosen,
        &crate::commands::files::files_dir(&state).await?,
    )
    .await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn group_fixture() -> (tempfile::TempDir, crate::AppState, VaultContext, String) {
        let dir = tempfile::tempdir().unwrap();
        let state = crate::vault::tests::state();
        crate::vault::initialize(&state, dir.path()).await.unwrap();
        let created = crate::vault::create(&state, crate::vault::CreateVaultRequest {
            name: "Group boundary fixture".into(), username: "fixture".into(),
            email: "fixture@example.test".into(), password: "synthetic group boundary master".into(),
        }).await.unwrap();
        let context = VaultContext { vault_id: created.vault.id, token: created.auth.token };
        let remote_dir = tempfile::tempdir().unwrap();
        let mut remote = crate::transfer::trust_store::TrustStore::load(remote_dir.path()).unwrap();
        remote.unlock(&SecureKey::from_slice(&[94; 32])).unwrap();
        let peer = remote.device_verifying_key_b64().unwrap();
        state.transfer_manager.lock().await.as_ref().unwrap().trust_store.lock().await
            .pair_device("Synthetic peer", &peer).unwrap();
        *state.isolation_mode.lock().await = false;
        (dir, state, context, peer)
    }

    // Regression: a disable request must never adopt another public group.
    #[tokio::test]
    async fn governed_group_must_not_fall_back_to_pairing_when_authority_is_corrupt() {
        let (_dir, state, _context, peer) = group_fixture().await;
        let database = state.db.lock().await;
        let db = database.as_ref().unwrap();
        sqlx::query("CREATE TABLE IF NOT EXISTS sync_group_control(id INTEGER PRIMARY KEY CHECK(id=1),ciphertext TEXT)")
            .execute(&db.pool).await.unwrap();
        sqlx::query("INSERT OR REPLACE INTO sync_group_control VALUES(1,'synthetic-corrupt-authority')")
            .execute(&db.pool).await.unwrap();
        sqlx::query("UPDATE sync_schema SET version=2 WHERE id=1").execute(&db.pool).await.unwrap();
        sqlx::query("INSERT INTO sync_content_peers VALUES(?,1)").bind(&peer).execute(&db.pool).await.unwrap();
        let manager = state.transfer_manager.lock().await;
        let store = manager.as_ref().unwrap().trust_store.lock().await;
        assert!(journal::authorize_peer(db, &store, &peer).await.is_err(),
            "A paired peer cannot bypass missing or corrupt governed authority");
    }

    #[tokio::test]
    async fn disabling_content_cannot_adopt_another_group() {
        let (_dir, state, context, peer) = group_fixture().await;
        let original = content_sync_status_service(&state, context.clone()).await.unwrap().space;
        let other = "11111111-1111-4111-8111-111111111111".to_string();
        let result = configure_content_peer_service(peer.clone(), false, Some(other), &state, context.clone()).await;
        assert!(result.is_err(), "Disabling content must reject group adoption");
        assert_eq!(content_sync_status_service(&state, context.clone()).await.unwrap().space, original);
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sync_content_peers")
            .fetch_one(&state.db.lock().await.as_ref().unwrap().pool).await.unwrap();
        assert_eq!(count, 0);
        configure_content_peer_service(peer, false, None, &state, context).await.unwrap();
        crate::commands::session::lock_session(&state).await;
    }

    #[tokio::test]
    async fn public_group_id_is_not_an_admission_authorization() {
        let (_dir, state, context, peer) = group_fixture().await;
        let original = content_sync_status_service(&state, context.clone()).await.unwrap().space;
        let result = configure_content_peer_service(peer, true,
            Some("44444444-4444-4444-8444-444444444444".into()), &state, context.clone()).await;
        assert!(result.is_err(), "A public group ID cannot replace administrator approval");
        let current = content_sync_status_service(&state, context).await.unwrap();
        assert_eq!(current.space, original);
        assert!(current.peers.is_empty());
        crate::commands::session::lock_session(&state).await;
    }

    #[tokio::test]
    async fn group_adoption_rolls_back_with_failed_consent_write() {
        let (_dir, state, context, _peer) = group_fixture().await;
        let database = state.db.lock().await;
        let db = database.as_ref().unwrap();
        db.create_password(1, "synthetic ciphertext", None, "synthetic ciphertext", None, None, None).await.unwrap();
        let before: (String, String) = sqlx::query_as("SELECT space_id,instance_id FROM sync_schema")
            .fetch_one(&db.pool).await.unwrap();
        sqlx::query("CREATE TRIGGER synthetic_consent_failure BEFORE INSERT ON sync_content_peers BEGIN SELECT RAISE(ABORT,'synthetic write failure');END")
            .execute(&db.pool).await.unwrap();
        {
            let mut tx = db.pool.begin().await.unwrap();
            journal::join_space_in_transaction(&mut tx, "55555555-5555-4555-8555-555555555555").await.unwrap();
            assert!(sqlx::query("INSERT INTO sync_content_peers VALUES('synthetic peer',1)")
                .execute(&mut *tx).await.is_err());
            tx.rollback().await.unwrap();
        }
        let after: (String, String) = sqlx::query_as("SELECT space_id,instance_id FROM sync_schema")
            .fetch_one(&db.pool).await.unwrap();
        assert_eq!(before, after);
        let groups: Vec<String> = sqlx::query_scalar("SELECT DISTINCT space_id FROM sync_oplog")
            .fetch_all(&db.pool).await.unwrap();
        assert_eq!(groups, [before.0]);
        assert_eq!(db.get_passwords(1).await.unwrap().len(), 1);
        drop(database);
        assert!(content_sync_status_service(&state, context).await.unwrap().can_join_group);
        crate::commands::session::lock_session(&state).await;
    }

    // Consent writes fail without changing data or group configuration.
    #[tokio::test]
    async fn content_consent_is_atomic_and_rejects_unauthorized_changes() {
        let (_dir, state, context, peer) = group_fixture().await;
        let original = content_sync_status_service(&state, context.clone()).await.unwrap().space;
        let target = original.as_str();
        {
            let database = state.db.lock().await;
            let db = database.as_ref().unwrap();
            db.create_password(1, "synthetic ciphertext", None, "synthetic ciphertext", None, None, None).await.unwrap();
            sqlx::query("CREATE TRIGGER synthetic_consent_failure BEFORE INSERT ON sync_content_peers BEGIN SELECT RAISE(ABORT,'synthetic write failure');END")
                .execute(&db.pool).await.unwrap();
        }
        assert!(configure_content_peer_service(peer.clone(), true, Some(target.into()), &state, context.clone()).await.is_err());
        assert_eq!(content_sync_status_service(&state, context.clone()).await.unwrap().space, original);
        {
            let database = state.db.lock().await;
            let db = database.as_ref().unwrap();
            let groups: Vec<String> = sqlx::query_scalar("SELECT DISTINCT space_id FROM sync_oplog")
                .fetch_all(&db.pool).await.unwrap();
            assert_eq!(groups, [original.clone()]);
            assert_eq!(db.get_passwords(1).await.unwrap().len(), 1);
            sqlx::query("DROP TRIGGER synthetic_consent_failure").execute(&db.pool).await.unwrap();
        }
        // Invalid or unpaired input must not consume the initial group choice.
        assert!(configure_content_peer_service("unknown peer".into(), true, Some(target.into()), &state, context.clone()).await.is_err());
        assert!(configure_content_peer_service(peer.clone(), true, Some("bad".into()), &state, context.clone()).await.is_err());
        configure_content_peer_service(peer.clone(), true, Some(format!("  {target}  ")), &state, context.clone()).await.unwrap();
        assert_eq!(content_sync_status_service(&state, context.clone()).await.unwrap().space, target);
        // Repeated consent for the same group is idempotent; moving is forbidden.
        configure_content_peer_service(peer.clone(), true, Some(target.into()), &state, context.clone()).await.unwrap();
        assert!(configure_content_peer_service(peer.clone(), true, Some("33333333-3333-4333-8333-333333333333".into()), &state, context.clone()).await.is_err());
        configure_content_peer_service(peer, false, None, &state, context.clone()).await.unwrap();
        assert_eq!(content_sync_status_service(&state, context).await.unwrap().space, target);
        crate::commands::session::lock_session(&state).await;
    }

    #[tokio::test]
    async fn content_sync_resumes_after_unlock_only_with_consent_and_without_isolation() {
        let dir = tempfile::tempdir().unwrap();
        let state = crate::vault::tests::state();
        crate::vault::initialize(&state, dir.path()).await.unwrap();
        let created = crate::vault::create(&state, crate::vault::CreateVaultRequest {
            name: "Sync resume fixture".into(), username: "fixture".into(),
            email: "fixture@example.test".into(), password: "synthetic sync resume master".into(),
        }).await.unwrap();
        let context = VaultContext { vault_id: created.vault.id, token: created.auth.token };
        {
            let _database = state.db.lock().await;
            let _manager = state.transfer_manager.lock().await;
            // Progress must remain readable while work owns either mutex.
            let live = state.sync_activity.begin();
            let snapshot = tokio::time::timeout(std::time::Duration::from_secs(1), content_sync_activity_service(&state, context.clone())).await.unwrap().unwrap();
            assert!(snapshot.running);
            let wrong = VaultContext { vault_id: context.vault_id.clone(), token: Some("wrong token".into()) };
            assert!(content_sync_activity_service(&state, wrong).await.is_err());
            live.complete(&Ok(true));
        }
        *state.isolation_mode.lock().await = false;
        resume_sync_after_unlock(&state).await;
        assert!(!*state.transfer_manager.lock().await.as_ref().unwrap().visible.lock().await);
        assert!(trigger_content_sync_service(&state, context.clone()).await.is_err());
        let remote_dir = tempfile::tempdir().unwrap();
        let mut remote = crate::transfer::trust_store::TrustStore::load(remote_dir.path()).unwrap();
        remote.unlock(&SecureKey::from_slice(&[93; 32])).unwrap();
        let peer = remote.device_verifying_key_b64().unwrap();
        state.transfer_manager.lock().await.as_ref().unwrap().trust_store.lock().await
            .pair_device("Synthetic paired device", &peer).unwrap();
        configure_content_peer_service(peer.clone(), true, None, &state, context.clone()).await.unwrap();
        assert!(*state.transfer_manager.lock().await.as_ref().unwrap().visible.lock().await);
        crate::commands::session::lock_session(&state).await;
        let locked = VaultContext { vault_id: context.vault_id, token: None };
        {
            let _life = state.auth_lifecycle.write().await;
            let response = crate::commands::auth::unlock(&state, &locked,
                crate::LoginRequest { password: "synthetic sync resume master".into() }).await.unwrap();
            assert!(response.success);
        }
        *state.isolation_mode.lock().await = true;
        resume_sync_after_unlock(&state).await;
        assert!(!*state.transfer_manager.lock().await.as_ref().unwrap().visible.lock().await);
        *state.isolation_mode.lock().await = false;
        resume_sync_after_unlock(&state).await;
        assert!(*state.transfer_manager.lock().await.as_ref().unwrap().visible.lock().await);
        let active = VaultContext { vault_id: locked.vault_id, token: state.session_token.lock().await.clone() };
        trigger_content_sync_service(&state, active.clone()).await.unwrap();
        configure_content_peer_service(peer, false, None, &state, active).await.unwrap();
        crate::commands::session::lock_session(&state).await;
        resume_sync_after_unlock(&state).await;
        assert!(!*state.transfer_manager.lock().await.as_ref().unwrap().visible.lock().await);
    }
}
