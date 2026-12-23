use super::*;
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};

pub(crate) fn state() -> AppState {
    let token = Arc::new(Mutex::new(None));
    AppState {
        sync_activity: Default::default(),
        autofill: Arc::new(crate::autofill::Service::default()),
        #[cfg(desktop)]
        ssh_agent: std::sync::Arc::new(crate::ssh_agent::Manager::default()),
        #[cfg(desktop)]
        cli_service: std::sync::Arc::new(crate::cli::service::Controller::default()),
        auth_lifecycle: Arc::new(RwLock::new(())),
        vault_catalog: Arc::new(Mutex::new(None)),
        selected_vault: Arc::new(Mutex::new(None)),
        vault_session: Arc::new(Mutex::new(None)),
        db: Arc::new(Mutex::new(None)),
        current_user_id: Arc::new(Mutex::new(None)),
        session_token: token.clone(),
        session: token,
        last_activity: Arc::new(Mutex::new(std::time::Instant::now())),
        auto_lock_minutes: Arc::new(Mutex::new(15)),
        threat_reactor: Arc::new(Mutex::new(Arc::new(crate::threat_reactor::ThreatReactor::new()))),
        transfer_manager: Arc::new(Mutex::new(None)),
        decrypted_temp_files: Arc::new(Mutex::new(Vec::new())),
        data_dir: Arc::new(Mutex::new(None)),
        signed_log_manager: Arc::new(Mutex::new(None)),
        logging_enabled: Arc::new(Mutex::new(false)),
        isolation_mode: Arc::new(Mutex::new(true)),
        vault_key_cache: Arc::new(Mutex::new(crate::vault_key_cache::VaultKeyCache::new())),
        cache_enabled: false,
    }
}

fn request(name: &str, password: &str) -> CreateVaultRequest {
    CreateVaultRequest {
        name: name.into(),
        username: "same-user".into(),
        email: "fixture@example.org".into(),
        password: password.into(),
    }
}
fn context(vault: &CreatedVault) -> VaultContext {
    VaultContext {
        vault_id: vault.vault.id.clone(),
        token: vault.auth.token.clone(),
    }
}
async fn lock(state: &AppState) {
    let _guard = state.auth_lifecycle.write().await;
    crate::commands::session::lock_session(state).await;
}
async fn add_password(state: &AppState, context: &VaultContext, title: &str) {
    let _guard = access(state, context).await.unwrap();
    let id = crate::validate_session(state).await.unwrap();
    let key = crate::get_or_fetch_vault_key(state, id).await.unwrap();
    let encrypted = crate::crypto::encrypt_data_secure("synthetic password", &key).unwrap();
    state
        .db
        .lock()
        .await
        .as_ref()
        .unwrap()
        .create_password(id, title, None, &encrypted, None, None, None)
        .await
        .unwrap();
}

#[test]
fn names_and_ids_are_validated_without_turning_names_into_paths() {
    assert_eq!(
        validated_name("  Personnel / 家族  ").unwrap(),
        "Personnel / 家族"
    );
    for name in ["", "   ", "Bad\nName", "A\u{202e}B", &"a".repeat(81)] {
        assert!(validated_name(name).is_err());
    }
    for id in ["../other", "/tmp", "LEGACY", "", "vaults/../legacy"] {
        assert!(!valid_id(id));
    }
    assert!(valid_id(LEGACY_VAULT_ID));
    assert!(valid_id(&uuid::Uuid::new_v4().to_string()));
}

#[test]
fn process_lock_and_catalog_corruption_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let catalog = VaultCatalog::load(dir.path()).unwrap();
    assert!(VaultCatalog::load(dir.path()).is_err());
    drop(catalog);
    let catalog = VaultCatalog::load(dir.path()).unwrap();
    drop(catalog);
    fs::write(dir.path().join("vaults.json"), b"truncated").unwrap();
    assert!(VaultCatalog::load(dir.path()).is_err());
    assert_eq!(
        fs::read(dir.path().join("vaults.json")).unwrap(),
        b"truncated"
    );
}

#[test]
fn malformed_catalog_cannot_select_arbitrary_filesystem_paths() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("vaults.json"), r#"{"version":1,"vaults":[{"id":"../escape","name":"test","schema_version":1,"created_at":"fixture"}]}"#).unwrap();
    assert!(VaultCatalog::load(dir.path()).is_err());
}

#[cfg(unix)]
#[test]
fn catalog_and_storage_reject_symlinks_and_keep_private_permissions() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let catalog = VaultCatalog::load(&root).unwrap();
    assert_eq!(
        fs::metadata(&root).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(root.join("vaults.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    drop(catalog);
    fs::remove_file(root.join("vaults.json")).unwrap();
    fs::write(dir.path().join("external"), "preserve").unwrap();
    symlink(dir.path().join("external"), root.join("vaults.json")).unwrap();
    assert!(VaultCatalog::load(&root).is_err());
    assert_eq!(
        fs::read_to_string(dir.path().join("external")).unwrap(),
        "preserve"
    );
}

#[test]
fn resetting_legacy_storage_preserves_the_catalog_other_vaults_and_backups() {
    let dir = tempfile::tempdir().unwrap();
    for file in ["vaults.json", "vaults.lock", "sv.db"] {
        fs::write(dir.path().join(file), "fixture").unwrap();
    }
    for folder in ["vaults/other", "backups", "files", "signed_logs"] {
        fs::create_dir_all(dir.path().join(folder)).unwrap();
        fs::write(dir.path().join(folder).join("fixture"), "keep").unwrap();
    }
    crate::commands::backup::reset_storage(dir.path()).unwrap();
    assert!(dir.path().join("vaults.json").is_file());
    assert!(dir.path().join("vaults.lock").is_file());
    assert!(dir.path().join("vaults/other/fixture").is_file());
    assert!(dir.path().join("backups/fixture").is_file());
    assert!(!dir.path().join("sv.db").exists());
    assert!(!dir.path().join("files").exists());
}

#[tokio::test]
async fn adopting_legacy_vault_keeps_database_and_file_locations() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::new(&dir.path().join("sv.db")).await.unwrap();
    db.initialize().await.unwrap();
    let id = db
        .create_user(
            "legacy-owner",
            "legacy@example.org",
            "fixture-hash",
            "fixture-salt",
        )
        .await
        .unwrap();
    fs::create_dir(dir.path().join("files")).unwrap();
    fs::write(dir.path().join("files/document.enc"), b"encrypted fixture").unwrap();
    db.pool.close().await;
    let state = state();
    initialize(&state, dir.path()).await.unwrap();
    let selected = state.selected_vault.lock().await.clone().unwrap();
    assert_eq!(selected.descriptor.id, LEGACY_VAULT_ID);
    assert_eq!(selected.directory, dir.path());
    assert_eq!(
        state
            .db
            .lock()
            .await
            .as_ref()
            .unwrap()
            .get_vault_owner()
            .await
            .unwrap()
            .unwrap()
            .id,
        id
    );
    assert_eq!(
        fs::read(dir.path().join("files/document.enc")).unwrap(),
        b"encrypted fixture"
    );
    assert!(state.vault_session.lock().await.is_none());
}

#[tokio::test]
async fn vaults_with_identical_local_user_ids_have_independent_keys_data_and_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let state = state();
    initialize(&state, dir.path()).await.unwrap();
    let a = create(&state, request("Personnel", "fixture password A"))
        .await
        .unwrap();
    let ca = context(&a);
    let key_a = crate::get_or_fetch_vault_key(&state, a.auth.user_id.unwrap())
        .await
        .unwrap();
    add_password(&state, &ca, "Only A").await;
    assert!(select(&state, &a.vault.id).await.is_err());
    assert!(create(&state, request("Forbidden", "fixture password C"))
        .await
        .is_err());
    let unlocked = VaultContext {
        vault_id: a.vault.id.clone(),
        token: None,
    };
    assert!(crate::commands::auth::unlock(
        &state,
        &unlocked,
        crate::LoginRequest {
            password: "fixture password A".into()
        }
    )
    .await
    .is_err());
    let temp = dir.path().join("temporary plaintext");
    fs::write(&temp, "synthetic only").unwrap();
    state
        .decrypted_temp_files
        .lock()
        .await
        .push(temp.to_string_lossy().into());
    lock(&state).await;
    assert!(!temp.exists());
    assert!(state.vault_session.lock().await.is_none());
    assert!(access(&state, &ca).await.is_err());
    let b = create(&state, request("Travail", "fixture password B"))
        .await
        .unwrap();
    let cb = context(&b);
    assert_eq!(a.auth.user_id, b.auth.user_id); // IDs overlap by design across isolated databases.
    let key_b = crate::get_or_fetch_vault_key(&state, b.auth.user_id.unwrap())
        .await
        .unwrap();
    let cipher = crate::crypto::encrypt_data_secure("synthetic", &key_a).unwrap();
    assert!(crate::crypto::decrypt_data_secure(&cipher, &key_b).is_err());
    assert!(access(&state, &ca).await.is_err());
    assert!(state
        .db
        .lock()
        .await
        .as_ref()
        .unwrap()
        .get_passwords(b.auth.user_id.unwrap())
        .await
        .unwrap()
        .is_empty());
    add_password(&state, &cb, "Only B").await;
    lock(&state).await;
    select(&state, &a.vault.id).await.unwrap();
    let unlock_context = VaultContext {
        vault_id: a.vault.id.clone(),
        token: None,
    };
    let wrong = crate::commands::auth::unlock(
        &state,
        &unlock_context,
        crate::LoginRequest {
            password: "fixture password B".into(),
        },
    )
    .await
    .unwrap();
    assert!(!wrong.success);
    assert!(state.vault_session.lock().await.is_none());
    let login = crate::commands::auth::unlock(
        &state,
        &unlock_context,
        crate::LoginRequest {
            password: "fixture password A".into(),
        },
    )
    .await
    .unwrap();
    assert!(login.success);
    assert_ne!(login.token, ca.token);
    assert!(crate::commands::session::lock_context(&state, ca.clone())
        .await
        .is_err());
    assert!(crate::commands::session::lock_context(
        &state,
        VaultContext {
            vault_id: a.vault.id.clone(),
            token: None
        }
    )
    .await
    .is_err());
    assert!(state.vault_session.lock().await.is_some());
    assert!(access(&state, &ca).await.is_err()); // Same vault, previous unlock.
    let current = VaultContext {
        vault_id: a.vault.id.clone(),
        token: login.token,
    };
    let _access = access(&state, &current).await.unwrap();
    let entries = state
        .db
        .lock()
        .await
        .as_ref()
        .unwrap()
        .get_passwords(a.auth.user_id.unwrap())
        .await
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].title, "Only A");
}

#[tokio::test]
async fn failed_creation_rolls_back_and_rename_survives_restart_without_rekeying() {
    let dir = tempfile::tempdir().unwrap();
    let state = state();
    initialize(&state, dir.path()).await.unwrap();
    assert!(create(&state, request("Invalid", "short")).await.is_err());
    assert!(state
        .vault_catalog
        .lock()
        .await
        .as_ref()
        .unwrap()
        .data
        .vaults
        .is_empty());
    assert!(state.vault_session.lock().await.is_none());
    let a = create(&state, request("Old name", "fixture password A"))
        .await
        .unwrap();
    let ca = context(&a);
    let path = state.data_dir.lock().await.clone().unwrap();
    add_password(&state, &ca, "Preserved").await;
    let renamed = rename(&state, &ca, "  Nouveau nom  ").await.unwrap();
    assert_eq!(renamed.id, a.vault.id);
    assert_eq!(renamed.name, "Nouveau nom");
    assert_eq!(state.data_dir.lock().await.as_ref(), Some(&path));
    assert!(access(&state, &ca).await.is_ok());
    assert!(rename(
        &state,
        &VaultContext {
            vault_id: a.vault.id.clone(),
            token: None
        },
        "Denied"
    )
    .await
    .is_err());
    lock(&state).await;
    if let Some(db) = state.db.lock().await.take() {
        db.pool.close().await;
    }
    drop(state);
    let restarted = super::tests::state();
    initialize(&restarted, dir.path()).await.unwrap();
    assert_eq!(
        restarted
            .selected_vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .descriptor
            .name,
        "Nouveau nom"
    );
    assert!(restarted.vault_session.lock().await.is_none());
}

#[tokio::test]
async fn exclusive_transition_waits_for_in_flight_operations_and_rejects_stale_work() {
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(state());
    initialize(&state, dir.path()).await.unwrap();
    let a = create(&state, request("A", "fixture password A"))
        .await
        .unwrap();
    let ca = context(&a);
    lock(&state).await;
    let b = create(&state, request("B", "fixture password B"))
        .await
        .unwrap();
    let cb = context(&b);
    let operation = access(&state, &cb).await.unwrap();
    let next_state = state.clone();
    let id = a.vault.id.clone();
    let mut switch = tokio::spawn(async move {
        let _exclusive = next_state.auth_lifecycle.write().await;
        crate::commands::session::lock_session(&next_state).await;
        select(&next_state, &id).await
    });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(30), &mut switch)
            .await
            .is_err()
    );
    assert_eq!(
        state
            .selected_vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .descriptor
            .id,
        b.vault.id
    );
    drop(operation);
    tokio::time::timeout(std::time::Duration::from_secs(5), switch)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(access(&state, &cb).await.is_err());
    assert!(access(&state, &ca).await.is_err());
    assert!(state.vault_session.lock().await.is_none());
}

#[tokio::test]
async fn vault_backup_authenticates_identity_and_restores_only_its_destination() {
    let dir = tempfile::tempdir().unwrap();
    let state = state();
    initialize(&state, dir.path()).await.unwrap();
    let a = create(&state, request("Archive A", "fixture password A"))
        .await
        .unwrap();
    add_password(&state, &context(&a), "Saved from A").await;
    let source_key = crate::get_or_fetch_vault_key(&state, 1).await.unwrap();
    let (document_id, crypto_root) = {
        let guard = state.db.lock().await;
        let db = guard.as_ref().unwrap();
        let input:crate::commands::CreateIdentityDocumentRequest=serde_json::from_value(serde_json::json!({"doc_type":"passport","title":"Source document","full_name":"Alice synthétique","document_number":"PRESERVED-SYNTHETIC-NUMBER"})).unwrap();
        let id = crate::identity_store::create(db, &source_key, 1, &input)
            .await
            .unwrap();
        (id, crate::identity_store::root(db).await.unwrap())
    };
    let a_dir = state.data_dir.lock().await.clone().unwrap();
    let archive = {
        let db = state.db.lock().await;
        crate::backup_manager::create_backup_for_vault(
            db.as_ref().unwrap(),
            &a_dir.join("files"),
            "fixture password A",
            "same-user",
            &dir.path().join("backups"),
            Some(&a.vault),
        )
        .await
        .unwrap()
    };
    let metadata = crate::backup_manager::read_backup_metadata(&archive).unwrap();
    assert_eq!(metadata.vault_id.as_deref(), Some(a.vault.id.as_str()));
    assert_eq!(metadata.vault_name.as_deref(), Some("Archive A"));
    lock(&state).await;
    let b = create(&state, request("Destination B", "fixture password B"))
        .await
        .unwrap();
    let b_dir = state.data_dir.lock().await.clone().unwrap();
    lock(&state).await;
    if let Some(db) = state.db.lock().await.take() {
        db.pool.close().await;
    }
    crate::backup_manager::restore_backup(
        &archive,
        "fixture password A",
        &b_dir.join("sv.db"),
        &b_dir.join("files"),
    )
    .await
    .unwrap();
    // Registry identity stays B even when its contents originate from A.
    select(&state, &b.vault.id).await.unwrap();
    assert_eq!(
        state
            .selected_vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .descriptor
            .name,
        "Destination B"
    );
    {
        let guard = state.db.lock().await;
        let db = guard.as_ref().unwrap();
        let row = db.get_passwords(1).await.unwrap().remove(0);
        assert!(row.crypto_id.is_some());
        assert_eq!(
            crate::password_store::decrypt(&row, &crypto_root, "title", &row.title, &source_key)
                .unwrap(),
            "Saved from A"
        );
    }
    {
        let guard = state.db.lock().await;
        let db = guard.as_ref().unwrap();
        let restored_root = crate::identity_store::root(db).await.unwrap();
        assert_eq!(restored_root, crypto_root);
        let doc = db
            .get_identity_document(document_id, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            crate::identity_store::decrypt(
                &doc,
                &restored_root,
                "document_number",
                &doc.document_number,
                &source_key
            )
            .unwrap()
            .as_str(),
            "PRESERVED-SYNTHETIC-NUMBER"
        );
    }
    let source = Database::new(&a_dir.join("sv.db")).await.unwrap();
    assert_eq!(
        source.get_passwords(1).await.unwrap()[0].title,
        "Saved from A"
    );
    source.pool.close().await;
}

#[tokio::test]
async fn missing_last_vault_does_not_recreate_data_or_block_other_vaults() {
    let dir = tempfile::tempdir().unwrap();
    let a = uuid::Uuid::new_v4().to_string();
    let b = uuid::Uuid::new_v4().to_string();
    let catalog = VaultCatalog::load(dir.path()).unwrap();
    catalog
        .save(&CatalogData {
            version: CATALOG_VERSION,
            selected_vault_id: Some(a.clone()),
            vaults: [&a, &b]
                .into_iter()
                .map(|id| VaultDescriptor {
                    id: id.clone(),
                    name: id.clone(),
                    schema_version: 1,
                    created_at: "fixture".into(),
                })
                .collect(),
        })
        .unwrap();
    drop(catalog);
    let b_dir = dir.path().join("vaults").join(&b);
    private_directory(&b_dir).unwrap();
    let db = Database::new(&b_dir.join("sv.db")).await.unwrap();
    db.initialize().await.unwrap();
    db.pool.close().await;
    let state = state();
    initialize(&state, dir.path()).await.unwrap();
    assert!(state.selected_vault.lock().await.is_none());
    assert!(!dir.path().join("vaults").join(&a).exists());
    assert!(select(&state, &a).await.is_err());
    assert_eq!(select(&state, &b).await.unwrap().id, b);
}

#[tokio::test]
async fn restore_service_preserves_safety_archive_and_creates_independent_vault() {
    use crate::commands::{RestoreBackupRequest, RestoreMode};
    let dir = tempfile::tempdir().unwrap();
    let state = state();
    initialize(&state, dir.path()).await.unwrap();
    let a = create(&state, request("Source", "fixture source password")).await.unwrap();
    add_password(&state, &context(&a), "Archive content").await;
    let source_folder = {
        let user = crate::validate_session(&state).await.unwrap();
        let key = crate::get_or_fetch_vault_key(&state, user).await.unwrap();
        let guard = state.db.lock().await;
        let db = guard.as_ref().unwrap();
        let record = db.get_passwords(user).await.unwrap()[0].id;
        let mut tx = db.pool.begin().await.unwrap();
        let folder = crate::folder_store::ensure_path(&mut tx, &key, user, &["Travail", "Projets"]).await.unwrap().unwrap();
        crate::folder_store::assign(&mut tx, &key, user, "passwords", record, Some(&folder)).await.unwrap();
        tx.commit().await.unwrap();
        folder
    };
    let archive = {
        let guard = state.db.lock().await;
        crate::backup_manager::create_backup_for_vault(guard.as_ref().unwrap(), &state.data_dir.lock().await.as_ref().unwrap().join("files"), "fixture source password", "same-user", &dir.path().join("archives"), Some(&a.vault)).await.unwrap()
    };
    lock(&state).await;
    let b = create(&state, request("Destination", "fixture destination password")).await.unwrap();
    add_password(&state, &context(&b), "Destination content").await;
    let request = |mode| RestoreBackupRequest { mode, new_vault_name: Some("Imported".into()), backup_path: archive.to_string_lossy().into_owned(), master_password: "fixture source password".into(), current_password: "fixture destination password".into() };
    let result = crate::commands::backup::restore_backup_service(request(RestoreMode::NewVault), &state, None, Some(archive.canonicalize().unwrap()), context(&b)).await.unwrap();
    let independent = result.new_vault_id.unwrap();
    assert_ne!(independent, a.vault.id);
    assert_ne!(independent, b.vault.id);
    assert_eq!(state.selected_vault.lock().await.as_ref().unwrap().descriptor.id, b.vault.id);
    let restored = Database::new(&dir.path().join("vaults").join(&independent).join("sv.db")).await.unwrap();
    assert_eq!(restored.get_passwords(1).await.unwrap().len(), 1);
    let restored_folder: String = sqlx::query_scalar("SELECT folder_id FROM passwords").fetch_one(&restored.pool).await.unwrap();
    assert_eq!(restored_folder, source_folder);
    restored.pool.close().await;
    let result = crate::commands::backup::restore_backup_service(request(RestoreMode::Replace), &state, None, Some(archive.canonicalize().unwrap()), context(&b)).await.unwrap();
    let safety = result.safety_backup_path.unwrap();
    let replaced = Database::new(&dir.path().join("vaults").join(&b.vault.id).join("sv.db")).await.unwrap();
    let restored_folder: String = sqlx::query_scalar("SELECT folder_id FROM passwords").fetch_one(&replaced.pool).await.unwrap();
    assert_eq!(restored_folder, source_folder);
    replaced.pool.close().await;
    let previous = dir.path().join("safety-restored");
    fs::create_dir(&previous).unwrap();
    crate::backup_manager::restore_backup(Path::new(&safety), "fixture destination password", &previous.join("sv.db"), &previous.join("files")).await.unwrap();
    let previous_db = Database::new(&previous.join("sv.db")).await.unwrap();
    let row = previous_db.get_passwords(1).await.unwrap().remove(0);
    let owner = previous_db.get_vault_owner().await.unwrap().unwrap();
    let salt = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &owner.crypto_salt).unwrap();
    let key = crate::crypto::derive_encryption_key_from_password_secure("fixture destination password", &salt).unwrap();
    let root = crate::password_store::migrate(&previous_db,&key,1).await.unwrap();
    assert_eq!(crate::password_store::decrypt(&row, &root, "title", &row.title, &key).unwrap(), "Destination content");
    previous_db.pool.close().await;
}

#[tokio::test]
async fn plaintext_csv_export_requires_confirmation_and_fresh_password() {
    let dir = tempfile::tempdir().unwrap();
    let state = state();
    initialize(&state, dir.path()).await.unwrap();
    let vault = create(&state, request("Export", "fixture export password")).await.unwrap();
    add_password(&state, &context(&vault), "Export content").await;
    let export = |confirm, password: &str| crate::commands::ExportCsvRequest { confirm_plaintext: confirm, master_password: Some(password.into()) };
    assert!(crate::commands::export_passwords_csv_service(export(false,"fixture export password"), &state, context(&vault)).await.is_err());
    assert!(crate::commands::export_passwords_csv_service(export(true,"wrong"), &state, context(&vault)).await.is_err());
    let result = crate::commands::export_passwords_csv_service(export(true,"fixture export password"), &state, context(&vault)).await.unwrap();
    assert!(result.csv_content.contains("totp_secret"));
    assert!(result.csv_content.contains("synthetic password"));
}


#[tokio::test]
async fn source_import_service_reauthenticates_and_preserves_nested_and_empty_folders() {
    use crate::commands::{ImportCsvRequest, EntryAction};
    let dir = tempfile::tempdir().unwrap();
    let state = state();
    initialize(&state, dir.path()).await.unwrap();
    let vault = create(&state, request("Import", "fixture import password")).await.unwrap();
    let json = r#"{"encrypted":false,"folders":[{"id":"a","name":"Travail/Projet"},{"id":"b","name":"Travail/Vide"}],"items":[{"type":1,"name":"login","folderId":"a","login":{"username":"alice","password":"synthetic","totp":"JBSWY3DPEHPK3PXP"}},{"type":2,"name":"note","folderId":"a","notes":"note fixture"}]}"#;
    let request = |password: &str, mode: &str| ImportCsvRequest {
        master_password: Some(password.into()), csv_content: json.into(), source_format: Some("bitwarden".into()),
        mode: mode.into(), entry_actions: (mode == "import").then(|| vec![
            EntryAction { index: 0, action: "import".into(), overwrite_id: None },
            EntryAction { index: 1, action: "import".into(), overwrite_id: None },
        ]),
    };
    assert!(crate::commands::import_passwords_csv_service(request("wrong", "preview"), &state, context(&vault)).await.is_err());
    let preview = crate::commands::import_passwords_csv_service(request("fixture import password", "preview"), &state, context(&vault)).await.unwrap();
    assert_eq!(preview.new_count, 2);
    let report = crate::commands::import_passwords_csv_service(request("fixture import password", "import"), &state, context(&vault)).await.unwrap();
    assert_eq!(report.imported_count, 2);
    let user = crate::validate_session(&state).await.unwrap();
    let key = crate::get_or_fetch_vault_key(&state, user).await.unwrap();
    let guard = state.db.lock().await;
    let db = guard.as_ref().unwrap();
    let folder_count: i64 = sqlx::query_scalar("SELECT count(*) FROM vault_folders WHERE id<>'default'").fetch_one(&db.pool).await.unwrap();
    assert_eq!(folder_count, 3);
    let password: String = sqlx::query_scalar("SELECT folder_id FROM passwords").fetch_one(&db.pool).await.unwrap();
    let note: String = sqlx::query_scalar("SELECT folder_id FROM secure_notes").fetch_one(&db.pool).await.unwrap();
    assert_eq!(password, note);
    crate::folder_store::validate_restored(db, &key, user).await.unwrap();
}

#[tokio::test]
async fn direct_archive_service_imports_files_chiffrés_and_reauthenticates() {
    use crate::commands::{ImportArchiveRequest, EntryAction};
    use base64::Engine;
    let dir = tempfile::tempdir().unwrap();
    let state = state();
    initialize(&state, dir.path()).await.unwrap();
    let vault = create(&state, request("Archive", "fixture import password")).await.unwrap();
    let json = br#"{"encrypted":false,"folders":[{"id":"a","name":"Work/Project"}],"items":[{"type":1,"name":"Fixture","folderId":"a","login":{"username":"a","password":"synthetic","totp":"JBSWY3DPEHPK3PXP"}}]}"#;
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    use std::io::Write;
    for (name, bytes) in [("data.json", json.as_slice()),("attachments/Fixture/document.txt", b"synthetic attachment".as_slice())] {
        zip.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
        zip.write_all(bytes).unwrap();
    }
    let bytes = zip.finish().unwrap().into_inner();
    let archive_base64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    let request = |master: &str, mode: &str| ImportArchiveRequest {
        master_password: Some(master.into()), archive_base64: archive_base64.clone(), source_password: None, keyfile_base64: None,
        mode: mode.into(), entry_actions: (mode == "import").then(|| vec![EntryAction {index:0,action:"import".into(),overwrite_id:None}]),
    };
    assert!(crate::commands::import_vault_archive_service(request("wrong","preview"), &state, context(&vault)).await.is_err());
    let preview = crate::commands::import_vault_archive_service(request("fixture import password","preview"), &state, context(&vault)).await.unwrap();
    assert_eq!(preview.available_files,1);
    assert_eq!(preview.new_count,1);
    let imported = crate::commands::import_vault_archive_service(request("fixture import password","import"), &state, context(&vault)).await.unwrap();
    assert_eq!(imported.imported_count,1);
    assert_eq!(imported.imported_files,1);
    let mut repeat = request("fixture import password","import");
    repeat.entry_actions = Some(vec![EntryAction {index:0,action:"skip".into(),overwrite_id:None}]);
    let repeated = crate::commands::import_vault_archive_service(repeat, &state, context(&vault)).await.unwrap();
    assert_eq!(repeated.duplicate_files,1);
    assert_eq!(repeated.imported_files,0);
    let user = crate::validate_session(&state).await.unwrap();
    let key = crate::get_or_fetch_vault_key(&state,user).await.unwrap();
    let guard = state.db.lock().await;
    let db = guard.as_ref().unwrap();
    let files = db.get_secure_files(user).await.unwrap();
    assert_eq!(files.len(),1);
    let stored = &files[0];
    let mut plaintext = Vec::new();
    crate::file_catalog::decrypt_into(stored, std::path::Path::new(&stored.file_path), &key, &mut plaintext).unwrap();
    assert_eq!(plaintext,b"synthetic attachment");
    let password_id = db.get_passwords(user).await.unwrap()[0].id;
    let links = crate::imported_attachments::all(db,&key,user).await.unwrap();
    assert_eq!(links,vec![(stored.id,("passwords",password_id))]);
    assert!(crate::imported_attachments::all(db,&key,user+1).await.unwrap().is_empty());
    assert!(sqlx::query("UPDATE imported_attachment_links SET password_id=? WHERE file_id=?").bind(password_id+10_000).bind(stored.id).execute(&db.pool).await.is_err());
    assert!(!std::fs::read(&stored.file_path).unwrap().windows(plaintext.len()).any(|w| w == plaintext));
    crate::folder_store::validate_restored(db,&key,user).await.unwrap();
    sqlx::query("UPDATE imported_attachment_links SET seal='altered' WHERE file_id=?").bind(stored.id).execute(&db.pool).await.unwrap();
    assert!(crate::imported_attachments::all(db,&key,user).await.is_err());
}

#[tokio::test]
async fn direct_kdbx_service_restores_real_keepass_groups_and_attachments() {
    use crate::commands::{ImportArchiveRequest, EntryAction};
    use base64::Engine;
    let dir = tempfile::tempdir().unwrap();
    let state = state();
    initialize(&state, dir.path()).await.unwrap();
    let vault = create(&state, request("KeePass", "fixture destination password")).await.unwrap();
    let archive_base64 = base64::engine::general_purpose::STANDARD.encode(include_bytes!("../../../tests/fixtures/keepass/test_db_kdbx3_with_attachments.kdbx"));
    let request = |mode: &str, actions: Option<Vec<EntryAction>>| ImportArchiveRequest {
        master_password: Some("fixture destination password".into()),
        archive_base64: archive_base64.clone(),
        source_password: Some("demopass".into()), keyfile_base64: None,
        mode: mode.into(), entry_actions: actions,
    };
    let preview = crate::commands::import_vault_archive_service(request("preview", None), &state, context(&vault)).await.unwrap();
    assert_eq!(preview.detected_format, "KeePass KDBX");
    assert!(preview.available_files > 0);
    let actions = preview.entries.unwrap().into_iter().filter(|entry| entry.parse_error.is_none()).map(|entry| EntryAction {
        index: entry.index, action: "import".into(), overwrite_id: None,
    }).collect::<Vec<_>>();
    assert_eq!(actions.len(), 2);
    let imported = crate::commands::import_vault_archive_service(request("import", Some(actions)), &state, context(&vault)).await.unwrap();
    assert_eq!(imported.imported_count, 2);
    assert!(imported.imported_files > 0);
    assert_eq!(imported.error_count, 0);
    let user = crate::validate_session(&state).await.unwrap();
    let key = crate::get_or_fetch_vault_key(&state,user).await.unwrap();
    let guard = state.db.lock().await;
    let db = guard.as_ref().unwrap();
    let files = db.get_secure_files(user).await.unwrap();
    let file = files.iter().find(|file| crate::file_catalog::read_metadata(file,&key).unwrap().filename=="a.txt").unwrap();
    let mut clear = Vec::new();
    crate::file_catalog::decrypt_into(file,std::path::Path::new(&file.file_path),&key,&mut clear).unwrap();
    assert_eq!(clear,b"alpha");
    let mut conn = db.pool.acquire().await.unwrap();
    let tree = crate::folder_store::load(&mut conn,&key,user).await.unwrap();
    let folder = crate::folder_store::membership(&mut conn,&key,user,"secure_files",file.id).await.unwrap().unwrap();
    assert!(tree.iter().any(|f| f.id==folder));
}

#[tokio::test]
async fn encrypted_provider_imports_through_authenticated_service() {
    use crate::commands::{ImportArchiveRequest, EntryAction};
    use base64::Engine;
    let dir=tempfile::tempdir().unwrap(); let state=state(); initialize(&state,dir.path()).await.unwrap();
    let vault=create(&state,request("Encrypted Imports","destination password fixture")).await.unwrap();
    let raw_key=base64::engine::general_purpose::STANDARD.encode((0u8..64).collect::<Vec<_>>());
    for (bytes,credential,label) in [
        (include_bytes!("../../../tests/fixtures/encrypted-imports/synthetic-argon2d.dash").as_slice(),"a","Dashlane DASH"),
        (include_bytes!("../../../tests/fixtures/encrypted-imports/synthetic-account-restricted.json").as_slice(),raw_key.as_str(),"Bitwarden JSON lié au compte"),
        (include_bytes!("../../../tests/fixtures/encrypted-imports/bitwarden_encrypted_export.json").as_slice(),"a","Bitwarden JSON chiffré"),
        (include_bytes!("../../../tests/fixtures/encrypted-imports/keepassxc-opvault.zip").as_slice(),"a","1Password OPVault"),
    ] {
        let archive_base64=base64::engine::general_purpose::STANDARD.encode(bytes);
        let req=|source:&str,mode:&str,actions:Option<Vec<EntryAction>>| ImportArchiveRequest{master_password:Some("destination password fixture".into()),archive_base64:archive_base64.clone(),source_password:Some(source.into()),keyfile_base64:None,mode:mode.into(),entry_actions:actions};
        assert!(crate::commands::import_vault_archive_service(req("wrong","preview",None),&state,context(&vault)).await.is_err());
        let preview=crate::commands::import_vault_archive_service(req(credential,"preview",None),&state,context(&vault)).await.unwrap_or_else(|e|panic!("{label}: {e}"));
        assert_eq!(preview.detected_format,label);
        let actions=preview.entries.unwrap().into_iter().filter(|e|!e.is_duplicate&&e.parse_error.is_none()).map(|e|EntryAction{index:e.index,action:"import".into(),overwrite_id:None}).collect();
        let result=crate::commands::import_vault_archive_service(req(credential,"import",Some(actions)),&state,context(&vault)).await.unwrap();
        assert!(result.imported_count>0,"{label}");
    }
    let user=crate::validate_session(&state).await.unwrap();let key=crate::get_or_fetch_vault_key(&state,user).await.unwrap();let guard=state.db.lock().await;let db=guard.as_ref().unwrap();
    let links=crate::imported_attachments::all(db,&key,user).await.unwrap();assert!(!links.is_empty());
    for (file,owner) in links { assert_eq!(owner.0,"passwords"); assert!(db.get_secure_files(user).await.unwrap().iter().any(|f|f.id==file)); }
}
