// Macro pour logger uniquement en mode debug
macro_rules! debug_log {
    ($($arg:tt)*) => {
        if cfg!(debug_assertions) {
            eprintln!($($arg)*);
        }
    }
}

mod backup_legacy;
mod backup_manager;
mod backup_merge;
mod backup_stream;
mod biometric;
mod card_store;
mod profile_store;
#[cfg(desktop)]
pub mod cli;
pub mod commands;
pub mod config;
pub mod crypto;
pub mod database;
pub(crate) mod file_catalog;
mod filesystem_monitor;
mod folder_store;
mod identity_sharing;
mod selective_sharing;
mod imported_attachments;
mod hidden_storage;
pub(crate) mod identity_store;
mod key_store;
pub(crate) mod passkey_service;
pub mod password_store;
mod path_validator;
mod platform_security;
pub(crate) mod record_crypto;
pub mod secure_key;
mod secure_storage;
mod security_monitor;
mod sensitive_temp;
mod signed_log;
#[cfg(desktop)]
mod ssh_agent;
pub(crate) mod sync_blobs;
pub(crate) mod remote_sync;
pub(crate) mod sync_activity;
pub(crate) mod sync_commands;
pub(crate) mod sync_group;
pub(crate) mod sync_journal;
pub(crate) mod sync_portable;
mod threat_reactor;
pub mod transfer;
pub mod vault;
pub mod vault_key_cache;

use config::Config;
use database::Database;
use threat_reactor::ThreatReactor;
use vault_key_cache::VaultKeyCache;
#[cfg(desktop)]
pub mod autofill;
#[cfg(mobile)]
#[path = "autofill/mobile.rs"]
pub mod autofill;
#[cfg(desktop)]
use autofill::*;
use base64::{engine::general_purpose, Engine as _};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
#[cfg(debug_assertions)]
use tauri::Manager;
use tokio::sync::{Mutex, RwLock};
use zeroize::Zeroize;

#[cfg(any(target_os = "android", test))]
mod android_autofill;

// Re-export all command functions for generate_handler![]
use commands::*;

/// Génère un token de session cryptographiquement aléatoire
pub fn generate_session_token() -> String {
    let mut token_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut token_bytes);
    general_purpose::URL_SAFE_NO_PAD.encode(&token_bytes)
}

/// VULN-002: Validation de session — vérifie que l'utilisateur est authentifié
/// avec un token de session actif et une activité récente.
/// Retourne le user_id si la session est valide.
pub async fn validate_session(state: &AppState) -> Result<i64, String> {
    let user_id = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié — aucune session active")?;

    // Vérifier que le token de session existe (généré au login)
    if state.session_token.lock().await.is_none() {
        return Err("Session invalide — token absent".to_string());
    }

    // Vérifier l'expiration de la session (max 24h même sans auto-lock)
    let last_activity = *state.last_activity.lock().await;
    if last_activity.elapsed() > std::time::Duration::from_secs(24 * 3600) {
        // Invalider la session expirée
        commands::session::clear_session_key(state, user_id).await;
        *state.session_token.lock().await = None;
        *state.current_user_id.lock().await = None;
        return Err("Session expirée — reconnexion requise".to_string());
    }
    // Deny sensitive reads at the deadline even between native supervisor ticks.
    // The supervisor takes the exclusive lifecycle lock to complete cleanup.
    let timeout = *state.auto_lock_minutes.lock().await;
    if timeout > 0
        && last_activity.elapsed() >= std::time::Duration::from_secs(timeout.saturating_mul(60))
    {
        return Err("Session expirée — verrouillage automatique requis".into());
    }

    Ok(user_id)
}

/// Génère 32 bytes aléatoires cryptographiquement sécurisés (pour clés SSH/API/GPG)
pub fn generate_random_key_bytes() -> Vec<u8> {
    let mut key = vec![0u8; 32];
    rand::rngs::OsRng
        .try_fill_bytes(&mut key)
        .expect("🚨 ERREUR CRITIQUE: Impossible de générer une clé sécurisée");
    key
}

/// Ouvre le stockage de clé local à la session.
pub(crate) async fn store_session_key(
    state: &AppState,
    user_id: i64,
    key: &secure_key::SecureKey,
) -> Result<(), String> {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        if let Some(dir) = state.data_dir.lock().await.as_ref() {
            secure_storage::remove_legacy_session_key(dir, user_id);
        }
        if let Ok(dir) = hidden_storage::get_hidden_database_dir() {
            secure_storage::remove_legacy_session_key(&dir, user_id);
        }
    }

    #[cfg(all(target_os = "macos", not(test)))]
    if state
        .selected_vault
        .lock()
        .await
        .as_ref()
        .is_some_and(|v| v.descriptor.id == vault::LEGACY_VAULT_ID)
    {
        secure_storage::remove_legacy_macos_session_key(user_id);
    }

    let vault_id = state
        .selected_vault
        .lock()
        .await
        .as_ref()
        .ok_or("Aucun coffre sélectionné")?
        .descriptor
        .id
        .clone();
    *state.vault_session.lock().await = Some(vault::VaultSession {
        vault_id,
        user_id,
        key: key.use_key(|bytes| Ok::<_, String>(secure_key::SecureKey::from_slice(bytes)))?,
    });
    Ok(())
}

pub async fn get_or_fetch_vault_key(
    state: &AppState,
    user_id: i64,
) -> Result<secure_key::SecureKey, String> {
    if validate_session(state).await? != user_id {
        return Err("Session invalide".into());
    }
    let selected = state.selected_vault.lock().await;
    let session = state.vault_session.lock().await;
    match (selected.as_ref(), session.as_ref()) {
        (Some(vault), Some(session))
            if session.user_id == user_id && session.vault_id == vault.descriptor.id =>
        {
            session
                .key
                .use_key(|bytes| Ok(secure_key::SecureKey::from_slice(bytes)))
        }
        _ => Err("Clé de session indisponible".into()),
    }
}

// État global de l'application
#[derive(Clone)]
pub struct AppState {
    pub(crate) sync_activity: sync_activity::Tracker,
    pub autofill: Arc<autofill::Service>,
    #[cfg(desktop)]
    pub(crate) ssh_agent: Arc<ssh_agent::Manager>,
    #[cfg(desktop)]
    pub(crate) cli_service: Arc<cli::service::Controller>,
    pub auth_lifecycle: Arc<RwLock<()>>,
    pub vault_catalog: Arc<Mutex<Option<vault::VaultCatalog>>>,
    pub selected_vault: Arc<Mutex<Option<vault::Vault>>>,
    pub vault_session: Arc<Mutex<Option<vault::VaultSession>>>,
    pub db: Arc<Mutex<Option<Database>>>,
    pub current_user_id: Arc<Mutex<Option<i64>>>,
    pub session_token: Arc<Mutex<Option<String>>>,
    pub session: Arc<Mutex<Option<String>>>, // Alias for session_token used by transfer module
    pub last_activity: Arc<Mutex<std::time::Instant>>,
    pub auto_lock_minutes: Arc<Mutex<u64>>,
    pub threat_reactor: Arc<Mutex<Arc<ThreatReactor>>>,
    pub transfer_manager: Arc<Mutex<Option<transfer::commands::TransferManager>>>,
    /// Fichiers déchiffrés temporaires à nettoyer (M01 — audit sécurité)
    /// Clé: chemin absolu, Valeur: timestamp de création
    pub decrypted_temp_files: Arc<Mutex<Vec<String>>>,
    /// Répertoire de données résolu au démarrage (Android: app_data_dir; Desktop: hidden_storage)
    pub data_dir: Arc<Mutex<Option<std::path::PathBuf>>>,
    /// Gestionnaire de logs signés (hash chain SHA3-256 + ML-DSA-65)
    pub signed_log_manager: Arc<Mutex<Option<signed_log::SignedLogManager>>>,
    /// Activation des logs signés (persisté dans config)
    pub logging_enabled: Arc<Mutex<bool>>,
    /// Mode isolation réseau — bloque toute activité réseau
    pub isolation_mode: Arc<Mutex<bool>>,
    /// Cache sécurisé de la clé vault (XOR-masked + mlock + TTL configurable)
    /// Conforme NIST SP 800-57 (key splitting) + OWASP Secrets Management §2.5
    pub vault_key_cache: Arc<Mutex<VaultKeyCache>>,
    /// Cache activé ou non (configurable via UTILISATION_CACHE)
    pub cache_enabled: bool,
}

impl AppState {
    pub(crate) fn new(config: &Config) -> Self {
        #[cfg(target_os = "android")]
        return android_autofill::jni::shared_state(config).clone();
        #[cfg(not(target_os = "android"))]
        Self::fresh(config)
    }

    pub(crate) fn fresh(config: &Config) -> Self {
        let session_token = Arc::new(Mutex::new(None));
        Self {
            autofill: Arc::new(autofill::Service::default()),
            sync_activity: Default::default(),
            #[cfg(desktop)]
            ssh_agent: Arc::new(ssh_agent::Manager::default()),
            #[cfg(desktop)]
            cli_service: Arc::new(cli::service::Controller::default()),
            auth_lifecycle: Arc::new(RwLock::new(())),
            vault_catalog: Arc::new(Mutex::new(None)),
            selected_vault: Arc::new(Mutex::new(None)),
            vault_session: Arc::new(Mutex::new(None)),
            db: Arc::new(Mutex::new(None)),
            current_user_id: Arc::new(Mutex::new(None)),
            session_token: session_token.clone(),
            session: session_token, // shared Arc with session_token
            last_activity: Arc::new(Mutex::new(std::time::Instant::now())),
            auto_lock_minutes: Arc::new(Mutex::new(15)), // 15 minutes par défaut
            threat_reactor: Arc::new(Mutex::new(Arc::new(ThreatReactor::new()))),
            transfer_manager: Arc::new(Mutex::new(None)), // Initialisé après init_local_db
            decrypted_temp_files: Arc::new(Mutex::new(Vec::new())),
            data_dir: Arc::new(Mutex::new(None)),
            signed_log_manager: Arc::new(Mutex::new(None)),
            logging_enabled: Arc::new(Mutex::new(config.signed_logging_enabled)),
            isolation_mode: Arc::new(Mutex::new(config.isolation_enabled)),
            vault_key_cache: Arc::new(Mutex::new(VaultKeyCache::with_config(
                config.cache_ttl_secs,
                config.cache_mask_rotation_secs,
            ))),
            cache_enabled: config.cache_enabled,
        }
    }
}

// Structures pour les requêtes
#[derive(Debug, Serialize, Deserialize)]
pub struct LoginRequest {
    pub password: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LoginResponse {
    pub success: bool,
    pub token: Option<String>,
    pub message: String,
    pub user_id: Option<i64>,
    pub username: Option<String>,
    pub email: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub username: String,
    pub email: String,
    pub password: String,
}

#[derive(Serialize, Deserialize, zeroize::Zeroize)]
#[zeroize(drop)]
pub struct CreatePasswordRequest {
    pub title: String,
    pub username: Option<String>,
    pub password: String,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub category: Option<String>,
    #[serde(default)]
    pub totp_secret: Option<String>,
}

#[derive(Serialize, Deserialize, zeroize::Zeroize)]
#[zeroize(drop)]
pub struct UpdatePasswordRequest {
    pub id: i64,
    pub title: String,
    pub username: Option<String>,
    pub password: String,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub category: Option<String>,
    #[serde(default)]
    pub totp_secret: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateKeyRequest {
    pub key_name: String,
    pub key_type: String,
    pub algorithm: String,
}

#[derive(Serialize, Deserialize, zeroize::Zeroize)]
#[zeroize(drop)]
pub struct ImportKeyRequest {
    pub key_name: String,
    pub key_type: String,
    pub key_data: String,
    pub algorithm: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ShareFileRequest {
    pub file_id: i64,
    pub recipient_email: String,
    pub expiration_days: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ShareFileResponse {
    pub success: bool,
    pub share_token: String,
    pub share_link: String,
    pub expires_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub id: i64,
    pub user_id: i64,
    pub event_type: String,
    pub description: String,
    pub severity: Option<String>,
    pub ip_address: Option<String>,
    pub timestamp: String,
}

// Commandes Tauri

/// Supprime les copies temporaires créées dans le cache privé de l’application.
pub async fn secure_cleanup_decrypted_files(temp_files: &Arc<Mutex<Vec<String>>>) {
    let files = std::mem::take(&mut *temp_files.lock().await);
    for file in files {
        let _ = std::fs::remove_file(file);
    }
}

// ========== SIGNED LOG HELPERS ==========

/// Initialise le gestionnaire de logs signés (appelé après init_local_db)
pub async fn init_signed_log_manager(state: &AppState) -> Result<(), String> {
    let data_dir_guard = state.data_dir.lock().await;
    let data_dir = data_dir_guard
        .as_ref()
        .ok_or("Répertoire de données non initialisé")?
        .clone();
    drop(data_dir_guard);

    // ML-DSA-65 key generation/loading uses very large stack frames (post-quantum crypto).
    // Run on a blocking thread (8 MB OS stack) to avoid stack overflow in tokio workers.
    let manager =
        tokio::task::spawn_blocking(move || signed_log::SignedLogManager::init(&data_dir))
            .await
            .map_err(|e| format!("Erreur thread init logs signés: {}", e))??;

    *state.signed_log_manager.lock().await = Some(manager);
    Ok(())
}

/// Ajoute une entrée signée au journal d'audit (usage interne)
#[allow(dead_code)]
pub async fn append_signed_log(
    state: &AppState,
    event: &str,
    metadata: serde_json::Value,
) -> Result<(), String> {
    let enabled = *state.logging_enabled.lock().await;
    if !enabled {
        return Ok(());
    }
    let mut mgr_guard = state.signed_log_manager.lock().await;
    if let Some(ref mut mgr) = *mgr_guard {
        mgr.append(event, metadata)?;
    }
    Ok(())
}

// Share the actual generated ACL with native permission regression tests.
fn app_context<R: tauri::Runtime>() -> tauri::Context<R> {
    tauri::generate_context!()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Configure custom tokio runtime with larger worker thread stack size.
    // ML-DSA-65 post-quantum crypto operations (SignedLogManager, TrustStore)
    // require more stack space than the default ~2 MB tokio worker threads provide.
    #[cfg(not(target_os = "android"))]
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(8 * 1024 * 1024) // 8 MB
        .enable_all()
        .build()
        .expect("Failed to create Tokio runtime");
    #[cfg(not(target_os = "android"))]
    tauri::async_runtime::set(runtime.handle().clone());
    #[cfg(target_os = "android")]
    tauri::async_runtime::set(android_autofill::jni::runtime().handle().clone());
    // Leak runtime so it lives for the entire process lifetime
    #[cfg(not(target_os = "android"))]
    std::mem::forget(runtime);

    // IMPORTANT: Charger les variables d'environnement en tout premier
    // Le .env est à la racine du projet (secure-vault-next-gen/.env)
    // CARGO_MANIFEST_DIR = src-tauri/ à la compilation → ../../.env = racine projet
    let env_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.env");

    debug_log!(
        "🔍 Tentative de chargement .env depuis: {:?}",
        env_path.canonicalize().unwrap_or(env_path.clone())
    );

    match dotenv::from_path(&env_path) {
        Ok(_) => {
            debug_log!("✅ Variables d'environnement chargées depuis .env");
            // Afficher les variables SMTP pour debug
            if let Ok(_host) = std::env::var("EMAIL_SMTP_HOST") {
                debug_log!("   EMAIL_SMTP_HOST: {}", _host);
            }
            if let Ok(_user) = std::env::var("EMAIL_SMTP_USERNAME") {
                debug_log!("   EMAIL_SMTP_USERNAME: {}", _user);
            }
            if let Ok(_pass) = std::env::var("EMAIL_SMTP_PASSWORD") {
                #[cfg(debug_assertions)]
                debug_log!("   EMAIL_SMTP_PASSWORD: {} chars", _pass.len());
            }
        }
        Err(_e) => {
            if cfg!(debug_assertions) {
                eprintln!("⚠️ Impossible de charger .env: {}", _e);
            }
            // Essayer dotenv() par défaut
            if let Ok(_) = dotenv::dotenv() {
                debug_log!("✅ Variables chargées depuis .env (chemin par défaut)");
            } else {
                if cfg!(debug_assertions) {
                    eprintln!("❌ Aucun fichier .env trouvé!");
                }
            }
        }
    }

    // Les moniteurs de sécurité sont initialisés automatiquement (Lazy)
    debug_log!("🛡️  Moniteur de sécurité prêt (Lazy init)");
    debug_log!("🔍 Surveillance du système de fichiers prête (Lazy init)");

    // Charger configuration
    let config = Config::from_env();

    // Valider la configuration au démarrage
    if let Err(warnings) = config.validate() {
        eprintln!("⚠️  Configuration invalide: {}", warnings);
    }

    let app_state = AppState::new(&config);

    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_clipboard_manager::init());

    // Updater is desktop-only (not available on Android/iOS)
    #[cfg(desktop)]
    let builder = if hidden_storage::TEST_BUILD {
        // Qualification bundles must never replace themselves from the public
        // production feed while testing their GUI and companion CLI.
        builder
    } else {
        builder.plugin(tauri_plugin_updater::Builder::new().build())
    };

    builder
        .manage(app_state)
        .invoke_handler({
            // Android JavaBridge thread has a small stack (~512KB).
            // Our 80+ Tauri commands generate a large future enum that
            // overflows it. Use stacker to dynamically grow the stack.
            let handler: Box<dyn Fn(tauri::ipc::Invoke<tauri::Wry>) -> bool + Send + Sync> =
                Box::new(tauri::generate_handler![
                    #[cfg(desktop)]
                    autofill_settings,
                    #[cfg(desktop)]
                    autofill_enable,
                    #[cfg(desktop)]
                    autofill_start_pairing,
                    #[cfg(desktop)]
                    autofill_revoke,
                    #[cfg(desktop)]
                    autofill_prompt,
                    #[cfg(desktop)]
                    autofill_confirm_pair,
                    #[cfg(desktop)]
                    autofill_cancel_native,
                    #[cfg(desktop)]
                    autofill_authenticate,
                    #[cfg(desktop)]
                    autofill_commit_save,
                    get_app_version,
                    check_backend_status,
                    init_local_db,
                    vault::list_vaults,
                    vault::select_vault,
                    vault::create_vault,
                    vault::rename_vault,
                    has_existing_user,
                    local_login,
                    local_logout,
                    local_register,
                    // Auto-lock commands
                    notify_activity,
                    set_auto_lock_timeout,
                    check_auto_lock,
                    create_password,
                    get_passwords,
                    get_password,
                    decrypt_password,
                    update_password,
                    delete_password,
                    generate_password_totp,
                    create_totp_authenticator,
                    get_totp_authenticators,
                    delete_totp_authenticator,
                    import_totp_migration_batch,
                    create_payment_card,
                    get_payment_cards,
                    decrypt_payment_card_secret,
                    update_payment_card,
                    delete_payment_card,
                    create_autofill_profile,
                    get_autofill_profiles,
                    update_autofill_profile,
                    delete_autofill_profile,
                    create_identity_document,
                    get_identity_documents,
                    decrypt_identity_document_number,
                    generate_identity_sd_jwt,
                    delete_identity_document,
                    create_passkey_entry,
                    get_passkeys_list,
                    authenticate_passkey_entry,
                    delete_passkey_entry,
                    transfer::vault_sync::get_vault_sync_status,
                    sync_commands::content_sync_status,
                    remote_sync::commands::remote_sync_configure,
                    remote_sync::commands::remote_sync_cancel,
                    remote_sync::commands::remote_sync_disable,
                    remote_sync::commands::remote_sync_status,
                    remote_sync::commands::remote_sync_run,
                    remote_sync::commands::remote_backup_list,
                    remote_sync::commands::remote_backup_import,
                    sync_commands::content_sync_activity,
                    sync_commands::configure_content_peer,
                    sync_commands::trigger_content_sync,
                    sync_commands::get_sync_conflicts,
                    sync_commands::get_sync_version,
                    sync_commands::resolve_sync_conflict,
                    #[cfg(desktop)]
                    ssh_agent::commands::ssh_agent_status,
                    #[cfg(desktop)]
                    ssh_agent::commands::ssh_agent_change,
                    #[cfg(desktop)]
                    cli::service::cli_service_status,
                    #[cfg(desktop)]
                    cli::service::cli_service_change,
                    list_notes,
                    get_note,
                    save_note,
                    delete_note,
                    export_note_attachment,
                    create_secure_file,
                    create_secure_file_from_path,
                    get_secure_files,
                    decrypt_file_to_path,
                    cleanup_decrypted_files,
                    delete_secure_file,
                    share_file,
                    identity_sharing::sharing_identities,
                    identity_sharing::sharing_identity_action,
                    identity_sharing::export_sharing_card,
                    identity_sharing::read_sharing_card,
                    identity_sharing::create_identity_share,
                    identity_sharing::list_selective_share_items,
                    identity_sharing::create_selective_share,
                    identity_sharing::import_selective_share,
                    identity_sharing::inspect_identity_share,
                    identity_sharing::decrypt_identity_share,
                    get_user_shares,
                    revoke_share,
                    create_secure_key,
                    import_secure_key,
                    get_secure_keys,
                    decrypt_key,
                    delete_secure_key,
                    get_security_events,
                    create_test_logs,
                    // Biometric commands
                    check_biometric,
                    enable_biometric,
                    disable_biometric,
                    biometric_login,
                    biometric_login_with_key,
                    biometric_emergency_lock,
                    // Threat reaction commands
                    analyze_and_react,
                    // Maintenance commands
                    cleanup_logs,
                    get_logs_stats,
                    // Native Security commands
                    get_security_status,
                    check_login_delay,
                    disable_readonly_mode,
                    reset_security_counters,
                    // Filesystem Monitor commands
                    get_filesystem_stats,
                    disable_filesystem_readonly,
                    reset_filesystem_stats,
                    enable_filesystem_monitoring,
                    disable_filesystem_monitoring,
                    // Backup & Restore commands
                    create_backup,
                    search_backups,
                    begin_backup_import,
                    append_backup_import,
                    finish_backup_import,
                    cancel_backup_import,
                    export_text_to_downloads,
                    restore_backup,
                    get_backup_metadata,
                    // Vault reset command
                    reset_vault_completely,
                    // CSV import/export commands
                    folder_store::list_vault_folders,
                    folder_store::change_vault_folder,
                    import_passwords_csv,
                    import_vault_archive,
                    export_passwords_csv,
                    // Signed log commands
                    verify_log_integrity,
                    toggle_signed_logging,
                    get_signed_logging_status,
                    // Network isolation commands
                    toggle_isolation_mode,
                    get_isolation_mode,
                    // Enclave status command
                    get_enclave_status,
                    // Vault Secure Transfer commands
                    transfer::commands::transfer_create_offer,
                    transfer::commands::transfer_connect,
                    transfer::commands::transfer_confirm_and_execute,
                    transfer::commands::transfer_scan_local_network,
                    sync_group::commands::group_status,
                    sync_group::commands::group_action,
                    transfer::commands::transfer_get_status,
                    transfer::commands::transfer_cancel,
                    transfer::commands::transfer_set_visibility,
                    transfer::commands::transfer_get_visibility,
                    transfer::commands::transfer_get_sync_settings,
                    transfer::commands::transfer_set_sync_enabled,
                    transfer::commands::transfer_add_sync_device,
                    transfer::commands::transfer_remove_sync_device,
                    transfer::commands::transfer_start_sync_pairing,
                    transfer::commands::transfer_join_sync_pairing,
                    transfer::pairing::transfer_confirm_pairing,
            transfer::visual::commands::qr_offer,
            transfer::visual::commands::qr_camera_begin,
            transfer::visual::commands::qr_camera_stop,
            transfer::visual::commands::qr_decode_frame,
            transfer::visual::commands::qr_connect_transfer,
            transfer::visual::commands::qr_join_pairing,
            transfer::visual::commands::qr_group_code,
                ]);
            move |invoke| {
                if !autofill::command_allowed(
                    invoke.message.webview_ref().label(),
                    invoke.message.command(),
                ) {
                    invoke
                        .resolver
                        .reject("Commande non autorisée pour cette fenêtre");
                    return true;
                }
                stacker::maybe_grow(2 * 1024 * 1024, 4 * 1024 * 1024, || handler(invoke))
            }
        })
        .setup(|_app| {
            #[cfg(target_os = "linux")]
            transfer::visual::linux::install(_app.handle()).map_err(std::io::Error::other)?;
            #[cfg(desktop)]
            tauri::async_runtime::spawn(autofill::boot(_app.handle().clone()));
            #[cfg(desktop)]
            tauri::async_runtime::spawn(cli::boot(_app.handle().clone()));
            tauri::async_runtime::spawn(remote_sync::commands::boot(_app.handle().clone()));
            debug_log!("🔐 SecureVault démarré");
            #[cfg(debug_assertions)]
            debug_log!("📁 Répertoire de données: {:?}", _app.path().app_data_dir());
            Ok(())
        })
        .run(app_context())
        .unwrap_or_else(|e| {
            eprintln!("❌ Erreur lancement application: {}", e);
            std::process::exit(1);
        });
}
