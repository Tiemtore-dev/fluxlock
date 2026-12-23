//! Vault-bound backup configuration and scheduling. The master password is
//! used only for interactive authentication; automatic preparation uses the
//! current unlocked vault key and publishing uses only an encrypted archive.
use super::*;
use crate::{database::Database, secure_key::SecureKey, vault::VaultContext, AppState};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use tauri::{Manager, State};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type ProfileKey = (String, String);
type JobMutex = std::sync::Arc<tokio::sync::Mutex<()>>;
static JOBS: once_cell::sync::Lazy<
    std::sync::Mutex<
        std::collections::HashMap<ProfileKey, std::sync::Weak<tokio::sync::Mutex<()>>>,
    >,
> = once_cell::sync::Lazy::new(Default::default);
static CONFIG_COMMIT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static LOCKED_JOB: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
fn job(vault: &str, profile: &str) -> Result<JobMutex, String> {
    let mut jobs = JOBS.lock().map_err(|_| invalid())?;
    jobs.retain(|_, mutex| mutex.strong_count() > 0);
    let key = (vault.to_owned(), profile.to_owned());
    if let Some(mutex) = jobs.get(&key).and_then(std::sync::Weak::upgrade) {
        return Ok(mutex);
    }
    let mutex = std::sync::Arc::new(tokio::sync::Mutex::new(()));
    jobs.insert(key, std::sync::Arc::downgrade(&mutex));
    Ok(mutex)
}
fn start_job(vault: &str, profile: &str) -> Result<tokio::sync::OwnedMutexGuard<()>, String> {
    job(vault, profile)?
        .try_lock_owned()
        .map_err(|_| "Une opération est en cours pour cette destination".into())
}
struct DeliveryBatch {
    destination: Destination,
    plans: Vec<incremental::PreparedDelivery>,
    full: Vec<PathBuf>,
    cancelled: std::sync::atomic::AtomicBool,
}
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
enum DeliveryKind {
    Complete,
    Incremental,
}
type DeliveryKey = (ProfileKey, DeliveryKind);
static DELIVERIES: once_cell::sync::Lazy<
    tokio::sync::Mutex<std::collections::HashMap<DeliveryKey, std::sync::Arc<DeliveryBatch>>>,
> = once_cell::sync::Lazy::new(Default::default);
async fn cancel_profile_delivery(vault: &str, profile: &str) {
    for kind in [DeliveryKind::Complete, DeliveryKind::Incremental] {
        finish_delivery(vault, profile, kind).await;
    }
}
async fn finish_delivery(vault: &str, profile: &str, kind: DeliveryKind) {
    if let Some(batch) = DELIVERIES
        .lock()
        .await
        .remove(&((vault.to_owned(), profile.to_owned()), kind))
    {
        batch
            .cancelled
            .store(true, std::sync::atomic::Ordering::Release);
    }
}
pub(crate) async fn cancel_delivery(vault: &str) {
    DELIVERIES.lock().await.retain(|((owner, _), _), batch| {
        if owner == vault {
            batch
                .cancelled
                .store(true, std::sync::atomic::Ordering::Release);
            false
        } else {
            true
        }
    });
    let _locked = LOCKED_JOB.lock().await;
}

// Registration is independent of the database mutex, so the UI can cancel
// immediately while the browser is waiting for consent.
static ENROLLMENTS: once_cell::sync::Lazy<
    std::sync::Mutex<std::collections::HashMap<ProfileKey, tokio::sync::watch::Sender<bool>>>,
> = once_cell::sync::Lazy::new(Default::default);
struct EnrollmentGuard {
    key: ProfileKey,
    receiver: tokio::sync::watch::Receiver<bool>,
}
impl EnrollmentGuard {
    fn new(vault: &str, request: &str) -> Result<Self, String> {
        validate_profile_id(request)?;
        let key = (vault.to_owned(), request.to_owned());
        let (sender, receiver) = tokio::sync::watch::channel(false);
        let mut active = ENROLLMENTS.lock().map_err(|_| invalid())?;
        if active.contains_key(&key) {
            return Err(invalid());
        }
        active.insert(key.clone(), sender);
        Ok(Self { key, receiver })
    }
    async fn cancelled(&self) {
        let mut receiver = self.receiver.clone();
        if *receiver.borrow() {
            return;
        }
        let _ = receiver.wait_for(|cancelled| *cancelled).await;
    }
    fn check(&self) -> Result<(), String> {
        if *self.receiver.borrow() {
            Err("Configuration annulée".into())
        } else {
            Ok(())
        }
    }
}
impl Drop for EnrollmentGuard {
    fn drop(&mut self) {
        if let Ok(mut active) = ENROLLMENTS.lock() {
            active.remove(&self.key);
        }
    }
}
#[tauri::command]
pub async fn remote_sync_cancel(
    state: State<'_, AppState>,
    context: VaultContext,
    request_id: String,
) -> Result<(), String> {
    crate::vault::check_context(&state, &context, true).await?;
    let active = ENROLLMENTS.lock().map_err(|_| invalid())?;
    let sender = active
        .get(&(context.vault_id, request_id))
        .ok_or("L’opération est déjà terminée")?;
    sender
        .send(true)
        .map_err(|_| "L’opération est déjà terminée".into())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default)]
    profile_name: String,
    root: PathBuf,
    #[serde(default)]
    remote: Option<provider::Settings>,
    schedule_time: Option<String>,
    #[serde(default)]
    continuous: bool,
    require_reauth: bool,
    schedule_since: String,
}
impl Config {
    fn destination(&self) -> Destination {
        match &self.remote {
            Some(settings) => Destination::Direct {
                settings: settings.clone(),
            },
            None => Destination::Folder {
                root: self.root.clone(),
            },
        }
    }
}
#[derive(Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RemoteConfigure {
    #[zeroize(skip)]
    kind: provider::Kind,
    #[zeroize(skip)]
    #[serde(default)]
    config_file: PathBuf,
    #[zeroize(skip)]
    #[serde(default)]
    setup: Option<super::enrollment::Setup>,
    #[zeroize(skip)]
    remote: String,
    #[zeroize(skip)]
    prefix: String,
    #[zeroize(skip)]
    app_folder_confirmed: bool,
    config_password: String,
}
#[derive(Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Configure {
    #[zeroize(skip)]
    #[serde(default)]
    profile_id: Option<String>,
    #[zeroize(skip)]
    request_id: String,
    #[zeroize(skip)]
    profile_name: String,
    #[zeroize(skip)]
    #[serde(default)]
    root: PathBuf,
    #[zeroize(skip)]
    #[serde(default)]
    remote: Option<RemoteConfigure>,
    #[zeroize(skip)]
    schedule_time: Option<String>,
    #[zeroize(skip)]
    #[serde(default)]
    continuous: bool,
    #[zeroize(skip)]
    require_reauth: bool,
    password: String,
}
#[derive(Serialize)]
pub struct Status {
    profile_id: String,
    profile_name: String,
    root: Option<PathBuf>,
    remote: Option<provider::PublicSettings>,
    destination_id: Option<String>,
    schedule_time: Option<String>,
    schedule_since: Option<String>,
    continuous: bool,
    require_reauth: bool,
    busy: bool,
    last_success: Option<String>,
    last_error: Option<String>,
    last_scheduled_day: Option<String>,
}
#[derive(Serialize)]
pub struct StatusList {
    direct_supported: bool,
    destinations: Vec<Status>,
}
const LEGACY_PROFILE: &str = "00000000-0000-0000-0000-000000000001";
fn validate_profile_id(id: &str) -> Result<(), String> {
    if uuid::Uuid::parse_str(id).is_err() {
        return Err(invalid());
    }
    Ok(())
}
fn sql(_: sqlx::Error) -> String {
    "Stockage local de sauvegarde indisponible".into()
}
fn aad(vault: &str) -> String {
    format!("fluxlock/remote-backup/config/1/{vault}")
}
fn profile_aad(vault: &str, id: &str) -> String {
    format!("fluxlock/remote-backup/config/2/{vault}/{id}")
}
async fn initialize(db: &Database) -> Result<(), String> {
    let mut tx = db.pool.begin().await.map_err(sql)?;
    for query in [
        "CREATE TABLE IF NOT EXISTS remote_backup_profiles(id TEXT PRIMARY KEY, format INTEGER NOT NULL CHECK(format IN (1,2)), ciphertext TEXT NOT NULL, last_success TEXT, last_error TEXT, last_scheduled_day TEXT)",
        "CREATE TABLE IF NOT EXISTS remote_backup_seen(destination TEXT NOT NULL, name TEXT NOT NULL, PRIMARY KEY(destination,name))",
        "CREATE TABLE IF NOT EXISTS remote_incremental_state(scope TEXT PRIMARY KEY, marker TEXT NOT NULL)",
    ] { sqlx::query(query).execute(&mut *tx).await.map_err(sql)?; }
    let legacy: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='remote_backup_config')").fetch_one(&mut *tx).await.map_err(sql)?;
    if legacy {
        let columns: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('remote_backup_config')")
                .fetch_all(&mut *tx)
                .await
                .map_err(sql)?;
        let day = if columns.iter().any(|name| name == "last_scheduled_day") {
            "last_scheduled_day"
        } else {
            "NULL"
        };
        let query = format!("INSERT INTO remote_backup_profiles(id,format,ciphertext,last_success,last_error,last_scheduled_day) SELECT ?,1,ciphertext,last_success,last_error,{day} FROM remote_backup_config WHERE id=1");
        sqlx::query(&query)
            .bind(LEGACY_PROFILE)
            .execute(&mut *tx)
            .await
            .map_err(sql)?;
        sqlx::query("DROP TABLE remote_backup_config")
            .execute(&mut *tx)
            .await
            .map_err(sql)?;
    }
    tx.commit().await.map_err(sql)
}
// Track edits to vault records even when they do not produce P2P journal entries.
// Administrative logs and model-training state are captured with the next snapshot.
async fn content_revision(db: &Database) -> Result<i64, String> {
    sqlx::query("CREATE TABLE IF NOT EXISTS remote_backup_revision(id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL)").execute(&db.pool).await.map_err(sql)?;
    sqlx::query("INSERT OR IGNORE INTO remote_backup_revision VALUES(1,0)")
        .execute(&db.pool)
        .await
        .map_err(sql)?;
    for table in [
        "users",
        "passwords",
        "secure_files",
        "secure_keys",
        "file_shares",
        "payment_cards",
        "identity_documents",
        "passkeys",
        "totp_entries",
        "autofill_profiles",
        "secure_notes",
        "vault_folders",
        "imported_attachment_links",
        "sharing_identities",
    ] {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?)",
        )
        .bind(table)
        .fetch_one(&db.pool)
        .await
        .map_err(sql)?;
        if !exists {
            continue;
        }
        for event in ["INSERT", "UPDATE", "DELETE"] {
            let query = format!("CREATE TRIGGER IF NOT EXISTS remote_backup_revision_{table}_{event} AFTER {event} ON {table} BEGIN UPDATE remote_backup_revision SET revision=revision+1 WHERE id=1; END");
            sqlx::query(&query).execute(&db.pool).await.map_err(sql)?;
        }
    }
    sqlx::query_scalar("SELECT revision FROM remote_backup_revision WHERE id=1")
        .fetch_one(&db.pool)
        .await
        .map_err(sql)
}
fn decrypt_config(
    key: &SecureKey,
    vault: &str,
    id: &str,
    format: i64,
    cipher: &str,
) -> Result<Config, String> {
    validate_profile_id(id)?;
    let binding = match format {
        1 if id == LEGACY_PROFILE => aad(vault),
        2 => profile_aad(vault, id),
        _ => return Err(invalid()),
    };
    let json = key
        .use_key(|bytes| crate::crypto::decrypt_data_with_aad(cipher, bytes, binding.as_bytes()))
        .map(Zeroizing::new)
        .map_err(|_| "Configuration de sauvegarde distante illisible")?;
    serde_json::from_str(&json).map_err(|_| invalid())
}
async fn load(
    db: &Database,
    key: &SecureKey,
    vault: &str,
    profile: &str,
) -> Result<Option<Config>, String> {
    validate_profile_id(profile)?;
    initialize(db).await?;
    let row: Option<(i64, String)> =
        sqlx::query_as("SELECT format,ciphertext FROM remote_backup_profiles WHERE id=?")
            .bind(profile)
            .fetch_optional(&db.pool)
            .await
            .map_err(sql)?;
    row.map(|(format, cipher)| decrypt_config(key, vault, profile, format, &cipher))
        .transpose()
}
async fn save_config(
    db: &Database,
    key: &SecureKey,
    vault: &str,
    profile: &str,
    config: &Config,
    same_schedule: bool,
) -> Result<(), String> {
    let json = Zeroizing::new(serde_json::to_string(config).map_err(|_| invalid())?);
    let cipher = key
        .use_key(|bytes| {
            crate::crypto::encrypt_data_with_aad(
                &json,
                bytes,
                profile_aad(vault, profile).as_bytes(),
            )
        })
        .map_err(|_| invalid())?;
    sqlx::query("INSERT INTO remote_backup_profiles(id,format,ciphertext) VALUES(?,2,?) ON CONFLICT(id) DO UPDATE SET format=2,ciphertext=excluded.ciphertext,last_success=CASE WHEN ? THEN last_success ELSE NULL END,last_error=CASE WHEN ? THEN last_error ELSE NULL END,last_scheduled_day=CASE WHEN ? THEN last_scheduled_day ELSE NULL END")
        .bind(profile).bind(cipher).bind(same_schedule).bind(same_schedule).bind(same_schedule).execute(&db.pool).await.map_err(sql)?;
    Ok(())
}
async fn stored_profiles(
    db: &Database,
    key: &SecureKey,
    vault: &str,
) -> Result<
    Vec<(
        String,
        Config,
        Option<String>,
        Option<String>,
        Option<String>,
    )>,
    String,
> {
    initialize(db).await?;
    let rows: Vec<(String,i64,String,Option<String>,Option<String>,Option<String>)> = sqlx::query_as("SELECT id,format,ciphertext,last_success,last_error,last_scheduled_day FROM remote_backup_profiles ORDER BY id").fetch_all(&db.pool).await.map_err(sql)?;
    rows.into_iter()
        .map(|(id, format, cipher, success, error, day)| {
            let config = decrypt_config(key, vault, &id, format, &cipher)?;
            Ok((id, config, success, error, day))
        })
        .collect()
}
pub(crate) async fn credentials_for_restore(
    db: &Database,
    key: &SecureKey,
    vault: &str,
) -> Result<Vec<String>, String> {
    Ok(stored_profiles(db, key, vault)
        .await?
        .into_iter()
        .filter_map(|(_, config, _, _, _)| config.remote.map(|remote| remote.credential_id))
        .collect())
}
async fn current_db(state: &AppState) -> Result<Database, String> {
    let guard = state.db.lock().await;
    Ok(Database {
        pool: guard.as_ref().ok_or("Coffre indisponible")?.pool.clone(),
    })
}
async fn verify_password(db: &Database, user: i64, password: &str) -> Result<(), String> {
    let owner = db
        .get_user_by_id(user)
        .await
        .map_err(sql)?
        .ok_or("Compte absent")?;
    crate::crypto::verify_password(password, &owner.password_hash)
        .map_err(|_| "Mot de passe incorrect".into())
}
async fn check_allowed(state: &AppState) -> Result<(), String> {
    if *state.isolation_mode.lock().await {
        return Err("Mode isolation activé".into());
    }
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Coffre en lecture seule".into());
    }
    Ok(())
}
#[tauri::command]
pub async fn remote_sync_configure(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    context: VaultContext,
    mut request: Configure,
) -> Result<String, String> {
    use tauri_plugin_fs::FsExt;
    crate::vault::check_context(&state, &context, true).await?;
    let enrollment = EnrollmentGuard::new(&context.vault_id, &request.request_id)?;
    let profile = request
        .profile_id
        .clone()
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    validate_profile_id(&profile)?;
    let _job = start_job(&context.vault_id, &profile)?;
    let _guard = crate::vault::access(&state, &context).await?;
    check_allowed(&state).await?;
    if cfg!(mobile) && request.remote.is_some() {
        return Err("Les connecteurs directs sont disponibles sur ordinateur".into());
    }
    if let Some(time) = request.schedule_time.as_deref() {
        parse_time(time)?;
    }
    let user = crate::validate_session(&state).await?;
    let key = crate::get_or_fetch_vault_key(&state, user).await?;
    let database = current_db(&state).await?;
    let db = &database;
    verify_password(db, user, &request.password).await?;
    if request
        .remote
        .as_ref()
        .is_some_and(|r| !r.config_password.is_empty() && r.config_password == request.password)
    {
        return Err(
            "Le mot de passe de la connexion doit être indépendant du mot de passe maître".into(),
        );
    }
    request.password.zeroize();
    initialize(db).await?;
    if request.continuous {
        content_revision(db).await?;
    }
    let previous = load(db, &key, &context.vault_id, &profile).await?;
    if request.profile_id.is_some() && previous.is_none() {
        return Err("Destination introuvable".into());
    }
    let profile_name = request.profile_name.trim().to_owned();
    if profile_name.is_empty()
        || profile_name.len() > 128
        || profile_name.chars().any(char::is_control)
    {
        return Err("Indiquez un nom de destination valide".into());
    }
    enrollment.check()?;
    let mut new_credential = None;
    let mut managed_directory = None;
    let runtime =
        crate::transfer::content_sync::Runtime::new(&state, state.sync_activity.clone()).await?;
    let (root, remote) = if let Some(remote) = request.remote.as_mut() {
        if let Some(setup) = remote.setup.take() {
            let data = state
                .data_dir
                .lock()
                .await
                .clone()
                .ok_or("Coffre indisponible")?;
            let parent = data.join("remote-provider-config");
            crate::vault::private_directory(&parent)?;
            let directory = tempfile::tempdir_in(&parent).map_err(storage_error)?;
            let path = directory
                .path()
                .canonicalize()
                .map_err(storage_error)?
                .join("connection.conf");
            let settings = provider::Settings {
                kind: remote.kind,
                config_file: path.clone(),
                managed_config: Some(path.clone()),
                remote: "fluxlock".into(),
                prefix: remote.prefix.clone(),
                credential_id: uuid::Uuid::new_v4().to_string(),
                app_folder_confirmed: remote.app_folder_confirmed,
            };
            settings.validate()?;
            let password = tokio::select! {
                result = super::enrollment::enroll(&app, remote.kind, &setup, &path) => result?,
                _=runtime.watchdog()=>return Err("Enrôlement suspendu au verrouillage".into()),
                _=enrollment.cancelled()=>return Err("Configuration annulée".into()),
            };
            tokio::select! {
                result=async { provider::Rclone::authenticate(settings.clone(), Zeroizing::new(password.to_string())).await?.create_root().await }=>result?,
                _=runtime.watchdog()=>return Err("Configuration suspendue au verrouillage".into()),
                _=enrollment.cancelled()=>return Err("Configuration annulée".into()),
            }
            provider::store_password(&settings.credential_id, &password)?;
            new_credential = Some(settings.credential_id.clone());
            managed_directory = Some(directory);
            (PathBuf::new(), Some(settings))
        } else {
            let path = remote.config_file.canonicalize().map_err(storage_error)?;
            let old = previous.as_ref().and_then(|c| c.remote.as_ref());
            if let Some(data) = state.data_dir.lock().await.as_ref() {
                if path.starts_with(data.canonicalize().map_err(storage_error)?)
                    && !old.is_some_and(|c| c.config_file == path)
                {
                    return Err(
                        "Conservez la configuration cloud chiffrée en dehors des données du coffre"
                            .into(),
                    );
                }
            }
            if !app.fs_scope().is_allowed(&remote.config_file)
                && !old.is_some_and(|c| c.config_file == path)
            {
                return Err(
                    "Sélectionnez la configuration Rclone chiffrée avec le sélecteur système"
                        .into(),
                );
            }
            let same = old.is_some_and(|c| {
                c.kind == remote.kind
                    && c.config_file == path
                    && c.remote == remote.remote
                    && c.app_folder_confirmed == remote.app_folder_confirmed
            });
            let credential_id = if remote.config_password.is_empty() && same {
                old.ok_or_else(invalid)?.credential_id.clone()
            } else {
                uuid::Uuid::new_v4().to_string()
            };
            let managed_config = if remote.config_password.is_empty() && same {
                old.and_then(|c| c.managed_config.clone())
                    .ok_or("Sélectionnez de nouveau le fichier et son mot de passe")?
            } else {
                let data = state
                    .data_dir
                    .lock()
                    .await
                    .clone()
                    .ok_or("Coffre indisponible")?;
                let parent = data.join("remote-provider-config");
                crate::vault::private_directory(&parent)?;
                let directory = tempfile::tempdir_in(&parent).map_err(storage_error)?;
                let target = directory.path().join("connection.conf");
                let mut input = open_regular(&path)?.take(4 * 1024 * 1024 + 1);
                let mut output =
                    tempfile::NamedTempFile::new_in(directory.path()).map_err(storage_error)?;
                if std::io::copy(&mut input, &mut output).map_err(storage_error)? > 4 * 1024 * 1024
                {
                    return Err("Configuration cloud trop volumineuse".into());
                }
                output.as_file().sync_all().map_err(storage_error)?;
                output
                    .persist_noclobber(&target)
                    .map_err(|e| storage_error(e.error))?;
                managed_directory = Some(directory);
                target.canonicalize().map_err(storage_error)?
            };
            let settings = provider::Settings {
                kind: remote.kind,
                config_file: path,
                managed_config: Some(managed_config),
                remote: remote.remote.clone(),
                prefix: remote.prefix.clone(),
                credential_id: credential_id.clone(),
                app_folder_confirmed: remote.app_folder_confirmed,
            };
            if remote.config_password.is_empty() {
                if !same {
                    return Err("Mot de passe de configuration cloud requis".into());
                }
                tokio::select! {
                    result=async { provider::Rclone::open(settings.clone()).await?.create_root().await }=>result?,
                    _=runtime.watchdog()=>return Err("Configuration suspendue au verrouillage".into()),
                _=enrollment.cancelled()=>return Err("Configuration annulée".into()),
                }
            } else {
                let password = Zeroizing::new(std::mem::take(&mut remote.config_password));
                tokio::select! {
                    result=async {
                        provider::Rclone::authenticate(settings.clone(), Zeroizing::new(password.to_string()))
                            .await?.create_root().await
                    }=>result?,
                    _=runtime.watchdog()=>return Err("Configuration suspendue au verrouillage".into()),
                _=enrollment.cancelled()=>return Err("Configuration annulée".into()),
                }
                provider::store_password(&credential_id, &password)?;
                new_credential = Some(credential_id);
            }
            (PathBuf::new(), Some(settings))
        }
    } else {
        if !request.root.is_absolute()
            || (!app.fs_scope().is_allowed(&request.root)
                && !previous
                    .as_ref()
                    .is_some_and(|old| old.remote.is_none() && old.root == request.root))
        {
            return Err("Sélectionnez un dossier avec le sélecteur système".into());
        }
        let root = request.root.canonicalize().map_err(storage_error)?;
        Folder::open(root.clone())?;
        if let Some(data) = state.data_dir.lock().await.as_ref() {
            let data = data.canonicalize().map_err(storage_error)?;
            if root.starts_with(&data) || data.starts_with(&root) {
                return Err("Choisissez un dossier indépendant des données du coffre".into());
            }
        }
        (root, None)
    };
    let same_schedule = previous.as_ref().is_some_and(|old| {
        old.root == root && old.remote == remote && old.schedule_time == request.schedule_time
    });
    let same_automation = same_schedule
        && previous
            .as_ref()
            .is_some_and(|old| old.continuous == request.continuous);
    let schedule_since = previous
        .as_ref()
        .filter(|_| same_schedule)
        .map(|old| old.schedule_since.clone())
        .unwrap_or_else(|| chrono::Local::now().date_naive().to_string());
    let config = Config {
        profile_name,
        root,
        remote,
        schedule_time: request.schedule_time.clone(),
        continuous: request.continuous,
        require_reauth: request.require_reauth,
        schedule_since,
    };
    let result = async {
        let _commit = CONFIG_COMMIT.lock().await;
        enrollment.check()?;
        let identity = config.destination().identity()?;
        for (id, existing, _, _, _) in stored_profiles(db, &key, &context.vault_id).await? {
            if id != profile && existing.destination().identity()? == identity {
                return Err("Cette destination est déjà configurée".into());
            }
        }
        enrollment.check()?;
        save_config(
            db,
            &key,
            &context.vault_id,
            &profile,
            &config,
            same_schedule,
        )
        .await
    }
    .await;
    if let Err(error) = result {
        if let Some(id) = new_credential {
            let _ = provider::forget_password(&id);
        }
        return Err(error);
    }
    if let Some(directory) = managed_directory {
        let _ = directory.keep();
    }
    if !same_automation {
        cancel_profile_delivery(&context.vault_id, &profile).await;
    }
    if let Some(old) = previous.and_then(|c| c.remote) {
        if config
            .remote
            .as_ref()
            .is_none_or(|c| c.credential_id != old.credential_id)
        {
            provider::forget_password(&old.credential_id)?;
            if let Some(path) = old.managed_config {
                std::fs::remove_file(path).map_err(storage_error)?;
            }
        }
    }

    Ok(profile)
}
#[tauri::command]
pub async fn remote_sync_disable(
    state: State<'_, AppState>,
    context: VaultContext,
    password: String,
    profile_id: String,
) -> Result<(), String> {
    let password = Zeroizing::new(password);
    validate_profile_id(&profile_id)?;
    let _job = start_job(&context.vault_id, &profile_id)?;
    let _guard = crate::vault::access(&state, &context).await?;
    let user = crate::validate_session(&state).await?;
    let key = crate::get_or_fetch_vault_key(&state, user).await?;
    let database = current_db(&state).await?;
    let db = &database;
    verify_password(db, user, &password).await?;
    initialize(db).await?;
    let previous = load(db, &key, &context.vault_id, &profile_id)
        .await?
        .ok_or("Destination introuvable")?;
    sqlx::query("DELETE FROM remote_backup_profiles WHERE id=?")
        .bind(&profile_id)
        .execute(&db.pool)
        .await
        .map_err(sql)?;
    cancel_profile_delivery(&context.vault_id, &profile_id).await;
    if let Some(remote) = previous.remote {
        provider::forget_password(&remote.credential_id)?;
        if let Some(path) = remote.managed_config {
            std::fs::remove_file(path).map_err(storage_error)?;
        }
    }
    Ok(())
}
async fn status(state: &AppState, context: &VaultContext) -> Result<StatusList, String> {
    let _guard = crate::vault::access(state, context).await?;
    let user = crate::validate_session(state).await?;
    let key = crate::get_or_fetch_vault_key(state, user).await?;
    let db = current_db(state).await?;
    let mut destinations = Vec::new();
    for (id, config, last_success, last_error, last_scheduled_day) in
        stored_profiles(&db, &key, &context.vault_id).await?
    {
        let busy = job(&context.vault_id, &id)?.try_lock_owned().is_err();
        destinations.push(Status {
            profile_id: id,
            profile_name: if config.profile_name.is_empty() {
                "Sauvegarde existante".into()
            } else {
                config.profile_name.clone()
            },
            root: config.remote.is_none().then(|| config.root.clone()),
            remote: config.remote.as_ref().map(provider::PublicSettings::from),
            destination_id: Some(config.destination().identity()?),
            schedule_time: config.schedule_time,
            schedule_since: Some(config.schedule_since),
            continuous: config.continuous,
            require_reauth: config.require_reauth,
            busy,
            last_success,
            last_error,
            last_scheduled_day,
        });
    }
    Ok(StatusList {
        direct_supported: cfg!(desktop),
        destinations,
    })
}
#[tauri::command]
pub async fn remote_sync_status(
    state: State<'_, AppState>,
    context: VaultContext,
) -> Result<StatusList, String> {
    status(&state, &context).await
}

async fn prepare(
    db: &Database,
    key: &SecureKey,
    user: i64,
    files: &Path,
    spool: &Path,
    metadata: &envelope::Metadata,
) -> Result<PathBuf, String> {
    let owner = db
        .get_user_by_id(user)
        .await
        .map_err(sql)?
        .ok_or("Compte absent")?;
    let salt = base64::engine::general_purpose::STANDARD
        .decode(&owner.crypto_salt)
        .map_err(|_| invalid())?;
    let envelope = envelope::Envelope::new(key, &salt)?;
    let parent = spool.parent().ok_or_else(invalid)?;
    let staging = crate::sensitive_temp::SensitiveDir::new_in(parent).map_err(storage_error)?;
    let inner = crate::backup_manager::create_backup_for_vault(
        db,
        files,
        envelope.password.to_string(),
        &owner.username,
        staging.path(),
        None,
    )
    .await?;
    let mut input = crate::backup_stream::open_source(&inner).map_err(|_| invalid())?;
    let mut archive = tempfile::NamedTempFile::new_in(spool).map_err(storage_error)?;
    let metadata = metadata.with_size(input.metadata().map_err(storage_error)?.len())?;
    envelope.seal(&metadata, &mut input, &mut archive)?;
    drop(input);
    staging.clean().map_err(storage_error)?;
    archive.as_file().sync_all().map_err(storage_error)?;
    let name = archive_name(archive.path())?;
    let path = spool.join(name);
    archive
        .persist_noclobber(&path)
        .map_err(|e| storage_error(e.error))?;
    #[cfg(unix)]
    std::fs::File::open(spool)
        .and_then(|f| f.sync_all())
        .map_err(storage_error)?;
    Ok(path)
}
fn pending(spool: &Path) -> Result<Vec<PathBuf>, String> {
    let mut paths = Vec::new();
    for (index, entry) in std::fs::read_dir(spool).map_err(storage_error)?.enumerate() {
        if index >= MAX_OBJECTS {
            return Err(invalid());
        }
        let entry = entry.map_err(storage_error)?;
        if entry.file_name().to_str().is_some_and(valid_name) {
            if !entry.file_type().map_err(storage_error)?.is_file() {
                return Err(invalid());
            }
            paths.push(entry.path());
        }
    }
    Ok(paths)
}
async fn publish_pending(
    db: &Database,
    provider: &impl Storage,
    destination: &str,
    paths: Vec<PathBuf>,
) -> Result<Option<String>, String> {
    let warning = check_history(db, provider, destination).await?;
    for path in paths {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| valid_name(n))
            .ok_or_else(invalid)?
            .to_owned();
        provider.publish(path.clone(), name.clone()).await?;
        sqlx::query("INSERT OR IGNORE INTO remote_backup_seen VALUES(?,?)")
            .bind(destination)
            .bind(&name)
            .execute(&db.pool)
            .await
            .map_err(sql)?;
        std::fs::remove_file(path).map_err(storage_error)?;
    }
    Ok(warning)
}
async fn check_history(
    db: &Database,
    provider: &impl Storage,
    destination: &str,
) -> Result<Option<String>, String> {
    let available = provider.list().await?;
    let mut missing = false;
    let mut after = String::new();
    loop {
        let known:Vec<String>=sqlx::query_scalar("SELECT name FROM remote_backup_seen WHERE destination=? AND name>? ORDER BY name LIMIT 512")
            .bind(destination).bind(&after).fetch_all(&db.pool).await.map_err(sql)?;
        if known.is_empty() {
            break;
        }
        for name in known {
            if !available.contains(&name) {
                missing = true;
            }
            after = name;
        }
    }
    Ok(missing.then(|| {
        "Une ou plusieurs sauvegardes déjà déposées sont absentes du stockage distant".to_owned()
    }))
}
async fn cache_dir(
    db: &Database,
    key: &SecureKey,
    destination: &str,
    data: &Path,
    kind: &str,
) -> Result<PathBuf, String> {
    let instance: String = sqlx::query_scalar("SELECT instance_id FROM sync_schema WHERE id=1")
        .fetch_one(&db.pool)
        .await
        .map_err(sql)?;
    let scope = serde_json::to_vec(&(destination, instance, kind)).map_err(|_| invalid())?;
    let id = key.use_key(|bytes| {
        secure_vault_crypto::derive_key_hkdf(
            bytes,
            Some(&Sha256::digest(&scope)),
            b"fluxlock/remote-backup/1/pending",
            32,
        )
        .map(|k| hex::encode(k.expose_secret()))
        .map_err(|_| invalid())
    })?;
    let parent = data.join(kind);
    crate::vault::private_directory(&parent)?;
    let path = parent.join(id);
    crate::vault::private_directory(&path)?;
    path.canonicalize().map_err(storage_error)
}

async fn run_continuous(
    state: &AppState,
    context: VaultContext,
    profile: &str,
    inspect_history: bool,
) -> Result<(), String> {
    let _job = start_job(&context.vault_id, profile)?;
    let _guard = crate::vault::access(state, &context).await?;
    check_allowed(state).await?;
    let user = crate::validate_session(state).await?;
    let key = crate::get_or_fetch_vault_key(state, user).await?;
    let runtime =
        crate::transfer::content_sync::Runtime::new(state, state.sync_activity.clone()).await?;
    let database = current_db(state).await?;
    let db = &database;
    let config = load(db, &key, &context.vault_id, profile)
        .await?
        .ok_or("Sauvegarde distante non configurée")?;
    if !config.continuous {
        return Ok(());
    }
    let owner = db
        .get_user_by_id(user)
        .await
        .map_err(sql)?
        .ok_or("Compte absent")?;
    let salt = base64::engine::general_purpose::STANDARD
        .decode(&owner.crypto_salt)
        .map_err(|_| invalid())?;
    let data = state
        .data_dir
        .lock()
        .await
        .clone()
        .ok_or("Coffre indisponible")?;
    let destination = config.destination();
    let destination_id = destination.identity()?;
    let cache = cache_dir(db, &key, &destination_id, &data, "remote-incremental-cache").await?;
    let scope = cache
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(invalid)?
        .to_owned();
    let (seq,count,processed,prepared):(i64,i64,i64,i64)=
        sqlx::query_as("SELECT coalesce(max(id),0),count(*),coalesce(sum(processed),0),coalesce(sum(wire_version),0) FROM sync_oplog WHERE user_id=?")
            .bind(user)
            .fetch_one(&db.pool)
            .await
            .map_err(sql)?;
    let identity = Zeroizing::new(
        serde_json::to_vec(&(
            &owner.username,
            &owner.email,
            &owner.password_hash,
            &owner.crypto_salt,
            &owner.totp_secret,
            &owner.totp_enabled,
            &owner.backup_codes,
        ))
        .map_err(|_| invalid())?,
    );
    let revision = content_revision(db).await?;
    let marker = format!(
        "{revision}:{seq}:{count}:{processed}:{prepared}:{}",
        hex::encode(Sha256::digest(&*identity))
    );
    let previous: Option<String> =
        sqlx::query_scalar("SELECT marker FROM remote_incremental_state WHERE scope=?")
            .bind(&scope)
            .fetch_optional(&db.pool)
            .await
            .map_err(sql)?;
    let db = Database {
        pool: db.pool.clone(),
    };
    let prepare = async {
        if previous.as_deref() != Some(marker.as_str()) {
            incremental::build(&db, &key, user, &runtime.files, &cache).await?;
            sqlx::query("INSERT INTO remote_incremental_state VALUES(?,?) ON CONFLICT(scope) DO UPDATE SET marker=excluded.marker")
                .bind(&scope).bind(&marker).execute(&db.pool).await.map_err(sql)?;
        }
        pending(&cache)
    };
    let prepared = tokio::select! {result=prepare=>result,_=runtime.watchdog()=>Err("Sauvegarde incrémentale reportée".into())};
    let plan = async {
        let paths = prepared?;
        let mut plans = Vec::new();
        for path in paths {
            plans.push(incremental::prepare_delivery(&cache, &path, &key, &salt).await?);
        }
        Ok::<_, String>(std::sync::Arc::new(DeliveryBatch {
            destination: destination.clone(),
            plans,
            full: Vec::new(),
            cancelled: std::sync::atomic::AtomicBool::new(false),
        }))
    };
    let delivery = tokio::select! {
        result=plan=>result,
        _=runtime.watchdog()=>Err("Préparation du dépôt suspendue au verrouillage".into()),
    };
    if let Ok(batch) = &delivery {
        if !batch.plans.is_empty() {
            DELIVERIES.lock().await.insert(
                (
                    (context.vault_id.clone(), profile.to_owned()),
                    DeliveryKind::Incremental,
                ),
                batch.clone(),
            );
        }
    }
    drop(database);
    let operation = async {
        let batch = delivery?;
        if batch.plans.is_empty() && !inspect_history {
            return Ok(None);
        }
        check_allowed(state).await?;
        let provider = batch.destination.open().await?;
        if batch.plans.is_empty() {
            let warning = check_history(&db, &provider, &destination_id).await?;
            sqlx::query("UPDATE remote_backup_profiles SET last_error=? WHERE id=?")
                .bind(warning)
                .bind(profile)
                .execute(&db.pool)
                .await
                .map_err(sql)?;
            return Ok(None);
        }
        for plan in &batch.plans {
            plan.publish_blocks(&provider, Some(&key)).await?;
        }
        let paths = batch
            .plans
            .iter()
            .map(|plan| plan.manifest.clone())
            .collect();
        let warning = publish_pending(&db, &provider, &destination_id, paths).await?;
        finish_delivery(&context.vault_id, profile, DeliveryKind::Incremental).await;
        Ok::<_, String>(Some(warning))
    };
    let result = tokio::select! {
        r=tokio::time::timeout(Duration::from_secs(30*60),operation)=>r.map_err(|_|"Délai incrémental dépassé ; reprise prévue".to_owned()).and_then(|r|r),
        _=runtime.watchdog()=>Err("Sauvegarde incrémentale suspendue au verrouillage".into()),
    };
    drop(key);
    match result {
        Ok(Some(warning)) => {
            sqlx::query("UPDATE remote_backup_profiles SET last_success=?,last_error=? WHERE id=?")
                .bind(chrono::Utc::now().to_rfc3339())
                .bind(warning)
                .bind(profile)
                .execute(&db.pool)
                .await
                .map_err(sql)?;
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(error) => {
            sqlx::query("UPDATE remote_backup_profiles SET last_error=? WHERE id=?")
                .bind("Sauvegarde incrémentale interrompue ; reprise automatique")
                .bind(profile)
                .execute(&db.pool)
                .await
                .map_err(sql)?;
            Err(error)
        }
    }
}

async fn run(
    state: &AppState,
    context: VaultContext,
    profile: &str,
    manual: bool,
    password: Option<String>,
    label: Option<String>,
    scheduled_day: Option<String>,
) -> Result<(), String> {
    let metadata = envelope::Metadata::new(label.as_deref().or(if manual {
        Some("Sauvegarde manuelle")
    } else {
        Some("Sauvegarde complète quotidienne")
    }))?;
    let password = password.map(Zeroizing::new);
    let _job = start_job(&context.vault_id, profile)?;
    let _guard = crate::vault::access(state, &context).await?;
    check_allowed(state).await?;
    let user = crate::validate_session(state).await?;
    let key = crate::get_or_fetch_vault_key(state, user).await?;
    let runtime =
        crate::transfer::content_sync::Runtime::new(state, state.sync_activity.clone()).await?;
    let database = current_db(state).await?;
    let db = &database;
    let config = load(db, &key, &context.vault_id, profile)
        .await?
        .ok_or("Sauvegarde distante non configurée")?;
    if manual && config.require_reauth {
        verify_password(
            db,
            user,
            password
                .as_deref()
                .map(String::as_str)
                .ok_or("Réauthentification requise")?,
        )
        .await?;
    }
    if !manual && (config.schedule_time.is_none() || scheduled_day.is_none()) {
        return Ok(());
    }
    drop(password);
    let db = Database {
        pool: db.pool.clone(),
    };
    let data = state
        .data_dir
        .lock()
        .await
        .clone()
        .ok_or("Coffre indisponible")?;
    let destination = config.destination();
    let destination_id = destination.identity()?;
    let spool = cache_dir(&db, &key, &destination_id, &data, "remote-backup-pending").await?;
    let preparation = async {
        crate::vault::private_directory(&spool)?;
        let mut paths = pending(&spool)?;
        let mut current_day_pending = false;
        if let Some(day) = scheduled_day.as_deref() {
            let cutoff = chrono::NaiveDate::parse_from_str(day, "%Y-%m-%d")
                .map_err(|_| invalid())?
                .and_time(parse_time(
                    config.schedule_time.as_deref().ok_or_else(invalid)?,
                )?);
            let owner = db
                .get_user_by_id(user)
                .await
                .map_err(sql)?
                .ok_or("Compte absent")?;
            let salt = base64::engine::general_purpose::STANDARD
                .decode(&owner.crypto_salt)
                .map_err(|_| invalid())?;
            for path in &paths {
                let mut prefix = Vec::new();
                open_regular(path)?
                    .take(envelope::PREFIX_MAX as u64)
                    .read_to_end(&mut prefix)
                    .map_err(storage_error)?;
                if let Some(metadata) =
                    envelope::Envelope::listing(&mut prefix.as_slice(), &key, &salt)?
                {
                    current_day_pending |= scheduled_archive_covers(&metadata, cutoff)?;
                }
            }
        }
        if paths.is_empty() || manual || (scheduled_day.is_some() && !current_day_pending) {
            paths.push(prepare(&db, &key, user, &runtime.files, &spool, &metadata).await?);
        }
        Ok::<_, String>(paths)
    };
    let prepared = tokio::select! {
        result=preparation=>result,
        _=runtime.watchdog()=>Err("Sauvegarde reportée au prochain déverrouillage".into()),
    };
    drop(key);
    drop(database);
    let result = match prepared {
        Ok(paths) => {
            DELIVERIES.lock().await.insert(
                (
                    (context.vault_id.clone(), profile.to_owned()),
                    DeliveryKind::Complete,
                ),
                std::sync::Arc::new(DeliveryBatch {
                    destination: destination.clone(),
                    plans: Vec::new(),
                    full: paths.clone(),
                    cancelled: std::sync::atomic::AtomicBool::new(false),
                }),
            );
            let upload = async {
                check_allowed(state).await?;
                let provider = destination.open().await?;
                publish_pending(&db, &provider, &destination_id, paths).await
            };
            tokio::select! {
                r=tokio::time::timeout(Duration::from_secs(30*60),upload)=>r.map_err(|_|"Délai dépassé ; archive conservée pour réessai".to_owned()).and_then(|r|r),
                _=runtime.watchdog()=>Err("Sauvegarde reportée au prochain déverrouillage".into()),
            }
        }
        Err(error) => Err(error),
    };
    match result {
        Ok(warning) => {
            finish_delivery(&context.vault_id, profile, DeliveryKind::Complete).await;
            sqlx::query("UPDATE remote_backup_profiles SET last_success=?,last_error=?,last_scheduled_day=coalesce(?,last_scheduled_day) WHERE id=?")
                .bind(chrono::Utc::now().to_rfc3339())
                .bind(warning)
                .bind(&scheduled_day)
                .bind(profile)
                .execute(&db.pool)
                .await
                .map_err(sql)?;
            Ok(())
        }
        Err(error) => {
            sqlx::query("UPDATE remote_backup_profiles SET last_error=? WHERE id=?")
                .bind("La dernière sauvegarde distante a échoué ou a été interrompue")
                .bind(profile)
                .execute(&db.pool)
                .await
                .map_err(sql)?;
            Err(error)
        }
    }
}
#[tauri::command]
pub async fn remote_sync_run(
    state: State<'_, AppState>,
    context: VaultContext,
    password: Option<String>,
    label: Option<String>,
    profile_id: String,
) -> Result<(), String> {
    validate_profile_id(&profile_id)?;
    run(&state, context, &profile_id, true, password, label, None).await
}

fn parse_time(value: &str) -> Result<chrono::NaiveTime, String> {
    if value.len() != 5 {
        return Err("Heure invalide : utilisez HH:MM".into());
    }
    chrono::NaiveTime::parse_from_str(value, "%H:%M")
        .map_err(|_| "Heure invalide : utilisez HH:MM".into())
}
fn due_day(
    now: chrono::NaiveDateTime,
    time: &str,
    since: &str,
    last: Option<&str>,
) -> Result<Option<String>, String> {
    let time = parse_time(time)?;
    let since = chrono::NaiveDate::parse_from_str(since, "%Y-%m-%d").map_err(|_| invalid())?;
    let date = if now.time() >= time {
        now.date()
    } else {
        now.date().pred_opt().ok_or_else(invalid)?
    };
    let day = date.to_string();
    if date < since || last.is_some_and(|last| last >= day.as_str()) {
        return Ok(None);
    }
    Ok(Some(day))
}
fn scheduled_archive_covers(
    metadata: &envelope::Metadata,
    cutoff: chrono::NaiveDateTime,
) -> Result<bool, String> {
    let created_at = chrono::DateTime::parse_from_rfc3339(&metadata.created_at)
        .map_err(|_| invalid())?
        .with_timezone(&chrono::Local)
        .naive_local();
    Ok(created_at >= cutoff
        && matches!(
            metadata.label.as_str(),
            "Sauvegarde complète quotidienne" | "Sauvegarde automatique"
        ))
}
async fn deliver_locked(state: &AppState, vault: &str, profile: &str) -> Result<(), String> {
    if *state.isolation_mode.lock().await {
        return Ok(());
    }
    let _job = start_job(vault, profile)?;
    let _locked = LOCKED_JOB.lock().await;
    let mut failure = None;
    for kind in [DeliveryKind::Complete, DeliveryKind::Incremental] {
        let batch = DELIVERIES
            .lock()
            .await
            .get(&((vault.to_owned(), profile.to_owned()), kind))
            .cloned();
        if let Some(batch) = batch {
            match deliver_locked_batch(state, &batch).await {
                Ok(()) => finish_delivery(vault, profile, kind).await,
                Err(error) => {
                    failure.get_or_insert(error);
                }
            }
        }
    }
    failure.map_or(Ok(()), Err)
}
async fn deliver_locked_batch(state: &AppState, batch: &DeliveryBatch) -> Result<(), String> {
    let operation = async {
        check_allowed(state).await?;
        let provider = batch.destination.open().await?;
        for plan in &batch.plans {
            check_allowed(state).await?;
            plan.publish(&provider).await?;
        }
        for path in &batch.full {
            check_allowed(state).await?;
            if !path.exists() {
                continue;
            }
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| valid_name(n))
                .ok_or_else(invalid)?;
            provider.publish(path.clone(), name.to_owned()).await?;
        }
        Ok::<_, String>(())
    };
    let isolation = async {
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if check_allowed(state).await.is_err()
                || batch.cancelled.load(std::sync::atomic::Ordering::Acquire)
            {
                break;
            }
        }
    };
    tokio::select! {
        r=tokio::time::timeout(Duration::from_secs(300),operation)=>r.map_err(|_|"Délai de dépôt dépassé".to_owned())??,
        _=isolation=>return Err("Mode isolation activé".into()),
    }
    // The local encrypted manifest remains pending until the next authenticated
    // run records the receipt, so a crash or vault switch cannot lose it.
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum AutomaticJob {
    Complete(String),
    Incremental,
}
fn next_automatic_job(
    status: &Status,
    now: chrono::NaiveDateTime,
    last_attempt: Option<&(String, Instant)>,
    incremental_ready: bool,
) -> Result<Option<AutomaticJob>, String> {
    if let (Some(time), Some(since)) = (&status.schedule_time, &status.schedule_since) {
        if let Some(day) = due_day(now, time, since, status.last_scheduled_day.as_deref())? {
            if !last_attempt.is_some_and(|(last, time)| {
                last == &day && time.elapsed() < Duration::from_secs(60)
            }) {
                return Ok(Some(AutomaticJob::Complete(day)));
            }
        }
    }
    Ok((status.continuous && incremental_ready).then_some(AutomaticJob::Incremental))
}

pub(crate) async fn boot(app: tauri::AppHandle) {
    let state = app.state::<AppState>();
    let mut attempts = std::collections::HashMap::<ProfileKey, (String, Instant)>::new();
    let mut failures = std::collections::HashMap::<ProfileKey, Instant>::new();
    let mut histories = std::collections::HashMap::<ProfileKey, Instant>::new();
    let mut running = std::collections::HashMap::<
        ProfileKey,
        (
            Option<String>,
            bool,
            tokio::task::JoinHandle<Result<(), String>>,
        ),
    >::new();
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let finished: Vec<_> = running
            .iter()
            .filter(|(_, (_, _, task))| task.is_finished())
            .map(|(key, _)| key.clone())
            .collect();
        for key in finished {
            if let Some((scheduled_day, history, task)) = running.remove(&key) {
                let success = matches!(task.await, Ok(Ok(())));
                if let Some(day) = scheduled_day {
                    if success {
                        attempts.remove(&key);
                    } else {
                        attempts.insert(key, (day, Instant::now()));
                    }
                } else if success {
                    failures.remove(&key);
                    if history {
                        histories.insert(key, Instant::now());
                    }
                } else {
                    failures.insert(key, Instant::now());
                }
            }
        }
        if *state.isolation_mode.lock().await {
            continue;
        }
        let vault_id = state
            .vault_session
            .lock()
            .await
            .as_ref()
            .map(|s| s.vault_id.clone());
        let Some(vault_id) = vault_id else {
            let selected = state
                .selected_vault
                .lock()
                .await
                .as_ref()
                .map(|v| v.descriptor.id.clone());
            let keys: BTreeSet<_> = DELIVERIES
                .lock()
                .await
                .keys()
                .map(|(profile, _)| profile)
                .filter(|(vault, _)| Some(vault) == selected.as_ref())
                .cloned()
                .collect();
            for key in keys {
                if running.contains_key(&key)
                    || failures
                        .get(&key)
                        .is_some_and(|time| time.elapsed() < Duration::from_secs(30))
                {
                    continue;
                }
                let (vault, profile) = key.clone();
                let state = state.inner().clone();
                running.insert(
                    key,
                    (
                        None,
                        false,
                        tokio::spawn(async move { deliver_locked(&state, &vault, &profile).await }),
                    ),
                );
            }
            continue;
        };
        let token = state.session_token.lock().await.clone();
        if token.is_none() {
            continue;
        }
        let context = VaultContext {
            vault_id: vault_id.clone(),
            token,
        };
        let Ok(list) = status(&state, &context).await else {
            continue;
        };
        let present: BTreeSet<_> = list
            .destinations
            .iter()
            .map(|profile| profile.profile_id.clone())
            .collect();
        attempts.retain(|(v, p), _| v != &vault_id || present.contains(p));
        failures.retain(|(v, p), _| v != &vault_id || present.contains(p));
        histories.retain(|(v, p), _| v != &vault_id || present.contains(p));
        for status in list.destinations {
            let profile = status.profile_id.clone();
            let key = (vault_id.clone(), profile.clone());
            if status.busy || running.contains_key(&key) {
                continue;
            }
            let incremental_ready = !failures
                .get(&key)
                .is_some_and(|time| time.elapsed() < Duration::from_secs(30));
            let Ok(Some(work)) = next_automatic_job(
                &status,
                chrono::Local::now().naive_local(),
                attempts.get(&key),
                incremental_ready,
            ) else {
                continue;
            };
            if work == AutomaticJob::Incremental {
                let history = !histories
                    .get(&key)
                    .is_some_and(|time| time.elapsed() < Duration::from_secs(60));
                let state = state.inner().clone();
                let context = context.clone();
                running.insert(
                    key,
                    (
                        None,
                        history,
                        tokio::spawn(async move {
                            run_continuous(&state, context, &profile, history).await
                        }),
                    ),
                );
            } else if let AutomaticJob::Complete(day) = work {
                let state = state.inner().clone();
                let context = context.clone();
                running.insert(
                    key,
                    (
                        Some(day.clone()),
                        false,
                        tokio::spawn(async move {
                            run(&state, context, &profile, false, None, None, Some(day)).await
                        }),
                    ),
                );
            }
        }
    }
}

#[derive(Serialize)]
pub struct RemoteArchive {
    name: String,
    label: Option<String>,
    created_at: Option<String>,
    kind: Option<&'static str>,
}

#[tauri::command]
pub async fn remote_backup_list(
    state: State<'_, AppState>,
    context: VaultContext,
    source_password: Option<String>,
    profile_id: String,
) -> Result<Vec<RemoteArchive>, String> {
    validate_profile_id(&profile_id)?;
    let source_password = source_password.map(Zeroizing::new);
    let _job = start_job(&context.vault_id, &profile_id)?;
    let _guard = crate::vault::access(&state, &context).await?;
    if *state.isolation_mode.lock().await {
        return Err("Mode isolation activé".into());
    }
    let user = crate::validate_session(&state).await?;
    let key = crate::get_or_fetch_vault_key(&state, user).await?;
    let runtime =
        crate::transfer::content_sync::Runtime::new(&state, state.sync_activity.clone()).await?;
    let (config, salt) = {
        let database = state.db.lock().await;
        let db = database.as_ref().ok_or("Coffre indisponible")?;
        let config = load(db, &key, &context.vault_id, &profile_id)
            .await?
            .ok_or("Sauvegarde distante non configurée")?;
        let owner = db
            .get_user_by_id(user)
            .await
            .map_err(sql)?
            .ok_or("Compte absent")?;
        let salt = base64::engine::general_purpose::STANDARD
            .decode(&owner.crypto_salt)
            .map_err(|_| invalid())?;
        (config, salt)
    };
    let operation = async {
        let folder = config.destination().open().await?;
        let names = folder.list().await?;
        let mut rows = Vec::new();
        let mut recovery_keys: std::collections::BTreeMap<[u8; 32], Vec<SecureKey>> =
            std::collections::BTreeMap::new();
        for name in names {
            let prefix = folder.read_prefix(&name, envelope::PREFIX_MAX).await?;
            let metadata = if let Some(password) = source_password.as_ref() {
                let source_salt = match envelope::Envelope::source_salt(&prefix) {
                    Ok(salt) => salt,
                    Err(_) => continue,
                };
                if !recovery_keys.contains_key(&source_salt) {
                    if recovery_keys.len() >= 32 {
                        return Err(
                            "Trop de coffres différents dans ce dépôt ; utilisez un dossier dédié"
                                .into(),
                        );
                    }
                    let mut keys = Vec::new();
                    for profile in crate::crypto::supported_argon2_profiles() {
                        keys.push(
                            crate::crypto::derive_key_with_config(password, &source_salt, &profile)
                                .map_err(|_| invalid())?,
                        );
                    }
                    recovery_keys.insert(source_salt, keys);
                }
                let mut result = None;
                for candidate in recovery_keys.get(&source_salt).ok_or_else(invalid)? {
                    if let Ok(Some(metadata)) =
                        envelope::Envelope::listing(&mut prefix.as_slice(), candidate, &source_salt)
                    {
                        result = Some(metadata);
                        break;
                    }
                }
                match result {
                    Some(metadata) => Ok(Some(metadata)),
                    None => continue,
                }
            } else {
                envelope::Envelope::listing(&mut prefix.as_slice(), &key, &salt)
            };
            match metadata {
                Ok(Some(metadata)) => rows.push(RemoteArchive {
                    name,
                    label: Some(metadata.label),
                    created_at: Some(metadata.created_at),
                    kind: Some(if prefix.starts_with(envelope::INCREMENTAL_MAGIC) {
                        "incremental"
                    } else {
                        "full"
                    }),
                }),
                Ok(None) => continue,
                Err(_) => rows.push(RemoteArchive {
                    name,
                    label: None,
                    created_at: None,
                    kind: None,
                }),
            }
        }
        rows.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(rows)
    };
    tokio::select! {
        result=tokio::time::timeout(Duration::from_secs(120),operation)=>result.map_err(|_|"Délai de lecture des archives dépassé".to_owned()).and_then(|r|r),
        _=runtime.watchdog()=>Err("Lecture suspendue au verrouillage".into()),
    }
}
#[tauri::command]
pub async fn remote_backup_import(
    state: State<'_, AppState>,
    context: VaultContext,
    name: String,
    source_password: Option<String>,
    profile_id: String,
) -> Result<String, String> {
    validate_profile_id(&profile_id)?;
    let source_password = source_password.map(Zeroizing::new);
    let _job = start_job(&context.vault_id, &profile_id)?;
    let _guard = crate::vault::access(&state, &context).await?;
    check_allowed(&state).await?;
    if !valid_name(&name) {
        return Err(invalid());
    }
    let user = crate::validate_session(&state).await?;
    let key = crate::get_or_fetch_vault_key(&state, user).await?;
    let runtime =
        crate::transfer::content_sync::Runtime::new(&state, state.sync_activity.clone()).await?;
    let (config, salt) = {
        let database = state.db.lock().await;
        let db = database.as_ref().ok_or("Coffre indisponible")?;
        let config = load(db, &key, &context.vault_id, &profile_id)
            .await?
            .ok_or("Sauvegarde distante non configurée")?;
        let owner = db
            .get_user_by_id(user)
            .await
            .map_err(sql)?
            .ok_or("Compte absent")?;
        let salt = base64::engine::general_purpose::STANDARD
            .decode(&owner.crypto_salt)
            .map_err(|_| invalid())?;
        (config, salt)
    };
    let (folder, prefix) = tokio::select! {
        result=tokio::time::timeout(Duration::from_secs(180), async {
            let folder = config.destination().open().await?;
            let prefix = folder.read_prefix(&name, envelope::PREFIX_MAX).await?;
            Ok::<_, String>((folder, prefix))
        })=>result.map_err(|_|"Délai de lecture de l’archive dépassé".to_owned())??,
        _=runtime.watchdog()=>return Err("Lecture suspendue au verrouillage".into()),
    };
    let (archive_key, archive_salt) = if let Some(password) = source_password {
        let source_salt = envelope::Envelope::source_salt(&prefix)?;
        let (_, source_key) = envelope::Envelope::recover(&mut prefix.as_slice(), &password)?;
        (source_key, source_salt.to_vec())
    } else {
        (key, salt)
    };
    let metadata =
        envelope::Envelope::listing(&mut prefix.as_slice(), &archive_key, &archive_salt)?
            .ok_or("Archive appartenant à un autre coffre")?;
    let expected = metadata.encrypted_size()?;
    let directory = crate::commands::backup::resolve_backup_dir(&state).await?;
    std::fs::create_dir_all(&directory).map_err(storage_error)?;
    let directory = directory.canonicalize().map_err(storage_error)?;
    let path = directory.join(&name);
    let staged = tempfile::tempdir_in(&directory).map_err(storage_error)?;
    let staged_path = staged.path().join(&name);
    let download = async {
        folder
            .download(&name, staged_path.clone(), expected)
            .await?;
        if incremental::is_incremental(&staged_path)? {
            incremental::import_blocks(
                &folder,
                &directory,
                &staged_path,
                &archive_key,
                &archive_salt,
            )
            .await?;
        }
        Folder::open(directory)?.publish(staged_path, name).await
    };
    tokio::select! {
        result=tokio::time::timeout(Duration::from_secs(30*60),download)=>result.map_err(|_|"Délai de téléchargement dépassé".to_owned()).and_then(|r|r)?,
        _=runtime.watchdog()=>return Err("Téléchargement suspendu au verrouillage".into()),
    }

    Ok(path.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn migrates_legacy_destination_and_keeps_multiple_profiles_isolated() {
        let directory = tempfile::tempdir().unwrap();
        let db = Database::new(&directory.path().join("multi.db"))
            .await
            .unwrap();
        db.initialize().await.unwrap();
        let key = SecureKey::from_slice(&[33; 32]);
        let vault = "fixture-vault";
        sqlx::query("CREATE TABLE remote_backup_config(id INTEGER PRIMARY KEY CHECK(id=1), ciphertext TEXT NOT NULL, last_success TEXT, last_error TEXT, last_scheduled_day TEXT)").execute(&db.pool).await.unwrap();
        let mut config = Config {
            profile_name: "".into(),
            root: directory.path().join("one"),
            remote: None,
            schedule_time: Some("19:00".into()),
            continuous: false,
            require_reauth: true,
            schedule_since: "2026-12-19".into(),
        };
        let cipher = key
            .use_key(|bytes| {
                crate::crypto::encrypt_data_with_aad(
                    &serde_json::to_string(&config).unwrap(),
                    bytes,
                    aad(vault).as_bytes(),
                )
            })
            .unwrap();
        sqlx::query(
            "INSERT INTO remote_backup_config VALUES(1,?,'previous success',NULL,'2026-12-19')",
        )
        .bind(cipher)
        .execute(&db.pool)
        .await
        .unwrap();
        let mut migrated = load(&db, &key, vault, LEGACY_PROFILE)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(migrated.root, config.root);
        migrated.continuous = true;
        save_config(&db, &key, vault, LEGACY_PROFILE, &migrated, true)
            .await
            .unwrap();
        let combined = load(&db, &key, vault, LEGACY_PROFILE)
            .await
            .unwrap()
            .unwrap();
        assert!(combined.continuous);
        assert_eq!(combined.schedule_time.as_deref(), Some("19:00"));
        let id = uuid::Uuid::new_v4().to_string();
        config.profile_name = "Second destination".into();
        config.root = directory.path().join("two");
        config.schedule_time = None;
        config.continuous = true;
        save_config(&db, &key, vault, &id, &config, false)
            .await
            .unwrap();
        let all = stored_profiles(&db, &key, vault).await.unwrap();
        assert_eq!(all.len(), 2);
        let old = all.iter().find(|row| row.0 == LEGACY_PROFILE).unwrap();
        assert_eq!(old.2.as_deref(), Some("previous success"));
        assert_eq!(old.4.as_deref(), Some("2026-12-19"));
        assert!(
            load(&db, &key, vault, &id)
                .await
                .unwrap()
                .unwrap()
                .continuous
        );
        let cipher: String =
            sqlx::query_scalar("SELECT ciphertext FROM remote_backup_profiles WHERE id=?")
                .bind(&id)
                .fetch_one(&db.pool)
                .await
                .unwrap();
        assert!(decrypt_config(&key, vault, LEGACY_PROFILE, 2, &cipher).is_err());
        sqlx::query("DELETE FROM remote_backup_profiles WHERE id=?")
            .bind(&id)
            .execute(&db.pool)
            .await
            .unwrap();
        assert_eq!(stored_profiles(&db, &key, vault).await.unwrap().len(), 1);
    }
    #[tokio::test]
    async fn provider_jobs_are_independent_and_enrollment_can_be_cancelled() {
        let one = uuid::Uuid::new_v4().to_string();
        let two = uuid::Uuid::new_v4().to_string();
        let _first = start_job("fixture", &one).unwrap();
        assert!(start_job("fixture", &one).is_err());
        let _second = start_job("fixture", &two).unwrap();
        let registration = EnrollmentGuard::new("fixture", &one).unwrap();
        let sender = ENROLLMENTS
            .lock()
            .unwrap()
            .get(&("fixture".into(), one.clone()))
            .unwrap()
            .clone();
        sender.send(true).unwrap();
        tokio::time::timeout(Duration::from_millis(100), registration.cancelled())
            .await
            .unwrap();
        assert!(registration.check().is_err());
        drop(registration);
        assert!(!ENROLLMENTS
            .lock()
            .unwrap()
            .contains_key(&("fixture".into(), one)));
    }
    #[test]
    fn daily_schedule_catches_up_once_after_unlock_and_handles_day_boundaries() {
        let parse = |s: &str| chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M").unwrap();
        assert_eq!(
            due_day(parse("2026-12-19 08:00"), "09:00", "2026-12-19", None).unwrap(),
            None
        );
        assert_eq!(
            due_day(parse("2026-12-19 15:00"), "09:00", "2026-12-19", None).unwrap(),
            Some("2026-12-19".into())
        );
        assert_eq!(
            due_day(parse("2026-12-20 08:00"), "09:00", "2026-12-19", None).unwrap(),
            Some("2026-12-19".into())
        );
        assert_eq!(
            due_day(
                parse("2026-12-20 08:00"),
                "09:00",
                "2026-12-19",
                Some("2026-12-19")
            )
            .unwrap(),
            None
        );
        assert!(due_day(parse("2026-12-20 08:00"), "25:00", "2026-12-19", None).is_err());
    }
    #[test]
    fn combined_modes_prioritize_due_complete_backup_and_resume_incremental_between_retries() {
        let parse = |s: &str| chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M").unwrap();
        let mut status = Status {
            profile_id: LEGACY_PROFILE.into(),
            profile_name: "fixture".into(),
            root: None,
            remote: None,
            destination_id: None,
            schedule_time: Some("09:00".into()),
            schedule_since: Some("2026-12-19".into()),
            continuous: true,
            require_reauth: true,
            busy: false,
            last_success: None,
            last_error: None,
            last_scheduled_day: None,
        };
        assert_eq!(
            next_automatic_job(&status, parse("2026-12-19 08:59"), None, true).unwrap(),
            Some(AutomaticJob::Incremental)
        );
        assert_eq!(
            next_automatic_job(&status, parse("2026-12-19 09:00"), None, false).unwrap(),
            Some(AutomaticJob::Complete("2026-12-19".into()))
        );
        let failed = ("2026-12-19".into(), Instant::now());
        assert_eq!(
            next_automatic_job(&status, parse("2026-12-19 09:01"), Some(&failed), true).unwrap(),
            Some(AutomaticJob::Incremental)
        );
        status.last_scheduled_day = Some("2026-12-19".into());
        assert_eq!(
            next_automatic_job(&status, parse("2026-12-19 09:02"), None, true).unwrap(),
            Some(AutomaticJob::Incremental)
        );
        assert_eq!(
            next_automatic_job(&status, parse("2026-12-20 12:00"), None, true).unwrap(),
            Some(AutomaticJob::Complete("2026-12-20".into()))
        );
        status.continuous = false;
        assert_eq!(
            next_automatic_job(&status, parse("2026-12-19 09:03"), None, true).unwrap(),
            None
        );
        status.schedule_time = None;
        status.continuous = true;
        assert_eq!(
            next_automatic_job(&status, parse("2026-12-20 12:00"), None, true).unwrap(),
            Some(AutomaticJob::Incremental)
        );
    }
    #[test]
    fn pending_complete_backup_must_cover_the_scheduled_hour() {
        let mut metadata =
            envelope::Metadata::new(Some("Sauvegarde complète quotidienne")).unwrap();
        let captured = chrono::DateTime::parse_from_rfc3339(&metadata.created_at)
            .unwrap()
            .with_timezone(&chrono::Local)
            .naive_local();
        assert!(scheduled_archive_covers(&metadata, captured).unwrap());
        assert!(
            !scheduled_archive_covers(&metadata, captured + chrono::Duration::minutes(1)).unwrap()
        );
        metadata.label = "Sauvegarde manuelle".into();
        assert!(!scheduled_archive_covers(&metadata, captured).unwrap());
    }
    #[tokio::test]
    async fn completed_delivery_does_not_remove_the_other_modes_pending_batch() {
        let profile = (uuid::Uuid::new_v4().to_string(), LEGACY_PROFILE.to_owned());
        let directory = tempfile::tempdir().unwrap();
        let destination = Destination::Folder {
            root: directory.path().to_path_buf(),
        };
        for kind in [DeliveryKind::Complete, DeliveryKind::Incremental] {
            DELIVERIES.lock().await.insert(
                (profile.clone(), kind),
                std::sync::Arc::new(DeliveryBatch {
                    destination: destination.clone(),
                    plans: Vec::new(),
                    full: Vec::new(),
                    cancelled: std::sync::atomic::AtomicBool::new(false),
                }),
            );
        }
        finish_delivery(&profile.0, &profile.1, DeliveryKind::Incremental).await;
        assert!(DELIVERIES
            .lock()
            .await
            .contains_key(&(profile.clone(), DeliveryKind::Complete)));
        assert!(!DELIVERIES
            .lock()
            .await
            .contains_key(&(profile.clone(), DeliveryKind::Incremental)));
        cancel_profile_delivery(&profile.0, &profile.1).await;
        assert!(!DELIVERIES
            .lock()
            .await
            .contains_key(&(profile, DeliveryKind::Complete)));
    }
    #[tokio::test]
    async fn automatic_archive_is_restorable_with_source_master_and_preserves_independent_versions()
    {
        let local = tempfile::tempdir().unwrap();
        let remote = tempfile::tempdir().unwrap();
        let folder = Folder::open(remote.path().canonicalize().unwrap()).unwrap();
        let db = Database::new(&local.path().join("source.db"))
            .await
            .unwrap();
        db.initialize().await.unwrap();
        initialize(&db).await.unwrap();
        let password = "source vault synthetic master";
        let hash = crate::crypto::hash_password(password).unwrap();
        let salt = [41u8; 32];
        let user = db
            .create_user(
                "private account name",
                "fixture@example.test",
                &hash,
                &base64::engine::general_purpose::STANDARD.encode(salt),
            )
            .await
            .unwrap();
        let key =
            crate::crypto::derive_encryption_key_from_password_secure(password, &salt).unwrap();
        let revision = content_revision(&db).await.unwrap();
        let secret = crate::crypto::encrypt_data_secure("synthetic restored secret", &key).unwrap();
        db.create_password(user, "private title", None, &secret, None, None, None)
            .await
            .unwrap();
        assert!(content_revision(&db).await.unwrap() > revision);
        let files = local.path().join("files");
        let spool = local.path().join("pending");
        std::fs::create_dir(&files).unwrap();
        std::fs::create_dir(&spool).unwrap();
        let cache = local.path().join("incremental");
        std::fs::create_dir(&cache).unwrap();
        let cache = cache.canonicalize().unwrap();
        let document = "important-document.enc";
        let payload = b"synthetic important document";
        std::fs::write(files.join(document), payload).unwrap();
        let first = prepare(
            &db,
            &key,
            user,
            &files,
            &spool,
            &envelope::Metadata::new(Some("Private backup name")).unwrap(),
        )
        .await
        .unwrap();
        let first_name = first.file_name().unwrap().to_str().unwrap().to_owned();
        let ciphertext = std::fs::read(&first).unwrap();
        for marker in [
            "Private backup name",
            "private account name",
            "private title",
            "synthetic restored secret",
        ] {
            assert!(!ciphertext
                .windows(marker.len())
                .any(|w| w == marker.as_bytes()));
        }
        let metadata = envelope::Envelope::listing(&mut ciphertext.as_slice(), &key, &salt)
            .unwrap()
            .unwrap();
        assert_eq!(metadata.label, "Private backup name");
        assert_eq!(metadata.encrypted_size().unwrap(), ciphertext.len() as u64);
        let preview = crate::backup_manager::read_backup_metadata(&first).unwrap();
        assert_eq!(preview.version, envelope::PREVIEW_VERSION);
        assert!(preview.username.is_empty());
        assert_eq!(
            publish_pending(&db, &folder, "fixture-destination", vec![first.clone()])
                .await
                .unwrap(),
            None
        );
        assert!(!first.exists());
        let archived = folder.0.join(&first_name);
        // Both modes publish to one repository. A later deletion changes only
        // the new incremental manifest, leaving the independent archive intact.
        let before = incremental::build(&db, &key, user, &files, &cache)
            .await
            .unwrap();
        incremental::prepare_delivery(&cache, &before, &key, &salt)
            .await
            .unwrap()
            .publish(&folder)
            .await
            .unwrap();
        std::fs::remove_file(files.join(document)).unwrap();
        let after = incremental::build(&db, &key, user, &files, &cache)
            .await
            .unwrap();
        incremental::prepare_delivery(&cache, &after, &key, &salt)
            .await
            .unwrap()
            .publish(&folder)
            .await
            .unwrap();
        assert_ne!(before, after);
        assert_eq!(std::fs::read(&archived).unwrap(), ciphertext);
        // Copy only the full archive to a new directory with no block store.
        let standalone = local.path().join("standalone.svbackup");
        std::fs::copy(&archived, &standalone).unwrap();
        let destination = local.path().join("restored.db");
        let restored_files = local.path().join("restored-files");
        std::fs::write(&destination, b"existing vault").unwrap();
        std::fs::create_dir(&restored_files).unwrap();
        assert!(crate::backup_manager::restore_backup(
            &archived,
            "another device's password",
            &destination,
            &restored_files
        )
        .await
        .is_err());
        assert_eq!(std::fs::read(&destination).unwrap(), b"existing vault");
        crate::backup_manager::restore_backup(&standalone, password, &destination, &restored_files)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(restored_files.join(document)).unwrap(),
            payload
        );
        let restored = Database::new(&destination).await.unwrap();
        let records = restored.get_passwords(user).await.unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(
            crate::password_store::decrypt(
                &records[0],
                &crate::password_store::migrate(&restored, &key, user)
                    .await
                    .unwrap(),
                "password",
                &records[0].password,
                &key
            )
            .unwrap(),
            "synthetic restored secret"
        );
        restored.pool.close().await;
        let second = prepare(
            &db,
            &key,
            user,
            &files,
            &spool,
            &envelope::Metadata::new(Some("Private backup name")).unwrap(),
        )
        .await
        .unwrap();
        let second_name = second.file_name().unwrap().to_str().unwrap().to_owned();
        assert_ne!(first_name, second_name);
        std::fs::remove_file(&archived).unwrap();
        let warning = publish_pending(&db, &folder, "fixture-destination", vec![second])
            .await
            .unwrap();
        assert!(warning.is_some());
        assert!(folder.0.join(second_name).is_file());
    }
}
