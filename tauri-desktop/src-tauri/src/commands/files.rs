use crate::AppState;
use crate::secure_cleanup_decrypted_files;
use crate::crypto::{
    decrypt_data_bytes_secure,
    encrypt_file_stream_with_hash,
    decrypt_file_stream_secure,
    is_senc_format,
};
use crate::security_monitor::get_security_monitor;
use crate::{hidden_storage, platform_security, path_validator};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use tauri::{State, Emitter};
use base64::{Engine as _, engine::general_purpose};

// Secure file operations (inline Base64 IPC fallback — writes SENC v2 + file3:)
#[tauri::command]
pub async fn create_secure_file(
    filename: String,
    file_data: String,
    state: State<'_, AppState>,
    app_handle: tauri::AppHandle,
    context: crate::vault::VaultContext,
) -> Result<i64, String> {
    let lifecycle = crate::vault::access_owned(&state, &context).await?;
    let file_data = zeroize::Zeroizing::new(file_data);
    debug_log!("📥 Demande de création de fichier (inline): {}", filename);

    let monitor = get_security_monitor();
    if monitor.is_readonly().await {
        return Err("🚨 SYSTÈME EN MODE LECTURE SEULE - Activité ransomware détectée. Utilisez la commande 'Désactiver mode lecture seule' dans les paramètres si c'est un faux positif.".to_string());
    }
    if file_data.len() > MAX_IPC_FILE_BYTES.div_ceil(3) * 4 {
        return Err("Fichier trop volumineux pour un envoi Base64 direct ; utilisez l’import en flux".into());
    }
    if !valid_export_name(&filename) {
        return Err("Nom de fichier invalide".into());
    }

    monitor.monitor_file_access(&filename).await;

    let user_id = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;
    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;
    let files_dir = files_dir(&state).await?;
    let encryption_key = crate::get_or_fetch_vault_key(&state, user_id).await?;
    let catalog_key = encryption_key
        .use_key(|bytes| Ok::<_, String>(crate::secure_key::SecureKey::from_slice(bytes)))?;

    let _ = app_handle.emit("file-encryption-progress", serde_json::json!({
        "stage": "decoding",
        "progress": 0,
        "message": "Décodage des données..."
    }));

    let decoded_data = zeroize::Zeroizing::new(
        general_purpose::STANDARD
            .decode(file_data.as_str())
            .map_err(|e| format!("Erreur décodage Base64: {}", e))?,
    );
    drop(file_data);
    if decoded_data.len() > MAX_IPC_FILE_BYTES {
        return Err("Fichier trop volumineux pour un envoi Base64 direct ; utilisez l’import en flux".into());
    }

    let file_id = uuid::Uuid::new_v4().to_string();
    let output_path = files_dir.join(format!("{}.senc", file_id));
    let output_path_clone = output_path.clone();
    let cancelled = crate::sync_blobs::CancelWork::new();
    let flag = cancelled.0.clone();

    let _ = app_handle.emit("file-encryption-progress", serde_json::json!({
        "stage": "encrypting",
        "progress": 20,
        "message": "Chiffrement en cours (streaming SENC v2)..."
    }));

    let (result, _lifecycle) = tokio::task::spawn_blocking(move || {
        let result = (|| {
            let mut staged = StagedOutput::new(&output_path_clone)?;
            let mut reader = std::io::Cursor::new(decoded_data.as_slice());
            let result = {
                let mut writer = BufWriter::with_capacity(
                    65536,
                    CancelWriter {
                        inner: staged.file_mut(),
                        flag: flag.clone(),
                    },
                );
                let res = encrypt_file_stream_with_hash(&encryption_key, &mut reader, &mut writer, 0)
                    .map_err(|e| format!("Erreur chiffrement streaming: {e}"))?;
                writer.flush().map_err(|e| e.to_string())?;
                res
            };
            check_cancelled(&flag)?;
            staged.sync()?;
            Ok::<_, String>((result, staged))
        })();
        drop(decoded_data);
        (result, lifecycle)
    })
    .await
    .map_err(|_| "Erreur du worker de chiffrement".to_string())?;

    let ((bytes_encrypted, integrity_hash), staged) = result?;
    let file_size = i64::try_from(bytes_encrypted).map_err(|_| "Taille de fichier invalide")?;
    staged.publish(&output_path)?;
    let mut published = crate::sync_blobs::Prepared {
        path: output_path.clone(),
        committed: false,
    };

    let _ = platform_security::mark_encrypted_file_as_legitimate(&output_path);
    let _ = platform_security::add_legitimate_encryption_metadata(&output_path);

    let output_path_str = output_path
        .to_str()
        .ok_or_else(|| "Chemin fichier invalide".to_string())?;

    published.committed = true;
    let secure_file_id = crate::file_catalog::create(
        db,
        &catalog_key,
        user_id,
        &filename,
        output_path_str,
        file_size,
        None,
        Some(&integrity_hash),
    )
    .await
    .map_err(|e| {
        let _ = std::fs::remove_file(&output_path);
        format!("Erreur création fichier sécurisé: {e}")
    })?;

    let _ = db.log_action(user_id, "CREATE", "file", Some(secure_file_id)).await;
    let _ = app_handle.emit("file-encryption-progress", serde_json::json!({
        "stage": "complete",
        "progress": 100,
        "message": "Fichier chiffré avec succès!"
    }));

    Ok(secure_file_id)
}

fn sanitize_uri_filename(raw: &str) -> String {
    let candidate = raw
        .rsplit(['/', '\\', ':'])
        .find(|part| !part.is_empty())
        .unwrap_or("document");
    let cleaned: String = candidate
        .chars()
        .map(|c| if c.is_control() || matches!(c, '/' | '\\') { '_' } else { c })
        .collect();
    let trimmed = cleaned.trim_matches('.').trim();
    if trimmed.is_empty() {
        "document".to_string()
    } else if trimmed.len() > 255 {
        trimmed.chars().take(255).collect()
    } else {
        trimmed.to_string()
    }
}

/// Validates and opens a picker-selected path, `file://` URL, or Android `content://` URI
/// as an ordinary OS file handle for constant-memory streaming encryption.
pub(crate) fn resolve_picker_file<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    raw_path: &str,
    explicit_name: Option<&str>,
) -> Result<(std::fs::File, String, Option<u64>), String> {
    if raw_path.is_empty() || raw_path.len() > 8192 {
        return Err("Chemin ou URI de document invalide".into());
    }
    let parsed = tauri_plugin_fs::FilePath::from_str(raw_path).unwrap();
    match parsed {
        tauri_plugin_fs::FilePath::Path(path) => {
            open_scoped_filesystem_file(app, &path, explicit_name)
        }
        tauri_plugin_fs::FilePath::Url(url) if url.scheme() == "file" => {
            let path = url
                .to_file_path()
                .map_err(|_| "URI de fichier invalide".to_string())?;
            open_scoped_filesystem_file(app, &path, explicit_name)
        }
        #[cfg(target_os = "android")]
        tauri_plugin_fs::FilePath::Url(url) if url.scheme() == "content" => {
            use tauri_plugin_fs::FsExt;
            let authority = url.host_str().unwrap_or_default().to_ascii_lowercase();
            if authority == "com.fluxlock" || authority.starts_with("com.fluxlock.") {
                return Err("Autorité URI interne refusée".into());
            }
            let mut opts = tauri_plugin_fs::OpenOptions::new();
            opts.read(true);
            let file = app
                .fs()
                .open(tauri_plugin_fs::FilePath::Url(url.clone()), opts)
                .map_err(|e| format!("Ouverture du document Android impossible: {e}"))?;
            #[cfg(unix)]
            if let Ok(meta) = file.metadata() {
                use std::os::unix::fs::FileTypeExt;
                if meta.file_type().is_fifo() || meta.file_type().is_socket() {
                    return Err("Type de descripteur Android non pris en charge".into());
                }
            }
            let filename = match explicit_name.filter(|name| valid_export_name(name)) {
                Some(name) => name.to_owned(),
                None => {
                    let decoded = url
                        .path_segments()
                        .and_then(|mut s| s.next_back())
                        .unwrap_or("document");
                    let fallback = sanitize_uri_filename(decoded);
                    if valid_export_name(&fallback) {
                        fallback
                    } else {
                        "document".to_owned()
                    }
                }
            };
            let known_size = file.metadata().ok().map(|m| m.len()).filter(|&n| n > 0);
            Ok((file, filename, known_size))
        }
        tauri_plugin_fs::FilePath::Url(_) => {
            Err("Schéma d’URI non pris en charge pour l’import de fichiers".into())
        }
    }
}

fn open_scoped_filesystem_file<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    path: &Path,
    explicit_name: Option<&str>,
) -> Result<(std::fs::File, String, Option<u64>), String> {
    use tauri_plugin_fs::FsExt;
    for component in path.components() {
        if matches!(component, std::path::Component::ParentDir) {
            return Err("🚨 Chemin invalide: Composant '..' détecté".into());
        }
    }
    if !app.fs_scope().is_allowed(path) {
        return Err("Sélectionnez ce document avec le sélecteur de fichiers.".into());
    }
    let file = crate::backup_stream::open_source(path)?;
    let filename = explicit_name
        .filter(|name| valid_export_name(name))
        .or_else(|| path.file_name().and_then(|n| n.to_str()))
        .filter(|name| valid_export_name(name))
        .ok_or("Nom de fichier invalide")?
        .to_owned();
    let known_size = file.metadata().ok().map(|m| m.len());
    Ok((file, filename, known_size))
}

/// Crée un fichier sécurisé à partir d'un chemin ou d'une URI `file://` / `content://`
/// (streaming par blocs de 64 Kio — mémoire constante ~128 Kio quelle que soit la taille).
#[tauri::command]
pub async fn create_secure_file_from_path(
    file_path: String,
    filename: Option<String>,
    state: State<'_, AppState>,
    app_handle: tauri::AppHandle,
    context: crate::vault::VaultContext,
) -> Result<i64, String> {
    {
        let _lease = crate::vault::access(&state, &context).await?;
        crate::validate_session(&state).await?;
        if get_security_monitor().is_readonly().await {
            return Err("🚨 SÉCURITÉ: Mode lecture seule activé suite à détection de menace".into());
        }
    }
    let (source_file, resolved_name, known_size) =
        resolve_picker_file(&app_handle, &file_path, filename.as_deref())?;
    import_open_file_service(
        source_file,
        resolved_name,
        known_size,
        state.inner(),
        Some(app_handle),
        context,
    )
    .await
}

fn emit_progress(app: &Option<tauri::AppHandle>, event: &str, value: serde_json::Value) {
    if let Some(app) = app {
        let _ = app.emit(event, value);
    }
}

struct ProgressReader<R> {
    inner: R,
    app: Option<tauri::AppHandle>,
    total: Option<u64>,
    processed: u64,
    next_emit: u64,
}

impl<R: Read> Read for ProgressReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.processed = self.processed.saturating_add(n as u64);
            if self.processed >= self.next_emit {
                self.next_emit = self.processed.saturating_add(2 * 1024 * 1024);
                let progress = match self.total {
                    Some(total) if total > 0 => {
                        10 + ((self.processed.min(total).saturating_mul(75)) / total) as u32
                    }
                    _ => 50,
                };
                emit_progress(
                    &self.app,
                    "file-encryption-progress",
                    serde_json::json!({
                        "stage": "encrypting",
                        "progress": progress.min(85),
                        "message": format!("Chiffrement en flux ({:.1} Mio)...", self.processed as f64 / 1_048_576.0)
                    }),
                );
            }
        }
        Ok(n)
    }
}

/// Native callers validate the explicit source path before invoking this service.
pub(crate) async fn import_file_service(
    file_path: String,
    state: &AppState,
    app_handle: Option<tauri::AppHandle>,
    context: crate::vault::VaultContext,
) -> Result<i64, String> {
    let source_path = std::path::Path::new(&file_path);
    if file_path.contains("../") || file_path.contains("..\\") {
        return Err("🚨 Chemin invalide: Séquence path traversal détectée".to_string());
    }
    for component in source_path.components() {
        if let std::path::Component::ParentDir = component {
            return Err("🚨 Chemin invalide: Composant '..' détecté".to_string());
        }
    }
    let source_file = crate::backup_stream::open_source(source_path)
        .map_err(|e| format!("🚨 Chemin invalide: Fichier introuvable ou inaccessible: {}", e))?;
    let validated_path = source_path
        .canonicalize()
        .map_err(|e| format!("🚨 Chemin invalide: Fichier introuvable ou inaccessible: {}", e))?;
    if !validated_path.is_file() {
        return Err("🚨 Le chemin ne pointe pas vers un fichier".to_string());
    }
    let filename = validated_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|name| valid_export_name(name))
        .ok_or("Nom de fichier invalide")?
        .to_string();
    let known_size = source_file.metadata().ok().map(|m| m.len());
    import_open_file_service(source_file, filename, known_size, state, app_handle, context).await
}

pub(crate) async fn import_open_file_service(
    source_file: std::fs::File,
    filename: String,
    known_size: Option<u64>,
    state: &AppState,
    app_handle: Option<tauri::AppHandle>,
    context: crate::vault::VaultContext,
) -> Result<i64, String> {
    let _lifecycle = crate::vault::access_owned(&state, &context).await?;
    if !valid_export_name(&filename) {
        return Err("Nom de fichier invalide".into());
    }
    if let Some(size) = known_size {
        if size > crate::file_catalog::MAX_STREAM_PLAINTEXT_BYTES || i64::try_from(size).is_err() {
            return Err("Taille de fichier au-delà de la limite cryptographique SENC v2".into());
        }
    }

    let monitor = get_security_monitor();
    if monitor.is_readonly().await {
        return Err("🚨 SYSTÈME EN MODE LECTURE SEULE".to_string());
    }

    monitor.monitor_file_access(&filename).await;

    let user_id = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;
    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;
    let files_dir = files_dir(&state).await?;
    let encryption_key = crate::get_or_fetch_vault_key(&state, user_id).await?;

    emit_progress(
        &app_handle,
        "file-encryption-progress",
        serde_json::json!({
            "stage": "reading",
            "progress": 5,
            "message": "Préparation du flux chiffré..."
        }),
    );

    let file_id = uuid::Uuid::new_v4().to_string();
    let output_path = files_dir.join(format!("{}.senc", file_id));

    emit_progress(
        &app_handle,
        "file-encryption-progress",
        serde_json::json!({
            "stage": "encrypting",
            "progress": 10,
            "message": "Chiffrement en cours (streaming)..."
        }),
    );

    let catalog_key = encryption_key
        .use_key(|bytes| Ok::<_, String>(crate::secure_key::SecureKey::from_slice(bytes)))?;
    let output_path_clone = output_path.clone();
    let progress_app = app_handle.clone();
    let cancelled = crate::sync_blobs::CancelWork::new();
    let flag = cancelled.0.clone();
    let (result, _lifecycle) = tokio::task::spawn_blocking(move || {
        let result = (|| {
            let mut staged = StagedOutput::new(&output_path_clone)?;
            let progress_reader = ProgressReader {
                inner: source_file,
                app: progress_app,
                total: known_size,
                processed: 0,
                next_emit: 2 * 1024 * 1024,
            };
            let mut reader = BufReader::with_capacity(65536, progress_reader);
            let result = {
                let mut writer = BufWriter::with_capacity(
                    65536,
                    CancelWriter {
                        inner: staged.file_mut(),
                        flag: flag.clone(),
                    },
                );
                let result = encrypt_file_stream_with_hash(&encryption_key, &mut reader, &mut writer, 0)
                    .map_err(|e| format!("Erreur chiffrement streaming: {e}"))?;
                writer.flush().map_err(|e| e.to_string())?;
                result
            };
            check_cancelled(&flag)?;
            staged.sync()?;
            Ok::<_, String>((result, staged))
        })();
        (result, _lifecycle)
    })
    .await
    .map_err(|_| "Erreur du worker de chiffrement".to_string())?;
    let ((bytes_encrypted, integrity_hash), staged) = result?;
    if bytes_encrypted > crate::file_catalog::MAX_STREAM_PLAINTEXT_BYTES {
        return Err("Taille de fichier au-delà de la limite cryptographique SENC v2".into());
    }
    let file_size = i64::try_from(bytes_encrypted).map_err(|_| "Taille de fichier invalide")?;
    staged.publish(&output_path)?;
    let mut published = crate::sync_blobs::Prepared {
        path: output_path.clone(),
        committed: false,
    };

    emit_progress(
        &app_handle,
        "file-encryption-progress",
        serde_json::json!({
            "stage": "finalizing",
            "progress": 90,
            "message": "Finalisation..."
        }),
    );

    let _ = platform_security::mark_encrypted_file_as_legitimate(&output_path);
    let _ = platform_security::add_legitimate_encryption_metadata(&output_path);

    let output_path_str = output_path
        .to_str()
        .ok_or_else(|| "Chemin sortie invalide".to_string())?;

    published.committed = true;
    let secure_file_id = crate::file_catalog::create(
        db,
        &catalog_key,
        user_id,
        &filename,
        output_path_str,
        file_size,
        None,
        Some(&integrity_hash),
    )
    .await
    .map_err(|e| {
        let _ = std::fs::remove_file(&output_path);
        format!("Erreur création fichier sécurisé: {e}")
    })?;

    published.committed = true;
    let _ = db.log_action(user_id, "CREATE", "file", Some(secure_file_id)).await;

    emit_progress(
        &app_handle,
        "file-encryption-progress",
        serde_json::json!({
            "stage": "complete",
            "progress": 100,
            "message": "Fichier chiffré avec succès!"
        }),
    );

    Ok(secure_file_id)
}

#[tauri::command]
pub async fn get_secure_files(state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<Vec<serde_json::Value>, String> {
    get_secure_files_service(state.inner(), context).await
}

pub(crate) async fn get_secure_files_service(state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<Vec<serde_json::Value>, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    let user_id = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;

    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;

    let files = db
        .get_secure_files(user_id)
        .await
        .map_err(|e| format!("Erreur récupération fichiers: {}", e))?;

    // Récupérer la clé de la session active du coffre
    let encryption_key = crate::get_or_fetch_vault_key(&state, user_id).await?;

    // Déchiffrer les noms de fichiers
    let links = crate::imported_attachments::all(db, &encryption_key, user_id).await?;
    let mut decrypted_files = Vec::new();
    for mut file in files {
        let metadata=crate::file_catalog::read_metadata(&file,&encryption_key)?;
        let legacy=metadata.ciphertext_sha256.is_none();
        file.filename=metadata.filename;
        let mut value=serde_json::to_value(file).map_err(|_|"Métadonnées de document invalides")?;
        value["legacy_binding"]=legacy.into();
        value["attachment_owners"]=serde_json::json!(links.iter().filter(|(id,_)| *id==value["id"].as_i64().unwrap_or_default()).map(|(_,owner)|serde_json::json!({"kind":owner.0,"id":owner.1})).collect::<Vec<_>>());
        decrypted_files.push(value);
    }

    Ok(decrypted_files)
}

const MAX_IPC_FILE_BYTES: usize = 32 * 1024 * 1024;
const MAX_LEGACY_FILE_BYTES: u64 = 256 * 1024 * 1024;

pub(crate) fn valid_export_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 1024 && name != "." && name != ".."
        && !name.contains(['/', '\\']) && !name.chars().any(char::is_control)
}

pub(crate) async fn files_dir(state: &AppState) -> Result<PathBuf, String> {
    let dir = state.data_dir.lock().await.as_ref()
        .ok_or("Répertoire du coffre indisponible")?.join("files");
    crate::vault::private_directory(&dir)?;
    Ok(dir)
}

fn owned_file_path(path: &str, roots: &[PathBuf]) -> Result<PathBuf, String> {
    let path = Path::new(path);
    let metadata = std::fs::symlink_metadata(path).map_err(|e| format!("Fichier inaccessible: {e}"))?;
    if !metadata.is_file() {
        return Err("Le fichier du coffre doit être un fichier ordinaire".into());
    }
    let canonical = path.canonicalize().map_err(|e| e.to_string())?;
    if !roots.iter().any(|root| {
        root.canonicalize().is_ok_and(|root| canonical.parent() == Some(root.as_path()))
    }) {
        return Err("Chemin situé hors du stockage du coffre".into());
    }
    Ok(canonical)
}

pub(crate) async fn encrypted_file_path(state: &AppState, path: &str) -> Result<PathBuf, String> {
    let mut roots = vec![files_dir(state).await?];
    if state.selected_vault.lock().await.as_ref().is_some_and(|v| v.descriptor.id == crate::vault::LEGACY_VAULT_ID) {
        if let Ok(legacy) = hidden_storage::get_hidden_files_dir() { roots.push(legacy); }
    }
    owned_file_path(path, &roots)
}

/// Own the file handle until publication. Every unsuccessful path overwrites
/// plaintext before tempfile unlinks it, including unwind and failed no-clobber.
pub(crate) struct StagedOutput(Option<tempfile::NamedTempFile>);
impl StagedOutput {
    pub(crate) fn new(output: &Path) -> Result<Self, String> {
        let parent = output.parent().ok_or("Répertoire de destination invalide")?;
        Ok(Self(Some(
            tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?,
        )))
    }
    pub(crate) fn file_mut(&mut self) -> &mut std::fs::File {
        self.0.as_mut().expect("live output").as_file_mut()
    }
    pub(crate) fn sync(&self) -> Result<(), String> {
        self.0
            .as_ref()
            .expect("live output")
            .as_file()
            .sync_all()
            .map_err(|e| e.to_string())
    }
    pub(crate) fn publish(mut self, output: &Path) -> Result<(), String> {
        self.sync()?;
        match self.0.take().expect("live output").persist_noclobber(output) {
            Ok(_) => Ok(()),
            Err(error) => {
                self.0 = Some(error.file);
                Err("Impossible de publier le fichier. Choisissez un nom disponible.".into())
            }
        }
    }
}
impl Drop for StagedOutput {
    fn drop(&mut self) {
        if let Some(file) = self.0.as_mut() {
            if crate::sensitive_temp::overwrite(file.as_file_mut()).is_err() {
                eprintln!("Effacement du fichier temporaire impossible");
            }
        }
    }
}
pub(crate) fn check_cancelled(flag: &std::sync::atomic::AtomicBool) -> Result<(), String> {
    if flag.load(std::sync::atomic::Ordering::Acquire) {
        Err("Opération de fichier annulée".into())
    } else {
        Ok(())
    }
}
pub(crate) struct CancelWriter<W> {
    pub(crate) inner: W,
    pub(crate) flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
}
impl<W:Write> Write for CancelWriter<W> {
    fn write(&mut self, bytes:&[u8])->std::io::Result<usize> { check_cancelled(&self.flag).map_err(std::io::Error::other)?; self.inner.write(bytes) }
    fn flush(&mut self)->std::io::Result<()> { check_cancelled(&self.flag).map_err(std::io::Error::other)?; self.inner.flush() }
}
pub(crate) fn publish_new_file<T>(output:&Path, write:impl FnOnce(&mut std::fs::File)->Result<T,String>)->Result<T,String> {
    let mut staged=StagedOutput::new(output)?;
    let result=write(staged.file_mut())?;
    staged.publish(output)?;
    Ok(result)
}

#[cfg(test)]
pub(crate) fn decrypt_into(
    source: &Path,
    key: &crate::secure_key::SecureKey,
    output: &mut impl Write,
) -> Result<(), String> {
    let reader = BufReader::new(std::fs::File::open(source).map_err(|e| e.to_string())?);
    decrypt_reader(reader, key, output)
}

pub(crate) fn decrypt_reader(
    mut reader: impl BufRead,
    key: &crate::secure_key::SecureKey,
    output: &mut impl Write,
) -> Result<(), String> {
    if is_senc_format(reader.fill_buf().map_err(|e| e.to_string())?) {
        decrypt_file_stream_secure(key, &mut reader, output).map_err(|e| e.to_string())?;
    } else {
        let mut encoded = String::new();
        reader.take(MAX_LEGACY_FILE_BYTES + 1).read_to_string(&mut encoded)
            .map_err(|e| e.to_string())?;
        if encoded.len() as u64 > MAX_LEGACY_FILE_BYTES {
            return Err("Le fichier chiffré dans l’ancien format est trop volumineux".into());
        }
        let plaintext = zeroize::Zeroizing::new(decrypt_data_bytes_secure(&encoded, key)
            .map_err(|e| e.to_string())?);
        output.write_all(&plaintext).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
pub async fn decrypt_file_to_path(
    id: i64,
    output_path: Option<String>,
    state: State<'_, AppState>,
    app_handle: tauri::AppHandle,
    context: crate::vault::VaultContext,
) -> Result<String, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    drop(_lifecycle);
    export_file_inner(id, output_path, &state, app_handle, None, context).await
}

pub(crate) async fn export_file_inner(
    id: i64, output_path: Option<String>, state: &AppState, app_handle: tauri::AppHandle, expected_hash: Option<String>, context:crate::vault::VaultContext,
) -> Result<String, String> {
    #[cfg(target_os = "android")]
    let destination = {
        if output_path.is_some() {
            return Err("L’export Android utilise le dossier Documents de FluXlock".into());
        }
        use tauri::Manager;
        let dir = app_handle.path().app_cache_dir().map_err(|e| e.to_string())?.join("exports");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        dir.join(uuid::Uuid::new_v4().to_string())
    };
    #[cfg(not(target_os = "android"))]
    let destination = {
        let home = dirs::home_dir().ok_or("Répertoire utilisateur indisponible")?;
        let output = output_path.ok_or("Destination requise")?;
        path_validator::validate_file_path(&output, Some(&home)).map_err(|e| e.to_string())?
    };

    let result=export_to_service(id,destination.clone(),state,expected_hash,context).await?;
    #[cfg(target_os="android")]
    state.decrypted_temp_files.lock().await.push(result.clone());
    let _=app_handle.emit("file-decryption-progress",serde_json::json!({"stage":"complete","progress":100,"message":"Fichier déchiffré"}));
    Ok(result)
}

pub(crate) async fn export_to_service(id:i64,destination:PathBuf,state:&AppState,expected_hash:Option<String>,context:crate::vault::VaultContext)->Result<String,String>{
    let lifecycle=crate::vault::access_owned(state,&context).await?;
    let user_id = crate::validate_session(state).await?;
    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;
    let file:crate::database::SecureFile=sqlx::query_as("SELECT * FROM secure_files WHERE id=? AND user_id=?").bind(id).bind(user_id).fetch_optional(&db.pool).await.map_err(|_|"Lecture de fichier impossible")?.ok_or("Fichier introuvable")?;
    let source = encrypted_file_path(state, &file.file_path).await?;
    let key = crate::get_or_fetch_vault_key(state, user_id).await?;
    crate::file_catalog::read_metadata(&file,&key)?;
    let cancelled=crate::sync_blobs::CancelWork::new();
    let flag=cancelled.0.clone();
    let path=destination.clone();
    let (result,_life)=tokio::task::spawn_blocking(move||{
        let result=(||{
            let mut staged=StagedOutput::new(&path)?;
            let mut writer=CancelWriter{inner:staged.file_mut(),flag:flag.clone()};
            match expected_hash {
                Some(hash)=>crate::file_catalog::decrypt_verified_note_into(&file,&source,&key,&mut writer,&hash)?,
                None=>crate::file_catalog::decrypt_into(&file,&source,&key,&mut writer)?
            };
            check_cancelled(&flag)?;
            staged.sync()?;
            Ok::<_,String>(staged)
        })();
        (result,lifecycle)
    }).await.map_err(|_|"Erreur du worker de déchiffrement")?;
    result?.publish(&destination)?;
    Ok(destination.to_string_lossy().into_owned())
}

/// M01 — Nettoyage sécurisé manuel des fichiers déchiffrés temporaires
/// Le frontend peut appeler cette commande pour purger tous les fichiers déchiffrés
#[tauri::command]
pub async fn cleanup_decrypted_files(state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<String, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    crate::validate_session(&state).await?;
    let count = state.decrypted_temp_files.lock().await.len();
    secure_cleanup_decrypted_files(&state.decrypted_temp_files).await;
    debug_log!("🧹 Nettoyage manuel: {} fichier(s) supprimé(s)", count);
    Ok(format!("{} fichier(s) nettoyé(s) de manière sécurisée", count))
}

#[tauri::command]
pub async fn delete_secure_file(id: i64, state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    delete_secure_file_service(id, state.inner(), context).await
}

pub(crate) async fn delete_secure_file_service(id: i64, state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    let user_id = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;

    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;

    if get_security_monitor().is_readonly().await {
        return Err("Le coffre est en lecture seule".into());
    }
    let attached: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM note_attachments WHERE file_id = ? AND user_id = ?)")
        .bind(id).bind(user_id).fetch_one(&db.pool).await.map_err(|e| e.to_string())?;
    if attached {
        return Err("Ce fichier est joint à une note. Détachez-le de la note avant de le supprimer.".into());
    }
    if let Some(file) = db.get_secure_files(user_id).await.map_err(|e| e.to_string())?
        .into_iter().find(|file| file.id == id)
    {
        let path = encrypted_file_path(&state, &file.file_path).await?;
        if !crate::sync_journal::retain_file(db, &file.file_path).await? {
            std::fs::remove_file(path).map_err(|e| format!("Suppression impossible: {e}"))?;
        }
    }

    let deleted = db
        .delete_secure_file(id, user_id)
        .await
        .map_err(|e| format!("Erreur suppression fichier: {}", e))?;

    // Log l'action
    let _ = db.log_action(user_id, "DELETE", "file", Some(id)).await;

    Ok(deleted)
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_decryption_preserves_destination_and_removes_staging() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("export");
        let result = publish_new_file(&destination, |file| {
            file.write_all(b"first authenticated chunk").unwrap();
            Err::<(), _>("invalid final chunk".to_owned())
        });
        assert!(result.is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

        std::fs::write(&destination, b"existing").unwrap();
        assert!(publish_new_file(&destination, |file| file.write_all(b"replacement")
            .map_err(|e| e.to_string())).is_err());
        assert_eq!(std::fs::read(&destination).unwrap(), b"existing");
    }

    #[test]
    fn stored_files_must_reside_directly_under_a_vault_root() {
        let vault = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let valid = vault.path().join("valid.senc");
        let invalid = other.path().join("invalid.senc");
        std::fs::write(&valid, b"contents").unwrap();
        std::fs::write(&invalid, b"contents").unwrap();
        let roots = [vault.path().to_path_buf()];
        assert!(owned_file_path(valid.to_str().unwrap(), &roots).is_ok());
        assert!(owned_file_path(invalid.to_str().unwrap(), &roots).is_err());
        #[cfg(unix)]
        {
            let link = vault.path().join("link.senc");
            std::os::unix::fs::symlink(invalid, &link).unwrap();
            assert!(owned_file_path(link.to_str().unwrap(), &roots).is_err());
        }
    }
}

#[cfg(test)]
mod cli_stream_safety_tests {
    use super::*;
    #[test]
    fn unpublished_plaintext_is_zeroed_on_error_panic_and_collision() {
        use std::io::{Read,Seek};
        let dir=tempfile::tempdir().unwrap();
        let output=dir.path().join("explicit-export");
        std::fs::write(&output,b"preserve-existing").unwrap();
        for mode in 0..3 {
            let mut witness=None;
            let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
                publish_new_file(&output,|file|{
                    file.write_all(b"synthetic plaintext").unwrap();
                    witness=Some(file.try_clone().unwrap());
                    match mode {0=>Err::<(),String>("synthetic failure".into()),1=>panic!("synthetic unwind"),_=>Ok(())}
                })
            }));
            assert!(result.is_err() || result.unwrap().is_err());
            let mut witness=witness.take().unwrap();witness.rewind().unwrap();let mut bytes=vec![];witness.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes.len(),19);assert!(bytes.iter().all(|b|*b==0));
            assert_eq!(std::fs::read(&output).unwrap(),b"preserve-existing");
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(),1);
    }
    #[tokio::test]
    async fn cancelled_blocking_output_erases_before_its_lease_allows_lock() {
        use std::io::{Read,Seek};
        let dir=tempfile::tempdir().unwrap();let output=dir.path().join("cancelled-export");let path=output.clone();let worker_path=path.clone();
        let lifecycle=std::sync::Arc::new(tokio::sync::RwLock::new(()));let worker_life=lifecycle.clone();
        let (ready_tx,ready_rx)=tokio::sync::oneshot::channel();let (resume_tx,resume_rx)=std::sync::mpsc::channel();
        let operation=tokio::spawn(async move {
            let cancel=crate::sync_blobs::CancelWork::new();let flag=cancel.0.clone();let lease=worker_life.read_owned().await;
            let (result,_lease)=tokio::task::spawn_blocking(move|| {
                let result=(||{
                    let mut stage=StagedOutput::new(&worker_path)?;
                    stage.file_mut().write_all(b"synthetic plaintext").unwrap();
                    ready_tx.send(stage.file_mut().try_clone().unwrap()).unwrap();
                    resume_rx.recv().unwrap();
                    let mut writer=CancelWriter{inner:stage.file_mut(),flag};
                    writer.write_all(b"must not appear").map_err(|e|e.to_string())?;
                    Ok::<_,String>(stage)
                })();
                (result,lease)
            }).await.unwrap();
            result?.publish(&path)
        });
        let mut witness=ready_rx.await.unwrap();
        operation.abort();let _=operation.await;
        let lock=tokio::spawn(async move{let _lease=lifecycle.write_owned().await;});
        tokio::task::yield_now().await;assert!(!lock.is_finished());
        resume_tx.send(()).unwrap();tokio::time::timeout(std::time::Duration::from_secs(2),lock).await.unwrap().unwrap();
        witness.rewind().unwrap();let mut bytes=vec![];witness.read_to_end(&mut bytes).unwrap();assert_eq!(bytes.len(),19);assert!(bytes.iter().all(|b|*b==0));
        assert!(!output.exists());assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(),0);
    }
}
