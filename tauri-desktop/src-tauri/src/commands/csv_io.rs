// ═══════════════════════════════════════════════════════════════════════════
// csv_io.rs — Import/Export CSV de mots de passe
//
// Sécurité :
//   - Ré-authentification obligatoire (mot de passe maître OU biométrie)
//   - Zeroize de tous les buffers sensibles (CSV brut, mots de passe)
//   - Pas d'écriture disque côté backend (le frontend gère le save dialog)
//   - Protection ransomware (is_readonly check) pour l'import
//   - Audit trail pour chaque opération
//   - Validation des longueurs max (FIELD_MAX_LENGTHS) contre les injections
// ═══════════════════════════════════════════════════════════════════════════

use crate::crypto::verify_password;
use crate::database::Password;
use crate::security_monitor::get_security_monitor;
use crate::AppState;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tauri::State;
use zeroize::Zeroizing;

// ── Max lengths from vault-service (VULN-020) ──
const MAX_TITLE: usize = 256;
const MAX_USERNAME: usize = 256;
const MAX_PASSWORD: usize = 4096;
const MAX_URL: usize = 2048;
const MAX_NOTES: usize = 10000;
const MAX_CATEGORY: usize = 128;
/// Safety limit: refuse CSV files larger than 10MB to prevent DoS
const MAX_CSV_SIZE: usize = 10 * 1024 * 1024;

// ════════════════════════════ Types ════════════════════════════

#[derive(Debug, Clone, PartialEq)]
pub(super) enum CsvFormat {
    Chromium,
    Firefox,
    Bitwarden,
    LastPass,
    OnePassword,
    FluXlock,
    KeePass,
    KeePassXC,
    Dashlane,
    ProtonPass,
    Safari,
    Generic,
}

/// Request for import (preview or execute)
#[derive(Deserialize)]
pub struct ImportCsvRequest {
    /// Master password for re-authentication. None if using biometric.
    pub master_password: Option<String>,
    /// Raw CSV content read by the frontend
    pub csv_content: String,
    /// Source format hint: "chrome", "bitwarden", "lastpass", "1password", "fluxlock", "auto"
    pub source_format: Option<String>,
    /// "preview" = parse + detect duplicates, "import" = execute import
    pub mode: String,
    /// Actions for each entry (required when mode == "import")
    /// Maps entry index → action ("import", "skip", "overwrite")
    pub entry_actions: Option<Vec<EntryAction>>,
}

/// Per-entry user decision for conflict resolution
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryAction {
    pub index: usize,
    /// "import" (new entry), "skip", "overwrite"
    pub action: String,
    /// ID of the existing password to overwrite (required if action == "overwrite")
    pub overwrite_id: Option<i64>,
}

/// A parsed CSV row mapped to FluXlock fields
#[derive(Debug, Clone, Serialize)]
pub struct ParsedCsvEntry {
    pub index: usize,
    pub title: String,
    pub username: Option<String>,
    /// Fixed mask for the preview. The import response contains no password.
    pub password_preview: String,
    pub is_note: bool,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub category: Option<String>,
    pub is_duplicate: bool,
    pub existing_match: Option<DuplicateMatch>,
    pub parse_error: Option<String>,
}

/// Info about an existing password that matches a CSV entry
#[derive(Debug, Clone, Serialize)]
pub struct DuplicateMatch {
    pub id: i64,
    pub title: String,
    pub username: Option<String>,
    pub url: Option<String>,
}

/// Response from import_passwords_csv
#[derive(Debug, Serialize)]
pub struct ImportCsvResponse {
    pub success: bool,
    pub mode: String,
    /// Available in both modes
    pub detected_format: String,
    pub total_parsed: usize,
    pub duplicate_count: usize,
    pub new_count: usize,
    pub error_count: usize,
    /// Preview: parsed entries with duplicate info. Import: None
    pub entries: Option<Vec<ParsedCsvEntry>>,
    /// Import mode: counts
    pub imported_count: usize,
    pub skipped_count: usize,
    pub overwritten_count: usize,
    /// Errors for individual entries
    pub errors: Vec<String>,
    pub incompatibilities: Vec<String>,
    pub available_files: usize,
    pub imported_files: usize,
    pub duplicate_files: usize,
    pub message: String,
}

/// Request for export
#[derive(Deserialize)]
pub struct ExportCsvRequest {
    #[serde(default)]
    pub confirm_plaintext: bool,
    /// Master password for re-authentication. None if using biometric.
    pub master_password: Option<String>,
}

/// Response from export_passwords_csv
#[derive(Serialize)]
pub struct ExportCsvResponse {
    pub success: bool,
    /// CSV content in memory (never written to disk by backend)
    pub csv_content: String,
    pub count: usize,
    pub message: String,
}

// ═══════════════════════ Internal Helpers ═══════════════════════

/// Unified re-authentication for CSV operations.
/// Accepts a master password or biometric auth.
/// Returns (user_id, vault_key) on success.
async fn authenticate_for_csv_op(
    master_password: &Option<String>,
    state: &AppState,
) -> Result<(i64, crate::secure_key::SecureKey), String> {
    let user_id = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié — session requise")?;

    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;
    let user = db
        .get_user_by_id(user_id)
        .await
        .map_err(|e| format!("Erreur DB: {}", e))?
        .ok_or("Utilisateur introuvable")?;

    match master_password {
        Some(ref password) if !password.is_empty() => {
            // ── Password authentication path ──
            verify_password(password, &user.password_hash)
                .map_err(|_| "❌ Mot de passe incorrect".to_string())?;
            let key = crate::get_or_fetch_vault_key(state, user_id).await?;
            Ok((user_id, key))
        }
        _ => {
            #[cfg(target_os = "android")]
            return Err("Saisissez le mot de passe maître pour cette opération.".into());

            #[cfg(not(target_os = "android"))]
            {
                // ── Biometric authentication path ──
                // This triggers the OS-level biometric prompt (Touch ID / Face ID / Windows Hello)
                let (bio_uid, _bio_name, key_bytes) = crate::biometric::biometric_login(
                    &super::biometric_cmds::biometric_dir(state).await?,
                    &user.username,
                    user_id,
                )
                .map_err(|e| format!("Échec de l'authentification biométrique: {}", e))?;

                // Verify biometric identity matches current session
                if bio_uid != user_id {
                    return Err(
                        "Incohérence d'identité — le compte biométrique ne correspond pas à la session"
                            .to_string(),
                    );
                }

                let key = crate::secure_key::SecureKey::new(key_bytes);
                Ok((user_id, key))
            }
        }
    }
}

/// Detect the CSV format from header names
fn detect_csv_format(headers: &csv::StringRecord, hint: Option<&str>) -> CsvFormat {
    // If a hint is provided and valid, use it
    if let Some(fmt) = hint {
        match fmt.to_lowercase().as_str() {
            "brave" | "chrome" | "chromium" | "edge" | "opera" | "vivaldi" => return CsvFormat::Chromium,
            "firefox" => return CsvFormat::Firefox,
            "bitwarden" => return CsvFormat::Bitwarden,
            "lastpass" => return CsvFormat::LastPass,
            "1password" | "onepassword" => return CsvFormat::OnePassword,
            "fluxlock" => return CsvFormat::FluXlock,
            "keepass" => return CsvFormat::KeePass,
            "keepassxc" => return CsvFormat::KeePassXC,
            "dashlane" => return CsvFormat::Dashlane,
            "protonpass" => return CsvFormat::ProtonPass,
            "safari" => return CsvFormat::Safari,
            _ => {} // "auto" or unknown → fall through to detection
        }
    }

    let h: Vec<String> = headers
        .iter()
        .map(|s| s.to_lowercase().trim().to_string())
        .collect();

    // Bitwarden: has login_uri or login_username (most specific)
    if h.iter().any(|c| c == "login_uri" || c == "login_username") {
        return CsvFormat::Bitwarden;
    }

    // LastPass: has both "extra" and "grouping"
    if h.iter().any(|c| c == "extra") && h.iter().any(|c| c == "grouping") {
        return CsvFormat::LastPass;
    }

    let has = |name: &str| h.iter().any(|item| item == name);
    if has("group") && has("title") && has("password") { return CsvFormat::KeePassXC; }
    if has("account") && has("login name") && has("password") { return CsvFormat::KeePass; }
    if has("vault") && has("type") && has("password") { return CsvFormat::ProtonPass; }
    if has("username2") && has("password") { return CsvFormat::Dashlane; }
    if (has("otpsecret") || has("otpauth")) && has("title") { return CsvFormat::Safari; }
    // FluXlock: has "title" and "category"
    if h.iter().any(|c| c == "title") && h.iter().any(|c| c == "category") {
        return CsvFormat::FluXlock;
    }

    // Chrome: has "name", "url", "username", "password" (no login_uri)
    if h.iter().any(|c| c == "name")
        && h.iter().any(|c| c == "url")
        && h.iter().any(|c| c == "username")
        && h.iter().any(|c| c == "password")
    {
        return CsvFormat::Chromium;
    }

    if ["url", "username", "password", "guid"]
        .iter()
        .all(|name| h.iter().any(|header| header == name))
        && h.iter()
            .any(|header| header == "httprealm" || header == "formactionorigin")
    {
        return CsvFormat::Firefox;
    }

    // 1Password: has "title" or "Title" + "password" or "Password"
    if h.iter().any(|c| c == "title") && h.iter().any(|c| c == "password") {
        return CsvFormat::OnePassword;
    }

    CsvFormat::Generic
}

fn format_name(f: &CsvFormat) -> String {
    match f {
        CsvFormat::Chromium => "Brave / Chrome".to_string(),
        CsvFormat::Firefox => "Firefox".to_string(),
        CsvFormat::Bitwarden => "Bitwarden".to_string(),
        CsvFormat::LastPass => "LastPass".to_string(),
        CsvFormat::OnePassword => "1Password".to_string(),
        CsvFormat::FluXlock => "FluXlock".to_string(),
        CsvFormat::KeePass | CsvFormat::KeePassXC => "KeePass / KeePassXC".into(),
        CsvFormat::Dashlane => "Dashlane".into(),
        CsvFormat::ProtonPass => "Proton Pass".into(),
        CsvFormat::Safari => "Safari / Apple Passwords".into(),
        CsvFormat::Generic => "Générique".to_string(),
    }
}

/// Map a CSV record to FluXlock fields using header-based column lookup.
/// Returns (title, username, password, url, notes, category)
fn map_record_to_fields(
    record: &csv::StringRecord,
    header_map: &HashMap<String, usize>,
    format: &CsvFormat,
) -> Result<
    (
        String,
        Option<String>,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
    ),
    String,
> {
    let get = |name: &str| -> Option<String> {
        header_map
            .get(name)
            .and_then(|&index| record.get(index))
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    };

    let (title, username, password, url, notes, mut category) =
        super::import_formats::map(format, &get);
    // A long provider folder path is represented without loss in the new
    // folder model. The historical category field retains its old size limit.
    if category.as_ref().is_some_and(|value| value.len() > MAX_CATEGORY)
        && category == super::import_formats::folder(format, &get) {
        category = None;
    }

    let url = url
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    let title = if !title.trim().is_empty() {
        title.trim().to_owned()
    } else {
        url.as_deref()
            .map(title_from_url)
            .unwrap_or_else(|| "Identifiant sans titre".into())
    };
    if password.is_empty() && !is_note_record(record, header_map, format) {
        return Err("Mot de passe vide ou type non importable".into());
    }
    if let Some(kind) = get("type") {
        if matches!(format, CsvFormat::Bitwarden | CsvFormat::ProtonPass) && !matches!(kind.to_ascii_lowercase().as_str(), "login" | "note" | "secure note" | "securenote") {
            return Err("Type de fiche incompatible avec cet import".into());
        }
    }
    if password.len() > MAX_PASSWORD {
        return Err(format!(
            "Mot de passe au-delà de la limite de {MAX_PASSWORD} octets"
        ));
    }

    // Never silently truncate imported credentials or metadata.
    for (name, value, limit) in [
        ("titre", Some(title.as_str()), MAX_TITLE),
        ("identifiant", username.as_deref(), MAX_USERNAME),
        ("URL", url.as_deref(), MAX_URL),
        ("notes", notes.as_deref(), MAX_NOTES),
        ("catégorie", category.as_deref(), MAX_CATEGORY),
    ] {
        if value.is_some_and(|v| v.len() > limit) { return Err(format!("Champ {name} trop long ({limit} octets)")); }
    }
    Ok((
        title,
        username,
        password,
        url,
        notes,
        category,
    ))
}

pub(super) fn title_from_url(value: &str) -> String {
    tauri::Url::parse(value)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_else(|| value.to_owned())
}

fn is_note_record(record: &csv::StringRecord, headers: &HashMap<String, usize>, format: &CsvFormat) -> bool {
    let value = |name: &str| headers.get(name).and_then(|&index| record.get(index));
    if matches!(format, CsvFormat::Bitwarden | CsvFormat::ProtonPass) {
        return value("type").is_some_and(|kind| matches!(kind.to_ascii_lowercase().as_str(), "note" | "secure note" | "securenote"));
    }
    *format == CsvFormat::Dashlane && !headers.contains_key("password") && (headers.contains_key("note") || headers.contains_key("notes"))
}

/// Build a header name → column index map (case-insensitive)
fn build_header_map(headers: &csv::StringRecord) -> HashMap<String, usize> {
    headers
        .iter()
        .enumerate()
        .map(|(idx, name)| (name.to_lowercase().trim().to_string(), idx))
        .collect()
}

/// Check if a parsed CSV entry matches an existing password (duplicate detection)
fn is_duplicate(
    title: &str,
    username: &Option<String>,
    url: &Option<String>,
    existing: &[Password],
) -> Option<DuplicateMatch> {
    let title_lower = title.trim().to_lowercase();
    let account = |value: &Option<String>| {
        value
            .as_deref()
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
    };
    let location = |value: &Option<String>| {
        value
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
    };
    for pw in existing {
        if pw.title.trim().to_lowercase() == title_lower
            && account(&pw.username) == account(username)
            && location(&pw.url) == location(url)
        {
            return Some(DuplicateMatch {
                id: pw.id,
                title: pw.title.clone(),
                username: pw.username.clone(),
                url: pw.url.clone(),
            });
        }
    }
    None
}

enum CsvOperation<'a> {
    Preview,
    Import(&'a [EntryAction]),
}

fn csv_operation<'a>(
    mode: &str,
    actions: Option<&'a [EntryAction]>,
) -> Result<CsvOperation<'a>, String> {
    match (mode, actions) {
        ("preview", _) => Ok(CsvOperation::Preview),
        ("import", Some(actions)) => Ok(CsvOperation::Import(actions)),
        ("import", None) => Err("Les actions par entrée sont requises pour importer.".into()),
        _ => Err("Mode d’import CSV invalide.".into()),
    }
}

#[tauri::command]
pub async fn import_passwords_csv(
    request: ImportCsvRequest,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<ImportCsvResponse, String> {
    import_passwords_csv_service(request, state.inner(), context).await
}

pub(crate) async fn import_passwords_csv_service(
    request: ImportCsvRequest,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<ImportCsvResponse, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    let csv_content = Zeroizing::new(request.csv_content);
    let master_password = Zeroizing::new(request.master_password);
    if csv_content.len() > MAX_CSV_SIZE {
        return Err("Le fichier CSV dépasse la limite de 10 Mio.".into());
    }
    if csv_content.trim().is_empty() {
        return Err("Le contenu CSV est vide.".into());
    }

    let operation = csv_operation(&request.mode, request.entry_actions.as_deref())?;
    crate::validate_session(&state).await?;
    let (user_id, key) = authenticate_for_csv_op(&master_password, &state).await?;
    drop(master_password);
    if matches!(operation, CsvOperation::Import(_)) && get_security_monitor().is_readonly().await {
        return Err("Le coffre est en lecture seule. L’import est indisponible.".into());
    }

    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Base de données non initialisée")?;
    if csv_content.trim_start_matches('\u{feff}').trim_start().starts_with('{') {
        let converted = super::import_json::convert(&csv_content)?;
        return process_converted(db, user_id, &key, converted, operation, None).await;
    }
    process_csv(
        db,
        user_id,
        &key,
        &csv_content,
        request.source_format.as_deref(),
        operation,
    )
    .await
}

async fn process_converted(db: &crate::database::Database, user_id: i64,
    key: &crate::secure_key::SecureKey, converted: super::import_json::Converted,
    operation: CsvOperation<'_>, files_dir: Option<&std::path::Path>) -> Result<ImportCsvResponse,String> {
        let import = matches!(operation, CsvOperation::Import(_));
        let mut owners = HashMap::new();
        let mut result = process_csv_with_owners(db, user_id, key, &converted.csv, Some("bitwarden"), operation, &mut owners).await?;
        if import {
            // Structured exports also contain folders with no entries.
            let mut folder_cache = {
                let mut conn = db.pool.acquire().await.map_err(|_| "Coffre indisponible")?;
                crate::folder_store::load(&mut conn, key, user_id).await?
            };
            for parts in converted.folders.iter() {
                let checkpoint = folder_cache.len();
                let parts = parts.iter().map(String::as_str).collect::<Vec<_>>();
                let result_folder = async {
                    let mut tx = db.pool.begin().await.map_err(|_| "Coffre indisponible")?;
                    crate::folder_store::ensure_path_cached(&mut tx, key, user_id, &parts, &mut folder_cache).await?;
                    tx.commit().await.map_err(|_| "Coffre indisponible")?;
                    Ok::<_, String>(())
                }.await;
                if let Err(error) = result_folder {
                    folder_cache.truncate(checkpoint);
                    result.incompatibilities.push(format!("Dossier source : {error}"));
                }
            }
        }
        result.detected_format = converted.label.into();
        result.incompatibilities.extend(converted.warnings);
    result.available_files = converted.files.len();
    if import && !converted.files.is_empty() {
        let files_dir = files_dir.ok_or("Répertoire de fichiers indisponible")?;
        super::import_archive::import_files(db, key, user_id, files_dir, converted.files, &owners, &mut result).await?;
    }
    if result.error_count > 0 { result.success = false; }
    Ok(result)
}

#[derive(Deserialize)]
pub struct ImportArchiveRequest {
    pub master_password: Option<String>,
    pub archive_base64: String,
    pub source_password: Option<String>,
    pub keyfile_base64: Option<String>,
    pub mode: String,
    pub entry_actions: Option<Vec<EntryAction>>,
}

#[tauri::command]
pub async fn import_vault_archive(request: ImportArchiveRequest, state: State<'_, AppState>,
    context: crate::vault::VaultContext) -> Result<ImportCsvResponse,String> {
    import_vault_archive_service(request, state.inner(), context).await
}

pub(crate) async fn import_vault_archive_service(request: ImportArchiveRequest, state: &AppState,
    context: crate::vault::VaultContext) -> Result<ImportCsvResponse,String> {
    let _lifecycle = crate::vault::access(state, &context).await?;
    let master = Zeroizing::new(request.master_password);
    let source_password = Zeroizing::new(request.source_password);
    if source_password.as_ref().is_some_and(|value| value.len() > 4096) {
        return Err("Mot de passe source trop long".into());
    }
    let archive = Zeroizing::new(request.archive_base64);
    let keyfile_encoded = Zeroizing::new(request.keyfile_base64);
    let operation = csv_operation(&request.mode, request.entry_actions.as_deref())?;
    crate::validate_session(state).await?;
    let (user, key) = authenticate_for_csv_op(&master, state).await?;
    drop(master);
    if matches!(operation, CsvOperation::Import(_)) && get_security_monitor().is_readonly().await {
        return Err("Le coffre est en lecture seule".into());
    }
    let bytes = super::import_archive::decode_base64(&archive, super::import_archive::MAX_ARCHIVE)?;
    drop(archive);
    let keyfile = keyfile_encoded.as_ref().map(|s| super::import_archive::decode_base64(s, 1024*1024)).transpose()?;
    drop(keyfile_encoded);
    // Heavy KDF and database parsing never execute on the async event loop.
    let converted = if bytes.starts_with(&[0x03,0xd9,0xa2,0x9a,0x67,0xfb,0x4b,0xb5]) {
        tokio::task::spawn_blocking(move || super::import_formats::keepass::kdbx(&bytes, source_password.as_deref(), keyfile.as_ref().map(|v| v.as_slice())))
            .await.map_err(|_| "Lecture KDBX interrompue")??
    } else {
        if keyfile.is_some() { return Err("Le fichier-clé est réservé aux bases KDBX".into()); }
        super::import_archive::convert(&bytes, source_password.as_deref(), None).await?
    };
    let files_dir = super::files::files_dir(state).await?;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    process_converted(db, user, &key, converted, operation, Some(&files_dir)).await
}

fn note_fingerprint(title: &str, body: &str) -> Result<[u8;32], String> {
    use sha2::Digest;
    let bytes = Zeroizing::new(serde_json::to_vec(&(title,body)).map_err(|_| "Note invalide")?);
    Ok(sha2::Sha256::digest(&*bytes).into())
}

async fn process_csv(
    db: &crate::database::Database,
    user_id: i64,
    encryption_key: &crate::secure_key::SecureKey,
    csv_content: &str,
    source_format: Option<&str>,
    operation: CsvOperation<'_>,
) -> Result<ImportCsvResponse, String> {
    process_csv_with_owners(db,user_id,encryption_key,csv_content,source_format,operation,&mut HashMap::new()).await
}

async fn process_csv_with_owners(
    db: &crate::database::Database,
    user_id: i64,
    encryption_key: &crate::secure_key::SecureKey,
    csv_content: &str,
    source_format: Option<&str>,
    operation: CsvOperation<'_>,
    owners: &mut HashMap<usize, crate::imported_attachments::Owner>,
) -> Result<ImportCsvResponse, String> {
    // ── Parse CSV headers ──
    let mut builder = csv::ReaderBuilder::new();
    builder.flexible(false).has_headers(true).trim(csv::Trim::Headers);
    // KeePass 1.x documents backslash-escaped quotes and backslashes.
    if csv_content.trim_start_matches('\u{feff}').lines().next().is_some_and(|line| line.to_ascii_lowercase().contains("\"login name\"")) {
        builder.escape(Some(b'\\')).double_quote(false);
    }
    let mut reader = builder.from_reader(csv_content.as_bytes());

    let headers = reader
        .headers()
        .map_err(|e| format!("Erreur lecture en-têtes CSV: {}", e))?
        .clone();

    let format = detect_csv_format(&headers, source_format);
    let header_map = build_header_map(&headers);
    let has_password_column = match format {
        CsvFormat::Bitwarden => header_map.contains_key("login_password"),
        CsvFormat::Generic => {
            header_map.contains_key("password") || header_map.contains_key("pass")
        }
        _ => header_map.contains_key("password"),
    };
    let note_only = format == CsvFormat::Dashlane && (header_map.contains_key("note") || header_map.contains_key("notes"));
    if (!has_password_column && !note_only) || header_map.len() != headers.len() {
        return Err(
            "Colonnes CSV non reconnues ou en double. Vérifiez le format sélectionné.".into(),
        );
    }

    let root = crate::password_store::migrate(db, encryption_key, user_id).await?;
    let existing_passwords = db
        .get_passwords(user_id)
        .await
        .map_err(|e| format!("Erreur récupération mots de passe: {}", e))?;

    // Decrypt existing passwords for duplicate comparison
    let mut decrypted_existing: Vec<Password> = Vec::new();
    for mut pw in existing_passwords {
        pw.title = crate::password_store::decrypt(&pw, &root, "title", &pw.title, encryption_key)?;
        pw.username = pw
            .username
            .as_deref()
            .map(|v| crate::password_store::decrypt(&pw, &root, "username", v, encryption_key))
            .transpose()?;
        pw.url = pw
            .url
            .as_deref()
            .map(|v| crate::password_store::decrypt(&pw, &root, "url", v, encryption_key))
            .transpose()?;
        decrypted_existing.push(pw);
    }

    // Notes without attachments can be compared exactly without exposing their contents.
    let note_snapshot = crate::sync_journal::snapshot("secure_notes", "n")?;
    let existing_notes: Vec<String> = sqlx::query_scalar(&format!("SELECT {note_snapshot} FROM secure_notes n WHERE n.user_id=? AND NOT EXISTS(SELECT 1 FROM note_attachments a WHERE a.note_id=n.id AND a.user_id=n.user_id)"))
        .bind(user_id).fetch_all(&db.pool).await.map_err(|e| e.to_string())?;
    let mut seen_notes = std::collections::HashSet::new();
    for raw in existing_notes {
        let raw = serde_json::from_str(&raw).map_err(|_| "Note existante invalide")?;
        let clear = crate::sync_portable::SecretValue(crate::commands::notes::sync_plain(&raw, encryption_key)?);
        seen_notes.insert(note_fingerprint(clear.0["title"].as_str().ok_or("Note invalide")?, clear.0["body"].as_str().ok_or("Note invalide")?)?);
    }
    // ── Parse all records ──
    let mut parsed_entries: Vec<ParsedCsvEntry> = Vec::new();
    let mut raw_passwords = Zeroizing::new(Vec::<String>::new());
    let mut raw_totp = Zeroizing::new(Vec::<Option<String>>::new());
    let mut raw_notes = Zeroizing::new(Vec::<Option<String>>::new());
    let mut raw_folders = Zeroizing::new(Vec::<Option<Vec<String>>>::new());
    let mut incompatibilities = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut error_count: usize = 0;
    let mut duplicate_count: usize = 0;
    let mut new_count: usize = 0;

    for (idx, result) in reader.records().enumerate() {
        match result {
            Ok(record) => match map_record_to_fields(&record, &header_map, &format) {
                Ok((title, username, password, url, notes, category)) => {
                    let is_note = is_note_record(&record, &header_map, &format);
                    let dup = if is_note { None } else { is_duplicate(&title, &username, &url, &decrypted_existing) };
                    let repeated = !is_note && !seen.insert((title.to_lowercase(), username.clone(), url.clone()));
                    if repeated { incompatibilities.push(format!("Ligne {} : doublon dans le fichier", idx+2)); }
                    let field = |name: &str| header_map.get(name).and_then(|&i| record.get(i)).filter(|v| !v.is_empty());
                    let folder_path = if let Some(value) = field("folder_path_json") {
                        serde_json::from_str::<Vec<String>>(value).map(Some).map_err(|_| "Chemin de dossier invalide".to_string())
                    } else {
                        Ok(super::import_formats::folder(&format, &|name| field(name).map(str::to_owned)).map(|path| {
                            super::import_formats::parts(&format, &path).into_iter().map(str::to_owned).collect()
                        }))
                    };
                    let folder_path = folder_path.and_then(|path| {
                        if let Some(parts) = &path {
                            crate::folder_store::validate_path(&parts.iter().map(String::as_str).collect::<Vec<_>>())?;
                        }
                        Ok(path)
                    });
                    let folder_error = folder_path.as_ref().err().cloned();
                    raw_folders.push(folder_path.unwrap_or_default().filter(|path| !path.is_empty()));
                    let otp = ["login_totp", "one-time password", "totp_secret", "totp", "otpsecret", "otpurl", "otpauth", "otp", "totp secret"]
                        .iter().find_map(|name| field(name));
                    let otp = otp.and_then(|value| {
                        if secure_vault_crypto::TotpConfig::parse(value).is_ok() { Some(value.to_owned()) }
                        else { incompatibilities.push(format!("Ligne {} : OTP incompatible", idx+2)); None }
                    });
                    raw_totp.push(otp);
                    let mut stored_notes = notes.clone();
                    // Preserve supported custom fields in the existing encrypted notes field.
                    if let Some(fields) = field("fields").or_else(|| field("custom fields")) {
                        let mut combined = stored_notes.clone().unwrap_or_default();
                        combined.push_str("\nChamps personnalisés :\n");
                        combined.push_str(fields);
                        if combined.len() <= MAX_NOTES { stored_notes = Some(combined); }
                        else { incompatibilities.push(format!("Ligne {} : champs personnalisés trop longs", idx+2)); }
                    }
                    // Secondary identifiers and structured URL modes have no native
                    // independent fields. Preserve their original values in encrypted notes.
                    for (column, label) in [("email", "E-mail associé"), ("username2", "Identifiant secondaire"), ("username3", "Identifiant supplémentaire"), ("autofillurls", "URI et modes d’autoremplissage source")] {
                        if let Some(value) = field(column) {
                            if username.as_deref() == Some(value) { continue; }
                            let mut combined = stored_notes.clone().unwrap_or_default();
                            combined.push('\n'); combined.push_str(label); combined.push_str(" : "); combined.push_str(value);
                            if combined.len() <= MAX_NOTES { stored_notes = Some(combined); }
                            else { incompatibilities.push(format!("Ligne {} : métadonnées {} trop longues", idx+2, label)); }
                        }
                    }
                    // Report columns whose values have no native interoperable representation.
                    let mapped = ["name", "title", "account", "service", "site", "username", "username2", "username3", "autofillurls", "login_username", "login name", "login", "email", "user", "password", "login_password", "pass", "url", "login_uri", "uri", "website", "web site", "notes", "note", "notesplain", "comment", "comments", "extra", "category", "folder", "collections", "group", "grouping", "tags", "vault", "type", "fields", "custom fields", "login_totp", "one-time password", "totp_secret", "totp", "otpsecret", "otpurl", "otpauth", "otp", "totp secret", "httprealm", "folder_path_json"];
                    let unsupported = header_map.iter().filter(|(name, index)| !mapped.contains(&name.as_str()) && record.get(**index).is_some_and(|v| !v.is_empty())).count();
                    if unsupported > 0 { incompatibilities.push(format!("Ligne {} : {} champ(s) de métadonnées non pris en charge", idx+2, unsupported)); }
                    if is_note && category.is_some() {
                        let mut body = stored_notes.take().unwrap_or_default();
                        body.push_str("\nDossier / tags : ");
                        body.push_str(category.as_deref().unwrap_or_default());
                        stored_notes = Some(body);
                    }
                    let note_duplicate = is_note && !seen_notes.insert(note_fingerprint(&title, stored_notes.as_deref().unwrap_or_default())?);
                    if note_duplicate { incompatibilities.push(format!("Ligne {} : note identique déjà présente", idx+2)); }
                    let is_dup = dup.is_some() || repeated || note_duplicate;
                    if folder_error.is_some() { error_count += 1; } else if is_dup { duplicate_count += 1; } else { new_count += 1; }
                    raw_notes.push(stored_notes);
                    parsed_entries.push(ParsedCsvEntry {
                        index: idx,
                        is_note,
                        title,
                        username,
                        password_preview: if is_note { "Note".into() } else { "••••••••".into() },
                        url,
                        notes,
                        category,
                        is_duplicate: is_dup,
                        existing_match: dup,
                        parse_error: folder_error,
                    });
                    raw_passwords.push(password);
                }
                Err(err) => {
                    error_count += 1;
                    parsed_entries.push(ParsedCsvEntry {
                        index: idx,
                        is_note: false,
                        title: String::new(),
                        username: None,
                        password_preview: String::new(),
                        url: None,
                        notes: None,
                        category: None,
                        is_duplicate: false,
                        existing_match: None,
                        parse_error: Some(err),
                    });
                    raw_passwords.push(String::new());
                    raw_totp.push(None);
                    raw_notes.push(None);
                    raw_folders.push(None);
                }
            },
            Err(e) => {
                error_count += 1;
                parsed_entries.push(ParsedCsvEntry {
                    index: idx,
                    is_note: false,
                    title: String::new(),
                    username: None,
                    password_preview: String::new(),
                    url: None,
                    notes: None,
                    category: None,
                    is_duplicate: false,
                    existing_match: None,
                    parse_error: Some(format!("Erreur de parsing ligne {}: {}", idx + 2, e)),
                });
                raw_passwords.push(String::new());
                raw_totp.push(None);
                    raw_notes.push(None);
                    raw_folders.push(None);
            }
        }
    }

    let total_parsed = parsed_entries.len();
    let parse_errors: Vec<String> = parsed_entries.iter().filter_map(|entry| entry.parse_error.as_ref().map(|error| format!("Ligne {} : {error}", entry.index+2))).collect();

    // ════════════════════ PREVIEW MODE ════════════════════
    let CsvOperation::Import(actions) = operation else {
        return Ok(ImportCsvResponse {
            success: true,
            mode: "preview".to_string(),
            detected_format: format_name(&format),
            total_parsed,
            duplicate_count,
            new_count,
            error_count,
            entries: Some(parsed_entries),
            imported_count: 0,
            skipped_count: 0,
            overwritten_count: 0,
            errors: parse_errors,
            incompatibilities,
            available_files: 0, imported_files: 0, duplicate_files: 0,
            message: format!(
                "{} entrées détectées (format {}): {} nouvelles, {} doublons, {} erreurs",
                total_parsed,
                format_name(&format),
                new_count,
                duplicate_count,
                error_count
            ),
        });
    };

    let mut folder_cache = {
        let mut conn = db.pool.acquire().await.map_err(|_| "Coffre indisponible")?;
        crate::folder_store::load(&mut conn, encryption_key, user_id).await?
    };
    // Build action lookup map: index → action
    let action_map: HashMap<usize, &EntryAction> = actions.iter().map(|a| (a.index, a)).collect();

    let mut imported_count: usize = 0;
    let mut skipped_count: usize = 0;
    let mut overwritten_count: usize = 0;
    let mut import_errors: Vec<String> = Vec::new();

    for (i, entry) in parsed_entries.iter().enumerate() {
        // Skip entries with parse errors
        if entry.parse_error.is_some() {
            skipped_count += 1;
            continue;
        }

        let action = action_map.get(&entry.index);
        let action_str = action.map(|a| a.action.as_str()).unwrap_or("skip");

        match action_str {
            "skip" => {
                skipped_count += 1;
            }
            "import" | "overwrite" => {
                let path = raw_folders[i].as_ref().map(|parts| parts.iter().map(String::as_str).collect::<Vec<_>>());
                let folder_checkpoint = folder_cache.len();
                if entry.is_note {
                    if action_str != "import" { import_errors.push(format!("Ligne {} : remplacement de note non pris en charge", entry.index+2)); continue; }
                    let result = async {
                        let mut tx = db.pool.begin().await.map_err(|e| e.to_string())?;
                        let body = raw_notes[i].as_deref().unwrap_or_default();
                        let id = crate::commands::notes::sync_write(&mut tx, encryption_key, user_id, None, &entry.title, body, None).await?;
                        crate::sync_journal::finish_note(&mut tx,user_id,id).await?;
                        if let Some(path) = &path {
                            let folder = crate::folder_store::ensure_path_cached(&mut tx, encryption_key, user_id, path, &mut folder_cache).await?;
                            crate::folder_store::assign(&mut tx, encryption_key, user_id, "secure_notes", id, folder.as_deref()).await?;
                        }
                        tx.commit().await.map_err(|e| e.to_string())?;
                        Ok::<_, String>(id)
                    }.await;
                    if result.is_err() { folder_cache.truncate(folder_checkpoint); }
                    match result { Ok(id) => { imported_count += 1; owners.insert(entry.index,("secure_notes",id)); }, Err(_) => import_errors.push(format!("Ligne {} : échec de création de la note", entry.index+2)) }
                    continue;
                }
                let raw_password = &raw_passwords[i];
                if raw_password.is_empty() {
                    import_errors.push(format!(
                        "Ligne {}: mot de passe vide, ignoré",
                        entry.index + 2
                    ));
                    skipped_count += 1;
                    continue;
                }

                if action_str == "overwrite" {
                    let matched_id = entry.existing_match.as_ref().map(|matched| matched.id);
                    let requested_id = action.and_then(|action| action.overwrite_id);
                    let Some(overwrite_id) = matched_id
                        .filter(|id| requested_id.is_none_or(|requested| requested == *id))
                    else {
                        import_errors.push(format!(
                            "Ligne {} : la fiche à remplacer ne correspond plus au doublon.",
                            entry.index + 2
                        ));
                        skipped_count += 1;
                        continue;
                    };

                    let request = crate::UpdatePasswordRequest {
                        id: overwrite_id,
                        title: entry.title.clone(),
                        username: entry.username.clone(),
                        password: raw_password.to_owned(),
                        url: entry.url.clone(),
                        notes: raw_notes[i].clone(),
                        category: entry.category.clone(),
                        totp_secret: raw_totp[i].clone(),
                    };
                    let result = async {
                        let mut tx = db.pool.begin().await.map_err(|_| "Coffre indisponible")?;
                        let changed = crate::password_store::update_in(&mut tx, encryption_key, user_id, &request).await?;
                        if changed {
                            if let Some(path) = &path {
                                let folder = crate::folder_store::ensure_path_cached(&mut tx, encryption_key, user_id, path, &mut folder_cache).await?;
                                crate::folder_store::assign(&mut tx, encryption_key, user_id, "passwords", overwrite_id, folder.as_deref()).await?;
                            }
                        }
                        tx.commit().await.map_err(|_| "Coffre indisponible")?;
                        Ok::<_, String>(changed)
                    }.await;
                    if !matches!(result, Ok(true)) { folder_cache.truncate(folder_checkpoint); }
                    match result {
                        Ok(true) => {
                            overwritten_count += 1;
                            owners.insert(entry.index,("passwords",overwrite_id));
                            let _ = db
                                .log_action(
                                    user_id,
                                    "CSV_OVERWRITE",
                                    "password",
                                    Some(overwrite_id),
                                )
                                .await;
                        }
                        Ok(false) => {
                            import_errors.push(format!(
                                "Ligne {} : la fiche à remplacer est introuvable.",
                                entry.index + 2
                            ));
                        }
                        Err(e) => {
                            import_errors.push(format!(
                                "Ligne {}: erreur mise à jour \"{}\" — {}",
                                entry.index + 2,
                                entry.title,
                                e
                            ));
                        }
                    }
                } else {
                    // Create new entry
                    let request = crate::CreatePasswordRequest {
                        title: entry.title.clone(),
                        username: entry.username.clone(),
                        password: raw_password.to_owned(),
                        url: entry.url.clone(),
                        notes: raw_notes[i].clone(),
                        category: entry.category.clone(),
                        totp_secret: raw_totp[i].clone(),
                    };
                    let result = async {
                        let mut tx = db.pool.begin().await.map_err(|_| "Coffre indisponible")?;
                        let id = crate::password_store::insert_in(&mut tx, encryption_key, user_id, &request).await?;
                        if let Some(path) = &path {
                            let folder = crate::folder_store::ensure_path_cached(&mut tx, encryption_key, user_id, path, &mut folder_cache).await?;
                            crate::folder_store::assign(&mut tx, encryption_key, user_id, "passwords", id, folder.as_deref()).await?;
                        }
                        tx.commit().await.map_err(|_| "Coffre indisponible")?;
                        Ok::<_, String>(id)
                    }.await;
                    if result.is_err() { folder_cache.truncate(folder_checkpoint); }
                    match result {
                        Ok(new_id) => {
                            imported_count += 1;
                            owners.insert(entry.index,("passwords",new_id));
                            let _ = db
                                .log_action(user_id, "CSV_IMPORT", "password", Some(new_id))
                                .await;
                        }
                        Err(e) => {
                            import_errors.push(format!(
                                "Ligne {}: erreur création \"{}\" — {}",
                                entry.index + 2,
                                entry.title,
                                e
                            ));
                        }
                    }
                }
            }
            other => {
                import_errors.push(format!(
                    "Ligne {}: action inconnue \"{}\"",
                    entry.index + 2,
                    other
                ));
                skipped_count += 1;
            }
        }
    }

    // ── Audit log ──
    let _ = db
        .log_action(user_id, "CSV_IMPORT_BATCH", "password", None)
        .await;

    let success = import_errors.is_empty();
    let error_count = error_count + import_errors.len();
    import_errors.extend(parse_errors);
    Ok(ImportCsvResponse {
        success,
        mode: "import".to_string(),
        detected_format: format_name(&format),
        total_parsed,
        duplicate_count,
        new_count,
        error_count,
        entries: None,
        imported_count,
        skipped_count,
        overwritten_count,
        errors: import_errors,
        incompatibilities,
        available_files: 0, imported_files: 0, duplicate_files: 0,
        message: format!(
            "Import terminé: {} importés, {} écrasés, {} ignorés",
            imported_count, overwritten_count, skipped_count
        ),
    })
}

/// Export all passwords as a CSV string.
///
/// The CSV content is generated in memory and returned to the frontend
/// which handles the file save dialog. No file is written to disk.
///
/// Re-authentication is mandatory (master password OR biometric).
#[tauri::command]
pub async fn export_passwords_csv(
    request: ExportCsvRequest,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<ExportCsvResponse, String> {
    export_passwords_csv_service(request, state.inner(), context).await
}

pub(crate) async fn export_passwords_csv_service(
    mut request: ExportCsvRequest,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<ExportCsvResponse, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    let master_password = Zeroizing::new(std::mem::take(&mut request.master_password));
    if !request.confirm_plaintext { return Err("Confirmation explicite de l’export en clair requise".into()); }
    let (user_id, encryption_key) = authenticate_for_csv_op(&master_password, state).await?;
    drop(master_password);

    // ── Retrieve and decrypt all passwords ──
    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;
    let root = crate::password_store::migrate(db, &encryption_key, user_id).await?;
    let passwords = db
        .get_passwords(user_id)
        .await
        .map_err(|e| format!("Erreur récupération mots de passe: {}", e))?;

    // ── Build CSV in memory ──
    let mut csv_writer = csv::Writer::from_writer(Vec::new());

    // Write FluXlock native format header
    csv_writer
        .write_record(["title", "username", "password", "url", "notes", "category", "totp_secret", "folder_path_json"])
        .map_err(|e| format!("Erreur écriture en-têtes CSV: {}", e))?;

    let folder_paths = crate::folder_store::password_paths(db, &encryption_key, user_id).await?;
    let mut count: usize = 0;
    for pw in &passwords {
        let read = |v: &str, field: &str| {
            crate::password_store::decrypt(pw, &root, field, v, &encryption_key).map(Zeroizing::new)
        };
        let title = read(&pw.title, "title")?;
        let username = pw
            .username
            .as_deref()
            .map(|v| read(v, "username"))
            .transpose()?
            .unwrap_or_default();
        let password = read(&pw.password, "password")?;
        let url = pw
            .url
            .as_deref()
            .map(|v| read(v, "url"))
            .transpose()?
            .unwrap_or_default();
        let notes = pw
            .notes
            .as_deref()
            .map(|v| read(v, "notes"))
            .transpose()?
            .unwrap_or_default();
        let category = pw
            .category
            .as_deref()
            .map(|v| read(v, "category"))
            .transpose()?
            .unwrap_or_default();
        let totp = pw.totp_secret.as_deref().map(|v| read(v, "totp_secret")).transpose()?.unwrap_or_default();
        csv_writer
            .write_record([
                title.as_str(),
                username.as_str(),
                password.as_str(),
                url.as_str(),
                notes.as_str(),
                category.as_str(),
                totp.as_str(),
                folder_paths.get(&pw.id).map(String::as_str).unwrap_or(""),
            ])
            .map_err(|e| format!("Erreur écriture CSV ligne: {}", e))?;
        count += 1;
    }

    csv_writer
        .flush()
        .map_err(|e| format!("Erreur flush CSV: {}", e))?;

    let csv_bytes = csv_writer
        .into_inner()
        .map_err(|e| format!("Erreur finalisation CSV: {}", e))?;

    let csv_content =
        String::from_utf8(csv_bytes).map_err(|_| "Erreur encodage CSV UTF-8".to_string())?;

    // ── Audit log ──
    let _ = db.log_action(user_id, "CSV_EXPORT", "password", None).await;

    let message = format!("{} mots de passe exportés avec succès", count);

    Ok(ExportCsvResponse {
        success: true,
        csv_content,
        count,
        message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{database::Database, secure_key::SecureKey};

    #[derive(Deserialize)]
    struct Fixture {
        id: String,
        label: String,
        csv: String,
        expected: Vec<serde_json::Value>,
    }

    async fn test_vault(dir: &std::path::Path) -> (Database, i64, SecureKey) {
        let db = Database::new(&dir.join("vault.db")).await.unwrap();
        db.initialize().await.unwrap();
        let user = db
            .create_user("fixture", "test@example.test", "hash", "salt")
            .await
            .unwrap();
        (db, user, SecureKey::from_slice(&[19; 32]))
    }

    fn action(index: usize, action: &str, overwrite_id: Option<i64>) -> EntryAction {
        EntryAction {
            index,
            action: action.into(),
            overwrite_id,
        }
    }

    #[tokio::test]
    async fn keepassxc_nested_groups_are_real_folders_and_invalid_path_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let (db, user, key) = test_vault(dir.path()).await;
        let csv = "Group,Title,Username,Password,URL,Notes,TOTP\nRoot/Travail/Projets,Compte,alice,synthetic,https://example.test,Note,JBSWY3DPEHPK3PXP";
        let preview = process_csv(&db, user, &key, csv, Some("keepassxc"), CsvOperation::Preview).await.unwrap();
        assert_eq!(preview.new_count, 1);
        let before: i64 = sqlx::query_scalar("SELECT count(*) FROM vault_folders WHERE id<>'default'").fetch_one(&db.pool).await.unwrap();
        assert_eq!(before, 0);
        let report = process_csv(&db, user, &key, csv, Some("keepassxc"), CsvOperation::Import(&[action(0, "import", None)])).await.unwrap();
        assert_eq!(report.imported_count, 1);
        let id = db.get_passwords(user).await.unwrap()[0].id;
        let paths = crate::folder_store::password_paths(&db, &key, user).await.unwrap();
        assert_eq!(serde_json::from_str::<Vec<String>>(&paths[&id]).unwrap(), ["Root", "Travail", "Projets"]);
        let native = r#"title,username,password,url,notes,category,totp_secret,folder_path_json
Other,bob,synthetic2,,,,,"[""A/B"",""C""]""#;
        let report = process_csv(&db, user, &key, native, Some("fluxlock"), CsvOperation::Import(&[action(0, "import", None)])).await.unwrap();
        assert_eq!(report.imported_count, 1);
        let paths = crate::folder_store::password_paths(&db, &key, user).await.unwrap();
        assert!(paths.values().any(|path| serde_json::from_str::<Vec<String>>(path).unwrap() == ["A/B", "C"]));
        let invalid = format!("Group,Title,Username,Password,URL,Notes,TOTP\n{},Invalid,bob,synthetic,,,", "a/".repeat(33));
        let report = process_csv(&db, user, &key, &invalid, Some("keepassxc"), CsvOperation::Import(&[action(0, "import", None)])).await.unwrap();
        assert_eq!(report.imported_count, 0);
        assert_eq!(report.error_count, 1);
        assert_eq!(db.get_passwords(user).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn csv_duplicate_identity_matches_native_empty_fields_without_rewriting_them() {
        let dir = tempfile::tempdir().unwrap();
        let (db, user, key) = test_vault(dir.path()).await;
        let request = crate::CreatePasswordRequest {
            title: "  Native account  ".into(),
            username: Some("".into()),
            password: "synthetic native secret".into(),
            url: Some(" https://fixture.example.test/path ".into()),
            notes: None,
            category: None,
            totp_secret: None,
        };
        let id = crate::password_store::insert(&db, &key, user, &request)
            .await
            .unwrap();
        let csv="title,username,password,url,notes,category\nNative account,,changed,https://fixture.example.test/path,,";
        let preview = process_csv(&db, user, &key, csv, None, CsvOperation::Preview)
            .await
            .unwrap();
        assert_eq!(preview.duplicate_count, 1);
        assert_eq!(
            preview.entries.unwrap()[0]
                .existing_match
                .as_ref()
                .unwrap()
                .id,
            id
        );
        let row = db.get_password(id, user).await.unwrap().unwrap();
        let root = crate::password_store::migrate(&db, &key, user)
            .await
            .unwrap();
        assert_eq!(
            crate::password_store::decrypt(&row, &root, "title", &row.title, &key).unwrap(),
            "  Native account  "
        );
        assert_eq!(
            crate::password_store::decrypt(
                &row,
                &root,
                "username",
                row.username.as_deref().unwrap(),
                &key
            )
            .unwrap(),
            ""
        );
        assert_eq!(
            crate::password_store::decrypt(&row, &root, "url", row.url.as_deref().unwrap(), &key)
                .unwrap(),
            " https://fixture.example.test/path "
        );
        let mut spaced = request;
        spaced.username = Some(" ".into());
        let second = crate::password_store::insert(&db, &key, user, &spaced)
            .await
            .unwrap();
        let csv="title,username,password,url\nNative account, ,changed,https://fixture.example.test/path";
        let preview = process_csv(&db, user, &key, csv, None, CsvOperation::Preview)
            .await
            .unwrap();
        assert_eq!(preview.duplicate_count, 1);
        assert_eq!(
            preview.entries.unwrap()[0]
                .existing_match
                .as_ref()
                .unwrap()
                .id,
            second
        );
    }

    fn decrypt_optional(
        value: Option<&str>,
        row: &Password,
        root: &str,
        key: &SecureKey,
        field: &str,
    ) -> Option<String> {
        value.map(|value| crate::password_store::decrypt(row, root, field, value, key).unwrap())
    }

    #[tokio::test]
    async fn csv_preserves_otp_custom_fields_and_reports_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let (db, user, key) = test_vault(dir.path()).await;
        let csv = "folder,type,name,notes,fields,login_uri,login_username,login_password,login_totp\nWork,login,Example,Note,custom: value,https://example.test,alice,secret,JBSWY3DPEHPK3PXP\nWork,login,Example,Note,,https://example.test,alice,secret,invalid!";
        let preview = process_csv(&db, user, &key, csv, None, CsvOperation::Preview).await.unwrap();
        assert_eq!(preview.duplicate_count, 1);
        assert_eq!(preview.incompatibilities.len(), 2);
        let result = process_csv(&db, user, &key, csv, None, CsvOperation::Import(&[action(0, "import", None)])).await.unwrap();
        assert_eq!(result.imported_count, 1);
        let row = db.get_passwords(user).await.unwrap().remove(0);
        let root = crate::password_store::migrate(&db, &key, user).await.unwrap();
        assert_eq!(decrypt_optional(row.totp_secret.as_deref(), &row, &root, &key, "totp_secret").as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert!(decrypt_optional(row.notes.as_deref(), &row, &root, &key, "notes").unwrap().contains("custom: value"));
    }

    #[tokio::test]
    async fn bitwarden_json_import_preserves_notes_and_reports_passkeys() {
        let dir = tempfile::tempdir().unwrap();
        let (db,user,key) = test_vault(dir.path()).await;
        let json = r#"{"encrypted":false,"folders":[{"id":"a","name":"Work"}],"items":[{"type":1,"name":"login","folderId":"a","login":{"username":"alice","password":"synthetic","totp":"JBSWY3DPEHPK3PXP","uris":[{"uri":"https://example.test"}],"fido2Credentials":[{}]}},{"type":2,"name":"note","notes":"private note"},{"type":3,"name":"card"}]}"#;
        let converted = super::super::import_json::convert(json).unwrap();
        assert_eq!(converted.warnings.len(),1);
        let preview = process_csv(&db,user,&key,&converted.csv,Some("bitwarden"),CsvOperation::Preview).await.unwrap();
        assert_eq!(preview.error_count,1);
        let entries = preview.entries.unwrap();
        assert!(entries[1].is_note);
        let actions = [action(0,"import",None),action(1,"import",None)];
        let result = process_csv(&db,user,&key,&converted.csv,Some("bitwarden"),CsvOperation::Import(&actions)).await.unwrap();
        assert_eq!(result.imported_count,2);
        assert_eq!(db.get_passwords(user).await.unwrap().len(),1);
        let notes: i64 = sqlx::query_scalar("SELECT count(*) FROM secure_notes").fetch_one(&db.pool).await.unwrap();
        assert_eq!(notes,1);
        let repeated = process_csv(&db,user,&key,&converted.csv,Some("bitwarden"),CsvOperation::Preview).await.unwrap();
        assert_eq!(repeated.duplicate_count,2);
        assert!(super::super::import_json::convert(r#"{"encrypted":true}"#).is_err());
    }

    #[tokio::test]
    async fn csv_market_exports_round_trip_through_the_vault() {
        let cases: Vec<Fixture> = serde_json::from_str(include_str!(
            "../../../tests/fixtures/password-imports.json"
        ))
        .unwrap();
        let mut reports = Vec::new();

        for fixture in cases {
            let dir = tempfile::tempdir().unwrap();
            let (db, user_id, key) = test_vault(dir.path()).await;
            let preview = process_csv(
                &db,
                user_id,
                &key,
                &fixture.csv,
                None,
                CsvOperation::Preview,
            )
            .await
            .unwrap();
            let entries = preview.entries.as_ref().unwrap();
            assert!(db.get_passwords(user_id).await.unwrap().is_empty());
            assert_eq!(preview.detected_format, fixture.label);
            assert_eq!(preview.new_count, fixture.expected.len());
            assert_eq!(preview.error_count, usize::from(fixture.id == "brave"));
            let actions: Vec<_> = entries
                .iter()
                .filter(|entry| entry.parse_error.is_none())
                .map(|entry| action(entry.index, "import", None))
                .collect();

            for (entry, expected) in entries.iter().zip(&fixture.expected) {
                assert_eq!(entry.title, expected["title"]);
                assert_eq!(serde_json::json!(entry.username), expected["username"]);
                assert_eq!(serde_json::json!(entry.url), expected["url"]);
                assert_eq!(serde_json::json!(entry.category), expected["category"]);
                assert_eq!(serde_json::json!(entry.notes), expected["notes"]);
                assert_eq!(entry.password_preview, "••••••••");
                assert!(!serde_json::to_string(&preview)
                    .unwrap()
                    .contains(expected["password"].as_str().unwrap()));
            }

            let imported = process_csv(
                &db,
                user_id,
                &key,
                &fixture.csv,
                None,
                CsvOperation::Import(&actions),
            )
            .await
            .unwrap();
            assert!(imported.success);
            assert_eq!(imported.imported_count, fixture.expected.len());
            assert_eq!(imported.skipped_count, preview.error_count);
            let root = crate::password_store::migrate(&db, &key, user_id)
                .await
                .unwrap();
            let mut passwords = db.get_passwords(user_id).await.unwrap();
            passwords.sort_by_key(|password| password.id);
            assert_eq!(passwords.len(), fixture.expected.len());
            let displayed: Vec<_> = passwords
                .into_iter()
                .zip(&fixture.expected)
                .map(|(mut stored, expected)| {
                    assert!(stored.password.starts_with("v3:field:"));
                    assert!(stored.title.starts_with("v3:field:"));
                    assert_ne!(stored.password, expected["password"]);
                    stored.title = crate::password_store::decrypt(
                        &stored,
                        &root,
                        "title",
                        &stored.title,
                        &key,
                    )
                    .unwrap();
                    stored.password = crate::password_store::decrypt(
                        &stored,
                        &root,
                        "password",
                        &stored.password,
                        &key,
                    )
                    .unwrap();
                    stored.username = decrypt_optional(
                        stored.username.as_deref(),
                        &stored,
                        &root,
                        &key,
                        "username",
                    );
                    stored.url =
                        decrypt_optional(stored.url.as_deref(), &stored, &root, &key, "url");
                    stored.notes =
                        decrypt_optional(stored.notes.as_deref(), &stored, &root, &key, "notes");
                    stored.category = decrypt_optional(
                        stored.category.as_deref(),
                        &stored,
                        &root,
                        &key,
                        "category",
                    );
                    if let Some(otp) = expected["totp_secret"].as_str() {
                        assert_eq!(decrypt_optional(stored.totp_secret.as_deref(), &stored, &root, &key, "totp_secret").as_deref(), Some(otp));
                    }
                    let value = serde_json::to_value(stored).unwrap();
                    for field in ["title", "password", "username", "url", "notes", "category"] {
                        let expected_field = if field == "notes" && expected.get("stored_notes").is_some() { "stored_notes" } else { field };
                        assert_eq!(value[field], expected[expected_field], "{} field {field}", fixture.label);
                    }
                    value
                })
                .collect();

            let repeated = process_csv(
                &db,
                user_id,
                &key,
                &fixture.csv,
                None,
                CsvOperation::Preview,
            )
            .await
            .unwrap();
            assert_eq!(repeated.duplicate_count, fixture.expected.len());
            assert_eq!(repeated.new_count, 0);
            reports.push(serde_json::json!({
                "id": fixture.id,
                "label": fixture.label,
                "csv": fixture.csv,
                "preview": preview,
                "imported": imported,
                "repeated": repeated,
                "passwords": displayed,
            }));
        }

        // Used by browser tests to render actual backend responses with fictitious data.
        if let Some(path) = std::env::var_os("FLUXLOCK_CSV_TEST_RESULTS") {
            let report = std::fs::File::create(path).unwrap();
            serde_json::to_writer(report, &reports).unwrap();
        }
    }

    #[tokio::test]
    async fn csv_rejects_ambiguous_input_and_protects_the_overwrite_target() {
        let dir = tempfile::tempdir().unwrap();
        let (db, user_id, key) = test_vault(dir.path()).await;
        let initial =
            "name,url,username,password\nExemple,https://one.example.test/,fixture,initial";
        let other = "name,url,username,password\nExemple,https://two.example.test/,fixture,autre";
        let replacement =
            "name,url,username,password\nExemple,https://one.example.test/,fixture,nouveau";
        let add = [action(0, "import", None)];
        for csv in [initial, other] {
            let report = process_csv(&db, user_id, &key, csv, None, CsvOperation::Import(&add))
                .await
                .unwrap();
            assert_eq!(report.imported_count, 1);
            assert_eq!(report.duplicate_count, 0);
        }

        let preview = process_csv(
            &db,
            user_id,
            &key,
            replacement,
            Some("brave"),
            CsvOperation::Preview,
        )
        .await
        .unwrap();
        let expected_id = preview.entries.unwrap()[0]
            .existing_match
            .as_ref()
            .unwrap()
            .id;
        let rows = db.get_passwords(user_id).await.unwrap();
        let other_id = rows.iter().find(|row| row.id != expected_id).unwrap().id;
        let wrong_action = [action(0, "overwrite", Some(other_id))];
        let report = process_csv(
            &db,
            user_id,
            &key,
            replacement,
            None,
            CsvOperation::Import(&wrong_action),
        )
        .await
        .unwrap();
        assert!(!report.success);
        assert_eq!(report.overwritten_count, 0);
        assert_eq!(
            {
                let row = db.get_password(other_id, user_id).await.unwrap().unwrap();
                let root = crate::password_store::migrate(&db, &key, user_id)
                    .await
                    .unwrap();
                crate::password_store::decrypt(&row, &root, "password", &row.password, &key)
                    .unwrap()
            },
            "autre"
        );

        let overwrite = [action(0, "overwrite", Some(expected_id))];
        let report = process_csv(
            &db,
            user_id,
            &key,
            replacement,
            None,
            CsvOperation::Import(&overwrite),
        )
        .await
        .unwrap();
        assert!(report.success);
        assert_eq!(report.overwritten_count, 1);
        assert_eq!(
            {
                let row = db
                    .get_password(expected_id, user_id)
                    .await
                    .unwrap()
                    .unwrap();
                let root = crate::password_store::migrate(&db, &key, user_id)
                    .await
                    .unwrap();
                crate::password_store::decrypt(&row, &root, "password", &row.password, &key)
                    .unwrap()
            },
            "nouveau"
        );

        assert!(csv_operation("unexpected", Some(&add)).is_err());
        assert!(csv_operation("import", None).is_err());
        for csv in [
            "title,site\nExemple,example.test",
            "title,password,Password\nExemple,un,deux",
        ] {
            assert!(
                process_csv(&db, user_id, &key, csv, None, CsvOperation::Preview)
                    .await
                    .is_err()
            );
        }
        let long = format!(
            "name,url,username,password\nExemple,,fixture,{}",
            "é".repeat(MAX_PASSWORD)
        );
        let report = process_csv(&db, user_id, &key, &long, None, CsvOperation::Preview)
            .await
            .unwrap();
        assert_eq!(report.error_count, 1);
        assert_eq!(db.get_passwords(user_id).await.unwrap().len(), 2);
    }
}
