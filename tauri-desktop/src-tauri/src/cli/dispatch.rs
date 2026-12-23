//! Typed CLI actions route to the GUI's native services, including their context
//! checks, encryption, validation and transactional mutation journal.
use super::model::{json, parse, Action, Kind, Request};
use crate::{commands as native, sync_portable::SecretValue, vault::VaultContext, AppState};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;
fn missing() -> String {
    "Objet introuvable dans ce coffre".into()
}
fn redact(value: &mut Value) {
    match value {
        Value::Array(rows) => {
            for row in rows {
                redact(row)
            }
        }
        Value::Object(row) => {
            for field in [
                "password",
                "totp_secret",
                "secret_uri",
                "card_number",
                "cvv",
                "document_number",
                "key_data",
                "private_key",
                "user_handle",
                "file_path",
                "notes",
                "sd_jwt_credential",
            ] {
                if let Some(mut old) = row.remove(field) {
                    crate::sync_journal::wipe_json(&mut old);
                }
            }
        }
        _ => {}
    }
}
pub(crate) fn strip_windows_verbatim(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    if let Some(s) = path.to_str() {
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            if !rest.starts_with(r"UNC\") && rest.as_bytes().get(1) == Some(&b':') {
                return PathBuf::from(rest);
            }
        }
    }
    path
}
pub(super) fn source(path: &str) -> Result<PathBuf, String> {
    let original = Path::new(path);
    let meta = std::fs::symlink_metadata(original).map_err(|_| "Fichier source inaccessible")?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err("Le fichier source doit être un fichier ordinaire sans lien symbolique".into());
    }
    original
        .canonicalize()
        .map(strip_windows_verbatim)
        .map_err(|_| "Chemin source invalide".into())
}
pub(super) fn destination(path: &str) -> Result<PathBuf, String> {
    let path = Path::new(path);
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|n| crate::commands::files::valid_export_name(n))
        .ok_or("Nom de destination invalide")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = parent
        .canonicalize()
        .map(strip_windows_verbatim)
        .map_err(|_| "Dossier de destination inaccessible")?;
    if !parent.is_dir() {
        return Err("Destination invalide".into());
    }
    let target = parent.join(name);
    match std::fs::symlink_metadata(&target) {
        Ok(_) => return Err("La destination existe déjà".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("Destination inaccessible".into()),
    }
    Ok(target)
}
async fn list(
    state: &AppState,
    context: VaultContext,
    kind: Kind,
    offset: i64,
    limit: i64,
) -> Result<Value, String> {
    if offset < 0 || !(1..=1000).contains(&limit) {
        return Err("Pagination invalide (limite1–1000)".into());
    }
    if kind == Kind::Notes {
        return json(
            native::list_notes_service(None, Some(offset), Some(limit), state, context).await?,
        );
    }
    raw_list(state, &context, kind, offset, limit).await
}
async fn raw_list(
    state: &AppState,
    context: &VaultContext,
    kind: Kind,
    offset: i64,
    limit: i64,
) -> Result<Value, String> {
    let _life = crate::vault::access(state, context).await?;
    let user = crate::validate_session(state).await?;
    let key = crate::get_or_fetch_vault_key(state, user).await?;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    if kind == Kind::Documents {
        crate::identity_store::migrate(db, &key, user).await?;
    }
    if kind == Kind::Passwords {
        crate::password_store::migrate(db, &key, user).await?;
    }
    if kind == Kind::Cards {
        crate::card_store::migrate(db, &key, user).await?;
    }
    if kind == Kind::Keys {
        crate::key_store::migrate(db, &key, user).await?;
    }
    let table = kind.table();
    let snapshot = crate::sync_journal::snapshot(table, "n")?;
    let rows: Vec<(i64, String)> = sqlx::query_as(&format!(
        "SELECT id,{snapshot} FROM {table} n WHERE user_id=? ORDER BY id LIMIT ? OFFSET ?"
    ))
    .bind(user)
    .bind(limit)
    .bind(offset)
    .fetch_all(&db.pool)
    .await
    .map_err(|_| "Liste illisible")?;
    let total: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {table} WHERE user_id=?"))
        .bind(user)
        .fetch_one(&db.pool)
        .await
        .map_err(|_| "Liste illisible")?;
    if kind == Kind::Passkeys {
        let rows = rows
            .into_iter()
            .map(|(_, raw)| {
                serde_json::from_str(&raw).map_err(|_| "Métadonnées passkey illisibles".to_owned())
            })
            .collect::<Result<Vec<crate::database::PasskeyEntry>, _>>()?;
        let mut items = crate::passkey_service::metadata_rows(rows, user, &key)?;
        for row in &mut items {
            redact(row);
        }
        return Ok(json!({"items":items,"total":total}));
    }
    let mut items = Vec::new();
    for (id, raw) in rows {
        let raw: Value = serde_json::from_str(&raw).map_err(|_| "Objet illisible")?;
        if matches!(
            kind,
            Kind::Keys | Kind::Passwords | Kind::Cards | Kind::Documents
        ) && !raw["crypto_id"].is_string()
        {
            return Err(crate::key_store::invalid());
        }
        let mut plain = crate::sync_portable::decode_metadata(table, &raw, &key)?;
        redact(&mut plain.0);
        plain.0["id"] = id.into();
        items.push(plain.take());
    }
    Ok(json!({"items":items,"total":total}))
}
async fn get(
    state: &AppState,
    context: VaultContext,
    kind: Kind,
    id: i64,
    reveal: bool,
) -> Result<Value, String> {
    if id < 1 {
        return Err(missing());
    }
    if kind == Kind::Notes {
        let mut note = json(native::get_note_service(id, state, context).await?)?;
        if !reveal {
            crate::sync_journal::wipe_json(&mut note["body"]);
            note.as_object_mut().ok_or("Note illisible")?.remove("body");
        }
        return Ok(note);
    }
    let _life = crate::vault::access(state, &context).await?;
    let user = crate::validate_session(state).await?;
    let key = crate::get_or_fetch_vault_key(state, user).await?;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    if kind == Kind::Documents {
        crate::identity_store::migrate(db, &key, user).await?;
    }
    if kind == Kind::Passwords {
        crate::password_store::migrate(db, &key, user).await?;
    }
    if kind == Kind::Cards {
        crate::card_store::migrate(db, &key, user).await?;
    }
    if kind == Kind::Keys {
        crate::key_store::migrate(db, &key, user).await?;
    }
    let table = kind.table();
    let snapshot = crate::sync_journal::snapshot(table, "n")?;
    let raw: Option<String> = sqlx::query_scalar(&format!(
        "SELECT {snapshot} FROM {table} n WHERE id=? AND user_id=?"
    ))
    .bind(id)
    .bind(user)
    .fetch_optional(&db.pool)
    .await
    .map_err(|_| missing())?;
    let raw: Value =
        serde_json::from_str(&raw.ok_or_else(missing)?).map_err(|_| "Objet illisible")?;
    if matches!(
        kind,
        Kind::Keys | Kind::Passwords | Kind::Cards | Kind::Documents
    ) && !raw["crypto_id"].is_string()
    {
        return Err(crate::key_store::invalid());
    }
    // Public WebAuthn metadata may be read; private passkey seeds use authenticated archives only.
    if kind == Kind::Passkeys {
        let row: crate::database::PasskeyEntry =
            serde_json::from_value(raw).map_err(|_| "Passkey illisible")?;
        let mut rows = crate::passkey_service::metadata_rows(vec![row], user, &key)?;
        let mut result = rows.pop().ok_or_else(missing)?;
        redact(&mut result);
        return Ok(result);
    }
    let mut plain = if reveal {
        crate::sync_portable::decode_read(table, &raw, &key)?
    } else {
        crate::sync_portable::decode_metadata(table, &raw, &key)?
    };
    if !reveal {
        redact(&mut plain.0);
    }
    plain.0["id"] = id.into();
    Ok(plain.take())
}
async fn put(
    state: &AppState,
    context: VaultContext,
    kind: Kind,
    id: Option<i64>,
    record: &Value,
) -> Result<Value, String> {
    if !record.is_object() {
        return Err("Objet JSON requis".into());
    }
    let allowed: &[&str] = match kind {
        Kind::Passwords => &[
            "title",
            "username",
            "password",
            "url",
            "notes",
            "category",
            "totp_secret",
        ],
        Kind::Cards => &[
            "title",
            "cardholder_name",
            "card_number",
            "exp_month",
            "exp_year",
            "cvv",
            "notes",
        ],
        Kind::Documents => &[
            "doc_type",
            "title",
            "full_name",
            "document_number",
            "issuing_authority",
            "issue_date",
            "expiry_date",
            "nationality",
            "birth_date",
            "notes",
        ],
        Kind::Keys => &["key_name", "key_type", "algorithm", "key_data"],
        Kind::Totp => &[
            "issuer",
            "account",
            "secret_or_uri",
            "secret_uri",
            "algorithm",
            "digits",
            "period",
        ],
        Kind::Notes => &[
            "title",
            "body",
            "revision",
            "attachment_file_id",
            "attachment_path",
            "attachment_name",
            "attachment_data",
        ],
        _ => &[],
    };
    if record
        .as_object()
        .ok_or("Objet JSON requis")?
        .keys()
        .any(|field| !allowed.contains(&field.as_str()))
    {
        return Err("Champ JSON inconnu pour ce type".into());
    }
    let mut data = SecretValue(record.clone());
    if let Some(id) = id {
        if matches!(kind, Kind::Passwords | Kind::Cards | Kind::Notes) {
            if kind == Kind::Notes && record["revision"].as_i64().is_none() {
                return Err("La modification d’une note exige sa revision actuelle".into());
            }
            let mut current = SecretValue(get(state, context.clone(), kind, id, true).await?);
            for field in allowed {
                if data.0.get(*field).is_none() && current.0.get(*field).is_some() {
                    data.0[*field] = std::mem::take(&mut current.0[*field]);
                }
            }
            if kind == Kind::Notes
                && !["attachment_file_id", "attachment_path", "attachment_data"]
                    .iter()
                    .any(|f| record.get(*f).is_some())
            {
                data.0["attachment_file_id"] = current.0["attachment"]["id"].clone();
            }
        }
    }
    if let Some(id) = id {
        if id < 1 {
            return Err(missing());
        }
        data.0["id"] = id.into();
    }
    let id = match (kind, id) {
        (Kind::Passwords, None) => {
            native::create_password_service(parse(&data.0)?, state, context).await?
        }
        (Kind::Passwords, Some(_)) => {
            let request: crate::UpdatePasswordRequest = parse(&data.0)?;
            let id = request.id;
            if !native::update_password_service(request, state, context).await? {
                return Err(missing());
            }
            id
        }
        (Kind::Cards, None) => {
            native::create_payment_card_service(parse(&data.0)?, state, context).await?
        }
        (Kind::Cards, Some(id)) => {
            if !native::update_payment_card_service(parse(&data.0)?, state, context).await? {
                return Err(missing());
            }
            id
        }
        (Kind::Documents, None) => {
            native::create_identity_document_service(parse(&data.0)?, state, context).await?
        }
        (Kind::Keys, None) => {
            native::import_secure_key_service(parse(&data.0)?, state, context).await?
        }
        (Kind::Totp, None) => {
            native::create_totp_authenticator_service(parse(&data.0)?, state, context).await?
        }
        (Kind::Notes, _) => {
            if let Some(path) = data.0["attachment_path"].as_str() {
                let path = source(path)?;
                data.0["attachment_path"] = path.to_str().ok_or("Chemin non UTF-8")?.into();
            }
            native::save_note_service(parse(&data.0)?, state, context).await?
        }
        (Kind::Documents | Kind::Keys | Kind::Totp, Some(id)) => {
            return update_record(state, &context, kind, id, &data.0).await
        }
        (Kind::Files, _) => return Err("Utilisez file add/export pour les fichiers".into()),
        (Kind::Passkeys, _) => {
            return Err("Utilisez passkey register/authenticate avec une cérémonie du site".into())
        }
    };
    Ok(json!({"id":id}))
}
async fn update_record(
    state: &AppState,
    context: &VaultContext,
    kind: Kind,
    id: i64,
    patch: &Value,
) -> Result<Value, String> {
    let _life = crate::vault::access(state, context).await?;
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Coffre en lecture seule".into());
    }
    let user = crate::validate_session(state).await?;
    let key = crate::get_or_fetch_vault_key(state, user).await?;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    if kind == Kind::Documents {
        crate::identity_store::migrate(db, &key, user).await?;
    }
    if kind == Kind::Passwords {
        crate::password_store::migrate(db, &key, user).await?;
    }
    if kind == Kind::Cards {
        crate::card_store::migrate(db, &key, user).await?;
    }
    if kind == Kind::Keys {
        crate::key_store::migrate(db, &key, user).await?;
    }
    let table = kind.table();
    let snapshot = crate::sync_journal::snapshot(table, "n")?;
    let mut tx = db.pool.begin().await.map_err(|_| "Écriture indisponible")?;
    let raw: Option<String> = sqlx::query_scalar(&format!(
        "SELECT {snapshot} FROM {table} n WHERE id=? AND user_id=?"
    ))
    .bind(id)
    .bind(user)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| missing())?;
    let raw: Value =
        serde_json::from_str(&raw.ok_or_else(missing)?).map_err(|_| "Objet illisible")?;
    if matches!(
        kind,
        Kind::Keys | Kind::Passwords | Kind::Cards | Kind::Documents
    ) && !raw["crypto_id"].is_string()
    {
        return Err(crate::key_store::invalid());
    }
    let mut plain = crate::sync_portable::decode_read(table, &raw, &key)?;
    let fields = patch.as_object().ok_or("Objet JSON requis")?;
    for (field, value) in fields {
        if field == "id" || (kind == Kind::Totp && field == "secret_or_uri") {
            continue;
        }
        if !plain
            .0
            .as_object()
            .ok_or("Objet illisible")?
            .contains_key(field)
        {
            return Err("Champ non modifiable".into());
        }
        crate::sync_journal::wipe_json(&mut plain.0[field]);
        plain.0[field] = value.clone();
    }
    if kind == Kind::Keys {
        let (kind, algorithm) = native::keys::key_spec(
            plain.0["key_type"].as_str().ok_or("Type de clé requis")?,
            plain.0["algorithm"].as_str().ok_or("Algorithme requis")?,
            true,
        )?;
        if !native::keys::valid_key_name(plain.0["key_name"].as_str().ok_or("Nom de clé requis")?)
        {
            return Err("Nom de clé invalide".into());
        }
        plain.0["key_type"] = kind.into();
        plain.0["algorithm"] = algorithm.into();
        if algorithm != "opaque" {
            let normalized = secure_vault_crypto::key_material::normalize_key_material(
                algorithm,
                plain.0["key_data"]
                    .as_str()
                    .ok_or("Données de clé requises")?,
            )
            .map_err(|_| "Format de clé invalide ou paire incohérente")?;
            crate::sync_journal::wipe_json(&mut plain.0["key_data"]);
            plain.0["key_data"] = normalized.as_str().into();
        }
    }
    if kind == Kind::Totp {
        canonical_totp(&mut plain.0, patch)?;
    }
    if kind == Kind::Documents {
        for field in ["doc_type", "title", "full_name", "document_number"] {
            if plain.0[field].as_str().is_none_or(|s| s.trim().is_empty()) {
                return Err("Champs du document obligatoires".into());
            }
        }
    }
    crate::sync_portable::write_simple(&mut tx, table, &plain.0, &key, user, Some(id)).await?;
    tx.commit().await.map_err(|_| "Écriture refusée")?;
    Ok(json!({"id":id}))
}
fn canonical_totp(value: &mut Value, patch: &Value) -> Result<(), String> {
    use secure_vault_crypto::{TotpAlgorithm, TotpConfig};
    if patch.get("secret_or_uri").is_some() && patch.get("secret_uri").is_some() {
        return Err("Une seule graine TOTP peut être fournie".into());
    }
    let raw = patch
        .get("secret_or_uri")
        .or_else(|| patch.get("secret_uri"))
        .unwrap_or(&value["secret_uri"])
        .as_str()
        .ok_or("Graine TOTP requise")?;
    let mut cfg = TotpConfig::parse(raw).map_err(|_| "Graine TOTP invalide")?;
    let changed = patch
        .get("secret_or_uri")
        .or_else(|| patch.get("secret_uri"))
        .is_some();
    if !(changed && raw.starts_with("otpauth://")) {
        cfg.algorithm = TotpAlgorithm::from_str_ignore_case(
            value["algorithm"]
                .as_str()
                .ok_or("Algorithme TOTP requis")?,
        )
        .map_err(|_| "Algorithme TOTP invalide")?;
        cfg.digits = u8::try_from(value["digits"].as_u64().ok_or("Chiffres TOTP requis")?)
            .map_err(|_| "Chiffres TOTP invalides")?;
        cfg.period = value["period"].as_u64().ok_or("Période TOTP requise")?;
    }
    if !(6..=8).contains(&cfg.digits) || cfg.period == 0 || cfg.period > 300 {
        return Err("Paramètres TOTP hors limites".into());
    }
    let issuer = value["issuer"].as_str().ok_or("Émetteur TOTP requis")?;
    cfg.issuer = Some(issuer.to_owned());
    cfg.account = Some(
        value["account"]
            .as_str()
            .ok_or("Compte TOTP requis")?
            .to_owned(),
    );
    let uri = cfg.to_otpauth_uri(issuer);
    crate::sync_journal::wipe_json(&mut value["secret_uri"]);
    value["secret_uri"] = uri.as_str().into();
    value["algorithm"] = cfg.algorithm.as_str().into();
    value["digits"] = cfg.digits.into();
    value["period"] = cfg.period.into();
    Ok(())
}

async fn delete(
    state: &AppState,
    context: VaultContext,
    kind: Kind,
    id: i64,
    revision: Option<i64>,
) -> Result<Value, String> {
    if id < 1 {
        return Err(missing());
    }
    let deleted = match kind {
        Kind::Passwords => native::delete_password_service(id, state, context).await?,
        Kind::Cards => native::delete_payment_card_service(id, state, context).await?,
        Kind::Documents => native::delete_identity_document_service(id, state, context).await?,
        Kind::Keys => native::delete_secure_key_service(id, state, context).await?,
        Kind::Passkeys => native::delete_passkey_entry_service(id, state, context).await?,
        Kind::Files => native::delete_secure_file_service(id, state, context).await?,
        Kind::Totp => {
            native::delete_totp_authenticator_service(id, "standalone".into(), state, context)
                .await?
        }
        Kind::Notes => {
            let revision =
                revision.ok_or("La suppression d’une note exige --revision (voir item get)")?;
            native::delete_note_service(id, revision, state, context).await?;
            true
        }
    };
    if !deleted {
        return Err(missing());
    }
    Ok(json!({"deleted":true}))
}
// The CLI is an explicitly invoked manual client. Its --origin is a user
// declaration, not browser/TLS evidence; browser commands retain their own gate.
fn passkey_options(options: &Value, origin: &str) -> Result<String, String> {
    let mut options = options.clone();
    let map = options
        .as_object_mut()
        .ok_or("Options WebAuthn invalides")?;
    let extensions = map
        .entry("extensions")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or("Extensions WebAuthn invalides")?;
    if let Some(context) = extensions.get("remoteDesktopClientOverride") {
        if context["origin"].as_str() != Some(origin)
            || context["sameOriginWithAncestors"].as_bool() != Some(true)
        {
            return Err("Origines WebAuthn contradictoires".into());
        }
    } else {
        extensions.insert(
            "remoteDesktopClientOverride".into(),
            json!({"origin":origin,"sameOriginWithAncestors":true}),
        );
    }
    serde_json::to_string(&options).map_err(|_| "Options WebAuthn invalides".into())
}

pub async fn dispatch(
    state: &AppState,
    context: VaultContext,
    request: &mut Request,
) -> Result<Value, String> {
    let action = &mut request.action;
    if !matches!(
        &*action,
        Action::PasskeyRegister { .. }
            | Action::PasskeyAuthenticate { .. }
            | Action::BackupCreate { .. }
            | Action::BackupRestore { .. }
            | Action::CsvImport { .. }
            | Action::CsvExport { .. }
    ) {
        use zeroize::Zeroize;
        request.password.zeroize();
    }
    match action {
        Action::Vaults => super::access::vaults(state).await,
        Action::Status => super::access::overview(state).await,
        Action::Unlock => {
            Ok(json!({"authenticated":true,"scope":"command","session_on_disk":false}))
        }
        Action::Lock => {
            let _life = state.auth_lifecycle.write().await;
            crate::commands::session::lock_context(state, context).await?;
            Ok(json!({"locked":true}))
        }
        Action::RenameVault { name } => {
            let _life = state.auth_lifecycle.write().await;
            json(crate::vault::rename(state, &context, name).await?)
        }
        Action::CreateVault { .. } | Action::SelectVault { .. } | Action::BackupInspect { .. } => {
            Err("Cette action suit son parcours global dédié".into())
        }
        Action::List {
            kind,
            offset,
            limit,
        } => list(state, context, *kind, *offset, *limit).await,
        Action::Get { kind, id, reveal } => get(state, context, *kind, *id, *reveal).await,
        Action::Put { kind, id, record } => put(state, context, *kind, *id, record).await,
        Action::Delete { kind, id, revision } => {
            delete(state, context, *kind, *id, *revision).await
        }
        Action::GenerateKey { record } => {
            json(native::create_secure_key_service(parse(record)?, state, context).await?)
        }
        Action::ImportTotp { record } => {
            json(native::import_totp_migration_batch_service(parse(record)?, state, context).await?)
        }
        Action::TotpCode { id, source } => {
            if source == "password" {
                json(native::generate_password_totp_service(*id, state, context).await?)
            } else if source == "standalone" {
                json(native::generate_standalone_totp_service(*id, state, context).await?)
            } else {
                Err("Source TOTP inconnue".into())
            }
        }
        Action::PasskeyRegister { origin, options } => json(
            native::create_passkey_entry_service(
                native::CreatePasskeyRequest {
                    origin: origin.clone(),
                    options_json: passkey_options(options, origin)?,
                    password: std::mem::take(&mut request.password),
                },
                state,
                context,
            )
            .await?,
        ),
        Action::PasskeyAuthenticate {
            id,
            origin,
            options,
        } => json(
            native::authenticate_passkey_entry_service(
                native::AuthenticatePasskeyRequest {
                    id: *id,
                    origin: origin.clone(),
                    options_json: passkey_options(options, origin)?,
                    password: std::mem::take(&mut request.password),
                },
                state,
                context,
            )
            .await?,
        ),
        Action::FileAdd { path } => {
            let path = source(path)?;
            json(
                native::files::import_file_service(
                    path.to_str().ok_or("Chemin non UTF-8")?.into(),
                    state,
                    None,
                    context,
                )
                .await?,
            )
        }
        Action::FileExport { id, path } => json(
            native::files::export_to_service(*id, destination(path)?, state, None, context).await?,
        ),
        Action::NoteExport { id, path } => {
            let detail = native::get_note_service(*id, state, context.clone()).await?;
            let attachment = detail.attachment.as_ref().ok_or("Note sans pièce jointe")?;
            json(
                native::files::export_to_service(
                    attachment.id,
                    destination(path)?,
                    state,
                    Some(attachment.blob_hash.clone()),
                    context,
                )
                .await?,
            )
        }
        Action::BackupCreate { path } => {
            let target = destination(path)?;
            let response = native::backup::create_backup_at(
                native::CreateBackupRequest {
                    master_password: std::mem::take(&mut request.password),
                },
                state,
                Some(target.parent().ok_or("Destination invalide")?.to_owned()),
                context,
            )
            .await?;
            let generated = PathBuf::from(response.backup_path.ok_or("Archive absente")?);
            if generated != target {
                crate::commands::files::publish_new_file(&target, |output| {
                    std::io::copy(&mut crate::backup_stream::open_source(&generated)?, output)
                        .map_err(|e| e.to_string())
                })?;
                std::fs::remove_file(generated)
                    .map_err(|_| "Nettoyage de l’archive intermédiaire impossible")?;
            }
            Ok(json!({"backup_path":target}))
        }
        Action::BackupRestore {
            path,
            archive_password,
            mode,
            new_vault_name,
        } => {
            let path = source(path)?;
            json(
                native::backup::restore_backup_service(
                    native::RestoreBackupRequest {
                        mode: *mode,
                        new_vault_name: new_vault_name.clone(),
                        backup_path: path.to_str().ok_or("Chemin non UTF-8")?.into(),
                        current_password: std::mem::take(&mut request.password),
                        master_password: std::mem::take(archive_password),
                    },
                    state,
                    None,
                    Some(path),
                    context,
                )
                .await?,
            )
        }
        Action::CsvImport { record } => {
            if !record.is_object() {
                return Err("Objet JSON requis".into());
            }
            let mut record = SecretValue(record.clone());
            crate::sync_journal::wipe_json(&mut record.0["master_password"]);
            record.0["master_password"] = std::mem::take(&mut request.password).into();
            if record.0.get("archive_base64").is_some() {
                json(native::import_vault_archive_service(parse(&record.0)?, state, context).await?)
            } else {
                json(native::import_passwords_csv_service(parse(&record.0)?, state, context).await?)
            }
        }
        Action::CsvExport { record } => {
            let mut result = native::export_passwords_csv_service(
                native::ExportCsvRequest {
                    confirm_plaintext: record["confirm_plaintext"].as_bool().unwrap_or(false),
                    master_password: Some(std::mem::take(&mut request.password)),
                },
                state,
                context,
            )
            .await?;
            let csv = Zeroizing::new(std::mem::take(&mut result.csv_content));
            Ok(json!({"csv_content":csv.as_str(),"count":result.count}))
        }
        Action::Credentials { bindings } => {
            super::process::validate(bindings)?;
            let mut result = SecretValue(json!({}));
            for binding in bindings {
                let mut record =
                    SecretValue(if binding.kind == Kind::Totp && binding.field == "code" {
                        json(
                            native::generate_standalone_totp_service(
                                binding.id,
                                state,
                                context.clone(),
                            )
                            .await?,
                        )?
                    } else {
                        get(state, context.clone(), binding.kind, binding.id, true).await?
                    });
                let value = record
                    .0
                    .as_object_mut()
                    .ok_or("Credential illisible")?
                    .remove(&binding.field)
                    .ok_or("Champ de credential absent")?;
                if !value.is_string() {
                    return Err("Credential non textuel".into());
                }
                result.0[&binding.name] = value;
            }
            Ok(result.take())
        }
        Action::GitConfigure { id, options } => {
            let public = crate::ssh_agent::Manager::public_key(state, &context, *id).await?;
            json(crate::ssh_agent::git::configure(state, &context, options.clone(), public).await?)
        }
        Action::GitPolicy {
            repository,
            revoke,
            git,
        } => json(
            crate::ssh_agent::git::undo_or_revoke(state, &context, repository, *revoke, git)
                .await?,
        ),
        Action::SshPublic { id } => {
            json(crate::ssh_agent::Manager::public_key(state, &context, *id).await?)
        }
        Action::SshStatus => {
            let _life = crate::vault::access(state, &context).await?;
            json(state.ssh_agent.status().await)
        }
        Action::SshStart { configuration } => json(
            state
                .ssh_agent
                .enable(state, context, configuration.clone())
                .await?,
        ),
        Action::SshStop => {
            let _life = crate::vault::access(state, &context).await?;
            json(state.ssh_agent.stop().await?)
        }
        Action::SshRevoke { id } => {
            let _life = crate::vault::access(state, &context).await?;
            json(state.ssh_agent.revoke(&context, *id).await?)
        }
        Action::SshDecide { id, allow } => {
            let _life = crate::vault::access(state, &context).await?;
            state.ssh_agent.decide(&context, id, *allow).await?;
            Ok(Value::Null)
        }
        Action::SyncStatus => {
            json(crate::sync_commands::content_sync_status_service(state, context).await?)
        }
        Action::SyncPeers => json(
            crate::transfer::commands::transfer_get_sync_settings_service(state, context).await?,
        ),
        Action::SyncConfigure {
            peer,
            enabled,
            group,
        } => {
            crate::sync_commands::configure_content_peer_service(
                peer.clone(),
                *enabled,
                group.clone(),
                state,
                context,
            )
            .await?;
            Ok(Value::Null)
        }
        Action::SyncConflicts { after } => json(
            crate::sync_commands::get_sync_conflicts_service(after.clone(), state, context).await?,
        ),
        Action::SyncVersion { id, reveal } => {
            crate::sync_commands::get_sync_version_service(id.clone(), *reveal, state, context)
                .await
        }
        Action::SyncResolve { object, chosen } => {
            crate::sync_commands::resolve_sync_conflict_service(
                object.clone(),
                chosen.clone(),
                state,
                context,
            )
            .await?;
            Ok(Value::Null)
        }
        Action::SyncPairStart { cross_network } => json(
            crate::transfer::commands::transfer_start_sync_pairing_service(
                *cross_network,
                state,
                context,
            )
            .await?,
        ),
        Action::SyncPairJoin { code } => json(
            crate::transfer::commands::transfer_join_sync_pairing_service(
                code.clone(),
                state,
                context,
            )
            .await?,
        ),
        Action::SyncPairStatus { id } => {
            let _life = crate::vault::access(state, &context).await?;
            let manager = state.transfer_manager.lock().await;
            let tm = manager.as_ref().ok_or("Transferts indisponibles")?;
            let value = tm
                .active_transfers
                .lock()
                .await
                .get(id)
                .cloned()
                .ok_or("Appairage introuvable")?;
            json(value)
        }
        Action::SyncVisibility { enabled } => json(
            crate::transfer::commands::transfer_set_visibility_service(*enabled, state, context)
                .await?,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn totp_updates_keep_uri_parameters_and_seed_consistent() {
        let mut value = json!({"issuer":"Fixture","account":"A","secret_uri":"otpauth://totp/A?secret=JBSWY3DPEHPK3PXP","algorithm":"SHA256","digits":8,"period":60});
        canonical_totp(
            &mut value,
            &json!({"algorithm":"SHA256","digits":8,"period":60}),
        )
        .unwrap();
        let cfg =
            secure_vault_crypto::TotpConfig::parse(value["secret_uri"].as_str().unwrap()).unwrap();
        assert_eq!(cfg.algorithm.as_str(), "SHA256");
        assert_eq!(cfg.digits, 8);
        assert_eq!(cfg.period, 60);
        canonical_totp(&mut value,&json!({"secret_or_uri":"otpauth://totp/A?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512&digits=7&period=45"})).unwrap();
        assert_eq!(value["algorithm"], "SHA512");
        assert_eq!(value["digits"], 7);
        assert_eq!(value["period"], 45);
        assert!(canonical_totp(
            &mut value,
            &json!({"secret_or_uri":"bad","secret_uri":"bad"})
        )
        .is_err());
    }
}
