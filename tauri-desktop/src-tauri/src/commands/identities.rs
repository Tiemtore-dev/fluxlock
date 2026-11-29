//! Documents d'identité saisis par le propriétaire et attestations SD-JWT autoémises.
//!
//! - Champs v3 liés au coffre cryptographique, UUID de fiche, propriétaire/table/champ.
//! - Lazy Decryption sur `document_number`
//! - Émission à la demande d'un justificatif IETF SD-JWT à divulgation sélective (`generate_identity_sd_jwt`)

use crate::database::IdentityDocument;
use crate::identity_store;
use crate::security_monitor::get_security_monitor;
use crate::AppState;
use secure_vault_crypto::{issue_sd_jwt, IssuedSdJwt, SdJwtClaim};
use serde::{Deserialize, Serialize};
use tauri::State;
use zeroize::Zeroize;

pub const TABLE_IDENTITY_DOCUMENTS: &str = "identity_documents";

#[derive(Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
pub struct CreateIdentityDocumentRequest {
    pub doc_type: String,
    pub title: String,
    pub full_name: String,
    pub document_number: String,
    pub issuing_authority: Option<String>,
    pub issue_date: Option<String>,
    pub expiry_date: Option<String>,
    pub nationality: Option<String>,
    pub birth_date: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UpdateIdentityDocumentRequest {
    pub id: i64,
    pub doc_type: String,
    pub title: String,
    pub full_name: String,
    pub document_number: String,
    pub issuing_authority: Option<String>,
    pub issue_date: Option<String>,
    pub expiry_date: Option<String>,
    pub nationality: Option<String>,
    pub birth_date: Option<String>,
    pub notes: Option<String>,
}

#[tauri::command]
pub async fn create_identity_document(
    request: CreateIdentityDocumentRequest,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<i64, String> {
    create_identity_document_service(request, state.inner(), context).await
}

pub(crate) async fn create_identity_document_service(
    request: CreateIdentityDocumentRequest,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<i64, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    let monitor = get_security_monitor();
    if monitor.is_readonly().await {
        return Err("🚨 Système en mode lecture seule (protection ransomware)".into());
    }
    if request.title.trim().is_empty()
        || request.full_name.trim().is_empty()
        || request.document_number.trim().is_empty()
    {
        return Err("Le titre, le nom complet et le numéro du document sont obligatoires".into());
    }

    let user_id = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;
    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;
    let key = crate::get_or_fetch_vault_key(&state, user_id).await?;

    let doc_id = identity_store::create(db, &key, user_id, &request).await?;

    let _ = db
        .log_action(user_id, "CREATE", "identity_document", Some(doc_id))
        .await;
    Ok(doc_id)
}

#[tauri::command]
pub async fn get_identity_documents(
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<Vec<IdentityDocument>, String> {
    get_identity_documents_service(state.inner(), context).await
}

pub(crate) async fn get_identity_documents_service(
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<Vec<IdentityDocument>, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    let user_id = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;
    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;
    let key = crate::get_or_fetch_vault_key(&state, user_id).await?;

    let root = identity_store::migrate(db, &key, user_id).await?;
    let rows = db
        .get_identity_documents(user_id)
        .await
        .map_err(|_| "Documents indisponibles")?;
    let mut out = Vec::with_capacity(rows.len());
    for mut doc in rows {
        let object = doc
            .crypto_id
            .clone()
            .ok_or_else(crate::record_crypto::invalid)?;
        let binding = crate::record_crypto::Binding {
            vault: &root,
            object: &object,
            user: user_id,
            table: TABLE_IDENTITY_DOCUMENTS,
        };
        let decode =
            |cipher: &str, field: &str| binding.decrypt(cipher, field, &key).map(|v| v.to_string());
        doc.doc_type = decode(&doc.doc_type, "doc_type")?;
        doc.title = decode(&doc.title, "title")?;
        doc.full_name = decode(&doc.full_name, "full_name")?;
        for (field, value) in [
            ("issuing_authority", &mut doc.issuing_authority),
            ("issue_date", &mut doc.issue_date),
            ("expiry_date", &mut doc.expiry_date),
            ("nationality", &mut doc.nationality),
            ("birth_date", &mut doc.birth_date),
            ("notes", &mut doc.notes),
        ] {
            if let Some(cipher) = value {
                *cipher = decode(cipher, field)?;
            }
        }
        // Number stays encrypted; cached credentials are never included in a list.
        doc.sd_jwt_credential = None;
        out.push(doc);
    }
    Ok(out)
}

#[tauri::command]
pub async fn decrypt_identity_document_number(
    id: i64,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<String, String> {
    decrypt_identity_document_number_service(id, state.inner(), context).await
}

pub(crate) async fn decrypt_identity_document_number_service(
    id: i64,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<String, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    let user_id = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;
    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;
    let key = crate::get_or_fetch_vault_key(&state, user_id).await?;

    let root = identity_store::migrate(db, &key, user_id).await?;
    let doc = db
        .get_identity_document(id, user_id)
        .await
        .map_err(|e| format!("Erreur lecture document: {}", e))?
        .ok_or("Document d'identité introuvable")?;

    identity_store::decrypt(&doc, &root, "document_number", &doc.document_number, &key)
        .map(|v| v.to_string())
}

/// Émet une attestation déclarative locale avec les seuls attributs explicitement choisis.
/// La clé de signature est éphémère ; aucune autorité ne certifie ces saisies.
#[tauri::command]
pub async fn generate_identity_sd_jwt(
    id: i64,
    selected_claims: Vec<String>,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<IssuedSdJwt, String> {
    generate_identity_sd_jwt_service(id, selected_claims, state.inner(), context).await
}

pub(crate) async fn generate_identity_sd_jwt_service(
    id: i64,
    selected_claims: Vec<String>,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<IssuedSdJwt, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    const ALLOWED: [&str; 5] = [
        "full_name",
        "document_number",
        "nationality",
        "birth_date",
        "expiry_date",
    ];
    if selected_claims.is_empty() || selected_claims.len() > ALLOWED.len() {
        return Err("Choisissez entre un et cinq attributs à divulguer".into());
    }
    for (index, claim) in selected_claims.iter().enumerate() {
        if !ALLOWED.contains(&claim.as_str()) || selected_claims[..index].contains(claim) {
            return Err("Sélection d'attributs inconnue ou dupliquée".into());
        }
    }
    let user_id = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;
    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;
    let key = crate::get_or_fetch_vault_key(&state, user_id).await?;

    let root = identity_store::root(db).await?;
    let doc = db
        .get_identity_document(id, user_id)
        .await
        .map_err(|e| format!("Erreur lecture document: {}", e))?
        .ok_or("Document d'identité introuvable")?;

    let mut claims = Vec::with_capacity(selected_claims.len());
    for name in &selected_claims {
        // Do not decrypt fields the user did not select, including the document type.
        let encrypted = match name.as_str() {
            "full_name" => Some(&doc.full_name),
            "document_number" => Some(&doc.document_number),
            "nationality" => doc.nationality.as_ref(),
            "birth_date" => doc.birth_date.as_ref(),
            "expiry_date" => doc.expiry_date.as_ref(),
            _ => None,
        }
        .ok_or("Un attribut choisi est absent du document")?;
        let value = identity_store::decrypt(&doc, &root, name, encrypted, &key)
            .map(|v| v.to_string())
            .map_err(|_| "Un attribut choisi est illisible".to_string())?;
        claims.push(SdJwtClaim {
            name: name.clone(),
            value,
        });
    }

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();

    issue_sd_jwt(
        "urn:fluxlock:self-declared:identity-attributes",
        &format!("urn:fluxlock:local-user:{}", user_id),
        &claims,
        now_unix,
    )
    .map_err(|e| format!("Erreur émission SD-JWT: {}", e))
}

#[tauri::command]
pub async fn delete_identity_document(
    id: i64,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    delete_identity_document_service(id, state.inner(), context).await
}

pub(crate) async fn delete_identity_document_service(
    id: i64,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    let monitor = get_security_monitor();
    if monitor.is_readonly().await {
        return Err("🚨 Système en mode lecture seule (protection ransomware)".into());
    }
    let user_id = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;
    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;

    let deleted = db
        .delete_identity_document(id, user_id)
        .await
        .map_err(|e| format!("Erreur suppression document d'identité: {}", e))?;

    let _ = db
        .log_action(user_id, "DELETE", "identity_document", Some(id))
        .await;
    Ok(deleted)
}
