//! Common WebAuthn service. Callers enforce vault lifecycle and fresh user verification.
use crate::{
    database::{Database, PasskeyEntry},
    secure_key::SecureKey,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use secure_vault_crypto::webauthn::{self, AuthenticatorEvidence};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

const PREFIX: &str = "v3:passkey:";
fn error(name: &str, message: &str) -> String {
    format!("{name}: {message}")
}
fn invalid() -> String {
    error("SecurityError", "Contexte WebAuthn invalide")
}
fn storage_error() -> String {
    error("OperationError", "Entrée Passkey altérée ou illisible")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ceremony {
    pub mode: String,
    pub origin: String,
    pub rp_id: String,
    pub rp_name: String,
    pub challenge: String,
    pub user_handle: Vec<u8>,
    pub user_name: String,
    pub display_name: String,
    pub algorithm: i32,
    pub allow: Vec<String>,
    pub exclude: Vec<String>,
    pub cred_props: bool,
}
fn text<'a>(object: &'a Value, name: &str, max: usize) -> Result<&'a str, String> {
    let value = object
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    if value.len() > max || value.chars().any(char::is_control) {
        return Err(invalid());
    }
    Ok(value)
}
fn descriptors(value: Option<&Value>) -> Result<Vec<String>, String> {
    let Some(value) = value else {
        return Ok(vec![]);
    };
    let list = value
        .as_array()
        .filter(|items| items.len() <= 64)
        .ok_or_else(invalid)?;
    list.iter()
        .map(|item| {
            if text(item, "type", 16)? != "public-key" {
                return Err(invalid());
            }
            let id = text(item, "id", 1364)?;
            webauthn::decode_webauthn_bytes(id, 1, 1023).map_err(|_| invalid())?;
            Ok(id.to_owned())
        })
        .collect()
}
impl Ceremony {
    /// Origin metadata must have come from webAuthenticationProxy, then match the native target.
    pub fn parse(mode: &str, options_json: &str, origin: &str) -> Result<Self, String> {
        Self::parse_context(mode, options_json, origin, false)
    }

    /// The browser extension supplies the verified top-level document origin.
    pub fn parse_page(mode: &str, options_json: &str, origin: &str) -> Result<Self, String> {
        Self::parse_context(mode, options_json, origin, true)
    }

    fn parse_context(mode: &str, options_json: &str, origin: &str, page: bool) -> Result<Self, String> {
        if options_json.len() > 16_384 {
            return Err(invalid());
        }
        let options: Value = serde_json::from_str(options_json).map_err(|_| invalid())?;
        if !options.is_object() {
            return Err(invalid());
        }
        let empty = serde_json::Map::new();
        let extensions = match options.get("extensions") {
            Some(value) => value.as_object().ok_or_else(invalid)?,
            None if page => &empty,
            _ => return Err(invalid()),
        };
        if page {
            if extensions.contains_key("remoteDesktopClientOverride") {
                return Err(invalid());
            }
        } else {
            let extension = &options["extensions"]["remoteDesktopClientOverride"];
            if extension["origin"].as_str() != Some(origin)
                || extension["sameOriginWithAncestors"].as_bool() != Some(true)
            {
                return Err(invalid());
            }
        }
        let challenge = text(&options, "challenge", 1366)?.to_owned();
        let (container, field) = if mode == "create" {
            (&options["rp"], "id")
        } else {
            (&options, "rpId")
        };
        let rp_id = if page && container.get(field).is_none() {
            url::Url::parse(origin).map_err(|_| invalid())?.domain().ok_or_else(invalid)?.to_owned()
        } else {
            text(container, field, 253)?.to_owned()
        };
        // URL's IDNA processing produces ASCII; require an exact host representation
        // and let the shared WebAuthn validator check the public suffix boundary.
        let rp_id = if page {
            let url = url::Url::parse(&format!("https://{rp_id}/")).map_err(|_| invalid())?;
            if url.username() != "" || url.password().is_some() || url.port().is_some()
                || url.path() != "/" || url.query().is_some() || url.fragment().is_some()
                || rp_id.contains(['/', ':', '@', '\\', '?', '#', '%']) {
                return Err(invalid());
            }
            url.domain().ok_or_else(invalid)?.to_owned()
        } else { rp_id };
        webauthn::validate_passkey_context(&rp_id, origin, &challenge).map_err(|_| invalid())?;
        if page && extensions.contains_key("remoteDesktopClientOverride") {
            return Err(invalid());
        }
        // Per WebAuthn Level 3 §9.4, unknown or unsupported optional extensions are
        // ignored. Mandatory unsupported requirements are explicitly rejected below.
        if extensions.contains_key("appid")
            || extensions.contains_key("appidExclude")
            || extensions
                .get("enforceCredentialProtectionPolicy")
                .and_then(Value::as_bool)
                == Some(true)
            || extensions
                .get("largeBlob")
                .is_some_and(|v| v["support"] == "required")
        {
            return Err(error(
                "NotSupportedError",
                "Extension WebAuthn requise non prise en charge",
            ));
        }
        let mut ceremony = Self {
            mode: mode.into(),
            origin: origin.into(),
            rp_id,
            rp_name: String::new(),
            challenge,
            user_handle: vec![],
            user_name: String::new(),
            display_name: String::new(),
            algorithm: 0,
            allow: vec![],
            exclude: vec![],
            cred_props: extensions.get("credProps").and_then(Value::as_bool) == Some(true),
        };
        let uv = if mode == "create" {
            options["authenticatorSelection"].get("userVerification")
        } else {
            options.get("userVerification")
        };
        if uv.is_some_and(|value| {
            !matches!(
                value.as_str(),
                Some("required" | "preferred" | "discouraged")
            )
        }) {
            return Err(invalid());
        }
        match mode {
            "create" => {
                ceremony.rp_name = text(&options["rp"], "name", 1024)?.into();
                ceremony.user_handle =
                    webauthn::decode_webauthn_bytes(text(&options["user"], "id", 86)?, 1, 64)
                        .map_err(|_| invalid())?;
                ceremony.user_name = text(&options["user"], "name", 1024)?.into();
                ceremony.display_name = text(&options["user"], "displayName", 1024)?.into();
                let algorithms = options["pubKeyCredParams"]
                    .as_array()
                    .filter(|list| list.len() <= 32)
                    .ok_or_else(invalid)?;
                ceremony.algorithm = algorithms
                    .iter()
                    .filter(|p| p["type"] == "public-key")
                    .filter_map(|p| p["alg"].as_i64())
                    .find(|value| matches!(value, -7 | -8 | -257))
                    .ok_or_else(|| {
                        error(
                            "NotSupportedError",
                            "Aucun algorithme WebAuthn proposé n'est pris en charge",
                        )
                    })? as i32;
                ceremony.exclude = descriptors(options.get("excludeCredentials"))?;
                let selection = &options["authenticatorSelection"];
                if selection
                    .get("authenticatorAttachment")
                    .is_some_and(|v| v != "platform")
                {
                    return Err(error(
                        "NotSupportedError",
                        "Cet authentificateur logiciel est local à la plateforme",
                    ));
                }
                if selection.get("residentKey").is_some_and(|v| {
                    !matches!(v.as_str(), Some("required" | "preferred" | "discouraged"))
                }) {
                    return Err(invalid());
                }
            }
            "get" => {
                ceremony.allow = descriptors(options.get("allowCredentials"))?;
            }
            _ => return Err(invalid()),
        }
        Ok(ceremony)
    }
}

fn legacy_counter_supported() -> bool {
    true
}
#[derive(Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
struct PrivateMaterial {
    seed_b64url: String,
    #[serde(default = "legacy_counter_supported")]
    counter_supported: bool,
    backup_eligible: bool,
    backed_up: bool,
}
struct Secrets {
    material: PrivateMaterial,
    handle: Zeroizing<String>,
    name: Zeroizing<String>,
    display: Zeroizing<String>,
}
fn aad(row: &PasskeyEntry, field: &str) -> Vec<u8> {
    serde_json::to_vec(&(
        "fluxlock/passkey/v3",
        row.user_id,
        &row.credential_id,
        &row.rp_id,
        row.cose_algorithm,
        &row.public_key,
        row.sign_count,
        field,
    ))
    .expect("serializing a fixed tuple cannot fail")
}
fn encode(row: &PasskeyEntry, field: &str, plain: &str, key: &SecureKey) -> Result<String, String> {
    let value = key
        .use_key(|bytes| crate::crypto::encrypt_data_with_aad(plain, bytes, &aad(row, field)))
        .map_err(|_| storage_error())?;
    Ok(format!(
        "{PREFIX}{}",
        value
            .strip_prefix(crate::crypto::V2_AAD_PREFIX)
            .ok_or_else(storage_error)?
    ))
}
fn decode(
    row: &PasskeyEntry,
    field: &str,
    cipher: &str,
    key: &SecureKey,
) -> Result<Zeroizing<String>, String> {
    if cipher.len() > 8192 {
        return Err(storage_error());
    }
    let payload = cipher.strip_prefix(PREFIX).ok_or_else(|| {
        error(
            "InvalidStateError",
            "Ancienne entrée Passkey : réinscription sur le site requise",
        )
    })?;
    let ciphertext = format!("{}{payload}", crate::crypto::V2_AAD_PREFIX);
    key.use_key(|bytes| crate::crypto::decrypt_data_with_aad(&ciphertext, bytes, &aad(row, field)))
        .map(Zeroizing::new)
        .map_err(|_| storage_error())
}
fn secrets(row: &PasskeyEntry, key: &SecureKey) -> Result<Secrets, String> {
    let private = decode(row, "private_key", &row.private_key, key)?;
    let mut material: PrivateMaterial =
        serde_json::from_str(&private).map_err(|_| storage_error())?;
    if material.backed_up && !material.backup_eligible {
        return Err(storage_error());
    }
    // No independent-device backup acknowledgement exists in this provider yet.
    // A local archive alone cannot justify BS (WebAuthn 6.1.3).
    material.backed_up = false;
    let public = webauthn::passkey_public_key(
        &material.seed_b64url,
        i32::try_from(row.cose_algorithm).map_err(|_| storage_error())?,
    )
    .map_err(|_| storage_error())?;
    if URL_SAFE_NO_PAD.encode(public) != row.public_key {
        return Err(storage_error());
    }
    Ok(Secrets {
        material,
        handle: decode(row, "user_handle", &row.user_handle, key)?,
        name: decode(row, "user_name", &row.user_name, key)?,
        display: decode(row, "user_display_name", &row.user_display_name, key)?,
    })
}
async fn rows(db: &Database, user: i64) -> Result<Vec<PasskeyEntry>, String> {
    let bad:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM passkeys WHERE user_id=? AND (id<1 OR length(private_key)>8192 OR length(user_handle)>8192 OR length(user_name)>8192 OR length(user_display_name)>8192 OR length(credential_id)>1364 OR length(rp_id)>253 OR length(public_key)>1024 OR length(rp_name)>1024))")
        .bind(user).fetch_one(&db.pool).await.map_err(|_|storage_error())?;
    if bad {
        return Err(storage_error());
    }
    sqlx::query_as("SELECT * FROM passkeys WHERE user_id=? ORDER BY created_at DESC,id DESC")
        .bind(user)
        .fetch_all(&db.pool)
        .await
        .map_err(|_| storage_error())
}
async fn excluded(db: &Database, user: i64, rp: &str, ids: &[String]) -> Result<bool, String> {
    for id in ids {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM passkeys WHERE user_id=? AND rp_id=? AND credential_id=?)",
        )
        .bind(user)
        .bind(rp)
        .bind(id)
        .fetch_one(&db.pool)
        .await
        .map_err(|_| storage_error())?;
        if exists {
            return Ok(true);
        }
    }
    Ok(false)
}
pub async fn metadata(db: &Database, user: i64, key: &SecureKey) -> Result<Vec<Value>, String> {
    metadata_rows(rows(db, user).await?, user, key)
}
pub(crate) fn metadata_rows(rows: Vec<PasskeyEntry>, user:i64, key:&SecureKey) -> Result<Vec<Value>,String> {
    let mut out = vec![];
    for row in rows {
        let legacy = !row.private_key.starts_with(PREFIX);
        let field = |name: &str, cipher: &str| -> Result<Zeroizing<String>, String> {
            if legacy {
                crate::crypto::decrypt_field_secure(cipher, key, user, "passkeys", name)
                    .map(Zeroizing::new)
                    .map_err(|_| storage_error())
            } else {
                decode(&row, name, cipher, key)
            }
        };
        let name = field("user_name", &row.user_name)?;
        let display = field("user_display_name", &row.user_display_name)?;
        out.push(serde_json::json!({"id":row.id,"rp_id":row.rp_id,"rp_name":row.rp_name,"credential_id":row.credential_id,
            "user_name":&*name,"user_display_name":&*display,"cose_algorithm":row.cose_algorithm,"public_key":row.public_key,
            "private_key":"","user_handle":"","sign_count":row.sign_count,"created_at":row.created_at,"last_used_at":row.last_used_at,
            "legacy_binding":legacy}));
    }
    Ok(out)
}
pub fn stamp(row: &PasskeyEntry) -> String {
    let mut hash = Sha256::new();
    for value in [
        &row.credential_id,
        &row.rp_id,
        &row.public_key,
        &row.private_key,
        &row.user_handle,
        &row.user_name,
        &row.user_display_name,
    ] {
        hash.update((value.len() as u64).to_be_bytes());
        hash.update(value.as_bytes());
    }
    hash.update(row.cose_algorithm.to_be_bytes());
    hash.update(row.sign_count.to_be_bytes());
    hex::encode(hash.finalize())
}
pub struct Candidate {
    pub id: i64,
    pub username: String,
    pub stamp: String,
}
pub async fn compatible_passkey(db: &Database, user: i64, request: &Ceremony) -> Result<bool, String> {
    let ids: Vec<String> = sqlx::query_scalar("SELECT credential_id FROM passkeys WHERE user_id=? AND rp_id=? AND substr(private_key,1,11)='v3:passkey:' LIMIT 129")
        .bind(user).bind(&request.rp_id).fetch_all(&db.pool).await.map_err(|_| storage_error())?;
    if ids.len() > 128 { return Ok(false); }
    Ok(ids.iter().any(|id| request.allow.is_empty() || request.allow.contains(id)))
}

pub async fn candidates(
    db: &Database,
    key: &SecureKey,
    user: i64,
    request: &Ceremony,
) -> Result<Vec<Candidate>, String> {
    if request.mode != "get" {
        return Err(invalid());
    }
    let mut out = vec![];
    for row in rows(db, user).await? {
        if row.rp_id != request.rp_id
            || (!request.allow.is_empty() && !request.allow.contains(&row.credential_id))
            || !row.private_key.starts_with(PREFIX)
        {
            continue;
        }
        let name = decode(&row, "user_name", &row.user_name, key)?;
        out.push(Candidate {
            id: row.id,
            username: name.to_string(),
            stamp: stamp(&row),
        });
        if out.len() > 128 {
            return Err(error("NotAllowedError", "Trop de comptes pour ce site"));
        }
    }
    Ok(out)
}
async fn writable() -> Result<(), String> {
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err(error("NotAllowedError", "Coffre en lecture seule"));
    }
    Ok(())
}
pub struct PreparedRegistration {
    row: PasskeyEntry,
    exclude: Vec<String>,
    pub credential: Value,
}
/// No database mutation: cancellation before browser delivery drops this encrypted staging record.
pub async fn prepare_registration(
    db: &Database,
    key: &SecureKey,
    user: i64,
    request: &Ceremony,
) -> Result<PreparedRegistration, String> {
    writable().await?;
    if request.mode != "create" {
        return Err(invalid());
    }
    if excluded(db, user, &request.rp_id, &request.exclude).await? {
        return Err(error(
            "InvalidStateError",
            "Une clé exclue existe déjà pour ce site",
        ));
    }
    let evidence = AuthenticatorEvidence {
        user_present: true,
        user_verified: true,
        backup_eligible: true,
        backed_up: false,
    };
    let created = webauthn::create_passkey_with_evidence(
        &request.rp_id,
        &request.rp_name,
        &request.user_handle,
        &request.user_name,
        &request.display_name,
        &request.challenge,
        &request.origin,
        request.algorithm,
        evidence,
    )
    .map_err(|_| invalid())?;
    let mut row = PasskeyEntry {
        id: 0,
        user_id: user,
        credential_id: created.credential_id_b64url.clone(),
        rp_id: created.rp_id.clone(),
        rp_name: created.rp_name.clone(),
        user_handle: String::new(),
        user_name: String::new(),
        user_display_name: String::new(),
        cose_algorithm: created.cose_algorithm as i64,
        public_key: created.public_key_b64url.clone(),
        private_key: String::new(),
        sign_count: 0,
        created_at: String::new(),
        last_used_at: None,
    };
    let material = PrivateMaterial {
        seed_b64url: created.private_key_b64url.clone(),
        counter_supported: false,
        backup_eligible: true,
        backed_up: false,
    };
    let json = Zeroizing::new(serde_json::to_string(&material).map_err(|_| storage_error())?);
    let private = encode(&row, "private_key", &json, key)?;
    let handle = encode(&row, "user_handle", &created.user_handle_b64url, key)?;
    let name = encode(&row, "user_name", &created.user_name, key)?;
    let display = encode(&row, "user_display_name", &created.user_display_name, key)?;
    row.private_key = private;
    row.user_handle = handle;
    row.user_name = name;
    row.user_display_name = display;
    Ok(PreparedRegistration {
        row,
        exclude: request.exclude.clone(),
        credential: created.credential_json(request.cred_props),
    })
}
pub async fn commit_registration(
    db: &Database,
    user: i64,
    prepared: PreparedRegistration,
) -> Result<Value, String> {
    writable().await?;
    let row = prepared.row;
    if row.user_id != user {
        return Err(invalid());
    }
    if excluded(db, user, &row.rp_id, &prepared.exclude).await? {
        return Err(error(
            "InvalidStateError",
            "Une clé exclue existe déjà pour ce site",
        ));
    }
    let id = db
        .create_passkey(
            user,
            &row.credential_id,
            &row.rp_id,
            &row.rp_name,
            &row.user_handle,
            &row.user_name,
            &row.user_display_name,
            row.cose_algorithm,
            &row.public_key,
            &row.private_key,
        )
        .await
        .map_err(|_| storage_error())?;
    let _ = db.log_action(user, "CREATE", "passkey", Some(id)).await;
    Ok(prepared.credential)
}
/// Compare-and-swap count plus re-encrypted fields binds the new revision before returning any signature.
pub async fn authenticate(
    db: &Database,
    key: &SecureKey,
    user: i64,
    request: &Ceremony,
    id: i64,
    expected_stamp: Option<&str>,
) -> Result<Value, String> {
    authenticate_for_client(db, key, user, request, id, expected_stamp, None).await
}

pub async fn authenticate_for_client(
    db: &Database,
    key: &SecureKey,
    user: i64,
    request: &Ceremony,
    id: i64,
    expected_stamp: Option<&str>,
    client_data_hash: Option<&[u8; 32]>,
) -> Result<Value, String> {
    writable().await?;
    if request.mode != "get" {
        return Err(invalid());
    }
    let row = db
        .get_passkey(id, user)
        .await
        .map_err(|_| storage_error())?
        .ok_or_else(|| error("NotAllowedError", "Passkey absente"))?;
    if row.rp_id != request.rp_id
        || (!request.allow.is_empty() && !request.allow.contains(&row.credential_id))
        || expected_stamp.is_some_and(|expected| stamp(&row) != expected)
    {
        return Err(invalid());
    }
    let contents = secrets(&row, key)?;
    let old_count = u32::try_from(row.sign_count).map_err(|_| storage_error())?;
    if !contents.material.counter_supported && old_count != 0 {
        return Err(storage_error());
    }
    let assertion = webauthn::authenticate_passkey_for_client(
        &row.rp_id,
        &row.credential_id,
        &contents.material.seed_b64url,
        old_count,
        &request.challenge,
        &request.origin,
        Some(&contents.handle),
        row.cose_algorithm as i32,
        AuthenticatorEvidence {
            user_present: true,
            user_verified: true,
            backup_eligible: contents.material.backup_eligible,
            backed_up: contents.material.backed_up,
        },
        if contents.material.counter_supported {
            webauthn::SignatureCounterPolicy::Increment
        } else {
            webauthn::SignatureCounterPolicy::Unsupported
        },
        client_data_hash,
    )
    .map_err(|_| storage_error())?;
    let next = PasskeyEntry {
        sign_count: assertion.new_sign_count as i64,
        ..row.clone()
    };
    let json =
        Zeroizing::new(serde_json::to_string(&contents.material).map_err(|_| storage_error())?);
    let private = encode(&next, "private_key", &json, key)?;
    let handle = encode(&next, "user_handle", &contents.handle, key)?;
    let name = encode(&next, "user_name", &contents.name, key)?;
    let display = encode(&next, "user_display_name", &contents.display, key)?;
    let result=sqlx::query("UPDATE passkeys SET private_key=?, user_handle=?, user_name=?, user_display_name=?, sign_count=?, last_used_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=? AND sign_count=? AND private_key=? AND user_handle=? AND user_name=? AND user_display_name=? AND credential_id=? AND rp_id=? AND public_key=? AND cose_algorithm=?")
        .bind(private).bind(handle).bind(name).bind(display).bind(next.sign_count).bind(id).bind(user).bind(row.sign_count)
        .bind(&row.private_key).bind(&row.user_handle).bind(&row.user_name).bind(&row.user_display_name)
        .bind(&row.credential_id).bind(&row.rp_id).bind(&row.public_key).bind(row.cose_algorithm)
        .execute(&db.pool).await.map_err(|_|storage_error())?;
    if result.rows_affected() != 1 {
        return Err(error(
            "InvalidStateError",
            "La Passkey a changé ; recommencez",
        ));
    }
    let _ = db
        .log_action(user, "AUTHENTICATE", "passkey", Some(id))
        .await;
    Ok(assertion.credential_json())
}

/// Validate staged restored material without mutating it or asserting remote backup.
pub async fn validate_restored(db: &Database, key: &SecureKey, user: i64) -> Result<(), String> {
    let mut tx = db.pool.begin().await.map_err(|_| storage_error())?;
    let bad:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM passkeys WHERE user_id=? AND private_key LIKE 'v3:passkey:%' AND (id<1 OR length(private_key)>8192 OR length(user_handle)>8192 OR length(user_name)>8192 OR length(user_display_name)>8192 OR length(credential_id)>1364 OR length(rp_id)>253 OR length(public_key)>1024 OR length(rp_name)>1024))")
        .bind(user).fetch_one(&mut *tx).await.map_err(|_|storage_error())?;
    if bad {
        return Err(storage_error());
    }
    let mut after = 0i64;
    loop {
        let entries:Vec<PasskeyEntry>=sqlx::query_as("SELECT * FROM passkeys WHERE user_id=? AND id>? AND private_key LIKE 'v3:passkey:%' ORDER BY id LIMIT 32")
            .bind(user).bind(after).fetch_all(&mut *tx).await.map_err(|_|storage_error())?;
        if entries.is_empty() {
            break;
        }
        for row in entries {
            after = row.id;
            secrets(&row, key)?;
        }
    }
    tx.commit().await.map_err(|_| storage_error())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, Write};
    fn options(mode: &str, algorithm: i32) -> Ceremony {
        let mut options = serde_json::json!({
            "challenge":URL_SAFE_NO_PAD.encode([9;32]),
            "extensions":{"remoteDesktopClientOverride":{"origin":"https://example.test","sameOriginWithAncestors":true},"credProps":true},
            "rp":{"id":"example.test","name":"Synthetic RP"},
            "user":{"id":URL_SAFE_NO_PAD.encode([0,255,17,0]),"name":"alice","displayName":"Alice"},
            "pubKeyCredParams":[{"type":"public-key","alg":algorithm}],"rpId":"example.test"
        });
        if mode == "get" {
            options.as_object_mut().unwrap().remove("user");
        }
        Ceremony::parse(mode, &options.to_string(), "https://example.test").unwrap()
    }
    async fn database() -> (tempfile::TempDir, Database, SecureKey) {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::new(&dir.path().join("synthetic.db"))
            .await
            .unwrap();
        db.initialize().await.unwrap();
        assert_eq!(
            db.create_user(
                "fixture",
                "fixture@example.test",
                "not-used-hash",
                "not-used-salt"
            )
            .await
            .unwrap(),
            1
        );
        (dir, db, SecureKey::new(vec![17; 32]))
    }
    #[tokio::test]
    async fn restored_validation_reaches_more_than_one_thousand_keys_without_writes() {
        let (_dir, db, key) = database().await;
        let prepared = prepare_registration(&db, &key, 1, &options("create", -8))
            .await
            .unwrap();
        let template = prepared.row;
        let contents = secrets(&template, &key).unwrap();
        let private = Zeroizing::new(serde_json::to_string(&contents.material).unwrap());
        let mut tx = db.pool.begin().await.unwrap();
        for index in 1u64..=1001 {
            let mut row = template.clone();
            row.credential_id = URL_SAFE_NO_PAD.encode(index.to_be_bytes());
            let encrypted = encode(&row, "private_key", &private, &key).unwrap();
            let handle = encode(&row, "user_handle", &contents.handle, &key).unwrap();
            let name = encode(&row, "user_name", &contents.name, &key).unwrap();
            let display = encode(&row, "user_display_name", &contents.display, &key).unwrap();
            sqlx::query("INSERT INTO passkeys(user_id,credential_id,rp_id,rp_name,user_handle,user_name,user_display_name,cose_algorithm,public_key,private_key) VALUES(?,?,?,?,?,?,?,?,?,?)")
                .bind(1).bind(row.credential_id).bind(row.rp_id).bind(row.rp_name).bind(handle).bind(name).bind(display).bind(row.cose_algorithm).bind(row.public_key).bind(encrypted)
                .execute(&mut *tx).await.unwrap();
        }
        tx.commit().await.unwrap();
        let before = db.get_passkey(1, 1).await.unwrap().unwrap().private_key;
        validate_restored(&db, &key, 1).await.unwrap();
        assert_eq!(
            db.get_passkey(1, 1).await.unwrap().unwrap().private_key,
            before
        );
        let rows: Vec<PasskeyEntry> = sqlx::query_as("SELECT * FROM passkeys ORDER BY id")
            .fetch_all(&db.pool)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1001);
        let listed = metadata(&db, 1, &key).await.unwrap();
        assert_eq!(listed.len(), 1001);
        assert!(listed
            .iter()
            .all(|row| row["private_key"] == "" && row["user_handle"] == ""));
        assert!(rows
            .iter()
            .all(|row| !secrets(row, &key).unwrap().material.backed_up));
        sqlx::query("UPDATE passkeys SET private_key='v3:passkey:AAAA' WHERE id=1001")
            .execute(&db.pool)
            .await
            .unwrap();
        assert!(validate_restored(&db, &key, 1).await.is_err());
        assert_eq!(
            db.get_passkey(1, 1).await.unwrap().unwrap().private_key,
            before
        );
    }
    #[test]
    fn browser_options_reject_untrusted_context_and_unsupported_requirements() {
        let request = options("create", -7);
        assert_eq!(request.user_handle, [0, 255, 17, 0]);
        assert_eq!(request.algorithm, -7);
        for (origin, ancestor, alg, extension) in [
            ("https://evil.test", true, -7, serde_json::json!({})),
            ("https://example.test", false, -7, serde_json::json!({})),
            ("https://example.test", true, -65535, serde_json::json!({})),
            (
                "https://example.test",
                true,
                -7,
                serde_json::json!({"largeBlob":{"support":"required"}}),
            ),
            (
                "https://example.test",
                true,
                -7,
                serde_json::json!({"enforceCredentialProtectionPolicy":true}),
            ),
        ] {
            let mut ex = extension;
            ex["remoteDesktopClientOverride"] =
                serde_json::json!({"origin":origin,"sameOriginWithAncestors":ancestor});
            let input = serde_json::json!({"challenge":request.challenge,"rp":{"id":"example.test","name":"RP"},"user":{"id":"AQ","name":"a","displayName":"A"},"pubKeyCredParams":[{"type":"public-key","alg":alg}],"extensions":ex});
            assert!(Ceremony::parse("create", &input.to_string(), "https://example.test").is_err());
        }
    }
    #[test]
    fn page_ceremony_checks_idna_rp_and_never_accepts_remote_override() {
        let mut request = serde_json::json!({"challenge":"AAAAAAAAAAAAAAAAAAAAAA","rpId":"bücher.de","userVerification":"required"});
        let origin = "https://xn--bcher-kva.de";
        assert_eq!(Ceremony::parse_page("get", &request.to_string(), origin).unwrap().rp_id, "xn--bcher-kva.de");
        assert!(Ceremony::parse_page("get", &request.to_string(), "https://xn--bcher-kva.de.evil.test").is_err());
        request["rpId"] = serde_json::json!("de");
        assert!(Ceremony::parse_page("get", &request.to_string(), origin).is_err());
        request.as_object_mut().unwrap().remove("rpId");
        assert_eq!(Ceremony::parse_page("get", &request.to_string(), origin).unwrap().rp_id, "xn--bcher-kva.de");
        request["extensions"] = serde_json::json!({"remoteDesktopClientOverride":{"origin":origin,"sameOriginWithAncestors":true}});
        assert!(Ceremony::parse_page("get", &request.to_string(), origin).is_err());
        // Optional extensions (e.g. prf, uvm, largeBlob preferred) must be ignored cleanly per WebAuthn-3 §9.4.
        request["extensions"] = serde_json::json!({"prf":{}, "uvm":true, "largeBlob":{"support":"preferred"}, "credProps":true});
        let parsed = Ceremony::parse_page("get", &request.to_string(), origin).unwrap();
        assert!(parsed.cred_props);
        // Required unsupported extensions must still be rejected.
        request["extensions"] = serde_json::json!({"largeBlob":{"support":"required"}});
        assert!(Ceremony::parse_page("get", &request.to_string(), origin).is_err());
        request["extensions"] = serde_json::json!({"enforceCredentialProtectionPolicy":true});
        assert!(Ceremony::parse_page("get", &request.to_string(), origin).is_err());
    }

    #[tokio::test]
    async fn registration_stages_without_writing_and_opaque_handle_survives_both_algorithms() {
        let (_dir, db, key) = database().await;
        for alg in [-7, -8, -257] {
            let create = options("create", alg);
            let stage = prepare_registration(&db, &key, 1, &create).await.unwrap();
            let count = rows(&db, 1).await.unwrap().len();
            drop(stage);
            assert_eq!(rows(&db, 1).await.unwrap().len(), count);
            let stage = prepare_registration(&db, &key, 1, &create).await.unwrap();
            let credential = commit_registration(&db, 1, stage).await.unwrap();
            let row = rows(&db, 1)
                .await
                .unwrap()
                .into_iter()
                .find(|r| r.credential_id == credential["id"])
                .unwrap();
            assert!(row.private_key.starts_with(PREFIX));
            assert!(!row.user_name.contains("alice"));
            let metadata = metadata(&db, 1, &key).await.unwrap();
            assert!(metadata
                .iter()
                .all(|m| m["private_key"] == "" && m["user_handle"] == ""));
            let get = options("get", alg);
            let result = authenticate(&db, &key, 1, &get, row.id, Some(&stamp(&row)))
                .await
                .unwrap();
            assert_eq!(
                result["response"]["userHandle"],
                URL_SAFE_NO_PAD.encode([0, 255, 17, 0])
            );
            let auth = URL_SAFE_NO_PAD
                .decode(result["response"]["authenticatorData"].as_str().unwrap())
                .unwrap();
            assert_eq!(auth[32], 0x0d); // Fresh UP/UV, backup eligible, not yet backed up.
            assert_eq!(&auth[33..37], &0u32.to_be_bytes());
            assert!(authenticate(&db, &key, 1, &get, row.id, Some(&stamp(&row)))
                .await
                .is_err());
            let next = db.get_passkey(row.id, 1).await.unwrap().unwrap();
            assert_ne!(next.private_key, row.private_key);
            assert_eq!(next.sign_count, 0);
        }
    }
    #[tokio::test]
    async fn encrypted_fields_bind_rp_credential_algorithm_public_key_count_and_column() {
        let (_dir, db, key) = database().await;
        let stage = prepare_registration(&db, &key, 1, &options("create", -7))
            .await
            .unwrap();
        let row = stage.row.clone();
        assert!(secrets(&row, &key).is_ok());
        for changed in 0..8 {
            let mut altered = row.clone();
            match changed {
                0 => altered.rp_id = "evil.test".into(),
                1 => altered.credential_id = URL_SAFE_NO_PAD.encode([7; 32]),
                2 => altered.cose_algorithm = -8,
                3 => altered.public_key = URL_SAFE_NO_PAD.encode([8; 32]),
                4 => altered.sign_count = 1,
                5 => altered.user_id = 2,
                6 => std::mem::swap(&mut altered.user_handle, &mut altered.user_name),
                _ => altered.private_key = altered.user_handle.clone(),
            }
            assert!(
                secrets(&altered, &key).is_err(),
                "accepted altered binding {changed}"
            );
        }
    }
    #[tokio::test]
    async fn excludes_allow_list_owner_and_failed_counter_write_release_no_assertion() {
        let (_dir, db, key) = database().await;
        let create = options("create", -8);
        let stage = prepare_registration(&db, &key, 1, &create).await.unwrap();
        let result = commit_registration(&db, 1, stage).await.unwrap();
        let row = rows(&db, 1).await.unwrap().remove(0);
        let mut excluded = create;
        excluded.exclude = vec![result["id"].as_str().unwrap().into()];
        assert!(prepare_registration(&db, &key, 1, &excluded).await.is_err());
        let mut get = options("get", -8);
        get.allow = vec![URL_SAFE_NO_PAD.encode([7; 32])];
        assert!(candidates(&db, &key, 1, &get).await.unwrap().is_empty());
        assert!(authenticate(&db, &key, 1, &get, row.id, None)
            .await
            .is_err());
        get.allow.clear();
        assert!(authenticate(&db, &key, 2, &get, row.id, None)
            .await
            .is_err());
        sqlx::query("CREATE TRIGGER fail_count BEFORE UPDATE ON passkeys BEGIN SELECT RAISE(ABORT,'synthetic disk failure'); END").execute(&db.pool).await.unwrap();
        assert!(authenticate(&db, &key, 1, &get, row.id, None)
            .await
            .is_err());
        assert_eq!(
            db.get_passkey(row.id, 1).await.unwrap().unwrap().sign_count,
            0
        );
    }

    #[tokio::test]
    async fn existing_v3_counter_policy_is_not_silently_reset() {
        let (_dir, db, key) = database().await;
        let mut prepared = prepare_registration(&db, &key, 1, &options("create", -8))
            .await
            .unwrap();
        let original = decode(
            &prepared.row,
            "private_key",
            &prepared.row.private_key,
            &key,
        )
        .unwrap();
        let mut material: serde_json::Value = serde_json::from_str(&original).unwrap();
        material
            .as_object_mut()
            .unwrap()
            .remove("counter_supported");
        prepared.row.private_key =
            encode(&prepared.row, "private_key", &material.to_string(), &key).unwrap();
        commit_registration(&db, 1, prepared).await.unwrap();
        let row = rows(&db, 1).await.unwrap().remove(0);
        let get = options("get", -8);
        for expected in [1u32, 2] {
            let result = authenticate(&db, &key, 1, &get, row.id, None)
                .await
                .unwrap();
            let auth = URL_SAFE_NO_PAD
                .decode(result["response"]["authenticatorData"].as_str().unwrap())
                .unwrap();
            assert_eq!(&auth[33..37], &expected.to_be_bytes());
        }
    }

    /// Isolated browser harness. Test binary only; no application command or production bypass.
    /// Native approval/IPC are simulated by the harness, and tested separately.
    #[tokio::test]
    #[ignore = "interactive synthetic browser bridge; invoked by passkeys-browser.mjs"]
    async fn synthetic_browser_bridge() {
        let (_dir, db, key) = database().await;
        let mut stage = None;
        for line in std::io::stdin().lock().lines() {
            let line = line.unwrap();
            let input: Value = serde_json::from_str(&line).unwrap();
            let operation = async {
                let op = input["op"].as_str().ok_or("op absent")?;
                match op {
                    "prepare" => {
                        let req = Ceremony::parse(
                            "create",
                            input["options_json"].as_str().unwrap(),
                            input["origin"].as_str().unwrap(),
                        )?;
                        let prepared = prepare_registration(&db, &key, 1, &req).await?;
                        let result = prepared.credential.clone();
                        stage = Some(prepared);
                        Ok(result)
                    }
                    "commit" => {
                        commit_registration(&db, 1, stage.take().ok_or("stage absent")?).await
                    }
                    "choices" => {
                        let req = Ceremony::parse(
                            "get",
                            input["options_json"].as_str().unwrap(),
                            input["origin"].as_str().unwrap(),
                        )?;
                        Ok(serde_json::json!(candidates(&db, &key, 1, &req)
                            .await?
                            .iter()
                            .map(|c| &c.username)
                            .collect::<Vec<_>>()))
                    }
                    "stats" => Ok(serde_json::json!({"count": rows(&db,1).await?.len()})),
                    "cancel" => {
                        stage = None;
                        Ok(serde_json::json!({"canceled":true}))
                    }
                    "get" => {
                        let req = Ceremony::parse(
                            "get",
                            input["options_json"].as_str().unwrap(),
                            input["origin"].as_str().unwrap(),
                        )?;
                        let choices = candidates(&db, &key, 1, &req).await?;
                        let id = choices
                            .iter()
                            .find(|c| input["username"] == c.username)
                            .ok_or("account absent")?
                            .id;
                        authenticate(&db, &key, 1, &req, id, None).await
                    }
                    _ => Err("unknown operation".into()),
                }
            }
            .await;
            let output = match operation {
                Ok(value) => serde_json::json!({"ok":true,"value":value}),
                Err(e) => serde_json::json!({"ok":false,"error":e}),
            };
            println!("FLUXLOCK_TEST:{}", output);
            std::io::stdout().flush().unwrap();
        }
    }
}

pub(crate) fn sync_plain(raw:&Value,key:&SecureKey)->Result<Value,String>{
    let row:PasskeyEntry=serde_json::from_value(raw.clone()).map_err(|_|storage_error())?;
    let contents=secrets(&row,key)?;
    if !contents.material.backup_eligible{return Err("Passkey propre à cet appareil, non réplicable".into());}
    Ok(serde_json::json!({"credential_id":row.credential_id,"rp_id":row.rp_id,"rp_name":row.rp_name,"user_handle":contents.handle.as_str(),"user_name":contents.name.as_str(),"user_display_name":contents.display.as_str(),"cose_algorithm":row.cose_algorithm,"public_key":row.public_key,"private_key":contents.material.seed_b64url,"sign_count":row.sign_count}))
}
pub(crate) fn sync_encrypt(value:&Value,user:i64,key:&SecureKey)->Result<PasskeyEntry,String>{
    let get=|field:&str,max:usize|value[field].as_str().filter(|s|s.len()<=max).map(str::to_owned).ok_or_else(storage_error);
    let mut row=PasskeyEntry{id:0,user_id:user,credential_id:get("credential_id",1364)?,rp_id:get("rp_id",253)?,rp_name:get("rp_name",1024)?,user_handle:get("user_handle",86)?,user_name:get("user_name",1024)?,user_display_name:get("user_display_name",1024)?,cose_algorithm:value["cose_algorithm"].as_i64().filter(|a|matches!(a,-7|-8|-257)).ok_or_else(storage_error)?,public_key:get("public_key",1024)?,private_key:String::new(),sign_count:value["sign_count"].as_i64().filter(|n|*n>=0&&*n<=u32::MAX as i64).ok_or_else(storage_error)?,created_at:chrono::Utc::now().to_rfc3339(),last_used_at:None};
    let seed=Zeroizing::new(get("private_key",8192)?);
    let public=webauthn::passkey_public_key(&seed,row.cose_algorithm as i32).map_err(|_|storage_error())?;
    if URL_SAFE_NO_PAD.encode(public)!=row.public_key{return Err(storage_error());}
    webauthn::decode_webauthn_bytes(&row.credential_id,1,1023).map_err(|_|storage_error())?;
    webauthn::decode_webauthn_bytes(&row.user_handle,1,64).map_err(|_|storage_error())?;
    let material=PrivateMaterial{seed_b64url:seed.to_string(),counter_supported:row.sign_count!=0,backup_eligible:true,backed_up:true};
    let clear=Zeroizing::new(serde_json::to_string(&material).map_err(|_|storage_error())?);
    let private=encode(&row,"private_key",&clear,key)?;
    let handle=encode(&row,"user_handle",&row.user_handle,key)?;
    let name=encode(&row,"user_name",&row.user_name,key)?;
    let display=encode(&row,"user_display_name",&row.user_display_name,key)?;
    row.private_key=private;row.user_handle=handle;row.user_name=name;row.user_display_name=display;
    Ok(row)
}

pub(crate) fn sync_validate(value:&Value)->Result<(),String>{
    let field=|name:&str,max:usize|value[name].as_str().filter(|s|s.len()<=max).ok_or_else(storage_error);
    let algorithm=value["cose_algorithm"].as_i64().filter(|a|matches!(a,-7|-8|-257)).ok_or_else(storage_error)?;
    let seed=field("private_key",8192)?;
    let public=webauthn::passkey_public_key(seed,algorithm as i32).map_err(|_|storage_error())?;
    if URL_SAFE_NO_PAD.encode(public)!=field("public_key",1024)?{return Err(storage_error());}
    webauthn::decode_webauthn_bytes(field("credential_id",1364)?,1,1023).map_err(|_|storage_error())?;
    webauthn::decode_webauthn_bytes(field("user_handle",86)?,1,64).map_err(|_|storage_error())?;
    let rp=field("rp_id",253)?;if rp.is_empty()||rp.chars().any(char::is_control){return Err(storage_error());}
    field("rp_name",1024)?;field("user_name",1024)?;field("user_display_name",1024)?;
    value["sign_count"].as_i64().filter(|n|*n>=0&&*n<=u32::MAX as i64).ok_or_else(storage_error)?;Ok(())
}
