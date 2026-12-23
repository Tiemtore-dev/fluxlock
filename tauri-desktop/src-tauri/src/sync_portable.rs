//! Portable object values. Source numeric IDs and AEAD bindings never cross
//! into destination storage. No private master key is sent to another device.
use crate::{
    database::*,
    secure_key::SecureKey,
    sync_journal::{columns, err, sql},
};
use serde_json::{json, Value};
use sqlx::{QueryBuilder, Sqlite, SqliteConnection};
use zeroize::Zeroizing;

pub(crate) fn encrypted_fields(table: &str) -> Result<Vec<&'static str>, String> {
    Ok(match table {
        "passwords" | "payment_cards" | "autofill_profiles" | "secure_keys" => columns(table)?
            .iter()
            .copied()
            .filter(|c| *c != "crypto_id")
            .collect(),
        "totp_entries" => vec!["issuer", "account", "secret_uri"],
        "identity_documents" => columns(table)?
            .iter()
            .copied()
            .filter(|c| *c != "crypto_id")
            .collect(),
        _ => vec![],
    })
}
pub(crate) struct SecretValue(pub Value);
impl Drop for SecretValue {
    fn drop(&mut self) {
        crate::sync_journal::wipe_json(&mut self.0);
    }
}
impl SecretValue {
    pub fn take(mut self) -> Value {
        std::mem::take(&mut self.0)
    }
}

pub(crate) fn decode(table: &str, raw: &Value, key: &SecureKey) -> Result<SecretValue, String> {
    let result = decode_read(table, raw, key)?;
    validate(table, &result.0)?;
    Ok(result)
}
/// Decodes an authenticated local snapshot for portable replication, normalizing
/// benign historical representations (such as pre-v2.6 imported opaque keys or
/// blank optional TOTP fields) without modifying local SQLite metadata or relaxing
/// AEAD authentication.
pub(crate) fn decode_for_replication(
    table: &str,
    raw: &Value,
    key: &SecureKey,
) -> Result<SecretValue, String> {
    let mut result = decode_read(table, raw, key)?;
    if table == "passwords"
        && result.0["totp_secret"]
            .as_str()
            .is_some_and(|s| s.trim().is_empty())
    {
        crate::sync_journal::wipe_json(&mut result.0["totp_secret"]);
        result.0["totp_secret"] = Value::Null;
    }
    if table == "secure_keys" {
        if let (Some(alg), Some(data)) = (
            result.0["algorithm"].as_str().map(str::to_owned),
            result.0["key_data"].as_str().map(|s| Zeroizing::new(s.to_owned())),
        ) {
            if alg != "opaque" && !data.trim().is_empty() && data.len() <= 65_536 {
                match secure_vault_crypto::key_material::normalize_key_material(&alg, &data) {
                    Ok(normalized) => {
                        crate::sync_journal::wipe_json(&mut result.0["key_data"]);
                        result.0["key_data"] = Value::String(normalized.to_string());
                    }
                    Err(_) => {
                        crate::sync_journal::wipe_json(&mut result.0["algorithm"]);
                        result.0["algorithm"] = json!("opaque");
                    }
                }
            }
        }
    }
    validate(table, &result.0)?;
    Ok(result)
}
/// Authenticated read permits recovery of historically unsupported material;
/// replication and every new write still require the current format contract.
pub(crate) fn decode_read(
    table: &str,
    raw: &Value,
    key: &SecureKey,
) -> Result<SecretValue, String> {
    decode_fields(table, raw, key, true)
}
pub(crate) fn sensitive_field(field: &str) -> bool {
    matches!(
        field,
        "password"
            | "totp_secret"
            | "secret_uri"
            | "card_number"
            | "cvv"
            | "document_number"
            | "key_data"
            | "private_key"
            | "user_handle"
            | "file_path"
            | "notes"
            | "body"
            | "sd_jwt_credential"
            | "street_address"
            | "phone"
    )
}
pub(crate) fn decode_metadata(
    table: &str,
    raw: &Value,
    key: &SecureKey,
) -> Result<SecretValue, String> {
    decode_fields(table, raw, key, false)
}
fn decode_fields(
    table: &str,
    raw: &Value,
    key: &SecureKey,
    reveal: bool,
) -> Result<SecretValue, String> {
    if table == "vault_folders" {
        return crate::folder_store::sync_plain(raw, key).map(SecretValue);
    }
    if table == "secure_notes" {
        return crate::commands::notes::sync_plain(raw, key).map(SecretValue);
    }
    if table == "passkeys" {
        return crate::passkey_service::sync_plain(raw, key).map(SecretValue);
    }
    if table == "secure_files" {
        let file: SecureFile = serde_json::from_value(raw.clone()).map_err(|_| err())?;
        let meta = crate::file_catalog::read_metadata(&file, key)?;
        return Ok(SecretValue(
            json!({"filename":meta.filename,"file_size":file.file_size,"mime_type":file.mime_type,"integrity_hash":file.integrity_hash}),
        ));
    }
    let user = raw["user_id"].as_i64().ok_or_else(err)?;
    let encrypted = if table == "secure_keys" && raw["crypto_id"].is_null() {
        vec!["key_name", "key_data"]
    } else {
        encrypted_fields(table)?
    };
    let legacy_password = table == "passwords"
        && raw["crypto_id"].is_null()
        && raw["password"]
            .as_str()
            .is_some_and(|s| !s.starts_with(crate::crypto::V2_AAD_PREFIX));
    if legacy_password {
        // Authenticate the legacy secret before accepting its historically clear
        // metadata. Never fall back for the password, linked seed or modern AAD.
        let _proof = Zeroizing::new(
            crate::crypto::decrypt_field_secure(
                raw["password"].as_str().ok_or_else(err)?,
                key,
                user,
                table,
                "password",
            )
            .map_err(|_| err())?,
        );
    }
    let mut result = SecretValue(json!({}));
    for field in columns(table)? {
        if *field == "crypto_id" || (!reveal && sensitive_field(field)) {
            continue;
        }
        let value = raw.get(*field).ok_or_else(err)?;
        result.0[*field] = if encrypted.contains(field) {
            match value.as_str() {
                Some(cipher) => {
                    let clear = if matches!(
                        table,
                        "identity_documents"
                            | "passwords"
                            | "payment_cards"
                            | "autofill_profiles"
                            | "secure_keys"
                    ) && raw["crypto_id"].is_string()
                    {
                        crate::record_crypto::Binding {
                            vault: raw["__root"].as_str().ok_or_else(err)?,
                            object: raw["crypto_id"].as_str().ok_or_else(err)?,
                            user,
                            table,
                        }
                        .decrypt(cipher, field, key)?
                    } else {
                        Zeroizing::new(
                            match crate::crypto::decrypt_field_secure(
                                cipher, key, user, table, field,
                            ) {
                                Ok(clear) => clear,
                                Err(_)
                                    if legacy_password
                                        && *field != "password"
                                        && *field != "totp_secret"
                                        && !cipher
                                            .strip_prefix('v')
                                            .and_then(|v| v.split_once(':'))
                                            .is_some_and(|(version, _)| {
                                                !version.is_empty()
                                                    && version.bytes().all(|b| b.is_ascii_digit())
                                            }) =>
                                {
                                    cipher.to_owned()
                                }
                                Err(_) => return Err(err()),
                            },
                        )
                    };
                    Value::String(clear.to_string())
                }
                None if value.is_null() => Value::Null,
                _ => return Err(err()),
            }
        } else {
            value.clone()
        };
    }
    Ok(result)
}
pub(crate) fn validate(table: &str, value: &Value) -> Result<(), String> {
    if table == "vault_folders" { return crate::folder_store::sync_validate(value); }
    let object = value.as_object().ok_or_else(err)?;
    if object.len() > 20
        || object
            .values()
            .any(|v| v.as_str().is_some_and(|s| s.len() > 6 * 1024 * 1024))
    {
        return Err(err());
    }
    let allowed = match table {
        "secure_files" => vec![
            "filename",
            "file_size",
            "mime_type",
            "integrity_hash",
            "blob_sha256",
            "imported_links",
        ],
        "secure_notes" => vec!["title", "body", "attachment"],
        _ => columns(table)?
            .iter()
            .copied()
            .filter(|c| *c != "crypto_id" && *c != "last_used_at")
            .collect(),
    };
    if let Some(folder) = object.get("folder") {
        if !folder.is_null() && !folder.as_str().is_some_and(crate::folder_store::valid_folder_uuid) { return Err(err()); }
    }
    if object.keys().any(|k| k != "folder" && !allowed.contains(&k.as_str())) {
        return Err(err());
    }
    // Every accepted field of a bound record must actually be encrypted.
    // SQLite coercion must never turn a JSON number/object into a clear field.
    if matches!(table, "passwords" | "payment_cards" | "autofill_profiles") {
        for field in encrypted_fields(table)? {
            let optional = if table == "payment_cards" {
                field == "notes"
            } else if table == "autofill_profiles" {
                field != "title"
            } else {
                !matches!(field, "title" | "password")
            };
            match value.get(field) {
                Some(Value::String(s)) if s.len() <= crate::record_crypto::MAX_FIELD_BYTES => {}
                Some(Value::Null) | None if optional => {}
                _ => return Err(err()),
            }
        }
    }
    if table == "secure_keys" {
        for field in crate::key_store::FIELDS {
            if value[*field]
                .as_str()
                .is_none_or(|s| s.len() > crate::record_crypto::MAX_FIELD_BYTES)
            {
                return Err(err());
            }
        }
    }
    match table {
        "passwords" => {
            if !value["password"].is_string() || !value["title"].is_string() {
                return Err(err());
            }
            if let Some(s) = value["totp_secret"].as_str() {
                secure_vault_crypto::TotpConfig::parse(s).map_err(|_| err())?;
            }
        }
        "totp_entries" => {
            let cfg = secure_vault_crypto::TotpConfig::parse(
                value["secret_uri"].as_str().ok_or_else(err)?,
            )
            .map_err(|_| err())?;
            if value["algorithm"] != cfg.algorithm.as_str()
                || value["digits"].as_u64() != Some(cfg.digits as u64)
                || value["period"].as_u64() != Some(cfg.period)
            {
                return Err(err());
            }
        }
        "payment_cards" => {
            crate::commands::cards::validate_expiry(
                value["exp_month"].as_str().ok_or_else(err)?,
                value["exp_year"].as_str().ok_or_else(err)?,
            )?;
            let pan = value["card_number"].as_str().ok_or_else(err)?;
            if !secure_vault_crypto::validate_luhn(pan) {
                return Err(err());
            }
            let cvv = value["cvv"].as_str().ok_or_else(err)?;
            if !(3..=4).contains(&cvv.len()) || !cvv.bytes().all(|b| b.is_ascii_digit()) {
                return Err(err());
            }
        }
        "secure_keys" => {
            let alg = value["algorithm"].as_str().ok_or_else(err)?;
            let data = value["key_data"].as_str().ok_or_else(err)?;
            if data.len() > 65536 {
                return Err(err());
            }
            if alg != "opaque" {
                secure_vault_crypto::key_material::normalize_key_material(alg, data)
                    .map_err(|_| err())?;
            }
        }
        "identity_documents" => {
            for (_, v) in object {
                if !v.is_null() && !v.is_string() {
                    return Err(err());
                }
                if v.as_str()
                    .is_some_and(|s| s.len() > crate::record_crypto::MAX_FIELD_BYTES)
                {
                    return Err(err());
                }
            }
        }
        "secure_files" => {
            if let Some(links)=value.get("imported_links") {crate::imported_attachments::validate_wire(links)?;}
            if !crate::commands::files::valid_export_name(
                value["filename"].as_str().ok_or_else(err)?,
            ) || value["file_size"].as_i64().is_none_or(|n| n < 0)
            {
                return Err(err());
            }
        }
        "secure_notes" => {
            if !value["attachment"].is_null()
                && value["attachment"]
                    .as_str()
                    .is_none_or(|id| !crate::sync_journal::valid_id(id))
            {
                return Err(err());
            }
            if value["body"]
                .as_str()
                .is_none_or(|s| s.len() > crate::commands::notes::MAX_NOTE_BYTES)
                || value["title"]
                    .as_str()
                    .is_none_or(|s| s.is_empty() || s.len() > 1024)
            {
                return Err(err());
            }
        }
        "passkeys" => {
            crate::passkey_service::sync_validate(value)?;
        }
        "autofill_profiles" => {
            if value["title"]
                .as_str()
                .is_none_or(|s| s.trim().is_empty() || s.len() > 256)
            {
                return Err(err());
            }
        }
        _ => return Err(err()),
    }
    Ok(())
}

pub(crate) async fn write_simple(
    conn: &mut SqliteConnection,
    table: &str,
    value: &Value,
    key: &SecureKey,
    user: i64,
    id: Option<i64>,
) -> Result<i64, String> {
    validate(table, value)?;
    let mut native = SecretValue(if table == "passkeys" {
        Value::Null
    } else {
        value.clone()
    });
    let fields: Vec<&str> = columns(table)?.iter().copied().collect();
    if table == "passkeys" {
        let row = crate::passkey_service::sync_encrypt(value, user, key)?;
        native.0 = serde_json::to_value(row).map_err(|_| err())?;
    } else {
        let encrypted = encrypted_fields(table)?;
        let bound = matches!(
            table,
            "identity_documents"
                | "passwords"
                | "payment_cards"
                | "autofill_profiles"
                | "secure_keys"
        );
        let root = if table == "passwords" {
            Some(crate::password_store::migrate_in(conn, key, user).await?)
        } else if table == "payment_cards" {
            Some(crate::card_store::migrate_in(conn, key, user).await?)
        } else if table == "autofill_profiles" {
            Some(crate::profile_store::root_in(conn).await?)
        } else if table == "secure_keys" {
            Some(crate::key_store::migrate_in(conn, key, user).await?)
        } else if bound {
            let (root, format) = crate::record_crypto::metadata(conn).await?;
            if format != 3 {
                return Err(err());
            }
            Some(root)
        } else {
            None
        };
        let identity = if bound {
            Some(if let Some(id) = id {
                sqlx::query_scalar::<_, String>(&format!(
                    "SELECT crypto_id FROM {table} WHERE id=? AND user_id=?"
                ))
                .bind(id)
                .bind(user)
                .fetch_one(&mut *conn)
                .await
                .map_err(sql)?
            } else {
                uuid::Uuid::new_v4().to_string()
            })
        } else {
            None
        };
        for field in encrypted {
            if let Some(clear) = value[field].as_str() {
                let cipher = if let (Some(object), Some(root)) = (identity.as_ref(), root.as_ref())
                {
                    crate::record_crypto::Binding {
                        vault: root,
                        object,
                        user,
                        table,
                    }
                    .encrypt(clear, field, key)?
                } else {
                    crate::crypto::encrypt_field_secure(clear, key, user, table, field)
                        .map_err(|_| err())?
                };
                crate::sync_journal::wipe_json(&mut native.0[field]);
                native.0[field] = json!(cipher);
            }
        }
        if let Some(identity) = identity {
            native.0["crypto_id"] = json!(identity);
        }
    }
    let bind_value = |builder: &mut QueryBuilder<'_, Sqlite>, v: &Value| match v {
        Value::Null => {
            builder.push_bind(Option::<String>::None);
        }
        Value::String(s) => {
            builder.push_bind(s.clone());
        }
        Value::Number(n) => {
            builder.push_bind(n.as_i64().unwrap_or(-1));
        }
        _ => {
            builder.push_bind(Option::<String>::None);
        }
    };
    if let Some(id) = id {
        let mut q = QueryBuilder::new(format!("UPDATE {table} SET "));
        for (index, field) in fields.iter().enumerate() {
            if index > 0 {
                q.push(",");
            }
            q.push(*field).push("=");
            bind_value(&mut q, &native.0[*field]);
        }
        q.push(" WHERE id=")
            .push_bind(id)
            .push(" AND user_id=")
            .push_bind(user);
        if q.build()
            .execute(&mut *conn)
            .await
            .map_err(sql)?
            .rows_affected()
            != 1
        {
            return Err(err());
        }
        Ok(id)
    } else {
        let mut q = QueryBuilder::new(format!(
            "INSERT INTO {table}(user_id,{}) VALUES (",
            fields.join(",")
        ));
        q.push_bind(user);
        for field in &fields {
            q.push(",");
            bind_value(&mut q, &native.0[*field]);
        }
        q.push(")");
        Ok(q.build()
            .execute(&mut *conn)
            .await
            .map_err(sql)?
            .last_insert_rowid())
    }
}

#[cfg(test)]
mod legacy_read_tests {
    use super::*;
    #[test]
    fn clear_legacy_metadata_requires_an_authenticated_legacy_password() {
        let key = SecureKey::new(vec![33; 32]);
        let mut raw = json!({"id":1,"user_id":1,"title":"Legacy title","username":"Legacy user","password":crate::crypto::encrypt_data_secure("synthetic secret",&key).unwrap(),"url":null,"notes":null,"category":null,"totp_secret":null});
        assert_eq!(
            decode("passwords", &raw, &key).unwrap().0["title"],
            "Legacy title"
        );
        raw["title"] = "v2:aad:corrupted".into();
        assert!(decode("passwords", &raw, &key).is_err());
        raw["title"] = "Legacy title".into();
        raw["password"] = "corrupted".into();
        assert!(decode("passwords", &raw, &key).is_err());
        raw["password"] = crate::crypto::encrypt_field_secure(
            "synthetic secret",
            &key,
            1,
            "passwords",
            "password",
        )
        .unwrap()
        .into();
        assert!(decode("passwords", &raw, &key).is_err());
    }

    #[test]
    fn replication_normalizes_authenticated_historical_keys_and_blank_totp_without_accepting_tampering() {
        let key = SecureKey::new(vec![44; 32]);
        let key_name =
            crate::crypto::encrypt_field_secure("Imported GPG", &key, 1, "secure_keys", "key_name")
                .unwrap();
        let key_data = crate::crypto::encrypt_field_secure(
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlegacy-material\n-----END PGP PRIVATE KEY BLOCK-----",
            &key,
            1,
            "secure_keys",
            "key_data",
        )
        .unwrap();
        let mut legacy_key = json!({
            "id": 1,
            "user_id": 1,
            "crypto_id": Value::Null,
            "key_name": key_name,
            "key_type": "gpg",
            "key_data": key_data,
            "algorithm": "RSA-4096",
        });
        let replicated = decode_for_replication("secure_keys", &legacy_key, &key).unwrap();
        assert_eq!(replicated.0["algorithm"], "opaque");
        assert_eq!(replicated.0["key_type"], "gpg");

        legacy_key["key_data"] = "v2:aad:corrupted".into();
        assert!(decode_for_replication("secure_keys", &legacy_key, &key).is_err());

        let pw_raw = json!({
            "id": 1,
            "user_id": 1,
            "crypto_id": Value::Null,
            "title": crate::crypto::encrypt_field_secure("Example", &key, 1, "passwords", "title").unwrap(),
            "username": Value::Null,
            "password": crate::crypto::encrypt_field_secure("secret", &key, 1, "passwords", "password").unwrap(),
            "url": Value::Null,
            "notes": Value::Null,
            "category": Value::Null,
            "totp_secret": crate::crypto::encrypt_field_secure("   ", &key, 1, "passwords", "totp_secret").unwrap(),
        });
        let pw_rep = decode_for_replication("passwords", &pw_raw, &key).unwrap();
        assert!(pw_rep.0["totp_secret"].is_null());
    }
}
