//! Bitwarden password-protected exports (SDK encrypted_json format).
use super::super::import_json::{self, Converted};
use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::{hmac, pbkdf2};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::num::NonZeroU32;
use zeroize::Zeroizing;

const INVALID: &str = "Export Bitwarden altéré, incompatible ou clé incorrecte";

fn number(root: &Value, name: &str, maximum: u32) -> Result<u32, String> {
    root[name]
        .as_u64()
        .filter(|&n| n > 0 && n <= u64::from(maximum))
        .map(|n| n as u32)
        .ok_or_else(|| "Paramètres KDF Bitwarden invalides ou excessifs".into())
}

fn derive(root: &Value, password: &str) -> Result<Zeroizing<[u8; 64]>, String> {
    let salt = root["salt"]
        .as_str()
        .filter(|s| s.len() <= 128)
        .ok_or(INVALID)?;
    let salt_bytes = STANDARD.decode(salt).map_err(|_| INVALID)?;
    if salt_bytes.len() != 16 {
        return Err(INVALID.into());
    }
    let mut material = Zeroizing::new([0; 32]);
    match root["kdfType"].as_u64() {
        Some(0) => {
            let rounds = number(root, "kdfIterations", 5_000_000)?;
            pbkdf2::derive(
                pbkdf2::PBKDF2_HMAC_SHA256,
                NonZeroU32::new(rounds).ok_or(INVALID)?,
                salt.as_bytes(),
                password.as_bytes(),
                &mut *material,
            );
        }
        Some(1) => {
            let memory = number(root, "kdfMemory", 256)?;
            let iterations = number(root, "kdfIterations", 100)?;
            let lanes = number(root, "kdfParallelism", 8)?;
            if memory * iterations > 2048 {
                return Err("Paramètres KDF Bitwarden excessifs".into());
            }
            let params =
                Params::new(memory * 1024, iterations, lanes, Some(32)).map_err(|_| INVALID)?;
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into(
                    password.as_bytes(),
                    &Sha256::digest(salt.as_bytes()),
                    &mut *material,
                )
                .map_err(|_| INVALID)?;
        }
        _ => return Err("Fonction KDF Bitwarden incompatible".into()),
    }
    let hk = hkdf::Hkdf::<Sha256>::from_prk(&*material).map_err(|_| INVALID)?;
    let mut keys = Zeroizing::new([0; 64]);
    hk.expand(b"enc", &mut keys[..32]).map_err(|_| INVALID)?;
    hk.expand(b"mac", &mut keys[32..]).map_err(|_| INVALID)?;
    Ok(keys)
}

pub(super) fn decrypt(value: &str, key: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if key.len() != 64 {
        return Err(INVALID.into());
    }
    let mut parts = value.strip_prefix("2.").ok_or(INVALID)?.split('|');
    let iv = STANDARD
        .decode(parts.next().ok_or(INVALID)?)
        .map_err(|_| INVALID)?;
    let mut data = Zeroizing::new(
        STANDARD
            .decode(parts.next().ok_or(INVALID)?)
            .map_err(|_| INVALID)?,
    );
    let mac = STANDARD
        .decode(parts.next().ok_or(INVALID)?)
        .map_err(|_| INVALID)?;
    if parts.next().is_some()
        || iv.len() != 16
        || data.is_empty()
        || data.len() % 16 != 0
        || mac.len() != 32
    {
        return Err(INVALID.into());
    }
    let mac_key = hmac::Key::new(hmac::HMAC_SHA256, &key[32..]);
    let mut context = hmac::Context::with_key(&mac_key);
    context.update(&iv);
    context.update(&data);
    use subtle::ConstantTimeEq;
    if !bool::from(context.sign().as_ref().ct_eq(mac.as_slice())) {
        return Err(INVALID.into());
    }
    let len = cbc::Decryptor::<aes::Aes256>::new_from_slices(&key[..32], &iv)
        .map_err(|_| INVALID)?
        .decrypt_padded_mut::<Pkcs7>(&mut data)
        .map_err(|_| INVALID)?
        .len();
    data.truncate(len);
    Ok(data)
}

fn decrypt_field(value: &mut Value, key: &[u8]) -> Result<(), String> {
    if value.is_null() {
        return Ok(());
    }
    let encrypted = value.as_str().ok_or(INVALID)?;
    if encrypted.is_empty() {
        return Ok(());
    }
    let clear = decrypt(encrypted, key)?;
    *value = Value::String(std::str::from_utf8(&clear).map_err(|_| INVALID)?.to_owned());
    Ok(())
}
fn decrypt_fields(value: &mut Value, key: &[u8]) -> Result<(), String> {
    match value {
        Value::Object(map) => {
            for (name, child) in map {
                if matches!(
                    name.as_str(),
                    "name"
                        | "value"
                        | "username"
                        | "password"
                        | "totp"
                        | "uri"
                        | "notes"
                        | "fileName"
                ) {
                    decrypt_field(child, key)?;
                } else if child.is_array() || child.is_object() {
                    decrypt_fields(child, key)?;
                }
            }
        }
        Value::Array(values) => {
            for child in values {
                decrypt_fields(child, key)?;
            }
        }
        _ => {}
    }
    Ok(())
}
fn account_export(root: &mut Value, credential: &str) -> Result<Converted, String> {
    let key = Zeroizing::new(
        STANDARD
            .decode(credential.trim())
            .map_err(|_| "Export lié au compte : fournir la clé originale Base64 de 64 octets")?,
    );
    if key.len() != 64 {
        return Err("Export lié au compte : fournir la clé originale Base64 de 64 octets (format AES-CBC/HMAC)".into());
    }
    let validation = decrypt(
        root["encKeyValidation_DO_NOT_EDIT"]
            .as_str()
            .ok_or(INVALID)?,
        &key,
    )?;
    uuid::Uuid::parse_str(std::str::from_utf8(&validation).map_err(|_| INVALID)?)
        .map_err(|_| INVALID)?;
    if let Some(folders) = root["folders"].as_array_mut() {
        for folder in folders {
            decrypt_field(&mut folder["name"], &key)?;
        }
    }
    let items = root["items"].as_array_mut().ok_or(INVALID)?;
    for item in items {
        if !item["data"].is_null() {
            return Err(
                "Export Bitwarden lié au compte : chiffrement de fiche V2 non pris en charge"
                    .into(),
            );
        }
        if !matches!(item["type"].as_i64(), Some(1 | 2)) {
            continue;
        }
        let item_key = if let Some(wrapped) = item["key"].as_str() {
            let clear = decrypt(wrapped, &key)?;
            if clear.len() == 64 {
                clear
            } else {
                return Err(INVALID.into());
            }
        } else {
            Zeroizing::new(key.to_vec())
        };
        // Explicitly decrypt only documented content. IDs, dates, booleans and enums remain intact.
        decrypt_field(&mut item["name"], &item_key)?;
        decrypt_field(&mut item["notes"], &item_key)?;
        for field in ["login", "fields", "passwordHistory", "attachments"] {
            decrypt_fields(&mut item[field], &item_key)?;
        }
    }
    root["encrypted"] = false.into();
    let input = Zeroizing::new(serde_json::to_string(root).map_err(|_| INVALID)?);
    let mut converted = import_json::convert(&input)?;
    converted.label = "Bitwarden JSON lié au compte";
    Ok(converted)
}

pub(in crate::commands) fn convert(input: &str, password: &str) -> Result<Converted, String> {
    let mut document =
        crate::sync_portable::SecretValue(serde_json::from_str(input).map_err(|_| INVALID)?);
    let root = &mut document.0;
    if root["encrypted"].as_bool() != Some(true) {
        return import_json::convert(input);
    }
    if root["passwordProtected"].as_bool() != Some(true) {
        return account_export(root, password);
    }
    let key = derive(root, password)?;
    let validation = decrypt(
        root["encKeyValidation_DO_NOT_EDIT"]
            .as_str()
            .ok_or(INVALID)?,
        &*key,
    )?;
    uuid::Uuid::parse_str(std::str::from_utf8(&validation).map_err(|_| INVALID)?)
        .map_err(|_| INVALID)?;
    let data = decrypt(root["data"].as_str().ok_or(INVALID)?, &*key)?;
    let mut converted = import_json::convert(std::str::from_utf8(&data).map_err(|_| INVALID)?)?;
    if converted.label != "Bitwarden JSON" {
        return Err(INVALID.into());
    }
    converted.label = "Bitwarden JSON chiffré";
    Ok(converted)
}
