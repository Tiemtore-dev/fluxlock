//! Commandes Tauri pour la gestion des cartes bancaires (Payment Cards)
//!
//! - Validation algorithmique ISO/IEC 7812-1 (Luhn) + détection automatique du réseau
//! - Chiffrement v3 lié à la racine de coffre, UUID, propriétaire, table et champ.
//! - Lazy Decryption : `get_payment_cards` conserve `card_number` et `cvv` chiffrés (`v3:field:...`)
//!   et n'expose que `brand`, `last4`, `cardholder_name`, `exp_month`, `exp_year`.

use crate::database::PaymentCard;
use crate::security_monitor::get_security_monitor;
use crate::AppState;
use serde::{Deserialize, Serialize};
use tauri::State;
use zeroize::{Zeroize, Zeroizing};

pub const TABLE_PAYMENT_CARDS: &str = "payment_cards";

#[derive(Serialize, Deserialize, zeroize::Zeroize)]
#[zeroize(drop)]
pub struct CreatePaymentCardRequest {
    pub title: String,
    pub cardholder_name: String,
    pub card_number: String,
    pub exp_month: String,
    pub exp_year: String,
    pub cvv: String,
    pub notes: Option<String>,
}

#[derive(Serialize, Deserialize, zeroize::Zeroize)]
#[zeroize(drop)]
pub struct UpdatePaymentCardRequest {
    pub id: i64,
    pub title: String,
    pub cardholder_name: String,
    pub card_number: String,
    pub exp_month: String,
    pub exp_year: String,
    pub cvv: String,
    pub notes: Option<String>,
}

#[derive(Serialize, Deserialize, zeroize::Zeroize)]
#[zeroize(drop)]
pub struct DecryptedCardSecret {
    pub card_number: String,
    pub cvv: String,
}

pub(crate) fn validate_expiry(exp_month: &str, exp_year: &str) -> Result<(String, String), String> {
    let m: u8 = exp_month
        .trim()
        .parse()
        .map_err(|_| "Mois d'expiration invalide (01-12)".to_string())?;
    if !(1..=12).contains(&m) {
        return Err("Le mois d'expiration doit être compris entre 01 et 12".into());
    }
    let y_trim = exp_year.trim();
    let y_num: u16 = y_trim
        .parse()
        .map_err(|_| "Année d'expiration invalide".to_string())?;
    let full_year = if y_num < 100 { 2000 + y_num } else { y_num };
    if !(2020..=2100).contains(&full_year) {
        return Err("Année d'expiration hors plage valide".into());
    }
    Ok((format!("{:02}", m), format!("{:04}", full_year)))
}

fn card_value(
    title: &str,
    holder: &str,
    pan: &str,
    month: &str,
    year: &str,
    cvv: &str,
    notes: Option<&str>,
) -> Result<crate::sync_portable::SecretValue, String> {
    if [
        Some(title),
        Some(holder),
        Some(pan),
        Some(month),
        Some(year),
        Some(cvv),
        notes,
    ]
    .into_iter()
    .flatten()
    .any(|s| s.len() > crate::record_crypto::MAX_FIELD_BYTES)
    {
        return Err(crate::card_store::invalid());
    }
    let pan = Zeroizing::new(secure_vault_crypto::sanitize_card_pan(pan));
    if !secure_vault_crypto::validate_luhn(&pan) {
        return Err("Numéro de carte invalide (échec du contrôle Luhn ISO/IEC 7812-1)".into());
    }
    let (month, year) = validate_expiry(month, year)?;
    let cvv = cvv.trim();
    if !(3..=4).contains(&cvv.len()) || !cvv.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Code CVV/CVC invalide (3 ou 4 chiffres requis)".into());
    }
    Ok(crate::sync_portable::SecretValue(serde_json::json!({
        "title":title.trim(),"cardholder_name":holder.trim(),"card_number":pan.as_str(),
        "brand":secure_vault_crypto::detect_card_brand(&pan),"last4":secure_vault_crypto::extract_card_last4(&pan),
        "exp_month":month,"exp_year":year,"cvv":cvv,"notes":notes.map(str::trim).filter(|s|!s.is_empty()),
    })))
}

#[tauri::command]
pub async fn create_payment_card(
    request: CreatePaymentCardRequest,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<i64, String> {
    create_payment_card_service(request, state.inner(), context).await
}
pub(crate) async fn create_payment_card_service(
    request: CreatePaymentCardRequest,
    state: &AppState,
    context: crate::vault::VaultContext,
) -> Result<i64, String> {
    let _life = crate::vault::access(state, &context).await?;
    if get_security_monitor().is_readonly().await {
        return Err("Coffre en lecture seule".into());
    }
    let value = card_value(
        &request.title,
        &request.cardholder_name,
        &request.card_number,
        &request.exp_month,
        &request.exp_year,
        &request.cvv,
        request.notes.as_deref(),
    )?;
    let user = crate::validate_session(state).await?;
    let key = crate::get_or_fetch_vault_key(state, user).await?;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    let id = crate::card_store::write(db, &key, user, &value.0, None).await?;
    let _ = db
        .log_action(user, "CREATE", "payment_card", Some(id))
        .await;
    Ok(id)
}
#[tauri::command]
pub async fn get_payment_cards(
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<Vec<PaymentCard>, String> {
    get_payment_cards_service(state.inner(), context).await
}
pub(crate) async fn get_payment_cards_service(
    state: &AppState,
    context: crate::vault::VaultContext,
) -> Result<Vec<PaymentCard>, String> {
    let _life = crate::vault::access(state, &context).await?;
    let user = crate::validate_session(state).await?;
    let key = crate::get_or_fetch_vault_key(state, user).await?;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    let root = crate::card_store::migrate(db, &key, user).await?;
    db.get_payment_cards(user)
        .await
        .map_err(|_| crate::card_store::invalid())?
        .into_iter()
        .map(|row| crate::card_store::metadata(row, &root, &key))
        .collect()
}
#[tauri::command]
pub async fn decrypt_payment_card_secret(
    id: i64,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<DecryptedCardSecret, String> {
    decrypt_payment_card_secret_service(id, state.inner(), context).await
}
pub(crate) async fn decrypt_payment_card_secret_service(
    id: i64,
    state: &AppState,
    context: crate::vault::VaultContext,
) -> Result<DecryptedCardSecret, String> {
    let _life = crate::vault::access(state, &context).await?;
    let user = crate::validate_session(state).await?;
    let key = crate::get_or_fetch_vault_key(state, user).await?;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    let root = crate::card_store::migrate(db, &key, user).await?;
    let row = db
        .get_payment_card(id, user)
        .await
        .map_err(|_| crate::card_store::invalid())?
        .ok_or("Carte introuvable")?;
    let pan = Zeroizing::new(crate::card_store::decrypt(
        &row,
        &root,
        "card_number",
        &row.card_number,
        &key,
    )?);
    let cvv = crate::card_store::decrypt(&row, &root, "cvv", &row.cvv, &key)?;
    Ok(DecryptedCardSecret {
        card_number: pan.to_string(),
        cvv,
    })
}
#[tauri::command]
pub async fn update_payment_card(
    request: UpdatePaymentCardRequest,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    update_payment_card_service(request, state.inner(), context).await
}
pub(crate) async fn update_payment_card_service(
    request: UpdatePaymentCardRequest,
    state: &AppState,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    let _life = crate::vault::access(state, &context).await?;
    if get_security_monitor().is_readonly().await {
        return Err("Coffre en lecture seule".into());
    }
    let user = crate::validate_session(state).await?;
    let key = crate::get_or_fetch_vault_key(state, user).await?;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    let root = crate::card_store::migrate(db, &key, user).await?;
    let Some(row) = db
        .get_payment_card(request.id, user)
        .await
        .map_err(|_| crate::card_store::invalid())?
    else {
        return Ok(false);
    };
    let preserve = |input: &str, stored: &str, field: &str| -> Result<Zeroizing<String>, String> {
        if input == stored {
            crate::card_store::binding(&row, &root)?.decrypt(stored, field, &key)
        } else if input.starts_with('v') {
            Err(crate::card_store::invalid())
        } else {
            Ok(Zeroizing::new(input.to_owned()))
        }
    };
    let pan = preserve(&request.card_number, &row.card_number, "card_number")?;
    let cvv = preserve(&request.cvv, &row.cvv, "cvv")?;
    let value = card_value(
        &request.title,
        &request.cardholder_name,
        &pan,
        &request.exp_month,
        &request.exp_year,
        &cvv,
        request.notes.as_deref(),
    )?;
    crate::card_store::write(db, &key, user, &value.0, Some(request.id)).await?;
    let _ = db
        .log_action(user, "UPDATE", "payment_card", Some(request.id))
        .await;
    Ok(true)
}
#[tauri::command]
pub async fn delete_payment_card(
    id: i64,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    delete_payment_card_service(id, state.inner(), context).await
}
pub(crate) async fn delete_payment_card_service(
    id: i64,
    state: &AppState,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    let _life = crate::vault::access(state, &context).await?;
    if get_security_monitor().is_readonly().await {
        return Err("Coffre en lecture seule".into());
    }
    let user = crate::validate_session(state).await?;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    let changed = db
        .delete_payment_card(id, user)
        .await
        .map_err(|_| "Suppression impossible")?;
    let _ = db
        .log_action(user, "DELETE", "payment_card", Some(id))
        .await;
    Ok(changed)
}
