//! Commandes Tauri pour la gestion des profils d’adresses et coordonnées (`autofill_profiles`).
use crate::database::AutofillProfile;
use crate::security_monitor::get_security_monitor;
use crate::AppState;
use serde::{Deserialize, Serialize};
use tauri::State;
use zeroize::Zeroize;

#[derive(Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
pub struct CreateAutofillProfileRequest {
    pub title: String,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub organization: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub street_address: Option<String>,
    pub postal_code: Option<String>,
    pub city: Option<String>,
    pub region: Option<String>,
    pub country: Option<String>,
}

#[derive(Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
pub struct UpdateAutofillProfileRequest {
    pub id: i64,
    pub title: String,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub organization: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub street_address: Option<String>,
    pub postal_code: Option<String>,
    pub city: Option<String>,
    pub region: Option<String>,
    pub country: Option<String>,
}

fn clean_optional(value: Option<&str>, max: usize) -> Result<Option<&str>, String> {
    let Some(trimmed) = value.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if trimmed.len() > max || trimmed.chars().any(|c| c.is_control() && c != '\n') {
        return Err("Champ de profil invalide ou trop volumineux".into());
    }
    Ok(Some(trimmed))
}

fn profile_value(
    title: &str,
    given_name: Option<&str>,
    family_name: Option<&str>,
    organization: Option<&str>,
    email: Option<&str>,
    phone: Option<&str>,
    street_address: Option<&str>,
    postal_code: Option<&str>,
    city: Option<&str>,
    region: Option<&str>,
    country: Option<&str>,
) -> Result<crate::sync_portable::SecretValue, String> {
    let title = title.trim();
    if title.is_empty() || title.len() > 256 || title.chars().any(char::is_control) {
        return Err("Donnez un titre valide au profil (1 à 256 caractères)".into());
    }
    let given_name = clean_optional(given_name, 256)?;
    let family_name = clean_optional(family_name, 256)?;
    let organization = clean_optional(organization, 256)?;
    let email = clean_optional(email, 320)?;
    let phone = clean_optional(phone, 64)?;
    let street_address = clean_optional(street_address, 1024)?;
    let postal_code = clean_optional(postal_code, 32)?;
    let city = clean_optional(city, 256)?;
    let region = clean_optional(region, 256)?;
    let country = clean_optional(country, 128)?;
    if [
        given_name,
        family_name,
        organization,
        email,
        phone,
        street_address,
        postal_code,
        city,
        region,
        country,
    ]
    .iter()
    .all(Option::is_none)
    {
        return Err("Renseignez au moins un champ d’adresse ou de contact".into());
    }
    Ok(crate::sync_portable::SecretValue(serde_json::json!({
        "title": title,
        "given_name": given_name,
        "family_name": family_name,
        "organization": organization,
        "email": email,
        "phone": phone,
        "street_address": street_address,
        "postal_code": postal_code,
        "city": city,
        "region": region,
        "country": country,
    })))
}

#[tauri::command]
pub async fn create_autofill_profile(
    request: CreateAutofillProfileRequest,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<i64, String> {
    let _life = crate::vault::access(&state, &context).await?;
    if get_security_monitor().is_readonly().await {
        return Err("Coffre en lecture seule".into());
    }
    let value = profile_value(
        &request.title,
        request.given_name.as_deref(),
        request.family_name.as_deref(),
        request.organization.as_deref(),
        request.email.as_deref(),
        request.phone.as_deref(),
        request.street_address.as_deref(),
        request.postal_code.as_deref(),
        request.city.as_deref(),
        request.region.as_deref(),
        request.country.as_deref(),
    )?;
    let user = crate::validate_session(&state).await?;
    let key = crate::get_or_fetch_vault_key(&state, user).await?;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    let id = crate::profile_store::write(db, &key, user, &value.0, None).await?;
    let _ = db
        .log_action(user, "CREATE", "autofill_profile", Some(id))
        .await;
    Ok(id)
}

#[tauri::command]
pub async fn get_autofill_profiles(
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<Vec<AutofillProfile>, String> {
    let _life = crate::vault::access(&state, &context).await?;
    let user = crate::validate_session(&state).await?;
    let key = crate::get_or_fetch_vault_key(&state, user).await?;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    let root = crate::profile_store::root(db).await?;
    db.get_autofill_profiles(user)
        .await
        .map_err(|_| crate::profile_store::invalid())?
        .into_iter()
        .map(|row| crate::profile_store::metadata(row, &root, &key))
        .collect()
}

#[tauri::command]
pub async fn update_autofill_profile(
    request: UpdateAutofillProfileRequest,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    let _life = crate::vault::access(&state, &context).await?;
    if get_security_monitor().is_readonly().await {
        return Err("Coffre en lecture seule".into());
    }
    if request.id < 1 {
        return Err("Profil introuvable".into());
    }
    let value = profile_value(
        &request.title,
        request.given_name.as_deref(),
        request.family_name.as_deref(),
        request.organization.as_deref(),
        request.email.as_deref(),
        request.phone.as_deref(),
        request.street_address.as_deref(),
        request.postal_code.as_deref(),
        request.city.as_deref(),
        request.region.as_deref(),
        request.country.as_deref(),
    )?;
    let user = crate::validate_session(&state).await?;
    let key = crate::get_or_fetch_vault_key(&state, user).await?;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    crate::profile_store::write(db, &key, user, &value.0, Some(request.id)).await?;
    let _ = db
        .log_action(user, "UPDATE", "autofill_profile", Some(request.id))
        .await;
    Ok(true)
}

#[tauri::command]
pub async fn delete_autofill_profile(
    id: i64,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    let _life = crate::vault::access(&state, &context).await?;
    if get_security_monitor().is_readonly().await {
        return Err("Coffre en lecture seule".into());
    }
    let user = crate::validate_session(&state).await?;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    let deleted = db
        .delete_autofill_profile(id, user)
        .await
        .map_err(|_| crate::profile_store::invalid())?;
    let _ = db
        .log_action(user, "DELETE", "autofill_profile", Some(id))
        .await;
    Ok(deleted)
}
