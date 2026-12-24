//! Browser clients never receive a general vault session or master key.
pub(crate) mod clipboard;
mod commands;
pub mod host_relay;
mod identity;
mod ipc;
pub mod origin;
mod save;
#[cfg(windows)]
pub(crate) mod windows_pipe;
use crate::{database::Database, secure_key::SecureKey, AppState};
use base64::Engine;
pub use commands::*;
use fluxlock_autofill_protocol::snow;
pub use ipc::boot;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{Duration, Instant},
};
use tauri::{Emitter, Manager};
use tokio::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

pub fn token() -> String {
    let mut b = [0; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}
#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub origin: String,
    pub tab_id: i64,
    pub frame_id: i64,
    pub document_id: String,
    pub nonce: String,
}
impl Target {
    fn validate_shape(&self) -> Result<(), String> {
        if self.tab_id < 0
            || self.frame_id != 0
            || self.document_id.is_empty()
            || self.document_id.len() > 128
            || self.document_id.chars().any(char::is_control)
            || self.nonce.len() != 64
            || !self.nonce.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("Contexte navigateur invalide".into());
        }
        Ok(())
    }
    fn validate(&self) -> Result<(), String> {
        self.validate_shape()?;
        if origin::canonical(&self.origin)? != self.origin {
            return Err("Origine invalide".into());
        }
        Ok(())
    }
    fn validate_passkey(&self) -> Result<(), String> {
        self.validate_shape()?;
        let url = url::Url::parse(&self.origin).map_err(|_| "Origine invalide")?;
        secure_vault_crypto::webauthn::validate_passkey_context(
            url.domain().ok_or("Domaine absent")?,
            &self.origin,
            "AAAAAAAAAAAAAAAAAAAAAA",
        )
        .map_err(|_| "Origine WebAuthn invalide".into())
    }
}

pub struct Candidate {
    handle: String,
    id: i64,
    stamp: String,
    username: String,
    has_totp: bool,
    related_origin: Option<String>,
    updated_at: String,
}
impl Drop for Candidate {
    fn drop(&mut self) {
        self.username.zeroize();
        if let Some(ref mut origin) = self.related_origin {
            origin.zeroize();
        }
        self.updated_at.zeroize();
    }
}
pub struct CardCandidate {
    handle: String,
    id: i64,
    stamp: String,
    label: String,
}
impl Drop for CardCandidate {
    fn drop(&mut self) {
        self.label.zeroize();
    }
}
pub struct ProfileCandidate {
    handle: String,
    id: i64,
    stamp: String,
    label: String,
}
impl Drop for ProfileCandidate {
    fn drop(&mut self) {
        self.label.zeroize();
    }
}
pub struct TotpContinuity {
    peer: String,
    vault_id: String,
    origin: String,
    tab_id: i64,
    document_id: String,
    expires: Instant,
}
pub struct CardCopyLease {
    lease_id: String,
    peer: String,
    vault_id: String,
    origin: String,
    tab_id: i64,
    document_id: String,
    label: Zeroizing<String>,
    cardholder_name: Zeroizing<String>,
    card_number: Zeroizing<String>,
    exp_month: Zeroizing<String>,
    exp_year: Zeroizing<String>,
    cvv: Zeroizing<String>,
    expires: Instant,
}
pub type PasskeyPendingRequest = crate::passkey_service::Ceremony;
pub struct Pending {
    id: String,
    connection: String,
    peer: String,
    vault_id: String,
    window: String,
    browser_name: String,
    auth_error: Option<String>,
    biometric_fallback_error: Option<String>,
    expires: Instant,
    target: Option<Target>,
    fingerprint: String,
    preselected_login: Option<(String, String)>,
    history_mode: bool,
    browser_confirmed: bool,
    native_confirmed: bool,
    accepted: bool,
    verifying: bool,
    authenticated: bool,
    key: Option<SecureKey>,
    user: i64,
    candidates: Vec<Candidate>,
    card_mode: bool,
    card_candidates: Vec<CardCandidate>,
    totp_mode: bool,
    profile_mode: bool,
    profile_candidates: Vec<ProfileCandidate>,
    extension_save_review: bool,
    save_payload: Option<(String, Zeroizing<String>)>,
    save_candidates: Vec<save::SaveCandidate>,
    saved_done: bool,
    passkey_request: Option<PasskeyPendingRequest>,
    passkey_result: Option<serde_json::Value>,
    passkey_registration: Option<crate::passkey_service::PreparedRegistration>,
}
#[derive(Default)]
pub struct Service {
    pub epoch: AtomicU64,
    pub busy: AtomicBool,
    pub listening: AtomicBool,
    pub pending: Mutex<Option<Pending>>,
    pub totp_continuity: Mutex<Option<TotpContinuity>>,
    pub card_lease: Mutex<Option<CardCopyLease>>,
    identity: Mutex<Option<identity::Identity>>,
    pairing: Mutex<Option<(String, Instant)>>,
}
impl Service {
    pub async fn cancel(&self) {
        self.epoch.fetch_add(1, Ordering::SeqCst);
        self.pending.lock().await.take();
        self.totp_continuity.lock().await.take();
        self.card_lease.lock().await.take();
        clipboard::clear_owned();
        self.busy.store(false, Ordering::SeqCst);
        self.pairing.lock().await.take();
    }
    pub async fn expire_leases(&self) {
        let now = Instant::now();
        {
            let mut totp = self.totp_continuity.lock().await;
            if totp.as_ref().is_some_and(|c| now >= c.expires) {
                totp.take();
            }
        }
        {
            let mut card = self.card_lease.lock().await;
            if card.as_ref().is_some_and(|l| now >= l.expires) {
                card.take();
                clipboard::clear_owned();
            }
        }
    }
    pub async fn reset_vault(&self, vault: &str) -> Result<(), String> {
        let mut guard = self.identity.lock().await;
        if let Some(current) = guard.as_ref() {
            let mut next = current.clone();
            next.profiles.retain(|p| p.vault_id != vault);
            identity::save(next.clone()).await?;
            *guard = Some(next);
        }
        drop(guard);
        self.cancel().await;
        Ok(())
    }
    async fn is_paired(&self, peer: &str, vault: &str) -> bool {
        self.identity.lock().await.as_ref().is_some_and(|i| {
            i.profiles
                .iter()
                .any(|p| p.public == peer && p.vault_id == vault)
        })
    }
    async fn finish_pair(&self) -> Result<bool, String> {
        let mut pending = self.pending.lock().await;
        let Some(p) = pending.as_ref() else {
            return Ok(false);
        };
        if p.target.is_some()
            || !p.browser_confirmed
            || !p.native_confirmed
            || Instant::now() >= p.expires
        {
            return Ok(false);
        }
        let mut guard = self.identity.lock().await;
        let mut next = guard.as_ref().ok_or("Passerelle désactivée")?.clone();
        next.profiles.retain(|profile| !(profile.public == p.peer && profile.vault_id == p.vault_id));
        if next.profiles.len() >= 4 {
            return Err("Quatre profils maximum. Révoquez un ancien profil.".into());
        }
        next.profiles.push(identity::Profile {
            public: p.peer.clone(),
            vault_id: p.vault_id.clone(),
            name: p.browser_name.clone(),
        });
        identity::save(next.clone()).await?;
        *guard = Some(next);
        pending.take();
        self.pairing.lock().await.take();
        Ok(true)
    }
}

#[cfg(test)]
pub(crate) async fn supervisor_tick_for_test(state: &AppState) -> (Option<String>, bool) {
    ipc::supervisor_tick(state).await
}
fn selected(state: &AppState) -> impl std::future::Future<Output = Result<String, String>> + '_ {
    async {
        Ok(state
            .selected_vault
            .lock()
            .await
            .as_ref()
            .ok_or("Sélectionnez le coffre dans FluXlock")?
            .descriptor
            .id
            .clone())
    }
}
fn stamp(row: &crate::database::Password) -> String {
    let mut hash = Sha256::new();
    for field in [
        &row.password,
        row.url.as_deref().unwrap_or(""),
        row.username.as_deref().unwrap_or(""),
    ] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
    hex::encode(hash.finalize())
}
fn mapping_reference(vault: &str, peer: &str, id: i64) -> String {
    let mut hash = Sha256::new();
    hash.update(b"fluxlock/form-mapping/v1\0");
    hash.update(vault.as_bytes());
    hash.update(peer.as_bytes());
    hash.update(id.to_be_bytes());
    hex::encode(hash.finalize())
}

fn login_hint(vault: &str, peer: &str, id: i64, stamp: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"fluxlock/login-hint/v1\0");
    hash.update(vault.as_bytes());
    hash.update(peer.as_bytes());
    hash.update(id.to_be_bytes());
    hash.update(stamp.as_bytes());
    hex::encode(hash.finalize())
}

fn mask_login(name: &str) -> String {
    let (local, domain) = name.split_once('@').map_or((name, None), |(local, domain)| (local, Some(domain)));
    let chars: Vec<char> = local.chars().collect();
    let masked = if chars.len() <= 1 { "•••".into() } else if chars.len() <= 4 { format!("{}•••", chars[0]) }
        else { format!("{}{}•••{}{}", chars[0], chars[1], chars[chars.len()-2], chars[chars.len()-1]) };
    if let Some(domain) = domain.filter(|d| d.len() <= 80) { format!("{masked}@{domain}") } else { masked }
}

/// Only masked account labels and opaque, snapshot-bound selectors leave the
/// vault for preselection. The extension encrypts this bounded local cache.
async fn known_login_hints(db: &Database, key: &SecureKey, user: i64, vault: &str, peer: &str) -> Result<Vec<serde_json::Value>, String> {
    let root = crate::password_store::migrate(db, key, user).await?;
    let rows = db.get_passwords(user).await.map_err(|_| "Identifiants indisponibles")?;
    if rows.len() > 10_000 { return Ok(Vec::new()); }
    let mut hints = Vec::new();
    let mut size = 0;
    for row in rows {
        let (Some(url), Some(username)) = (&row.url, &row.username) else { continue; };
        let url = Zeroizing::new(crate::password_store::decrypt(&row, &root, "url", url, key)?);
        let username = Zeroizing::new(crate::password_store::decrypt(&row, &root, "username", username, key)?);
        if username.is_empty() || username.len() > 1024 || username.chars().any(char::is_control) { continue; }
        let handle = login_hint(vault, peer, row.id, &stamp(&row));
        let label = mask_login(&username);
        for origin in origin::all_canonical(&url) {
            if origin.len() > 512 { continue; }
            let item = serde_json::json!({"origin":origin,"handle":handle,"label":label,"has_totp":row.totp_secret.as_deref().is_some_and(|s| !s.is_empty())});
            size += item.to_string().len();
            if size > 28000 || hints.len() >= 512 { return Ok(hints); }
            hints.push(item);
        }
    }
    Ok(hints)
}

async fn candidates(
    db: &Database,
    key: &SecureKey,
    user: i64,
    origin: &str,
) -> Result<Vec<Candidate>, String> {
    let root = crate::password_store::migrate(db, key, user).await?;
    let rows = db.get_passwords(user).await.map_err(|e| e.to_string())?;
    if rows.len() > 10000 {
        return Err("Trop d’identifiants pour le remplissage".into());
    }
    let mut result = Vec::new();
    for row in rows {
        let Some(url) = row.url.as_ref() else {
            continue;
        };
        if url.len() > 16384 {
            continue;
        }
        let Ok(url) = crate::password_store::decrypt(&row, &root, "url", url, key) else {
            continue;
        };
        if !origin::all_canonical(&url).iter().any(|o| o == origin) {
            continue;
        }
        let Some(username) = row.username.as_ref() else {
            continue;
        };
        let username = crate::password_store::decrypt(&row, &root, "username", username, key)
            .map_err(|_| "Identifiant altéré")?;
        if username.is_empty() || username.len() > 1024 || username.chars().any(char::is_control) {
            continue;
        }
        result.push(Candidate {
            handle: token(),
            id: row.id,
            stamp: stamp(&row),
            username,
            has_totp: row.totp_secret.as_deref().is_some_and(|s| !s.trim().is_empty()),
            related_origin: None,
            updated_at: row.updated_at.clone(),
        });
        if result.len() > 128 {
            return Err("Trop de comptes sur ce site".into());
        }
    }
    Ok(result)
}
async fn related_candidates(
    db: &Database,
    key: &SecureKey,
    user: i64,
    origin: &str,
) -> Result<Vec<Candidate>, String> {
    let Some(target_domain) = origin::registrable_domain(origin) else {
        return Ok(Vec::new());
    };
    let root = crate::password_store::migrate(db, key, user).await?;
    let rows = db.get_passwords(user).await.map_err(|e| e.to_string())?;
    if rows.len() > 10000 {
        return Err("Trop d’identifiants pour le remplissage".into());
    }
    let mut result = Vec::new();
    for row in rows {
        let Some(url) = row.url.as_ref() else {
            continue;
        };
        if url.len() > 16384 {
            continue;
        }
        let Ok(url) = crate::password_store::decrypt(&row, &root, "url", url, key) else {
            continue;
        };
        let stored_origins = origin::all_canonical(&url);
        if stored_origins.iter().any(|o| o == origin) {
            continue;
        }
        let Some(matched_origin) = stored_origins
            .into_iter()
            .find(|o| origin::registrable_domain(o).as_deref() == Some(target_domain.as_str()))
        else {
            continue;
        };
        let Some(username) = row.username.as_ref() else {
            continue;
        };
        let username = crate::password_store::decrypt(&row, &root, "username", username, key)
            .map_err(|_| "Identifiant altéré")?;
        if username.is_empty() || username.len() > 1024 || username.chars().any(char::is_control) {
            continue;
        }
        result.push(Candidate {
            handle: token(),
            id: row.id,
            stamp: stamp(&row),
            username,
            has_totp: row.totp_secret.as_deref().is_some_and(|s| !s.trim().is_empty()),
            related_origin: Some(matched_origin),
            updated_at: row.updated_at.clone(),
        });
        if result.len() > 128 {
            return Err("Trop de comptes associés".into());
        }
    }
    Ok(result)
}
async fn totp_candidates(
    db: &Database,
    key: &SecureKey,
    user: i64,
    origin: &str,
) -> Result<Vec<Candidate>, String> {
    Ok(candidates(db, key, user, origin).await?.into_iter().filter(|c| c.has_totp).collect())
}
fn profile_stamp(row: &crate::database::AutofillProfile) -> String {
    let mut hash = Sha256::new();
    hash.update(b"fluxlock/autofill/profile/v1\0");
    hash.update(row.id.to_be_bytes());
    hash.update(row.user_id.to_be_bytes());
    for field in [
        row.crypto_id.as_deref(),
        Some(row.title.as_str()),
        row.given_name.as_deref(),
        row.family_name.as_deref(),
        row.organization.as_deref(),
        row.email.as_deref(),
        row.phone.as_deref(),
        row.street_address.as_deref(),
        row.postal_code.as_deref(),
        row.city.as_deref(),
        row.region.as_deref(),
        row.country.as_deref(),
        Some(row.created_at.as_str()),
        Some(row.updated_at.as_str()),
    ] {
        match field {
            Some(value) => {
                hash.update([1]);
                hash.update((value.len() as u64).to_be_bytes());
                hash.update(value.as_bytes());
            }
            None => hash.update([0]),
        }
    }
    hex::encode(hash.finalize())
}
async fn profile_candidates(
    db: &Database,
    key: &SecureKey,
    user: i64,
) -> Result<Vec<ProfileCandidate>, String> {
    let root = crate::profile_store::root(db).await?;
    let rows = db
        .get_autofill_profiles(user)
        .await
        .map_err(|e| e.to_string())?;
    let mut result = Vec::new();
    for row in rows {
        let decoded = crate::profile_store::metadata(row.clone(), &root, key)?;
        let person = [decoded.given_name.as_deref(), decoded.family_name.as_deref()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
        let location = [decoded.postal_code.as_deref(), decoded.city.as_deref()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
        let details = [person.as_str(), location.as_str()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" · ");
        let label = if details.is_empty() {
            decoded.title
        } else {
            format!("{} ({})", decoded.title, details)
        };
        result.push(ProfileCandidate {
            handle: token(),
            id: row.id,
            stamp: profile_stamp(&row),
            label,
        });
        if result.len() > 64 {
            break;
        }
    }
    Ok(result)
}
fn generate_current_totp(secret_uri: &str) -> Result<(Zeroizing<String>, u64), String> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "Horloge système invalide".to_owned())?
        .as_secs();
    let out = secure_vault_crypto::generate_totp(secret_uri, now_unix)
        .map_err(|_| "Code TOTP indisponible".to_owned())?;
    Ok((Zeroizing::new(out.code), out.remaining_seconds))
}
fn card_stamp(row: &crate::database::PaymentCard) -> String {
    hex::encode(crate::card_store::stamp(row))
}
async fn card_candidates(
    db: &Database,
    key: &SecureKey,
    user: i64,
) -> Result<Vec<CardCandidate>, String> {
    let root = crate::card_store::migrate(db, key, user).await?;
    let rows = db
        .get_payment_cards(user)
        .await
        .map_err(|e| e.to_string())?;
    let mut result = Vec::new();
    for row in rows {
        let title = crate::card_store::decrypt(&row, &root, "title", &row.title, key)?;
        let brand = crate::card_store::decrypt(&row, &root, "brand", &row.brand, key)?;
        let last4 = crate::card_store::decrypt(&row, &root, "last4", &row.last4, key)?;
        let label = format!("{} ({} •••• {})", title, brand, last4);
        result.push(CardCandidate {
            handle: token(),
            id: row.id,
            stamp: card_stamp(&row),
            label,
        });
        if result.len() > 64 {
            break;
        }
    }
    Ok(result)
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    PairConfirm {
        #[serde(default)]
        browser_name: Option<String>,
    },
    BrowserInfo { name: String, #[serde(default)] include_login_hints: bool },
    BeginFill {
        target: Target,
        #[serde(default)]
        biometric: bool,
        #[serde(default)]
        entry_hint: Option<String>,
        #[serde(default)]
        entry_label: Option<String>,
        #[serde(default)]
        history_only: bool,
    },
    ConsumeHistory { request_id: String, target: Target },
    BeginCardFill {
        target: Target,
        #[serde(default)]
        biometric: bool,
    },
    BeginTotpFill {
        target: Target,
        #[serde(default)]
        biometric: bool,
    },
    BeginProfileFill {
        target: Target,
        #[serde(default)]
        biometric: bool,
    },
    ProposeSave {
        target: Target,
        username: String,
        password: String,
        #[serde(default)]
        biometric: bool,
        #[serde(default)]
        in_extension: bool,
    },
    ListSaveCandidates {
        request_id: String,
    },
    CommitSave {
        request_id: String,
        target: Target,
        #[serde(default)]
        username: Option<String>,
        selection: String,
    },
    PasskeyAvailability {
        target: Target,
        mode: String,
        options_json: String,
        #[serde(default)]
        manual: bool,
    },
    BeginPasskey {
        target: Target,
        #[serde(default)]
        page: bool,
        #[serde(default)]
        manual: bool,
        mode: String,
        options_json: String,
        #[serde(default)]
        biometric: bool,
    },
    CommitPasskey {
        request_id: String,
        target: Target,
    },
    SelectPasskey {
        request_id: String,
        target: Target,
        handle: String,
    },
    CompletePasskey {
        request_id: String,
        target: Target,
    },
    Status {
        request_id: Option<String>,
    },
    ListCandidates {
        request_id: String,
        offset: usize,
    },
    ListCardCandidates {
        request_id: String,
        offset: usize,
    },
    ListTotpCandidates {
        request_id: String,
        offset: usize,
    },
    ListProfileCandidates {
        request_id: String,
        offset: usize,
    },
    SelectAndFill {
        request_id: String,
        handle: String,
        target: Target,
        #[serde(default)]
        allow_related: bool,
        #[serde(default)]
        authorize_origin: bool,
    },
    SelectAndFillTotp {
        request_id: String,
        handle: String,
        target: Target,
        #[serde(default)]
        allow_related: bool,
        #[serde(default)]
        copy_only: bool,
    },
    TotpStatus {
        target: Target,
    },
    ConsumeTotpContinuity {
        target: Target,
        #[serde(default)]
        copy_only: bool,
    },
    SelectAndFillCard {
        request_id: String,
        handle: String,
        target: Target,
    },
    StartCardCopySession {
        request_id: String,
        handle: String,
        target: Target,
    },
    CopyCardField {
        lease_id: String,
        target: Target,
        field: String,
    },
    EndCardCopySession {
        #[serde(default)]
        lease_id: Option<String>,
    },
    SelectAndFillProfile {
        request_id: String,
        handle: String,
        target: Target,
    },
    Cancel {
        request_id: String,
    },
}
struct Reply {
    frame: Vec<u8>,
    close: bool,
}
fn seal(
    channel: &mut snow::TransportState,
    value: serde_json::Value,
    close: bool,
) -> Result<Reply, String> {
    let bytes = Zeroizing::new(serde_json::to_vec(&value).map_err(|_| "Réponse invalide")?);
    Ok(Reply {
        frame: fluxlock_autofill_protocol::encrypt(channel, &bytes)?,
        close,
    })
}
/// A paired extension may request only a boolean availability result before consent.
async fn page_passkey_available(state: &AppState, ceremony: &crate::passkey_service::Ceremony) -> Result<bool, String> {
    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base indisponible")?;
    let Some(owner) = db.get_vault_owner().await.map_err(|_| "Coffre indisponible")? else { return Ok(false); };
    let existing = crate::passkey_service::compatible_passkey(db, owner.id, ceremony).await?;
    if ceremony.mode == "get" || existing { return Ok(existing); }
    // Existing password origins are encrypted. When a session is unlocked we verify
    // directly; when locked (the normal state after every one-shot autofill), allow
    // the paired browser to proceed with the explicit consent + fresh auth prompt
    // since the extension already matched its encrypted login_hints cache.
    match crate::get_or_fetch_vault_key(state, owner.id).await {
        Ok(key) => Ok(!candidates(db, &key, owner.id, &ceremony.origin).await?.is_empty()),
        Err(_) => Ok(true),
    }
}

async fn process<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    connection: &str,
    peer: &str,
    channel: &mut snow::TransportState,
    bytes: &[u8],
) -> Result<Reply, String> {
    let request: Request = serde_json::from_slice(bytes).map_err(|_| "Message refusé")?;
    let state = app.state::<AppState>();
    let service = &state.autofill;
    // All state transitions use the same order: lifecycle -> pending -> identity.
    let _lifecycle = state.auth_lifecycle.write().await;
    let vault = selected(&state).await?;
    let paired = service.is_paired(peer, &vault).await;
    if !paired {
        match request {
            Request::PairConfirm { browser_name } => {
                let mut guard = service.pending.lock().await;
                let p = guard.as_mut().ok_or("Appairage absent")?;
                if p.connection != connection
                    || p.peer != peer
                    || p.target.is_some()
                    || Instant::now() >= p.expires
                {
                    return Err("Appairage expiré".into());
                }
                if let Some(name) = browser_name { p.browser_name = browser_name_checked(&name)?.into(); }
                p.browser_confirmed = true;
                drop(guard);
                service.finish_pair().await?;
                return seal(channel, serde_json::json!({"state":"pairing"}), false);
            }
            Request::Status { .. } => {
                service.finish_pair().await?;
                return seal(
                    channel,
                    serde_json::json!({"state":if service.is_paired(peer,&vault).await{"paired"}else{"pairing"}}),
                    false,
                );
            }
            _ => return Err("Profil non appairé".into()),
        }
    }
    match request {
        Request::BrowserInfo { name, include_login_hints } => {
            let name = browser_name_checked(&name)?;
            let mut guard = service.identity.lock().await;
            let mut next = guard.as_ref().ok_or("Passerelle inactive")?.clone();
            let profile = next.profiles.iter_mut().find(|p| p.public == peer && p.vault_id == vault).ok_or("Profil absent")?;
            if profile.name != name {
                profile.name = name.into();
                identity::save(next.clone()).await?;
                *guard = Some(next);
            }
            drop(guard);
            let db_guard = state.db.lock().await;
            let rps: Vec<String> = if let Some(db) = db_guard.as_ref() {
                if let Some(owner) = db.get_vault_owner().await.map_err(|_| "Coffre indisponible")? {
                    sqlx::query_scalar("SELECT DISTINCT rp_id FROM passkeys WHERE user_id=? AND substr(private_key,1,11)='v3:passkey:' AND length(rp_id) BETWEEN 1 AND 253 ORDER BY rp_id LIMIT 129")
                        .bind(owner.id).fetch_all(&db.pool).await.map_err(|_| "Passkeys indisponibles")?
                } else { Vec::new() }
            } else { Vec::new() };
            let rps = if rps.iter().map(|rp| rp.len() + 3).sum::<usize>() > 8000 || rps.len() > 128 { Vec::new() } else { rps };
            let login_hints = if include_login_hints { if let Some(db) = db_guard.as_ref() {
                if let Some(owner) = db.get_vault_owner().await.map_err(|_| "Coffre indisponible")? {
                    if let Ok(key) = crate::get_or_fetch_vault_key(&state, owner.id).await {
                        known_login_hints(db, &key, owner.id, &vault, peer).await.ok()
                    } else { None }
                } else { None }
            } else { None } } else { None };
            seal(channel, serde_json::json!({"state":"connected","passkey_rps":rps,"login_hints":login_hints}), false)
        }
        Request::BeginFill { target, biometric, entry_hint, entry_label, history_only } => {
            target.validate()?;
            let preselected_login = match (entry_hint, entry_label) {
                (None, None) => None,
                (Some(hint), Some(label)) if hint.len() == 64 && hint.bytes().all(|b| b.is_ascii_hexdigit())
                    && label.len() <= 128 && !label.is_empty() && !label.chars().any(char::is_control) => Some((hint, label)),
                _ => return Err("Choix de compte invalide".into()),
            };
            if history_only && preselected_login.is_some() { return Err("Demande d’historique invalide".into()); }
            let mut guard = service.pending.lock().await;
            if guard.is_some() {
                return Err("Une demande est déjà ouverte".into());
            }
            let id = token();
            let window = format!("autofill-auth-{}", &id[..16]);
            *guard = Some(Pending {
                id: id.clone(),
                connection: connection.into(),
                peer: peer.into(),
                vault_id: vault,
                window: window.clone(),
                browser_name: "Navigateur".into(),
                auth_error: None,
                biometric_fallback_error: None,
                expires: Instant::now() + Duration::from_secs(60),
                target: Some(target),
                fingerprint: String::new(),
                preselected_login,
                history_mode: history_only,
                browser_confirmed: false,
                native_confirmed: false,
                accepted: false,
                verifying: false,
                authenticated: false,
                key: None,
                user: 0,
                candidates: Vec::new(),
                card_mode: false,
                card_candidates: Vec::new(),
                totp_mode: false,
                profile_mode: false,
                profile_candidates: Vec::new(),
                extension_save_review: false,
                save_payload: None,
                save_candidates: Vec::new(),
                saved_done: false,
                passkey_request: None,
                passkey_result: None,
                passkey_registration: None,
            });
            drop(guard);
            begin_authentication(app, &window, &id, biometric)?;
            seal(
                channel,
                serde_json::json!({"state":"auth_required","request_id":id}),
                false,
            )
        }
        Request::BeginCardFill { target, biometric } => {
            target.validate()?;
            let mut guard = service.pending.lock().await;
            if guard.is_some() {
                return Err("Une demande est déjà ouverte".into());
            }
            let id = token();
            let window = format!("autofill-auth-{}", &id[..16]);
            *guard = Some(Pending {
                id: id.clone(),
                connection: connection.into(),
                peer: peer.into(),
                vault_id: vault,
                window: window.clone(),
                browser_name: "Navigateur".into(),
                auth_error: None,
                biometric_fallback_error: None,
                expires: Instant::now() + Duration::from_secs(60),
                target: Some(target),
                fingerprint: String::new(),
                preselected_login: None,
                history_mode: false,
                browser_confirmed: false,
                native_confirmed: false,
                accepted: false,
                verifying: false,
                authenticated: false,
                key: None,
                user: 0,
                candidates: Vec::new(),
                card_mode: true,
                card_candidates: Vec::new(),
                totp_mode: false,
                profile_mode: false,
                profile_candidates: Vec::new(),
                extension_save_review: false,
                save_payload: None,
                save_candidates: Vec::new(),
                saved_done: false,
                passkey_request: None,
                passkey_result: None,
                passkey_registration: None,
            });
            drop(guard);
            begin_authentication(app, &window, &id, biometric)?;
            seal(
                channel,
                serde_json::json!({"state":"auth_required","request_id":id}),
                false,
            )
        }
        Request::BeginTotpFill { target, biometric } => {
            target.validate()?;
            let mut guard = service.pending.lock().await;
            if guard.is_some() {
                return Err("Une demande est déjà ouverte".into());
            }
            let id = token();
            let window = format!("autofill-auth-{}", &id[..16]);
            *guard = Some(Pending {
                id: id.clone(),
                connection: connection.into(),
                peer: peer.into(),
                vault_id: vault,
                window: window.clone(),
                browser_name: "Navigateur".into(),
                auth_error: None,
                biometric_fallback_error: None,
                expires: Instant::now() + Duration::from_secs(60),
                target: Some(target),
                fingerprint: String::new(),
                preselected_login: None,
                history_mode: false,
                browser_confirmed: false,
                native_confirmed: false,
                accepted: false,
                verifying: false,
                authenticated: false,
                key: None,
                user: 0,
                candidates: Vec::new(),
                card_mode: false,
                card_candidates: Vec::new(),
                totp_mode: true,
                profile_mode: false,
                profile_candidates: Vec::new(),
                extension_save_review: false,
                save_payload: None,
                save_candidates: Vec::new(),
                saved_done: false,
                passkey_request: None,
                passkey_result: None,
                passkey_registration: None,
            });
            drop(guard);
            begin_authentication(app, &window, &id, biometric)?;
            seal(
                channel,
                serde_json::json!({"state":"auth_required","request_id":id}),
                false,
            )
        }
        Request::BeginProfileFill { target, biometric } => {
            target.validate()?;
            let mut guard = service.pending.lock().await;
            if guard.is_some() {
                return Err("Une demande est déjà ouverte".into());
            }
            let id = token();
            let window = format!("autofill-auth-{}", &id[..16]);
            *guard = Some(Pending {
                id: id.clone(),
                connection: connection.into(),
                peer: peer.into(),
                vault_id: vault,
                window: window.clone(),
                browser_name: "Navigateur".into(),
                auth_error: None,
                biometric_fallback_error: None,
                expires: Instant::now() + Duration::from_secs(60),
                target: Some(target),
                fingerprint: String::new(),
                preselected_login: None,
                history_mode: false,
                browser_confirmed: false,
                native_confirmed: false,
                accepted: false,
                verifying: false,
                authenticated: false,
                key: None,
                user: 0,
                candidates: Vec::new(),
                card_mode: false,
                card_candidates: Vec::new(),
                totp_mode: false,
                profile_mode: true,
                profile_candidates: Vec::new(),
                extension_save_review: false,
                save_payload: None,
                save_candidates: Vec::new(),
                saved_done: false,
                passkey_request: None,
                passkey_result: None,
                passkey_registration: None,
            });
            drop(guard);
            begin_authentication(app, &window, &id, biometric)?;
            seal(
                channel,
                serde_json::json!({"state":"auth_required","request_id":id}),
                false,
            )
        }
        Request::ProposeSave {
            target,
            username,
            password,
            biometric,
            in_extension,
        } => {
            let pw = Zeroizing::new(password);
            target.validate()?;
            if pw.trim().is_empty()
                || pw.len() > 16384
                || username.len() > 1024
                || username.chars().any(char::is_control)
            {
                return Err("Identifiant ou mot de passe invalide pour l'enregistrement".into());
            }
            let mut guard = service.pending.lock().await;
            if guard.is_some() {
                return Err("Une demande est déjà ouverte".into());
            }
            let id = token();
            let window = format!("autofill-auth-{}", &id[..16]);
            *guard = Some(Pending {
                id: id.clone(),
                connection: connection.into(),
                peer: peer.into(),
                vault_id: vault,
                window: window.clone(),
                browser_name: "Navigateur".into(),
                auth_error: None,
                biometric_fallback_error: None,
                expires: Instant::now() + Duration::from_secs(60),
                target: Some(target),
                fingerprint: String::new(),
                preselected_login: None,
                history_mode: false,
                browser_confirmed: false,
                native_confirmed: false,
                accepted: false,
                verifying: false,
                authenticated: false,
                key: None,
                user: 0,
                candidates: Vec::new(),
                card_mode: false,
                card_candidates: Vec::new(),
                totp_mode: false,
                profile_mode: false,
                profile_candidates: Vec::new(),
                extension_save_review: in_extension,
                save_payload: Some((username.trim().to_string(), pw)),
                save_candidates: Vec::new(),
                saved_done: false,
                passkey_request: None,
                passkey_result: None,
                passkey_registration: None,
            });
            drop(guard);
            begin_authentication(app, &window, &id, biometric)?;
            seal(
                channel,
                serde_json::json!({"state":"auth_required","request_id":id}),
                false,
            )
        }
        Request::ListSaveCandidates { request_id } => {
            let guard = service.pending.lock().await;
            let p = owned(&guard, connection, &request_id, &vault)?;
            if !p.authenticated
                || !p.extension_save_review
                || p.key.is_none()
                || p.save_payload.is_none()
                || p.saved_done
            {
                return Err("Authentification native requise".into());
            }
            let username = p.save_payload.as_ref().map(|(u, _)| u.as_str()).unwrap_or("");
            let entries: Vec<_> = p
                .save_candidates
                .iter()
                .take(16)
                .map(|c| serde_json::json!({"handle": c.handle, "title": c.title, "hint": c.hint}))
                .collect();
            seal(
                channel,
                serde_json::json!({"state": "save_review", "username": username, "entries": entries, "total": p.save_candidates.len()}),
                false,
            )
        }
        Request::CommitSave {
            request_id,
            target,
            username,
            selection,
        } => {
            target.validate()?;
            let mut guard = service.pending.lock().await;
            let p = owned(&guard, connection, &request_id, &vault)?;
            if !p.authenticated
                || !p.extension_save_review
                || p.key.is_none()
                || p.save_payload.is_none()
                || p.saved_done
                || p.target.as_ref() != Some(&target)
            {
                return Err("Revue authentifiée requise".into());
            }
            let mut pending = guard.take().ok_or("Demande consommée")?;
            drop(guard);
            let result = async {
                let db_guard = state.db.lock().await;
                let db = db_guard.as_ref().ok_or("Base indisponible")?;
                let key = pending.key.as_ref().ok_or("Clé expirée")?;
                let (mut saved_user, password) =
                    pending.save_payload.take().ok_or("Saisie absente")?;
                if let Some(updated_user) = username {
                    if updated_user.len() > 1024 || updated_user.chars().any(char::is_control) {
                        return Err("Identifiant incompatible".into());
                    }
                    let trimmed = updated_user.trim().to_owned();
                    if trimmed != saved_user {
                        saved_user = trimmed;
                        pending.save_candidates =
                            save::prepare(db, key, pending.user, &target.origin, &saved_user)
                                .await?;
                        if selection != "create" {
                            return Err("L’identifiant a été modifié : créez une nouvelle fiche ou relancez la revue".into());
                        }
                    }
                }
                save::commit(
                    db,
                    key,
                    pending.user,
                    &target.origin,
                    &saved_user,
                    &password,
                    &pending.save_candidates,
                    &selection,
                    pending.expires,
                )
                .await
            }
            .await;
            drop(pending);
            crate::commands::session::lock_vault_data(&state).await;
            service.busy.store(false, Ordering::SeqCst);
            let _ = app.emit("autofill-vault-locked", ());
            result?;
            seal(
                channel,
                serde_json::json!({"state":"saved","request_id":request_id}),
                true,
            )
        }
        Request::PasskeyAvailability { target, mode, options_json, manual } => {
            target.validate_passkey()?;
            let ceremony = crate::passkey_service::Ceremony::parse_page(&mode, &options_json, &target.origin)?;
            let available = (manual && ceremony.mode == "create") || page_passkey_available(&state, &ceremony).await?;
            seal(channel, serde_json::json!({"state":"passkey_availability","available":available}), false)
        }
        Request::BeginPasskey {
            target,
            page,
            manual,
            mode,
            options_json,
            biometric,
        } => {
            target.validate_passkey()?;
            let ceremony = if page {
                let ceremony = crate::passkey_service::Ceremony::parse_page(&mode, &options_json, &target.origin)?;
                if !(manual && ceremony.mode == "create") && !page_passkey_available(&state, &ceremony).await? {
                    return Err("Aucune passkey ou origine de connexion compatible".into());
                }
                ceremony
            } else {
                crate::passkey_service::Ceremony::parse(&mode, &options_json, &target.origin)?
            };
            let mut guard = service.pending.lock().await;
            if guard.is_some() {
                return Err("Une demande est déjà ouverte".into());
            }
            let id = token();
            let window = format!("autofill-auth-{}", &id[..16]);
            *guard = Some(Pending {
                id: id.clone(),
                connection: connection.into(),
                peer: peer.into(),
                vault_id: vault,
                window: window.clone(),
                browser_name: "Navigateur".into(),
                auth_error: None,
                biometric_fallback_error: None,
                expires: Instant::now() + Duration::from_secs(60),
                target: Some(target),
                fingerprint: String::new(),
                preselected_login: None,
                history_mode: false,
                browser_confirmed: false,
                native_confirmed: false,
                accepted: false,
                verifying: false,
                authenticated: false,
                key: None,
                user: 0,
                candidates: Vec::new(),
                card_mode: false,
                card_candidates: Vec::new(),
                totp_mode: false,
                profile_mode: false,
                profile_candidates: Vec::new(),
                extension_save_review: false,
                save_payload: None,
                save_candidates: Vec::new(),
                saved_done: false,
                passkey_request: Some(ceremony),
                passkey_result: None,
                passkey_registration: None,
            });
            drop(guard);
            begin_authentication(app, &window, &id, biometric)?;
            seal(
                channel,
                serde_json::json!({"state":"auth_required","request_id":id}),
                false,
            )
        }
        Request::CompletePasskey { request_id, target } => {
            target.validate_passkey()?;
            let mut guard = service.pending.lock().await;
            let p = owned(&guard, connection, &request_id, &vault)?;
            if !p.authenticated
                || p.target.as_ref() != Some(&target)
                || p.passkey_registration.is_none()
                || p.passkey_result.is_none()
            {
                return Err("Création Passkey non autorisée".into());
            }
            let p = guard.as_mut().ok_or("Demande absente")?;
            let credential = p.passkey_result.take().ok_or("Réponse déjà consommée")?;
            seal(
                channel,
                serde_json::json!({"state":"passkey_once","request_id":request_id,"mode":"create","credential":credential}),
                false,
            )
        }
        Request::CommitPasskey { request_id, target } => {
            target.validate_passkey()?;
            let mut guard = service.pending.lock().await;
            let p = owned(&guard, connection, &request_id, &vault)?;
            if !p.authenticated
                || p.target.as_ref() != Some(&target)
                || p.passkey_registration.is_none()
                || p.passkey_result.is_some()
            {
                return Err("Validation Passkey non autorisée".into());
            }
            let mut p = guard.take().ok_or("Demande absente")?;
            drop(guard);
            let rp_id = p.passkey_request.as_ref().ok_or("Demande absente")?.rp_id.clone();
            let prepared = p.passkey_registration.take().ok_or("Création absente")?;
            let result = async {
                let db_guard = state.db.lock().await;
                let db = db_guard.as_ref().ok_or("Base indisponible")?;
                crate::passkey_service::commit_registration(db, p.user, prepared).await
            }
            .await;
            drop(p);
            service.busy.store(false, Ordering::SeqCst);
            result?;
            seal(
                channel,
                serde_json::json!({"state":"passkey_committed","request_id":request_id,"rp_id":rp_id}),
                true,
            )
        }
        Request::SelectPasskey {
            request_id,
            target,
            handle,
        } => {
            target.validate_passkey()?;
            let mut guard = service.pending.lock().await;
            let p = owned(&guard, connection, &request_id, &vault)?;
            if !p.authenticated
                || p.key.is_none()
                || p.target.as_ref() != Some(&target)
                || !p.passkey_request.as_ref().is_some_and(|r| r.mode == "get")
                || !p.candidates.iter().any(|c| c.handle == handle)
            {
                return Err("Choix Passkey refusé".into());
            }
            let p = guard.take().ok_or("Demande consommée")?;
            drop(guard);
            let result = async {
                let candidate = p
                    .candidates
                    .iter()
                    .find(|c| c.handle == handle)
                    .ok_or("Choix absent")?;
                let db_guard = state.db.lock().await;
                let db = db_guard.as_ref().ok_or("Base indisponible")?;
                if db
                    .check_account_locked(p.user)
                    .await
                    .map_err(|_| "Compte indisponible")?
                {
                    return Err("Compte verrouillé".into());
                }
                crate::passkey_service::authenticate(
                    db,
                    p.key.as_ref().ok_or("Clé absente")?,
                    p.user,
                    p.passkey_request.as_ref().ok_or("Demande absente")?,
                    candidate.id,
                    Some(&candidate.stamp),
                )
                .await
            }
            .await;
            drop(p);
            service.busy.store(false, Ordering::SeqCst);
            let credential = result?;
            seal(
                channel,
                serde_json::json!({"state":"passkey_once","request_id":request_id,"mode":"get","credential":credential}),
                true,
            )
        }
        Request::Cancel { request_id } => {
            let mut guard = service.pending.lock().await;
            if guard
                .as_ref()
                .is_some_and(|p| p.connection == connection && p.id == request_id)
            {
                guard.take();
                service.busy.store(false, Ordering::SeqCst);
            }
            seal(channel, serde_json::json!({"state":"cancelled"}), true)
        }
        Request::Status { request_id } => {
            if request_id.is_none() {
                return seal(channel, serde_json::json!({"state":"paired"}), false);
            }
            let mut guard = service.pending.lock().await;
            let p = owned(
                &guard,
                connection,
                request_id.as_deref().unwrap_or(""),
                &vault,
            )?;
            if let Some(error) = p.auth_error.as_ref() {
                return seal(channel, serde_json::json!({"state":"auth_failed","error":error}), false);
            }
            if p.saved_done {
                let done_id = p.id.clone();
                guard.take();
                service.busy.store(false, Ordering::SeqCst);
                return seal(
                    channel,
                    serde_json::json!({"state":"saved","request_id":done_id}),
                    true,
                );
            }
            if p.passkey_result.is_some() {
                return seal(
                    channel,
                    serde_json::json!({"state":"passkey_ready","request_id":p.id}),
                    false,
                );
            }
            seal(
                channel,
                serde_json::json!({
                    "state": if p.authenticated && p.save_payload.is_some() { "save_review" } else if p.authenticated { "ready" } else { "auth_required" },
                    "request_id": p.id,
                    "biometric_fallback_error": if !p.authenticated { p.biometric_fallback_error.as_deref() } else { None }
                }),
                false,
            )
        }
        Request::ConsumeHistory { request_id, target } => {
            target.validate()?;
            let mut guard = service.pending.lock().await;
            let p = owned(&guard, connection, &request_id, &vault)?;
            if !p.authenticated || !p.history_mode || p.target.as_ref() != Some(&target) {
                return Err("Historique non autorisé".into());
            }
            guard.take();
            service.busy.store(false, Ordering::SeqCst);
            seal(channel, serde_json::json!({"state":"history_authorized","request_id":request_id}), true)
        }
        Request::ListCandidates { request_id, offset } => {
            let guard = service.pending.lock().await;
            let p = owned(&guard, connection, &request_id, &vault)?;
            if !p.authenticated
                || p.key.is_none()
                || p.history_mode
                || p.card_mode
                || p.totp_mode
                || p.profile_mode
                || p.save_payload.is_some()
            {
                return Err("Authentification native requise".into());
            }
            if offset > 128 {
                return Err("Pagination invalide".into());
            }
            let entries: Vec<_> = p
                .candidates
                .iter()
                .skip(offset)
                .take(10)
                .map(|c| {
                    let mut obj = serde_json::json!({"handle":c.handle,"username":c.username});
                    if p.passkey_request.is_none() && c.related_origin.is_none() {
                        obj["entry_ref"] = serde_json::json!(mapping_reference(&vault, peer, c.id));
                    }
                    if c.has_totp {
                        obj["has_totp"] = serde_json::json!(true);
                    }
                    if let Some(ref rel) = c.related_origin {
                        obj["related_origin"] = serde_json::json!(rel);
                    }
                    obj
                })
                .collect();
            let login_hints = if offset == 0 && p.passkey_request.is_none() {
                let db_guard = state.db.lock().await;
                if let (Some(db), Some(key)) = (db_guard.as_ref(), p.key.as_ref()) {
                    known_login_hints(db, key, p.user, &vault, peer).await.ok()
                } else { None }
            } else { None };
            seal(
                channel,
                serde_json::json!({"state":"ready","entries":entries,"total":p.candidates.len(),"login_hints":login_hints}),
                false,
            )
        }
        Request::ListTotpCandidates { request_id, offset } => {
            let guard = service.pending.lock().await;
            let p = owned(&guard, connection, &request_id, &vault)?;
            if !p.authenticated || p.key.is_none() || !p.totp_mode {
                return Err("Authentification native requise".into());
            }
            if offset > 128 {
                return Err("Pagination invalide".into());
            }
            let entries: Vec<_> = p
                .candidates
                .iter()
                .skip(offset)
                .take(10)
                .map(|c| {
                    let mut obj = serde_json::json!({"handle":c.handle,"username":c.username,"has_totp":true});
                    if let Some(ref rel) = c.related_origin {
                        obj["related_origin"] = serde_json::json!(rel);
                    }
                    obj
                })
                .collect();
            seal(
                channel,
                serde_json::json!({"state":"ready","entries":entries,"total":p.candidates.len()}),
                false,
            )
        }
        Request::ListProfileCandidates { request_id, offset } => {
            let guard = service.pending.lock().await;
            let p = owned(&guard, connection, &request_id, &vault)?;
            if !p.authenticated || p.key.is_none() || !p.profile_mode {
                return Err("Authentification native requise".into());
            }
            if offset > 64 {
                return Err("Pagination invalide".into());
            }
            let entries: Vec<_> = p
                .profile_candidates
                .iter()
                .skip(offset)
                .take(10)
                .map(|c| serde_json::json!({"handle":c.handle,"username":c.label}))
                .collect();
            seal(
                channel,
                serde_json::json!({"state":"ready","entries":entries,"total":p.profile_candidates.len()}),
                false,
            )
        }
        Request::ListCardCandidates { request_id, offset } => {
            let guard = service.pending.lock().await;
            let p = owned(&guard, connection, &request_id, &vault)?;
            if !p.authenticated || p.key.is_none() || !p.card_mode {
                return Err("Authentification native requise".into());
            }
            if offset > 64 {
                return Err("Pagination invalide".into());
            }
            let entries: Vec<_> = p
                .card_candidates
                .iter()
                .skip(offset)
                .take(10)
                .map(|c| serde_json::json!({"handle":c.handle,"username":c.label}))
                .collect();
            seal(
                channel,
                serde_json::json!({"state":"ready","entries":entries,"total":p.card_candidates.len()}),
                false,
            )
        }
        Request::SelectAndFillCard {
            request_id,
            handle,
            target,
        } => {
            target.validate()?;
            let mut guard = service.pending.lock().await;
            let p = owned(&guard, connection, &request_id, &vault)?;
            if !p.authenticated || !p.card_mode || p.target.as_ref() != Some(&target) {
                return Err("Contexte de remplissage carte refusé".into());
            }
            if !p.card_candidates.iter().any(|c| c.handle == handle) {
                return Err("Carte refusée".into());
            }
            let p = guard.take().ok_or("Demande consommée")?;
            drop(guard);
            let result = async {
                let candidate = p
                    .card_candidates
                    .iter()
                    .find(|c| c.handle == handle)
                    .ok_or("Carte absente")?;
                let key = p.key.as_ref().ok_or("Authentification absente")?;
                let db_guard = state.db.lock().await;
                let db = db_guard.as_ref().ok_or("Base indisponible")?;
                if db
                    .check_account_locked(p.user)
                    .await
                    .map_err(|e| e.to_string())?
                {
                    return Err("Compte verrouillé".into());
                }
                let root = crate::card_store::migrate(db, key, p.user).await?;
                let row = db
                    .get_payment_card(candidate.id, p.user)
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or("Carte supprimée")?;
                if card_stamp(&row) != candidate.stamp {
                    return Err("La carte a changé. Recommencez.".into());
                }
                let cardholder_name = Zeroizing::new(
                    crate::card_store::decrypt(
                        &row,
                        &root,
                        "cardholder_name",
                        &row.cardholder_name,
                        key,
                    )
                    .map_err(|_| "Titulaire altéré")?,
                );
                let card_number = Zeroizing::new(
                    crate::card_store::decrypt(&row, &root, "card_number", &row.card_number, key)
                        .map_err(|_| "Numéro de carte altéré")?,
                );
                let exp_month = Zeroizing::new(
                    crate::card_store::decrypt(&row, &root, "exp_month", &row.exp_month, key)
                        .map_err(|_| "Mois d'expiration altéré")?,
                );
                let exp_year = Zeroizing::new(
                    crate::card_store::decrypt(&row, &root, "exp_year", &row.exp_year, key)
                        .map_err(|_| "Année d'expiration altérée")?,
                );
                let cvv = Zeroizing::new(
                    crate::card_store::decrypt(&row, &root, "cvv", &row.cvv, key)
                        .map_err(|_| "CVV altéré")?,
                );
                let brand = Zeroizing::new(
                    crate::card_store::decrypt(&row, &root, "brand", &row.brand, key)
                        .map_err(|_| "Réseau de carte altéré")?,
                );

                #[derive(Serialize)]
                struct CardSecretReply<'a> {
                    state: &'a str,
                    request_id: &'a str,
                    cardholder_name: &'a str,
                    card_number: &'a str,
                    exp_month: &'a str,
                    exp_year: &'a str,
                    cvv: &'a str,
                    brand: &'a str,
                }
                let bytes = Zeroizing::new(
                    serde_json::to_vec(&CardSecretReply {
                        state: "fill_card_once",
                        request_id: &p.id,
                        cardholder_name: &cardholder_name,
                        card_number: &card_number,
                        exp_month: &exp_month,
                        exp_year: &exp_year,
                        cvv: &cvv,
                        brand: &brand,
                    })
                    .map_err(|_| "Réponse carte invalide")?,
                );
                Ok(Reply {
                    frame: fluxlock_autofill_protocol::encrypt(channel, &bytes)?,
                    close: true,
                })
            }
            .await;
            drop(p);
            crate::commands::session::lock_vault_data(&state).await;
            service.busy.store(false, Ordering::SeqCst);
            let _ = app.emit("autofill-vault-locked", ());
            result
        }
        Request::StartCardCopySession {
            request_id,
            handle,
            target,
        } => {
            target.validate()?;
            let mut guard = service.pending.lock().await;
            let p = owned(&guard, connection, &request_id, &vault)?;
            if !p.authenticated || !p.card_mode || p.target.as_ref() != Some(&target) {
                return Err("Contexte de copie carte refusé".into());
            }
            if !p.card_candidates.iter().any(|c| c.handle == handle) {
                return Err("Carte refusée".into());
            }
            let p = guard.take().ok_or("Demande consommée")?;
            drop(guard);
            let lease_result = async {
                let candidate = p
                    .card_candidates
                    .iter()
                    .find(|c| c.handle == handle)
                    .ok_or("Carte absente")?;
                let key = p.key.as_ref().ok_or("Authentification absente")?;
                let db_guard = state.db.lock().await;
                let db = db_guard.as_ref().ok_or("Base indisponible")?;
                if db
                    .check_account_locked(p.user)
                    .await
                    .map_err(|e| e.to_string())?
                {
                    return Err("Compte verrouillé".into());
                }
                let root = crate::card_store::migrate(db, key, p.user).await?;
                let row = db
                    .get_payment_card(candidate.id, p.user)
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or("Carte supprimée")?;
                if card_stamp(&row) != candidate.stamp {
                    return Err("La carte a changé. Recommencez.".into());
                }
                let cardholder_name = Zeroizing::new(
                    crate::card_store::decrypt(
                        &row,
                        &root,
                        "cardholder_name",
                        &row.cardholder_name,
                        key,
                    )
                    .map_err(|_| "Titulaire altéré")?,
                );
                let card_number = Zeroizing::new(
                    crate::card_store::decrypt(&row, &root, "card_number", &row.card_number, key)
                        .map_err(|_| "Numéro de carte altéré")?,
                );
                let exp_month = Zeroizing::new(
                    crate::card_store::decrypt(&row, &root, "exp_month", &row.exp_month, key)
                        .map_err(|_| "Mois d'expiration altéré")?,
                );
                let exp_year = Zeroizing::new(
                    crate::card_store::decrypt(&row, &root, "exp_year", &row.exp_year, key)
                        .map_err(|_| "Année d'expiration altérée")?,
                );
                let cvv = Zeroizing::new(
                    crate::card_store::decrypt(&row, &root, "cvv", &row.cvv, key)
                        .map_err(|_| "CVV altéré")?,
                );
                let lease_id = token();
                let has_cvv = !cvv.trim().is_empty();
                let label = candidate.label.clone();
                *service.card_lease.lock().await = Some(CardCopyLease {
                    lease_id: lease_id.clone(),
                    peer: peer.into(),
                    vault_id: vault.clone(),
                    origin: target.origin.clone(),
                    tab_id: target.tab_id,
                    document_id: target.document_id.clone(),
                    label: Zeroizing::new(label.clone()),
                    cardholder_name,
                    card_number,
                    exp_month,
                    exp_year,
                    cvv,
                    expires: Instant::now() + Duration::from_secs(45),
                });
                Ok::<_, String>((lease_id, label, has_cvv))
            }
            .await;
            drop(p);
            crate::commands::session::lock_vault_data(&state).await;
            service.busy.store(false, Ordering::SeqCst);
            let _ = app.emit("autofill-vault-locked", ());
            let (lease_id, label, has_cvv) = lease_result?;
            seal(
                channel,
                serde_json::json!({
                    "state": "card_copy_ready",
                    "lease_id": lease_id,
                    "label": label,
                    "has_cvv": has_cvv,
                    "ttl_seconds": 45,
                    "expires_in": 45
                }),
                true,
            )
        }
        Request::CopyCardField {
            lease_id,
            target,
            field,
        } => {
            target.validate()?;
            service.expire_leases().await;
            let guard = service.card_lease.lock().await;
            let lease = guard
                .as_ref()
                .filter(|l| {
                    l.lease_id == lease_id
                        && l.peer == peer
                        && l.vault_id == vault
                        && l.origin == target.origin
                        && l.tab_id == target.tab_id
                        && l.document_id == target.document_id
                        && Instant::now() < l.expires
                })
                .ok_or("Session de copie carte expirée ou invalide")?;
            let formatted_exp = Zeroizing::new(format!(
                "{}/{}",
                lease.exp_month.as_str(),
                lease
                    .exp_year
                    .get(lease.exp_year.len().saturating_sub(2)..)
                    .unwrap_or(lease.exp_year.as_str())
            ));
            let secret: &str = match field.as_str() {
                "number" => lease.card_number.as_str(),
                "expiry" => formatted_exp.as_str(),
                "month" | "exp_month" => lease.exp_month.as_str(),
                "year" | "exp_year" => lease.exp_year.as_str(),
                "cvv" => lease.cvv.as_str(),
                "holder" | "cardholder" => lease.cardholder_name.as_str(),
                _ => return Err("Champ de carte inconnu".into()),
            };
            if secret.trim().is_empty() {
                return Err("Ce champ est vide sur la carte sélectionnée".into());
            }
            clipboard::copy_concealed(app, secret, 15)?;
            let remaining = lease.expires.saturating_duration_since(Instant::now()).as_secs();
            seal(
                channel,
                serde_json::json!({
                    "state": "card_field_copied",
                    "field": field,
                    "ttl_seconds": 15,
                    "wipe_in": 15,
                    "expires_in": remaining
                }),
                true,
            )
        }
        Request::EndCardCopySession { lease_id } => {
            let mut guard = service.card_lease.lock().await;
            if guard.as_ref().is_some_and(|l| {
                l.peer == peer
                    && l.vault_id == vault
                    && lease_id.as_deref().is_none_or(|id| id == l.lease_id)
            }) {
                guard.take();
                clipboard::clear_owned();
            }
            seal(channel, serde_json::json!({"state": "card_copy_ended"}), true)
        }
        Request::SelectAndFillProfile {
            request_id,
            handle,
            target,
        } => {
            target.validate()?;
            let mut guard = service.pending.lock().await;
            let p = owned(&guard, connection, &request_id, &vault)?;
            if !p.authenticated || !p.profile_mode || p.target.as_ref() != Some(&target) {
                return Err("Contexte de profil refusé".into());
            }
            if !p.profile_candidates.iter().any(|c| c.handle == handle) {
                return Err("Profil refusé".into());
            }
            let p = guard.take().ok_or("Demande consommée")?;
            drop(guard);
            let result = async {
                let candidate = p
                    .profile_candidates
                    .iter()
                    .find(|c| c.handle == handle)
                    .ok_or("Profil absent")?;
                let key = p.key.as_ref().ok_or("Authentification absente")?;
                let db_guard = state.db.lock().await;
                let db = db_guard.as_ref().ok_or("Base indisponible")?;
                if db
                    .check_account_locked(p.user)
                    .await
                    .map_err(|e| e.to_string())?
                {
                    return Err("Compte verrouillé".into());
                }
                let root = crate::profile_store::root(db).await?;
                let row = db
                    .get_autofill_profile(candidate.id, p.user)
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or("Profil supprimé")?;
                if profile_stamp(&row) != candidate.stamp {
                    return Err("Le profil a changé. Recommencez.".into());
                }
                let decoded = crate::profile_store::metadata(row, &root, key)?;
                let given_name = Zeroizing::new(decoded.given_name.unwrap_or_default());
                let family_name = Zeroizing::new(decoded.family_name.unwrap_or_default());
                let full_name = Zeroizing::new(
                    [given_name.as_str(), family_name.as_str()]
                        .into_iter()
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                        .join(" "),
                );
                let organization = Zeroizing::new(decoded.organization.unwrap_or_default());
                let email = Zeroizing::new(decoded.email.unwrap_or_default());
                let phone = Zeroizing::new(decoded.phone.unwrap_or_default());
                let street_address = Zeroizing::new(decoded.street_address.unwrap_or_default());
                let postal_code = Zeroizing::new(decoded.postal_code.unwrap_or_default());
                let city = Zeroizing::new(decoded.city.unwrap_or_default());
                let region = Zeroizing::new(decoded.region.unwrap_or_default());
                let country = Zeroizing::new(decoded.country.unwrap_or_default());

                #[derive(Serialize)]
                struct ProfileSecretReply<'a> {
                    state: &'a str,
                    request_id: &'a str,
                    full_name: &'a str,
                    given_name: &'a str,
                    family_name: &'a str,
                    organization: &'a str,
                    email: &'a str,
                    phone: &'a str,
                    street_address: &'a str,
                    postal_code: &'a str,
                    city: &'a str,
                    region: &'a str,
                    country: &'a str,
                }
                let payload = Zeroizing::new(
                    serde_json::to_vec(&ProfileSecretReply {
                        state: "fill_profile_once",
                        request_id: &p.id,
                        full_name: &full_name,
                        given_name: &given_name,
                        family_name: &family_name,
                        organization: &organization,
                        email: &email,
                        phone: &phone,
                        street_address: &street_address,
                        postal_code: &postal_code,
                        city: &city,
                        region: &region,
                        country: &country,
                    })
                    .map_err(|_| "Réponse profil invalide")?,
                );
                Ok(Reply {
                    frame: fluxlock_autofill_protocol::encrypt(channel, &payload)?,
                    close: true,
                })
            }
            .await;
            drop(p);
            crate::commands::session::lock_vault_data(&state).await;
            service.busy.store(false, Ordering::SeqCst);
            let _ = app.emit("autofill-vault-locked", ());
            result
        }
        Request::TotpStatus { target } => {
            target.validate()?;
            service.expire_leases().await;
            let guard = service.totp_continuity.lock().await;
            let available = guard.as_ref().filter(|c| {
                c.peer == peer
                    && c.vault_id == vault
                    && c.origin == target.origin
                    && c.tab_id == target.tab_id
                    && c.document_id == target.document_id
                    && Instant::now() < c.expires
            });
            let expires_in = available
                .map(|c| c.expires.saturating_duration_since(Instant::now()).as_secs())
                .unwrap_or(0);
            seal(
                channel,
                serde_json::json!({
                    "state": "totp_continuity",
                    "available": available.is_some(),
                    "expires_in": expires_in
                }),
                true,
            )
        }
        Request::ConsumeTotpContinuity { target, copy_only: _ } => {
            target.validate()?;
            // A login authorization only establishes a possible association.
            // OTP generation/copy requires the separate authenticated request.
            Err("Authentifiez-vous pour autoriser cette opération 2FA".into())
        }
        Request::SelectAndFillTotp {
            request_id,
            handle,
            target,
            allow_related,
            copy_only,
        } => {
            target.validate()?;
            let mut guard = service.pending.lock().await;
            let p = owned(&guard, connection, &request_id, &vault)?;
            if !p.authenticated || !p.totp_mode || p.target.as_ref() != Some(&target) {
                return Err("Contexte 2FA refusé".into());
            }
            if !p.candidates.iter().any(|c| c.handle == handle) {
                return Err("Compte 2FA refusé".into());
            }
            let p = guard.take().ok_or("Demande consommée")?;
            drop(guard);
            let result = async {
                let candidate = p
                    .candidates
                    .iter()
                    .find(|c| c.handle == handle)
                    .ok_or("Choix absent")?;
                if candidate.related_origin.is_some() && !allow_related {
                    return Err("Confirmation d’origine associée requise".into());
                }
                let key = p.key.as_ref().ok_or("Authentification absente")?;
                let db_guard = state.db.lock().await;
                let db = db_guard.as_ref().ok_or("Base indisponible")?;
                if db
                    .check_account_locked(p.user)
                    .await
                    .map_err(|e| e.to_string())?
                {
                    return Err("Compte verrouillé".into());
                }
                let root = crate::password_store::migrate(db, key, p.user).await?;
                let row = db
                    .get_password(candidate.id, p.user)
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or("Compte supprimé")?;
                if stamp(&row) != candidate.stamp {
                    return Err("Le compte a changé. Recommencez.".into());
                }
                let url = Zeroizing::new(
                    crate::password_store::decrypt(
                        &row,
                        &root,
                        "url",
                        row.url.as_deref().ok_or("URL absente")?,
                        key,
                    )
                    .map_err(|_| "URL altérée")?,
                );
                let origins = origin::all_canonical(&url);
                if candidate.related_origin.is_some() {
                    let target_dom = origin::registrable_domain(&target.origin)
                        .ok_or("Domaine cible invalide")?;
                    if !origins
                        .iter()
                        .any(|o| origin::registrable_domain(o).as_deref() == Some(target_dom.as_str()))
                    {
                        return Err("Domaine associé invalide".into());
                    }
                } else if !origins.iter().any(|o| o == &target.origin) {
                    return Err("Origine différente".into());
                }
                let encrypted_totp = row
                    .totp_secret
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or("Aucun code 2FA configuré sur cette fiche")?;
                let secret_uri = Zeroizing::new(
                    crate::password_store::decrypt(&row, &root, "totp_secret", encrypted_totp, key)
                        .map_err(|_| "Secret 2FA altéré")?,
                );
                let (code, remaining_seconds) = generate_current_totp(&secret_uri)?;
                if copy_only {
                    clipboard::copy_concealed(app, &code, 20)?;
                    return seal(
                        channel,
                        serde_json::json!({
                            "state": "totp_copied",
                            "request_id": p.id,
                            "wipe_in": 20,
                            "remaining_seconds": remaining_seconds
                        }),
                        true,
                    );
                }
                #[derive(Serialize)]
                struct TotpSecretReply<'a> {
                    state: &'a str,
                    request_id: &'a str,
                    code: &'a str,
                    remaining_seconds: u64,
                }
                let bytes = Zeroizing::new(
                    serde_json::to_vec(&TotpSecretReply {
                        state: "fill_totp_once",
                        request_id: &p.id,
                        code: code.as_str(),
                        remaining_seconds,
                    })
                    .map_err(|_| "Réponse 2FA invalide")?,
                );
                Ok(Reply {
                    frame: fluxlock_autofill_protocol::encrypt(channel, &bytes)?,
                    close: true,
                })
            }
            .await;
            drop(p);
            crate::commands::session::lock_vault_data(&state).await;
            service.busy.store(false, Ordering::SeqCst);
            let _ = app.emit("autofill-vault-locked", ());
            result
        }
        Request::SelectAndFill {
            request_id,
            handle,
            target,
            allow_related,
            authorize_origin,
        } => {
            target.validate()?;
            let mut guard = service.pending.lock().await;
            let p = owned(&guard, connection, &request_id, &vault)?;
            if !p.authenticated
                || p.passkey_request.is_some()
                || p.totp_mode
                || p.profile_mode
                || p.card_mode
                || p.target.as_ref() != Some(&target)
            {
                return Err("Contexte de remplissage refusé".into());
            }
            if !p.candidates.iter().any(|c| c.handle == handle) {
                return Err("Choix refusé".into());
            }
            // Taking the entire transaction atomically consumes every candidate.
            let p = guard.take().ok_or("Demande consommée")?;
            drop(guard);
            let result = async {
                let candidate = p
                    .candidates
                    .iter()
                    .find(|c| c.handle == handle)
                    .ok_or("Choix absent")?;
                if candidate.related_origin.is_some() && !allow_related {
                    return Err("Confirmation explicite de l’origine associée requise".into());
                }
                let key = p.key.as_ref().ok_or("Authentification absente")?;
                let db_guard = state.db.lock().await;
                let db = db_guard.as_ref().ok_or("Base indisponible")?;
                if db
                    .check_account_locked(p.user)
                    .await
                    .map_err(|e| e.to_string())?
                {
                    return Err("Compte verrouillé".into());
                }
                let root = crate::password_store::migrate(db, key, p.user).await?;
                let row = db
                    .get_password(candidate.id, p.user)
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or("Compte supprimé")?;
                if stamp(&row) != candidate.stamp {
                    return Err("Le compte a changé. Recommencez.".into());
                }
                let url = Zeroizing::new(
                    crate::password_store::decrypt(
                        &row,
                        &root,
                        "url",
                        row.url.as_deref().ok_or("URL absente")?,
                        key,
                    )
                    .map_err(|_| "URL altérée")?,
                );
                let origins = origin::all_canonical(&url);
                if candidate.related_origin.is_some() {
                    let target_dom = origin::registrable_domain(&target.origin)
                        .ok_or("Domaine cible invalide")?;
                    if !origins
                        .iter()
                        .any(|o| origin::registrable_domain(o).as_deref() == Some(target_dom.as_str()))
                    {
                        return Err("Domaine associé invalide".into());
                    }
                    if authorize_origin {
                        crate::password_store::append_authorized_origin(
                            db,
                            key,
                            p.user,
                            row.id,
                            &candidate.updated_at,
                            &target.origin,
                        )
                        .await?;
                    }
                } else if !origins.iter().any(|o| o == &target.origin) {
                    return Err("Origine différente".into());
                }
                let password = Zeroizing::new(
                    crate::password_store::decrypt(&row, &root, "password", &row.password, key)
                        .map_err(|_| "Mot de passe altéré")?,
                );
                if password.len() > 16384 {
                    return Err("Mot de passe trop volumineux pour le remplissage".into());
                }
                let mut totp_ready = false;
                if let Some(enc_totp) = row.totp_secret.as_deref().filter(|s| !s.trim().is_empty()) {
                    if let Ok(secret_uri) =
                        crate::password_store::decrypt(&row, &root, "totp_secret", enc_totp, key)
                    {
                        let secret_uri = Zeroizing::new(secret_uri);
                        if secure_vault_crypto::TotpConfig::parse(&secret_uri).is_ok() {
                            *service.totp_continuity.lock().await = Some(TotpContinuity {
                                peer: peer.into(),
                                vault_id: vault.clone(),
                                origin: target.origin.clone(),
                                tab_id: target.tab_id,
                                document_id: target.document_id.clone(),
                                expires: Instant::now() + Duration::from_secs(45),
                            });
                            totp_ready = true;
                        }
                    }
                }
                // Serialize without putting the password into an unprotected Value.
                #[derive(Serialize)]
                struct SecretReply<'a> {
                    state: &'a str,
                    username: &'a str,
                    password: &'a str,
                    request_id: &'a str,
                    #[serde(skip_serializing_if = "std::ops::Not::not")]
                    totp_available: bool,
                }
                let bytes = Zeroizing::new(
                    serde_json::to_vec(&SecretReply {
                        state: "fill_once",
                        username: &candidate.username,
                        password: &password,
                        request_id: &p.id,
                        totp_available: totp_ready,
                    })
                    .map_err(|_| "Réponse invalide")?,
                );
                Ok(Reply {
                    frame: fluxlock_autofill_protocol::encrypt(channel, &bytes)?,
                    close: true,
                })
            }
            .await;
            drop(p); // Zeroizes the only transaction vault key before any return.
            crate::commands::session::lock_vault_data(&state).await;
            service.busy.store(false, Ordering::SeqCst);
            let _ = app.emit("autofill-vault-locked", ());
            result
        }
        _ => Err("Opération refusée".into()),
    }
}
fn owned<'a>(
    guard: &'a Option<Pending>,
    connection: &str,
    id: &str,
    vault: &str,
) -> Result<&'a Pending, String> {
    let p = guard.as_ref().ok_or("Demande absente")?;
    if p.connection != connection
        || p.id != id
        || p.vault_id != vault
        || Instant::now() >= p.expires
    {
        return Err("Demande expirée ou différente".into());
    }
    Ok(p)
}
// Browser names are presentation metadata, never an authentication claim.
fn browser_name_checked(name: &str) -> Result<&str, String> {
    match name {
        "Google Chrome" | "Microsoft Edge" | "Brave" | "Opera" | "Vivaldi" | "Arc" | "Chromium"
        | "Firefox" => Ok(name),
        _ => Err("Nom de navigateur invalide".into()),
    }
}
fn begin_authentication<R: tauri::Runtime>(app: &tauri::AppHandle<R>, label: &str, id: &str, biometric: bool) -> Result<(), String> {
    if !biometric { return show_prompt(app, label, id); }
    let app = app.clone();
    let label = label.to_owned();
    let id = id.to_owned();
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        let result = commands::authenticate_inner(id.clone(), None, None, label.clone(), app.clone(), &state).await;
        if let Err(error) = result {
            let _life = state.auth_lifecycle.write().await;
            let mut pending = state.autofill.pending.lock().await;
            let fallback = if let Some(p) = pending.as_mut().filter(|p| p.id == id && p.window == label && !p.authenticated && Instant::now() < p.expires) {
                p.key.take();
                p.verifying = false;
                p.auth_error = None;
                state.autofill.busy.store(false, Ordering::SeqCst);
                true
            } else { false };
            drop(pending);
            drop(_life);
            if fallback {
                let opened = show_prompt(&app, &label, &id).is_ok();
                let mut pending = state.autofill.pending.lock().await;
                if let Some(p) = pending.as_mut().filter(|p| p.id == id && p.window == label) {
                    if opened {
                        p.biometric_fallback_error = Some(error);
                    } else {
                        p.auth_error = Some(error);
                    }
                }
            }
        }
    });
    Ok(())
}
fn show_prompt<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    label: &str,
    id: &str,
) -> Result<(), String> {
    let app2 = app.clone();
    let request_id = id.to_owned();
    let window_label = label.to_owned();
    tauri::WebviewWindowBuilder::new(
        app,
        label,
        tauri::WebviewUrl::App(format!("autofill-auth?request={id}").into()),
    )
    .use_https_scheme(true)
    .title("FluXlock — Autoriser le navigateur")
    .inner_size(450., 520.)
    .resizable(false)
    .on_navigation(|url| trusted_navigation(url, cfg!(debug_assertions) && tauri::is_dev()))
    .build()
    .map_err(|_| "Ouverture de la fenêtre FluXlock impossible")?
    .on_window_event(move |event| {
        if matches!(event, tauri::WindowEvent::Destroyed) {
            let app = app2.clone();
            let id = request_id.clone();
            let label = window_label.clone();
            tauri::async_runtime::spawn(async move {
                let state = app.state::<AppState>();
                // Discarding this window's capability does not change the
                // ordinary vault session. Serialize against auth writers.
                let _life = state.auth_lifecycle.read().await;
                let mut guard = state.autofill.pending.lock().await;
                if guard.as_ref().is_some_and(|p| {
                    p.id == id
                        && p.window == label
                        && ((!p.authenticated && !p.native_confirmed)
                            || (p.save_payload.is_some()
                                && !p.saved_done
                                && !p.extension_save_review))
                }) {
                    guard.take();
                    state.autofill.busy.store(false, Ordering::SeqCst);
                }
            });
        }
    });
    Ok(())
}
fn trusted_navigation(url: &url::Url, development: bool) -> bool {
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return false;
    }
    let embedded = url.port().is_none()
        && ((url.scheme() == "tauri" && url.host_str() == Some("localhost"))
            || (url.scheme() == "https" && url.host_str() == Some("tauri.localhost")));
    let dev_server = development
        && url.scheme() == "http"
        && matches!(url.host_str(), Some("localhost") | Some("127.0.0.1"))
        && url.port() == Some(5173);
    (embedded || dev_server) && matches!(url.path(), "/autofill-auth" | "/index.html")
}
pub fn command_allowed(label: &str, command: &str) -> bool {
    if label == "main" {
        return !matches!(
            command,
            "autofill_prompt"
                | "autofill_authenticate"
                | "autofill_confirm_pair"
                | "autofill_cancel_native"
                | "autofill_commit_save"
        );
    }
    label.starts_with("autofill-auth-")
        && matches!(
            command,
            "autofill_prompt"
                | "autofill_authenticate"
                | "autofill_confirm_pair"
                | "autofill_cancel_native"
                | "autofill_commit_save"
        )
}

#[cfg(test)]
mod tests;

// Exercise the mobile rejection/lifecycle contract on desktop CI as well.
#[cfg(test)]
#[path = "mobile.rs"]
mod mobile_contract;
