//! One-shot Android password and TOTP access. No ordinary session or JavaScript IPC.
use crate::{
    database::Password, password_store, record_crypto::Binding, secure_key::SecureKey, AppState,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

// Exactly the desktop policy, including IDNA and rejection of ambiguous URLs.
#[path = "../autofill/origin.rs"]
mod origin;

#[cfg(target_os = "android")]
pub(crate) mod jni;
#[cfg(test)]
mod tests;

const AUTH_TTL: Duration = Duration::from_secs(60);
const CHOICE_TTL: Duration = Duration::from_secs(30);
const MAX_ROWS: usize = 10_000;
const MAX_CHOICES: usize = 256;
fn invalid() -> String {
    "Demande de remplissage expirée, modifiée ou non autorisée".into()
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", deny_unknown_fields)]
pub(crate) enum Target {
    #[serde(rename = "app")]
    App {
        package: String,
        certificates: Vec<String>,
    },
    #[serde(rename = "web")]
    Web { origin: String },
}
impl Target {
    fn validate(&self) -> Result<(), String> {
        match self {
            Self::App {
                package,
                certificates,
            } => {
                if package.is_empty()
                    || package.len() > 255
                    || !package.contains('.')
                    || !package
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_'))
                    || certificates.is_empty()
                    || certificates.len() > 16
                    || certificates.iter().any(|c| {
                        c.len() != 64
                            || !c
                                .bytes()
                                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    })
                    || certificates.windows(2).any(|w| w[0] >= w[1])
                {
                    return Err(invalid());
                }
            }
            Self::Web { origin } => {
                if origin.len() > 2048 || origin_of(origin).as_deref() != Some(origin.as_str()) {
                    return Err(invalid());
                }
            }
        }
        Ok(())
    }
    fn encoded(&self) -> Result<String, String> {
        serde_json::to_string(self).map_err(|_| invalid())
    }
    fn hash(&self) -> Result<String, String> {
        Ok(hex::encode(Sha256::digest(self.encoded()?.as_bytes())))
    }
}
fn origin_of(value: &str) -> Option<String> {
    origin::canonical(value).ok()
}

#[derive(Default)]
pub(crate) struct Coordinator {
    pending: Mutex<Option<Pending>>,
}
struct Pending {
    id: String,
    vault: String,
    target: Target,
    totp: bool,
    save: bool,
    passkey: Option<crate::passkey_service::Ceremony>,
    card_fields: Vec<String>,
    deadline: Instant,
    authenticated: Option<Authenticated>,
}
struct Authenticated {
    key: SecureKey,
    user: i64,
    root: String,
    handles: BTreeMap<String, Choice>,
}
struct Choice {
    row: i64,
    stamp: [u8; 32],
    enroll: bool,
}
#[derive(Serialize)]
pub(crate) struct Account {
    pub handle: String,
    pub title: String,
    pub username: String,
    pub association_required: bool,
}
#[derive(Serialize)]
pub(crate) struct Prompt {
    pub request: String,
    pub vault: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    biometric_account: Option<String>,
}
#[derive(Serialize, zeroize::Zeroize)]
#[zeroize(drop)]
pub(crate) struct Credential {
    pub username: String,
    pub password: String,
    #[serde(skip_serializing)]
    pub code: Option<String>,
}
#[derive(Default,Serialize,zeroize::Zeroize)]
#[zeroize(drop)]
pub(crate) struct CardDelivery {
    number: String,
    #[serde(skip_serializing_if="Option::is_none")] month: Option<String>,
    #[serde(skip_serializing_if="Option::is_none")] year: Option<String>,
    #[serde(skip_serializing_if="Option::is_none")] expiry: Option<String>,
    #[serde(skip_serializing_if="Option::is_none")] cvc: Option<String>,
    #[serde(skip_serializing_if="Option::is_none")] holder: Option<String>,
}
fn stamp(row: &Password) -> [u8; 32] {
    let mut h = Sha256::new();
    for value in [
        &row.title,
        row.username.as_deref().unwrap_or(""),
        &row.password,
        row.url.as_deref().unwrap_or(""),
        row.crypto_id.as_deref().unwrap_or(""),
        row.totp_secret.as_deref().unwrap_or(""),
    ] {
        h.update((value.len() as u64).to_le_bytes());
        h.update(value.as_bytes());
    }
    h.finalize().into()
}

async fn schema(db: &crate::database::Database) -> Result<(), String> {
    sqlx::query("CREATE TABLE IF NOT EXISTS android_autofill_bindings (user_id INTEGER NOT NULL, password_crypto_id TEXT NOT NULL, target_hash TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(user_id,password_crypto_id,target_hash))")
        .execute(&db.pool).await.map_err(|_| invalid())?;
    Ok(())
}
fn association_binding<'a>(row: &'a Password, root: &'a str) -> Result<Binding<'a>, String> {
    Ok(Binding {
        vault: root,
        object: row.crypto_id.as_deref().ok_or_else(invalid)?,
        user: row.user_id,
        table: "android_autofill",
    })
}
async fn matches(
    db: &crate::database::Database,
    row: &Password,
    a: &Authenticated,
    target: &Target,
) -> Result<bool, String> {
    match target {
        Target::Web { origin } => {
            let Some(cipher) = row.url.as_deref() else {
                return Ok(false);
            };
            let url = Zeroizing::new(password_store::decrypt(
                row, &a.root, "url", cipher, &a.key,
            )?);
            Ok(crate::android_autofill::origin::all_canonical(&url).iter().any(|candidate| candidate == origin))
        }
        Target::App { .. } => {
            let cipher: Option<String> = sqlx::query_scalar("SELECT payload FROM android_autofill_bindings WHERE user_id=? AND password_crypto_id=? AND target_hash=? AND length(payload)<90000")
                .bind(a.user).bind(&row.crypto_id).bind(target.hash()?).fetch_optional(&db.pool).await.map_err(|_| invalid())?;
            let Some(cipher) = cipher else {
                return Ok(false);
            };
            let clear = association_binding(row, &a.root)?.decrypt(&cipher, "target", &a.key)?;
            Ok(clear.as_str() == target.encoded()?)
        }
    }
}

impl Coordinator {
    pub(crate) async fn cancel(&self) {
        self.pending.lock().await.take();
    }
    fn check<'a>(
        pending: &'a mut Option<Pending>,
        id: &str,
        state: &AppState,
    ) -> Result<&'a mut Pending, String> {
        if !pending
            .as_ref()
            .is_some_and(|p| p.id == id && Instant::now() < p.deadline)
        {
            // A forged/stale id must not cancel a different live request.
            if pending
                .as_ref()
                .is_some_and(|p| Instant::now() >= p.deadline)
            {
                pending.take();
                state.autofill.busy.store(false, Ordering::SeqCst);
            }
            return Err(invalid());
        }
        pending.as_mut().ok_or_else(invalid)
    }
    pub(crate) async fn begin(&self, state: &AppState, target: Target) -> Result<Prompt, String> {
        self.begin_action(state, target, false, false).await
    }

    /// Locked-vault query uses only existing app association hashes and a
    /// nonempty encrypted TOTP column. It grants no access to the code.
    pub(crate) async fn totp_available(&self, state: &AppState, target: &Target) -> Result<bool, String> {
        target.validate()?;
        if !matches!(target, Target::App { .. }) { return Ok(false); }
        let _life = state.auth_lifecycle.read().await;
        let guard = state.db.lock().await;
        let Some(db) = guard.as_ref() else { return Ok(false); };
        let Some(owner) = db.get_vault_owner().await.map_err(|_| invalid())? else { return Ok(false); };
        let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='android_autofill_bindings')")
            .fetch_one(&db.pool).await.map_err(|_| invalid())?;
        if !exists { return Ok(false); }
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM android_autofill_bindings b JOIN passwords p ON p.user_id=b.user_id AND p.crypto_id=b.password_crypto_id WHERE b.user_id=? AND b.target_hash=? AND p.totp_secret IS NOT NULL AND length(p.totp_secret)>0)")
            .bind(owner.id).bind(target.hash()?).fetch_one(&db.pool).await.map_err(|_| invalid())
    }

    pub(crate) async fn begin_action(&self, state: &AppState, target: Target, totp: bool, save: bool) -> Result<Prompt, String> {
        self.begin_operation(state, target, totp, save, None, Vec::new()).await
    }

    pub(crate) async fn passkey_available(&self, state: &AppState, target: &Target, mode: &str, options: &str) -> Result<bool, String> {
        target.validate()?;
        let Target::Web { origin } = target else { return Ok(false); };
        let ceremony = crate::passkey_service::Ceremony::parse_page(mode, options, origin)?;
        let _life = state.auth_lifecycle.read().await;
        let guard = state.db.lock().await;
        let Some(db) = guard.as_ref() else { return Ok(false); };
        let Some(owner) = db.get_vault_owner().await.map_err(|_| invalid())? else { return Ok(false); };
        if mode == "create" { return Ok(true); }
        crate::passkey_service::compatible_passkey(db, owner.id, &ceremony).await
    }

    pub(crate) async fn begin_passkey(&self, state: &AppState, target: Target, mode: &str, options: &str) -> Result<Prompt, String> {
        let Target::Web { origin } = &target else { return Err(invalid()); };
        let ceremony = crate::passkey_service::Ceremony::parse_page(mode, options, origin)?;
        if !self.passkey_available(state, &target, mode, options).await? { return Err(invalid()); }
        self.begin_operation(state, target, false, false, Some(ceremony), Vec::new()).await
    }

    pub(crate) async fn begin_card(&self, state: &AppState, target: Target, card_fields: Vec<String>) -> Result<Prompt, String> {
        if !matches!(target, Target::App { .. }) || !card_fields.iter().any(|field| field == "number")
            || card_fields.len() > 6 || card_fields.iter().any(|field| !matches!(field.as_str(),"number"|"month"|"year"|"expiry"|"cvc"|"holder")) {
            return Err(invalid());
        }
        self.begin_operation(state, target, false, false, None, card_fields).await
    }

    async fn begin_operation(&self, state: &AppState, target: Target, totp: bool, save: bool, passkey: Option<crate::passkey_service::Ceremony>, card_fields: Vec<String>) -> Result<Prompt, String> {
        target.validate()?;
        if save && (totp || passkey.is_some()) { return Err(invalid()); }
        if totp && !self.totp_available(state, &target).await? { return Err("Aucun code TOTP associé à cette application".into()); }
        let _life = state.auth_lifecycle.write().await;
        let mut pending = self.pending.lock().await;
        pending.take();
        state.autofill.busy.store(false, Ordering::SeqCst);
        crate::commands::session::lock_vault_data(state).await;
        let selected = state.selected_vault.lock().await;
        let v = selected
            .as_ref()
            .ok_or("Ouvrez FluXlock et choisissez un coffre d'abord")?;
        let id = crate::generate_session_token();
        *pending = Some(Pending {
            id: id.clone(),
            vault: v.descriptor.id.clone(),
            target,
            totp,
            save,
            passkey,
            card_fields,
            deadline: Instant::now() + AUTH_TTL,
            authenticated: None,
        });
        state.autofill.busy.store(true, Ordering::SeqCst);
        let vault = v.descriptor.name.clone();
        #[cfg(target_os = "android")]
        let biometric_account = {
            let status = crate::biometric::check_biometric_status(&v.directory);
            if status.enrolled && !status.requires_password {
                status.enrolled_username.map(|name| if v.descriptor.id == crate::vault::LEGACY_VAULT_ID {
                    format!("user_bio_{}", name.to_lowercase())
                } else { format!("vault_bio_{}", v.descriptor.id) })
            } else { None }
        };
        #[cfg(not(target_os = "android"))]
        let biometric_account = None;
        Ok(Prompt { request: id, vault, biometric_account })
    }
    pub(crate) async fn authenticate(
        &self,
        state: &AppState,
        id: &str,
        password: Zeroizing<String>,
    ) -> Result<(), String> {
        let _life = state.auth_lifecycle.write().await;
        let mut pending = self.pending.lock().await;
        let p = Self::check(&mut pending, id, state)?;
        if p.authenticated.is_some() {
            return Err(invalid());
        }
        Self::selected(state, p).await?;
        let guard = state.db.lock().await;
        let db = guard.as_ref().ok_or_else(invalid)?;
        let owner = db
            .get_vault_owner()
            .await
            .map_err(|_| invalid())?
            .ok_or_else(invalid)?;
        let key = crate::commands::auth::verify_vault_password(db, &owner, &password).await?;
        drop(password);
        Self::authorize(p, db, owner.id, key).await
    }

    /// A fresh Android CryptoObject decrypts the existing enrolled envelope in
    /// the native Activity. The engine then checks the enrolled owner and key;
    /// no ordinary unlock token, key or WebView is involved.
    #[cfg(target_os = "android")]
    pub(crate) async fn authenticate_biometric(&self, state: &AppState, id: &str, key_b64: Zeroizing<String>) -> Result<(), String> {
        if key_b64.len() != 44 { return Err(invalid()); }
        let _life = state.auth_lifecycle.write().await;
        let mut pending = self.pending.lock().await;
        let p = Self::check(&mut pending, id, state)?;
        if p.authenticated.is_some() { return Err(invalid()); }
        Self::selected(state, p).await?;
        let dir = state.data_dir.lock().await.clone().ok_or_else(invalid)?;
        let guard = state.db.lock().await;
        let db = guard.as_ref().ok_or_else(invalid)?;
        let owner = db.get_vault_owner().await.map_err(|_| invalid())?.ok_or_else(invalid)?;
        if db.check_account_locked(owner.id).await.map_err(|_| invalid())?
            || crate::commands::auth::login_delay(db, &owner).await? > 0 { return Err(invalid()); }
        let (enrolled, _, key) = crate::biometric::biometric_login_with_key(&dir, &owner.username, &key_b64)?;
        let key = SecureKey::new(key);
        let _email = Zeroizing::new(crate::commands::biometric_cmds::validate_enrolled_key(&owner, enrolled, &key)?);
        Self::authorize(p, db, owner.id, key).await
    }

    async fn authorize(p: &mut Pending, db: &crate::database::Database, user: i64, key: SecureKey) -> Result<(), String> {
        let root = password_store::migrate(db, &key, user).await?;
        schema(db).await?;
        if Instant::now() >= p.deadline {
            return Err(invalid());
        }
        p.authenticated = Some(Authenticated { key, user, root, handles: BTreeMap::new() });
        p.deadline = Instant::now() + CHOICE_TTL;
        Ok(())
    }
    async fn selected(state: &AppState, p: &Pending) -> Result<(), String> {
        if state
            .selected_vault
            .lock()
            .await
            .as_ref()
            .map(|v| &v.descriptor.id)
            != Some(&p.vault)
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub(crate) async fn accounts(
        &self,
        state: &AppState,
        id: &str,
        enroll: bool,
    ) -> Result<Vec<Account>, String> {
        let _life = state.auth_lifecycle.read().await;
        let mut pending = self.pending.lock().await;
        let p = Self::check(&mut pending, id, state)?;
        Self::selected(state, p).await?;
        if enroll && (p.totp || p.save || p.passkey.is_some() || !p.card_fields.is_empty() || !matches!(p.target, Target::App { .. })) {
            return Err(invalid());
        }
        let a = p.authenticated.as_mut().ok_or_else(invalid)?;
        a.handles.clear();
        let guard = state.db.lock().await;
        let db = guard.as_ref().ok_or_else(invalid)?;
        if !p.card_fields.is_empty() {
            let root = crate::card_store::migrate(db, &a.key, a.user).await?;
            let rows = db.get_payment_cards(a.user).await.map_err(|_| invalid())?;
            if rows.len() > 64 { return Err(invalid()); }
            let mut result = Vec::new();
            for row in rows {
                crate::database::card_bounds(&row).map_err(|_| invalid())?;
                let handle = crate::generate_session_token();
                let title=crate::card_store::decrypt(&row,&root,"title",&row.title,&a.key)?;
                let last=crate::card_store::decrypt(&row,&root,"last4",&row.last4,&a.key)?;
                a.handles.insert(handle.clone(),Choice {row:row.id,stamp:crate::card_store::stamp(&row),enroll:false});
                result.push(Account{handle,title,username:format!("•••• {last}"),association_required:false});
            }
            return Ok(result);
        }
        if let Some(ceremony) = p.passkey.as_ref() {
            if ceremony.mode == "create" { return Ok(Vec::new()); }
            let mut result = Vec::new();
            for row in crate::passkey_service::candidates(db, &a.key, a.user, ceremony).await? {
                let handle = crate::generate_session_token();
                let stamp = hex::decode(&row.stamp).map_err(|_| invalid())?.try_into().map_err(|_| invalid())?;
                a.handles.insert(handle.clone(), Choice { row: row.id, stamp, enroll: false });
                result.push(Account { handle, title: ceremony.rp_id.clone(), username: row.username, association_required: false });
            }
            return Ok(result);
        }
        let mut after = 0;
        let mut count = 0;
        let mut result = Vec::new();
        loop {
            let rows: Vec<Password> = sqlx::query_as(&format!(
                "SELECT {} FROM passwords WHERE user_id=? AND id>? ORDER BY id LIMIT 32",
                crate::database::password_projection()
            ))
            .bind(a.user)
            .bind(after)
            .fetch_all(&db.pool)
            .await
            .map_err(|_| invalid())?;
            if rows.is_empty() {
                break;
            }
            for row in rows {
                count += 1;
                if count > MAX_ROWS {
                    return Err("Plus de 10 000 identifiants : affinez le coffre".into());
                }
                crate::database::password_bounds(&row).map_err(|_| invalid())?;
                after = row.id;
                let associated = matches(db, &row, a, &p.target).await?;
                if !enroll && !associated {
                    continue;
                }
                if p.totp {
                    let Some(cipher) = row.totp_secret.as_deref() else { continue; };
                    let secret = Zeroizing::new(password_store::decrypt(&row, &a.root, "totp_secret", cipher, &a.key)?);
                    if secure_vault_crypto::TotpConfig::parse(&secret).is_err() { continue; }
                }
                if result.len() >= MAX_CHOICES {
                    return Err("Trop d'identifiants pour ce choix".into());
                }
                let handle = crate::generate_session_token();
                let title = password_store::decrypt(&row, &a.root, "title", &row.title, &a.key)?;
                let username = row
                    .username
                    .as_deref()
                    .map(|s| password_store::decrypt(&row, &a.root, "username", s, &a.key))
                    .transpose()?
                    .unwrap_or_default();
                a.handles.insert(
                    handle.clone(),
                    Choice {
                        row: row.id,
                        stamp: stamp(&row),
                        enroll: !associated,
                    },
                );
                result.push(Account {
                    handle,
                    title,
                    username,
                    association_required: !associated,
                });
            }
        }
        if Instant::now() >= p.deadline {
            a.handles.clear();
            return Err(invalid());
        }
        Ok(result)
    }
    pub(crate) async fn consume(
        &self,
        state: &AppState,
        id: &str,
        handle: &str,
        consent: bool,
    ) -> Result<Credential, String> {
        let _life = state.auth_lifecycle.write().await;
        let mut pending = self.pending.lock().await;
        Self::check(&mut pending, id, state)?;
        if pending.as_ref().is_some_and(|p| p.save || p.passkey.is_some() || !p.card_fields.is_empty()) { return Err(invalid()); }
        let p = pending.take().ok_or_else(invalid)?;
        state.autofill.busy.store(false, Ordering::SeqCst);
        Self::selected(state, &p).await?;
        let a = p.authenticated.as_ref().ok_or_else(invalid)?;
        let choice = a.handles.get(handle).ok_or_else(invalid)?;
        let guard = state.db.lock().await;
        let db = guard.as_ref().ok_or_else(invalid)?;
        if db
            .check_account_locked(a.user)
            .await
            .map_err(|_| invalid())?
        {
            return Err("Compte verrouillé".into());
        }
        let row = db
            .get_password(choice.row, a.user)
            .await
            .map_err(|_| invalid())?
            .ok_or_else(invalid)?;
        if stamp(&row) != choice.stamp {
            return Err(invalid());
        }
        let associated = matches(db, &row, a, &p.target).await?;
        if !associated {
            if p.totp { return Err(invalid()); }
            if !choice.enroll || !consent || !matches!(p.target, Target::App { .. }) {
                return Err(invalid());
            }
            if crate::security_monitor::get_security_monitor()
                .is_readonly()
                .await
            {
                return Err("Coffre en lecture seule".into());
            }
            let payload = association_binding(&row, &a.root)?.encrypt(
                &p.target.encoded()?,
                "target",
                &a.key,
            )?;
            sqlx::query("INSERT OR REPLACE INTO android_autofill_bindings(user_id,password_crypto_id,target_hash,payload) VALUES(?,?,?,?)")
                .bind(a.user).bind(&row.crypto_id).bind(p.target.hash()?).bind(payload).execute(&db.pool).await.map_err(|_| invalid())?;
        }
        if Instant::now() >= p.deadline {
            return Err(invalid());
        }
        let result = if p.totp {
            let cipher = row.totp_secret.as_deref().ok_or_else(invalid)?;
            let secret = Zeroizing::new(password_store::decrypt(&row, &a.root, "totp_secret", cipher, &a.key)?);
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_| invalid())?.as_secs();
            let code = secure_vault_crypto::generate_totp(&secret, now).map_err(|_| invalid())?;
            if code.remaining_seconds < 3 { return Err("Code en fin de validité. Réessayez.".into()); }
            Credential { username: String::new(), password: String::new(), code: Some(code.code) }
        } else { Credential {
            username: row
                .username
                .as_deref()
                .map(|s| password_store::decrypt(&row, &a.root, "username", s, &a.key))
                .transpose()?
                .unwrap_or_default(),
            password: password_store::decrypt(&row, &a.root, "password", &row.password, &a.key)?,
            code: None,
        }};
        // p owns the only temporary key. Its drop precedes the JNI result.
        drop(guard);
        drop(p);
        Ok(result)
    }
    pub(crate) async fn consume_card(&self, state: &AppState, id: &str, handle: &str) -> Result<CardDelivery, String> {
        let _life=state.auth_lifecycle.write().await;
        let mut pending=self.pending.lock().await;
        if Self::check(&mut pending,id,state)?.card_fields.is_empty() { return Err(invalid()); }
        let p=pending.take().ok_or_else(invalid)?;
        state.autofill.busy.store(false,Ordering::SeqCst);
        Self::selected(state,&p).await?;
        let a=p.authenticated.as_ref().ok_or_else(invalid)?;
        let choice=a.handles.get(handle).ok_or_else(invalid)?;
        let guard=state.db.lock().await;
        let db=guard.as_ref().ok_or_else(invalid)?;
        if db.check_account_locked(a.user).await.map_err(|_|invalid())? { return Err(invalid()); }
        let root=crate::card_store::migrate(db,&a.key,a.user).await?;
        let row=db.get_payment_card(choice.row,a.user).await.map_err(|_|invalid())?.ok_or_else(invalid)?;
        if crate::card_store::stamp(&row)!=choice.stamp || Instant::now()>=p.deadline { return Err(invalid()); }
        let wants=|field:&str|p.card_fields.iter().any(|name|name==field);
        let read=|field:&str,cipher:&str|crate::card_store::decrypt(&row,&root,field,cipher,&a.key);
        let number=Zeroizing::new(read("card_number",&row.card_number)?);
        if !(12..=19).contains(&number.len()) || !number.bytes().all(|b|b.is_ascii_digit()) { return Err(invalid()); }
        let mut delivery=CardDelivery::default();
        delivery.number=number.to_string();
        if wants("month") || wants("year") || wants("expiry") {
            let month=read("exp_month",&row.exp_month)?;
            let year=read("exp_year",&row.exp_year)?;
            let m=month.parse::<u8>().map_err(|_|invalid())?;
            let y=year.parse::<u16>().map_err(|_|invalid())?;
            if !(1..=12).contains(&m) || !((0..=99).contains(&y)||(2000..=2199).contains(&y)) { return Err(invalid()); }
            let full=if y<100{2000+y}else{y};
            if wants("month"){ delivery.month=Some(format!("{m:02}")); }
            if wants("year"){ delivery.year=Some(full.to_string()); }
            if wants("expiry"){ delivery.expiry=Some(format!("{m:02}/{:02}",full%100)); }
        }
        if wants("holder"){delivery.holder=Some(read("cardholder_name",&row.cardholder_name)?);}
        if wants("cvc"){
            let cvc=read("cvv",&row.cvv)?;
            if !cvc.is_empty() && (!(3..=4).contains(&cvc.len()) || !cvc.bytes().all(|b|b.is_ascii_digit())) {return Err(invalid());}
            if !cvc.is_empty(){delivery.cvc=Some(cvc);}
        }
        Ok(delivery)
    }

    pub(crate) async fn complete_passkey(&self, state: &AppState, id: &str, mode: &str, handle: Option<&str>, options: &str, hash: [u8; 32]) -> Result<serde_json::Value, String> {
        let _life = state.auth_lifecycle.write().await;
        let mut pending = self.pending.lock().await;
        let current = Self::check(&mut pending, id, state)?;
        let ceremony = current.passkey.as_ref().ok_or_else(invalid)?;
        let Target::Web { origin } = &current.target else { return Err(invalid()); };
        let final_request = crate::passkey_service::Ceremony::parse_page(mode, options, origin)?;
        if *ceremony != final_request { return Err(invalid()); }
        let p = pending.take().ok_or_else(invalid)?;
        state.autofill.busy.store(false, Ordering::SeqCst);
        Self::selected(state, &p).await?;
        let a = p.authenticated.as_ref().ok_or_else(invalid)?;
        let guard = state.db.lock().await;
        let db = guard.as_ref().ok_or_else(invalid)?;
        if db.check_account_locked(a.user).await.map_err(|_| invalid())? || Instant::now() >= p.deadline { return Err(invalid()); }
        if mode == "get" {
            let choice = a.handles.get(handle.ok_or_else(invalid)?).ok_or_else(invalid)?;
            crate::passkey_service::authenticate_for_client(db, &a.key, a.user, &final_request, choice.row, Some(&hex::encode(choice.stamp)), Some(&hash)).await
        } else if mode == "create" && handle.is_none() {
            let prepared = crate::passkey_service::prepare_registration(db, &a.key, a.user, &final_request).await?;
            if Instant::now() >= p.deadline { return Err(invalid()); }
            let mut response = crate::passkey_service::commit_registration(db, a.user, prepared).await?;
            // The verified browser supplies its own clientDataJSON via the
            // framework; none-attestation has no client-data signature.
            response["response"]["clientDataJSON"] = serde_json::json!("e30");
            Ok(response)
        } else { Err(invalid()) }
    }

    /// Android's SaveCallback has already obtained a system save proposal.
    /// Commit only a freshly authenticated choice, together with its encrypted
    /// app association (new entries) or encrypted previous password (updates).
    pub(crate) async fn commit_save(&self, state: &AppState, id: &str, selection: &str, username: &str, password: Zeroizing<String>) -> Result<(), String> {
        if username.is_empty() || username.len() > 1024 || username.chars().any(char::is_control)
            || password.is_empty() || password.len() > 4096 { return Err(invalid()); }
        let _life = state.auth_lifecycle.write().await;
        let mut pending = self.pending.lock().await;
        if !Self::check(&mut pending, id, state)?.save { return Err(invalid()); }
        let p = pending.take().ok_or_else(invalid)?;
        state.autofill.busy.store(false, Ordering::SeqCst);
        Self::selected(state, &p).await?;
        let a = p.authenticated.as_ref().ok_or_else(invalid)?;
        let (title, url) = match &p.target {
            Target::App { package, .. } => (package.clone(), None),
            Target::Web { origin } => (origin.clone(), Some(origin.clone())),
        };
        let guard = state.db.lock().await;
        let db = guard.as_ref().ok_or_else(invalid)?;
        if db.check_account_locked(a.user).await.map_err(|_| invalid())?
            || crate::security_monitor::get_security_monitor().is_readonly().await { return Err(invalid()); }
        let rows = db.get_passwords(a.user).await.map_err(|_| invalid())?;
        if rows.len() > MAX_ROWS { return Err(invalid()); }
        let mut exact = Vec::new();
        for row in rows {
            crate::database::password_bounds(&row).map_err(|_| invalid())?;
            if !matches(db, &row, a, &p.target).await? { continue; }
            let Some(cipher) = row.username.as_deref() else { continue; };
            let name = Zeroizing::new(password_store::decrypt(&row, &a.root, "username", cipher, &a.key)?);
            if name.as_str() == username { exact.push(row); }
        }
        if Instant::now() >= p.deadline { return Err(invalid()); }
        let mut tx = db.pool.begin().await.map_err(|_| invalid())?;
        if selection == "new" {
            if !exact.is_empty() { return Err("Ce compte existe déjà. Choisissez l’entrée à mettre à jour.".into()); }
            let mut request = crate::CreatePasswordRequest {
                title, username: Some(username.to_owned()), password: password.to_string(),
                url, notes: None, category: None, totp_secret: None,
            };
            let inserted = password_store::insert_in(&mut tx, &a.key, a.user, &request).await;
            request.password.zeroize();
            let id = inserted?;
            if matches!(p.target, Target::App { .. }) {
                let object: String = sqlx::query_scalar("SELECT crypto_id FROM passwords WHERE id=? AND user_id=?")
                    .bind(id).bind(a.user).fetch_one(&mut *tx).await.map_err(|_| invalid())?;
                let binding = Binding { vault: &a.root, object: &object, user: a.user, table: "android_autofill" };
                let payload = binding.encrypt(&p.target.encoded()?, "target", &a.key)?;
                sqlx::query("INSERT INTO android_autofill_bindings(user_id,password_crypto_id,target_hash,payload) VALUES(?,?,?,?)")
                    .bind(a.user).bind(&object).bind(p.target.hash()?).bind(payload).execute(&mut *tx).await.map_err(|_| invalid())?;
            }
        } else {
            let chosen = a.handles.get(selection).ok_or_else(invalid)?;
            let row = exact.iter().find(|row| row.id == chosen.row && stamp(row) == chosen.stamp).ok_or_else(invalid)?;
            password_store::replace_password_in(&mut tx,row,&a.root,&password,&a.key).await?;
        }
        if Instant::now() >= p.deadline { return Err(invalid()); }
        tx.commit().await.map_err(|_| invalid())?;
        Ok(())
    }

    pub(crate) async fn cancel_request(&self, state: &AppState, id: &str) {
        let _life = state.auth_lifecycle.write().await;
        let mut pending = self.pending.lock().await;
        if pending.as_ref().is_some_and(|p| p.id == id) {
            pending.take();
            state.autofill.busy.store(false, Ordering::SeqCst);
        }
    }
    pub(crate) async fn expire(&self, state: &AppState, id: &str) -> bool {
        let _life = state.auth_lifecycle.write().await;
        let mut pending = self.pending.lock().await;
        if !pending.as_ref().is_some_and(|p| p.id == id) {
            return true;
        }
        if pending
            .as_ref()
            .is_some_and(|p| Instant::now() >= p.deadline)
        {
            pending.take();
            state.autofill.busy.store(false, Ordering::SeqCst);
            return true;
        }
        false
    }
}
