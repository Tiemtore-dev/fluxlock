//! One-shot Android password access. No ordinary session or JavaScript IPC.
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
}
#[derive(Serialize, zeroize::Zeroize)]
#[zeroize(drop)]
pub(crate) struct Credential {
    pub username: String,
    pub password: String,
}
fn stamp(row: &Password) -> [u8; 32] {
    let mut h = Sha256::new();
    for value in [
        &row.title,
        row.username.as_deref().unwrap_or(""),
        &row.password,
        row.url.as_deref().unwrap_or(""),
        row.crypto_id.as_deref().unwrap_or(""),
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
            Ok(origin_of(&url).as_ref() == Some(origin))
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
        target.validate()?;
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
            deadline: Instant::now() + AUTH_TTL,
            authenticated: None,
        });
        state.autofill.busy.store(true, Ordering::SeqCst);
        Ok(Prompt {
            request: id,
            vault: v.descriptor.name.clone(),
        })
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
        // Password migration may decrypt legacy rows, never publish their secrets.
        let root = password_store::migrate(db, &key, owner.id).await?;
        schema(db).await?;
        if Instant::now() >= p.deadline {
            return Err(invalid());
        }
        p.authenticated = Some(Authenticated {
            key,
            user: owner.id,
            root,
            handles: BTreeMap::new(),
        });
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
        if enroll && !matches!(p.target, Target::App { .. }) {
            return Err(invalid());
        }
        let a = p.authenticated.as_mut().ok_or_else(invalid)?;
        a.handles.clear();
        let guard = state.db.lock().await;
        let db = guard.as_ref().ok_or_else(invalid)?;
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
        let result = Credential {
            username: row
                .username
                .as_deref()
                .map(|s| password_store::decrypt(&row, &a.root, "username", s, &a.key))
                .transpose()?
                .unwrap_or_default(),
            password: password_store::decrypt(&row, &a.root, "password", &row.password, &a.key)?,
        };
        // p owns the only temporary key. Its drop precedes the JNI result.
        drop(guard);
        drop(p);
        Ok(result)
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
