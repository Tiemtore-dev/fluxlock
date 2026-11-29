//! Permissions and pending decisions are memory-only. Private key material is
//! authenticated again immediately before each signing operation.
use super::wire::{self, Purpose};
use crate::{vault::VaultContext, AppState};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use tokio::sync::{oneshot, watch, Mutex, Notify, OwnedRwLockReadGuard};
use zeroize::{Zeroize, Zeroizing};
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    pub ids: Vec<i64>,
    pub ttl: u64,
    pub max_signatures: u32,
    #[serde(default)]
    pub without_confirmation: bool,
    #[serde(default = "yes")]
    pub ssh: bool,
    #[serde(default)]
    pub git: bool,
}
fn yes() -> bool {
    true
}
#[derive(Clone, Serialize, Default)]
pub struct Transport {
    pub generation: u64,
    pub running: bool,
    pub endpoint: Option<String>,
    pub error: Option<String>,
}
#[derive(Clone)]
struct Grant {
    id: i64,
    nonce: String,
    name: String,
    public: Vec<u8>,
    fingerprint: String,
    stamp: String,
    expires: Instant,
    remaining: u32,
    confirmation: bool,
    ssh: bool,
    git: bool,
}
#[derive(Clone, Serialize)]
pub struct RequestSummary {
    pub id: String,
    pub key_id: i64,
    pub key_name: String,
    pub fingerprint: String,
    pub purpose: Purpose,
    pub bytes: usize,
    pub sha256: String,
    pub expires_in_seconds: u64,
}
struct Pending {
    summary: RequestSummary,
    nonce: String,
    expires: Instant,
    sender: Option<oneshot::Sender<bool>>,
}
#[derive(Default)]
struct Inner {
    enabled: bool,
    generation: u64,
    context: Option<VaultContext>,
    grants: BTreeMap<i64, Grant>,
    pending: BTreeMap<String, Pending>,
}
impl Inner {
    fn prune(&mut self) {
        let now = Instant::now();
        self.grants.retain(|_, g| g.expires > now);
        let dead: Vec<String> = self
            .pending
            .iter()
            .filter(|(_, p)| {
                p.expires <= now
                    || p.sender.as_ref().is_none_or(|sender| sender.is_closed())
                    || self
                        .grants
                        .get(&p.summary.key_id)
                        .is_none_or(|g| g.nonce != p.nonce || g.remaining == 0)
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in dead {
            if let Some(mut p) = self.pending.remove(&id) {
                if let Some(tx) = p.sender.take() {
                    let _ = tx.send(false);
                }
            }
        }
    }
    fn clear(&mut self) {
        self.enabled = false;
        self.generation = self.generation.wrapping_add(1);
        self.grants.clear();
        for (_, mut pending) in std::mem::take(&mut self.pending) {
            if let Some(tx) = pending.sender.take() {
                let _ = tx.send(false);
            }
        }
        if let Some(mut context) = self.context.take() {
            if let Some(token) = context.token.as_mut() {
                token.zeroize();
            }
        }
    }
}
pub struct Manager {
    inner: Mutex<Inner>,
    pub(super) changed: Notify,
    pub(super) runtime: AtomicBool,
    pub(super) transport: watch::Sender<Transport>,
}
impl Default for Manager {
    fn default() -> Self {
        let (transport, _) = watch::channel(Transport::default());
        Self {
            inner: Mutex::new(Inner::default()),
            changed: Notify::new(),
            runtime: AtomicBool::new(false),
            transport,
        }
    }
}
#[derive(Serialize)]
pub struct KeyStatus {
    pub id: i64,
    pub name: String,
    pub fingerprint: String,
    pub public_key: String,
    pub expires_in_seconds: u64,
    pub remaining_signatures: u32,
    pub confirmation_required: bool,
    pub ssh: bool,
    pub git: bool,
}
#[derive(Serialize)]
pub struct Status {
    pub enabled: bool,
    pub running: bool,
    pub endpoint: Option<String>,
    pub error: Option<String>,
    pub forwarding: bool,
    pub keys: Vec<KeyStatus>,
    pub requests: Vec<RequestSummary>,
}
pub struct Signed {
    pub response: Zeroizing<Vec<u8>>,
    pub lease: OwnedRwLockReadGuard<()>,
    pub generation: u64,
    pub key_id: i64,
    pub nonce: String,
}
fn same(a: &VaultContext, b: &VaultContext) -> bool {
    a.vault_id == b.vault_id && a.token == b.token
}
fn denied() -> String {
    "Signature SSH refusée : autorisation absente, expirée, retirée ou clé modifiée".into()
}
fn stamp(row: &crate::database::SecureKey) -> String {
    let mut hash = Sha256::new();
    for value in [
        &row.key_name,
        &row.key_type,
        &row.algorithm,
        &row.key_data,
        &row.crypto_id.clone().unwrap_or_default(),
    ] {
        hash.update((value.len() as u64).to_be_bytes());
        hash.update(value.as_bytes());
    }
    hex::encode(hash.finalize())
}
struct Loaded {
    pair: secure_vault_crypto::Ed25519KeyPair,
    public: Vec<u8>,
    name: String,
    stamp: String,
}
async fn load(state: &AppState, user: i64, id: i64) -> Result<Loaded, String> {
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or_else(denied)?;
    let key = crate::get_or_fetch_vault_key(state, user).await?;
    let mut transaction = db.pool.begin().await.map_err(|_| denied())?;
    crate::key_store::migrate_in(&mut transaction, &key, user).await?;
    let loaded = load_in(&mut transaction, &key, user, id).await?;
    transaction.commit().await.map_err(|_| denied())?;
    Ok(loaded)
}
async fn load_in(
    connection: &mut sqlx::SqliteConnection,
    key: &crate::secure_key::SecureKey,
    user: i64,
    id: i64,
) -> Result<Loaded, String> {
    let row: crate::database::SecureKey =
        sqlx::query_as("SELECT * FROM secure_keys WHERE id=? AND user_id=?")
            .bind(id)
            .bind(user)
            .fetch_optional(&mut *connection)
            .await
            .map_err(|_| denied())?
            .ok_or_else(denied)?;
    let signature = stamp(&row);
    let (root, _) = crate::record_crypto::metadata(connection).await?;
    let name = crate::key_store::decrypt(&row, &root, "key_name", key)?;
    let kind = crate::key_store::decrypt(&row, &root, "key_type", key)?;
    let algorithm = crate::key_store::decrypt(&row, &root, "algorithm", key)?;
    if kind.as_str() != "ssh" || algorithm.as_str() != "ssh-ed25519" {
        return Err("Seules les clés SSH Ed25519 validées peuvent être activées".into());
    }
    if !crate::commands::keys::valid_key_name(&name) {
        return Err("Nom de clé SSH invalide".into());
    }
    let data = crate::key_store::decrypt(&row, &root, "key_data", key)?;
    let material = secure_vault_crypto::key_material::normalize_key_material(&algorithm, &data)
        .map_err(|_| "Format SSH invalide ou paire incohérente")?;
    let private = material
        .split_once("|||")
        .map(|(p, _)| p)
        .ok_or_else(denied)?;
    let pair = secure_vault_crypto::Ed25519KeyPair::from_openssh_private_key(private)
        .map_err(|_| denied())?;
    let public = pair.to_ssh_public_wire_bytes();
    Ok(Loaded {
        pair,
        public,
        name: name.to_string(),
        stamp: signature,
    })
}
async fn writable(_state: &AppState) -> Result<(), String> {
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        Err("Agent SSH indisponible : coffre en lecture seule".into())
    } else {
        Ok(())
    }
}
impl Manager {
    pub async fn public_key(
        state: &AppState,
        context: &VaultContext,
        id: i64,
    ) -> Result<String, String> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let _lease = crate::vault::access(state, context).await?;
        writable(state).await?;
        let user = crate::validate_session(state).await?;
        let loaded = load(state, user, id).await?;
        Ok(format!("ssh-ed25519 {}", STANDARD.encode(&loaded.public)))
    }
    pub async fn clear(&self) {
        self.inner.lock().await.clear();
        self.changed.notify_one();
    }
    pub(super) async fn desired(&self) -> (bool, u64) {
        let inner = self.inner.lock().await;
        (inner.enabled, inner.generation)
    }
    pub async fn status(&self) -> Status {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let mut inner = self.inner.lock().await;
        inner.prune();
        let now = Instant::now();
        let transport = self.transport.borrow().clone();
        let keys = inner
            .grants
            .values()
            .map(|g| KeyStatus {
                id: g.id,
                name: g.name.clone(),
                fingerprint: g.fingerprint.clone(),
                public_key: format!("ssh-ed25519 {} {}", STANDARD.encode(&g.public), g.name),
                expires_in_seconds: g.expires.saturating_duration_since(now).as_secs(),
                remaining_signatures: g.remaining,
                confirmation_required: g.confirmation,
                ssh: g.ssh,
                git: g.git,
            })
            .collect();
        let requests = inner
            .pending
            .values()
            .map(|p| {
                let mut summary = p.summary.clone();
                summary.expires_in_seconds = p.expires.saturating_duration_since(now).as_secs();
                summary
            })
            .collect();
        Status {
            enabled: inner.enabled,
            running: transport.running && self.runtime.load(Ordering::Acquire),
            endpoint: transport.endpoint,
            error: transport.error,
            forwarding: false,
            keys,
            requests,
        }
    }
    async fn wait(&self, generation: u64, running: bool) -> Result<(), String> {
        let mut receiver = self.transport.subscribe();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let status = receiver.borrow().clone();
                if status.generation > generation {
                    return Err("Configuration SSH remplacée ou annulée".into());
                }
                if status.generation == generation {
                    if let Some(error) = status.error {
                        return Err(error);
                    }
                    if status.running == running {
                        return Ok(());
                    }
                }
                receiver
                    .changed()
                    .await
                    .map_err(|_| "Service SSH interrompu".to_owned())?;
            }
        })
        .await
        .map_err(|_| "Délai de démarrage/arrêt SSH dépassé".to_owned())?
    }
    pub async fn enable(
        &self,
        state: &AppState,
        context: VaultContext,
        config: Configuration,
    ) -> Result<Status, String> {
        if !self.runtime.load(Ordering::Acquire) {
            return Err("Démarrez le GUI ou serve --unlock avant l’agent SSH".into());
        }
        if config.ids.is_empty()
            || config.ids.len() > 64
            || config.ids.iter().any(|id| *id < 1)
            || config.ids.iter().copied().collect::<BTreeSet<_>>().len() != config.ids.len()
            || !(1..=3600).contains(&config.ttl)
            || !(1..=100).contains(&config.max_signatures)
            || !(config.ssh || config.git)
        {
            return Err("Choix de clés, durée, budget ou usage SSH invalide".into());
        }
        let lease = crate::vault::access(state, &context).await?;
        writable(state).await?;
        let user = crate::validate_session(state).await?;
        let mut grants = BTreeMap::new();
        for id in config.ids {
            let loaded = load(state, user, id).await?;
            let fingerprint = wire::fingerprint(&loaded.public);
            grants.insert(
                id,
                Grant {
                    id,
                    nonce: uuid::Uuid::new_v4().to_string(),
                    name: loaded.name,
                    public: loaded.public,
                    fingerprint,
                    stamp: loaded.stamp,
                    expires: Instant::now() + Duration::from_secs(config.ttl),
                    remaining: config.max_signatures,
                    confirmation: !config.without_confirmation,
                    ssh: config.ssh,
                    git: config.git,
                },
            );
        }
        let generation = {
            let mut inner = self.inner.lock().await;
            inner.clear();
            inner.enabled = true;
            inner.context = Some(context.clone());
            inner.grants = grants;
            inner.generation
        };
        self.changed.notify_one();
        drop(lease);
        self.wait(generation, true).await?;
        let _lease = crate::vault::access(state, &context).await?;
        Ok(self.status().await)
    }
    pub async fn stop(&self) -> Result<Status, String> {
        self.clear().await;
        let generation = self.inner.lock().await.generation;
        if self.runtime.load(Ordering::Acquire) {
            self.wait(generation, false).await?;
        }
        Ok(self.status().await)
    }
    pub async fn revoke(&self, context: &VaultContext, id: i64) -> Result<bool, String> {
        let mut inner = self.inner.lock().await;
        if inner.context.as_ref().is_some_and(|c| !same(c, context)) {
            return Err(denied());
        }
        let removed = inner.grants.remove(&id).is_some();
        inner.prune();
        Ok(removed)
    }
    pub async fn remove_public(&self, key: Option<&[u8]>) -> bool {
        let mut inner = self.inner.lock().await;
        let before = inner.grants.len();
        match key {
            Some(key) => inner.grants.retain(|_, g| g.public != key),
            None => inner.grants.clear(),
        };
        inner.prune();
        key.is_none() || inner.grants.len() != before
    }
    pub async fn decide(
        &self,
        context: &VaultContext,
        id: &str,
        allow: bool,
    ) -> Result<(), String> {
        let mut inner = self.inner.lock().await;
        inner.prune();
        if inner.context.as_ref().is_none_or(|c| !same(c, context)) {
            return Err(denied());
        }
        let mut pending = inner
            .pending
            .remove(id)
            .ok_or("Demande SSH absente ou expirée")?;
        pending
            .sender
            .take()
            .ok_or_else(denied)?
            .send(allow)
            .map_err(|_| "Client SSH interrompu".into())
    }
    pub(super) async fn prune_pending(&self) {
        self.inner.lock().await.prune();
    }
    pub(super) async fn failure(&self, generation: u64, error: String) {
        let mut inner = self.inner.lock().await;
        if inner.generation == generation {
            inner.clear();
            inner.generation = generation;
        }
        self.transport.send_replace(Transport {
            generation,
            running: false,
            endpoint: None,
            error: Some(error),
        });
    }
    pub(super) async fn delivery_valid(&self, generation: u64, key: Option<(i64, &str)>) -> bool {
        let mut inner = self.inner.lock().await;
        inner.prune();
        inner.enabled
            && inner.generation == generation
            && key.is_none_or(|(id, nonce)| inner.grants.get(&id).is_some_and(|g| g.nonce == nonce))
    }
    pub(super) async fn key_current(&self, state: &AppState, id: i64, nonce: &str) -> bool {
        let grant = {
            let inner = self.inner.lock().await;
            inner.grants.get(&id).filter(|g| g.nonce == nonce).cloned()
        };
        let Some(grant) = grant else {
            return false;
        };
        let Ok(user) = crate::validate_session(state).await else {
            return false;
        };
        let database = state.db.lock().await;
        let Some(db) = database.as_ref() else {
            return false;
        };
        let row: Result<Option<crate::database::SecureKey>, _> =
            sqlx::query_as("SELECT * FROM secure_keys WHERE id=? AND user_id=?")
                .bind(id)
                .bind(user)
                .fetch_optional(&db.pool)
                .await;
        matches!(row,Ok(Some(row)) if stamp(&row)==grant.stamp)
    }
    async fn context(&self) -> Result<VaultContext, String> {
        self.inner.lock().await.context.clone().ok_or_else(denied)
    }
    pub async fn identities(&self, state: &AppState) -> Result<Vec<(Vec<u8>, String)>, String> {
        let context = self.context().await?;
        let _lease = crate::vault::access(state, &context).await?;
        writable(state).await?;
        let user = crate::validate_session(state).await?;
        let grants = {
            let mut inner = self.inner.lock().await;
            inner.prune();
            if !inner.enabled {
                return Err(denied());
            }
            inner
                .grants
                .values()
                .filter(|g| g.remaining > 0)
                .cloned()
                .collect::<Vec<_>>()
        };
        let database = state.db.lock().await;
        let db = database.as_ref().ok_or_else(denied)?;
        let mut result = Vec::new();
        for grant in grants {
            let row: Option<crate::database::SecureKey> =
                sqlx::query_as("SELECT * FROM secure_keys WHERE id=? AND user_id=?")
                    .bind(grant.id)
                    .bind(user)
                    .fetch_optional(&db.pool)
                    .await
                    .map_err(|_| denied())?;
            if row.is_some_and(|row| stamp(&row) == grant.stamp) {
                result.push((grant.public, grant.name));
            } else {
                let _ = self.revoke(&context, grant.id).await;
            }
        }
        Ok(result)
    }
    pub async fn sign(
        &self,
        state: &AppState,
        key: &[u8],
        data: &[u8],
        purpose: Purpose,
    ) -> Result<Signed, String> {
        let context = self.context().await?;
        let lease = crate::vault::access_owned(state, &context).await?;
        writable(state).await?;
        let (grant, waiting) = {
            let mut inner = self.inner.lock().await;
            inner.prune();
            if !inner.enabled || inner.context.as_ref().is_none_or(|c| !same(c, &context)) {
                return Err(denied());
            }
            let grant = inner
                .grants
                .values()
                .find(|g| g.public == key && g.remaining > 0)
                .cloned()
                .ok_or_else(denied)?;
            if !match &purpose {
                Purpose::Git { .. } => grant.git,
                Purpose::Ssh { .. } => grant.ssh,
            } {
                return Err(denied());
            }
            let waiting = if grant.confirmation {
                if inner.pending.len() >= 16 {
                    return Err("Trop de demandes SSH en attente".into());
                }
                let id = uuid::Uuid::new_v4().to_string();
                let (tx, rx) = oneshot::channel();
                let expires = grant.expires.min(Instant::now() + Duration::from_secs(60));
                let summary = RequestSummary {
                    id: id.clone(),
                    key_id: grant.id,
                    key_name: grant.name.clone(),
                    fingerprint: grant.fingerprint.clone(),
                    purpose,
                    bytes: data.len(),
                    sha256: hex::encode(Sha256::digest(data)),
                    expires_in_seconds: expires.saturating_duration_since(Instant::now()).as_secs(),
                };
                inner.pending.insert(
                    id.clone(),
                    Pending {
                        summary,
                        nonce: grant.nonce.clone(),
                        expires,
                        sender: Some(tx),
                    },
                );
                Some((id, rx, expires))
            } else {
                None
            };
            (grant, waiting)
        };
        drop(lease);
        if let Some((id, receiver, expires)) = waiting {
            let allowed =
                tokio::time::timeout_at(tokio::time::Instant::from_std(expires), receiver)
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or(false);
            self.inner.lock().await.pending.remove(&id);
            if !allowed {
                return Err("Signature SSH non approuvée ou demande expirée".into());
            }
        }
        let lease = crate::vault::access_owned(state, &context).await?;
        writable(state).await?;
        let user = crate::validate_session(state).await?;
        let database = state.db.lock().await;
        let db = database.as_ref().ok_or_else(denied)?;
        let vault_key = crate::get_or_fetch_vault_key(state, user).await?;
        let mut transaction = db.pool.begin().await.map_err(|_| denied())?;
        sqlx::query("UPDATE sync_control SET applying=applying WHERE id=1")
            .execute(&mut *transaction)
            .await
            .map_err(|_| denied())?;
        let loaded = load_in(&mut transaction, &vault_key, user, grant.id).await?;
        if loaded.stamp != grant.stamp || loaded.public != key {
            return Err(denied());
        }
        sqlx::query("INSERT INTO audit_logs(user_id,action,resource_type,resource_id) VALUES(?,'SSH_SIGN','key',?)").bind(user).bind(grant.id).execute(&mut *transaction).await.map_err(|_|"Journalisation SSH impossible")?;
        let (response, generation) = {
            let mut inner = self.inner.lock().await;
            inner.prune();
            if !inner.enabled || inner.context.as_ref().is_none_or(|c| !same(c, &context)) {
                return Err(denied());
            }
            let generation = inner.generation;
            let current = inner
                .grants
                .get_mut(&grant.id)
                .filter(|g| g.nonce == grant.nonce && g.remaining > 0)
                .ok_or_else(denied)?;
            current.remaining -= 1;
            (
                Zeroizing::new(wire::signature(&Zeroizing::new(loaded.pair.sign(data)))),
                generation,
            )
        };
        drop(loaded);
        drop(vault_key);
        transaction
            .commit()
            .await
            .map_err(|_| "Journalisation SSH impossible")?;
        Ok(Signed {
            response,
            lease,
            generation,
            key_id: grant.id,
            nonce: grant.nonce,
        })
    }
}
