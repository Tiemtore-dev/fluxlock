//! Group authority over the existing authenticated registry channel.
//! Public signed claims are sealed locally with the registry subkey. No group
//! secret or new cryptographic primitive is introduced here.
use crate::{database::Database, sync_journal as journal, transfer::trust_store::TrustStore};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, sync::Arc};
pub(crate) mod commands;
pub(crate) mod flow;
#[cfg(test)]
mod integration_tests;

pub(crate) const MAX_MEMBERS: usize = 32;
pub(crate) const MAX_STATE_BYTES: usize = 768 * 1024;
pub(crate) const TTL_SECS: u64 = 300;

pub(crate) fn invalid() -> String {
    "Autorité de groupe invalide ou non autorisée".into()
}
pub(crate) fn id(value: &str) -> bool {
    value.len() == 36 && uuid::Uuid::parse_str(value).is_ok_and(|u| u.to_string() == value)
}
fn key(value: &str) -> Result<(), String> {
    let der = crate::transfer::trust_store::decode_sync_key(value)?;
    if B64.encode(der) != value {
        return Err(invalid());
    }
    Ok(())
}
fn ordered_keys(values: &[String]) -> Result<(), String> {
    if values.len() > MAX_MEMBERS || values.windows(2).any(|v| v[0] >= v[1]) {
        return Err(invalid());
    }
    for value in values {
        key(value)?;
    }
    Ok(())
}
fn bytes<T: Serialize>(domain: &str, value: &T) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&(domain, value)).map_err(|_| invalid())
}
fn verify<T: Serialize>(
    signer: &str,
    domain: &str,
    value: &T,
    signature: &str,
) -> Result<(), String> {
    if signature.len() > 8192 {
        return Err(invalid());
    }
    let der = crate::transfer::trust_store::decode_sync_key(signer)?;
    let signature = B64.decode(signature).map_err(|_| invalid())?;
    if !secure_vault_crypto::verify_ml_dsa(&der, &bytes(domain, value)?, &signature)
        .map_err(|_| invalid())?
    {
        return Err(invalid());
    }
    Ok(())
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Genesis {
    pub version: u8,
    pub group: String,
    pub creator: String,
    pub members: Vec<String>,
    pub legacy: bool,
    pub nonce: String,
}
impl Genesis {
    pub fn validate(&self) -> Result<(), String> {
        if self.version != 1 || !id(&self.group) || !id(&self.nonce) || self.members.is_empty() {
            return Err(invalid());
        }
        ordered_keys(&self.members)?;
        if !self.members.contains(&self.creator)
            || (!self.legacy && self.members != [self.creator.clone()])
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub fn fingerprint(&self) -> Result<String, String> {
        Ok(hex::encode(secure_vault_crypto::blake3_hash(&bytes(
            "fluxlock/group/genesis/v1",
            self,
        )?)))
    }
    pub fn approve(&self, store: &TrustStore) -> Result<Approval, String> {
        self.validate()?;
        let signer = store.device_verifying_key_b64()?;
        if !self.members.contains(&signer) {
            return Err(invalid());
        }
        Ok(Approval {
            signer,
            signature: store.sign_group_control(&bytes("fluxlock/group/genesis/v1", self)?)?,
        })
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Approval {
    pub signer: String,
    pub signature: String,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Admin {
    pub key: String,
    pub grant: String,
}
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    pub revision: u64,
    pub admins: Vec<Admin>,
    pub revoked: Vec<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Admission {
    pub group: String,
    pub genesis: String,
    pub subject: String,
    pub issuer: String,
    pub grant: String,
    pub request: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Certificate {
    pub claim: Admission,
    pub signature: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Authority {
    pub version: u8,
    pub genesis: Genesis,
    pub approvals: Vec<Approval>,
    pub policy: Policy,
    pub policy_signature: Option<String>,
    pub members: Vec<Certificate>,
}
impl Authority {
    pub fn create(group: String, store: &TrustStore) -> Result<Self, String> {
        let creator = store.device_verifying_key_b64()?;
        let genesis = Genesis {
            version: 1,
            group,
            creator: creator.clone(),
            members: vec![creator],
            legacy: false,
            nonce: uuid::Uuid::new_v4().to_string(),
        };
        let approval = genesis.approve(store)?;
        Self::from_approvals(genesis, vec![approval])
    }
    pub fn from_approvals(genesis: Genesis, mut approvals: Vec<Approval>) -> Result<Self, String> {
        approvals.sort_by(|a, b| a.signer.cmp(&b.signer));
        let state = Self {
            version: 1,
            genesis,
            approvals,
            policy: Policy::default(),
            policy_signature: None,
            members: vec![],
        };
        state.validate()?;
        Ok(state)
    }
    fn policy_claim(&self) -> (&str, &Genesis, &Policy) {
        ("fluxlock/group/policy/v1", &self.genesis, &self.policy)
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(invalid());
        }
        self.genesis.validate()?;
        if self.approvals.len() != self.genesis.members.len()
            || self.policy.admins.len() > MAX_MEMBERS
            || self.members.len() > MAX_MEMBERS
            || self.policy.revision > 9_000_000_000_000_000
        {
            return Err(invalid());
        }
        for (approval, expected) in self.approvals.iter().zip(&self.genesis.members) {
            if &approval.signer != expected {
                return Err(invalid());
            }
            verify(
                expected,
                "fluxlock/group/genesis/v1",
                &self.genesis,
                &approval.signature,
            )?;
        }
        ordered_keys(&self.policy.revoked)?;
        if self.policy.revoked.contains(&self.genesis.creator)
            || self.policy.admins.windows(2).any(|v| v[0].key >= v[1].key)
        {
            return Err(invalid());
        }
        for admin in &self.policy.admins {
            key(&admin.key)?;
            if !id(&admin.grant)
                || admin.key == self.genesis.creator
                || self.policy.revoked.contains(&admin.key)
            {
                return Err(invalid());
            }
        }
        match (&self.policy_signature, self.policy.revision) {
            (None, 0) if self.policy == Policy::default() => {}
            (Some(signature), n) if n > 0 => verify(
                &self.genesis.creator,
                "fluxlock/group/policy-signature/v1",
                &self.policy_claim(),
                signature,
            )?,
            _ => return Err(invalid()),
        }
        if self
            .members
            .windows(2)
            .any(|v| v[0].claim.subject >= v[1].claim.subject)
        {
            return Err(invalid());
        }
        let genesis = self.genesis.fingerprint()?;
        for certificate in &self.members {
            let c = &certificate.claim;
            if c.group != self.genesis.group
                || c.genesis != genesis
                || !id(&c.request)
                || (c.grant != "creator" && !id(&c.grant))
            {
                return Err(invalid());
            }
            key(&c.subject)?;
            verify(
                &c.issuer,
                "fluxlock/group/admission/v1",
                c,
                &certificate.signature,
            )?;
        }
        if self.member_keys().len() > MAX_MEMBERS {
            return Err("Le groupe atteint la limite de 32 identités".into());
        }
        Ok(())
    }
    pub fn member_keys(&self) -> BTreeSet<String> {
        self.genesis
            .members
            .iter()
            .cloned()
            .chain(self.policy.admins.iter().map(|a| a.key.clone()))
            .chain(self.members.iter().map(|c| c.claim.subject.clone()))
            .collect()
    }
    pub fn admin_grant(&self, actor: &str) -> Option<&str> {
        if self.policy.revoked.iter().any(|k| k == actor) {
            return None;
        }
        if actor == self.genesis.creator {
            return Some("creator");
        }
        self.policy
            .admins
            .iter()
            .find(|a| a.key == actor)
            .map(|a| a.grant.as_str())
    }
    pub fn is_member(&self, actor: &str) -> bool {
        if self.policy.revoked.iter().any(|k| k == actor) {
            return false;
        }
        self.genesis.members.iter().any(|k| k == actor)
            || self.admin_grant(actor).is_some()
            || self.members.iter().any(|c| {
                c.claim.subject == actor
                    && self.admin_grant(&c.claim.issuer) == Some(c.claim.grant.as_str())
            })
    }
    fn sign_policy(&mut self, store: &TrustStore) -> Result<(), String> {
        if store.device_verifying_key_b64()? != self.genesis.creator {
            return Err("Seul le créateur peut modifier les administrateurs".into());
        }
        self.policy.revision = self.policy.revision.checked_add(1).ok_or_else(invalid)?;
        self.policy.admins.sort_by(|a, b| a.key.cmp(&b.key));
        self.policy.revoked.sort();
        self.policy.revoked.dedup();
        self.policy_signature = Some(store.sign_group_control(&bytes(
            "fluxlock/group/policy-signature/v1",
            &self.policy_claim(),
        )?)?);
        self.validate()
    }
    pub fn set_admin(
        &mut self,
        store: &TrustStore,
        subject: &str,
        admin: bool,
    ) -> Result<(), String> {
        if store.device_verifying_key_b64()? != self.genesis.creator
            || subject == self.genesis.creator
            || !self.is_member(subject)
        {
            return Err("Seul le créateur peut nommer un membre administrateur".into());
        }
        let mut next = self.clone();
        next.policy.admins.retain(|a| a.key != subject);
        if admin {
            next.policy.admins.push(Admin {
                key: subject.into(),
                grant: uuid::Uuid::new_v4().to_string(),
            });
        }
        next.sign_policy(store)?;
        *self = next;
        Ok(())
    }
    pub fn revoke(&mut self, store: &TrustStore, subject: &str) -> Result<(), String> {
        if store.device_verifying_key_b64()? != self.genesis.creator
            || subject == self.genesis.creator
            || !self.member_keys().contains(subject)
        {
            return Err(invalid());
        }
        let mut next = self.clone();
        next.policy.admins.retain(|a| a.key != subject);
        next.policy.revoked.push(subject.into());
        next.sign_policy(store)?;
        *self = next;
        Ok(())
    }
    pub fn admit(
        &mut self,
        store: &TrustStore,
        subject: &str,
        request: &str,
    ) -> Result<(), String> {
        let actor = store.device_verifying_key_b64()?;
        key(subject)?;
        if !id(request) {
            return Err(invalid());
        }
        let mut next = self.clone();
        if next.policy.revoked.iter().any(|k| k == subject) {
            if actor != next.genesis.creator {
                return Err("Seul le créateur peut réadmettre un membre révoqué".into());
            }
            next.policy.revoked.retain(|k| k != subject);
            next.sign_policy(store)?;
        }
        let grant = next
            .admin_grant(&actor)
            .ok_or("Un administrateur doit approuver l’adhésion")?
            .to_string();
        let claim = Admission {
            group: next.genesis.group.clone(),
            genesis: next.genesis.fingerprint()?,
            subject: subject.into(),
            issuer: actor,
            grant,
            request: request.into(),
        };
        let signature = store.sign_group_control(&bytes("fluxlock/group/admission/v1", &claim)?)?;
        next.members.retain(|c| c.claim.subject != subject);
        next.members.push(Certificate { claim, signature });
        next.members
            .sort_by(|a, b| a.claim.subject.cmp(&b.claim.subject));
        next.validate()?;
        *self = next;
        Ok(())
    }
    pub fn merge(&self, remote: &Self) -> Result<Self, String> {
        remote.validate()?;
        if self.genesis != remote.genesis {
            return Err(
                "Le créateur ou le groupe annoncé ne correspond pas à l’autorité épinglée".into(),
            );
        }
        if self.policy.revision == remote.policy.revision && self.policy != remote.policy {
            return Err("Deux politiques incompatibles portent la même révision".into());
        }
        // A newer creator-signed policy may change roles, but an ordinary
        // member's mathematically valid signature is never admission authority.
        // Keep our historical certificates; import new certificates only when
        // their issuer has the current creator/admin grant. Demoted-admin
        // claims arriving for the first time stay inactive and are discarded.
        let mut next = self.clone();
        if remote.policy.revision > self.policy.revision {
            next.policy = remote.policy.clone();
            next.policy_signature = remote.policy_signature.clone();
        }
        for certificate in &remote.members {
            let already_known = self.members.iter().any(|c| {
                c.claim.subject == certificate.claim.subject && c.signature == certificate.signature
            });
            if next.admin_grant(&certificate.claim.issuer) != Some(certificate.claim.grant.as_str())
                && !already_known
            {
                continue;
            }
            if let Some(existing) = next
                .members
                .iter()
                .position(|c| c.claim.subject == certificate.claim.subject)
            {
                let old = &next.members[existing];
                let old_active =
                    next.admin_grant(&old.claim.issuer) == Some(old.claim.grant.as_str());
                let new_active = next.admin_grant(&certificate.claim.issuer)
                    == Some(certificate.claim.grant.as_str());
                if (new_active && !old_active)
                    || (old_active == new_active && certificate.claim.request > old.claim.request)
                {
                    next.members[existing] = certificate.clone();
                }
            } else {
                next.members.push(certificate.clone());
            }
        }
        next.members
            .sort_by(|a, b| a.claim.subject.cmp(&b.claim.subject));
        next.validate()?;
        Ok(next)
    }
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.len() > MAX_STATE_BYTES {
            return Err(invalid());
        }
        let authority: Self = serde_json::from_str(raw).map_err(|_| invalid())?;
        authority.validate()?;
        Ok(authority)
    }
}

pub(crate) async fn load(
    db: &Database,
    store: &TrustStore,
) -> Result<Option<Arc<Authority>>, String> {
    let (version, group, cipher): (i64, String, Option<String>) = sqlx::query_as(
        "SELECT s.version,s.space_id,g.ciphertext FROM sync_schema s LEFT JOIN sync_group_control g ON g.id=s.id WHERE s.id=1")
        .fetch_one(&db.pool).await.map_err(journal::sql)?;
    match (version, cipher) {
        (1, None) => Ok(None),
        (2, Some(cipher)) => {
            let state = store.open_group_control(&cipher)?;
            if state.genesis.group != group {
                return Err(invalid());
            }
            Ok(Some(state))
        }
        _ => Err(invalid()),
    }
}
pub(crate) async fn save(
    conn: &mut sqlx::SqliteConnection,
    store: &TrustStore,
    authority: &Authority,
) -> Result<(), String> {
    authority.validate()?;
    let group: String = sqlx::query_scalar("SELECT space_id FROM sync_schema WHERE id=1")
        .fetch_one(&mut *conn)
        .await
        .map_err(journal::sql)?;
    if group != authority.genesis.group {
        return Err(invalid());
    }
    let json = serde_json::to_string(authority).map_err(|_| invalid())?;
    if json.len() > MAX_STATE_BYTES {
        return Err(invalid());
    }
    let cipher = store.seal_group_control(&json)?;
    if sqlx::query("UPDATE sync_group_control SET ciphertext=? WHERE id=1")
        .bind(cipher)
        .execute(&mut *conn)
        .await
        .map_err(journal::sql)?
        .rows_affected()
        != 1
    {
        return Err(invalid());
    }
    sqlx::query("UPDATE sync_schema SET version=2 WHERE id=1")
        .execute(conn)
        .await
        .map_err(journal::sql)?;
    Ok(())
}
pub(crate) async fn authorize(db: &Database, store: &TrustStore, peer: &str) -> Result<(), String> {
    if let Some(authority) = load(db, store).await? {
        if !authority.is_member(peer) || !authority.is_member(&store.device_verifying_key_b64()?) {
            return Err("Appareil non admis ou révoqué dans ce groupe".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_key::SecureKey;
    fn device(seed: u8) -> (tempfile::TempDir, TrustStore) {
        let dir = tempfile::tempdir().unwrap();
        let mut store = TrustStore::load(dir.path()).unwrap();
        store.unlock(&SecureKey::from_slice(&[seed; 32])).unwrap();
        (dir, store)
    }
    #[test]
    fn creator_delegates_admission_but_members_cannot_grant_roles_or_admit() {
        let (_a, creator) = device(1);
        let (_b, member) = device(2);
        let (_c, guest) = device(3);
        let mk = member.device_verifying_key_b64().unwrap();
        let gk = guest.device_verifying_key_b64().unwrap();
        let mut state =
            Authority::create("11111111-1111-4111-8111-111111111111".into(), &creator).unwrap();
        assert!(state
            .admin_grant(&creator.device_verifying_key_b64().unwrap())
            .is_some());
        state
            .admit(&creator, &mk, "22222222-2222-4222-8222-222222222222")
            .unwrap();
        assert!(state.is_member(&mk));
        assert!(state.admin_grant(&mk).is_none());
        assert!(state
            .admit(&member, &gk, "33333333-3333-4333-8333-333333333333")
            .is_err());
        assert!(state.set_admin(&member, &mk, true).is_err());
        state.set_admin(&creator, &mk, true).unwrap();
        state
            .admit(&member, &gk, "33333333-3333-4333-8333-333333333333")
            .unwrap();
        assert!(state.is_member(&gk));
        assert!(state.admin_grant(&gk).is_none());
        assert!(state.set_admin(&member, &gk, true).is_err());
        let stale = state.clone();
        state.set_admin(&creator, &mk, false).unwrap();
        assert!(state.is_member(&mk));
        assert!(!state.is_member(&gk));
        let merged = state.merge(&stale).unwrap();
        assert!(!merged.is_member(&gk));
        state
            .admit(&creator, &gk, "44444444-4444-4444-8444-444444444444")
            .unwrap();
        assert!(state.is_member(&gk));
        state.revoke(&creator, &gk).unwrap();
        assert!(!state.is_member(&gk));
        assert!(state.merge(&stale).unwrap().policy.revoked.contains(&gk));
    }

    #[test]
    fn ordinary_member_cannot_fill_the_roster_with_self_signed_admissions() {
        let (_a, a) = device(11);
        let (_b, b) = device(12);
        let (_c, c) = device(13);
        let bk = b.device_verifying_key_b64().unwrap();
        let ck = c.device_verifying_key_b64().unwrap();
        let mut state =
            Authority::create("11111111-1111-4111-8111-111111111111".into(), &a).unwrap();
        state
            .admit(&a, &bk, "22222222-2222-4222-8222-222222222222")
            .unwrap();
        let claim = Admission {
            group: state.genesis.group.clone(),
            genesis: state.genesis.fingerprint().unwrap(),
            subject: ck.clone(),
            issuer: bk,
            grant: uuid::Uuid::new_v4().to_string(),
            request: uuid::Uuid::new_v4().to_string(),
        };
        let signature = b
            .sign_group_control(&bytes("fluxlock/group/admission/v1", &claim).unwrap())
            .unwrap();
        let mut remote = state.clone();
        remote.members.push(Certificate { claim, signature });
        remote
            .members
            .sort_by(|a, b| a.claim.subject.cmp(&b.claim.subject));
        // A mathematical signature alone never grants the signer admission authority.
        remote.validate().unwrap();
        let merged = state.merge(&remote).unwrap();
        assert!(!merged.is_member(&ck));
        assert!(
            !merged.member_keys().contains(&ck),
            "Unprivileged claims must not consume roster capacity"
        );
    }
    #[test]
    fn legacy_genesis_requires_every_named_member_and_cannot_replace_an_anchor() {
        let (_a, a) = device(4);
        let (_b, b) = device(5);
        let mut members = vec![
            a.device_verifying_key_b64().unwrap(),
            b.device_verifying_key_b64().unwrap(),
        ];
        members.sort();
        let genesis = Genesis {
            version: 1,
            group: "11111111-1111-4111-8111-111111111111".into(),
            creator: a.device_verifying_key_b64().unwrap(),
            members,
            legacy: true,
            nonce: "22222222-2222-4222-8222-222222222222".into(),
        };
        let approval = genesis.approve(&a).unwrap();
        assert!(Authority::from_approvals(genesis.clone(), vec![approval.clone()]).is_err());
        let state = Authority::from_approvals(genesis, vec![approval, b_approval(&a, &b)]);
        assert!(
            state.is_err(),
            "an approval for a different genesis must fail"
        );
        let mut g = Authority::create("11111111-1111-4111-8111-111111111111".into(), &a)
            .unwrap()
            .genesis;
        g.legacy = true;
        g.members.push(b.device_verifying_key_b64().unwrap());
        g.members.sort();
        let state = Authority::from_approvals(
            g.clone(),
            vec![g.approve(&a).unwrap(), g.approve(&b).unwrap()],
        )
        .unwrap();
        let other = Authority::create(g.group, &b).unwrap();
        assert!(state.merge(&other).is_err());
    }
    fn b_approval(a: &TrustStore, b: &TrustStore) -> Approval {
        let mut g = Authority::create("11111111-1111-4111-8111-111111111111".into(), a)
            .unwrap()
            .genesis;
        g.legacy = true;
        g.members.push(b.device_verifying_key_b64().unwrap());
        g.members.sort();
        g.approve(b).unwrap()
    }
    #[test]
    fn tampering_unknown_fields_and_oversized_state_fail_closed() {
        let (_a, a) = device(6);
        let state = Authority::create("11111111-1111-4111-8111-111111111111".into(), &a).unwrap();
        let raw = serde_json::to_string(&state).unwrap();
        assert!(Authority::parse(&raw).is_ok());
        let mut changed: serde_json::Value = serde_json::from_str(&raw).unwrap();
        changed["unknown"] = true.into();
        assert!(Authority::parse(&changed.to_string()).is_err());
        changed.as_object_mut().unwrap().remove("unknown");
        changed["genesis"]["group"] = "22222222-2222-4222-8222-222222222222".into();
        assert!(Authority::parse(&changed.to_string()).is_err());
        assert!(Authority::parse(&"x".repeat(MAX_STATE_BYTES + 1)).is_err());
    }
}
