//! Ephemeral requests and legacy approvals. Only authenticated registry peers
//! reach ingest; decoding a visual payload never reaches these decisions alone.
use super::*;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Proposal {
    pub genesis: Genesis,
    pub approvals: Vec<Approval>,
}
impl Proposal {
    pub fn validate(&self) -> Result<(), String> {
        self.genesis.validate()?;
        if !self.genesis.legacy
            || self.approvals.len() > self.genesis.members.len()
            || self
                .approvals
                .windows(2)
                .any(|a| a[0].signer >= a[1].signer)
        {
            return Err(invalid());
        }
        for approval in &self.approvals {
            if !self.genesis.members.contains(&approval.signer) {
                return Err(invalid());
            }
            verify(
                &approval.signer,
                "fluxlock/group/genesis/v1",
                &self.genesis,
                &approval.signature,
            )?;
        }
        Ok(())
    }
    pub fn merge(&mut self, other: &Self) -> Result<(), String> {
        other.validate()?;
        if self.genesis != other.genesis {
            return Err(
                "Une autre désignation est en cours. Annulez-la avant de recommencer.".into(),
            );
        }
        for approval in &other.approvals {
            if !self.approvals.iter().any(|a| a.signer == approval.signer) {
                self.approvals.push(approval.clone());
            }
        }
        self.approvals.sort_by(|a, b| a.signer.cmp(&b.signer));
        Ok(())
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct JoinRequest {
    pub id: String,
    pub group: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Decision {
    pub request: JoinRequest,
    pub accepted: bool,
    pub authority: Option<Authority>,
}
pub(crate) struct Outgoing {
    pub peer: String,
    pub request: JoinRequest,
    pub deadline: Instant,
    pub decision: Option<Decision>,
}
pub(crate) struct Incoming {
    pub request: JoinRequest,
    pub deadline: Instant,
    pub decision: Option<Decision>,
}
#[derive(Default)]
pub(crate) struct Hub {
    pub local_approval: Option<String>,
    pub known_members: BTreeSet<String>,
    pub outgoing: Option<Outgoing>,
    pub incoming: BTreeMap<String, Incoming>,
    pub migration: Option<(Proposal, Instant)>,
    pub notice: Option<String>,
}
impl Hub {
    pub fn expire(&mut self) {
        let now = Instant::now();
        self.incoming.retain(|_, v| v.deadline > now);
        if self.migration.as_ref().is_some_and(|(_, d)| *d <= now) {
            self.migration = None;
            self.local_approval = None;
            self.notice = Some(
                "La désignation a expiré. Recommencez avec tous les appareils déverrouillés."
                    .into(),
            );
        }
    }
    pub fn start_join(&mut self, peer: String, group: String) -> Result<(), String> {
        self.expire();
        if self
            .outgoing
            .as_ref()
            .is_some_and(|r| r.deadline > Instant::now())
        {
            return Err("Une demande d’adhésion est déjà en cours".into());
        }
        if !id(&group) {
            return Err("Identifiant public de groupe invalide".into());
        }
        self.outgoing = Some(Outgoing {
            peer,
            request: JoinRequest {
                id: uuid::Uuid::new_v4().to_string(),
                group,
            },
            deadline: Instant::now() + Duration::from_secs(TTL_SECS),
            decision: None,
        });
        self.notice = None;
        Ok(())
    }
    pub fn receipt(&self, peer: &str, authority: &Authority) -> Result<(), String> {
        let pending = self.outgoing.as_ref().ok_or("Aucune demande en cours")?;
        if pending.deadline <= Instant::now()
            || pending.peer != peer
            || pending.request.group != authority.genesis.group
        {
            return Err("Demande expirée, annulée ou destinée à un autre appareil".into());
        }
        let certificate = authority
            .members
            .iter()
            .find(|c| c.claim.request == pending.request.id)
            .ok_or_else(invalid)?;
        if certificate.claim.issuer != peer
            || authority.admin_grant(peer) != Some(certificate.claim.grant.as_str())
        {
            return Err(invalid());
        }
        Ok(())
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Envelope {
    pub version: u8,
    pub authority: Option<Authority>,
    pub migration: Option<Proposal>,
    pub request: Option<JoinRequest>,
    pub decision: Option<Decision>,
    pub legacy_roster: Option<LegacyRoster>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LegacyRoster {
    pub group: String,
    pub members: Vec<String>,
}
pub(crate) fn extract(raw: &str) -> Result<Option<Envelope>, String> {
    #[derive(Deserialize)]
    struct Wrapper {
        #[serde(default)]
        fluxlock_group_v1: Option<Envelope>,
    }
    if raw.len() > crate::transfer::protocol::MAX_MESSAGE_SIZE {
        return Err(invalid());
    }
    let wrapper: Wrapper = serde_json::from_str(raw).map_err(|_| invalid())?;
    if let Some(envelope) = &wrapper.fluxlock_group_v1 {
        let size = serde_json::to_vec(envelope).map_err(|_| invalid())?.len();
        if envelope.version != 1 || size > 1024 * 1024 {
            return Err(invalid());
        }
        if let Some(a) = &envelope.authority {
            a.validate()?;
        }
        if let Some(p) = &envelope.migration {
            p.validate()?;
        }
        if let Some(r) = &envelope.legacy_roster {
            if !id(&r.group) {
                return Err(invalid());
            }
            ordered_keys(&r.members)?;
        }
        if let Some(r) = &envelope.request {
            if !id(&r.id) || !id(&r.group) {
                return Err(invalid());
            }
        }
        if let Some(d) = &envelope.decision {
            if !id(&d.request.id) || !id(&d.request.group) || d.accepted != d.authority.is_some() {
                return Err(invalid());
            }
            if let Some(a) = &d.authority {
                a.validate()?;
                if a.genesis.group != d.request.group {
                    return Err(invalid());
                }
            }
        }
    }
    Ok(wrapper.fluxlock_group_v1)
}
pub(crate) fn attach(raw: &str, envelope: Envelope) -> Result<String, String> {
    let mut value: serde_json::Value = serde_json::from_str(raw).map_err(|_| invalid())?;
    value.as_object_mut().ok_or_else(invalid)?.insert(
        "fluxlock_group_v1".into(),
        serde_json::to_value(envelope).map_err(|_| invalid())?,
    );
    let encoded = serde_json::to_string(&value).map_err(|_| invalid())?;
    if encoded.len() > crate::transfer::protocol::MAX_MESSAGE_SIZE - 1024 {
        return Err("Registre de groupe trop volumineux".into());
    }
    Ok(encoded)
}
pub(crate) async fn required_members(
    db: &Database,
    store: &TrustStore,
) -> Result<Vec<String>, String> {
    let enabled: Vec<String> =
        sqlx::query_scalar("SELECT verifying_key FROM sync_content_peers WHERE enabled=1")
            .fetch_all(&db.pool)
            .await
            .map_err(journal::sql)?;
    let paired = store.list_sync_devices();
    let mut keys: BTreeSet<String> = enabled
        .into_iter()
        .filter(|k| paired.iter().any(|d| &d.verifying_key == k))
        .collect();
    keys.insert(store.device_verifying_key_b64()?);
    if keys.len() > MAX_MEMBERS {
        return Err("Le groupe dépasse 32 identités ; aucune désignation automatique".into());
    }
    Ok(keys.into_iter().collect())
}
pub(crate) async fn check_roster(
    db: &Database,
    store: &TrustStore,
    proposal: &Proposal,
) -> Result<(), String> {
    proposal.validate()?;
    if journal::space(db).await? != proposal.genesis.group
        || !proposal
            .genesis
            .members
            .contains(&store.device_verifying_key_b64()?)
        || required_members(db, store)
            .await?
            .iter()
            .any(|k| !proposal.genesis.members.contains(k))
    {
        return Err("Le roster proposé omet un appareil déjà autorisé sur ce coffre".into());
    }
    Ok(())
}
pub(crate) async fn finalize_migration(
    db: &Database,
    store: &TrustStore,
    hub: &mut Hub,
) -> Result<(), String> {
    let Some((proposal, deadline)) = &hub.migration else {
        return Ok(());
    };
    if *deadline <= Instant::now() {
        return Err("Désignation expirée".into());
    }
    check_roster(db, store, proposal).await?;
    if hub
        .known_members
        .iter()
        .any(|k| !proposal.genesis.members.contains(k))
    {
        return Err("Le roster doit inclure tous les appareils recensés ; annulez puis reproposez la désignation".into());
    }
    if proposal.approvals.len() != proposal.genesis.members.len()
        || hub.local_approval.as_deref() != Some(proposal.genesis.fingerprint()?.as_str())
    {
        return Ok(());
    }
    let authority =
        Authority::from_approvals(proposal.genesis.clone(), proposal.approvals.clone())?;
    let existing = load(db, store).await?;
    let mut tx = db.pool.begin().await.map_err(journal::sql)?;
    if let Some(current) = existing {
        if current.genesis != authority.genesis {
            return Err(invalid());
        }
    } else {
        save(&mut tx, store, &authority).await?;
    }
    tx.commit().await.map_err(journal::sql)?;
    hub.migration = None;
    hub.local_approval = None;
    hub.notice =
        Some("Le créateur a été désigné avec l’accord de chaque identité recensée.".into());
    Ok(())
}
pub(crate) async fn outbound(
    db: &Database,
    store: &TrustStore,
    hub: &mut Hub,
    peer: &str,
) -> Result<Envelope, String> {
    hub.expire();
    let local = load(db, store).await?;
    let required = required_members(db, store).await?;
    let legacy_roster = if local.is_none() && required.iter().any(|k| k == peer) {
        Some(LegacyRoster {
            group: journal::space(db).await?,
            members: required,
        })
    } else {
        None
    };
    let authority = local.filter(|a| a.is_member(peer)).map(|a| (*a).clone());
    Ok(Envelope {
        version: 1,
        authority,
        migration: hub
            .migration
            .as_ref()
            .filter(|(p, _)| p.genesis.members.iter().any(|k| k == peer))
            .map(|(p, _)| p.clone()),
        request: hub
            .outgoing
            .as_ref()
            .filter(|r| r.peer == peer && r.deadline > Instant::now())
            .map(|r| r.request.clone()),
        decision: hub.incoming.get(peer).and_then(|r| r.decision.clone()),
        legacy_roster,
    })
}
pub(crate) async fn ingest(
    db: &Database,
    store: &TrustStore,
    hub: &mut Hub,
    peer: &str,
    envelope: &Envelope,
) -> Result<(), String> {
    hub.expire();
    let local = load(db, store).await?;
    if let (Some(local), Some(remote)) = (&local, &envelope.authority) {
        if local.genesis.group == remote.genesis.group {
            let merged = local.merge(remote)?;
            if serde_json::to_vec(&merged).map_err(|_| invalid())?
                != serde_json::to_vec(local.as_ref()).map_err(|_| invalid())?
            {
                let mut tx = db.pool.begin().await.map_err(journal::sql)?;
                save(&mut tx, store, &merged).await?;
                tx.commit().await.map_err(journal::sql)?;
            }
        }
    }
    if local.is_none() {
        if let Some(roster) = &envelope.legacy_roster {
            if roster.group == journal::space(db).await?
                && required_members(db, store).await?.iter().any(|k| k == peer)
            {
                let union: BTreeSet<String> = hub
                    .known_members
                    .iter()
                    .cloned()
                    .chain(roster.members.iter().cloned())
                    .collect();
                if union.len() > MAX_MEMBERS {
                    return Err(invalid());
                }
                hub.known_members = union;
            }
        }
        if let Some(proposal) = &envelope.migration {
            check_roster(db, store, proposal).await?;
            if !proposal.genesis.members.iter().any(|k| k == peer) {
                return Err(invalid());
            }
            if let Some((current, _)) = &mut hub.migration {
                current.merge(proposal)?;
            } else {
                hub.migration = Some((
                    proposal.clone(),
                    Instant::now() + Duration::from_secs(TTL_SECS),
                ));
            }
        }
        if hub.migration.is_none() {
            if let Some(remote) = &envelope.authority {
                if remote.genesis.legacy && remote.genesis.group == journal::space(db).await? {
                    let proposal = Proposal {
                        genesis: remote.genesis.clone(),
                        approvals: remote.approvals.clone(),
                    };
                    check_roster(db, store, &proposal).await?;
                    hub.migration =
                        Some((proposal, Instant::now() + Duration::from_secs(TTL_SECS)));
                }
            }
        }
        if let (Some((proposal, _)), Some(remote)) = (&mut hub.migration, &envelope.authority) {
            if proposal.genesis == remote.genesis {
                proposal.merge(&Proposal {
                    genesis: remote.genesis.clone(),
                    approvals: remote.approvals.clone(),
                })?;
            }
        }
        finalize_migration(db, store, hub).await?;
    }
    if let Some(request) = &envelope.request {
        match hub.incoming.get(peer) {
            Some(pending)
                if pending.request.id != request.id || pending.request.group != request.group =>
            {
                return Err("Une demande de cet appareil est déjà en cours".into())
            }
            Some(_) => {}
            None => {
                if hub.incoming.len() >= MAX_MEMBERS {
                    return Err("Trop de demandes simultanées".into());
                }
                let authority = load(db, store).await?;
                let allowed = authority
                    .as_ref()
                    .is_some_and(|a| a.genesis.group == request.group);
                hub.incoming.insert(
                    peer.into(),
                    Incoming {
                        request: request.clone(),
                        deadline: Instant::now() + Duration::from_secs(TTL_SECS),
                        decision: if allowed {
                            None
                        } else {
                            Some(Decision {
                                request: request.clone(),
                                accepted: false,
                                authority: None,
                            })
                        },
                    },
                );
            }
        }
    }
    if let (Some(pending), Some(decision)) = (&hub.outgoing, &envelope.decision) {
        if pending.peer == peer
            && pending.request.id == decision.request.id
            && pending.request.group == decision.request.group
            && pending.deadline > Instant::now()
        {
            if let Some(authority) = &decision.authority {
                hub.receipt(peer, authority)?;
                let own = store.device_verifying_key_b64()?;
                if !authority.is_member(&own)
                    || !authority
                        .members
                        .iter()
                        .any(|c| c.claim.subject == own && c.claim.request == pending.request.id)
                {
                    return Err(invalid());
                }
            }
            hub.outgoing.as_mut().ok_or_else(invalid)?.decision = Some(decision.clone());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pending_request_cannot_be_replaced_replayed_after_cancel_or_extended_by_retry() {
        let mut hub = Hub::default();
        hub.start_join(
            "paired-key".into(),
            "11111111-1111-4111-8111-111111111111".into(),
        )
        .unwrap();
        let old = hub.outgoing.as_ref().unwrap().request.id.clone();
        let deadline = hub.outgoing.as_ref().unwrap().deadline;
        assert!(hub
            .start_join(
                "paired-key".into(),
                "11111111-1111-4111-8111-111111111111".into()
            )
            .is_err());
        assert_eq!(hub.outgoing.as_ref().unwrap().deadline, deadline);
        hub.outgoing = None;
        hub.start_join(
            "paired-key".into(),
            "11111111-1111-4111-8111-111111111111".into(),
        )
        .unwrap();
        assert_ne!(hub.outgoing.as_ref().unwrap().request.id, old);
        hub.outgoing.as_mut().unwrap().deadline = Instant::now() - Duration::from_secs(1);
        hub.start_join(
            "paired-key".into(),
            "11111111-1111-4111-8111-111111111111".into(),
        )
        .unwrap();
    }
    #[test]
    fn control_envelope_rejects_wrong_version_type_unknown_fields_and_oversized_input() {
        assert!(extract(r#"{"fluxlock_group_v1":{"version":2,"authority":null,"migration":null,"request":null,"decision":null}}"#).is_err());
        assert!(extract(r#"{"fluxlock_group_v1":{"version":1,"authority":null,"migration":null,"request":null,"decision":null,"url":"https://example.invalid"}}"#).is_err());
        assert!(extract(r#"{"fluxlock_group_v1":"bad"}"#).is_err());
        assert!(extract(&"x".repeat(crate::transfer::protocol::MAX_MESSAGE_SIZE + 1)).is_err());
        assert!(extract(r#"{"peers":{},"signer_verifying_key":"legacy"}"#)
            .unwrap()
            .is_none());
    }
}
