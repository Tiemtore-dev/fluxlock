//! Explicit decisions, protected by the ordinary vault/session lifecycle.
use super::{flow::*, *};
use crate::{vault::VaultContext, AppState};
use std::time::{Duration, Instant};
use tauri::State;

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Action {
    Create,
    ProposeCreator { creator: String },
    ApproveCreator,
    Cancel,
    RequestJoin { group: String, peer: String },
    DecideJoin { peer: String, accept: bool },
    AcceptJoin,
    SetAdmin { peer: String, admin: bool },
    Revoke { peer: String },
}
#[derive(Serialize)]
pub(crate) struct MemberView {
    pub key: String,
    pub name: String,
    pub role: String,
    pub paired: bool,
}
#[derive(Serialize)]
pub(crate) struct RequestView {
    pub peer: String,
    pub name: String,
    pub group: String,
    pub expires_in: u64,
}
#[derive(Serialize)]
pub(crate) struct JoinView {
    pub peer: String,
    pub name: String,
    pub group: String,
    pub phase: String,
    pub creator: Option<String>,
    pub expires_in: u64,
}
#[derive(Serialize)]
pub(crate) struct MigrationView {
    pub creator: String,
    pub members: Vec<MemberView>,
    pub approved: Vec<String>,
    pub own_approved: bool,
    pub expires_in: u64,
}
#[derive(Serialize)]
pub(crate) struct GroupStatus {
    pub group: String,
    pub governed: bool,
    pub own_key: String,
    pub role: String,
    pub creator: Option<String>,
    pub can_create: bool,
    pub members: Vec<MemberView>,
    pub incoming: Vec<RequestView>,
    pub join: Option<JoinView>,
    pub migration: Option<MigrationView>,
    pub notice: Option<String>,
}
async fn database(state: &AppState) -> Result<Database, String> {
    let db = state.db.lock().await;
    Ok(Database {
        pool: db.as_ref().ok_or("Coffre indisponible")?.pool.clone(),
    })
}
fn paired(store: &TrustStore, peer: &str) -> Result<(), String> {
    if !store
        .list_sync_devices()
        .iter()
        .any(|d| d.verifying_key == peer)
    {
        return Err("Appareil non appairé".into());
    }
    Ok(())
}
async fn persist(db: &Database, store: &TrustStore, authority: &Authority) -> Result<(), String> {
    let mut tx = db.pool.begin().await.map_err(journal::sql)?;
    save(&mut tx, store, authority).await?;
    tx.commit().await.map_err(journal::sql)
}
#[tauri::command]
pub(crate) async fn group_status(
    state: State<'_, AppState>,
    context: VaultContext,
) -> Result<GroupStatus, String> {
    status_service(state.inner(), context).await
}
pub(crate) async fn status_service(
    state: &AppState,
    context: VaultContext,
) -> Result<GroupStatus, String> {
    let _guard = crate::vault::access(state, &context).await?;
    let db = database(state).await?;
    let manager = state.transfer_manager.lock().await;
    let tm = manager.as_ref().ok_or("Transferts indisponibles")?;
    let store = tm.trust_store.lock().await;
    let own = store.device_verifying_key_b64()?;
    let authority = load(&db, &store).await?;
    let mut hub = tm.group.lock().await;
    hub.expire();
    let devices = store.list_sync_devices();
    let name = |key: &str| {
        if key == own {
            tm.peer_name.clone()
        } else {
            devices
                .iter()
                .find(|d| d.verifying_key == key)
                .map(|d| d.name.clone())
                .unwrap_or_else(|| "Appareil du groupe".into())
        }
    };
    let member = |key: &str, role: String| MemberView {
        key: key.into(),
        name: name(key),
        role,
        paired: devices.iter().any(|d| d.verifying_key == key),
    };
    let role = |a: &Authority, k: &str| {
        if k == a.genesis.creator {
            "creator"
        } else if !a.is_member(k) {
            "revoked"
        } else if a.admin_grant(k).is_some() {
            "admin"
        } else {
            "member"
        }
        .to_string()
    };
    let members = if let Some(a) = &authority {
        a.member_keys()
            .iter()
            .map(|k| member(k, role(a, k)))
            .collect()
    } else {
        required_members(&db, &store)
            .await?
            .iter()
            .map(|k| member(k, "legacy".into()))
            .collect()
    };
    let incoming = hub
        .incoming
        .iter()
        .filter(|(_, r)| r.decision.is_none())
        .map(|(p, r)| RequestView {
            peer: p.clone(),
            name: name(p),
            group: r.request.group.clone(),
            expires_in: r
                .deadline
                .saturating_duration_since(Instant::now())
                .as_secs(),
        })
        .collect();
    let join = hub.outgoing.as_ref().map(|r| JoinView {
        peer: r.peer.clone(),
        name: name(&r.peer),
        group: r.request.group.clone(),
        phase: if r.deadline <= Instant::now() {
            "expired"
        } else {
            match &r.decision {
                None => "waiting",
                Some(d) if d.accepted => "approved",
                Some(_) => "denied",
            }
        }
        .into(),
        creator: r
            .decision
            .as_ref()
            .and_then(|d| d.authority.as_ref())
            .map(|a| a.genesis.creator.clone()),
        expires_in: r
            .deadline
            .saturating_duration_since(Instant::now())
            .as_secs(),
    });
    let migration = hub.migration.as_ref().map(|(p, d)| MigrationView {
        creator: p.genesis.creator.clone(),
        members: p
            .genesis
            .members
            .iter()
            .map(|k| member(k, "legacy".into()))
            .collect(),
        approved: p.approvals.iter().map(|a| a.signer.clone()).collect(),
        own_approved: hub.local_approval.as_deref() == p.genesis.fingerprint().ok().as_deref(),
        expires_in: d.saturating_duration_since(Instant::now()).as_secs(),
    });
    Ok(GroupStatus {
        group: journal::space(&db).await?,
        governed: authority.is_some(),
        own_key: own.clone(),
        role: authority
            .as_ref()
            .map(|a| role(a, &own))
            .unwrap_or_else(|| "legacy".into()),
        creator: authority.as_ref().map(|a| a.genesis.creator.clone()),
        can_create: !sqlx::query_scalar::<_, bool>(journal::SPACE_STARTED_QUERY)
            .fetch_one(&db.pool)
            .await
            .map_err(journal::sql)?,
        members,
        incoming,
        join,
        migration,
        notice: hub.notice.clone(),
    })
}
#[tauri::command]
pub(crate) async fn group_action(
    action: Action,
    state: State<'_, AppState>,
    context: VaultContext,
) -> Result<(), String> {
    action_service(action, state.inner(), context).await
}
pub(crate) async fn action_service(
    action: Action,
    state: &AppState,
    context: VaultContext,
) -> Result<(), String> {
    let _guard = crate::vault::access(state, &context).await?;
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Coffre en lecture seule".into());
    }
    if !matches!(
        &action,
        Action::Create | Action::Cancel | Action::SetAdmin { .. } | Action::Revoke { .. }
    ) && *state.isolation_mode.lock().await
    {
        return Err("Le mode isolation empêche les demandes de groupe".into());
    }
    let db = database(state).await?;
    let manager = state.transfer_manager.lock().await;
    let tm = manager.as_ref().ok_or("Transferts indisponibles")?;
    let mut store = tm.trust_store.lock().await;
    let own = store.device_verifying_key_b64()?;
    let current = load(&db, &store).await?;
    let mut hub = tm.group.lock().await;
    hub.expire();
    let mut wake = false;
    match action {
        Action::Create => {
            if current.is_some()
                || sqlx::query_scalar::<_, bool>(journal::SPACE_STARTED_QUERY)
                    .fetch_one(&db.pool)
                    .await
                    .map_err(journal::sql)?
            {
                return Err(
                    "Ce groupe existe déjà : utilisez la désignation approuvée par ses membres"
                        .into(),
                );
            }
            let authority = Authority::create(journal::space(&db).await?, &store)?;
            persist(&db, &store, &authority).await?;
            hub.notice =
                Some("Groupe créé. Cet appareil en est le créateur et administrateur.".into());
        }
        Action::ProposeCreator { creator } => {
            if current.is_some() || hub.migration.is_some() {
                return Err("Une autorité ou désignation existe déjà".into());
            }
            let mut members = required_members(&db, &store).await?;
            members.extend(hub.known_members.iter().cloned());
            members.sort();
            members.dedup();
            if !members.contains(&creator) || members.len() > MAX_MEMBERS {
                return Err(
                    "Le créateur doit être un appareil déjà membre du roster vérifié".into(),
                );
            }
            let genesis = Genesis {
                version: 1,
                group: journal::space(&db).await?,
                creator,
                members,
                legacy: true,
                nonce: uuid::Uuid::new_v4().to_string(),
            };
            let approval = genesis.approve(&store)?;
            hub.local_approval = Some(genesis.fingerprint()?);
            hub.migration = Some((
                Proposal {
                    genesis,
                    approvals: vec![approval],
                },
                Instant::now() + Duration::from_secs(TTL_SECS),
            ));
            finalize_migration(&db, &store, &mut hub).await?;
            wake = true;
        }
        Action::ApproveCreator => {
            if current.is_some() {
                return Err("Ce groupe possède déjà une autorité".into());
            }
            let known = hub.known_members.clone();
            let (proposal, deadline) = hub.migration.as_mut().ok_or("Aucune désignation reçue")?;
            if *deadline <= Instant::now() {
                return Err("Désignation expirée".into());
            }
            check_roster(&db, &store, proposal).await?;
            if known.iter().any(|k| !proposal.genesis.members.contains(k)) {
                return Err(
                    "Le roster omet un appareil recensé ; recommencez la désignation".into(),
                );
            }
            if !proposal.approvals.iter().any(|a| a.signer == own) {
                proposal.approvals.push(proposal.genesis.approve(&store)?);
            }
            proposal.approvals.sort_by(|a, b| a.signer.cmp(&b.signer));
            let approved = proposal.genesis.fingerprint()?;
            hub.local_approval = Some(approved);
            finalize_migration(&db, &store, &mut hub).await?;
            wake = true;
        }
        Action::Cancel => {
            hub.outgoing = None;
            hub.migration = None;
            hub.local_approval = None;
            hub.notice = Some(
                "Demande locale annulée. Aucune adhésion ne sera appliquée sur cet appareil."
                    .into(),
            );
        }
        Action::RequestJoin { group, peer } => {
            let group = group.trim();
            if current.is_some()
                || sqlx::query_scalar::<_, bool>(journal::SPACE_STARTED_QUERY)
                    .fetch_one(&db.pool)
                    .await
                    .map_err(journal::sql)?
            {
                return Err("Ce coffre participe déjà à un groupe ; son historique ne peut pas être déplacé".into());
            }
            paired(&store, &peer)?;
            if journal::space(&db).await? == group {
                return Err("Cet identifiant correspond à l’espace local".into());
            }
            hub.start_join(peer, group.into())?;
            wake = true;
        }
        Action::DecideJoin { peer, accept } => {
            paired(&store, &peer)?;
            let authority = current
                .as_ref()
                .ok_or("Désignez d’abord le créateur du groupe")?;
            if authority.admin_grant(&own).is_none() {
                return Err("Seul un administrateur peut décider d’une adhésion".into());
            }
            let pending = hub
                .incoming
                .get(&peer)
                .ok_or("Demande absente ou expirée")?;
            if pending.deadline <= Instant::now()
                || pending.request.group != authority.genesis.group
                || pending.decision.is_some()
            {
                return Err("Demande expirée ou déjà traitée".into());
            }
            let request = pending.request.clone();
            let admitted = if accept {
                let mut next = (**authority).clone();
                next.admit(&store, &peer, &request.id)?;
                persist(&db, &store, &next).await?;
                Some(next)
            } else {
                None
            };
            hub.incoming.get_mut(&peer).ok_or_else(invalid)?.decision = Some(Decision {
                request,
                accepted: accept,
                authority: admitted,
            });
            wake = true;
        }
        Action::AcceptJoin => {
            let pending = hub.outgoing.as_ref().ok_or("Aucune demande en cours")?;
            if pending.deadline <= Instant::now() {
                return Err("La demande a expiré ; recommencez".into());
            }
            paired(&store, &pending.peer)?;
            let decision = pending
                .decision
                .as_ref()
                .filter(|d| d.accepted)
                .ok_or("Attendez l’approbation d’un administrateur")?;
            let authority = decision.authority.as_ref().ok_or_else(invalid)?;
            authority.validate()?;
            hub.receipt(&pending.peer, authority)?;
            if !authority.is_member(&own)
                || !authority
                    .members
                    .iter()
                    .any(|c| c.claim.subject == own && c.claim.request == pending.request.id)
            {
                return Err(invalid());
            }
            if let Some(current) = &current {
                if current.genesis != authority.genesis {
                    return Err("Ce coffre appartient déjà à un autre groupe".into());
                }
            }
            let mut tx = db.pool.begin().await.map_err(journal::sql)?;
            journal::join_space_in_transaction(&mut tx, &authority.genesis.group).await?;
            save(&mut tx, &store, authority).await?;
            if pending.deadline <= Instant::now() {
                return Err("La demande a expiré ; aucune adhésion appliquée".into());
            }
            tx.commit().await.map_err(journal::sql)?;
            hub.outgoing = None;
            hub.notice = Some(
                "Adhésion validée. Autorisez séparément le contenu avec les appareils choisis."
                    .into(),
            );
            wake = true;
        }
        Action::SetAdmin { peer, admin } => {
            let mut authority = (**current.as_ref().ok_or("Groupe non administré")?).clone();
            authority.set_admin(&store, &peer, admin)?;
            persist(&db, &store, &authority).await?;
            wake = true;
        }
        Action::Revoke { peer } => {
            let mut authority = (**current.as_ref().ok_or("Groupe non administré")?).clone();
            authority.revoke(&store, &peer)?;
            persist(&db, &store, &authority).await?;
            wake = true;
        }
    }
    drop(hub);
    if wake && !store.list_sync_devices().is_empty() && !*state.isolation_mode.lock().await {
        store.set_sync_enabled(true)?;
        drop(store);
        tm.discovery.start_mdns_discovery().await?;
        tm.start_registry_sync(state).await?;
        *tm.visible.lock().await = true;
        tm.discovery.notify_sync();
    }
    Ok(())
}
