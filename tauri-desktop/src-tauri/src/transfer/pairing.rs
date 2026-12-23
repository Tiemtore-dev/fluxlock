//! Explicit mutual consent and proof of device-key possession on the existing
//! PAKE/hybrid session. Neither a manual code nor a decoded QR commits a peer.
#[cfg(test)]
use super::trust_store::TrustStore;
use super::{commands, protocol::TransferMessage, TransferState};
use crate::{vault::VaultContext, AppState};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use tauri::State;

#[derive(Clone)]
pub(crate) struct Pending {
    pub(super) protocol: commands::PairingProtocol,
    pub initiator: bool,
    pub own_name: String,
    pub own_key: String,
    pub peer_name: String,
    pub peer_key: String,
    pub registry: String,
    pub binding: [u8; 32],
    pub deadline: tokio::time::Instant,
}
impl Pending {
    fn proof(&self, sender_initiator: bool) -> Result<Vec<u8>, String> {
        let (a_name, a_key, b_name, b_key) = if self.initiator {
            (
                &self.own_name,
                &self.own_key,
                &self.peer_name,
                &self.peer_key,
            )
        } else {
            (
                &self.peer_name,
                &self.peer_key,
                &self.own_name,
                &self.own_key,
            )
        };
        serde_json::to_vec(&(
            "fluxlock/pair/explicit-consent/v1",
            sender_initiator,
            a_name,
            a_key,
            b_name,
            b_key,
            self.binding,
        ))
        .map_err(|_| "Contexte d’appairage invalide".into())
    }
    fn verify(&self, key: &str, signature: &str) -> Result<(), String> {
        if key != self.peer_key || signature.len() > 8192 {
            return Err("Identité d’appairage différente de celle confirmée".into());
        }
        let der = super::trust_store::decode_sync_key(key)?;
        let signature = B64
            .decode(signature)
            .map_err(|_| "Signature d’appairage invalide")?;
        if !secure_vault_crypto::verify_ml_dsa(&der, &self.proof(!self.initiator)?, &signature)
            .map_err(|_| "Signature d’appairage invalide")?
        {
            return Err("Preuve de possession de l’identité refusée".into());
        }
        Ok(())
    }
}
#[tauri::command]
pub(crate) async fn transfer_confirm_pairing(
    pairing_id: String,
    confirmed: bool,
    state: State<'_, AppState>,
    context: VaultContext,
) -> Result<bool, String> {
    confirm_service(pairing_id, confirmed, state.inner(), context).await
}
pub(crate) async fn confirm_service(
    id: String,
    confirmed: bool,
    state: &AppState,
    context: VaultContext,
) -> Result<bool, String> {
    let _life = crate::vault::access(state, &context).await?;
    if *state.isolation_mode.lock().await {
        return Err("Appairage bloqué en mode isolation".into());
    }
    let (pending, mut connection, mut session, store) = {
        let manager = state.transfer_manager.lock().await;
        let tm = manager.as_ref().ok_or("Transferts indisponibles")?;
        let pending = tm
            .pending_pairings
            .lock()
            .await
            .get(&id)
            .cloned()
            .ok_or("Appairage absent ou déjà traité")?;
        if pending.deadline <= tokio::time::Instant::now() {
            return Err("L’appairage a expiré".into());
        }
        let connection = tm
            .active_connections
            .lock()
            .await
            .remove(&id)
            .ok_or("Appairage déjà en cours de confirmation")?;
        let session = tm
            .active_sessions
            .lock()
            .await
            .remove(&id)
            .ok_or("Session d’appairage absente")?;
        (pending, connection, session, tm.trust_store.clone())
    };
    let result: Result<bool, String> = async {
        if !confirmed {
            return Ok(false);
        }
        let proof = {
            let store = store.lock().await;
            store.sign_group_control(&pending.proof(pending.initiator)?)?
        };
        let io = async {
            session
                .send_message(
                    &mut connection.stream,
                    &TransferMessage::SafetyNumberConfirm { confirmed: true },
                )
                .await?;
            session
                .send_message(
                    &mut connection.stream,
                    &TransferMessage::RegistrySyncProof {
                        verifying_key_b64: pending.own_key.clone(),
                        signature: proof,
                    },
                )
                .await?;
            if !matches!(
                session.recv_message(&mut connection.stream).await?,
                TransferMessage::SafetyNumberConfirm { confirmed: true }
            ) {
                return Err("L’autre appareil n’a pas confirmé l’appairage".into());
            }
            let TransferMessage::RegistrySyncProof {
                verifying_key_b64,
                signature,
            } = session.recv_message(&mut connection.stream).await?
            else {
                return Err("Preuve d’identité attendue".into());
            };
            pending.verify(&verifying_key_b64, &signature)?;
            Ok::<_, String>(())
        };
        tokio::time::timeout_at(
            pending.deadline,
            commands::transfer_io(state, &context, &id, io),
        )
        .await
        .map_err(|_| "L’appairage a expiré")??;
        {
            let mut store = store.lock().await;
            if pending.deadline <= tokio::time::Instant::now() {
                return Err("L’appairage a expiré".into());
            }
            crate::vault::check_context(state, &context, true).await?;
            if *state.isolation_mode.lock().await {
                return Err("Appairage annulé en mode isolation".into());
            }
            commands::finish_pairing(
                &mut store,
                pending.protocol,
                &pending.peer_name,
                &pending.peer_key,
                &pending.registry,
            )?;
        }
        let receipt = async {
            session
                .send_message(&mut connection.stream, &TransferMessage::TransferComplete)
                .await?;
            if !matches!(
                session.recv_message(&mut connection.stream).await?,
                TransferMessage::TransferComplete
            ) {
                return Err("Accusé d’appairage absent".into());
            }
            Ok::<_, String>(())
        };
        tokio::time::timeout_at(
            pending.deadline,
            commands::transfer_io(state, &context, &id, receipt),
        )
        .await
        .map_err(|_| "Accusé d’appairage expiré")??;
        Ok(true)
    }
    .await;
    let manager = state.transfer_manager.lock().await;
    if let Some(tm) = manager.as_ref() {
        tm.pending_pairings.lock().await.remove(&id);
        if let Some(info) = tm.active_transfers.lock().await.get_mut(&id) {
            info.state = match &result {
                Ok(true) => TransferState::Completed,
                Ok(false) => TransferState::Failed {
                    reason: "Appairage refusé".into(),
                },
                Err(e) => TransferState::Failed { reason: e.clone() },
            };
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    async fn device(name: &str) -> (tempfile::TempDir, AppState, VaultContext) {
        let dir = tempfile::tempdir().unwrap();
        let state = crate::vault::tests::state();
        crate::vault::initialize(&state, dir.path()).await.unwrap();
        let result = crate::vault::create(
            &state,
            crate::vault::CreateVaultRequest {
                name: name.into(),
                username: "synthetic".into(),
                email: "fixture@example.test".into(),
                password: "synthetic pairing confirmation master".into(),
            },
        )
        .await
        .unwrap();
        *state.isolation_mode.lock().await = false;
        (
            dir,
            state,
            VaultContext {
                vault_id: result.vault.id,
                token: result.auth.token,
            },
        )
    }
    async fn count(state: &AppState) -> usize {
        state
            .transfer_manager
            .lock()
            .await
            .as_ref()
            .unwrap()
            .trust_store
            .lock()
            .await
            .list_sync_devices()
            .len()
    }
    #[tokio::test]
    async fn two_real_devices_commit_only_after_both_users_confirm_and_both_keys_prove_possession()
    {
        let (_da, a, ca) = device("pair a").await;
        let (_db, b, cb) = device("pair b").await;
        let offer = commands::transfer_start_sync_pairing_service(false, &a, ca.clone())
            .await
            .unwrap();
        let joined = commands::transfer_join_sync_pairing_service(
            format!("{}@127.0.0.1:{}", offer.wormhole_code, offer.local_port),
            &b,
            cb.clone(),
        )
        .await
        .unwrap();
        assert!(joined.pending);
        assert!(!joined.success);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if a.transfer_manager
                    .lock()
                    .await
                    .as_ref()
                    .unwrap()
                    .pending_pairings
                    .lock()
                    .await
                    .contains_key(&offer.pairing_id)
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(count(&a).await, 0);
        assert_eq!(count(&b).await, 0);
        let first = confirm_service(offer.pairing_id, true, &a, ca);
        tokio::pin!(first);
        tokio::select! {outcome=&mut first=>panic!("one-sided consent cannot finish: {outcome:?}"),_=tokio::time::sleep(std::time::Duration::from_millis(50))=>{}}
        assert_eq!(count(&a).await, 0);
        assert_eq!(count(&b).await, 0);
        let (left, right) =
            tokio::join!(&mut first, confirm_service(joined.pairing_id, true, &b, cb));
        assert_eq!(left.unwrap(), true);
        assert_eq!(right.unwrap(), true);
        assert_eq!(count(&a).await, 1);
        assert_eq!(count(&b).await, 1);
        crate::commands::session::lock_session(&a).await;
        crate::commands::session::lock_session(&b).await;
    }

    #[tokio::test]
    async fn visual_pairing_uses_the_same_pake_engine_and_keeps_both_confirmations() {
        let (_da, a, ca) = device("qr a").await;
        let (_db, b, cb) = device("qr b").await;
        let offer = commands::transfer_start_sync_pairing_service(false, &a, ca.clone())
            .await
            .unwrap();
        let payload = {
            let manager = a.transfer_manager.lock().await;
            let tm = manager.as_ref().unwrap();
            let visual = tm.visual.lock().await;
            super::super::visual::Payload::parse(
                &serde_json::to_string(&visual.offers[&offer.pairing_id].payload).unwrap(),
            )
            .unwrap()
        };
        let joined = commands::transfer_join_sync_pairing_bound(
            format!("{}@127.0.0.1:{}", payload.code, offer.local_port),
            &b,
            cb.clone(),
            Some(payload.binding.clone()),
        )
        .await
        .unwrap();
        assert!(joined.pending && !joined.success);
        assert_eq!(count(&a).await, 0);
        assert_eq!(count(&b).await, 0);
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                if a.transfer_manager
                    .lock()
                    .await
                    .as_ref()
                    .unwrap()
                    .pending_pairings
                    .lock()
                    .await
                    .contains_key(&offer.pairing_id)
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let (left, right) = tokio::join!(
            confirm_service(offer.pairing_id, true, &a, ca),
            confirm_service(joined.pairing_id, true, &b, cb)
        );
        assert!(left.unwrap() && right.unwrap());
        assert_eq!(count(&a).await, 1);
        assert_eq!(count(&b).await, 1);
        crate::commands::session::lock_session(&a).await;
        crate::commands::session::lock_session(&b).await;
    }

    #[tokio::test]
    async fn expiry_refusal_and_vault_lock_release_sessions_without_committing_an_identity() {
        for mode in ["expiry", "refusal", "lock"] {
            let (_da, a, ca) = device("negative a").await;
            let (_db, b, cb) = device("negative b").await;
            let offer = commands::transfer_start_sync_pairing_service(false, &a, ca.clone())
                .await
                .unwrap();
            let joined = commands::transfer_join_sync_pairing_service(
                format!("{}@127.0.0.1:{}", offer.wormhole_code, offer.local_port),
                &b,
                cb.clone(),
            )
            .await
            .unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                loop {
                    if a.transfer_manager
                        .lock()
                        .await
                        .as_ref()
                        .unwrap()
                        .pending_pairings
                        .lock()
                        .await
                        .contains_key(&offer.pairing_id)
                    {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            match mode {
                "expiry" => {
                    let manager = a.transfer_manager.lock().await;
                    let tm = manager.as_ref().unwrap();
                    let past = tokio::time::Instant::now() - std::time::Duration::from_secs(1);
                    tm.pending_pairings
                        .lock()
                        .await
                        .get_mut(&offer.pairing_id)
                        .unwrap()
                        .deadline = past;
                    Expiry::new(tm).arm(offer.pairing_id.clone(), past);
                    drop(manager);
                    tokio::time::timeout(std::time::Duration::from_secs(2), async {
                        loop {
                            if !a
                                .transfer_manager
                                .lock()
                                .await
                                .as_ref()
                                .unwrap()
                                .pending_pairings
                                .lock()
                                .await
                                .contains_key(&offer.pairing_id)
                            {
                                break;
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                        }
                    })
                    .await
                    .unwrap();
                    assert!(a
                        .transfer_manager
                        .lock()
                        .await
                        .as_ref()
                        .unwrap()
                        .active_sessions
                        .lock()
                        .await
                        .is_empty());
                    assert!(
                        confirm_service(offer.pairing_id.clone(), true, &a, ca.clone())
                            .await
                            .is_err()
                    );
                }
                "refusal" => {
                    assert!(
                        !confirm_service(offer.pairing_id.clone(), false, &a, ca.clone())
                            .await
                            .unwrap()
                    );
                    assert!(
                        confirm_service(joined.pairing_id.clone(), true, &b, cb.clone())
                            .await
                            .is_err()
                    );
                }
                _ => {
                    crate::commands::session::lock_session(&b).await;
                    assert!(
                        confirm_service(offer.pairing_id.clone(), true, &a, ca.clone())
                            .await
                            .is_err()
                    );
                }
            }
            assert_eq!(count(&a).await, 0);
            assert_eq!(count(&b).await, 0);
            crate::commands::session::lock_session(&a).await;
            crate::commands::session::lock_session(&b).await;
        }
    }

    #[tokio::test]
    async fn negotiation_yields_to_vault_lock_before_any_transfer_id_exists() {
        for pairing in [false, true] {
            let (_dir, state, context) = device("stalled negotiation").await;
            let listener = super::super::transport::TransportListener::bind(0)
                .await
                .unwrap();
            let port = listener.local_port;
            let (accepted, ready) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let connection = listener.accept().await.unwrap();
                let _ = accepted.send(());
                std::future::pending::<()>().await;
                drop(connection);
            });
            let code = super::super::handshake::generate_wormhole_code();
            let receive = async {
                if pairing {
                    commands::transfer_join_sync_pairing_service(
                        format!("{code}@127.0.0.1:{port}"),
                        &state,
                        context.clone(),
                    )
                    .await
                    .map(|_| ())
                } else {
                    commands::transfer_connect_service(
                        commands::ConnectRequest {
                            wormhole_code: code,
                            peer_addr: Some("127.0.0.1".into()),
                            peer_port: Some(port),
                        },
                        &state,
                        context.clone(),
                        None,
                    )
                    .await
                    .map(|_| ())
                }
            };
            let lock = async {
                ready.await.unwrap();
                crate::commands::session::lock_session(&state).await;
            };
            let result = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                tokio::join!(receive, lock)
            })
            .await;
            server.abort();
            let _ = server.await;
            let (received, ()) =
                result.expect("A stalled initial handshake must not delay vault lock");
            assert!(received.is_err());
            assert!(state.vault_session.lock().await.is_none());
        }
    }
    #[test]
    fn proofs_bind_both_identities_names_roles_and_actual_tls_connection() {
        let da = tempfile::tempdir().unwrap();
        let db = tempfile::tempdir().unwrap();
        let mut a = TrustStore::load(da.path()).unwrap();
        let mut b = TrustStore::load(db.path()).unwrap();
        a.unlock(&crate::secure_key::SecureKey::from_slice(&[31; 32]))
            .unwrap();
        b.unlock(&crate::secure_key::SecureKey::from_slice(&[32; 32]))
            .unwrap();
        let ak = a.device_verifying_key_b64().unwrap();
        let bk = b.device_verifying_key_b64().unwrap();
        let mut pending = Pending {
            protocol: commands::PairingProtocol::SignedRegistry,
            initiator: true,
            own_name: "a".into(),
            own_key: ak,
            peer_name: "b".into(),
            peer_key: bk.clone(),
            registry: String::new(),
            binding: [4; 32],
            deadline: tokio::time::Instant::now(),
        };
        let signature = b
            .sign_group_control(&pending.proof(false).unwrap())
            .unwrap();
        assert!(pending.verify(&bk, &signature).is_ok());
        pending.binding[0] = 5;
        assert!(pending.verify(&bk, &signature).is_err());
        pending.binding[0] = 4;
        pending.peer_name = "substitution".into();
        assert!(pending.verify(&bk, &signature).is_err());
        pending.peer_name = "b".into();
        let reflected = b.sign_group_control(&pending.proof(true).unwrap()).unwrap();
        assert!(pending.verify(&bk, &reflected).is_err());
    }
}

/// Release an unconfirmed session at the issuer's monotonic deadline, even if
/// the user never polls or clicks another button. Lock/cancel removes the marker.
#[derive(Clone)]
pub(crate) struct Expiry {
    pending: std::sync::Arc<tokio::sync::Mutex<std::collections::HashMap<String, Pending>>>,
    connections: std::sync::Arc<
        tokio::sync::Mutex<
            std::collections::HashMap<String, super::transport::TransportConnection>,
        >,
    >,
    sessions: std::sync::Arc<
        tokio::sync::Mutex<std::collections::HashMap<String, super::session::SecureSession>>,
    >,
    transfers:
        std::sync::Arc<tokio::sync::Mutex<std::collections::HashMap<String, super::TransferInfo>>>,
}
impl Expiry {
    pub fn new(tm: &commands::TransferManager) -> Self {
        Self {
            pending: tm.pending_pairings.clone(),
            connections: tm.active_connections.clone(),
            sessions: tm.active_sessions.clone(),
            transfers: tm.active_transfers.clone(),
        }
    }
    pub fn arm(&self, id: String, deadline: tokio::time::Instant) {
        let this = self.clone();
        tokio::spawn(async move {
            loop {
                if !this.pending.lock().await.contains_key(&id) {
                    return;
                }
                if tokio::time::Instant::now() >= deadline {
                    if this.pending.lock().await.remove(&id).is_none() {
                        return;
                    }
                    this.connections.lock().await.remove(&id);
                    this.sessions.lock().await.remove(&id);
                    if let Some(info) = this.transfers.lock().await.get_mut(&id) {
                        info.state = TransferState::Failed {
                            reason: "L’appairage a expiré. Créez un nouveau code.".into(),
                        };
                    }
                    return;
                }
                tokio::time::sleep_until(
                    deadline.min(tokio::time::Instant::now() + std::time::Duration::from_secs(1)),
                )
                .await;
            }
        });
    }
}
