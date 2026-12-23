//! Synthetic vaults, real SQLite, device keys and loopback TLS. No real vault.
use super::commands::{action_service, status_service, Action};
use super::*;
use crate::transfer::{
    discovery::DiscoveredPeer,
    registry_sync::RegistrySync,
    transport::{connect_to_peer, TransportListener},
};
use crate::{vault::VaultContext, AppState};
use std::time::Duration;

struct Device {
    _dir: tempfile::TempDir,
    state: AppState,
    context: VaultContext,
}
impl Device {
    async fn new(name: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = crate::vault::tests::state();
        crate::vault::initialize(&state, dir.path()).await.unwrap();
        let made = crate::vault::create(
            &state,
            crate::vault::CreateVaultRequest {
                name: name.into(),
                username: "synthetic".into(),
                email: "fixture@example.test".into(),
                password: "synthetic group integration master".into(),
            },
        )
        .await
        .unwrap();
        *state.isolation_mode.lock().await = false;
        Self {
            _dir: dir,
            state,
            context: VaultContext {
                vault_id: made.vault.id,
                token: made.auth.token,
            },
        }
    }
    async fn key(&self) -> String {
        status_service(&self.state, self.context.clone())
            .await
            .unwrap()
            .own_key
    }
    async fn group(&self) -> String {
        status_service(&self.state, self.context.clone())
            .await
            .unwrap()
            .group
    }
    async fn act(&self, action: Action) -> Result<(), String> {
        action_service(action, &self.state, self.context.clone()).await
    }
    async fn db(&self) -> Database {
        Database {
            pool: self.state.db.lock().await.as_ref().unwrap().pool.clone(),
        }
    }
    async fn worker(&self) -> RegistrySync {
        let (trust, group, monitor) = {
            let m = self.state.transfer_manager.lock().await;
            let tm = m.as_ref().unwrap();
            (
                tm.trust_store.clone(),
                tm.group.clone(),
                tm.sync_activity.clone(),
            )
        };
        let token = self.state.session_token.lock().await.clone().unwrap();
        RegistrySync {
            trust_store: trust,
            group,
            session_token: self.state.session_token.clone(),
            isolation: self.state.isolation_mode.clone(),
            token,
            content: Some(
                crate::transfer::content_sync::Runtime::new(&self.state, monitor)
                    .await
                    .unwrap(),
            ),
        }
    }
    async fn enable(&self, other: &Self) {
        crate::sync_commands::configure_content_peer_service(
            other.key().await,
            true,
            None,
            &self.state,
            self.context.clone(),
        )
        .await
        .unwrap();
    }
    async fn passwords(&self) -> Vec<crate::database::Password> {
        crate::commands::passwords::get_passwords_service(&self.state, self.context.clone())
            .await
            .unwrap()
    }
    async fn close(&self) {
        crate::commands::session::lock_session(&self.state).await;
    }
}
async fn pair(a: &Device, b: &Device) {
    let ak = a.key().await;
    let bk = b.key().await;
    for (device, key) in [(a, &bk), (b, &ak)] {
        let manager = device.state.transfer_manager.lock().await;
        manager
            .as_ref()
            .unwrap()
            .trust_store
            .lock()
            .await
            .pair_device("Synthetic paired device", key)
            .unwrap();
    }
}
async fn exchange(a: &Device, b: &Device) {
    let left = a.worker().await;
    let right = b.worker().await;
    let listener = TransportListener::bind(0).await.unwrap();
    let peer = DiscoveredPeer {
        name: "loopback synthetic".into(),
        addr: "127.0.0.1".into(),
        port: listener.local_port,
        method: "Direct".into(),
        verified: false,
    };
    let result = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(
            async { left.exchange(listener.accept().await?, true).await },
            async { right.exchange(connect_to_peer(&peer).await?, false).await }
        )
    })
    .await
    .expect("bounded group registry exchange");
    result.expect("authenticated group registry exchange");
}

#[tokio::test]
async fn creator_admin_member_admission_and_content_flow_over_real_tls() {
    let a = Device::new("Creator").await;
    let b = Device::new("Future admin").await;
    let c = Device::new("Future member").await;
    pair(&a, &b).await;
    pair(&b, &c).await;
    a.act(Action::Create).await.unwrap();
    let group = a.group().await;
    let ak = a.key().await;
    let bk = b.key().await;
    let ck = c.key().await;
    assert_eq!(
        status_service(&a.state, a.context.clone())
            .await
            .unwrap()
            .role,
        "creator"
    );
    let original = b.group().await;
    b.act(Action::RequestJoin {
        group: group.clone(),
        peer: ak.clone(),
    })
    .await
    .unwrap();
    exchange(&a, &b).await;
    assert!(b.act(Action::AcceptJoin).await.is_err());
    assert_eq!(b.group().await, original);
    let (first, second) = tokio::join!(
        a.act(Action::DecideJoin {
            peer: bk.clone(),
            accept: true
        }),
        a.act(Action::DecideJoin {
            peer: bk.clone(),
            accept: true
        })
    );
    assert_eq!(
        usize::from(first.is_ok()) + usize::from(second.is_ok()),
        1,
        "one atomic decision per request"
    );
    exchange(&a, &b).await;
    b.act(Action::AcceptJoin).await.unwrap();
    assert_eq!(b.group().await, group);
    assert!(
        b.act(Action::AcceptJoin).await.is_err(),
        "receipt consumed exactly once"
    );
    assert!(b
        .act(Action::SetAdmin {
            peer: bk.clone(),
            admin: true
        })
        .await
        .is_err());
    c.act(Action::RequestJoin {
        group: group.clone(),
        peer: bk.clone(),
    })
    .await
    .unwrap();
    exchange(&b, &c).await;
    assert!(
        b.act(Action::DecideJoin {
            peer: ck.clone(),
            accept: true
        })
        .await
        .is_err(),
        "ordinary member cannot admit"
    );
    a.act(Action::SetAdmin {
        peer: bk.clone(),
        admin: true,
    })
    .await
    .unwrap();
    exchange(&a, &b).await;
    assert_eq!(
        status_service(&b.state, b.context.clone())
            .await
            .unwrap()
            .role,
        "admin"
    );
    b.act(Action::DecideJoin {
        peer: ck.clone(),
        accept: true,
    })
    .await
    .unwrap();
    exchange(&b, &c).await;
    c.act(Action::AcceptJoin).await.unwrap();
    assert_eq!(
        status_service(&c.state, c.context.clone())
            .await
            .unwrap()
            .role,
        "member"
    );
    assert!(c
        .act(Action::SetAdmin {
            peer: ck.clone(),
            admin: true
        })
        .await
        .is_err());
    crate::commands::passwords::create_password_service(
        crate::CreatePasswordRequest {
            title: "Group synthetic record".into(),
            password: "SYNTHETIC-GROUP-CONTENT".into(),
            username: None,
            url: None,
            notes: None,
            category: None,
            totp_secret: None,
        },
        &c.state,
        c.context.clone(),
    )
    .await
    .unwrap();
    exchange(&b, &c).await;
    exchange(&a, &b).await;
    assert!(a.passwords().await.is_empty());
    assert!(
        b.passwords().await.is_empty(),
        "admission is not content consent"
    );
    a.enable(&b).await;
    b.enable(&a).await;
    b.enable(&c).await;
    c.enable(&b).await;
    exchange(&b, &c).await;
    exchange(&a, &b).await;
    let rows = a.passwords().await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].title, "Group synthetic record");
    // C's signed data reached A through B; A never paired directly with C.
    assert!(!a
        .state
        .transfer_manager
        .lock()
        .await
        .as_ref()
        .unwrap()
        .trust_store
        .lock()
        .await
        .list_sync_devices()
        .iter()
        .any(|d| d.verifying_key == ck));
    a.act(Action::Revoke { peer: bk.clone() }).await.unwrap();
    let db = a.db().await;
    let manager = a.state.transfer_manager.lock().await;
    let store = manager.as_ref().unwrap().trust_store.lock().await;
    assert!(journal::authorize_peer(&db, &store, &bk).await.is_err());
    drop(store);
    drop(manager);
    let saved: String = sqlx::query_scalar("SELECT ciphertext FROM sync_group_control WHERE id=1")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert!(!saved.contains(&ak));
    assert!(!saved.contains("SYNTHETIC-GROUP-CONTENT"));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT version FROM sync_schema WHERE id=1")
            .fetch_one(&db.pool)
            .await
            .unwrap(),
        2
    );
    for device in [&a, &b, &c] {
        device.close().await;
    }
}

#[tokio::test]
async fn legacy_creator_requires_explicit_unanimity_and_survives_restart() {
    let a = Device::new("Legacy one").await;
    let b = Device::new("Legacy two").await;
    pair(&a, &b).await;
    let group = a.group().await;
    let ak = a.key().await;
    let bk = b.key().await;
    let db = b.db().await;
    let mut tx = db.pool.begin().await.unwrap();
    journal::join_space_in_transaction(&mut tx, &group)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    for (device, peer) in [(&a, &bk), (&b, &ak)] {
        sqlx::query("INSERT INTO sync_content_peers VALUES(?,1)")
            .bind(peer)
            .execute(&device.db().await.pool)
            .await
            .unwrap();
    }
    a.act(Action::ProposeCreator {
        creator: ak.clone(),
    })
    .await
    .unwrap();
    exchange(&a, &b).await;
    assert!(
        !status_service(&a.state, a.context.clone())
            .await
            .unwrap()
            .governed
    );
    assert!(
        !status_service(&b.state, b.context.clone())
            .await
            .unwrap()
            .governed
    );
    b.act(Action::ApproveCreator).await.unwrap();
    exchange(&a, &b).await;
    assert_eq!(
        status_service(&a.state, a.context.clone())
            .await
            .unwrap()
            .role,
        "creator"
    );
    assert_eq!(
        status_service(&b.state, b.context.clone())
            .await
            .unwrap()
            .role,
        "member"
    );
    a.close().await;
    {
        let _guard = a.state.auth_lifecycle.write().await;
        let response = crate::commands::auth::unlock(
            &a.state,
            &VaultContext {
                vault_id: a.context.vault_id.clone(),
                token: None,
            },
            crate::LoginRequest {
                password: "synthetic group integration master".into(),
            },
        )
        .await
        .unwrap();
        assert!(response.success);
    }
    let context = VaultContext {
        vault_id: a.context.vault_id.clone(),
        token: a.state.session_token.lock().await.clone(),
    };
    let status = status_service(&a.state, context).await.unwrap();
    assert_eq!(status.creator, Some(ak));
    assert!(status.migration.is_none());
    a.close().await;
    b.close().await;
}

#[tokio::test]
async fn replayed_migration_signatures_never_replace_local_consent_after_cancel() {
    let a = Device::new("Legacy approval").await;
    let b = Device::new("Legacy sender").await;
    pair(&a, &b).await;
    let group = a.group().await;
    let ak = a.key().await;
    let bk = b.key().await;
    let mut members = vec![ak.clone(), bk.clone()];
    members.sort();
    let genesis = Genesis {
        version: 1,
        group,
        creator: ak.clone(),
        members,
        legacy: true,
        nonce: uuid::Uuid::new_v4().to_string(),
    };
    let a_worker = a.worker().await;
    let b_worker = b.worker().await;
    let approval_a = genesis
        .approve(&*a_worker.trust_store.lock().await)
        .unwrap();
    let approval_b = genesis
        .approve(&*b_worker.trust_store.lock().await)
        .unwrap();
    let authority = Authority::from_approvals(genesis, vec![approval_a, approval_b]).unwrap();
    let envelope = flow::Envelope {
        version: 1,
        authority: Some(authority),
        migration: None,
        request: None,
        decision: None,
        legacy_roster: None,
    };
    a.act(Action::Cancel).await.unwrap();
    {
        let store = a_worker.trust_store.lock().await;
        let mut hub = a_worker.group.lock().await;
        flow::ingest(&a.db().await, &store, &mut hub, &bk, &envelope)
            .await
            .unwrap();
    }
    let status = status_service(&a.state, a.context.clone()).await.unwrap();
    assert!(!status.governed);
    assert!(!status.migration.unwrap().own_approved);
    a.act(Action::ApproveCreator).await.unwrap();
    assert!(
        status_service(&a.state, a.context.clone())
            .await
            .unwrap()
            .governed
    );
    a.close().await;
    b.close().await;
}

#[tokio::test]
async fn admission_confirmation_rejects_expiry_removed_peer_and_rolls_back_database_failure() {
    let a = Device::new("negative creator").await;
    let b = Device::new("negative candidate").await;
    pair(&a, &b).await;
    a.act(Action::Create).await.unwrap();
    let target = a.group().await;
    let original = b.group().await;
    let ak = a.key().await;
    let bk = b.key().await;
    b.act(Action::RequestJoin {
        group: target.clone(),
        peer: ak.clone(),
    })
    .await
    .unwrap();
    exchange(&a, &b).await;
    a.act(Action::DecideJoin {
        peer: bk,
        accept: true,
    })
    .await
    .unwrap();
    exchange(&a, &b).await;
    let hub = b
        .state
        .transfer_manager
        .lock()
        .await
        .as_ref()
        .unwrap()
        .group
        .clone();
    // Inject independent local failures into one synthetic approved receipt;
    // restore each injected precondition before probing the next boundary.
    let deadline = {
        let mut hub = hub.lock().await;
        let pending = hub.outgoing.as_mut().unwrap();
        let previous = pending.deadline;
        pending.deadline = std::time::Instant::now() - Duration::from_secs(1);
        previous
    };
    assert!(b.act(Action::AcceptJoin).await.is_err());
    assert_eq!(b.group().await, original);
    hub.lock().await.outgoing.as_mut().unwrap().deadline = deadline;
    let db = b.db().await;
    sqlx::query("CREATE TRIGGER synthetic_group_failure BEFORE UPDATE ON sync_group_control BEGIN SELECT RAISE(ABORT,'synthetic group write failure'); END").execute(&db.pool).await.unwrap();
    assert!(b.act(Action::AcceptJoin).await.is_err());
    assert_eq!(b.group().await, original);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT version FROM sync_schema WHERE id=1")
            .fetch_one(&db.pool)
            .await
            .unwrap(),
        1
    );
    assert!(sqlx::query_scalar::<_, Option<String>>(
        "SELECT ciphertext FROM sync_group_control WHERE id=1"
    )
    .fetch_one(&db.pool)
    .await
    .unwrap()
    .is_none());
    sqlx::query("DROP TRIGGER synthetic_group_failure")
        .execute(&db.pool)
        .await
        .unwrap();
    b.state
        .transfer_manager
        .lock()
        .await
        .as_ref()
        .unwrap()
        .trust_store
        .lock()
        .await
        .remove_sync_device(&ak)
        .unwrap();
    assert!(b.act(Action::AcceptJoin).await.is_err());
    assert_eq!(b.group().await, original);
    pair(&a, &b).await;
    b.act(Action::Cancel).await.unwrap();
    assert!(b.act(Action::AcceptJoin).await.is_err());
    assert_eq!(b.group().await, original);
    for device in [&a, &b] {
        device.close().await;
    }
}
