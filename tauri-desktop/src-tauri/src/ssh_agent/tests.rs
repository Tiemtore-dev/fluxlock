use super::*;
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream, ReadBuf};
struct Stalled {
    io: DuplexStream,
    attempted: Arc<tokio::sync::Notify>,
}
impl AsyncRead for Stalled {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}
impl AsyncWrite for Stalled {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.attempted.notify_one();
        Poll::Pending
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Pending
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
async fn fixture() -> (
    tempfile::TempDir,
    Arc<crate::AppState>,
    crate::vault::VaultContext,
    i64,
    Vec<u8>,
    super::transport::Supervisor,
) {
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(crate::vault::tests::state());
    crate::vault::initialize(&state, dir.path()).await.unwrap();
    let created = crate::vault::create(
        &state,
        crate::vault::CreateVaultRequest {
            name: "Agent fixture".into(),
            username: "fixture".into(),
            email: "fixture@example.test".into(),
            password: "synthetic SSH fixture password".into(),
        },
    )
    .await
    .unwrap();
    let context = crate::vault::VaultContext {
        vault_id: created.vault.id,
        token: created.auth.token,
    };
    let id = crate::commands::keys::create_secure_key_service(
        crate::CreateKeyRequest {
            key_name: "Chosen".into(),
            key_type: "ssh".into(),
            algorithm: "ssh-ed25519".into(),
        },
        &state,
        context.clone(),
    )
    .await
    .unwrap();
    use base64::Engine;
    let public = Manager::public_key(&state, &context, id).await.unwrap();
    let key = base64::engine::general_purpose::STANDARD
        .decode(public.split_whitespace().nth(1).unwrap())
        .unwrap();
    let supervisor = super::transport::supervise(state.clone(), dir.path().to_owned());
    (dir, state, context, id, key, supervisor)
}
fn configuration(id: i64, ttl: u64) -> Configuration {
    Configuration {
        ids: vec![id],
        ttl,
        max_signatures: 1,
        without_confirmation: true,
        ssh: true,
        git: true,
    }
}
fn data() -> Vec<u8> {
    let mut data = b"SSHSIG".to_vec();
    wire::string(&mut data, b"git");
    wire::string(&mut data, b"");
    wire::string(&mut data, b"sha512");
    wire::string(&mut data, &[5; 64]);
    data
}
#[cfg(unix)]
#[tokio::test]
async fn stalled_signature_is_cancelled_on_revoke_key_mutation_expiry_and_native_lock() {
    let (_dir, state, context, id, key, _supervisor) = fixture().await;
    for scenario in ["revoke", "mutation", "expiry", "lock"] {
        state
            .ssh_agent
            .enable(
                &state,
                context.clone(),
                configuration(id, if scenario == "expiry" { 1 } else { 60 }),
            )
            .await
            .unwrap();
        let (mut client, server) = tokio::io::duplex(32768);
        let attempted = Arc::new(tokio::sync::Notify::new());
        let output = Stalled {
            io: server,
            attempted: attempted.clone(),
        };
        let source = state.clone();
        let manager = state.ssh_agent.clone();
        let handler =
            tokio::spawn(
                async move { super::transport::connection(source, manager, output).await },
            );
        let mut request = vec![13];
        wire::string(&mut request, &key);
        wire::string(&mut request, &data());
        request.extend(0u32.to_be_bytes());
        super::transport::write(&mut client, &request)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), attempted.notified())
            .await
            .unwrap();
        match scenario {
            "revoke" => {
                state.ssh_agent.revoke(&context, id).await.unwrap();
            }
            "mutation" => {
                let db = state.db.lock().await;
                let pool = &db.as_ref().unwrap().pool;
                // Re-encryption changes the authenticated key stamp, even for equal material.
                let user = crate::validate_session(&state).await.unwrap();
                let vault_key = crate::get_or_fetch_vault_key(&state, user).await.unwrap();
                let row: crate::database::SecureKey =
                    sqlx::query_as("SELECT * FROM secure_keys WHERE id=?")
                        .bind(id)
                        .fetch_one(pool)
                        .await
                        .unwrap();
                let mut connection = pool.acquire().await.unwrap();
                let (root, _) = crate::record_crypto::metadata(&mut connection)
                    .await
                    .unwrap();
                drop(connection);
                let plain = crate::key_store::decrypt(&row, &root, "key_data", &vault_key).unwrap();
                let replacement = crate::record_crypto::Binding {
                    vault: &root,
                    object: row.crypto_id.as_deref().unwrap(),
                    user,
                    table: "secure_keys",
                }
                .encrypt(&plain, "key_data", &vault_key)
                .unwrap();
                sqlx::query("UPDATE secure_keys SET key_data=? WHERE id=?")
                    .bind(replacement)
                    .bind(id)
                    .execute(pool)
                    .await
                    .unwrap();
            }
            "expiry" => tokio::time::sleep(Duration::from_millis(1100)).await,
            "lock" => {
                let _writer = state.auth_lifecycle.write().await;
                crate::commands::session::lock_session(&state).await;
            }
            _ => unreachable!(),
        }
        tokio::time::timeout(Duration::from_secs(2), handler)
            .await
            .expect("stalled output must cancel without preventing lock")
            .unwrap()
            .unwrap_err();
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        assert!(
            received.is_empty(),
            "signature bytes released after {scenario}"
        );
    }
}
#[cfg(unix)]
#[tokio::test]
async fn concurrent_signatures_share_one_budget_and_changed_key_invalidates_grant() {
    let (_dir, state, context, id, key, _supervisor) = fixture().await;
    state
        .ssh_agent
        .enable(&state, context.clone(), configuration(id, 60))
        .await
        .unwrap();
    let payload = data();
    let one = state.ssh_agent.sign(
        &state,
        &key,
        &payload,
        wire::Purpose::Git {
            hash: "sha512".into(),
        },
    );
    let two = state.ssh_agent.sign(
        &state,
        &key,
        &payload,
        wire::Purpose::Git {
            hash: "sha512".into(),
        },
    );
    let (a, b) = tokio::join!(one, two);
    assert_ne!(a.is_ok(), b.is_ok());
    drop(a);
    drop(b);
    state
        .ssh_agent
        .enable(&state, context.clone(), configuration(id, 60))
        .await
        .unwrap();
    crate::commands::keys::delete_secure_key_service(id, &state, context.clone())
        .await
        .unwrap();
    assert!(state.ssh_agent.identities(&state).await.unwrap().is_empty());
    assert!(state
        .ssh_agent
        .sign(
            &state,
            &key,
            &data(),
            wire::Purpose::Git {
                hash: "sha512".into()
            }
        )
        .await
        .is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn disconnected_consent_is_removed_and_native_inactivity_lock_clears_grants() {
    let (_dir, state, context, id, key, _supervisor) = fixture().await;
    let mut config = configuration(id, 60);
    config.without_confirmation = false;
    state
        .ssh_agent
        .enable(&state, context.clone(), config)
        .await
        .unwrap();
    let owner = state.clone();
    let pending = tokio::spawn(async move {
        owner
            .ssh_agent
            .sign(
                &owner,
                &key,
                &data(),
                wire::Purpose::Git {
                    hash: "sha512".into(),
                },
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if state.ssh_agent.status().await.requests.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    pending.abort();
    let _ = pending.await;
    assert!(state.ssh_agent.status().await.requests.is_empty());
    assert_eq!(
        state.ssh_agent.status().await.keys[0].remaining_signatures,
        1
    );
    *state.auto_lock_minutes.lock().await = 1;
    *state.last_activity.lock().await = std::time::Instant::now() - Duration::from_secs(120);
    let result = crate::commands::session::check_auto_lock_service(&state, context)
        .await
        .unwrap();
    assert_eq!(result["locked"], true);
    let status = state.ssh_agent.status().await;
    assert!(!status.enabled);
    assert!(status.keys.is_empty());
    assert!(status.requests.is_empty());
}
