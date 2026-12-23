//! Exchanges signed trust records between paired devices on a TLS channel
//! authenticated by both device keys.
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::task::JoinSet;

use super::discovery::DiscoveryService;
use super::protocol::{self, TransferMessage};
use super::transport::{connect_to_peer, TransportConnection, TransportListener};
use super::trust_store::TrustStore;

const SYNC_INTERVAL: Duration = Duration::from_secs(30);
const MAX_CONNECTIONS: usize = 4;

#[derive(Clone)]
pub(crate) struct RegistrySync {
    pub group: Arc<Mutex<crate::sync_group::flow::Hub>>,
    pub trust_store: Arc<Mutex<TrustStore>>,
    pub session_token: Arc<Mutex<Option<String>>>,
    pub isolation: Arc<Mutex<bool>>,
    pub token: String,
    pub content: Option<super::content_sync::Runtime>,
}

impl RegistrySync {
    async fn check_access(&self) -> Result<(), String> {
        if let Some(runtime) = &self.content {
            runtime.check().await?;
        }
        if *self.isolation.lock().await
            || self.session_token.lock().await.as_deref() != Some(self.token.as_str())
        {
            return Err("Synchronisation annulée".into());
        }
        Ok(())
    }

    pub async fn run(self, listener: TransportListener, discovery: DiscoveryService) {
        let mut ticks = tokio::time::interval(SYNC_INTERVAL);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let wake = discovery.sync_wake();
        let mut warmup = Some(Box::pin(tokio::time::sleep(Duration::from_secs(2))));
        let mut jobs = JoinSet::new();
        let accepting = listener.accept();
        tokio::pin!(accepting);
        loop {
            let woken = wake.notified();
            tokio::pin!(woken);
            let should_scan = tokio::select! {
                _ = ticks.tick() => true,
                _ = async {
                    if let Some(timer) = warmup.as_mut() {
                        timer.await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    warmup = None;
                    true
                }
                _ = &mut woken => {
                    // Coalesce burst notifications without stalling incoming accepts.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    true
                }
                connection = &mut accepting, if jobs.len() < MAX_CONNECTIONS => {
                    accepting.set(listener.accept());
                    if let Ok(connection) = connection {
                        let sync = self.clone();
                        jobs.spawn(async move {
                            let _ = sync.guarded_exchange(connection, true).await;
                        });
                    } else {
                        // An invalid or interrupted connection must not stop the listener.
                        tokio::time::sleep(Duration::from_millis(300)).await;
                    }
                    false
                }
                _ = jobs.join_next(), if !jobs.is_empty() => false,
            };
            if should_scan {
                if self.check_access().await.is_err() {
                    break;
                }
                let fingerprints = self.trust_store.lock().await.registry_sync_fingerprints();
                let port = if fingerprints.is_empty() {
                    0
                } else {
                    listener.local_port
                };
                discovery.advertise_registry_sync(port).await;
                for peer in discovery.get_registry_sync_peers(&fingerprints).await {
                    if jobs.len() >= MAX_CONNECTIONS - 1 {
                        break;
                    }
                    let sync = self.clone();
                    jobs.spawn(async move {
                        if let Ok(connection) = connect_to_peer(&peer).await {
                            let _ = sync.guarded_exchange(connection, false).await;
                        } else if let Some(runtime) = &sync.content {
                            runtime.monitor.connection_failed();
                        }
                    });
                }
            }
        }
        discovery.advertise_registry_sync(0).await;
    }

    pub(crate) async fn guarded_exchange(
        &self,
        connection: TransportConnection,
        server: bool,
    ) -> Result<(), String> {
        if let Some(runtime) = &self.content {
            tokio::select! {result=self.exchange(connection,server)=>result,_=runtime.watchdog()=>Err("Synchronisation annulée".into())}
        } else {
            self.exchange(connection, server).await
        }
    }

    pub(crate) async fn exchange(
        &self,
        mut connection: TransportConnection,
        server: bool,
    ) -> Result<(), String> {
        let progress = self.content.as_ref().map(|runtime| runtime.monitor.begin());
        let outcome = self
            .exchange_inner(&mut connection, server, progress.as_ref())
            .await;
        if let Some(progress) = progress {
            progress.complete(&outcome);
        }
        // Always send TLS close_notify before dropping the transport so the peer
        // never observes an unauthenticated rustls UnexpectedEof.
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::io::AsyncWriteExt::shutdown(&mut connection.stream),
        )
        .await;
        outcome.map(|_| ())
    }

    async fn exchange_inner(
        &self,
        connection: &mut TransportConnection,
        server: bool,
        progress: Option<&crate::sync_activity::Attempt>,
    ) -> Result<bool, String> {
        self.check_access().await?;
        let binding = connection.channel_binding;
        let stream = &mut connection.stream;
        let local_proof = || async {
            self.check_access().await?;
            let store = self.trust_store.lock().await;
            Ok::<_, String>(TransferMessage::RegistrySyncProof {
                verifying_key_b64: store.device_verifying_key_b64()?,
                signature: store.sign_registry_sync(&proof_message(&binding, server))?,
            })
        };

        if server {
            write(stream, &local_proof().await?).await?;
        }
        let TransferMessage::RegistrySyncProof {
            verifying_key_b64,
            signature,
        } = protocol::read_message(stream).await?
        else {
            return Err("Preuve de synchronisation attendue".into());
        };
        self.check_access().await?;
        self.trust_store.lock().await.verify_registry_sync(
            &verifying_key_b64,
            &proof_message(&binding, !server),
            &signature,
        )?;
        if !server {
            write(stream, &local_proof().await?).await?;
        }

        self.check_access().await?;
        let mut trust_data = {
            let store = self.trust_store.lock().await;
            store.verify_registry_sync(
                &verifying_key_b64,
                &proof_message(&binding, !server),
                &signature,
            )?;
            store.export_for_sync()?
        };
        if let Some(runtime) = &self.content {
            let lease = runtime.lease().await?;
            let store = self.trust_store.lock().await;
            let mut hub = self.group.lock().await;
            let envelope = crate::sync_group::flow::outbound(&lease.db, &store, &mut hub, &verifying_key_b64).await?;
            trust_data = crate::sync_group::flow::attach(&trust_data, envelope)?;
        }
        // Exchange in opposite order so both sides can send registers larger than the TCP buffer.
        if server {
            write(
                stream,
                &TransferMessage::TrustStoreSync {
                    trust_data: trust_data.clone(),
                },
            )
            .await?;
        }
        let TransferMessage::TrustStoreSync { trust_data: remote } =
            protocol::read_message(stream).await?
        else {
            return Err("Registre signé attendu".into());
        };
        self.check_access().await?;
        self.trust_store
            .lock()
            .await
            .merge_authenticated_sync(&remote, &verifying_key_b64)?;
        if let Some(runtime) = &self.content {
            let envelope = crate::sync_group::flow::extract(&remote)?;
            let lease = runtime.lease().await?;
            let store = self.trust_store.lock().await;
            if let Some(envelope) = envelope {
                let mut hub = self.group.lock().await;
                crate::sync_group::flow::ingest(&lease.db, &store, &mut hub, &verifying_key_b64, &envelope).await?;
            } else if crate::sync_group::load(&lease.db, &store).await?.is_some() {
                return Err("Cet appareil doit être mis à jour pour utiliser un groupe administré".into());
            }
        }
        if !server {
            self.check_access().await?;
            write(stream, &TransferMessage::TrustStoreSync { trust_data }).await?;
        }
        if let Some(runtime) = &self.content {
            let progress = progress.ok_or("Suivi de synchronisation indisponible")?;
            let result = super::content_sync::exchange(
                runtime,
                &self.trust_store,
                &verifying_key_b64,
                stream,
                &binding,
                server,
                progress,
            )
            .await;
            if runtime.check().await.is_ok() {
                if let Some(db) = runtime.db.lock().await.as_ref() {
                    let (success, error) = match &result {
                        Ok(true) => (Some(chrono::Utc::now().to_rfc3339()), None),
                        Ok(false) => (None, Some("Contenu non autorisé des deux côtés".into())),
                        Err(e) => (None, Some(e.clone())),
                    };
                    sqlx::query("INSERT INTO sync_runtime(peer,last_success,last_error) VALUES(?,?,?) ON CONFLICT(peer) DO UPDATE SET last_success=coalesce(excluded.last_success,last_success),last_error=excluded.last_error").bind(&verifying_key_b64).bind(success).bind(error).execute(&db.pool).await.map_err(crate::sync_journal::sql)?;
                }
            }
            return result;
        }
        Ok(true)
    }
}

async fn write<W: tokio::io::AsyncWriteExt + Unpin>(
    io: &mut W,
    message: &TransferMessage,
) -> Result<(), String> {
    tokio::time::timeout(
        Duration::from_secs(30),
        protocol::write_message(io, message),
    )
    .await
    .map_err(|_| "Envoi du registre interrompu par le délai".to_string())?
}
fn proof_message(binding: &[u8; 32], server: bool) -> [u8; 33] {
    let mut message = [0; 33];
    message[0] = u8::from(server);
    message[1..].copy_from_slice(binding);
    message
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_key::SecureKey;
    use crate::transfer::ConnectionMethod;

    fn fixture(directory: &std::path::Path, seed: u8) -> RegistrySync {
        let mut store = TrustStore::load(directory).unwrap();
        store.unlock(&SecureKey::new(vec![seed; 32])).unwrap();
        RegistrySync {
            group: Default::default(),
            trust_store: Arc::new(Mutex::new(store)),
            session_token: Arc::new(Mutex::new(Some("test-session".into()))),
            isolation: Arc::new(Mutex::new(false)),
            token: "test-session".into(),
            content: None,
        }
    }

    #[tokio::test]
    async fn both_devices_must_be_paired_and_prove_the_same_channel() {
        let left_directory = tempfile::tempdir().unwrap();
        let right_directory = tempfile::tempdir().unwrap();
        let left = fixture(left_directory.path(), 1);
        let right = fixture(right_directory.path(), 2);
        let left_key = left
            .trust_store
            .lock()
            .await
            .device_verifying_key_b64()
            .unwrap();
        let right_key = right
            .trust_store
            .lock()
            .await
            .device_verifying_key_b64()
            .unwrap();
        left.trust_store
            .lock()
            .await
            .pair_device("right", &right_key)
            .unwrap();
        right
            .trust_store
            .lock()
            .await
            .pair_device("left", &left_key)
            .unwrap();
        left.trust_store
            .lock()
            .await
            .trust_peer("fixture", "test-fingerprint")
            .unwrap();

        let connection = |stream, channel_binding| TransportConnection {
            stream: Box::new(stream),
            channel_binding,
            method: ConnectionMethod::MdnsLocal,
            peer_addr: "test".into(),
        };
        let (client, server) = tokio::io::duplex(1024);
        let (client_result, server_result) = tokio::join!(
            right.exchange(connection(client, [2; 32]), false),
            left.exchange(connection(server, [1; 32]), true),
        );
        assert!(client_result.is_err());
        assert!(server_result.is_err());
        assert!(!right
            .trust_store
            .lock()
            .await
            .is_trusted("test-fingerprint"));

        let (client, server) = tokio::io::duplex(1024);
        let (client_result, server_result) = tokio::join!(
            right.exchange(connection(client, [3; 32]), false),
            left.exchange(connection(server, [3; 32]), true),
        );
        client_result.unwrap();
        server_result.unwrap();
        assert!(right
            .trust_store
            .lock()
            .await
            .is_trusted("test-fingerprint"));
        assert!(right.trust_store.lock().await.list_sync_devices()[0]
            .last_sync
            .is_some());

        right
            .trust_store
            .lock()
            .await
            .revoke_trust("test-fingerprint")
            .unwrap();
        right
            .trust_store
            .lock()
            .await
            .unlock(&SecureKey::new(vec![2; 32]))
            .unwrap();
        let (client, server) = tokio::io::duplex(1024);
        let (client_result, server_result) = tokio::join!(
            right.exchange(connection(client, [4; 32]), false),
            left.exchange(connection(server, [4; 32]), true),
        );
        client_result.unwrap();
        server_result.unwrap();
        assert!(!right
            .trust_store
            .lock()
            .await
            .is_trusted("test-fingerprint"));

        right
            .trust_store
            .lock()
            .await
            .remove_sync_device(&left_key)
            .unwrap();
        let (client, server) = tokio::io::duplex(1024);
        let (client_result, server_result) = tokio::join!(
            right.exchange(connection(client, [5; 32]), false),
            left.exchange(connection(server, [5; 32]), true),
        );
        assert!(client_result.is_err());
        assert!(server_result.is_err());
    }
}
