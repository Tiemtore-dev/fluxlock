//! Personnel content replication over an authenticated TLS + hybrid PQ session.
//! Persisted receipt cursors cover stored versions; application/conflicts are
//! reported separately. A receipt never claims a pending object was applied.
use super::{
    protocol::{self, TransferMessage},
    session::SecureSession,
    transport::AsyncReadWrite,
    trust_store::TrustStore,
};
use crate::{database::Database, secure_key::SecureKey, sync_journal as journal};
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, RwLock};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone)]
pub(crate) struct Runtime {
    pub monitor: crate::sync_activity::Tracker,
    pub lifecycle: Arc<RwLock<()>>,
    pub session: Arc<Mutex<Option<crate::vault::VaultSession>>>,
    pub db: Arc<Mutex<Option<Database>>>,
    pub files: PathBuf,
    pub token: Arc<Mutex<Option<String>>>,
    pub expected: String,
    pub isolation: Arc<Mutex<bool>>,
    pub activity: Arc<Mutex<Instant>>,
    pub lock_minutes: Arc<Mutex<u64>>,
}
pub(crate) struct Lease {
    pub db: Database,
    pub key: SecureKey,
    pub user: i64,
    _guard: tokio::sync::OwnedRwLockReadGuard<()>,
}
impl Runtime {
    pub async fn new(
        state: &crate::AppState,
        monitor: crate::sync_activity::Tracker,
    ) -> Result<Self, String> {
        Ok(Self {
            monitor,
            lifecycle: state.auth_lifecycle.clone(),
            session: state.vault_session.clone(),
            db: state.db.clone(),
            files: crate::commands::files::files_dir(state).await?,
            token: state.session_token.clone(),
            expected: state
                .session_token
                .lock()
                .await
                .clone()
                .ok_or("Session inactive")?,
            isolation: state.isolation_mode.clone(),
            activity: state.last_activity.clone(),
            lock_minutes: state.auto_lock_minutes.clone(),
        })
    }
    pub async fn check(&self) -> Result<(), String> {
        let _guard = self
            .lifecycle
            .try_read()
            .map_err(|_| "Synchronisation annulée par le verrouillage")?;
        let minutes = *self.lock_minutes.lock().await;
        if *self.isolation.lock().await
            || self.token.lock().await.as_deref() != Some(&self.expected)
            || self.session.lock().await.is_none()
            || (minutes > 0
                && self.activity.lock().await.elapsed()
                    >= Duration::from_secs(minutes.saturating_mul(60)))
        {
            return Err("Session de synchronisation expirée ou isolée".into());
        }
        Ok(())
    }
    pub async fn lease(&self) -> Result<Lease, String> {
        self.check().await?;
        let guard = self.lifecycle.clone().read_owned().await;
        self.check().await?;
        // GUI reads acquire the database before reading their session key.
        // Never hold that session while awaiting the database mutex.
        let db = {
            let database = self.db.lock().await;
            Database {
                pool: database.as_ref().ok_or("Coffre indisponible")?.pool.clone(),
            }
        };
        let session = self.session.lock().await;
        let session = session.as_ref().ok_or("Coffre verrouillé")?;
        Ok(Lease {
            db,
            key: session
                .key
                .use_key(|k| Ok::<_, String>(SecureKey::from_slice(k)))?,
            user: session.user_id,
            _guard: guard,
        })
    }
    pub async fn watchdog(&self) {
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if self.check().await.is_err() {
                break;
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Packet {
    Hello {
        version: u8,
        enabled: bool,
        space: String,
        instance: String,
    },
    Request {
        seq: i64,
        id: String,
    },
    Begin {
        after: i64,
    },
    Op {
        seq: i64,
        len: usize,
    },
    Part {
        bytes: Vec<u8>,
    },
    EndOp,
    Have {
        offset: u64,
        index: i64,
    },
    Blob {
        bytes: Vec<u8>,
    },
    EndBlob,
    Receipt {
        seq: i64,
        id: String,
    },
    Done,
    Busy,
    Applied {
        pending: i64,
        conflicts: i64,
    },
}
impl Drop for Packet {
    fn drop(&mut self) {
        match self {
            Self::Part { bytes } | Self::Blob { bytes } => bytes.zeroize(),
            _ => {}
        }
    }
}
struct Frame(TransferMessage);
impl Drop for Frame {
    fn drop(&mut self) {
        if let TransferMessage::ContentFrame { payload } = &mut self.0 {
            payload.zeroize();
        }
    }
}
async fn send(
    session: &mut SecureSession,
    io: &mut Box<dyn AsyncReadWrite>,
    packet: &Packet,
) -> Result<(), String> {
    let frame = Frame(TransferMessage::ContentFrame {
        payload: rmp_serde::to_vec(packet).map_err(|_| journal::err())?,
    });
    tokio::time::timeout(Duration::from_secs(30), session.send_message(io, &frame.0))
        .await
        .map_err(|_| "Pair bloqué pendant l’envoi".to_string())?
}
async fn recv(
    session: &mut SecureSession,
    io: &mut Box<dyn AsyncReadWrite>,
) -> Result<Packet, String> {
    loop {
        let frame = Frame(session.recv_message(io).await?);
        let packet: Packet = match &frame.0 {
            TransferMessage::ContentFrame { payload }
                if payload.len() <= 2 * crate::sync_blobs::BLOCK + 4096 =>
            {
                rmp_serde::from_slice(payload).map_err(|_| journal::err())?
            }
            _ => return Err(journal::err()),
        };
        if !matches!(&packet, Packet::Busy) {
            return Ok(packet);
        }
    }
}

async fn hybrid(
    io: &mut Box<dyn AsyncReadWrite>,
    binding: &[u8; 32],
    server: bool,
) -> Result<SecureSession, String> {
    let code = Zeroizing::new(format!(
        "fluxlock/personnel-content/1/{}",
        hex::encode(binding)
    ));
    let mut result = if server {
        let h = super::handshake::HandshakeInitiator::new(&code)?;
        let TransferMessage::SpakeMessage { body } = protocol::read_message(io).await? else {
            return Err(journal::err());
        };
        protocol::write_message(
            io,
            &TransferMessage::SpakeMessage {
                body: h.spake_message().to_vec(),
            },
        )
        .await?;
        let phase = h.complete_spake2(&body)?;
        protocol::write_message(
            io,
            &TransferMessage::KemEncapsulation {
                ek_bytes: phase.ek_bytes.clone(),
            },
        )
        .await?;
        let TransferMessage::KemCiphertext { ct_bytes } = protocol::read_message(io).await? else {
            return Err(journal::err());
        };
        phase.finalize_with_kem(&ct_bytes)?
    } else {
        let h = super::handshake::HandshakeResponder::new(&code)?;
        protocol::write_message(
            io,
            &TransferMessage::SpakeMessage {
                body: h.spake_message().to_vec(),
            },
        )
        .await?;
        let TransferMessage::SpakeMessage { body } = protocol::read_message(io).await? else {
            return Err(journal::err());
        };
        let TransferMessage::KemEncapsulation { ek_bytes } = protocol::read_message(io).await?
        else {
            return Err(journal::err());
        };
        let (result, ct) = h.complete_handshake(&body, &ek_bytes)?;
        protocol::write_message(io, &TransferMessage::KemCiphertext { ct_bytes: ct }).await?;
        result
    };
    let session = SecureSession::new(result.session_key, server);
    result.session_key.zeroize();
    session
}

pub(crate) async fn exchange(
    runtime: &Runtime,
    store: &Arc<Mutex<TrustStore>>,
    peer: &str,
    io: &mut Box<dyn AsyncReadWrite>,
    binding: &[u8; 32],
    server: bool,
    progress: &crate::sync_activity::Attempt,
) -> Result<bool, String> {
    let lease = runtime.lease().await?;
    let mut session = hybrid(io, binding, server).await?;
    let enabled = journal::authorize_peer(&lease.db, &*store.lock().await, peer)
        .await
        .is_ok();
    let space = journal::space(&lease.db).await?;
    let instance: String = sqlx::query_scalar("SELECT instance_id FROM sync_schema WHERE id=1")
        .fetch_one(&lease.db.pool)
        .await
        .map_err(journal::sql)?;
    let local = Packet::Hello {
        version: 1,
        enabled,
        space: space.clone(),
        instance,
    };
    if server {
        send(&mut session, io, &local).await?;
    }
    let remote = recv(&mut session, io).await?;
    if !server {
        send(&mut session, io, &local).await?;
    }
    let Packet::Hello {
        version: 1,
        enabled: remote_enabled,
        space: remote_space,
        instance: remote_instance,
    } = &remote
    else {
        return Err(journal::err());
    };
    if !enabled || !*remote_enabled {
        return Ok(false);
    }
    if remote_space != &space {
        return Err("Les appareils n’utilisent pas le même groupe de contenu".into());
    }
    if !journal::valid_id(remote_instance) {
        return Err(journal::err());
    }
    if server {
        receive_versions(
            runtime,
            &lease,
            store,
            peer,
            remote_instance,
            &mut session,
            io,
            progress,
        )
        .await?;
        send_versions(runtime, &lease, store, peer, &mut session, io, progress).await?;
    } else {
        send_versions(runtime, &lease, store, peer, &mut session, io, progress).await?;
        receive_versions(
            runtime,
            &lease,
            store,
            peer,
            remote_instance,
            &mut session,
            io,
            progress,
        )
        .await?;
    }
    Ok(true)
}

async fn send_versions(
    runtime: &Runtime,
    lease: &Lease,
    store: &Arc<Mutex<TrustStore>>,
    peer: &str,
    session: &mut SecureSession,
    io: &mut Box<dyn AsyncReadWrite>,
    progress: &crate::sync_activity::Attempt,
) -> Result<(), String> {
    let request = recv(session, io).await?;
    let Packet::Request { seq, id } = &request else {
        return Err(journal::err());
    };
    if *seq < 0 {
        return Err(journal::err());
    }
    let valid: bool = if *seq == 0 {
        true
    } else {
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sync_oplog WHERE id=? AND op_id=? AND user_id=? AND wire_version=2)").bind(seq).bind(id).bind(lease.user).fetch_one(&lease.db.pool).await.map_err(journal::sql)?
    };
    let mut after = if valid { *seq } else { 0 };
    send(session, io, &Packet::Begin { after }).await?;
    loop {
        runtime.check().await?;
        journal::authorize_peer(&lease.db, &*store.lock().await, peer).await?;
        // Keep the authenticated receiver informed during signing/file hashing.
        progress.phase("preparing");
        let preparing = async {
            let _database = runtime.db.lock().await;
            let trust = store.lock().await;
            journal::prepare_page(&lease.db, &lease.key, &trust, lease.user, &runtime.files).await
        };
        tokio::pin!(preparing);
        let mut heartbeat = tokio::time::interval(Duration::from_secs(5));
        let prepared = loop {
            tokio::select! {result=&mut preparing=>break result?,_=heartbeat.tick()=>{runtime.check().await?;send(session,io,&Packet::Busy).await?;}}
        };
        let rows:Vec<(i64,String,String)>=sqlx::query_as("SELECT id,op_id,source_snapshot FROM sync_oplog WHERE user_id=? AND wire_version=2 AND id>? AND id<coalesce((SELECT min(id) FROM sync_oplog WHERE user_id=? AND wire_version=1),9223372036854775807) ORDER BY id LIMIT 64").bind(lease.user).bind(after).bind(lease.user).fetch_all(&lease.db.pool).await.map_err(journal::sql)?;
        if rows.is_empty() {
            if prepared > 0 {
                continue;
            }
            break;
        }
        for (seq, id, raw) in rows {
            progress.phase("sending");
            runtime.check().await?;
            journal::authorize_peer(&lease.db, &*store.lock().await, peer).await?;
            let op = journal::read_op(&lease.db, &lease.key, &id).await?;
            let encoded = op.encode()?;
            send(
                session,
                io,
                &Packet::Op {
                    seq,
                    len: encoded.len(),
                },
            )
            .await?;
            for bytes in encoded.as_bytes().chunks(crate::sync_blobs::BLOCK) {
                runtime.check().await?;
                journal::authorize_peer(&lease.db, &*store.lock().await, peer).await?;
                send(
                    session,
                    io,
                    &Packet::Part {
                        bytes: bytes.to_vec(),
                    },
                )
                .await?;
            }
            send(session, io, &Packet::EndOp).await?;
            let response = recv(session, io).await?;
            let Packet::Have { offset, index } = &response else {
                return Err(journal::err());
            };
            if *offset != u64::MAX && !op.deleted && op.table == "secure_files" {
                let size = op.payload["file_size"].as_u64().ok_or_else(journal::err)?;
                if *offset > size || *index < 0 {
                    return Err(journal::err());
                }
                let raw = serde_json::from_str(&raw).map_err(|_| journal::err())?;
                let mut source =
                    crate::sync_blobs::start(&lease.db, &id, &raw, &lease.key, &runtime.files)
                        .await?;
                let mut skipped = 0u64;
                let mut ended = false;
                while let Some(piece) = source.rx.recv().await {
                    runtime.check().await?;
                    journal::authorize_peer(&lease.db, &*store.lock().await, peer).await?;
                    match piece {
                        crate::sync_blobs::Piece::Data(bytes) => {
                            let end = skipped
                                .checked_add(bytes.len() as u64)
                                .ok_or_else(journal::err)?;
                            if end > *offset {
                                let begin = offset.saturating_sub(skipped) as usize;
                                send(
                                    session,
                                    io,
                                    &Packet::Blob {
                                        bytes: bytes[begin..].to_vec(),
                                    },
                                )
                                .await?;
                                progress.bytes(true, bytes.len() - begin);
                            }
                            skipped = end;
                        }
                        crate::sync_blobs::Piece::End => {
                            ended = true;
                            break;
                        }
                        crate::sync_blobs::Piece::Error(e) => return Err(e),
                    }
                }
                source.task.await.map_err(|_| journal::err())?;
                if !ended || skipped != size {
                    return Err(journal::err());
                }
            }
            send(session, io, &Packet::EndBlob).await?;
            let receipt = recv(session, io).await?;
            if !matches!(&receipt,Packet::Receipt{seq:s,id:i}if *s==seq&&i==&id) {
                return Err("Accusé de réception de version invalide".into());
            }
            after = seq;
            progress.sent();
        }
    }
    send(session, io, &Packet::Done).await?;
    let applied = recv(session, io).await?;
    let Packet::Applied { pending, conflicts } = &applied else {
        return Err(journal::err());
    };
    if *pending < 0 || *conflicts < 0 {
        return Err(journal::err());
    }
    sqlx::query("INSERT INTO sync_runtime(peer,remote_pending,remote_conflicts) VALUES(?,?,?) ON CONFLICT(peer) DO UPDATE SET remote_pending=excluded.remote_pending,remote_conflicts=excluded.remote_conflicts").bind(peer).bind(pending).bind(conflicts).execute(&lease.db.pool).await.map_err(journal::sql)?;
    Ok(())
}

async fn receive_versions(
    runtime: &Runtime,
    lease: &Lease,
    store: &Arc<Mutex<TrustStore>>,
    peer: &str,
    instance: &str,
    session: &mut SecureSession,
    io: &mut Box<dyn AsyncReadWrite>,
    progress: &crate::sync_activity::Attempt,
) -> Result<(), String> {
    progress.phase("receiving");
    let cursor: Option<(i64, String)> =
        sqlx::query_as("SELECT seq,op_id FROM sync_progress WHERE peer=? AND instance_id=?")
            .bind(peer)
            .bind(instance)
            .fetch_optional(&lease.db.pool)
            .await
            .map_err(journal::sql)?;
    let (seq, id) = cursor.unwrap_or((0, String::new()));
    send(session, io, &Packet::Request { seq, id }).await?;
    let begin = recv(session, io).await?;
    let Packet::Begin { after } = &begin else {
        return Err(journal::err());
    };
    if *after < 0 || *after > seq {
        return Err(journal::err());
    }
    let mut after = *after;
    loop {
        runtime.check().await?;
        let message = recv(session, io).await?;
        if matches!(&message, Packet::Done) {
            break;
        }
        let Packet::Op { seq, len } = &message else {
            return Err(journal::err());
        };
        if *seq <= after || *len == 0 || *len > 8 * 1024 * 1024 {
            return Err(journal::err());
        }
        let mut encoded = Zeroizing::new(Vec::with_capacity(*len));
        loop {
            runtime.check().await?;
            let part = recv(session, io).await?;
            match &part {
                Packet::Part { bytes }
                    if !bytes.is_empty()
                        && bytes.len() <= crate::sync_blobs::BLOCK
                        && encoded
                            .len()
                            .checked_add(bytes.len())
                            .is_some_and(|n| n <= *len) =>
                {
                    encoded.extend_from_slice(bytes)
                }
                Packet::EndOp if encoded.len() == *len => break,
                _ => return Err(journal::err()),
            }
        }
        let op: journal::WireOp = serde_json::from_slice(&encoded).map_err(|_| journal::err())?;
        let offset = journal::stage(
            &lease.db,
            &lease.key,
            &*store.lock().await,
            lease.user,
            peer,
            &op,
        )
        .await?;
        let mut index: i64 =
            sqlx::query_scalar("SELECT count(*) FROM sync_blob_chunks WHERE op_id=?")
                .bind(&op.id)
                .fetch_one(&lease.db.pool)
                .await
                .map_err(journal::sql)?;
        send(session, io, &Packet::Have { offset, index }).await?;
        let mut received = if offset == u64::MAX { 0 } else { offset };
        loop {
            runtime.check().await?;
            let blob = recv(session, io).await?;
            match &blob {
                Packet::Blob { bytes }
                    if offset != u64::MAX && !op.deleted && op.table == "secure_files" =>
                {
                    received = received
                        .checked_add(bytes.len() as u64)
                        .ok_or_else(journal::err)?;
                    if received > op.payload["file_size"].as_u64().ok_or_else(journal::err)? {
                        return Err(journal::err());
                    }
                    journal::authorize_peer(&lease.db, &*store.lock().await, peer).await?;
                    crate::sync_blobs::save_chunk(&lease.db, &op.id, index, bytes, &lease.key)
                        .await?;
                    progress.bytes(false, bytes.len());
                    index += 1;
                }
                Packet::EndBlob => break,
                _ => return Err(journal::err()),
            }
        }
        if offset != u64::MAX {
            journal::promote(
                &lease.db,
                &lease.key,
                &*store.lock().await,
                lease.user,
                peer,
                &op,
            )
            .await?;
        }
        // The cursor advances only after durable version/blob commit, never on an incomplete chunk.
        sqlx::query("INSERT INTO sync_progress VALUES(?,?,?,?) ON CONFLICT(peer) DO UPDATE SET instance_id=excluded.instance_id,seq=excluded.seq,op_id=excluded.op_id").bind(peer).bind(instance).bind(seq).bind(&op.id).execute(&lease.db.pool).await.map_err(journal::sql)?;
        send(
            session,
            io,
            &Packet::Receipt {
                seq: *seq,
                id: op.id.clone(),
            },
        )
        .await?;
        after = *seq;
        progress.received();
    }
    progress.phase("applying");
    let applying = async {
        let _database = runtime.db.lock().await;
        journal::apply_ready(
            &lease.db,
            &lease.key,
            &*store.lock().await,
            lease.user,
            &runtime.files,
        )
        .await
    };
    tokio::pin!(applying);
    let mut heartbeat = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {result=&mut applying=>{progress.applied(result?);break;},_=heartbeat.tick()=>{runtime.check().await?;send(session,io,&Packet::Busy).await?;}}
    }
    let pending: i64 =
        sqlx::query_scalar("SELECT count(*) FROM sync_oplog WHERE user_id=? AND processed=0")
            .bind(lease.user)
            .fetch_one(&lease.db.pool)
            .await
            .map_err(journal::sql)?;
    let conflicts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sync_entities WHERE user_id=? AND conflict_reason IS NOT NULL",
    )
    .bind(lease.user)
    .fetch_one(&lease.db.pool)
    .await
    .map_err(journal::sql)?;
    send(session, io, &Packet::Applied { pending, conflicts }).await
}
