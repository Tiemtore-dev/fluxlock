use super::*;
#[tokio::test]
async fn all_domain_mutations_have_atomic_durable_events_and_idempotent_schema() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::new(&dir.path().join("db")).await.unwrap();
    db.initialize().await.unwrap();
    db.create_user("fixture", "fixture@example.test", "hash", "salt")
        .await
        .unwrap();
    let id = db
        .create_password(1, "v2:fixture", None, "v2:fixture", None, None, None)
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sync_oplog")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
    db.initialize().await.unwrap();
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sync_oplog")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
    db.delete_password(id, 1).await.unwrap();
    let kinds: Vec<String> = sqlx::query_scalar("SELECT op_kind FROM sync_oplog ORDER BY id")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert_eq!(kinds, ["UPSERT", "TOMBSTONE"]);
}
#[tokio::test]
async fn crash_cannot_commit_mutation_without_its_durable_event() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::new(&dir.path().join("db")).await.unwrap();
    db.initialize().await.unwrap();
    db.create_user("fixture", "fixture@example.test", "hash", "salt")
        .await
        .unwrap();
    sqlx::query("CREATE TRIGGER synthetic_failure BEFORE INSERT ON sync_oplog BEGIN SELECT RAISE(ABORT,'synthetic disk failure');END").execute(&db.pool).await.unwrap();
    assert!(db
        .create_password(1, "v2:fixture", None, "v2:fixture", None, None, None)
        .await
        .is_err());
    assert!(db.get_passwords(1).await.unwrap().is_empty());
}

struct Device {
    _dir: tempfile::TempDir,
    db: Database,
    key: SecureKey,
    store: crate::transfer::trust_store::TrustStore,
    files: std::path::PathBuf,
}

#[tokio::test]
async fn legacy_file_size_is_derived_from_authenticated_bytes_and_reported_without_rewriting_source() {
    let mut a = Device::new(31).await;
    let mut b = Device::new(32).await;
    a.connect(&mut b).await;
    let bytes = b"synthetic historical bytes preserved exactly";
    let path = a.files.join("legacy.enc");
    std::fs::write(&path, crate::crypto::encrypt_data_bytes_secure(bytes, &a.key).unwrap()).unwrap();
    let name = crate::crypto::encrypt_data_secure("legacy.bin", &a.key).unwrap();
    let id = a.db.create_secure_file(1, &name, path.to_str().unwrap(), 7, None, None).await.unwrap();
    let snapshot_before: String = sqlx::query_scalar("SELECT source_snapshot FROM sync_oplog WHERE entity_type='secure_files'").fetch_one(&a.db.pool).await.unwrap();
    a.send(&b).await;
    let received = b.db.get_secure_files(1).await.unwrap();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].file_size, bytes.len() as i64);
    let mut clear = Vec::new();
    crate::file_catalog::decrypt_into(&received[0], std::path::Path::new(&received[0].file_path), &b.key, &mut clear).unwrap();
    assert_eq!(clear, bytes);
    assert_eq!(a.db.get_secure_file(id, 1).await.unwrap().unwrap().file_size, 7);
    let snapshot_after: String = sqlx::query_scalar("SELECT source_snapshot FROM sync_oplog WHERE entity_type='secure_files'").fetch_one(&a.db.pool).await.unwrap();
    assert_eq!(snapshot_before, snapshot_after);
    let warning: Option<String> = sqlx::query_scalar("SELECT conflict_reason FROM sync_entities WHERE entity_type='secure_files'").fetch_one(&a.db.pool).await.unwrap();
    assert!(warning.unwrap().contains("taille historique"));
}

#[tokio::test]
async fn file_replication_still_rejects_wrong_key_bound_size_and_legacy_digest_mismatch() {
    let a = Device::new(33).await;
    let bytes = b"synthetic protected bytes";
    let path = a.files.join("bound.senc");
    let mut output = std::fs::File::create(&path).unwrap();
    crate::crypto::encrypt_file_stream_with_hash(&a.key, &mut std::io::Cursor::new(bytes), &mut output, 0).unwrap();
    drop(output);
    let id = crate::file_catalog::create(&a.db, &a.key, 1, "bound.bin", path.to_str().unwrap(), bytes.len() as i64, None, None).await.unwrap();
    let row = a.db.get_secure_file(id, 1).await.unwrap().unwrap();
    let mut raw = serde_json::to_value(&row).unwrap();
    let cancellation = crate::sync_blobs::CancelWork::new();
    assert!(crate::sync_blobs::native_hash(&raw, &SecureKey::from_slice(&[99;32]), &a.files, cancellation.0.clone()).is_err());
    raw["file_size"] = serde_json::json!(7);
    assert!(crate::sync_blobs::native_hash(&raw, &a.key, &a.files, cancellation.0.clone()).is_err());
    raw["filename"] = serde_json::json!(crate::crypto::encrypt_data_secure("legacy.bin", &a.key).unwrap());
    raw["file_size"] = serde_json::json!(bytes.len());
    raw["integrity_hash"] = serde_json::json!("0".repeat(64));
    assert!(crate::sync_blobs::native_hash(&raw, &a.key, &a.files, cancellation.0.clone()).is_err());
}
impl Device {
    async fn new(seed: u8) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::new(&dir.path().join("db")).await.unwrap();
        db.initialize().await.unwrap();
        db.create_user("fixture", "fixture@example.test", "hash", "salt")
            .await
            .unwrap();
        let key = SecureKey::new(vec![seed; 32]);
        let mut store = crate::transfer::trust_store::TrustStore::load(dir.path()).unwrap();
        store.unlock(&key).unwrap();
        let files = dir.path().join("files");
        std::fs::create_dir(&files).unwrap();
        crate::identity_store::migrate(&db, &key, 1).await.unwrap();
        Self {
            _dir: dir,
            db,
            key,
            store,
            files,
        }
    }
    async fn write(&self, table: &str, v: serde_json::Value, id: Option<i64>) -> i64 {
        let mut tx = self.db.pool.begin().await.unwrap();
        let id = crate::sync_portable::write_simple(&mut tx, table, &v, &self.key, 1, id)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        id
    }
    async fn connect(&mut self, other: &mut Self) {
        let a = self.store.device_verifying_key_b64().unwrap();
        let b = other.store.device_verifying_key_b64().unwrap();
        self.store.pair_device("other", &b).unwrap();
        other.store.pair_device("other", &a).unwrap();
        let group = space(&self.db).await.unwrap();
        sqlx::query("UPDATE sync_schema SET space_id=? WHERE id=1")
            .bind(&group)
            .execute(&other.db.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE sync_oplog SET space_id=? WHERE wire_version=1")
            .bind(&group)
            .execute(&other.db.pool)
            .await
            .unwrap();
        for (db, peer) in [(&self.db, b), (&other.db, a)] {
            sqlx::query("INSERT OR REPLACE INTO sync_content_peers VALUES(?,1)")
                .bind(peer)
                .execute(&db.pool)
                .await
                .unwrap();
        }
    }
    async fn send(&self, other: &Self) {
        prepare(&self.db, &self.key, &self.store, 1, &self.files)
            .await
            .unwrap();
        let ids: Vec<String> =
            sqlx::query_scalar("SELECT op_id FROM sync_oplog WHERE wire_version=2 ORDER BY id")
                .fetch_all(&self.db.pool)
                .await
                .unwrap();
        for id in ids {
            let op = read_op(&self.db, &self.key, &id).await.unwrap();
            let offset = stage(
                &other.db,
                &other.key,
                &other.store,
                1,
                &self.store.device_verifying_key_b64().unwrap(),
                &op,
            )
            .await
            .unwrap();
            if offset == u64::MAX {
                continue;
            }
            if !op.deleted && op.table == "secure_files" {
                let raw: String =
                    sqlx::query_scalar("SELECT source_snapshot FROM sync_oplog WHERE op_id=?")
                        .bind(&id)
                        .fetch_one(&self.db.pool)
                        .await
                        .unwrap();
                let raw = serde_json::from_str(&raw).unwrap();
                let mut stream =
                    crate::sync_blobs::start(&self.db, &id, &raw, &self.key, &self.files)
                        .await
                        .unwrap();
                let mut index = 0;
                while let Some(piece) = stream.rx.recv().await {
                    match piece {
                        crate::sync_blobs::Piece::Data(bytes) => {
                            crate::sync_blobs::save_chunk(
                                &other.db, &id, index, &bytes, &other.key,
                            )
                            .await
                            .unwrap();
                            index += 1
                        }
                        crate::sync_blobs::Piece::End => break,
                        crate::sync_blobs::Piece::Error(e) => panic!("{e}"),
                    }
                }
                stream.task.await.unwrap();
            }
            promote(
                &other.db,
                &other.key,
                &other.store,
                1,
                &self.store.device_verifying_key_b64().unwrap(),
                &op,
            )
            .await
            .unwrap();
        }
        apply_ready(&other.db, &other.key, &other.store, 1, &other.files)
            .await
            .unwrap();
    }
}
fn password(value: &str) -> serde_json::Value {
    serde_json::json!({"title":"Fixture","username":"owner","password":value,"url":"https://example.test","notes":"synthetic","category":"work","totp_secret":"JBSWY3DPEHPK3PXP"})
}
#[tokio::test]
async fn native_keys_reencrypt_replay_and_offline_delete_conflict_preserves_both() {
    let mut a = Device::new(1).await;
    let mut b = Device::new(2).await;
    a.connect(&mut b).await;
    let id = a
        .write("passwords", password("synthetic-original"), None)
        .await;
    a.send(&b).await;
    a.send(&b).await;
    let row = b.db.get_passwords(1).await.unwrap().remove(0);
    let root=crate::password_store::migrate(&b.db,&b.key,1).await.unwrap();
    assert_eq!(
        crate::password_store::decrypt(&row,&root,"password",&row.password,&b.key)
            .unwrap(),
        "synthetic-original"
    );
    assert!(
        crate::password_store::decrypt(&row,&root,"password",&row.password,&a.key)
            .is_err()
    );
    assert_eq!(b.db.get_passwords(1).await.unwrap().len(), 1);
    a.db.delete_password(id, 1).await.unwrap();
    b.write("passwords", password("synthetic-offline"), Some(row.id))
        .await;
    a.send(&b).await;
    b.send(&a).await;
    for d in [&a, &b] {
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sync_heads")
            .fetch_one(&d.db.pool)
            .await
            .unwrap();
        assert_eq!(count, 2);
        let versions: i64 = sqlx::query_scalar("SELECT count(*) FROM sync_oplog")
            .fetch_one(&d.db.pool)
            .await
            .unwrap();
        assert_eq!(versions, 3);
    }
    assert!(b.db.delete_password(row.id, 1).await.is_err());
    let ids: Vec<String> =
        sqlx::query_scalar("SELECT op_id FROM sync_oplog WHERE wire_version=2 ORDER BY id")
            .fetch_all(&a.db.pool)
            .await
            .unwrap();
    let mut op = read_op(&a.db, &a.key, &ids[0]).await.unwrap();
    op.payload["password"] = serde_json::json!("tampered");
    assert!(stage(
        &b.db,
        &b.key,
        &b.store,
        1,
        &a.store.device_verifying_key_b64().unwrap(),
        &op
    )
    .await
    .is_err());
    b.store
        .remove_sync_device(&a.store.device_verifying_key_b64().unwrap())
        .unwrap();
    assert!(authorize_peer(
        &b.db,
        &b.store,
        &a.store.device_verifying_key_b64().unwrap()
    )
    .await
    .is_err());
}
#[tokio::test]
async fn standalone_totp_and_note_survive_native_rebinding() {
    let mut a = Device::new(3).await;
    let mut b = Device::new(4).await;
    a.connect(&mut b).await;
    let otp = a.write("totp_entries",serde_json::json!({"issuer":"Fixture","account":"synthetic","secret_uri":"otpauth://totp/Fixture:synthetic?secret=JBSWY3DPEHPK3PXP&issuer=Fixture","algorithm":"SHA1","digits":6,"period":30}),None).await;
    let mut tx = a.db.pool.begin().await.unwrap();
    let id = crate::commands::notes::sync_write(
        &mut tx,
        &a.key,
        1,
        None,
        "Note",
        "Texte synthétique",
        None,
    )
    .await
    .unwrap();
    finish_note(&mut tx, 1, id).await.unwrap();
    let folder = crate::folder_store::ensure_path(&mut tx, &a.key, 1, &["Codes et notes"]).await.unwrap().unwrap();
    crate::folder_store::assign(&mut tx, &a.key, 1, "totp_entries", otp, Some(&folder)).await.unwrap();
    crate::folder_store::assign(&mut tx, &a.key, 1, "secure_notes", id, Some(&folder)).await.unwrap();
    tx.commit().await.unwrap();
    a.send(&b).await;
    let raw: String = sqlx::query_scalar(&format!(
        "SELECT {} FROM secure_notes n",
        snapshot("secure_notes", "n").unwrap()
    ))
    .fetch_one(&b.db.pool)
    .await
    .unwrap();
    let raw = serde_json::from_str(&raw).unwrap();
    let plain = crate::commands::notes::sync_plain(&raw, &b.key).unwrap();
    assert_eq!(plain["body"], "Texte synthétique");
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM totp_entries")
        .fetch_one(&b.db.pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
    crate::folder_store::validate_restored(&b.db, &b.key, 1).await.unwrap();
    for table in ["totp_entries", "secure_notes"] {
        let assigned: String = sqlx::query_scalar(&format!("SELECT folder_id FROM {table}")).fetch_one(&b.db.pool).await.unwrap();
        assert_eq!(assigned, folder);
    }
}

impl Device {
    async fn worker(&self) -> crate::transfer::registry_sync::RegistrySync {
        let token = Arc::new(tokio::sync::Mutex::new(Some("fixture-session".into())));
        let isolation = Arc::new(tokio::sync::Mutex::new(false));
        let mut store = crate::transfer::trust_store::TrustStore::load(self._dir.path()).unwrap();
        store.unlock(&self.key).unwrap();
        crate::transfer::registry_sync::RegistrySync {
            group: Default::default(),
            trust_store: Arc::new(tokio::sync::Mutex::new(store)),
            session_token: token.clone(),
            isolation: isolation.clone(),
            token: "fixture-session".into(),
            content: Some(crate::transfer::content_sync::Runtime {
                monitor: Default::default(),
                lifecycle: Arc::new(tokio::sync::RwLock::new(())),
                session: Arc::new(tokio::sync::Mutex::new(Some(crate::vault::VaultSession {
                    vault_id: "fixture".into(),
                    user_id: 1,
                    key: self
                        .key
                        .use_key(|k| Ok::<_, String>(SecureKey::from_slice(k)))
                        .unwrap(),
                }))),
                db: Arc::new(tokio::sync::Mutex::new(Some(Database {
                    pool: self.db.pool.clone(),
                }))),
                files: self.files.clone(),
                token,
                expected: "fixture-session".into(),
                isolation,
                activity: Arc::new(tokio::sync::Mutex::new(std::time::Instant::now())),
                lock_minutes: Arc::new(tokio::sync::Mutex::new(60)),
            }),
        }
    }
}
use std::sync::Arc;
#[tokio::test]
async fn sync_lease_keeps_session_available_while_database_is_busy() {
    let device = Device::new(1).await;
    let worker = device.worker().await;
    let runtime = worker.content.as_ref().unwrap();
    let database = runtime.db.lock().await;
    let lease = runtime.lease();
    tokio::pin!(lease);
    // Poll exactly once: lease must wait for the database without retaining
    // the session that GUI file reads need while owning the database mutex.
    tokio::select! {
        biased;
        _ = &mut lease => panic!("database must still be busy"),
        _ = std::future::ready(()) => {}
    }
    assert!(runtime.session.try_lock().is_ok(), "sync holds the session while waiting for the database");
    drop(database);
    tokio::time::timeout(std::time::Duration::from_secs(1), lease).await.unwrap().unwrap();
}

fn status_state(runtime: &crate::transfer::content_sync::Runtime) -> crate::AppState {
    let mut state = crate::vault::tests::state();
    state.auth_lifecycle = runtime.lifecycle.clone();
    state.vault_session = runtime.session.clone();
    state.db = runtime.db.clone();
    state.session_token = runtime.token.clone();
    state.session = runtime.token.clone();
    state.last_activity = runtime.activity.clone();
    state.auto_lock_minutes = runtime.lock_minutes.clone();
    state.current_user_id = Arc::new(tokio::sync::Mutex::new(Some(1)));
    state.selected_vault = Arc::new(tokio::sync::Mutex::new(Some(crate::vault::Vault {
        descriptor: crate::vault::VaultDescriptor { id: "fixture".into(), name: "Synthetic".into(), schema_version: 1, created_at: "fixture".into() },
        directory: runtime.files.clone(),
    })));
    state
}

#[tokio::test]
async fn read_only_auto_lock_poll_does_not_cancel_or_wait_for_content_sync() {
    let device = Device::new(1).await;
    let worker = device.worker().await;
    let runtime = worker.content.as_ref().unwrap();
    let state = status_state(runtime);
    let lease = runtime.lease().await.unwrap();
    let checking = crate::commands::session::check_auto_lock_service(&state, crate::vault::VaultContext { vault_id: "fixture".into(), token: Some("fixture-session".into()) });
    tokio::pin!(checking);
    let status = tokio::select! {
        biased;
        result = &mut checking => Some(result.unwrap()),
        _ = std::future::ready(()) => None,
    };
    assert!(runtime.check().await.is_ok(), "a read-only status poll cancels an authenticated content exchange");
    assert_eq!(status.expect("status must not wait for a long content exchange")["locked"], false);
    drop(lease);
}

#[tokio::test]
async fn auto_lock_rechecks_fresh_activity_after_requesting_exclusive_access() {
    let device = Device::new(1).await;
    let worker = device.worker().await;
    let runtime = worker.content.as_ref().unwrap();
    let state = status_state(runtime);
    let exchange = runtime.lease().await.unwrap();
    *runtime.lock_minutes.lock().await = 1;
    *runtime.activity.lock().await = std::time::Instant::now() - std::time::Duration::from_secs(61);
    let checking = crate::commands::session::check_auto_lock_service(&state, crate::vault::VaultContext { vault_id: "fixture".into(), token: Some("fixture-session".into()) });
    tokio::pin!(checking);
    tokio::select! { biased; _ = &mut checking => panic!("expiry must wait for readers"), _ = std::future::ready(()) => {} }
    assert!(runtime.check().await.is_err());
    // An already in-flight activity notification wins before revocation.
    *runtime.activity.lock().await = std::time::Instant::now();
    drop(exchange);
    let status = tokio::time::timeout(std::time::Duration::from_secs(2), checking).await.unwrap().unwrap();
    assert_eq!(status["locked"], false);
    assert!(runtime.token.lock().await.is_some());
}
async fn tls_roundtrip(
    a: &crate::transfer::registry_sync::RegistrySync,
    b: &crate::transfer::registry_sync::RegistrySync,
) {
    use crate::transfer::{
        discovery::DiscoveredPeer,
        transport::{connect_to_peer, TransportListener},
    };
    let listener = TransportListener::bind(0).await.unwrap();
    let peer = DiscoveredPeer {
        name: "fixture".into(),
        addr: "127.0.0.1".into(),
        port: listener.local_port,
        method: "Direct".into(),
        verified: false,
    };
    // Real UI status polling runs concurrently with every authenticated TLS
    // exchange, including the long pagination and attachment cases.
    let status_states: Vec<_> = [a, b].into_iter().filter_map(|w| w.content.as_ref()).map(status_state).collect();
    let completed = std::sync::atomic::AtomicUsize::new(0);
    let (left, right, ()) = tokio::join!(
        async {
            let result = a.guarded_exchange(listener.accept().await.unwrap(), true).await;
            completed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            result
        },
        async {
            let result = b.guarded_exchange(connect_to_peer(&peer).await.unwrap(), false).await;
            completed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            result
        },
        async {
            while completed.load(std::sync::atomic::Ordering::SeqCst) != 2 {
                for state in &status_states {
                    let status = crate::commands::session::check_auto_lock_service(state, crate::vault::VaultContext { vault_id: "fixture".into(), token: Some("fixture-session".into()) }).await.unwrap();
                    assert_eq!(status["locked"], false);
                    #[cfg(desktop)]
                    assert_eq!(crate::autofill::supervisor_tick_for_test(state).await, (None, false));
                }
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
        },
    );
    assert!(
        left.is_ok() && right.is_ok(),
        "TLS endpoints: left={left:?}, right={right:?}"
    );
}
#[tokio::test]
async fn real_tls_hybrid_sync_pagination_conflict_resolution_and_cursor_resume() {
    let mut a = Device::new(5).await;
    let mut b = Device::new(6).await;
    a.connect(&mut b).await;
    let mut tx = a.db.pool.begin().await.unwrap();
    for n in 0..520 {
        crate::sync_portable::write_simple(
            &mut tx,
            "passwords",
            &password(&format!("synthetic-{n}")),
            &a.key,
            1,
            None,
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let aw = a.worker().await;
    let bw = b.worker().await;
    tls_roundtrip(&aw, &bw).await;
    assert_eq!(b.db.get_passwords(1).await.unwrap().len(), 520);
    tls_roundtrip(&aw, &bw).await;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sync_oplog")
        .fetch_one(&b.db.pool)
        .await
        .unwrap();
    assert_eq!(count, 520);
    let ai = a.db.get_passwords(1).await.unwrap()[0].id;
    // Locate the same stable object instead of comparing numeric IDs across devices.
    let object: String = sqlx::query_scalar(
        "SELECT entity_uuid FROM sync_entities WHERE entity_type='passwords' AND local_id=?",
    )
    .bind(ai)
    .fetch_one(&a.db.pool)
    .await
    .unwrap();
    let bi: i64 = sqlx::query_scalar("SELECT local_id FROM sync_entities WHERE entity_uuid=?")
        .bind(&object)
        .fetch_one(&b.db.pool)
        .await
        .unwrap();
    let _ = bi;
    a.write("passwords", password("branch-a"), Some(ai)).await;
    b.write("passwords", password("branch-b"), Some(bi)).await;
    tls_roundtrip(&aw, &bw).await;
    let chosen: String =
        sqlx::query_scalar("SELECT applied_op FROM sync_entities WHERE entity_uuid=?")
            .bind(&object)
            .fetch_one(&b.db.pool)
            .await
            .unwrap();
    resolve(&b.db, &b.key, &b.store, 1, &object, &chosen, &b.files)
        .await
        .unwrap();
    tls_roundtrip(&aw, &bw).await;
    for d in [&a, &b] {
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sync_heads WHERE entity_uuid=?")
            .bind(&object)
            .fetch_one(&d.db.pool)
            .await
            .unwrap();
        assert_eq!(count, 1);
    }
}
#[tokio::test]
async fn encrypted_attachment_stream_resumes_after_restart_and_rebinds_note() {
    let mut a = Device::new(7).await;
    let mut b = Device::new(8).await;
    a.connect(&mut b).await;
    sqlx::query(
        "INSERT INTO sqlite_sequence(name,seq) VALUES('secure_files',100),('secure_notes',1000)",
    )
    .execute(&b.db.pool)
    .await
    .unwrap();
    let bytes = Zeroizing::new((0..180_001).map(|n| (n % 251) as u8).collect::<Vec<_>>());
    let path = a.files.join("fixture.senc");
    a.key
        .use_key(|k| {
            crate::commands::files::publish_new_file(&path, |output| {
                secure_vault_crypto::encrypt_stream(
                    k.try_into().unwrap(),
                    &mut std::io::Cursor::new(&*bytes),
                    output,
                    65536,
                )
                .map_err(|e| e.to_string())
            })
        })
        .unwrap();
    let mut tx = a.db.pool.begin().await.unwrap();
    let id=sqlx::query("INSERT INTO secure_files(user_id,filename,file_path,file_size,mime_type,integrity_hash) VALUES(1,'',?,?,'application/octet-stream',?)").bind(path.to_str().unwrap()).bind(bytes.len()as i64).bind(hex::encode(secure_vault_crypto::blake3_hash(&bytes))).execute(&mut *tx).await.unwrap().last_insert_rowid();
    crate::file_catalog::bind_in_transaction(&mut tx, &a.key, id, 1, "pièce jointe.bin")
        .await
        .unwrap();
    let note = crate::commands::notes::sync_write(
        &mut tx,
        &a.key,
        1,
        None,
        "Avec pièce jointe",
        "Note indépendante",
        Some(id),
    )
    .await
    .unwrap();
    finish_note(&mut tx, 1, note).await.unwrap();
    tx.commit().await.unwrap();
    prepare(&a.db, &a.key, &a.store, 1, &a.files).await.unwrap();
    let opid: String = sqlx::query_scalar(
        "SELECT op_id FROM sync_oplog WHERE entity_type='secure_files' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&a.db.pool)
    .await
    .unwrap();
    let op = read_op(&a.db, &a.key, &opid).await.unwrap();
    let peer = a.store.device_verifying_key_b64().unwrap();
    stage(&b.db, &b.key, &b.store, 1, &peer, &op).await.unwrap();
    let mut source =
        crate::sync_blobs::start(&a.db, &opid, &serde_json::Value::Null, &a.key, &a.files)
            .await
            .unwrap();
    let Some(crate::sync_blobs::Piece::Data(first)) = source.rx.recv().await else {
        panic!("chunk")
    };
    crate::sync_blobs::save_chunk(&b.db, &opid, 0, &first, &b.key)
        .await
        .unwrap();
    drop(source.rx);
    let _ = source.task.await;
    // Re-open SQLite and validate that the durable chunk offset is reused.
    b.db.pool.close().await;
    b.db = Database::new(&b._dir.path().join("db")).await.unwrap();
    b.db.initialize().await.unwrap();
    assert_eq!(
        stage(&b.db, &b.key, &b.store, 1, &peer, &op).await.unwrap(),
        first.len() as u64
    );
    // A corrupted encrypted resume cache cannot be promoted or poison the next
    // resume offset. The signed descriptor remains available for a full retry.
    sqlx::query("UPDATE sync_blob_chunks SET ciphertext='synthetic-corruption' WHERE op_id=?")
        .bind(&opid)
        .execute(&b.db.pool)
        .await
        .unwrap();
    assert!(promote(&b.db, &b.key, &b.store, 1, &peer, &op)
        .await
        .is_err());
    assert_eq!(
        stage(&b.db, &b.key, &b.store, 1, &peer, &op).await.unwrap(),
        0
    );
    crate::sync_blobs::save_chunk(&b.db, &opid, 0, &first, &b.key)
        .await
        .unwrap();
    assert_eq!(
        stage(&b.db, &b.key, &b.store, 1, &peer, &op).await.unwrap(),
        first.len() as u64
    );
    let aw = a.worker().await;
    let bw = b.worker().await;
    tls_roundtrip(&aw, &bw).await;
    let file: crate::database::SecureFile = sqlx::query_as("SELECT * FROM secure_files")
        .fetch_one(&b.db.pool)
        .await
        .unwrap();
    assert_ne!(file.id, id);
    let mut output = Zeroizing::new(Vec::new());
    crate::file_catalog::decrypt_into(
        &file,
        std::path::Path::new(&file.file_path),
        &b.key,
        &mut *output,
    )
    .unwrap();
    assert_eq!(*output, *bytes);
    let raw: String = sqlx::query_scalar(&format!(
        "SELECT {} FROM secure_notes n",
        snapshot("secure_notes", "n").unwrap()
    ))
    .fetch_one(&b.db.pool)
    .await
    .unwrap();
    let mut raw: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let stored: String = sqlx::query_scalar(
        "SELECT source_snapshot FROM sync_oplog WHERE entity_type='secure_files' LIMIT 1",
    )
    .fetch_one(&a.db.pool)
    .await
    .unwrap();
    let _ = stored;
    // Inspect the authenticated destination body and relation through its snapshot helper.
    let mut tx = b.db.pool.begin().await.unwrap();
    sqlx::query("UPDATE secure_notes SET encrypted_title=encrypted_title||'' WHERE id=id")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    raw["__attachment"] = serde_json::from_str::<serde_json::Value>(
        &sqlx::query_scalar::<_, String>(&format!(
            "SELECT {} FROM secure_files f",
            snapshot("secure_files", "f").unwrap()
        ))
        .fetch_one(&b.db.pool)
        .await
        .unwrap(),
    )
    .unwrap();
    raw["__attachment_uuid"] = op.object.clone().into();
    assert_eq!(
        crate::commands::notes::sync_plain(&raw, &b.key).unwrap()["body"],
        "Note indépendante"
    );
    let pending: i64 = sqlx::query_scalar("SELECT count(*) FROM sync_oplog WHERE processed=0")
        .fetch_one(&b.db.pool)
        .await
        .unwrap();
    assert_eq!(pending, 0);
}
#[tokio::test]
async fn cards_documents_keys_and_passkeys_are_decrypted_by_independent_destination() {
    let mut a = Device::new(9).await;
    let mut b = Device::new(10).await;
    a.connect(&mut b).await;
    a.write("payment_cards",serde_json::json!({"title":"Fixture","cardholder_name":"Synthetic","card_number":"4111111111111111","brand":"visa","last4":"1111","exp_month":"12","exp_year":"2030","cvv":"123","notes":null}),None).await;
    a.write("identity_documents",serde_json::json!({"doc_type":"passport","title":"Fixture","full_name":"Synthetic","document_number":"SYNTHETIC","issuing_authority":null,"issue_date":null,"expiry_date":null,"nationality":null,"birth_date":null,"notes":null,"sd_jwt_credential":null}),None).await;
    a.write("secure_keys",serde_json::json!({"key_name":"API fixture","key_type":"symmetric","algorithm":"opaque","key_data":"synthetic-api-key"}),None).await;
    let request = crate::passkey_service::Ceremony {
        mode: "create".into(),
        origin: "https://example.test".into(),
        rp_id: "example.test".into(),
        rp_name: "Fixture".into(),
        challenge: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE".into(),
        user_handle: vec![1, 2, 3],
        user_name: "fixture".into(),
        display_name: "Synthetic".into(),
        algorithm: -8,
        allow: vec![],
        exclude: vec![],
        cred_props: false,
    };
    let stage = crate::passkey_service::prepare_registration(&a.db, &a.key, 1, &request)
        .await
        .unwrap();
    crate::passkey_service::commit_registration(&a.db, 1, stage)
        .await
        .unwrap();
    a.write("autofill_profiles", serde_json::json!({"title":"Profil fixture","given_name":"Synthetic","email":"fixture@example.test"}),None).await;
    let mut tx = a.db.pool.begin().await.unwrap();
    let folder = crate::folder_store::ensure_path(&mut tx, &a.key, 1, &["Données personnelles"]).await.unwrap().unwrap();
    for table in ["payment_cards","identity_documents","secure_keys","passkeys","autofill_profiles"] {
        let id: i64 = sqlx::query_scalar(&format!("SELECT id FROM {table}")).fetch_one(&mut *tx).await.unwrap();
        crate::folder_store::assign(&mut tx, &a.key, 1, table, id, Some(&folder)).await.unwrap();
    }
    tx.commit().await.unwrap();
    a.send(&b).await;
    crate::folder_store::validate_restored(&b.db, &b.key, 1).await.unwrap();
    for table in [
        "payment_cards",
        "identity_documents",
        "secure_keys",
        "passkeys",
        "autofill_profiles",
    ] {
        let raw: String = sqlx::query_scalar(&format!(
            "SELECT {} FROM {table} n",
            snapshot(table, "n").unwrap()
        ))
        .fetch_one(&b.db.pool)
        .await
        .unwrap();
        let raw: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(raw["folder_id"].as_str(), Some(folder.as_str()));
        let plain = crate::sync_portable::decode(table, &raw, &b.key).unwrap();
        match table {
            "payment_cards" => assert_eq!(plain.0["card_number"], "4111111111111111"),
            "identity_documents" => assert_eq!(plain.0["document_number"], "SYNTHETIC"),
            "secure_keys" => assert_eq!(plain.0["key_data"], "synthetic-api-key"),
            "passkeys" => assert_eq!(plain.0["rp_id"], "example.test"),
            "autofill_profiles" => assert_eq!(plain.0["title"], "Profil fixture"),
            _ => unreachable!(),
        };
    }
    let pending: i64 = sqlx::query_scalar("SELECT count(*) FROM sync_oplog WHERE processed=0")
        .fetch_one(&b.db.pool)
        .await
        .unwrap();
    assert_eq!(pending, 0);
}
#[tokio::test]
async fn content_consent_group_and_lifecycle_are_enforced() {
    let mut a = Device::new(11).await;
    let mut b = Device::new(12).await;
    let original = space(&b.db).await.unwrap();
    assert!(join_space(&b.db, "../bad").await.is_err());
    assert_eq!(space(&b.db).await.unwrap(), original);
    a.connect(&mut b).await;
    a.write("passwords", password("synthetic"), None).await;
    prepare(&a.db, &a.key, &a.store, 1, &a.files).await.unwrap();
    assert!(join_space(&a.db, &uuid::Uuid::new_v4().to_string())
        .await
        .is_err());
    let id: String = sqlx::query_scalar("SELECT op_id FROM sync_oplog LIMIT 1")
        .fetch_one(&a.db.pool)
        .await
        .unwrap();
    let op = read_op(&a.db, &a.key, &id).await.unwrap();
    sqlx::query("UPDATE sync_content_peers SET enabled=0")
        .execute(&b.db.pool)
        .await
        .unwrap();
    assert!(stage(
        &b.db,
        &b.key,
        &b.store,
        1,
        &a.store.device_verifying_key_b64().unwrap(),
        &op
    )
    .await
    .is_err());
    let worker = a.worker().await;
    let runtime = worker.content.unwrap();
    let lease = runtime.lease().await.unwrap();
    let lifecycle = runtime.lifecycle.clone();
    let locking = tokio::spawn(async move {
        let _write = lifecycle.write().await;
    });
    tokio::task::yield_now().await;
    assert!(runtime.check().await.is_err());
    drop(lease);
    locking.await.unwrap();
    *runtime.isolation.lock().await = true;
    assert!(runtime.check().await.is_err());
    *runtime.isolation.lock().await = false;
    *runtime.token.lock().await = Some("new-session".into());
    assert!(runtime.lease().await.is_err());
}
#[tokio::test]
#[ignore = "Volume réel de 10000 opérations et trois appareils ; exécuter isolément avec ports locaux autorisés"]
async fn ten_thousand_operations_three_independent_tls_devices() {
    let mut a = Device::new(13).await;
    let mut b = Device::new(14).await;
    let mut c = Device::new(15).await;
    a.connect(&mut b).await;
    a.connect(&mut c).await;
    b.connect(&mut c).await;
    let mut tx = a.db.pool.begin().await.unwrap();
    for n in 0..10_000 {
        crate::sync_portable::write_simple(
            &mut tx,
            "passwords",
            &password(&format!("synthetic-volume-{n}")),
            &a.key,
            1,
            None,
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let aw = a.worker().await;
    let bw = b.worker().await;
    let cw = c.worker().await;
    eprintln!("volume: A → B");
    tls_roundtrip(&aw, &bw).await;
    eprintln!("volume: B → C");
    tls_roundtrip(&bw, &cw).await;
    eprintln!("volume: A ↔ C (idempotence)");
    tls_roundtrip(&aw, &cw).await;
    for d in [&a, &b, &c] {
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM passwords")
            .fetch_one(&d.db.pool)
            .await
            .unwrap();
        assert_eq!(count, 10_000);
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sync_oplog")
            .fetch_one(&d.db.pool)
            .await
            .unwrap();
        assert_eq!(count, 10_000);
        let pending: i64 = sqlx::query_scalar("SELECT count(*) FROM sync_oplog WHERE processed=0")
            .fetch_one(&d.db.pool)
            .await
            .unwrap();
        assert_eq!(pending, 0);
    }
}

#[tokio::test]
async fn legacy_vault_keys_blank_totp_and_device_bound_passkeys_do_not_block_replication() {
    let mut a = Device::new(21).await;
    let mut b = Device::new(22).await;
    a.connect(&mut b).await;

    // 1. Legacy v2.5 imported GPG key with RSA-4096 label (not in normalize_key_material).
    let enc_key_name = crate::crypto::encrypt_field_secure(
        "Legacy GPG",
        &a.key,
        1,
        "secure_keys",
        "key_name",
    )
    .unwrap();
    let enc_key_data = crate::crypto::encrypt_field_secure(
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlegacy-rsa-4096\n-----END PGP PRIVATE KEY BLOCK-----",
        &a.key,
        1,
        "secure_keys",
        "key_data",
    )
    .unwrap();
    a.db.create_secure_key(1, &enc_key_name, "gpg", &enc_key_data, "RSA-4096")
        .await
        .unwrap();

    // 2. Legacy v2.5 password with blank encrypted totp_secret.
    let enc_title =
        crate::crypto::encrypt_field_secure("Legacy Site", &a.key, 1, "passwords", "title")
            .unwrap();
    let enc_pw =
        crate::crypto::encrypt_field_secure("s3cr3t!", &a.key, 1, "passwords", "password")
            .unwrap();
    let enc_blank_totp =
        crate::crypto::encrypt_field_secure("   ", &a.key, 1, "passwords", "totp_secret")
            .unwrap();
    let pw_id = a
        .db
        .create_password(1, &enc_title, None, &enc_pw, None, None, None)
        .await
        .unwrap();
    a.db.set_password_totp_secret(pw_id, 1, Some(&enc_blank_totp))
        .await
        .unwrap();

    // 3. Pre-v3 local passkey (must be skipped cleanly as wire_version=-1, including its deletion).
    let legacy_pk_id = a
        .db
        .create_passkey(
            1,
            "legacy-cred-id",
            "example.test",
            "Example",
            "v2:aad:legacy-handle",
            "v2:aad:legacy-user",
            "v2:aad:legacy-display",
            -7,
            "legacy-pub",
            "v2:aad:legacy-priv",
        )
        .await
        .unwrap();
    a.db.delete_passkey(legacy_pk_id, 1).await.unwrap();

    let aw = a.worker().await;
    let bw = b.worker().await;
    tls_roundtrip(&aw, &bw).await;

    assert_eq!(b.db.get_passwords(1).await.unwrap().len(), 1);
    assert_eq!(b.db.get_secure_keys(1).await.unwrap().len(), 1);
    assert_eq!(b.db.get_passkeys(1).await.unwrap().len(), 0);

    // Local source metadata on device A remains untouched ("RSA-4096").
    let src_keys = a.db.get_secure_keys(1).await.unwrap();
    assert_eq!(src_keys[0].algorithm, "RSA-4096");
}

#[tokio::test]
async fn real_tls_sync_preserves_folder_hierarchy_membership_and_deletions() {
    let mut a = Device::new(81).await;
    let mut b = Device::new(82).await;
    a.connect(&mut b).await;
    // Distinct local record IDs and master keys must not affect folder identity.
    sqlx::query("INSERT INTO sqlite_sequence(name,seq) VALUES('passwords',100)")
        .execute(&b.db.pool).await.unwrap();
    let id = a.write("passwords", password("folder fixture"), None).await;
    let path = a.files.join("folder-fixture.senc");
    let (size, hash) = crate::commands::files::publish_new_file(&path, |writer| {
        crate::crypto::encrypt_file_stream_with_hash(&a.key, &mut &b"fixture attachment"[..], writer, 0).map_err(|e| e.to_string())
    }).unwrap();
    let file_id = crate::file_catalog::create(&a.db, &a.key, 1, "fixture.txt", path.to_str().unwrap(),
        size as i64, None, Some(&hash)).await.unwrap();
    let mut tx = a.db.pool.begin().await.unwrap();
    let note_id = crate::commands::notes::sync_write(&mut tx, &a.key, 1, None, "Fixture", "Note fixture", Some(file_id)).await.unwrap();
    finish_note(&mut tx, 1, note_id).await.unwrap();
    let child = crate::folder_store::ensure_path(&mut tx, &a.key, 1, &["Work", "Project"]).await.unwrap().unwrap();
    let empty = crate::folder_store::ensure_path(&mut tx, &a.key, 1, &["Work", "Empty"]).await.unwrap().unwrap();
    crate::folder_store::assign(&mut tx, &a.key, 1, "passwords", id, Some(&child)).await.unwrap();
    crate::folder_store::assign(&mut tx, &a.key, 1, "secure_files", file_id, Some(&child)).await.unwrap();
    crate::folder_store::assign(&mut tx, &a.key, 1, "secure_notes", note_id, Some(&child)).await.unwrap();
    crate::imported_attachments::link(&mut tx,&a.key,1,file_id,("passwords",id)).await.unwrap();
    crate::imported_attachments::link(&mut tx,&a.key,1,file_id,("secure_notes",note_id)).await.unwrap();
    crate::file_catalog::bind_in_transaction(&mut tx,&a.key,file_id,1,"fixture.txt").await.unwrap();
    tx.commit().await.unwrap();
    let aw = a.worker().await;
    let bw = b.worker().await;
    tls_roundtrip(&aw, &bw).await;
    let row = b.db.get_passwords(1).await.unwrap().remove(0);
    assert_ne!(row.id, id);
    let mut conn = b.db.pool.acquire().await.unwrap();
    let tree = crate::folder_store::load(&mut conn, &b.key, 1).await.unwrap();
    assert_eq!(tree.len(), 4);
    let parent = tree.iter().find(|f| f.name == "Work").unwrap().id.clone();
    assert_eq!(tree.iter().find(|f| f.id == child).unwrap().parent_id.as_deref(), Some(parent.as_str()));
    assert!(tree.iter().any(|f| f.id == empty));
    assert_eq!(crate::folder_store::membership(&mut conn, &b.key, 1, "passwords", row.id).await.unwrap(), Some(child.clone()));
    let target_file: crate::database::SecureFile = sqlx::query_as("SELECT * FROM secure_files").fetch_one(&mut *conn).await.unwrap();
    let target_note: i64 = sqlx::query_scalar("SELECT id FROM secure_notes").fetch_one(&mut *conn).await.unwrap();
    assert_eq!(crate::folder_store::membership(&mut conn,&b.key,1,"secure_files",target_file.id).await.unwrap(),Some(child.clone()));
    assert_eq!(crate::folder_store::membership(&mut conn,&b.key,1,"secure_notes",target_note).await.unwrap(),Some(child.clone()));
    let linked: i64 = sqlx::query_scalar("SELECT file_id FROM note_attachments WHERE note_id=?").bind(target_note).fetch_one(&mut *conn).await.unwrap();
    assert_eq!(linked, target_file.id);
    let imported=crate::imported_attachments::all(&b.db,&b.key,1).await.unwrap();
    assert_eq!(imported.len(),2);
    assert!(imported.contains(&(target_file.id,("passwords",row.id))));
    assert!(imported.contains(&(target_file.id,("secure_notes",target_note))));
    let mut clear = Vec::new();
    crate::file_catalog::decrypt_into(&target_file, std::path::Path::new(&target_file.file_path), &b.key, &mut clear).unwrap();
    assert_eq!(clear,b"fixture attachment");
    drop(conn);
    // Rename on the other device, move the credential to the default folder,
    // then delete its former folder. Every operation must be replicated.
    let mut tx = b.db.pool.begin().await.unwrap();
    crate::folder_store::sync_apply(&mut tx, &b.key, 1, &parent, Some(&serde_json::json!({"folder_uuid":parent,"name":"Renamed","parent_id":null}))).await.unwrap();
    crate::folder_store::assign(&mut tx, &b.key, 1, "passwords", row.id, None).await.unwrap();
    crate::folder_store::assign(&mut tx, &b.key, 1, "secure_notes", target_note, None).await.unwrap();
    crate::folder_store::assign(&mut tx, &b.key, 1, "secure_files", target_file.id, None).await.unwrap();
    crate::folder_store::sync_apply(&mut tx, &b.key, 1, &child, None).await.unwrap();
    tx.commit().await.unwrap();
    tls_roundtrip(&aw, &bw).await;
    let mut conn = a.db.pool.acquire().await.unwrap();
    let tree = crate::folder_store::load(&mut conn, &a.key, 1).await.unwrap();
    assert!(tree.iter().any(|f| f.id == parent && f.name == "Renamed"));
    assert!(!tree.iter().any(|f| f.id == child));
    assert_eq!(crate::folder_store::membership(&mut conn, &a.key, 1, "passwords", id).await.unwrap(), None);
    assert_eq!(crate::folder_store::membership(&mut conn, &a.key, 1, "secure_files", file_id).await.unwrap(), None);
    assert_eq!(crate::folder_store::membership(&mut conn, &a.key, 1, "secure_notes", note_id).await.unwrap(), None);
    drop(conn);
    // Concurrent folder renames use the existing explicit conflict mechanism.
    for (d, name) in [(&a, "Branch A"), (&b, "Branch B")] {
        let mut tx = d.db.pool.begin().await.unwrap();
        crate::folder_store::sync_apply(&mut tx, &d.key, 1, &parent, Some(&serde_json::json!({"folder_uuid":parent,"name":name,"parent_id":null}))).await.unwrap();
        tx.commit().await.unwrap();
    }
    tls_roundtrip(&aw, &bw).await;
    let heads: i64 = sqlx::query_scalar("SELECT count(*) FROM sync_heads WHERE entity_uuid=?").bind(&parent).fetch_one(&b.db.pool).await.unwrap();
    assert_eq!(heads, 2);
    let chosen: String = sqlx::query_scalar("SELECT applied_op FROM sync_entities WHERE entity_uuid=?").bind(&parent).fetch_one(&b.db.pool).await.unwrap();
    resolve(&b.db, &b.key, &b.store, 1, &parent, &chosen, &b.files).await.unwrap();
    tls_roundtrip(&aw, &bw).await;
    let names = async |d: &Device| {
        let mut conn = d.db.pool.acquire().await.unwrap();
        crate::folder_store::load(&mut conn, &d.key, 1).await.unwrap().into_iter().find(|f| f.id == parent).unwrap().name
    };
    assert_eq!(names(&a).await, names(&b).await);
}
