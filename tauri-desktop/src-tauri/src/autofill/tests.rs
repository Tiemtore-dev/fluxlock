use super::*;
use tauri::test::{mock_builder, mock_context, noop_assets, MockRuntime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn channel() -> (snow::TransportState, snow::TransportState) {
    let mut a = fluxlock_autofill_protocol::handshake(&[1; 64], true).unwrap();
    let mut b = fluxlock_autofill_protocol::handshake(&[2; 64], false).unwrap();
    let mut out = [0; fluxlock_autofill_protocol::MAX_HANDSHAKE];
    let mut tmp = [0; fluxlock_autofill_protocol::MAX_HANDSHAKE];
    let n = a.write_message(&[], &mut out).unwrap();
    b.read_message(&out[..n], &mut tmp).unwrap();
    let n = b.write_message(&[], &mut out).unwrap();
    a.read_message(&out[..n], &mut tmp).unwrap();
    let n = a.write_message(&[], &mut out).unwrap();
    b.read_message(&out[..n], &mut tmp).unwrap();
    (
        a.into_transport_mode().unwrap(),
        b.into_transport_mode().unwrap(),
    )
}
const PASSWORD: &str = "synthetic master password 2379";

#[tokio::test]
async fn idle_native_supervisor_does_not_queue_a_vault_transition() {
    let f = fixture().await;
    let state = f.app.state::<AppState>();
    let _exchange = state.auth_lifecycle.read().await;
    let tick = super::ipc::supervisor_tick(&state);
    tokio::pin!(tick);
    let result = tokio::select! {
        biased;
        result = &mut tick => Some(result),
        _ = std::future::ready(()) => None,
    };
    assert!(state.auth_lifecycle.try_read().is_ok(), "idle one-second supervisor queues a writer and cancels content sync");
    assert_eq!(result, Some((None, false)));
}

#[tokio::test]
async fn native_supervisor_expires_browser_capability_without_cancelling_vault_readers() {
    let f = fixture().await;
    let state = f.app.state::<AppState>();
    let window = {
        let mut pending = state.autofill.pending.lock().await;
        let p = pending.as_mut().unwrap();
        p.expires = Instant::now() - Duration::from_secs(1);
        p.window.clone()
    };
    let _exchange = state.auth_lifecycle.read().await;
    let result = tokio::time::timeout(Duration::from_secs(2), super::ipc::supervisor_tick(&state)).await.unwrap();
    assert_eq!(result, (Some(window), false));
    assert!(state.autofill.pending.lock().await.is_none());
    assert!(state.auth_lifecycle.try_read().is_ok());
    assert!(state.vault_session.lock().await.is_none());
    assert!(!state.autofill.busy.load(Ordering::SeqCst));
}

#[tokio::test]
async fn native_supervisor_still_revokes_a_genuinely_expired_vault_session() {
    let dir = tempfile::tempdir().unwrap();
    let state = crate::vault::tests::state();
    crate::vault::initialize(&state, dir.path()).await.unwrap();
    crate::vault::create(&state, crate::vault::CreateVaultRequest {
        name: "Supervisor fixture".into(), username: "synthetic".into(), email: "supervisor@example.test".into(), password: PASSWORD.into(),
    }).await.unwrap();
    *state.auto_lock_minutes.lock().await = 1;
    *state.last_activity.lock().await = Instant::now() - Duration::from_secs(61);
    let exchange = state.auth_lifecycle.read().await;
    let tick = super::ipc::supervisor_tick(&state);
    tokio::pin!(tick);
    tokio::select! { biased; _ = &mut tick => panic!("revocation must wait for existing readers"), _ = std::future::ready(()) => {} }
    assert!(state.auth_lifecycle.try_read().is_err(), "a real expiration must request revocation");
    drop(exchange);
    assert!(tokio::time::timeout(Duration::from_secs(5), tick).await.unwrap().1);
    assert!(state.vault_session.lock().await.is_none());
    assert!(state.session_token.lock().await.is_none());
}

#[tokio::test]
async fn card_fill_uses_bound_selected_fields_and_never_releases_a_copied_pan() {
    for (tamper, changed) in [(false, None), (true, None)].into_iter().chain(
        crate::card_store::FIELDS
            .iter()
            .map(|field| (false, Some(*field))),
    ) {
        let f = fixture().await;
        let state = f.app.state::<AppState>();
        {
            let mut pending = state.autofill.pending.lock().await;
            let p = pending.as_mut().unwrap();
            let key = p.key.as_ref().unwrap();
            let database = state.db.lock().await;
            let db = database.as_ref().unwrap();
            let a = serde_json::json!({"title":"Card A","cardholder_name":"Synthetic A","card_number":"4111111111111111","brand":"Visa","last4":"1111","exp_month":"12","exp_year":"2030","cvv":"123","notes":null});
            let mut b = a.clone();
            b["title"] = "Card B".into();
            b["cardholder_name"] = "Synthetic B".into();
            b["card_number"] = "5555555555554444".into();
            b["cvv"] = "456".into();
            b["last4"] = "4444".into();
            b["brand"] = "Mastercard".into();
            let first = crate::card_store::write(db, key, p.user, &a, None)
                .await
                .unwrap();
            let second = crate::card_store::write(db, key, p.user, &b, None)
                .await
                .unwrap();
            if tamper {
                sqlx::query("UPDATE payment_cards SET card_number=(SELECT card_number FROM payment_cards WHERE id=?) WHERE id=?").bind(first).bind(second).execute(&db.pool).await.unwrap();
            }
            p.card_candidates = card_candidates(db, key, p.user).await.unwrap();
            p.card_mode = true;
            if let Some(field) = changed {
                let root = crate::card_store::migrate(db, key, p.user).await.unwrap();
                let row = db.get_payment_card(second, p.user).await.unwrap().unwrap();
                let cipher = crate::card_store::binding(&row, &root)
                    .unwrap()
                    .encrypt("changed after selection", field, key)
                    .unwrap();
                // Field names come exclusively from the fixed native allowlist.
                sqlx::query(&format!("UPDATE payment_cards SET {field}=? WHERE id=?"))
                    .bind(cipher)
                    .bind(second)
                    .execute(&db.pool)
                    .await
                    .unwrap();
            }
        }
        let (mut client, mut server) = channel();
        let list = call(
            &f,
            serde_json::json!({"op":"list_card_candidates","request_id":f.request,"offset":0}),
            &mut client,
            &mut server,
        )
        .await
        .unwrap();
        assert_eq!(list["total"], 2);
        assert!(!list.to_string().contains("5555555555554444"));
        assert!(!list.to_string().contains("cvv"));
        let handle = list["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["username"].as_str().unwrap().starts_with("Card B "))
            .unwrap()["handle"]
            .clone();
        let mut other = f.target.clone();
        other.document_id = "changed-document".into();
        assert!(call(&f,serde_json::json!({"op":"select_and_fill_card","request_id":f.request,"handle":handle,"target":other}),&mut client,&mut server).await.is_err());
        let response=call(&f,serde_json::json!({"op":"select_and_fill_card","request_id":f.request,"handle":handle,"target":f.target}),&mut client,&mut server).await;
        if tamper || changed.is_some() {
            assert!(
                response.is_err(),
                "changed or substituted card was released after selection: {changed:?}"
            )
        } else {
            let response = response.unwrap();
            assert_eq!(response["card_number"], "5555555555554444");
            assert_eq!(response["cvv"], "456");
            assert_eq!(response["cardholder_name"], "Synthetic B");
        }
        assert!(state.autofill.pending.lock().await.is_none());
        assert!(!state.autofill.busy.load(Ordering::SeqCst));
        assert!(call(&f,serde_json::json!({"op":"select_and_fill_card","request_id":f.request,"handle":handle,"target":f.target}),&mut client,&mut server).await.is_err());
    }
}

async fn wire_send(stream: &mut tokio::io::DuplexStream, packet: &[u8]) {
    let frame = serde_json::to_vec(&serde_json::json!({"version":2,"frame":base64::engine::general_purpose::STANDARD.encode(packet)})).unwrap();
    stream
        .write_all(&(frame.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&frame).await.unwrap();
}
async fn wire_read(stream: &mut tokio::io::DuplexStream) -> Result<Vec<u8>, ()> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).await.map_err(|_| ())?;
    let len = u32::from_be_bytes(header) as usize;
    assert!(len <= 65536);
    let mut frame = vec![0; len];
    stream.read_exact(&mut frame).await.map_err(|_| ())?;
    let frame: serde_json::Value = serde_json::from_slice(&frame).unwrap();
    assert_eq!(frame["version"], 2);
    Ok(base64::engine::general_purpose::STANDARD
        .decode(frame["frame"].as_str().unwrap())
        .unwrap())
}

#[tokio::test]
async fn real_pq_ipc_authenticates_the_profile_but_never_releases_accounts_before_vault_auth() {
    let f = fixture().await;
    let state = f.app.state::<AppState>();
    state.autofill.pending.lock().await.take();
    state.autofill.busy.store(false, Ordering::SeqCst);
    let identity = state.autofill.identity.lock().await;
    let expected =
        fluxlock_autofill_protocol::public_identity(&identity.as_ref().unwrap().key().unwrap());
    drop(identity);
    let (mut client_stream, server_stream) = tokio::io::duplex(65536);
    let server = ipc::connection(f.app.handle().clone(), server_stream);
    let client = async move {
        let mut client = fluxlock_autofill_protocol::handshake(&[1; 64], true).unwrap();
        let mut out = vec![0; fluxlock_autofill_protocol::MAX_HANDSHAKE];
        let n = client.write_message(&[], &mut out).unwrap();
        wire_send(&mut client_stream, &out[..n]).await;
        let second = wire_read(&mut client_stream).await.unwrap();
        client.read_message(&second, &mut []).unwrap();
        assert_eq!(client.remote_identity().unwrap(), expected);
        let n = client.write_message(&[], &mut out).unwrap();
        let fingerprint = fluxlock_autofill_protocol::fingerprint(client.get_handshake_hash());
        wire_send(&mut client_stream, &out[..n]).await;
        let mut channel = client.into_transport_mode().unwrap();
        let welcome = wire_read(&mut client_stream).await.unwrap();
        let plain = fluxlock_autofill_protocol::decrypt(&mut channel, &welcome).unwrap();
        let welcome: serde_json::Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(welcome["state"], "connected");
        assert_eq!(welcome["biometric_available"], false);
        assert_eq!(
            welcome["capabilities"],
            serde_json::json!([
                "save_review_v1",
                "save_review_v2",
                "biometric_v1",
                "browser_info_v1",
                "totp_v1",
                "card_copy_v1",
                "profiles_v1",
                "related_origins_v1",
                "page_passkey_v1",
                "login_hints_v1",
                "form_mapping_v1",
                "local_history_v1"
            ])
        );
        assert_eq!(welcome["fingerprint"], fingerprint);
        let request =
            serde_json::to_vec(&serde_json::json!({"op":"begin_fill","target":f.target})).unwrap();
        let bytes = fluxlock_autofill_protocol::encrypt(&mut channel, &request).unwrap();
        wire_send(&mut client_stream, &bytes).await;
        let response = wire_read(&mut client_stream).await.unwrap();
        let response = fluxlock_autofill_protocol::decrypt(&mut channel, &response).unwrap();
        let response: serde_json::Value = serde_json::from_slice(&response).unwrap();
        assert_eq!(response["state"], "auth_required");
        let request=serde_json::to_vec(&serde_json::json!({"op":"list_candidates","request_id":response["request_id"],"offset":0})).unwrap();
        let bytes = fluxlock_autofill_protocol::encrypt(&mut channel, &request).unwrap();
        wire_send(&mut client_stream, &bytes).await;
        assert!(wire_read(&mut client_stream).await.is_err());
    };
    let (result, ()) = tokio::join!(server, client);
    assert!(result.is_err());
    assert!(state.autofill.pending.lock().await.is_none());
    assert!(!state.autofill.busy.load(Ordering::SeqCst));
}

#[tokio::test]
async fn same_x25519_key_with_an_unpaired_mldsa_identity_receives_only_an_encrypted_pairing_refusal() {
    let f = fixture().await;
    let state = f.app.state::<AppState>();
    state.autofill.pending.lock().await.take();
    state.autofill.busy.store(false, Ordering::SeqCst);
    let (mut client_stream, server_stream) = tokio::io::duplex(65536);
    let server = ipc::connection(f.app.handle().clone(), server_stream);
    let client = async move {
        let mut seed = [1; 64];
        seed[32..].fill(9);
        let mut client = fluxlock_autofill_protocol::handshake(&seed, true).unwrap();
        let mut out = vec![0; fluxlock_autofill_protocol::MAX_HANDSHAKE];
        let n = client.write_message(&[], &mut out).unwrap();
        wire_send(&mut client_stream, &out[..n]).await;
        let second = wire_read(&mut client_stream).await.unwrap();
        client.read_message(&second, &mut []).unwrap();
        let n = client.write_message(&[], &mut out).unwrap();
        let fingerprint = fluxlock_autofill_protocol::fingerprint(client.get_handshake_hash());
        wire_send(&mut client_stream, &out[..n]).await;
        let mut channel = client.into_transport_mode().unwrap();
        let refusal = wire_read(&mut client_stream).await.unwrap();
        let refusal = fluxlock_autofill_protocol::decrypt(&mut channel, &refusal).unwrap();
        let refusal: serde_json::Value = serde_json::from_slice(&refusal).unwrap();
        assert_eq!(refusal, serde_json::json!({"state":"error","code":"pairing_required","fingerprint":fingerprint}));
        assert!(wire_read(&mut client_stream).await.is_err());
    };
    let (result, ()) = tokio::join!(server, client);
    assert!(result.is_err());
    assert!(state.autofill.pending.lock().await.is_none());
    assert!(!state.autofill.busy.load(Ordering::SeqCst));
}
struct Fixture {
    _dir: tempfile::TempDir,
    app: tauri::App<MockRuntime>,
    target: Target,
    peer: String,
    request: String,
}
async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let state = crate::vault::tests::state();
    crate::vault::initialize(&state, dir.path()).await.unwrap();
    let created = crate::vault::create(
        &state,
        crate::vault::CreateVaultRequest {
            name: "Test".into(),
            username: "test-user".into(),
            email: "user@example.test".into(),
            password: PASSWORD.into(),
        },
    )
    .await
    .unwrap();
    let user = created.auth.user_id.unwrap();
    let key = crate::get_or_fetch_vault_key(&state, user).await.unwrap();
    let guard = state.db.lock().await;
    let db = guard.as_ref().unwrap();
    for (origin, name, password) in [
        (
            "https://example.com/login",
            "one@example.test",
            "SELECTED_SECRET_1976",
        ),
        (
            "https://example.com",
            "two@example.test",
            "OTHER_SECRET_2439",
        ),
        (
            "https://example.com.evil.test",
            "evil@example.test",
            "WRONG_SITE_SECRET",
        ),
    ] {
        let e = |s: &str| crate::crypto::encrypt_data_secure(s, &key).unwrap();
        db.create_password(
            user,
            &e("title"),
            Some(&e(name)),
            &e(password),
            Some(&e(origin)),
            None,
            None,
        )
        .await
        .unwrap();
    }
    let target = Target {
        origin: "https://example.com".into(),
        tab_id: 1,
        frame_id: 0,
        document_id: "document-one".into(),
        nonce: token(),
    };
    // Deliberately put the second account first. Listing is ordered by update
    // time, not insertion; crossing a second on a busy runner exposed tests
    // that selected entries[0] but asserted the first-created account's secret.
    sqlx::query("UPDATE passwords SET updated_at = CASE WHEN id = 1 THEN '2020-01-01 00:00:00' ELSE '2021-01-01 00:00:00' END")
        .execute(&db.pool).await.unwrap();
    let candidates = candidates(db, &key, user, &target.origin).await.unwrap();
    drop(guard);
    let peer = hex::encode(fluxlock_autofill_protocol::public_identity(&[1; 64]));
    let request = token();
    let mut identity = identity::Identity::fresh();
    identity.profiles.push(identity::Profile {
        public: peer.clone(),
        vault_id: created.vault.id.clone(),
        name: "test".into(),
    });
    *state.autofill.identity.lock().await = Some(identity);
    crate::commands::session::lock_vault_data(&state).await;
    *state.autofill.pending.lock().await = Some(Pending {
        id: request.clone(),
        connection: "connection".into(),
        peer: peer.clone(),
        vault_id: created.vault.id,
        window: "autofill-auth-test".into(),
        browser_name: "Chromium".into(),
        auth_error: None,
        biometric_fallback_error: None,
        expires: Instant::now() + Duration::from_secs(30),
        target: Some(target.clone()),
        fingerprint: String::new(),
        preselected_login: None,
        history_mode: false,
        browser_confirmed: false,
        native_confirmed: false,
        accepted: true,
        verifying: false,
        authenticated: true,
        key: Some(key),
        user,
        candidates,
        card_mode: false,
        card_candidates: Vec::new(),
        totp_mode: false,
        profile_mode: false,
        profile_candidates: Vec::new(),
        extension_save_review: false,
        save_payload: None,
        save_candidates: Vec::new(),
        saved_done: false,
        passkey_request: None,
        passkey_result: None,
        passkey_registration: None,
    });
    state.autofill.busy.store(true, Ordering::SeqCst);
    let app = mock_builder()
        .manage(state)
        .build(mock_context(noop_assets()))
        .unwrap();
    Fixture {
        _dir: dir,
        app,
        target,
        peer,
        request,
    }
}
async fn call(
    f: &Fixture,
    request: serde_json::Value,
    client: &mut snow::TransportState,
    server: &mut snow::TransportState,
) -> Result<serde_json::Value, String> {
    let bytes = Zeroizing::new(serde_json::to_vec(&request).unwrap());
    let reply = process(f.app.handle(), "connection", &f.peer, server, &bytes).await?;
    let plain = fluxlock_autofill_protocol::decrypt(client, &reply.frame)?;
    serde_json::from_slice(&plain).map_err(|e| e.to_string())
}
fn account_handle<'a>(list: &'a serde_json::Value, username: &str) -> &'a str {
    list["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["username"] == username)
        .expect("expected exact-site test account")["handle"]
        .as_str()
        .unwrap()
}
#[tokio::test]
async fn exact_site_list_has_no_password_and_selection_consumes_all_handles_before_delivery() {
    let f = fixture().await;
    let (mut client, mut server) = channel();
    let list = call(
        &f,
        serde_json::json!({"op":"list_candidates","request_id":f.request,"offset":0}),
        &mut client,
        &mut server,
    )
    .await
    .unwrap();
    assert_eq!(list["total"], 2);
    let serialized = list.to_string();
    assert!(!serialized.contains("SECRET"));
    assert!(!serialized.contains("evil@example"));
    assert!(!serialized.contains("password"));
    let handle = account_handle(&list, "one@example.test");
    let other_handle = account_handle(&list, "two@example.test");
    assert_ne!(list["entries"][0]["handle"], handle);
    let reply=call(&f,serde_json::json!({"op":"select_and_fill","request_id":f.request,"handle":handle,"target":f.target}),&mut client,&mut server).await.unwrap();
    assert_eq!(reply["state"], "fill_once");
    assert_eq!(reply["username"], "one@example.test");
    assert_eq!(reply["password"], "SELECTED_SECRET_1976");
    assert!(!reply.to_string().contains("OTHER_SECRET"));
    let state = f.app.state::<AppState>();
    assert!(state.autofill.pending.lock().await.is_none());
    assert!(state.vault_session.lock().await.is_none());
    assert!(state.session_token.lock().await.is_none());
    assert!(!state.autofill.busy.load(Ordering::SeqCst));
    assert!(call(&f,serde_json::json!({"op":"select_and_fill","request_id":f.request,"handle":other_handle,"target":f.target}),&mut client,&mut server).await.is_err());
}
#[tokio::test]
async fn no_auth_no_list_and_different_document_cannot_consume() {
    let f = fixture().await;
    let (mut client, mut server) = channel();
    let state = f.app.state::<AppState>();
    {
        let mut guard = state.autofill.pending.lock().await;
        guard.as_mut().unwrap().authenticated = false;
    }
    assert!(call(
        &f,
        serde_json::json!({"op":"list_candidates","request_id":f.request,"offset":0}),
        &mut client,
        &mut server
    )
    .await
    .is_err());
    {
        let mut guard = state.autofill.pending.lock().await;
        guard.as_mut().unwrap().authenticated = true;
    }
    let list = call(
        &f,
        serde_json::json!({"op":"list_candidates","request_id":f.request,"offset":0}),
        &mut client,
        &mut server,
    )
    .await
    .unwrap();
    let mut different = f.target.clone();
    different.document_id = "new-document".into();
    assert!(call(&f,serde_json::json!({"op":"select_and_fill","request_id":f.request,"handle":list["entries"][0]["handle"],"target":different}),&mut client,&mut server).await.is_err());
    assert!(state
        .autofill
        .pending
        .lock()
        .await
        .as_ref()
        .unwrap()
        .key
        .is_some());
    crate::commands::session::lock_session(&state).await;
    assert!(state.autofill.pending.lock().await.is_none());
    assert!(!state.autofill.busy.load(Ordering::SeqCst));
}
#[tokio::test]
async fn changed_record_and_expired_handle_fail_closed() {
    let f = fixture().await;
    let (mut client, mut server) = channel();
    let list = call(
        &f,
        serde_json::json!({"op":"list_candidates","request_id":f.request,"offset":0}),
        &mut client,
        &mut server,
    )
    .await
    .unwrap();
    let state = f.app.state::<AppState>();
    let handle = account_handle(&list, "one@example.test");
    let row_id = state
        .autofill
        .pending
        .lock()
        .await
        .as_ref()
        .unwrap()
        .candidates
        .iter()
        .find(|candidate| candidate.handle == handle)
        .unwrap()
        .id;
    {
        let guard = state.db.lock().await;
        sqlx::query("UPDATE passwords SET password='changed' WHERE id=?")
            .bind(row_id)
            .execute(&guard.as_ref().unwrap().pool)
            .await
            .unwrap();
    }
    assert!(call(&f,serde_json::json!({"op":"select_and_fill","request_id":f.request,"handle":handle,"target":f.target}),&mut client,&mut server).await.is_err());
    assert!(state.autofill.pending.lock().await.is_none());
    assert!(!state.autofill.busy.load(Ordering::SeqCst));
    assert!(owned(&None, "connection", "id", "vault").is_err());
}
#[tokio::test]
async fn shared_password_verifier_never_creates_a_general_session() {
    let f = fixture().await;
    let state = f.app.state::<AppState>();
    let guard = state.db.lock().await;
    let db = guard.as_ref().unwrap();
    let owner = db.get_vault_owner().await.unwrap().unwrap();
    assert!(
        crate::commands::auth::verify_vault_password(db, &owner, "wrong")
            .await
            .is_err()
    );
    let key = crate::commands::auth::verify_vault_password(db, &owner, PASSWORD)
        .await
        .unwrap();
    assert!(state.session_token.lock().await.is_none());
    assert!(state.vault_session.lock().await.is_none());
    drop(key);
}
#[test]
fn native_window_can_only_use_its_dedicated_auth_routes() {
    for command in [
        "get_passwords",
        "decrypt_password",
        "save_note",
        "plugin:fs|read_file",
        "local_login",
        "select_vault",
    ] {
        assert!(!command_allowed("autofill-auth-random", command));
    }
    assert!(command_allowed(
        "autofill-auth-random",
        "autofill_authenticate"
    ));
    assert!(!command_allowed("main", "autofill_authenticate"));
    assert!(!command_allowed("untrusted", "autofill_authenticate"));
}

#[tokio::test]
async fn expiry_other_connection_and_account_lock_cannot_release_a_secret() {
    let f = fixture().await;
    let (mut client, mut server) = channel();
    let list = call(
        &f,
        serde_json::json!({"op":"list_candidates","request_id":f.request,"offset":0}),
        &mut client,
        &mut server,
    )
    .await
    .unwrap();
    let selection = serde_json::json!({"op":"select_and_fill","request_id":f.request,"handle":list["entries"][0]["handle"],"target":f.target});
    assert!(process(
        f.app.handle(),
        "other-connection",
        &f.peer,
        &mut server,
        &serde_json::to_vec(&selection).unwrap()
    )
    .await
    .is_err());
    let state = f.app.state::<AppState>();
    {
        let mut guard = state.autofill.pending.lock().await;
        guard.as_mut().unwrap().expires = Instant::now() - Duration::from_secs(1);
    }
    assert!(call(&f, selection.clone(), &mut client, &mut server)
        .await
        .is_err());
    {
        let mut guard = state.autofill.pending.lock().await;
        guard.as_mut().unwrap().expires = Instant::now() + Duration::from_secs(30);
    }
    {
        let guard = state.db.lock().await;
        sqlx::query("UPDATE users SET account_locked=1")
            .execute(&guard.as_ref().unwrap().pool)
            .await
            .unwrap();
    }
    assert!(call(&f, selection, &mut client, &mut server).await.is_err());
    assert!(state.autofill.pending.lock().await.is_none());
    assert!(state.session_token.lock().await.is_none());
}

#[tokio::test]
async fn inactivity_is_enforced_on_sensitive_reads_without_frontend_polling() {
    let state = crate::vault::tests::state();
    *state.current_user_id.lock().await = Some(1);
    *state.session_token.lock().await = Some("synthetic-session".into());
    *state.auto_lock_minutes.lock().await = 1;
    *state.last_activity.lock().await = Instant::now() - Duration::from_secs(61);
    assert!(crate::validate_session(&state).await.is_err());
    *state.auto_lock_minutes.lock().await = 0;
    assert_eq!(crate::validate_session(&state).await.unwrap(), 1);
}

#[test]
fn relay_invocation_detection_validates_chromium_extension_origins() {
    let valid_origin = format!("chrome-extension://{}/", host_relay::DEFAULT_EXTENSION_ID);
    assert_eq!(
        host_relay::detect_relay_invocation(["fluxlock", &valid_origin]),
        Some(host_relay::DEFAULT_EXTENSION_ID.to_owned())
    );
    assert_eq!(
        host_relay::detect_relay_invocation([
            "fluxlock.exe",
            &valid_origin,
            "--parent-window=12345"
        ]),
        Some(host_relay::DEFAULT_EXTENSION_ID.to_owned())
    );
    assert_eq!(
        host_relay::detect_relay_invocation(["fluxlock", "--native-messaging-host", &valid_origin]),
        Some(host_relay::DEFAULT_EXTENSION_ID.to_owned())
    );
    assert_eq!(host_relay::detect_relay_invocation(["fluxlock"]), None);
    assert_eq!(
        host_relay::detect_relay_invocation(["fluxlock", "chrome-extension://invalid/"]),
        None
    );
    assert_eq!(
        host_relay::detect_relay_invocation([
            "fluxlock",
            "chrome-extension://oifhfkkohaimodaedcjbnfbamhgocndz/"
        ]),
        None
    );
}

#[tokio::test]
async fn builtin_relay_translates_frame_byte_order_and_rejects_invalid_envelopes() {
    let data = br#"{"version":2,"frame":"opaque-ciphertext"}"#;
    let (mut a, mut b) = tokio::io::duplex(1024);
    host_relay::relay_send(&mut a, data, true).await.unwrap();
    assert_eq!(host_relay::relay_frame(&mut b, true).await.unwrap(), data);
    host_relay::relay_send(&mut a, data, false).await.unwrap();
    assert_eq!(host_relay::relay_frame(&mut b, false).await.unwrap(), data);
    let wrong = br#"{"version":2,"frame":"x","extra":"forbidden"}"#;
    host_relay::relay_send(&mut a, wrong, true).await.unwrap();
    assert!(host_relay::relay_frame(&mut b, true).await.is_err());
    let (mut c, mut d) = tokio::io::duplex(16);
    c.write_all(&((host_relay::MAX_RELAY_FRAME + 1) as u32).to_ne_bytes())
        .await
        .unwrap();
    assert!(host_relay::relay_frame(&mut d, true).await.is_err());
}

#[test]
fn auto_installer_updates_binary_path_preserves_custom_origins_and_rejects_symlinks() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let bin_v1 = root.join("fluxlock-v1");
    let bin_v2 = root.join("fluxlock-v2");
    std::fs::write(&bin_v1, b"#!/bin/sh\n").unwrap();
    std::fs::write(&bin_v2, b"#!/bin/sh\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin_v1, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&bin_v2, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let chrome_dir = root.join("Google/Chrome/NativeMessagingHosts");
    let brave_dir = root.join("BraveSoftware/Brave-Browser/NativeMessagingHosts");
    let dirs = vec![("chrome", chrome_dir.clone()), ("brave", brave_dir.clone())];
    let custom_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    // Initial install with v1 binary + custom developer extension ID
    let status1 = host_relay::install_manifests_in_dirs(
        root,
        &dirs,
        &bin_v1,
        "com.fluxlock.browser",
        Some(custom_id),
    )
    .unwrap();
    assert!(status1.installed);
    assert_eq!(status1.manifests.len(), 2);

    let chrome_manifest = chrome_dir.join("com.fluxlock.browser.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(&chrome_manifest)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Simulate desktop app auto-update to v2 binary without specifying custom_id again
    let status2 =
        host_relay::install_manifests_in_dirs(root, &dirs, &bin_v2, "com.fluxlock.browser", None)
            .unwrap();
    let parsed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&chrome_manifest).unwrap()).unwrap();
    assert_eq!(
        parsed["path"].as_str().unwrap(),
        std::fs::canonicalize(&bin_v2).unwrap().to_str().unwrap()
    );
    let origins = parsed["allowed_origins"].as_array().unwrap();
    assert_eq!(origins.len(), 2);
    assert!(status2.allowed_origins.contains(&format!(
        "chrome-extension://{}/",
        host_relay::DEFAULT_EXTENSION_ID
    )));
    assert!(status2
        .allowed_origins
        .contains(&format!("chrome-extension://{custom_id}/")));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // World-writable binary must be rejected
        let insecure_bin = root.join("fluxlock-insecure");
        std::fs::write(&insecure_bin, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&insecure_bin, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(host_relay::install_manifests_in_dirs(
            root,
            &dirs,
            &insecure_bin,
            "com.fluxlock.browser",
            None
        )
        .is_err());

        // Symlinked manifest file must be rejected
        std::fs::remove_file(&chrome_manifest).unwrap();
        let target_file = root.join("hijack.json");
        std::fs::write(&target_file, b"{}").unwrap();
        std::os::unix::fs::symlink(&target_file, &chrome_manifest).unwrap();
        assert!(host_relay::install_manifests_in_dirs(
            root,
            &dirs,
            &bin_v2,
            "com.fluxlock.browser",
            None
        )
        .is_err());
    }
}

fn passkey_options(mode: &str) -> crate::passkey_service::Ceremony {
    let input = serde_json::json!({"challenge":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([9;32]),"rp":{"id":"example.com","name":"RP"},"user":{"id":"AP8R","name":"alice","displayName":"Alice"},"pubKeyCredParams":[{"type":"public-key","alg":-7}],"rpId":"example.com","extensions":{"remoteDesktopClientOverride":{"origin":"https://example.com","sameOriginWithAncestors":true}}});
    crate::passkey_service::Ceremony::parse(mode, &input.to_string(), "https://example.com")
        .unwrap()
}
#[tokio::test]
async fn passkey_registration_requires_single_delivery_before_owned_commit_and_cancel_drops_stage()
{
    for cancel in [true, false] {
        let f = fixture().await;
        let state = f.app.state::<AppState>();
        {
            let mut p = state.autofill.pending.lock().await;
            let p = p.as_mut().unwrap();
            let guard = state.db.lock().await;
            let db = guard.as_ref().unwrap();
            let request = passkey_options("create");
            let prepared = crate::passkey_service::prepare_registration(
                db,
                p.key.as_ref().unwrap(),
                p.user,
                &request,
            )
            .await
            .unwrap();
            p.passkey_result = Some(prepared.credential.clone());
            p.passkey_registration = Some(prepared);
            p.passkey_request = Some(request);
            p.key = None;
            p.candidates.clear();
        }
        let (mut client, mut server) = channel();
        let commit =
            serde_json::json!({"op":"commit_passkey","request_id":f.request,"target":f.target});
        assert!(call(&f, commit.clone(), &mut client, &mut server)
            .await
            .is_err());
        if cancel {
            call(
                &f,
                serde_json::json!({"op":"cancel","request_id":f.request}),
                &mut client,
                &mut server,
            )
            .await
            .unwrap();
        } else {
            let consume = serde_json::json!({"op":"complete_passkey","request_id":f.request,"target":f.target});
            let reply = call(&f, consume.clone(), &mut client, &mut server)
                .await
                .unwrap();
            assert_eq!(reply["credential"]["type"], "public-key");
            assert!(!reply.to_string().contains("private_key"));
            assert!(call(&f, consume, &mut client, &mut server).await.is_err());
            let mut foreign = commit.clone();
            foreign["target"]["document_id"] = "different-document".into();
            assert!(call(&f, foreign, &mut client, &mut server).await.is_err());
            assert_eq!(
                call(&f, commit.clone(), &mut client, &mut server)
                    .await
                    .unwrap()["state"],
                "passkey_committed"
            );
            assert!(call(&f, commit, &mut client, &mut server).await.is_err());
        }
        let guard = state.db.lock().await;
        assert_eq!(
            guard.as_ref().unwrap().get_passkeys(1).await.unwrap().len(),
            if cancel { 0 } else { 1 }
        );
        assert!(state.autofill.pending.lock().await.is_none());
        assert!(!state.autofill.busy.load(Ordering::SeqCst));
    }
}

async fn prepare_save_fixture(f: &Fixture, duplicate: bool) -> Option<i64> {
    let state = f.app.state::<AppState>();
    let mut guard = state.autofill.pending.lock().await;
    let p = guard.as_mut().unwrap();
    let db = state.db.lock().await;
    let db = db.as_ref().unwrap();
    let key = p.key.as_ref().unwrap();
    let extra = if duplicate {
        Some(
            crate::password_store::insert(
                db,
                key,
                p.user,
                &crate::CreatePasswordRequest {
                    title: "Distinct duplicate B".into(),
                    username: Some("one@example.test".into()),
                    password: "SYNTHETIC_OLD_DUPLICATE".into(),
                    url: Some(f.target.origin.clone()),
                    notes: Some("Preserve this note".into()),
                    category: Some("Test".into()),
                    totp_secret: Some(
                        "otpauth://totp/Synthetic:one?secret=JBSWY3DPEHPK3PXP&issuer=Synthetic"
                            .into(),
                    ),
                },
            )
            .await
            .unwrap(),
        )
    } else {
        None
    };
    p.save_candidates = save::prepare(db, key, p.user, &f.target.origin, "one@example.test")
        .await
        .unwrap();
    p.save_payload = Some((
        "one@example.test".into(),
        Zeroizing::new("SYNTHETIC_NEW_SAVE".into()),
    ));
    p.candidates.clear();
    extra
}
async fn inspect_saved_password(f: &Fixture, id: i64) -> (crate::database::Password, String) {
    let state = f.app.state::<AppState>();
    let db = state.db.lock().await;
    let db = db.as_ref().unwrap();
    let owner = db.get_vault_owner().await.unwrap().unwrap();
    let key = crate::commands::auth::verify_vault_password(db, &owner, PASSWORD)
        .await
        .unwrap();
    let root = crate::password_store::migrate(db, &key, owner.id)
        .await
        .unwrap();
    let row = db.get_password(id, owner.id).await.unwrap().unwrap();
    let clear =
        crate::password_store::decrypt(&row, &root, "password", &row.password, &key).unwrap();
    (row, clear)
}
#[tokio::test]
async fn save_review_never_chooses_a_duplicate_or_exposes_review_metadata_to_the_extension() {
    let f = fixture().await;
    prepare_save_fixture(&f, true).await;
    let state = f.app.state::<AppState>();
    assert_eq!(
        state
            .autofill
            .pending
            .lock()
            .await
            .as_ref()
            .unwrap()
            .save_candidates
            .len(),
        2
    );
    let (mut client, mut server) = channel();
    let status = call(
        &f,
        serde_json::json!({"op":"status","request_id":f.request}),
        &mut client,
        &mut server,
    )
    .await
    .unwrap();
    assert_eq!(status["state"], "save_review");
    assert!(!status.to_string().contains("Distinct duplicate B"));
    assert!(!status.to_string().contains("SYNTHETIC_NEW_SAVE"));
    assert!(call(
        &f,
        serde_json::json!({"op":"list_candidates","request_id":f.request,"offset":0}),
        &mut client,
        &mut server
    )
    .await
    .is_err());
    assert!(
        commands::commit_save_inner(&state, &f.request, "main", "create")
            .await
            .is_err()
    );
    assert!(state
        .autofill
        .pending
        .lock()
        .await
        .as_ref()
        .unwrap()
        .key
        .is_some());
    assert!(!command_allowed("main", "autofill_commit_save"));
    assert!(!command_allowed("untrusted", "autofill_commit_save"));
    assert!(command_allowed(
        "autofill-auth-test",
        "autofill_commit_save"
    ));
}
#[tokio::test]
async fn save_updates_only_the_explicit_duplicate_and_preserves_every_other_field() {
    let f = fixture().await;
    let id = prepare_save_fixture(&f, true).await.unwrap();
    let (before, clear) = inspect_saved_password(&f, id).await;
    assert_eq!(clear, "SYNTHETIC_OLD_DUPLICATE");
    let state = f.app.state::<AppState>();
    let handle = state
        .autofill
        .pending
        .lock()
        .await
        .as_ref()
        .unwrap()
        .save_candidates
        .iter()
        .find(|c| c.title == "Distinct duplicate B")
        .unwrap()
        .handle
        .clone();
    commands::commit_save_inner(&state, &f.request, "autofill-auth-test", &handle)
        .await
        .unwrap();
    let (after, clear) = inspect_saved_password(&f, id).await;
    assert_eq!(clear, "SYNTHETIC_NEW_SAVE");
    assert_eq!(
        (
            after.crypto_id,
            after.title,
            after.url,
            after.username,
            after.notes,
            after.category,
            after.totp_secret
        ),
        (
            before.crypto_id,
            before.title,
            before.url,
            before.username,
            before.notes,
            before.category,
            before.totp_secret
        )
    );
    assert_eq!(
        inspect_saved_password(&f, 1).await.1,
        "SELECTED_SECRET_1976"
    );
    assert!(state
        .autofill
        .pending
        .lock()
        .await
        .as_ref()
        .unwrap()
        .key
        .is_none());
    assert!(state.vault_session.lock().await.is_none());
    assert!(state.session_token.lock().await.is_none());
    assert!(
        commands::commit_save_inner(&state, &f.request, "autofill-auth-test", &handle)
            .await
            .is_err()
    );
    let (mut client, mut server) = channel();
    assert_eq!(
        call(
            &f,
            serde_json::json!({"op":"status","request_id":f.request}),
            &mut client,
            &mut server
        )
        .await
        .unwrap()["state"],
        "saved"
    );
    assert!(state.autofill.pending.lock().await.is_none());
}
#[tokio::test]
async fn save_creation_rejects_an_existing_same_account_and_creates_a_new_account() {
    let existing = fixture().await;
    prepare_save_fixture(&existing, false).await;
    let state = existing.app.state::<AppState>();
    assert!(commands::commit_save_inner(&state,&existing.request,"autofill-auth-test","create").await.is_err());
    assert_eq!(inspect_saved_password(&existing,1).await.1,"SELECTED_SECRET_1976");
    {
        let db=state.db.lock().await;
        assert_eq!(db.as_ref().unwrap().get_passwords(1).await.unwrap().len(),3);
    }

    let f=fixture().await;
    prepare_save_fixture(&f,false).await;
    let state=f.app.state::<AppState>();
    {
        let mut pending=state.autofill.pending.lock().await;
        let p=pending.as_mut().unwrap();
        p.save_payload.as_mut().unwrap().0="new@example.test".into();
        p.save_candidates.clear();
    }
    commands::commit_save_inner(&state,&f.request,"autofill-auth-test","create").await.unwrap();
    assert_eq!(inspect_saved_password(&f,1).await.1,"SELECTED_SECRET_1976");
    let id={
        let db=state.db.lock().await;
        let rows=db.as_ref().unwrap().get_passwords(1).await.unwrap();
        assert_eq!(rows.len(),4);
        rows.iter().map(|r|r.id).max().unwrap()
    };
    let (row,clear)=inspect_saved_password(&f,id).await;
    assert_eq!(clear,"SYNTHETIC_NEW_SAVE");
    assert!(row.crypto_id.is_some());
    assert!(!row.password.contains("SYNTHETIC_NEW_SAVE"));
}
#[tokio::test]
async fn save_changed_record_forged_choice_expiry_and_account_lock_fail_without_writing() {
    for mode in ["changed", "forged", "expired", "locked", "unauthenticated"] {
        let f = fixture().await;
        let id = prepare_save_fixture(&f, true).await.unwrap();
        let state = f.app.state::<AppState>();
        let mut handle = state
            .autofill
            .pending
            .lock()
            .await
            .as_ref()
            .unwrap()
            .save_candidates
            .iter()
            .find(|c| c.title == "Distinct duplicate B")
            .unwrap()
            .handle
            .clone();
        match mode {
            "changed" => {
                let db = state.db.lock().await;
                sqlx::query("UPDATE passwords SET updated_at='different' WHERE id=?")
                    .bind(id)
                    .execute(&db.as_ref().unwrap().pool)
                    .await
                    .unwrap();
            }
            "forged" => handle = token(),
            "expired" => {
                state
                    .autofill
                    .pending
                    .lock()
                    .await
                    .as_mut()
                    .unwrap()
                    .expires = Instant::now() - Duration::from_secs(1)
            }
            "unauthenticated" => {
                state
                    .autofill
                    .pending
                    .lock()
                    .await
                    .as_mut()
                    .unwrap()
                    .authenticated = false
            }
            "locked" => {
                let db = state.db.lock().await;
                sqlx::query("UPDATE users SET account_locked=1")
                    .execute(&db.as_ref().unwrap().pool)
                    .await
                    .unwrap();
            }
            _ => unreachable!(),
        }
        assert!(
            commands::commit_save_inner(&state, &f.request, "autofill-auth-test", &handle)
                .await
                .is_err(),
            "{mode}"
        );
        if mode != "unauthenticated" {
            assert!(state.autofill.pending.lock().await.is_none(), "{mode}");
        }
        if mode == "locked" {
            let db = state.db.lock().await;
            sqlx::query("UPDATE users SET account_locked=0")
                .execute(&db.as_ref().unwrap().pool)
                .await
                .unwrap();
        }
        assert_eq!(
            inspect_saved_password(&f, id).await.1,
            "SYNTHETIC_OLD_DUPLICATE",
            "{mode}"
        );
    }
}

#[tokio::test]
async fn save_proposal_validates_browser_context_and_never_writes_or_admits_a_key_before_native_proof(
) {
    let f = fixture().await;
    let state = f.app.state::<AppState>();
    state.autofill.cancel().await;
    let (mut client, mut server) = channel();
    let proposal = serde_json::json!({"op":"propose_save","target":f.target,"username":"synthetic@example.test","password":"SYNTHETIC_TYPED_SAVE"});
    for changed in ["origin", "frame", "empty", "oversized", "username"] {
        let mut invalid = proposal.clone();
        match changed {
            "origin" => invalid["target"]["origin"] = "http://example.com".into(),
            "frame" => invalid["target"]["frame_id"] = 2.into(),
            "empty" => invalid["password"] = "".into(),
            "oversized" => invalid["password"] = "s".repeat(16385).into(),
            "username" => invalid["username"] = "s".repeat(1025).into(),
            _ => unreachable!(),
        }
        let error = call(&f, invalid, &mut client, &mut server)
            .await
            .unwrap_err();
        assert!(!error.contains("SYNTHETIC_TYPED_SAVE"));
        assert!(state.autofill.pending.lock().await.is_none());
    }
    let result = call(&f, proposal, &mut client, &mut server).await.unwrap();
    assert_eq!(result["state"], "auth_required");
    let request = result["request_id"].as_str().unwrap();
    {
        let pending = state.autofill.pending.lock().await;
        let p = pending.as_ref().unwrap();
        assert!(!p.authenticated);
        assert!(p.key.is_none());
        assert!(p.save_candidates.is_empty());
    }
    assert!(call(
        &f,
        serde_json::json!({"op":"list_candidates","request_id":request,"offset":0}),
        &mut client,
        &mut server
    )
    .await
    .is_err());
    assert!(state.session_token.lock().await.is_none());
    assert_eq!(
        state
            .db
            .lock()
            .await
            .as_ref()
            .unwrap()
            .get_passwords(1)
            .await
            .unwrap()
            .len(),
        3
    );
    state.autofill.cancel().await;
}

#[tokio::test]
async fn save_review_distinguishes_same_title_duplicates_without_reading_their_passwords() {
    let f = fixture().await;
    let id = prepare_save_fixture(&f, true).await.unwrap();
    let state = f.app.state::<AppState>();
    let mut pending = state.autofill.pending.lock().await;
    let p = pending.as_mut().unwrap();
    let db = state.db.lock().await;
    let db = db.as_ref().unwrap();
    let key = p.key.as_ref().unwrap();
    let root = crate::password_store::migrate(db, key, p.user)
        .await
        .unwrap();
    let row = db.get_password(id, p.user).await.unwrap().unwrap();
    let cipher = crate::password_store::binding(&row, &root)
        .unwrap()
        .encrypt("title", "title", key)
        .unwrap();
    sqlx::query(
        "UPDATE passwords SET title=?,password='deliberately_unreadable_secret' WHERE id=?",
    )
    .bind(cipher)
    .bind(id)
    .execute(&db.pool)
    .await
    .unwrap();
    let candidates = save::prepare(db, key, p.user, &f.target.origin, "one@example.test")
        .await
        .unwrap();
    assert_eq!(candidates.len(), 2);
    assert!(candidates.iter().all(|c| c.title == "title"));
    assert_ne!(candidates[0].hint, candidates[1].hint);
    assert_ne!(candidates[0].handle, candidates[1].handle);
}

#[test]
fn native_auth_navigation_accepts_embedded_debug_bundles_without_trusting_a_dev_server_in_bundles()
{
    for development in [false, true] {
        for value in [
            "tauri://localhost/autofill-auth?request=opaque",
            "https://tauri.localhost/autofill-auth?request=opaque",
            "tauri://localhost/index.html",
        ] {
            assert!(
                trusted_navigation(&url::Url::parse(value).unwrap(), development),
                "{value}"
            );
        }
        for value in [
            "https://evil.test/autofill-auth",
            "https://tauri.localhost.evil.test/autofill-auth",
            "tauri://localhost:5173/autofill-auth",
            "https://user@tauri.localhost/autofill-auth",
            "tauri://localhost/autofill-auth#external",
            "tauri://localhost/settings",
            "file:///autofill-auth",
            "data:text/html,test",
        ] {
            assert!(
                !trusted_navigation(&url::Url::parse(value).unwrap(), development),
                "{value}"
            );
        }
    }
    for value in [
        "http://localhost:5173/autofill-auth",
        "http://127.0.0.1:5173/index.html",
    ] {
        assert!(trusted_navigation(&url::Url::parse(value).unwrap(), true));
        assert!(!trusted_navigation(&url::Url::parse(value).unwrap(), false));
    }
}

#[test]
fn relay_invocation_and_installer_support_firefox_alongside_chromium() {
    assert_eq!(
        host_relay::detect_relay_invocation([
            "fluxlock",
            "/tmp/com.fluxlock.browser.json",
            host_relay::DEFAULT_FIREFOX_ID,
        ]),
        Some(host_relay::DEFAULT_FIREFOX_ID.to_owned())
    );
    assert_eq!(
        host_relay::detect_relay_invocation([
            "fluxlock",
            "/tmp/com.fluxlock.browser.json",
            "untrusted@addon.example",
        ]),
        None
    );

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let bin = root.join("fluxlock-host");
    std::fs::write(&bin, b"#!/bin/sh\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let firefox_dir = root.join("Mozilla/NativeMessagingHosts");
    let chrome_dir = root.join("Google/Chrome/NativeMessagingHosts");
    let dirs = vec![
        ("chrome", chrome_dir.clone()),
        ("firefox", firefox_dir.clone()),
    ];
    let status =
        host_relay::install_manifests_in_dirs(root, &dirs, &bin, "com.fluxlock.browser", None)
            .unwrap();
    assert!(status.installed);
    let ff_manifest: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(firefox_dir.join("com.fluxlock.browser.json")).unwrap(),
    )
    .unwrap();
    let expected_firefox_id = if crate::hidden_storage::TEST_BUILD {
        host_relay::TEST_FIREFOX_ID
    } else {
        host_relay::DEFAULT_FIREFOX_ID
    };
    assert_eq!(
        ff_manifest["allowed_extensions"],
        serde_json::json!([expected_firefox_id])
    );
    assert!(ff_manifest.get("allowed_origins").is_none());
}

#[tokio::test]
async fn in_extension_save_review_lists_duplicates_and_commits_without_reopening_native_window() {
    let f = fixture().await;
    let dup_id = prepare_save_fixture(&f, true).await.unwrap();
    let state = f.app.state::<AppState>();
    let (mut client, mut server) = channel();

    // Legacy mode (extension_save_review = false) must refuse IPC save listing/commit
    assert!(call(
        &f,
        serde_json::json!({"op":"list_save_candidates","request_id":f.request}),
        &mut client,
        &mut server
    )
    .await
    .is_err());

    state
        .autofill
        .pending
        .lock()
        .await
        .as_mut()
        .unwrap()
        .extension_save_review = true;

    let review = call(
        &f,
        serde_json::json!({"op":"list_save_candidates","request_id":f.request}),
        &mut client,
        &mut server,
    )
    .await
    .unwrap();
    assert_eq!(review["state"], "save_review");
    assert_eq!(review["username"], "one@example.test");
    assert_eq!(review["total"], 2);
    assert!(!review.to_string().contains("SYNTHETIC_NEW_SAVE"));

    let handle = review["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["title"] == "Distinct duplicate B")
        .unwrap()["handle"]
        .as_str()
        .unwrap()
        .to_owned();

    // Foreign document must fail closed
    let mut wrong_target = f.target.clone();
    wrong_target.document_id = "tampered-doc".into();
    assert!(call(
        &f,
        serde_json::json!({"op":"commit_save","request_id":f.request,"target":wrong_target,"selection":handle}),
        &mut client,
        &mut server
    )
    .await
    .is_err());

    let committed = call(
        &f,
        serde_json::json!({"op":"commit_save","request_id":f.request,"target":f.target,"selection":handle}),
        &mut client,
        &mut server,
    )
    .await
    .unwrap();
    assert_eq!(committed["state"], "saved");
    assert!(state.autofill.pending.lock().await.is_none());
    assert!(state.vault_session.lock().await.is_none());
    assert_eq!(
        inspect_saved_password(&f, dup_id).await.1,
        "SYNTHETIC_NEW_SAVE"
    );
}

#[tokio::test]
async fn totp_continuity_and_standalone_totp_fill_bind_to_origin_without_retaining_vault_key() {
    let f = fixture().await;
    let state = f.app.state::<AppState>();
    {
        let mut pending = state.autofill.pending.lock().await;
        let p = pending.as_mut().unwrap();
        let key = p.key.as_ref().unwrap();
        let db_guard = state.db.lock().await;
        let db = db_guard.as_ref().unwrap();
        crate::password_store::insert(
            db,
            key,
            p.user,
            &crate::CreatePasswordRequest {
                title: "2FA Account".into(),
                username: Some("totp@example.test".into()),
                password: "SYNTHETIC_2FA_PASSWORD".into(),
                url: Some(f.target.origin.clone()),
                notes: None,
                category: None,
                totp_secret: Some(
                    "otpauth://totp/Example:totp@example.test?secret=JBSWY3DPEHPK3PXP&issuer=Example"
                        .into(),
                ),
            },
        )
        .await
        .unwrap();
        p.candidates = candidates(db, key, p.user, &f.target.origin).await.unwrap();
    }

    let (mut client, mut server) = channel();
    let list = call(
        &f,
        serde_json::json!({"op":"list_candidates","request_id":f.request,"offset":0}),
        &mut client,
        &mut server,
    )
    .await
    .unwrap();
    let entry = list["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["username"] == "totp@example.test")
        .unwrap();
    assert_eq!(entry["has_totp"], true);
    let handle = entry["handle"].as_str().unwrap();

    let filled = call(
        &f,
        serde_json::json!({"op":"select_and_fill","request_id":f.request,"handle":handle,"target":f.target}),
        &mut client,
        &mut server,
    )
    .await
    .unwrap();
    assert_eq!(filled["totp_available"], true);
    assert!(state.autofill.pending.lock().await.is_none());
    assert!(state.vault_session.lock().await.is_none());

    // Foreign origin must not see or consume TOTP continuity
    let mut wrong_origin = f.target.clone();
    wrong_origin.origin = "https://evil.test".into();
    let wrong_status = call(
        &f,
        serde_json::json!({"op":"totp_status","target":wrong_origin}),
        &mut client,
        &mut server,
    )
    .await
    .unwrap();
    assert_eq!(wrong_status["available"], false);
    assert!(call(
        &f,
        serde_json::json!({"op":"consume_totp_continuity","target":wrong_origin,"copy_only":false}),
        &mut client,
        &mut server
    )
    .await
    .is_err());

    let mut wrong_document = f.target.clone();
    wrong_document.document_id = "another-document".into();
    let wrong_status = call(&f, serde_json::json!({"op":"totp_status","target":wrong_document}), &mut client, &mut server).await.unwrap();
    assert_eq!(wrong_status["available"], false);
    assert!(call(&f, serde_json::json!({"op":"consume_totp_continuity","target":wrong_document,"copy_only":false}), &mut client, &mut server).await.is_err());

    // Same authenticated document consumes a short-lived RFC 6238 code.
    let ok_status = call(
        &f,
        serde_json::json!({"op":"totp_status","target":f.target}),
        &mut client,
        &mut server,
    )
    .await
    .unwrap();
    assert_eq!(ok_status["available"], true);

    for copy_only in [false, true] {
        assert!(call(&f, serde_json::json!({"op":"consume_totp_continuity","target":f.target,"copy_only":copy_only}), &mut client, &mut server).await.is_err());
    }
    // The association must not expose a code or keep its seed after login.
    assert!(state.autofill.pending.lock().await.is_none());
    assert!(state.vault_session.lock().await.is_none());

}

#[tokio::test]
async fn blind_card_copy_lease_never_exposes_pan_or_cvv_to_extension_and_wipes_on_cancel() {
    clipboard::clear_owned();
    let f = fixture().await;
    let state = f.app.state::<AppState>();
    {
        let mut pending = state.autofill.pending.lock().await;
        let p = pending.as_mut().unwrap();
        let key = p.key.as_ref().unwrap();
        let db_guard = state.db.lock().await;
        let db = db_guard.as_ref().unwrap();
        let card = serde_json::json!({"title":"Blind Card","cardholder_name":"Ada Lovelace","card_number":"4111111111111111","brand":"Visa","last4":"1111","exp_month":"08","exp_year":"2031","cvv":"789","notes":null});
        crate::card_store::write(db, key, p.user, &card, None)
            .await
            .unwrap();
        p.card_candidates = card_candidates(db, key, p.user).await.unwrap();
        p.card_mode = true;
    }
    let (mut client, mut server) = channel();
    let list = call(
        &f,
        serde_json::json!({"op":"list_card_candidates","request_id":f.request,"offset":0}),
        &mut client,
        &mut server,
    )
    .await
    .unwrap();
    let handle = list["entries"][0]["handle"].as_str().unwrap();

    let started = call(
        &f,
        serde_json::json!({"op":"start_card_copy_session","request_id":f.request,"handle":handle,"target":f.target}),
        &mut client,
        &mut server,
    )
    .await
    .unwrap();
    let lease_id = started["lease_id"].as_str().unwrap().to_owned();
    assert_eq!(hex::decode(&lease_id).unwrap().len(), 32);
    // A random token may contain the three CVV digits by coincidence. Check the
    // entire public response instead, so extra fields or secret content fail.
    assert_eq!(
        started,
        serde_json::json!({
            "state": "card_copy_ready",
            "lease_id": lease_id,
            "label": "Blind Card (Visa •••• 1111)",
            "has_cvv": true,
            "ttl_seconds": 45,
            "expires_in": 45
        })
    );
    assert!(state.autofill.pending.lock().await.is_none());
    assert!(state.vault_session.lock().await.is_none());

    let mut wrong_document = f.target.clone();
    wrong_document.document_id = "another-payment-document".into();
    assert!(call(&f, serde_json::json!({"op":"copy_card_field","lease_id":lease_id,"target":wrong_document,"field":"number"}), &mut client, &mut server).await.is_err());

    let copied_pan = call(
        &f,
        serde_json::json!({"op":"copy_card_field","lease_id":lease_id,"target":f.target,"field":"number"}),
        &mut client,
        &mut server,
    )
    .await
    .unwrap();
    assert_eq!(copied_pan["state"], "card_field_copied");
    assert!(!copied_pan.to_string().contains("4111111111111111"));
    assert_eq!(clipboard::test_snapshot().as_deref(), Some("4111111111111111"));

    call(
        &f,
        serde_json::json!({"op":"copy_card_field","lease_id":lease_id,"target":f.target,"field":"cvv"}),
        &mut client,
        &mut server,
    )
    .await
    .unwrap();
    assert_eq!(clipboard::test_snapshot().as_deref(), Some("789"));

    call(
        &f,
        serde_json::json!({"op":"end_card_copy_session","lease_id":lease_id}),
        &mut client,
        &mut server,
    )
    .await
    .unwrap();
    assert_eq!(clipboard::test_snapshot(), None);
}

#[tokio::test]
async fn profile_fill_and_related_origin_authorization_enforce_strict_bindings() {
    let f = fixture().await;
    let state = f.app.state::<AppState>();
    let subdomain_target = Target {
        origin: "https://auth.example.com".into(),
        tab_id: 1,
        frame_id: 0,
        document_id: "document-one".into(),
        nonce: token(),
    };
    {
        let mut pending = state.autofill.pending.lock().await;
        let p = pending.as_mut().unwrap();
        let key = p.key.as_ref().unwrap();
        let db_guard = state.db.lock().await;
        let db = db_guard.as_ref().unwrap();
        let profile = serde_json::json!({
            "title": "Domicile",
            "given_name": "Marie",
            "family_name": "Curie",
            "organization": "Institut du Radium",
            "email": "marie@example.test",
            "phone": "+33102030405",
            "street_address": "1 rue Pierre et Marie Curie",
            "postal_code": "75005",
            "city": "Paris",
            "region": "Île-de-France",
            "country": "FR"
        });
        crate::profile_store::write(db, key, p.user, &profile, None)
            .await
            .unwrap();
        p.profile_candidates = profile_candidates(db, key, p.user).await.unwrap();
        p.profile_mode = true;
    }
    let (mut client, mut server) = channel();
    let profiles = call(
        &f,
        serde_json::json!({"op":"list_profile_candidates","request_id":f.request,"offset":0}),
        &mut client,
        &mut server,
    )
    .await
    .unwrap();
    assert_eq!(profiles["total"], 1);
    assert!(!profiles.to_string().contains("1 rue Pierre"));
    let profile_handle = profiles["entries"][0]["handle"].as_str().unwrap();
    let filled_profile = call(
        &f,
        serde_json::json!({"op":"select_and_fill_profile","request_id":f.request,"handle":profile_handle,"target":f.target}),
        &mut client,
        &mut server,
    )
    .await
    .unwrap();
    assert_eq!(filled_profile["state"], "fill_profile_once");
    assert_eq!(filled_profile["city"], "Paris");
    assert_eq!(filled_profile["postal_code"], "75005");

    // Related origin test on https://auth.example.com matching https://example.com via PSL
    let f2 = fixture().await;
    let state2 = f2.app.state::<AppState>();
    {
        let mut pending = state2.autofill.pending.lock().await;
        let p = pending.as_mut().unwrap();
        p.target = Some(subdomain_target.clone());
        let key = p.key.as_ref().unwrap();
        let db_guard = state2.db.lock().await;
        let db = db_guard.as_ref().unwrap();
        assert!(candidates(db, key, p.user, &subdomain_target.origin)
            .await
            .unwrap()
            .is_empty());
        p.candidates = related_candidates(db, key, p.user, &subdomain_target.origin)
            .await
            .unwrap();
    }
    let (mut client2, mut server2) = channel();
    let rel_list = call(
        &f2,
        serde_json::json!({"op":"list_candidates","request_id":f2.request,"offset":0}),
        &mut client2,
        &mut server2,
    )
    .await
    .unwrap();
    assert_eq!(rel_list["total"], 2);
    assert_eq!(rel_list["entries"][0]["related_origin"], "https://example.com");
    let rel_handle = account_handle(&rel_list, "one@example.test");

    // Without explicit allow_related = true, filling a PSL-related origin MUST fail!
    assert!(call(
        &f2,
        serde_json::json!({"op":"select_and_fill","request_id":f2.request,"handle":rel_handle,"target":subdomain_target,"allow_related":false}),
        &mut client2,
        &mut server2
    )
    .await
    .is_err());

    // Re-prepare and authorize_origin = true
    let f3 = fixture().await;
    let state3 = f3.app.state::<AppState>();
    {
        let mut pending = state3.autofill.pending.lock().await;
        let p = pending.as_mut().unwrap();
        p.target = Some(subdomain_target.clone());
        let key = p.key.as_ref().unwrap();
        let db_guard = state3.db.lock().await;
        let db = db_guard.as_ref().unwrap();
        p.candidates = related_candidates(db, key, p.user, &subdomain_target.origin)
            .await
            .unwrap();
    }
    let (mut client3, mut server3) = channel();
    let rel_list3 = call(
        &f3,
        serde_json::json!({"op":"list_candidates","request_id":f3.request,"offset":0}),
        &mut client3,
        &mut server3,
    )
    .await
    .unwrap();
    let rel_handle3 = account_handle(&rel_list3, "one@example.test");
    let ok_rel = call(
        &f3,
        serde_json::json!({"op":"select_and_fill","request_id":f3.request,"handle":rel_handle3,"target":subdomain_target,"allow_related":true,"authorize_origin":true}),
        &mut client3,
        &mut server3,
    )
    .await
    .unwrap();
    assert_eq!(ok_rel["state"], "fill_once");

    // Subsequent lookup on https://auth.example.com is now an exact origin match!
    let db_guard = state3.db.lock().await;
    let db = db_guard.as_ref().unwrap();
    let owner = db.get_vault_owner().await.unwrap().unwrap();
    let key = crate::commands::auth::verify_vault_password(db, &owner, PASSWORD)
        .await
        .unwrap();
    let after = candidates(db, &key, owner.id, &subdomain_target.origin)
        .await
        .unwrap();
    let exact_one = after
        .iter()
        .find(|c| c.username == "one@example.test")
        .unwrap();
    assert!(exact_one.related_origin.is_none());
}

#[tokio::test]
async fn unavailable_biometrics_open_password_fallback_without_ending_browser_request() {
    let f = fixture().await;
    let state = f.app.state::<AppState>();
    let label = {
        let mut pending = state.autofill.pending.lock().await;
        let p = pending.as_mut().unwrap();
        p.authenticated = false;
        p.key.take();
        p.accepted = false;
        p.window.clone()
    };
    state.autofill.busy.store(false, Ordering::SeqCst);
    // This synthetic vault has no enrollment: verification fails before any OS dialog.
    begin_authentication(f.app.handle(), &label, &f.request, true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if f.app.get_webview_window(&label).is_some() { break; }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.unwrap();
    let (mut client, mut server) = channel();
    let response = call(&f, serde_json::json!({"op":"status","request_id":f.request}), &mut client, &mut server).await.unwrap();
    assert_eq!(response["state"], "auth_required");
    let pending = state.autofill.pending.lock().await;
    let p = pending.as_ref().unwrap();
    assert!(!p.authenticated && !p.verifying && p.key.is_none());
    assert!(p.auth_error.is_none());
}
