//! Real native commands and SQLite; MockRuntime only supplies Tauri State.
#[path = "personnel_tests/r01.rs"]
mod r01;
#[cfg(desktop)]
#[path = "personnel_tests/updater.rs"]
mod updater;
use super::*;
use crate::{AppState, CreatePasswordRequest, UpdatePasswordRequest};
use tauri::{
    test::{mock_builder, mock_context, noop_assets, MockRuntime},
    Manager,
};

struct Fixture {
    _dir: tempfile::TempDir,
    app: tauri::App<MockRuntime>,
    context: crate::vault::VaultContext,
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let state = crate::vault::tests::state();
    crate::vault::initialize(&state, dir.path()).await.unwrap();
    let created = crate::vault::create(
        &state,
        crate::vault::CreateVaultRequest {
            name: "Personnel synthétique".into(),
            username: "fixture".into(),
            email: "fixture@example.test".into(),
            password: "synthetic master password".into(),
        },
    )
    .await
    .unwrap();
    let context = crate::vault::VaultContext {
        vault_id: created.vault.id,
        token: created.auth.token,
    };
    let app = mock_builder()
        .invoke_handler(tauri::generate_handler![crate::commands::decrypt_password])
        .manage(state)
        .build(mock_context(noop_assets()))
        .unwrap();
    Fixture {
        _dir: dir,
        app,
        context,
    }
}

fn password(totp: Option<&str>) -> CreatePasswordRequest {
    CreatePasswordRequest {
        title: "Titre préservé 🔐".into(),
        username: Some("alice@example.test".into()),
        password: "synthetic password sentinel".into(),
        url: None,
        notes: None,
        category: None,
        totp_secret: totp.map(str::to_owned),
    }
}

#[tokio::test]
async fn password_reveal_requires_owned_id_and_valid_context() {
    let f = fixture().await;
    let id = create_password(password(None), f.app.state(), f.context.clone())
        .await
        .unwrap();
    assert_eq!(
        decrypt_password(id, f.app.state(), f.context.clone())
            .await
            .unwrap(),
        "synthetic password sentinel"
    );
    for invalid in [-1, 0, i64::MAX] {
        assert!(decrypt_password(invalid, f.app.state(), f.context.clone())
            .await
            .is_err());
    }
    let state = f.app.state::<AppState>();
    let foreign_id = {
        let guard = state.db.lock().await;
        let db = guard.as_ref().unwrap();
        let original: String = sqlx::query_scalar("SELECT password FROM passwords WHERE id=?")
            .bind(id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
        let foreign_user = sqlx::query(
            "INSERT INTO users(username,email,password_hash,crypto_salt) VALUES(?,?,?,?)",
        )
        .bind("injected-other")
        .bind("other@example.test")
        .bind("unused")
        .bind("unused")
        .execute(&db.pool)
        .await
        .unwrap()
        .last_insert_rowid();
        // This ciphertext would decrypt with the current user's key/AAD.
        // The SQL lookup must check ownership before any decryption.
        db.create_password(foreign_user, "foreign", None, &original, None, None, None)
            .await
            .unwrap()
    };
    assert!(
        decrypt_password(foreign_id, f.app.state(), f.context.clone())
            .await
            .is_err()
    );
    let mut wrong = f.context.clone();
    wrong.token = Some("expired".into());
    assert!(decrypt_password(id, f.app.state(), wrong).await.is_err());
    let mut foreign_vault = f.context.clone();
    foreign_vault.vault_id = uuid::Uuid::new_v4().to_string();
    assert!(decrypt_password(id, f.app.state(), foreign_vault)
        .await
        .is_err());
    {
        let guard = state.db.lock().await;
        sqlx::query("UPDATE passwords SET password='v2:aad:invalid' WHERE id=?")
            .bind(id)
            .execute(&guard.as_ref().unwrap().pool)
            .await
            .unwrap();
    }
    assert!(decrypt_password(id, f.app.state(), f.context.clone())
        .await
        .is_err());
    crate::commands::session::lock_vault_data(&state).await;
    assert!(decrypt_password(id, f.app.state(), f.context.clone())
        .await
        .is_err());
}

#[tokio::test]
async fn password_reveal_by_id_reads_legacy_ciphertext_in_the_backend() {
    let f = fixture().await;
    let state = f.app.state::<AppState>();
    let key = crate::get_or_fetch_vault_key(&state, 1).await.unwrap();
    let original = "  synthetic legacy secret é\n  ";
    let chacha = crate::crypto::encrypt_data_secure(original, &key).unwrap();
    let aes = key
        .use_key(|bytes| {
            let encrypted =
                secure_vault_crypto::crypto::aes_gcm::encrypt_aes_gcm(original.as_bytes(), bytes)
                    .unwrap();
            let mut bytes = encrypted.nonce;
            bytes.extend_from_slice(&encrypted.ciphertext);
            Ok::<_, String>(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                bytes,
            ))
        })
        .unwrap();
    let mut ids = Vec::new();
    for cipher in [chacha, aes] {
        let id = {
            let guard = state.db.lock().await;
            guard
                .as_ref()
                .unwrap()
                .create_password(1, "legacy", None, &cipher, None, None, None)
                .await
                .unwrap()
        };
        ids.push(id);
    }
    for id in ids {
        assert_eq!(
            decrypt_password(id, f.app.state(), f.context.clone())
                .await
                .unwrap(),
            original
        );
    }
}

#[tokio::test]
async fn password_reveal_ipc_rejects_the_old_ciphertext_only_contract() {
    let f = fixture().await;
    let id = create_password(password(None), f.app.state(), f.context.clone())
        .await
        .unwrap();
    let view = tauri::WebviewWindowBuilder::new(&f.app, "main", Default::default())
        .build()
        .unwrap();
    let call = |body| {
        tauri::test::get_ipc_response(
            &view,
            tauri::webview::InvokeRequest {
                cmd: "decrypt_password".into(),
                callback: tauri::ipc::CallbackFn(0),
                error: tauri::ipc::CallbackFn(1),
                url: view.url().unwrap(),
                body: tauri::ipc::InvokeBody::Json(body),
                headers: Default::default(),
                invoke_key: tauri::test::INVOKE_KEY.into(),
            },
        )
    };
    let context = serde_json::json!({"vault_id":f.context.vault_id,"token":f.context.token});
    let old =
        call(serde_json::json!({"encrypted":"arbitrary detached ciphertext","context":context}));
    assert!(old.unwrap_err().to_string().contains("id"));
    let result =
        call(serde_json::json!({"id":id,"encrypted":"ignored unrelated bytes","context":context}));
    assert_eq!(
        result.unwrap().deserialize::<String>().unwrap(),
        "synthetic password sentinel"
    );
}

#[tokio::test]
async fn invalid_linked_totp_does_not_create_a_partial_password() {
    let f = fixture().await;
    assert!(create_password(
        password(Some("not-base32!")),
        f.app.state(),
        f.context.clone()
    )
    .await
    .is_err());
    let state = f.app.state::<AppState>();
    let db = state.db.lock().await;
    assert!(db
        .as_ref()
        .unwrap()
        .get_passwords(1)
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn invalid_linked_totp_does_not_modify_existing_password() {
    let f = fixture().await;
    let id = create_password(
        password(Some("JBSWY3DPEHPK3PXP")),
        f.app.state(),
        f.context.clone(),
    )
    .await
    .unwrap();
    let input = UpdatePasswordRequest {
        id,
        title: "Should not commit".into(),
        username: None,
        password: "should not commit".into(),
        url: None,
        notes: None,
        category: None,
        totp_secret: Some("invalid!".into()),
    };
    assert!(update_password(input, f.app.state(), f.context.clone())
        .await
        .is_err());
    let rows = get_passwords(f.app.state(), f.context.clone())
        .await
        .unwrap();
    assert_eq!(rows[0].title, "Titre préservé 🔐");
    assert!(rows[0].has_totp);
    assert!(rows[0].totp_secret.is_none());
}

#[tokio::test]
async fn linked_totp_storage_failure_rolls_back_password_creation() {
    let f = fixture().await;
    {
        let state = f.app.state::<AppState>();
        let guard = state.db.lock().await;
        sqlx::query("CREATE TRIGGER fail_totp BEFORE UPDATE OF totp_secret ON passwords BEGIN SELECT RAISE(ABORT, 'synthetic disk failure'); END")
            .execute(&guard.as_ref().unwrap().pool).await.unwrap();
        sqlx::query("CREATE TRIGGER fail_totp_insert BEFORE INSERT ON passwords WHEN NEW.totp_secret IS NOT NULL BEGIN SELECT RAISE(ABORT, 'synthetic disk failure'); END")
            .execute(&guard.as_ref().unwrap().pool).await.unwrap();
    }
    assert!(create_password(
        password(Some("JBSWY3DPEHPK3PXP")),
        f.app.state(),
        f.context.clone()
    )
    .await
    .is_err());
    let state = f.app.state::<AppState>();
    let guard = state.db.lock().await;
    assert!(guard
        .as_ref()
        .unwrap()
        .get_passwords(1)
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn standalone_totp_preserves_reserved_labels_and_rejects_unknown_delete_source() {
    let f = fixture().await;
    let issuer = "Service &period=1 #é";
    let account = "alice+test@example.org";
    let id = create_totp_authenticator(
        CreateTotpEntryRequest {
            issuer: Some(issuer.into()),
            account: Some(account.into()),
            secret_or_uri: "JBSWY3DPEHPK3PXP".into(),
            algorithm: Some("SHA256".into()),
            digits: Some(8),
            period: Some(60),
        },
        f.app.state(),
        f.context.clone(),
    )
    .await
    .unwrap();
    let state = f.app.state::<AppState>();
    let key = crate::get_or_fetch_vault_key(&state, 1).await.unwrap();
    let guard = state.db.lock().await;
    let rows = guard.as_ref().unwrap().get_totp_entries(1).await.unwrap();
    let uri = crate::crypto::decrypt_field_secure(
        &rows[0].secret_uri,
        &key,
        1,
        "totp_entries",
        "secret_uri",
    )
    .unwrap();
    let parsed = secure_vault_crypto::TotpConfig::parse(&uri).unwrap();
    assert_eq!(parsed.issuer.as_deref(), Some(issuer));
    assert_eq!(parsed.account.as_deref(), Some(account));
    drop(guard);
    assert!(
        delete_totp_authenticator(id, "typo".into(), f.app.state(), f.context.clone())
            .await
            .is_err()
    );
    assert_eq!(
        get_totp_authenticators(f.app.state(), f.context.clone())
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn migration_storage_failure_rolls_back_the_whole_batch() {
    let f = fixture().await;
    {
        let state = f.app.state::<AppState>();
        let guard = state.db.lock().await;
        sqlx::query("CREATE TRIGGER fail_second_totp BEFORE INSERT ON totp_entries WHEN (SELECT COUNT(*) FROM totp_entries) = 1 BEGIN SELECT RAISE(ABORT, 'synthetic disk failure'); END")
            .execute(&guard.as_ref().unwrap().pool).await.unwrap();
    }
    let result = import_totp_migration_batch(
        ImportTotpMigrationRequest {
            raw_input: Some("JBSWY3DPEHPK3PXP\nGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
            qr_image_base64: None,
        },
        f.app.state(),
        f.context.clone(),
    )
    .await;
    assert!(result.is_err());
    let state = f.app.state::<AppState>();
    let guard = state.db.lock().await;
    assert!(guard
        .as_ref()
        .unwrap()
        .get_totp_entries(1)
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn corrupt_totp_is_reported_instead_of_silently_missing_from_the_list() {
    let f = fixture().await;
    {
        let state = f.app.state::<AppState>();
        let guard = state.db.lock().await;
        guard
            .as_ref()
            .unwrap()
            .create_totp_entry(1, "invalid", "invalid", "v2:aad:corrupt", "SHA1", 6, 30)
            .await
            .unwrap();
    }
    assert!(get_totp_authenticators(f.app.state(), f.context.clone())
        .await
        .is_err());
}

#[tokio::test]
async fn unknown_totp_delete_source_cannot_delete_a_standalone_entry() {
    let f = fixture().await;
    let id = create_totp_authenticator(
        CreateTotpEntryRequest {
            issuer: None,
            account: None,
            secret_or_uri: "JBSWY3DPEHPK3PXP".into(),
            algorithm: None,
            digits: None,
            period: None,
        },
        f.app.state(),
        f.context.clone(),
    )
    .await
    .unwrap();
    assert!(
        delete_totp_authenticator(id, "typo".into(), f.app.state(), f.context.clone())
            .await
            .is_err()
    );
    assert_eq!(
        get_totp_authenticators(f.app.state(), f.context.clone())
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn linked_totp_preserve_replace_remove_and_lock_use_the_real_session() {
    let f = fixture().await;
    let id = create_password(
        password(Some("JBSWY3DPEHPK3PXP")),
        f.app.state(),
        f.context.clone(),
    )
    .await
    .unwrap();
    for totp in [None, Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), Some("")] {
        let input = UpdatePasswordRequest {
            id,
            title: "Titre préservé 🔐".into(),
            username: None,
            password: "synthetic replacement password".into(),
            url: None,
            notes: None,
            category: None,
            totp_secret: totp.map(str::to_owned),
        };
        assert!(update_password(input, f.app.state(), f.context.clone())
            .await
            .unwrap());
        let code = generate_password_totp(id, f.app.state(), f.context.clone()).await;
        if totp == Some("") {
            assert!(code.is_err());
        } else {
            assert_eq!(code.unwrap().output.code.len(), 6);
        }
    }
    let state = f.app.state::<AppState>();
    {
        let guard = state.db.lock().await;
        let row = guard
            .as_ref()
            .unwrap()
            .get_password(id, 1)
            .await
            .unwrap()
            .unwrap();
        assert!(row.password.starts_with("v3:field:"));
        assert!(row.totp_secret.is_none());
        let key = crate::get_or_fetch_vault_key(&state, 1).await.unwrap();
        assert_eq!(
            crate::password_store::decrypt(
                &row,
                &crate::password_store::migrate(guard.as_ref().unwrap(), &key, 1)
                    .await
                    .unwrap(),
                "password",
                &row.password,
                &key
            )
            .unwrap(),
            "synthetic replacement password"
        );
    }
    local_logout(f.app.state(), f.context.clone())
        .await
        .unwrap();
    assert!(get_totp_authenticators(f.app.state(), f.context.clone())
        .await
        .is_err());
    assert!(generate_password_totp(id, f.app.state(), f.context.clone())
        .await
        .is_err());
}

#[tokio::test]
async fn linked_totp_sql_failure_preserves_all_existing_fields() {
    let f = fixture().await;
    let id = create_password(
        password(Some("JBSWY3DPEHPK3PXP")),
        f.app.state(),
        f.context.clone(),
    )
    .await
    .unwrap();
    let before = {
        let state = f.app.state::<AppState>();
        let guard = state.db.lock().await;
        let db = guard.as_ref().unwrap();
        let before = db.get_password(id, 1).await.unwrap().unwrap();
        sqlx::query("CREATE TRIGGER fail_totp_update BEFORE UPDATE OF totp_secret ON passwords BEGIN SELECT RAISE(ABORT, 'synthetic write failure'); END")
            .execute(&db.pool).await.unwrap();
        before
    };
    let input = UpdatePasswordRequest {
        id,
        title: "must not commit".into(),
        username: None,
        password: "must not commit".into(),
        url: None,
        notes: None,
        category: None,
        totp_secret: Some("".into()),
    };
    assert!(update_password(input, f.app.state(), f.context.clone())
        .await
        .is_err());
    let state = f.app.state::<AppState>();
    let guard = state.db.lock().await;
    let after = guard
        .as_ref()
        .unwrap()
        .get_password(id, 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.password, before.password);
    assert_eq!(after.title, before.title);
    assert_eq!(after.totp_secret, before.totp_secret);
}

#[tokio::test]
async fn live_totp_has_a_native_validity_window_and_no_seed_in_its_serialization() {
    let f = fixture().await;
    create_totp_authenticator(
        CreateTotpEntryRequest {
            issuer: None,
            account: None,
            secret_or_uri: "JBSWY3DPEHPK3PXP".into(),
            algorithm: None,
            digits: None,
            period: Some(60),
        },
        f.app.state(),
        f.context.clone(),
    )
    .await
    .unwrap();
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let items = get_totp_authenticators(f.app.state(), f.context.clone())
        .await
        .unwrap();
    assert_eq!(items[0].valid_until_unix % 60, 0);
    assert!(items[0].valid_until_unix > before);
    assert!(items[0].valid_until_unix <= before + 61);
    let json = serde_json::to_string(&items).unwrap();
    assert!(!json.contains("JBSWY3DPEHPK3PXP"));
    assert!(!json.contains("otpauth://"));
}

#[tokio::test]
async fn linked_totp_response_has_a_native_exclusive_window_without_a_seed() {
    let f = fixture().await;
    let id = create_password(password(Some("otpauth://totp/Fixture:alice?secret=JBSWY3DPEHPK3PXP&period=60&digits=8&algorithm=SHA256")), f.app.state(), f.context.clone()).await.unwrap();
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let output = generate_password_totp(id, f.app.state(), f.context.clone())
        .await
        .unwrap();
    let after = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let json = serde_json::to_value(&output).unwrap();
    let until = json["valid_until_unix"]
        .as_u64()
        .expect("linked TOTP must expose its native validity boundary");
    assert!(until > before && until <= after + 60);
    assert_eq!(until % 60, 0);
    assert_eq!(json["period"], 60);
    assert_eq!(json["digits"], 8);
    assert_eq!(json["algorithm"], "SHA256");
    assert_eq!(json["code"].as_str().unwrap().len(), 8);
    assert!(!json.to_string().contains("JBSWY3DPEHPK3PXP"));
    local_logout(f.app.state(), f.context.clone())
        .await
        .unwrap();
    assert!(generate_password_totp(id, f.app.state(), f.context.clone())
        .await
        .is_err());
}

async fn identity(f: &Fixture) -> i64 {
    create_identity_document(
        CreateIdentityDocumentRequest {
            doc_type: "passport".into(),
            title: "Document synthétique".into(),
            full_name: "Alice synthétique".into(),
            document_number: "SYNTHETIC-NUMBER".into(),
            issuing_authority: None,
            issue_date: None,
            expiry_date: Some("2030-12-31".into()),
            nationality: Some("TEST".into()),
            birth_date: None,
            notes: None,
        },
        f.app.state(),
        f.context.clone(),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn empty_identity_claim_selection_discloses_nothing() {
    let f = fixture().await;
    let id = identity(&f).await;
    assert!(
        generate_identity_sd_jwt(id, vec![], f.app.state(), f.context.clone())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn selected_claims_only_are_presented_without_decrypting_unselected_number() {
    use base64::Engine as _;
    let f = fixture().await;
    let id = identity(&f).await;
    {
        let state = f.app.state::<AppState>();
        let guard = state.db.lock().await;
        sqlx::query(
            "UPDATE identity_documents SET document_number = 'v2:aad:corrupt' WHERE id = ?",
        )
        .bind(id)
        .execute(&guard.as_ref().unwrap().pool)
        .await
        .unwrap();
    }
    let token = generate_identity_sd_jwt(
        id,
        vec!["nationality".into()],
        f.app.state(),
        f.context.clone(),
    )
    .await
    .unwrap();
    let disclosures: Vec<_> = token
        .compact_sd_jwt
        .split('~')
        .skip(1)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(s)
                .unwrap();
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
        })
        .collect();
    assert_eq!(disclosures.len(), 1);
    assert_eq!(disclosures[0][1], "nationality");
    assert_eq!(disclosures[0][2], "TEST");
    let verified =
        secure_vault_crypto::verify_sd_jwt(&token.compact_sd_jwt, &token.issuer_public_key_b64url)
            .unwrap();
    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0].name, "nationality");
}

#[tokio::test]
async fn invalid_identity_claim_selections_fail_instead_of_silently_omitting_fields() {
    let f = fixture().await;
    let id = identity(&f).await;
    for selection in [
        vec!["unknown"],
        vec!["full_name", "full_name"],
        vec!["birth_date"],
    ] {
        let claims = selection.into_iter().map(str::to_owned).collect();
        assert!(
            generate_identity_sd_jwt(id, claims, f.app.state(), f.context.clone())
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn identity_token_is_explicitly_self_declared_and_respects_session_boundaries() {
    use base64::Engine as _;
    let f = fixture().await;
    let id = identity(&f).await;
    let token = generate_identity_sd_jwt(
        id,
        vec!["full_name".into()],
        f.app.state(),
        f.context.clone(),
    )
    .await
    .unwrap();
    let jwt = token.compact_sd_jwt.split('~').next().unwrap();
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(jwt.split('.').nth(1).unwrap())
        .unwrap();
    let claims: serde_json::Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(claims["iss"], "urn:fluxlock:self-declared");
    assert!(claims["vct"]
        .as_str()
        .unwrap()
        .starts_with("urn:fluxlock:self-declared:"));
    assert!(!claims["sub"].as_str().unwrap().starts_with("did:"));
    let wrong = crate::vault::VaultContext {
        vault_id: "another-vault".into(),
        token: f.context.token.clone(),
    };
    assert!(
        generate_identity_sd_jwt(id, vec!["full_name".into()], f.app.state(), wrong)
            .await
            .is_err()
    );
    local_logout(f.app.state(), f.context.clone())
        .await
        .unwrap();
    assert!(generate_identity_sd_jwt(
        id,
        vec!["full_name".into()],
        f.app.state(),
        f.context.clone()
    )
    .await
    .is_err());
}

#[tokio::test]
async fn selected_identity_corruption_fails_without_a_partial_attestation_or_secret_error() {
    let f = fixture().await;
    let id = identity(&f).await;
    {
        let state = f.app.state::<AppState>();
        let guard = state.db.lock().await;
        sqlx::query("UPDATE identity_documents SET nationality = 'v2:aad:corrupt' WHERE id = ?")
            .bind(id)
            .execute(&guard.as_ref().unwrap().pool)
            .await
            .unwrap();
    }
    let error = generate_identity_sd_jwt(
        id,
        vec!["full_name".into(), "nationality".into()],
        f.app.state(),
        f.context.clone(),
    )
    .await
    .unwrap_err();
    assert_eq!(error, "Un attribut choisi est illisible");
    assert!(!error.contains("Alice"));
    assert!(!error.contains("corrupt"));
}

#[tokio::test]
async fn typed_key_import_rejects_invalid_material_without_writing() {
    let f = fixture().await;
    for (kind, algorithm) in [
        ("ssh", "ssh-ed25519"),
        ("signature", "Ed25519"),
        ("signature", "ML-DSA-65"),
        ("encryption", "X25519"),
        ("encryption", "ML-KEM-768"),
        ("encryption", "AES-256-GCM"),
    ] {
        let result = import_secure_key(
            crate::ImportKeyRequest {
                key_name: "invalid synthetic key".into(),
                key_type: kind.into(),
                algorithm: algorithm.into(),
                key_data: "not a key - SYNTHETIC ONLY".into(),
            },
            f.app.state(),
            f.context.clone(),
        )
        .await;
        assert!(result.is_err(), "invalid {kind}/{algorithm} was persisted");
    }
    assert!(get_secure_keys(f.app.state(), f.context.clone())
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn typed_key_import_rejects_mismatched_public_private_parts() {
    let f = fixture().await;
    for (kind, algorithm) in [
        ("ssh", "ssh-ed25519"),
        ("signature", "Ed25519"),
        ("signature", "ML-DSA-65"),
        ("encryption", "X25519"),
        ("encryption", "ML-KEM-768"),
    ] {
        let (first, _) = keys::generate_key_material("first", kind, algorithm).unwrap();
        let (second, _) = keys::generate_key_material("second", kind, algorithm).unwrap();
        let material = format!(
            "{}|||{}",
            first.split_once("|||").unwrap().0,
            second.split_once("|||").unwrap().1
        );
        assert!(
            import_secure_key(
                crate::ImportKeyRequest {
                    key_name: "mismatched synthetic key".into(),
                    key_type: kind.into(),
                    algorithm: algorithm.into(),
                    key_data: material,
                },
                f.app.state(),
                f.context.clone()
            )
            .await
            .is_err(),
            "mismatched {algorithm} was persisted"
        );
    }
    assert!(get_secure_keys(f.app.state(), f.context.clone())
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn generated_key_import_roundtrips_preserve_ciphertext_lists_and_real_session() {
    let f = fixture().await;
    for (kind, algorithm) in [
        ("ssh", "ssh-ed25519"),
        ("signature", "Ed25519"),
        ("signature", "ML-DSA-65"),
        ("encryption", "X25519"),
        ("encryption", "ML-KEM-768"),
        ("encryption", "AES-256-GCM"),
        ("encryption", "ChaCha20-Poly1305"),
        ("api", "random-256"),
    ] {
        let id = create_secure_key(
            crate::CreateKeyRequest {
                key_name: "  synthétique 🔑  ".into(),
                key_type: kind.into(),
                algorithm: algorithm.into(),
            },
            f.app.state(),
            f.context.clone(),
        )
        .await
        .unwrap();
        let material = decrypt_key(id, f.app.state(), f.context.clone())
            .await
            .unwrap();
        let imported = import_secure_key(
            crate::ImportKeyRequest {
                key_name: "import synthétique".into(),
                key_type: kind.into(),
                algorithm: algorithm.into(),
                key_data: material.clone(),
            },
            f.app.state(),
            f.context.clone(),
        )
        .await
        .unwrap();
        assert_eq!(
            decrypt_key(imported, f.app.state(), f.context.clone())
                .await
                .unwrap(),
            material
        );
        let list = get_secure_keys(f.app.state(), f.context.clone())
            .await
            .unwrap();
        assert!(list.iter().all(|row| row.key_data.is_empty()));
        let state = f.app.state::<AppState>();
        let guard = state.db.lock().await;
        let stored = guard
            .as_ref()
            .unwrap()
            .get_secure_key_by_id(imported, 1)
            .await
            .unwrap();
        assert!(stored.crypto_id.is_some());
        for field in [
            &stored.key_data,
            &stored.key_name,
            &stored.key_type,
            &stored.algorithm,
        ] {
            assert!(field.starts_with("v3:field:"));
        }
        drop(guard);
        assert!(delete_secure_key(id, f.app.state(), f.context.clone())
            .await
            .unwrap());
        assert!(
            delete_secure_key(imported, f.app.state(), f.context.clone())
                .await
                .unwrap()
        );
    }
    local_logout(f.app.state(), f.context.clone())
        .await
        .unwrap();
    assert!(get_secure_keys(f.app.state(), f.context.clone())
        .await
        .is_err());
}

#[tokio::test]
async fn key_import_bounds_and_contract_errors_never_write_or_echo_material() {
    let f = fixture().await;
    for (name, kind, algorithm, material) in [
        (
            "\ninvalid".into(),
            "opaque",
            "opaque",
            "SYNTHETIC SENTINEL".into(),
        ),
        (
            "n".repeat(257),
            "opaque",
            "opaque",
            "SYNTHETIC SENTINEL".into(),
        ),
        ("bounded".into(), "opaque", "opaque", "x".repeat(65_537)),
        ("empty".into(), "opaque", "opaque", " \n ".into()),
        (
            "invalid contract".into(),
            "ssh",
            "opaque",
            "SYNTHETIC SENTINEL".into(),
        ),
        (
            "invalid contract".into(),
            "unknown",
            "opaque",
            "SYNTHETIC SENTINEL".into(),
        ),
    ] {
        let error = import_secure_key(
            crate::ImportKeyRequest {
                key_name: name,
                key_type: kind.into(),
                algorithm: algorithm.into(),
                key_data: material,
            },
            f.app.state(),
            f.context.clone(),
        )
        .await
        .unwrap_err();
        assert!(!error.contains("SYNTHETIC SENTINEL"));
        assert!(error.len() < 150);
    }
    assert!(get_secure_keys(f.app.state(), f.context.clone())
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn opaque_and_legacy_keys_preserve_data_and_reject_foreign_or_locked_access() {
    let f = fixture().await;
    let data = "  SYNTHETIC|||OPAQUE|||COMPLETE\n  ";
    let key = crate::get_or_fetch_vault_key(&f.app.state::<AppState>(), 1)
        .await
        .unwrap();
    let legacy_name =
        crate::crypto::encrypt_field_secure("archive", &key, 1, "secure_keys", "key_name").unwrap();
    let legacy_data =
        crate::crypto::encrypt_field_secure(data, &key, 1, "secure_keys", "key_data").unwrap();
    let legacy_id = {
        let state = f.app.state::<AppState>();
        let guard = state.db.lock().await;
        let db = guard.as_ref().unwrap();
        db.create_secure_key(1, &legacy_name, "gpg", &legacy_data, "RSA-4096")
            .await
            .unwrap()
    };
    let id = import_secure_key(
        crate::ImportKeyRequest {
            key_name: "opaque".into(),
            key_type: "opaque".into(),
            algorithm: "opaque".into(),
            key_data: data.into(),
        },
        f.app.state(),
        f.context.clone(),
    )
    .await
    .unwrap();
    assert_eq!(
        decrypt_key(id, f.app.state(), f.context.clone())
            .await
            .unwrap(),
        data
    );
    {
        let state = f.app.state::<AppState>();
        let guard = state.db.lock().await;
        let db = guard.as_ref().unwrap();
        assert!(db.get_secure_key_by_id(id, 2).await.is_err());
        assert!(!db.delete_secure_key(id, 2).await.unwrap());
    }
    assert_eq!(
        decrypt_key(legacy_id, f.app.state(), f.context.clone())
            .await
            .unwrap(),
        data
    );
    let list = get_secure_keys(f.app.state(), f.context.clone())
        .await
        .unwrap();
    let legacy = list.iter().find(|row| row.id == legacy_id).unwrap();
    assert_eq!((&*legacy.key_type, &*legacy.algorithm), ("gpg", "RSA-4096"));
    assert!(list.iter().all(|row| row.key_data.is_empty()));
    let mut foreign = f.context.clone();
    foreign.vault_id = uuid::Uuid::new_v4().to_string();
    let mut stale = f.context.clone();
    stale.token = Some("stale synthetic token".into());
    for context in [foreign, stale] {
        assert!(get_secure_keys(f.app.state(), context.clone())
            .await
            .is_err());
        assert!(decrypt_key(id, f.app.state(), context.clone())
            .await
            .is_err());
        assert!(delete_secure_key(id, f.app.state(), context.clone())
            .await
            .is_err());
        assert!(import_secure_key(
            crate::ImportKeyRequest {
                key_name: "denied".into(),
                key_type: "opaque".into(),
                algorithm: "opaque".into(),
                key_data: data.into(),
            },
            f.app.state(),
            context.clone()
        )
        .await
        .is_err());
        assert!(create_secure_key(
            crate::CreateKeyRequest {
                key_name: "denied".into(),
                key_type: "api".into(),
                algorithm: "random-256".into(),
            },
            f.app.state(),
            context
        )
        .await
        .is_err());
    }
    assert_eq!(
        decrypt_key(id, f.app.state(), f.context.clone())
            .await
            .unwrap(),
        data
    );
    local_logout(f.app.state(), f.context.clone())
        .await
        .unwrap();
    assert!(get_secure_keys(f.app.state(), f.context.clone())
        .await
        .is_err());
    assert!(decrypt_key(id, f.app.state(), f.context.clone())
        .await
        .is_err());
    assert!(delete_secure_key(id, f.app.state(), f.context.clone())
        .await
        .is_err());
    assert!(import_secure_key(
        crate::ImportKeyRequest {
            key_name: "denied".into(),
            key_type: "opaque".into(),
            algorithm: "opaque".into(),
            key_data: data.into(),
        },
        f.app.state(),
        f.context.clone()
    )
    .await
    .is_err());
}

#[tokio::test]
async fn passkey_commands_require_fresh_password_and_valid_context_before_storing() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let f = fixture().await;
    let options=serde_json::json!({"rp":{"id":"example.test","name":"RP"},"user":{"id":"AP8R","name":"alice","displayName":"Alice"},"challenge":URL_SAFE_NO_PAD.encode([9;32]),"pubKeyCredParams":[{"type":"public-key","alg":-7}],"extensions":{"remoteDesktopClientOverride":{"origin":"https://example.test","sameOriginWithAncestors":true}}}).to_string();
    // An already unlocked session does not authorize a fresh WebAuthn ceremony.
    assert!(create_passkey_entry(
        CreatePasskeyRequest {
            options_json: options.clone(),
            origin: "https://example.test".into(),
            password: "wrong synthetic password".into()
        },
        f.app.state(),
        f.context.clone()
    )
    .await
    .is_err());
    assert!(get_passkeys_list(f.app.state(), f.context.clone())
        .await
        .unwrap()
        .is_empty());
    let result = create_passkey_entry(
        CreatePasskeyRequest {
            options_json: options,
            origin: "https://example.test".into(),
            password: "synthetic master password".into(),
        },
        f.app.state(),
        f.context.clone(),
    )
    .await
    .unwrap();
    assert_eq!(result["type"], "public-key");
    assert!(result.get("private_key").is_none());
    let mut invalid_context = f.context.clone();
    invalid_context.token = Some("invalid".into());
    assert!(get_passkeys_list(f.app.state(), invalid_context)
        .await
        .is_err());
    let rows = get_passkeys_list(f.app.state(), f.context.clone())
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["private_key"], "");
}

#[tokio::test]
async fn passkey_local_backup_does_not_claim_independent_device_backup() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let f = fixture().await;
    let options=serde_json::json!({"rp":{"id":"example.test","name":"RP"},"user":{"id":"AP8R","name":"alice","displayName":"Alice"},"challenge":URL_SAFE_NO_PAD.encode([9;32]),"pubKeyCredParams":[{"type":"public-key","alg":-7}],"extensions":{"remoteDesktopClientOverride":{"origin":"https://example.test","sameOriginWithAncestors":true}}}).to_string();
    create_passkey_entry(
        CreatePasskeyRequest {
            options_json: options,
            origin: "https://example.test".into(),
            password: "synthetic master password".into(),
        },
        f.app.state(),
        f.context.clone(),
    )
    .await
    .unwrap();
    let get=serde_json::json!({"rpId":"example.test","challenge":URL_SAFE_NO_PAD.encode([10;32]),"extensions":{"remoteDesktopClientOverride":{"origin":"https://example.test","sameOriginWithAncestors":true}}}).to_string();
    let state = f.app.state::<AppState>();
    let key = crate::get_or_fetch_vault_key(&state, 1).await.unwrap();
    let directory = state.data_dir.lock().await.clone().unwrap();
    let files = crate::commands::files::files_dir(&state).await.unwrap();
    let guard = state.db.lock().await;
    let db = guard.as_ref().unwrap();
    let id = db.get_passkeys(1).await.unwrap()[0].id;
    let ceremony =
        crate::passkey_service::Ceremony::parse("get", &get, "https://example.test").unwrap();
    let before = crate::passkey_service::authenticate(db, &key, 1, &ceremony, id, None)
        .await
        .unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(before["response"]["authenticatorData"].as_str().unwrap())
            .unwrap()[32],
        0x0d
    );
    let archive = crate::backup_manager::create_backup(
        db,
        &files,
        "synthetic master password",
        "fixture",
        &directory.join("backups"),
    )
    .await
    .unwrap();
    // An encrypted local archive does not establish independent-device recovery.
    let extracted = tempfile::tempdir().unwrap();
    let snapshot = extracted.path().join("snapshot.db");
    let extracted_files = extracted.path().join("files");
    std::fs::create_dir(&extracted_files).unwrap();
    crate::backup_stream::extract(
        &archive,
        "synthetic master password",
        &snapshot,
        &extracted_files,
    )
    .unwrap();
    let raw_snapshot = crate::database::Database::new(&snapshot).await.unwrap();
    let saved = crate::passkey_service::authenticate(&raw_snapshot, &key, 1, &ceremony, id, None)
        .await
        .unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(saved["response"]["authenticatorData"].as_str().unwrap())
            .unwrap()[32],
        0x0d
    );
    let after = crate::passkey_service::authenticate(db, &key, 1, &ceremony, id, None)
        .await
        .unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(after["response"]["authenticatorData"].as_str().unwrap())
            .unwrap()[32],
        0x0d
    );
    drop(guard);
    let destination = tempfile::tempdir().unwrap();
    crate::backup_manager::restore_backup(
        &archive,
        "synthetic master password",
        &destination.path().join("restored.db"),
        &destination.path().join("files"),
    )
    .await
    .unwrap();
    let restored = crate::database::Database::new(&destination.path().join("restored.db"))
        .await
        .unwrap();
    let result = crate::passkey_service::authenticate(&restored, &key, 1, &ceremony, id, None)
        .await
        .unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(result["response"]["authenticatorData"].as_str().unwrap())
            .unwrap()[32],
        0x0d
    );
}

#[tokio::test]
async fn identity_document_ciphertext_substitution_between_records_is_rejected() {
    let f = fixture().await;
    let first = identity(&f).await;
    let request:CreateIdentityDocumentRequest=serde_json::from_value(serde_json::json!({"doc_type":"passport","title":"Second synthetic record","full_name":"Bob synthétique","document_number":"SECOND-SYNTHETIC-NUMBER"})).unwrap();
    let second = create_identity_document(request, f.app.state(), f.context.clone())
        .await
        .unwrap();
    assert_eq!(
        decrypt_identity_document_number(second, f.app.state(), f.context.clone())
            .await
            .unwrap(),
        "SECOND-SYNTHETIC-NUMBER"
    );
    {
        let state = f.app.state::<AppState>();
        let guard = state.db.lock().await;
        let db = guard.as_ref().unwrap();
        sqlx::query("UPDATE identity_documents SET document_number=(SELECT document_number FROM identity_documents WHERE id=? AND user_id=1) WHERE id=? AND user_id=1").bind(first).bind(second).execute(&db.pool).await.unwrap();
    }
    assert_eq!(
        decrypt_identity_document_number(first, f.app.state(), f.context.clone())
            .await
            .unwrap(),
        "SYNTHETIC-NUMBER"
    );
    assert!(
        decrypt_identity_document_number(second, f.app.state(), f.context.clone())
            .await
            .is_err(),
        "ciphertext from another document was accepted"
    );
}

#[tokio::test]
async fn bundled_sqlite_includes_the_hostile_wal_security_fix() {
    let f = fixture().await;
    let state = f.app.state::<AppState>();
    let guard = state.db.lock().await;
    let db = guard.as_ref().unwrap();
    let version: String = sqlx::query_scalar("SELECT sqlite_version()")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    let parts: Vec<u32> = version
        .split('.')
        .map(|part| part.parse().unwrap())
        .collect();
    assert!(
        parts.as_slice() >= [3, 54, 0].as_slice(),
        "SQLite {version} predates the CVE-2026-119375 fix"
    );
}

#[tokio::test]
async fn backup_import_is_chunked_session_bound_and_checks_offsets() {
    let f = fixture().await;
    let id = begin_backup_import(f.app.state(), f.context.clone())
        .await
        .unwrap();
    assert!(
        append_backup_import(id.clone(), 1, vec![1], f.app.state(), f.context.clone())
            .await
            .is_err()
    );
    assert!(append_backup_import(
        id.clone(),
        0,
        vec![1; 65537],
        f.app.state(),
        f.context.clone()
    )
    .await
    .is_err());
    assert!(append_backup_import(
        "../escape".into(),
        0,
        vec![1],
        f.app.state(),
        f.context.clone()
    )
    .await
    .is_err());
    assert_eq!(
        append_backup_import(
            id.clone(),
            0,
            vec![1; 65536],
            f.app.state(),
            f.context.clone()
        )
        .await
        .unwrap(),
        65536
    );
    assert!(
        append_backup_import(id.clone(), 0, vec![1], f.app.state(), f.context.clone())
            .await
            .is_err()
    );
    assert!(
        finish_backup_import(id.clone(), 65535, f.app.state(), f.context.clone())
            .await
            .is_err()
    );
    assert!(
        finish_backup_import(id.clone(), 65536, f.app.state(), f.context.clone())
            .await
            .is_err()
    );
    let other = crate::vault::VaultContext {
        vault_id: "another".into(),
        token: f.context.token.clone(),
    };
    assert!(cancel_backup_import(id.clone(), f.app.state(), other)
        .await
        .is_err());
    cancel_backup_import(id.clone(), f.app.state(), f.context.clone())
        .await
        .unwrap();
    assert!(
        append_backup_import(id.clone(), 0, vec![1], f.app.state(), f.context.clone())
            .await
            .is_err()
    );
    let unfinished = begin_backup_import(f.app.state(), f.context.clone())
        .await
        .unwrap();
    local_logout(f.app.state(), f.context.clone())
        .await
        .unwrap();
    assert!(
        append_backup_import(unfinished, 0, vec![1], f.app.state(), f.context.clone())
            .await
            .is_err()
    );
}

/// Run separately under /usr/bin/time to measure the test executable, not Cargo.
#[tokio::test]
#[ignore]
async fn backup_stream_large_archive_memory_probe() {
    use sha2::{Digest, Sha256};
    use std::io::{Read, Write};
    let mib: usize = std::env::var("FLUXLOCK_BACKUP_PROBE_MIB")
        .unwrap_or_else(|_| "80".into())
        .parse()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let files = dir.path().join("files");
    std::fs::create_dir(&files).unwrap();
    let source = files.join("large.enc");
    let block = vec![0xA5; 1024 * 1024];
    let mut file = std::fs::File::create(&source).unwrap();
    for _ in 0..mib {
        file.write_all(&block).unwrap();
    }
    drop(file);
    drop(block);
    let db = crate::database::Database::new(&dir.path().join("source.db"))
        .await
        .unwrap();
    db.initialize().await.unwrap();
    let hash = crate::crypto::hash_password("synthetic password").unwrap();
    let salt = crate::crypto::generate_salt();
    let key =
        crate::crypto::derive_encryption_key_from_password_secure("synthetic password", &salt)
            .unwrap();
    let salt = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, salt);
    db.create_user("synthetic", "synthetic@example.test", &hash, &salt)
        .await
        .unwrap();
    let cipher = crate::crypto::encrypt_data_secure("synthetic encrypted data", &key).unwrap();
    db.create_password(1, "preserved", None, &cipher, None, None, None)
        .await
        .unwrap();
    db.create_secure_file(
        1,
        "old encrypted filename",
        source.to_str().unwrap(),
        (mib * 1024 * 1024) as i64,
        None,
        None,
    )
    .await
    .unwrap();
    let archive = crate::backup_manager::create_backup(
        &db,
        &files,
        "synthetic password",
        "synthetic",
        &dir.path().join("backups"),
    )
    .await
    .unwrap();
    assert_eq!(
        crate::backup_manager::read_backup_metadata(&archive)
            .unwrap()
            .password_count,
        1
    );
    let restore = dir.path().join("restore.db");
    let restored_files = dir.path().join("restored-files");
    crate::backup_manager::restore_backup(
        &archive,
        "synthetic password",
        &restore,
        &restored_files,
    )
    .await
    .unwrap();
    let digest = |path: &std::path::Path| {
        let mut r = std::fs::File::open(path).unwrap();
        let mut buffer = vec![0; 65536];
        let mut hash = Sha256::new();
        loop {
            let n = r.read(&mut buffer).unwrap();
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
        }
        hex::encode(hash.finalize())
    };
    assert_eq!(digest(&source), digest(&restored_files.join("large.enc")));
    let restored = crate::database::Database::new(&restore).await.unwrap();
    let row = restored.get_passwords(1).await.unwrap().remove(0);
    let root = crate::password_store::migrate(&restored, &key, 1)
        .await
        .unwrap();
    assert_eq!(
        crate::password_store::decrypt(&row, &root, "title", &row.title, &key).unwrap(),
        "preserved"
    );
    println!("STREAM_BACKUP_PROBE input_mib={mib} archive_bytes={} sha256_verified=true sqlite_row_verified=true",std::fs::metadata(&archive).unwrap().len());
}

#[tokio::test]
async fn backup_refuses_a_missing_referenced_attachment_without_publishing() {
    let f = fixture().await;
    let state = f.app.state::<AppState>();
    let guard = state.db.lock().await;
    let db = guard.as_ref().unwrap();
    let dir = state.data_dir.lock().await.clone().unwrap();
    let files = dir.join("files");
    std::fs::create_dir_all(&files).unwrap();
    db.create_secure_file(
        1,
        "synthetic metadata",
        files.join("missing.enc").to_str().unwrap(),
        1,
        None,
        None,
    )
    .await
    .unwrap();
    let backups = f._dir.path().join("backups");
    let result = crate::backup_manager::create_backup(
        db,
        &files,
        "synthetic master password",
        "fixture",
        &backups,
    )
    .await;
    assert!(result.unwrap_err().contains("absent"));
    assert_eq!(std::fs::read_dir(&backups).unwrap().count(), 0);
}

#[tokio::test]
async fn backup_import_commits_a_real_archive_and_the_copy_restores() {
    use std::io::Read;
    let f = fixture().await;
    let archive = {
        let state = f.app.state::<AppState>();
        let guard = state.db.lock().await;
        let files = state.data_dir.lock().await.as_ref().unwrap().join("files");
        crate::backup_manager::create_backup(
            guard.as_ref().unwrap(),
            &files,
            "synthetic master password",
            "fixture",
            &f._dir.path().join("generated"),
        )
        .await
        .unwrap()
    };
    let id = begin_backup_import(f.app.state(), f.context.clone())
        .await
        .unwrap();
    let mut source = std::fs::File::open(&archive).unwrap();
    let mut buffer = vec![0; 65536];
    let mut offset = 0;
    loop {
        let n = source.read(&mut buffer).unwrap();
        if n == 0 {
            break;
        }
        offset = append_backup_import(
            id.clone(),
            offset,
            buffer[..n].to_vec(),
            f.app.state(),
            f.context.clone(),
        )
        .await
        .unwrap();
    }
    let imported = finish_backup_import(id.clone(), offset, f.app.state(), f.context.clone())
        .await
        .unwrap();
    assert!(
        append_backup_import(id, offset, vec![1], f.app.state(), f.context.clone())
            .await
            .is_err()
    );
    let dest = tempfile::tempdir().unwrap();
    crate::backup_manager::restore_backup(
        std::path::Path::new(&imported),
        "synthetic master password",
        &dest.path().join("restored.db"),
        &dest.path().join("files"),
    )
    .await
    .unwrap();
    let db = crate::database::Database::new(&dest.path().join("restored.db"))
        .await
        .unwrap();
    assert_eq!(
        db.get_vault_owner().await.unwrap().unwrap().username,
        "fixture"
    );
}

async fn legacy_identity(f: &Fixture, index: i64) -> i64 {
    let state = f.app.state::<AppState>();
    let guard = state.db.lock().await;
    let db = guard.as_ref().unwrap();
    let key = crate::get_or_fetch_vault_key(&state, 1).await.unwrap();
    let encrypt = |value: &str, field: &str| {
        crate::crypto::encrypt_field_secure(value, &key, 1, "identity_documents", field).unwrap()
    };
    sqlx::query("INSERT INTO identity_documents(user_id,doc_type,title,full_name,document_number,nationality,notes,created_at,updated_at) VALUES(1,?,?,?,?,?,?,?,?)")
        .bind(encrypt("passport","doc_type")).bind(encrypt(&format!("Legacy {index}"),"title"))
        .bind(encrypt("  Nom préservé  ","full_name")).bind(encrypt(&format!("NUMBER-{index}"),"document_number"))
        .bind(encrypt("TEST","nationality")).bind(encrypt("  notes\npréservées  ","notes"))
        .bind("2020-01-01 00:00:00").bind("2020-02-01 00:00:00").execute(&db.pool).await.unwrap().last_insert_rowid()
}

#[tokio::test]
async fn identity_migration_interrupted_after_a_page_is_atomic_and_recoverable() {
    let f = fixture().await;
    for index in 1..=20 {
        legacy_identity(&f, index).await;
    }
    let before = {
        let state = f.app.state::<AppState>();
        let guard = state.db.lock().await;
        let db = guard.as_ref().unwrap();
        sqlx::query("CREATE TRIGGER migration_failure BEFORE UPDATE OF crypto_id ON identity_documents WHEN NEW.id=17 BEGIN SELECT RAISE(ABORT,'synthetic disk failure'); END").execute(&db.pool).await.unwrap();
        serde_json::to_string(&db.get_identity_documents(1).await.unwrap()).unwrap()
    };
    assert!(get_identity_documents(f.app.state(), f.context.clone())
        .await
        .is_err());
    {
        let state = f.app.state::<AppState>();
        let guard = state.db.lock().await;
        let db = guard.as_ref().unwrap();
        let rows = db.get_identity_documents(1).await.unwrap();
        assert!(rows.iter().all(|d| d.crypto_id.is_none()));
        assert_eq!(serde_json::to_string(&rows).unwrap(), before);
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT identity_format FROM crypto_metadata WHERE id=1")
                .fetch_one(&db.pool)
                .await
                .unwrap(),
            2
        );
        sqlx::query("DROP TRIGGER migration_failure")
            .execute(&db.pool)
            .await
            .unwrap();
    }
    let rows = get_identity_documents(f.app.state(), f.context.clone())
        .await
        .unwrap();
    assert_eq!(rows.len(), 20);
    for row in rows {
        assert_eq!(row.full_name, "  Nom préservé  ");
        assert_eq!(row.notes.as_deref(), Some("  notes\npréservées  "));
        assert!(row.birth_date.is_none());
        assert_eq!(row.created_at, "2020-01-01 00:00:00");
        assert_eq!(row.updated_at, "2020-02-01 00:00:00");
        assert!(row.document_number.starts_with("v3:field:"));
        assert_eq!(
            decrypt_identity_document_number(row.id, f.app.state(), f.context.clone())
                .await
                .unwrap(),
            format!("NUMBER-{}", row.id)
        );
    }
    let first = get_identity_documents(f.app.state(), f.context.clone())
        .await
        .unwrap();
    let again = get_identity_documents(f.app.state(), f.context.clone())
        .await
        .unwrap();
    assert_eq!(first[0].document_number, again[0].document_number);
}

#[tokio::test]
async fn identity_list_reports_corruption_and_refuses_legacy_downgrade() {
    let f = fixture().await;
    let id = identity(&f).await;
    {
        let state = f.app.state::<AppState>();
        let guard = state.db.lock().await;
        let db = guard.as_ref().unwrap();
        sqlx::query("UPDATE identity_documents SET full_name='v3:field:AAAA' WHERE id=?")
            .bind(id)
            .execute(&db.pool)
            .await
            .unwrap();
    }
    assert!(get_identity_documents(f.app.state(), f.context.clone())
        .await
        .is_err());
    {
        let state = f.app.state::<AppState>();
        let guard = state.db.lock().await;
        let db = guard.as_ref().unwrap();
        sqlx::query("UPDATE identity_documents SET crypto_id=NULL WHERE id=?")
            .bind(id)
            .execute(&db.pool)
            .await
            .unwrap();
    }
    assert!(
        decrypt_identity_document_number(id, f.app.state(), f.context.clone())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn identity_legacy_attestation_requires_migration_and_corrupt_batch_does_not_commit() {
    let f = fixture().await;
    let first = legacy_identity(&f, 1).await;
    let second = legacy_identity(&f, 2).await;
    assert!(generate_identity_sd_jwt(
        first,
        vec!["full_name".into()],
        f.app.state(),
        f.context.clone()
    )
    .await
    .is_err());
    {
        let state = f.app.state::<AppState>();
        let guard = state.db.lock().await;
        let db = guard.as_ref().unwrap();
        sqlx::query("UPDATE identity_documents SET document_number='v2:aad:corrupt' WHERE id=?")
            .bind(second)
            .execute(&db.pool)
            .await
            .unwrap();
    }
    assert!(get_identity_documents(f.app.state(), f.context.clone())
        .await
        .is_err());
    let state = f.app.state::<AppState>();
    let guard = state.db.lock().await;
    let db = guard.as_ref().unwrap();
    assert!(db
        .get_identity_documents(1)
        .await
        .unwrap()
        .iter()
        .all(|row| row.crypto_id.is_none()));
}

// Real command + session crypto + independent SQLite stores. The duplex wire
// starts AFTER approval/handshake; it does not qualify discovery or physical OS.
async fn transfer_pair(a: &Fixture, b: &Fixture, id: i64) {
    configure_transfer_pair(a, b, id, "passwords", false).await;
}
async fn configure_transfer_pair(
    a: &Fixture,
    b: &Fixture,
    id: i64,
    kind: &str,
    real_network: bool,
) {
    use crate::transfer::{
        commands::{TransferManager, TransferRole},
        protocol::TransferItemType,
        session::SecureSession,
        transport::TransportConnection,
        ConnectionMethod, TransferInfo, TransferState,
    };
    let ((left, left_session), (right, right_session)) = if real_network {
        crate::transfer::commands::native_test_connection_pair()
            .await
            .unwrap()
    } else {
        let (left, right) = tokio::io::duplex(65536);
        let connection = |stream| TransportConnection {
            stream: Box::new(stream),
            channel_binding: [0; 32],
            method: ConnectionMethod::MdnsLocal,
            peer_addr: "duplex-test".into(),
        };
        (
            (
                connection(left),
                SecureSession::new([73; 32], true).unwrap(),
            ),
            (
                connection(right),
                SecureSession::new([73; 32], false).unwrap(),
            ),
        )
    };
    for (f, connection, session, sender) in [
        (a, left, left_session, true),
        (b, right, right_session, false),
    ] {
        let state = f.app.state::<AppState>();
        *state.isolation_mode.lock().await = false;
        let tm = TransferManager::new(f._dir.path(), "synthetic device").unwrap();
        tm.active_connections
            .lock()
            .await
            .insert("synthetic-transfer".into(), connection);
        tm.active_sessions
            .lock()
            .await
            .insert("synthetic-transfer".into(), session);
        tm.transfer_roles.lock().await.insert(
            "synthetic-transfer".into(),
            if sender {
                TransferRole::Sender
            } else {
                TransferRole::Receiver
            },
        );
        tm.active_transfers.lock().await.insert(
            "synthetic-transfer".into(),
            TransferInfo {
                peer_verifying_key: None,                transfer_id: "synthetic-transfer".into(),
                state: TransferState::ConfirmingSafetyNumber,
                connection_method: ConnectionMethod::MdnsLocal,
                safety_number: Some("synthetic approval".into()),
                peer_name: Some("synthetic device".into()),
                created_at: 0,
            },
        );
        if sender {
            tm.pending_items
                .lock()
                .await
                .insert("synthetic-transfer".into(), (kind.into(), vec![id]));
        } else {
            tm.incoming_items.lock().await.insert(
                "synthetic-transfer".into(),
                vec![match kind {
                    "notes" => TransferItemType::SecureNote,
                    "files" => TransferItemType::SecureFile,
                    _ => TransferItemType::Password,
                }],
            );
        }
        *state.transfer_manager.lock().await = Some(tm);
    }
}

async fn execute_transfer_pair(
    a: &Fixture,
    b: &Fixture,
) -> (Result<bool, String>, Result<bool, String>) {
    execute_transfer_pair_with_timeout(a, b, std::time::Duration::from_secs(5)).await
}

async fn execute_transfer_pair_with_timeout(
    a: &Fixture,
    b: &Fixture,
    timeout: std::time::Duration,
) -> (Result<bool, String>, Result<bool, String>) {
    tokio::time::timeout(timeout, async {
        tokio::join!(
            crate::transfer::commands::transfer_confirm_and_execute(
                "synthetic-transfer".into(),
                true,
                a.app.state(),
                a.context.clone()
            ),
            crate::transfer::commands::transfer_confirm_and_execute(
                "synthetic-transfer".into(),
                true,
                b.app.state(),
                b.context.clone()
            )
        )
    })
    .await
    .expect("transfer command deadlock")
}

#[tokio::test]
async fn transfer_password_preserves_linked_totp_and_all_optional_fields() {
    let a = fixture().await;
    let b = fixture().await;
    let mut input=password(Some("otpauth://totp/Service:alice?secret=JBSWY3DPEHPK3PXP&issuer=Service&algorithm=SHA256&digits=8&period=45"));
    input.url = Some("https://synthetic.example.test/path".into());
    input.notes = Some("  notes é\n  ".into());
    input.category = Some("synthetic category".into());
    let id = create_password(input, a.app.state(), a.context.clone())
        .await
        .unwrap();
    transfer_pair(&a, &b, id).await;
    let (sent, received) = execute_transfer_pair(&a, &b).await;
    assert_eq!(sent.unwrap(), true);
    assert_eq!(received.unwrap(), true);
    let rows = get_passwords(b.app.state(), b.context.clone())
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].notes.as_deref(), Some("  notes é\n  "));
    assert_eq!(
        rows[0].url.as_deref(),
        Some("https://synthetic.example.test/path")
    );
    assert!(rows[0].has_totp, "linked TOTP silently lost in transfer");
    let state = b.app.state::<AppState>();
    let key = crate::get_or_fetch_vault_key(&state, 1).await.unwrap();
    let guard = state.db.lock().await;
    let stored = guard
        .as_ref()
        .unwrap()
        .get_password(rows[0].id, 1)
        .await
        .unwrap()
        .unwrap();
    let root = crate::password_store::migrate(guard.as_ref().unwrap(), &key, 1)
        .await
        .unwrap();
    let secret = crate::password_store::decrypt(
        &stored,
        &root,
        "totp_secret",
        stored.totp_secret.as_deref().unwrap(),
        &key,
    )
    .unwrap();
    assert!(secret.contains("algorithm=SHA256"));
    assert!(secret.contains("period=45"));
    assert!(!stored.password.contains("synthetic password sentinel"));
}

#[tokio::test]
async fn transfer_password_refuses_corruption_without_creating_a_destination_record() {
    let a = fixture().await;
    let b = fixture().await;
    let id = create_password(password(None), a.app.state(), a.context.clone())
        .await
        .unwrap();
    {
        let state = a.app.state::<AppState>();
        let guard = state.db.lock().await;
        sqlx::query("UPDATE passwords SET password='v2:aad:invalid' WHERE id=?")
            .bind(id)
            .execute(&guard.as_ref().unwrap().pool)
            .await
            .unwrap();
    }
    transfer_pair(&a, &b, id).await;
    let (sent, received) = execute_transfer_pair(&a, &b).await;
    assert!(
        sent.is_err(),
        "sender treats ciphertext corruption as successful plaintext"
    );
    assert!(received.is_err());
    assert!(get_passwords(b.app.state(), b.context.clone())
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn vault_mutation_emits_one_durable_op_reproduction() {
    let f = fixture().await;
    create_password(password(None), f.app.state(), f.context.clone())
        .await
        .unwrap();
    let state = f.app.state::<AppState>();
    let guard = state.db.lock().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sync_oplog")
        .fetch_one(&guard.as_ref().unwrap().pool)
        .await
        .unwrap();
    assert_eq!(
        count, 1,
        "R10: no durable operation is emitted by an actual vault mutation"
    );
}

#[tokio::test]
async fn transfer_waiting_for_a_peer_yields_to_vault_lock() {
    let a = fixture().await;
    let b = fixture().await;
    let id = create_password(password(None), a.app.state(), a.context.clone())
        .await
        .unwrap();
    transfer_pair(&a, &b, id).await;
    let (transfer, locked) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::join!(
            crate::transfer::commands::transfer_confirm_and_execute(
                "synthetic-transfer".into(),
                true,
                a.app.state(),
                a.context.clone()
            ),
            async {
                tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                local_logout(a.app.state(), a.context.clone()).await
            }
        )
    })
    .await
    .expect("remote peer blocked vault locking");
    assert!(transfer.is_err());
    locked.unwrap();
    assert!(a
        .app
        .state::<AppState>()
        .session_token
        .lock()
        .await
        .is_none());
    assert!(get_passwords(b.app.state(), b.context.clone())
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn transfer_explicit_cancel_interrupts_a_running_network_wait() {
    let a = fixture().await;
    let b = fixture().await;
    let id = create_password(password(None), a.app.state(), a.context.clone())
        .await
        .unwrap();
    transfer_pair(&a, &b, id).await;
    let (transfer, cancelled) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::join!(
            crate::transfer::commands::transfer_confirm_and_execute(
                "synthetic-transfer".into(),
                true,
                a.app.state(),
                a.context.clone()
            ),
            async {
                tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                crate::transfer::commands::transfer_cancel(
                    "synthetic-transfer".into(),
                    a.app.state(),
                    a.context.clone(),
                )
                .await
            }
        )
    })
    .await
    .expect("cancel did not stop the running transfer");
    assert!(transfer.is_err());
    assert!(cancelled.unwrap());
    let state = a.app.state::<AppState>();
    let guard = state.transfer_manager.lock().await;
    let tm = guard.as_ref().unwrap();
    assert!(tm.active_sessions.lock().await.is_empty());
    assert!(tm.pending_items.lock().await.is_empty());
}

#[tokio::test]
async fn transfer_notes_with_attachment_and_files_roundtrip_across_vaults() {
    transfer_notes_and_files(false).await;
}

async fn transfer_notes_and_files(real_network: bool) {
    use crate::commands::notes::{get_note, list_inner, save_inner, SaveNoteRequest};
    use base64::Engine;
    let a = fixture().await;
    let b = fixture().await;
    let attachment: Vec<u8> = (0..700_000).map(|i| (i % 251) as u8).collect();
    let body = "Synthetic note é 🔐\n".repeat(20000);
    let note_id = {
        let state = a.app.state::<AppState>();
        let key = crate::get_or_fetch_vault_key(&state, 1).await.unwrap();
        let guard = state.db.lock().await;
        save_inner(
            &state,
            guard.as_ref().unwrap(),
            &key,
            1,
            &SaveNoteRequest {
                id: None,
                revision: None,
                title: "Note transférée".into(),
                body: body.clone(),
                attachment_file_id: None,
                attachment_path: None,
                attachment_name: Some("pièce-é.bin".into()),
                attachment_data: Some(
                    base64::engine::general_purpose::STANDARD.encode(&attachment),
                ),
            },
        )
        .await
        .unwrap()
    };
    configure_transfer_pair(&a, &b, note_id, "notes", real_network).await;
    let (sent, received) = execute_transfer_pair(&a, &b).await;
    assert!(sent.unwrap());
    assert!(received.unwrap());
    let bstate = b.app.state::<AppState>();
    let bkey = crate::get_or_fetch_vault_key(&bstate, 1).await.unwrap();
    let (restored_id, file_id) = {
        let guard = bstate.db.lock().await;
        let page = list_inner(guard.as_ref().unwrap(), &bkey, 1, "", 0, 100)
            .await
            .unwrap();
        assert_eq!(page.total, 1);
        (page.items[0].id, 0)
    };
    let _ = file_id;
    let restored = get_note(restored_id, b.app.state(), b.context.clone())
        .await
        .unwrap();
    assert_eq!(restored.body, body);
    assert_eq!(
        restored.attachment.as_ref().unwrap().filename,
        "pièce-é.bin"
    );
    {
        let guard = bstate.db.lock().await;
        let file = guard
            .as_ref()
            .unwrap()
            .get_secure_file(restored.attachment.as_ref().unwrap().id, 1)
            .await
            .unwrap()
            .unwrap();
        let mut bytes = Vec::new();
        crate::file_catalog::decrypt_into(
            &file,
            std::path::Path::new(&file.file_path),
            &bkey,
            &mut bytes,
        )
        .unwrap();
        assert_eq!(bytes, attachment);
    }
    let file_id = {
        let state = a.app.state::<AppState>();
        let key = crate::get_or_fetch_vault_key(&state, 1).await.unwrap();
        let dir = crate::commands::files::files_dir(&state).await.unwrap();
        let path = dir.join("synthetic-stream.senc");
        key.use_key(|k| {
            crate::commands::files::publish_new_file(&path, |out| {
                secure_vault_crypto::encrypt_stream(
                    k.try_into().unwrap(),
                    &mut attachment.as_slice(),
                    out,
                    65536,
                )
                .map_err(|e| e.to_string())
            })
        })
        .unwrap();
        let guard = state.db.lock().await;
        crate::file_catalog::create(
            guard.as_ref().unwrap(),
            &key,
            1,
            "document-é.bin",
            path.to_str().unwrap(),
            attachment.len() as i64,
            Some("application/octet-stream"),
            None,
        )
        .await
        .unwrap()
    };
    configure_transfer_pair(&a, &b, file_id, "files", real_network).await;
    let (sent, received) = execute_transfer_pair(&a, &b).await;
    assert!(sent.unwrap());
    assert!(received.unwrap());
    {
        let guard = bstate.db.lock().await;
        let rows = guard.as_ref().unwrap().get_secure_files(1).await.unwrap();
        assert_eq!(rows.len(), 2);
        let file = rows
            .iter()
            .find(|row| {
                crate::file_catalog::read_metadata(row, &bkey)
                    .unwrap()
                    .filename
                    == "document-é.bin"
            })
            .unwrap();
        let mut bytes = Vec::new();
        crate::file_catalog::decrypt_into(
            file,
            std::path::Path::new(&file.file_path),
            &bkey,
            &mut bytes,
        )
        .unwrap();
        assert_eq!(bytes, attachment);
    }
}

#[tokio::test]
async fn transfer_real_tcp_tls_and_hybrid_handshake_preserves_notes_files_password_totp() {
    transfer_notes_and_files(true).await;
    let a = fixture().await;
    let b = fixture().await;
    let id = create_password(
        password(Some("JBSWY3DPEHPK3PXP")),
        a.app.state(),
        a.context.clone(),
    )
    .await
    .unwrap();
    configure_transfer_pair(&a, &b, id, "passwords", true).await;
    let (sent, received) = execute_transfer_pair(&a, &b).await;
    assert!(sent.unwrap());
    assert!(received.unwrap());
    assert!(
        get_passwords(b.app.state(), b.context.clone())
            .await
            .unwrap()[0]
            .has_totp
    );
}

#[tokio::test]
async fn transfer_requires_the_final_receipt_and_cleans_up_failed_state() {
    use crate::transfer::{protocol::TransferMessage, TransferState};
    let a = fixture().await;
    let b = fixture().await;
    let id = create_password(password(None), a.app.state(), a.context.clone())
        .await
        .unwrap();
    transfer_pair(&a, &b, id).await;
    let peer = async {
        let bstate = b.app.state::<AppState>();
        let (mut connection, mut session) = {
            let guard = bstate.transfer_manager.lock().await;
            let tm = guard.as_ref().unwrap();
            let c = tm
                .active_connections
                .lock()
                .await
                .remove("synthetic-transfer")
                .unwrap();
            let s = tm
                .active_sessions
                .lock()
                .await
                .remove("synthetic-transfer")
                .unwrap();
            (c, s)
        };
        session
            .send_message(
                &mut connection.stream,
                &TransferMessage::SafetyNumberConfirm { confirmed: true },
            )
            .await
            .unwrap();
        session
            .send_message(
                &mut connection.stream,
                &TransferMessage::TransferAccept { accepted: true },
            )
            .await
            .unwrap();
        assert!(matches!(
            session.recv_message(&mut connection.stream).await.unwrap(),
            TransferMessage::DataChunk { .. }
        ));
        session
            .send_message(
                &mut connection.stream,
                &TransferMessage::Ack {
                    item_index: 0,
                    integrity_ok: true,
                },
            )
            .await
            .unwrap();
        assert!(matches!(
            session.recv_message(&mut connection.stream).await.unwrap(),
            TransferMessage::TransferComplete
        ));
        // The peer closes without a final receipt. A per-item ACK is insufficient.
    };
    let (result, ()) = tokio::join!(
        crate::transfer::commands::transfer_confirm_and_execute(
            "synthetic-transfer".into(),
            true,
            a.app.state(),
            a.context.clone()
        ),
        peer
    );
    assert!(result.is_err());
    let state = a.app.state::<AppState>();
    let guard = state.transfer_manager.lock().await;
    let tm = guard.as_ref().unwrap();
    assert!(matches!(
        tm.active_transfers
            .lock()
            .await
            .get("synthetic-transfer")
            .unwrap()
            .state,
        TransferState::Failed { .. }
    ));
    assert!(tm.pending_items.lock().await.is_empty());
    assert!(tm.active_sessions.lock().await.is_empty());
}

#[tokio::test]
async fn transfer_rejects_empty_duplicate_and_foreign_selections_before_network_offer() {
    use crate::transfer::commands::{transfer_create_offer, CreateOfferRequest};
    let a = fixture().await;
    let id = create_password(password(None), a.app.state(), a.context.clone())
        .await
        .unwrap();
    *a.app.state::<AppState>().isolation_mode.lock().await = false;
    for ids in [vec![], vec![id, id], vec![0], vec![-1], vec![id; 129]] {
        let error = transfer_create_offer(
            CreateOfferRequest {
                item_type: "passwords".into(),
                item_ids: ids,
                cross_network: false,
            },
            a.app.state(),
            a.context.clone(),
        )
        .await
        .unwrap_err();
        assert!(error.contains("Sélection"), "{error}");
    }
    let error = transfer_create_offer(
        CreateOfferRequest {
            item_type: "passwords".into(),
            item_ids: vec![i64::MAX],
            cross_network: false,
        },
        a.app.state(),
        a.context.clone(),
    )
    .await
    .unwrap_err();
    assert!(error.contains("absent"), "{error}");
}

#[tokio::test]
async fn streaming_files_notes_and_transfers_above_32_mib_preserve_integrity_and_reject_tamper() {
    use crate::commands::notes::{get_note, list_inner, save_inner, SaveNoteRequest};
    use sha2::{Digest, Sha256};
    use std::io::Write;

    struct HashSink {
        hasher: Sha256,
        bytes: u64,
    }
    impl HashSink {
        fn new() -> Self {
            Self {
                hasher: Sha256::new(),
                bytes: 0,
            }
        }
        fn finish(self) -> ([u8; 32], u64) {
            (self.hasher.finalize().into(), self.bytes)
        }
    }
    impl Write for HashSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.hasher.update(buf);
            self.bytes += buf.len() as u64;
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let a = fixture().await;
    let b = fixture().await;

    // 34 MiB + 137 bytes > historical 32 MiB limit, non-aligned with 64 KiB SENC & 512 KiB Wormhole chunks
    let total_len: u64 = 34 * 1024 * 1024 + 137;
    let source_path = a._dir.path().join("large-34mib-payload.bin");
    let expected_sha256: [u8; 32] = {
        let mut out = std::io::BufWriter::with_capacity(65536, std::fs::File::create(&source_path).unwrap());
        let mut sink = HashSink::new();
        let mut remaining = total_len as usize;
        let mut counter: u64 = 0;
        let mut block = [0u8; 65536];
        while remaining > 0 {
            let take = remaining.min(block.len());
            for (idx, slot) in block[..take].iter_mut().enumerate() {
                *slot = ((counter.wrapping_add(idx as u64).wrapping_mul(131)) % 251) as u8;
            }
            out.write_all(&block[..take]).unwrap();
            sink.write_all(&block[..take]).unwrap();
            remaining -= take;
            counter += take as u64;
        }
        out.flush().unwrap();
        let (digest, written) = sink.finish();
        assert_eq!(written, total_len);
        digest
    };

    // 1. Stream-import > 32 MiB SecureFile (file3: + SENC v2)
    let file_id = crate::commands::files::import_file_service(
        source_path.to_str().unwrap().into(),
        &a.app.state::<AppState>(),
        None,
        a.context.clone(),
    )
    .await
    .unwrap();

    // 2. Stream-attach > 32 MiB file to SecureNote via attachment_path
    let note_id = {
        let state = a.app.state::<AppState>();
        let key = crate::get_or_fetch_vault_key(&state, 1).await.unwrap();
        let guard = state.db.lock().await;
        save_inner(
            &state,
            guard.as_ref().unwrap(),
            &key,
            1,
            &SaveNoteRequest {
                id: None,
                revision: None,
                title: "Grande note > 32 Mio".into(),
                body: "Vérification streaming SENC v2 + DualHashReader".into(),
                attachment_file_id: None,
                attachment_path: Some(source_path.to_str().unwrap().into()),
                attachment_name: Some("joint-34mib.bin".into()),
                attachment_data: None,
            },
        )
        .await
        .unwrap()
    };

    // 3. Transfer > 32 MiB SecureNote across vaults (a -> b) and verify DualHashReader decryption
    configure_transfer_pair(&a, &b, note_id, "notes", false).await;
    let (sent_note, recv_note) =
        execute_transfer_pair_with_timeout(&a, &b, std::time::Duration::from_secs(90)).await;
    assert!(sent_note.unwrap());
    assert!(recv_note.unwrap());

    // 4. Transfer > 32 MiB SecureFile across vaults (a -> b) and verify file3: decryption
    configure_transfer_pair(&a, &b, file_id, "files", false).await;
    let (sent_file, recv_file) =
        execute_transfer_pair_with_timeout(&a, &b, std::time::Duration::from_secs(90)).await;
    assert!(sent_file.unwrap());
    assert!(recv_file.unwrap());

    let bstate = b.app.state::<AppState>();
    let bkey = crate::get_or_fetch_vault_key(&bstate, 1).await.unwrap();
    let note_page = {
        let guard = bstate.db.lock().await;
        list_inner(guard.as_ref().unwrap(), &bkey, 1, "", 0, 10)
            .await
            .unwrap()
    };
    assert_eq!(note_page.total, 1);
    let transferred_note = get_note(note_page.items[0].id, b.app.state(), b.context.clone())
        .await
        .unwrap();
    let att = transferred_note.attachment.as_ref().unwrap();
    assert_eq!(att.filename, "joint-34mib.bin");
    assert_eq!(att.file_size, total_len as i64);

    // Export transferred > 32 MiB note attachment through DualHashReader (file3: SHA-256 + note1: BLAKE3)
    let exported_att_path = b._dir.path().join("exported-note-34mib.bin");
    crate::commands::files::export_to_service(
        att.id,
        exported_att_path.clone(),
        &bstate,
        Some(att.blob_hash.clone()),
        b.context.clone(),
    )
    .await
    .unwrap();
    let mut verify_sink = HashSink::new();
    std::io::copy(
        &mut std::fs::File::open(&exported_att_path).unwrap(),
        &mut verify_sink,
    )
    .unwrap();
    let (att_sha, att_len) = verify_sink.finish();
    assert_eq!(att_len, total_len);
    assert_eq!(att_sha, expected_sha256);

    // Verify transferred standalone > 32 MiB SecureFile on destination vault b
    {
        let guard = bstate.db.lock().await;
        let rows = guard.as_ref().unwrap().get_secure_files(1).await.unwrap();
        let standalone = rows
            .iter()
            .find(|r| {
                crate::file_catalog::read_metadata(r, &bkey)
                    .unwrap()
                    .filename
                    == "large-34mib-payload.bin"
            })
            .unwrap();
        let mut sink = HashSink::new();
        crate::file_catalog::decrypt_into(
            standalone,
            std::path::Path::new(&standalone.file_path),
            &bkey,
            &mut sink,
        )
        .unwrap();
        let (file_sha, file_len) = sink.finish();
        assert_eq!(file_len, total_len);
        assert_eq!(file_sha, expected_sha256);
    }

    // 5. Negative test: corrupt tail byte of sender's .senc file -> lookahead prevents is_last_chunk,
    // receiver rejects incomplete/tampered transfer and leaves zero DB rows or staged files!
    let c = fixture().await;
    {
        let astate = a.app.state::<AppState>();
        let guard = astate.db.lock().await;
        let row = guard
            .as_ref()
            .unwrap()
            .get_secure_file(file_id, 1)
            .await
            .unwrap()
            .unwrap();
        let mut bytes = std::fs::read(&row.file_path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x55;
        std::fs::write(&row.file_path, bytes).unwrap();
    }
    configure_transfer_pair(&a, &c, file_id, "files", false).await;
    let (tampered_send, tampered_recv) =
        execute_transfer_pair_with_timeout(&a, &c, std::time::Duration::from_secs(90)).await;
    assert!(tampered_send.is_err());
    assert!(tampered_recv.is_err());
    {
        let cstate = c.app.state::<AppState>();
        let guard = cstate.db.lock().await;
        assert!(guard
            .as_ref()
            .unwrap()
            .get_secure_files(1)
            .await
            .unwrap()
            .is_empty());
        let c_files_dir = crate::commands::files::files_dir(&cstate).await.unwrap();
        assert_eq!(std::fs::read_dir(c_files_dir).unwrap().count(), 0);
    }
}
