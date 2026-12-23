use super::*;
use crate::{
    crypto,
    database::Database,
    vault::{Vault, VaultDescriptor},
    CreatePasswordRequest,
};
use base64::Engine;

fn app(cert: char) -> Target {
    Target::App {
        package: "org.example.client".into(),
        certificates: vec![cert.to_string().repeat(64)],
    }
}
struct Fixture {
    _dir: tempfile::TempDir,
    state: AppState,
    coordinator: Coordinator,
    key: SecureKey,
    user: i64,
    ids: Vec<i64>,
}
async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let state = crate::vault::tests::state();
    *state.selected_vault.lock().await = Some(Vault {
        descriptor: VaultDescriptor {
            id: uuid::Uuid::new_v4().to_string(),
            name: "Synthetic".into(),
            schema_version: 1,
            created_at: "test".into(),
        },
        directory: dir.path().to_owned(),
    });
    let db = Database::new(&dir.path().join("sv.db")).await.unwrap();
    db.initialize().await.unwrap();
    let key = SecureKey::from_slice(&[41; 32]);
    let email = crypto::encrypt_data_secure("test@example.org", &key).unwrap();
    let user = db
        .create_user("fixture", &email, "unused", "unused")
        .await
        .unwrap();
    let mut ids = Vec::new();
    for (name, url) in [
        ("one", "https://login.example.org/login"),
        ("two", "https://other.example.org"),
    ] {
        ids.push(
            password_store::insert(
                &db,
                &key,
                user,
                &CreatePasswordRequest {
                    title: name.into(),
                    username: Some(format!("{name}@example.org")),
                    password: format!("synthetic-{name}"),
                    url: Some(url.into()),
                    notes: None,
                    category: None,
                    totp_secret: None,
                },
            )
            .await
            .unwrap(),
        );
    }
    *state.db.lock().await = Some(db);
    Fixture {
        _dir: dir,
        state,
        coordinator: Coordinator::default(),
        key,
        user,
        ids,
    }
}
async fn ready(f: &Fixture, target: Target) -> String {
    let prompt = f.coordinator.begin(&f.state, target).await.unwrap();
    authenticate_fixture(f).await;
    prompt.request
}
async fn authenticate_fixture(f:&Fixture) {
    let guard = f.state.db.lock().await;
    let db = guard.as_ref().unwrap();
    schema(db).await.unwrap();
    let root = password_store::migrate(db, &f.key, f.user).await.unwrap();
    f.coordinator
        .pending
        .lock()
        .await
        .as_mut()
        .unwrap()
        .authenticated = Some(Authenticated {
        key: f
            .key
            .use_key(|bytes| Ok::<_, String>(SecureKey::from_slice(bytes)))
            .unwrap(),
        user: f.user,
        root,
        handles: BTreeMap::new(),
    });
}
#[test]
fn strict_targets_and_exact_https_origins() {
    for origin in [
        "http://example.org",
        "https://example.org/",
        "https://u@example.org",
        "https://example.org/path",
        "https://example.org:443",
    ] {
        assert!(
            Target::Web {
                origin: origin.into()
            }
            .validate()
            .is_err(),
            "{origin}"
        );
    }
    for origin in [
        "https://example.org",
        "https://example.org:8443",
        "https://xn--bcher-kva.example",
    ] {
        Target::Web {
            origin: origin.into(),
        }
        .validate()
        .unwrap();
    }
    app('a').validate().unwrap();
    assert!(app('g').validate().is_err());
    assert!(Target::App {
        package: "org.example.client".into(),
        certificates: vec!["a".repeat(64), "a".repeat(64)]
    }
    .validate()
    .is_err());
}
#[tokio::test]
async fn first_binding_requires_consent_and_only_one_handle_survives() {
    let f = fixture().await;
    let id = ready(&f, app('a')).await;
    assert!(f
        .coordinator
        .accounts(&f.state, &id, false)
        .await
        .unwrap()
        .is_empty());
    let accounts = f.coordinator.accounts(&f.state, &id, true).await.unwrap();
    assert_eq!(accounts.len(), 2);
    assert!(f
        .coordinator
        .consume(&f.state, &id, &accounts[0].handle, false)
        .await
        .is_err());
    let id = ready(&f, app('a')).await;
    let accounts = f.coordinator.accounts(&f.state, &id, true).await.unwrap();
    let credential = f
        .coordinator
        .consume(&f.state, &id, &accounts[0].handle, true)
        .await
        .unwrap();
    assert_eq!(credential.password, "synthetic-one");
    assert!(f
        .coordinator
        .consume(&f.state, &id, &accounts[1].handle, true)
        .await
        .is_err());
    assert!(f.state.vault_session.lock().await.is_none());
    assert!(f.state.session_token.lock().await.is_none());
    assert!(f.coordinator.pending.lock().await.is_none());
    let id = ready(&f, app('a')).await;
    let accounts = f.coordinator.accounts(&f.state, &id, false).await.unwrap();
    assert_eq!(accounts.len(), 1);
    assert!(!accounts[0].association_required);
    f.coordinator.cancel_request(&f.state, &id).await;
    let id = ready(&f, app('b')).await;
    assert!(f
        .coordinator
        .accounts(&f.state, &id, false)
        .await
        .unwrap()
        .is_empty());
}
#[tokio::test]
async fn web_origin_does_not_expand_to_siblings_ports_or_other_accounts() {
    let f = fixture().await;
    let id = ready(
        &f,
        Target::Web {
            origin: "https://login.example.org".into(),
        },
    )
    .await;
    let accounts = f.coordinator.accounts(&f.state, &id, false).await.unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].username, "one@example.org");
    assert!(f.coordinator.accounts(&f.state, &id, true).await.is_err());
    let result = f
        .coordinator
        .consume(&f.state, &id, &accounts[0].handle, false)
        .await
        .unwrap();
    assert_eq!(result.password, "synthetic-one");
    for origin in [
        "https://example.org",
        "https://login.example.org:8443",
        "https://other.login.example.org",
    ] {
        let id = ready(
            &f,
            Target::Web {
                origin: origin.into(),
            },
        )
        .await;
        assert!(f
            .coordinator
            .accounts(&f.state, &id, false)
            .await
            .unwrap()
            .is_empty());
    }
}
#[tokio::test]
async fn changed_record_expired_request_and_wrong_vault_are_rejected() {
    let f = fixture().await;
    let id = ready(&f, app('a')).await;
    let accounts = f.coordinator.accounts(&f.state, &id, true).await.unwrap();
    sqlx::query("UPDATE passwords SET password=? WHERE id=?")
        .bind("corrupt")
        .bind(f.ids[0])
        .execute(&f.state.db.lock().await.as_ref().unwrap().pool)
        .await
        .unwrap();
    assert!(f
        .coordinator
        .consume(&f.state, &id, &accounts[0].handle, true)
        .await
        .is_err());
    let id = ready(&f, app('a')).await;
    f.coordinator
        .pending
        .lock()
        .await
        .as_mut()
        .unwrap()
        .deadline = Instant::now() - Duration::from_secs(1);
    assert!(f.coordinator.accounts(&f.state, &id, false).await.is_err());
    assert!(f.coordinator.pending.lock().await.is_none());
    let id = ready(&f, app('a')).await;
    f.state
        .selected_vault
        .lock()
        .await
        .as_mut()
        .unwrap()
        .descriptor
        .id = uuid::Uuid::new_v4().to_string();
    assert!(f.coordinator.accounts(&f.state, &id, false).await.is_err());
}
#[tokio::test]
async fn cancellation_and_forged_nonce_cannot_reuse_authenticated_keys() {
    let f = fixture().await;
    let id = ready(&f, app('a')).await;
    assert!(f
        .coordinator
        .accounts(&f.state, "forged", false)
        .await
        .is_err());
    f.coordinator.cancel_request(&f.state, "forged").await;
    assert!(f.coordinator.pending.lock().await.is_some());
    f.coordinator.cancel_request(&f.state, &id).await;
    assert!(f.coordinator.accounts(&f.state, &id, true).await.is_err());
    assert!(!f.state.autofill.busy.load(Ordering::SeqCst));
    let shared = f.state.clone();
    assert!(std::sync::Arc::ptr_eq(
        &shared.selected_vault,
        &f.state.selected_vault
    ));
    assert!(std::sync::Arc::ptr_eq(
        &shared.vault_catalog,
        &f.state.vault_catalog
    ));
    assert!(std::sync::Arc::ptr_eq(
        &shared.auth_lifecycle,
        &f.state.auth_lifecycle
    ));
}
#[tokio::test]
async fn real_password_authentication_never_creates_an_ordinary_session() {
    let f = fixture().await;
    let master = "synthetic master password 2026";
    let salt = crypto::generate_salt();
    let hash = crypto::hash_password(master).unwrap();
    let key = crypto::derive_encryption_key_from_password_secure(master, &salt).unwrap();
    let email = crypto::encrypt_data_secure("fixture@example.org", &key).unwrap();
    {
        let db_guard = f.state.db.lock().await;
        let db = db_guard.as_ref().unwrap();
        // Remove records encrypted under the fixture's unrelated fixed key.
        sqlx::query("DELETE FROM passwords")
            .execute(&db.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE users SET password_hash=?,crypto_salt=?,email=? WHERE id=?")
            .bind(hash)
            .bind(base64::engine::general_purpose::STANDARD.encode(salt))
            .bind(email)
            .bind(f.user)
            .execute(&db.pool)
            .await
            .unwrap();
    }
    let prompt = f.coordinator.begin(&f.state, app('a')).await.unwrap();
    assert!(f
        .coordinator
        .accounts(&f.state, &prompt.request, true)
        .await
        .is_err());
    assert!(f
        .coordinator
        .authenticate(&f.state, &prompt.request, Zeroizing::new("wrong".into()))
        .await
        .is_err());
    f.coordinator
        .authenticate(&f.state, &prompt.request, Zeroizing::new(master.into()))
        .await
        .unwrap();
    assert!(f.state.vault_session.lock().await.is_none());
    assert!(f.state.session_token.lock().await.is_none());
}

#[tokio::test]
async fn account_locked_after_authentication_cannot_release_a_password() {
    let f = fixture().await;
    let id = ready(&f, app('a')).await;
    let accounts = f.coordinator.accounts(&f.state, &id, true).await.unwrap();
    f.state
        .db
        .lock()
        .await
        .as_ref()
        .unwrap()
        .lock_account(f.user, 10)
        .await
        .unwrap();
    assert!(f
        .coordinator
        .consume(&f.state, &id, &accounts[0].handle, true)
        .await
        .is_err());
    assert!(f.coordinator.pending.lock().await.is_none());
    assert!(!f.state.autofill.busy.load(Ordering::SeqCst));
}

#[tokio::test]
async fn encrypted_associations_reject_transplant_to_another_password() {
    let f = fixture().await;
    let id = ready(&f, app('a')).await;
    let rows = f.coordinator.accounts(&f.state, &id, true).await.unwrap();
    f.coordinator
        .consume(&f.state, &id, &rows[0].handle, true)
        .await
        .unwrap();
    {
        let db = f.state.db.lock().await;
        let db = db.as_ref().unwrap();
        let target = db
            .get_password(f.ids[1], f.user)
            .await
            .unwrap()
            .unwrap()
            .crypto_id
            .unwrap();
        sqlx::query("INSERT INTO android_autofill_bindings(user_id,password_crypto_id,target_hash,payload) SELECT user_id,?,target_hash,payload FROM android_autofill_bindings")
            .bind(target).execute(&db.pool).await.unwrap();
    }
    let id = ready(&f, app('a')).await;
    assert!(f.coordinator.accounts(&f.state, &id, false).await.is_err());
}

#[tokio::test]
async fn expiry_drops_keys_without_cancelling_a_newer_request() {
    let f = fixture().await;
    let old = ready(&f, app('a')).await;
    let current = ready(&f, app('b')).await;
    assert!(f.coordinator.expire(&f.state, &old).await);
    assert!(f.state.autofill.busy.load(Ordering::SeqCst));
    f.coordinator
        .pending
        .lock()
        .await
        .as_mut()
        .unwrap()
        .deadline = Instant::now() - Duration::from_millis(1);
    assert!(f.coordinator.expire(&f.state, &current).await);
    assert!(f.coordinator.pending.lock().await.is_none());
    assert!(!f.state.autofill.busy.load(Ordering::SeqCst));
}

#[tokio::test]
async fn android_save_requires_auth_creates_one_association_and_keeps_old_password() {
    let f=fixture().await;
    let target=app('a');
    let prompt=f.coordinator.begin_action(&f.state,target.clone(),false,true).await.unwrap();
    assert!(f.coordinator.commit_save(&f.state,&prompt.request,"new","android-user",Zeroizing::new("unapproved".into())).await.is_err());
    let prompt=f.coordinator.begin_action(&f.state,target.clone(),false,true).await.unwrap();
    authenticate_fixture(&f).await;
    f.coordinator.commit_save(&f.state,&prompt.request,"new","android-user",Zeroizing::new("SYNTHETIC_ANDROID_OLD".into())).await.unwrap();
    let prompt=f.coordinator.begin_action(&f.state,target.clone(),false,true).await.unwrap();
    authenticate_fixture(&f).await;
    let accounts=f.coordinator.accounts(&f.state,&prompt.request,false).await.unwrap();
    assert_eq!(accounts.len(),1);
    assert!(f.coordinator.consume(&f.state,&prompt.request,&accounts[0].handle,false).await.is_err());
    f.coordinator.commit_save(&f.state,&prompt.request,&accounts[0].handle,"android-user",Zeroizing::new("SYNTHETIC_ANDROID_NEW".into())).await.unwrap();
    let request=ready(&f,target).await;
    let list=f.coordinator.accounts(&f.state,&request,false).await.unwrap();
    assert_eq!(list.len(),1);
    assert_eq!(f.coordinator.consume(&f.state,&request,&list[0].handle,false).await.unwrap().password,"SYNTHETIC_ANDROID_NEW");
    let guard=f.state.db.lock().await;let db=guard.as_ref().unwrap();
    let history:String=sqlx::query_scalar("SELECT payload FROM password_history").fetch_one(&db.pool).await.unwrap();
    assert!(!history.contains("SYNTHETIC_ANDROID_OLD"));
}
#[tokio::test]
async fn android_totp_and_card_delivery_are_distinct_from_password_delivery() {
    let f=fixture().await;
    {
        let guard=f.state.db.lock().await;let db=guard.as_ref().unwrap();
        password_store::insert(db,&f.key,f.user,&CreatePasswordRequest{title:"OTP".into(),username:Some("otp-user".into()),password:"SYNTHETIC_OTP_PASSWORD".into(),url:None,notes:None,category:None,totp_secret:Some("JBSWY3DPEHPK3PXP".into())}).await.unwrap();
        crate::card_store::write(db,&f.key,f.user,&serde_json::json!({"title":"Synthetic","cardholder_name":"Synthetic Holder","card_number":"4111111111111111","brand":"Visa","last4":"1111","exp_month":"12","exp_year":"2030","cvv":"123","notes":""}),None).await.unwrap();
    }
    let target=app('a');
    let request=ready(&f,target.clone()).await;
    let choices=f.coordinator.accounts(&f.state,&request,true).await.unwrap();
    let choice=choices.iter().find(|c|c.username=="otp-user").unwrap();
    f.coordinator.consume(&f.state,&request,&choice.handle,true).await.unwrap();
    assert!(f.coordinator.totp_available(&f.state,&target).await.unwrap());
    assert!(!f.coordinator.totp_available(&f.state,&app('b')).await.unwrap());
    let prompt=f.coordinator.begin_action(&f.state,target.clone(),true,false).await.unwrap();
    authenticate_fixture(&f).await;
    let list=f.coordinator.accounts(&f.state,&prompt.request,false).await.unwrap();
    assert_eq!(list.len(),1);
    let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    if now%30>=27 {tokio::time::sleep(Duration::from_secs(30-now%30)).await;}
    let result=f.coordinator.consume(&f.state,&prompt.request,&list[0].handle,false).await.unwrap();
    assert!(result.username.is_empty() && result.password.is_empty());
    assert_eq!(result.code.as_deref().unwrap().len(),6);
    let prompt=f.coordinator.begin_card(&f.state,target,vec!["number".into(),"expiry".into()]).await.unwrap();
    authenticate_fixture(&f).await;
    let cards=f.coordinator.accounts(&f.state,&prompt.request,false).await.unwrap();
    assert_eq!(cards.len(),1);
    assert!(f.coordinator.consume(&f.state,&prompt.request,&cards[0].handle,false).await.is_err());
    let card=f.coordinator.consume_card(&f.state,&prompt.request,&cards[0].handle).await.unwrap();
    let reply=serde_json::to_value(&card).unwrap();
    assert_eq!(reply["number"],"4111111111111111");
    assert!(reply.get("cvc").is_none());
}
