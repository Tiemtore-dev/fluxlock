use super::*;
async fn fixture() -> (tempfile::TempDir, Database, SecureKey) {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::new(&dir.path().join("vault.db")).await.unwrap();
    db.initialize().await.unwrap();
    db.create_user(
        "fixture",
        "fixture@example.test",
        "not-used-here",
        "not-used-here",
    )
    .await
    .unwrap();
    (dir, db, SecureKey::from_slice(&[53; 32]))
}
fn request() -> CreatePasswordRequest {
    CreatePasswordRequest {
        title: "  title é  ".into(),
        username: Some(" ".into()),
        password: "synthetic secret".into(),
        url: Some("https://fixture.example.test".into()),
        notes: Some("\n notes 🔐 \n".into()),
        category: Some("".into()),
        totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
    }
}
#[tokio::test]
async fn paged_legacy_migration_rolls_back_at_seventeenth_row_and_preserves_every_value() {
    let (_dir, db, key) = fixture().await;
    let mut expected = Vec::new();
    for n in 0..20 {
        let title = format!("  legacy {n} é  ");
        let secret = format!(" synthetic secret {n}\n");
        let cipher = crate::crypto::encrypt_data_secure(&secret, &key).unwrap();
        let username = if n % 2 == 0 { Some(" ") } else { None };
        let id = db
            .create_password(
                1,
                &title,
                username,
                &cipher,
                None,
                Some(" notes\n"),
                Some(""),
            )
            .await
            .unwrap();
        if n % 3 == 0 {
            let totp = crate::crypto::encrypt_field_secure(
                "JBSWY3DPEHPK3PXP",
                &key,
                1,
                "passwords",
                "totp_secret",
            )
            .unwrap();
            db.set_password_totp_secret(id, 1, Some(&totp))
                .await
                .unwrap();
        }
        sqlx::query("UPDATE passwords SET created_at='2020-01-02 03:04:05',updated_at='2021-02-03 04:05:06' WHERE id=?").bind(id).execute(&db.pool).await.unwrap();
        expected.push((id, title, secret, username, cipher));
    }
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM sync_oplog")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    sqlx::query("CREATE TRIGGER fail_seventeenth BEFORE UPDATE ON passwords WHEN OLD.id=17 BEGIN SELECT RAISE(ABORT,'injected migration failure'); END").execute(&db.pool).await.unwrap();
    assert!(migrate(&db, &key, 1).await.is_err());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT password_format FROM crypto_metadata")
            .fetch_one(&db.pool)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM sync_oplog")
            .fetch_one(&db.pool)
            .await
            .unwrap(),
        before
    );
    for (id, title, _, _, cipher) in &expected {
        let row = db.get_password(*id, 1).await.unwrap().unwrap();
        assert_eq!(&row.title, title);
        assert_eq!(&row.password, cipher);
        assert!(row.crypto_id.is_none());
    }
    sqlx::query("DROP TRIGGER fail_seventeenth")
        .execute(&db.pool)
        .await
        .unwrap();
    let root = migrate(&db, &key, 1).await.unwrap();
    let mut ids = Vec::new();
    for (id, title, secret, username, _) in expected {
        let row = db.get_password(id, 1).await.unwrap().unwrap();
        ids.push(row.crypto_id.clone());
        assert_eq!(
            decrypt(&row, &root, "title", &row.title, &key).unwrap(),
            title
        );
        assert_eq!(
            decrypt(&row, &root, "password", &row.password, &key).unwrap(),
            secret
        );
        assert_eq!(
            row.username
                .as_deref()
                .map(|v| decrypt(&row, &root, "username", v, &key).unwrap())
                .as_deref(),
            username
        );
        assert!(row.url.is_none());
        assert_eq!(
            decrypt(&row, &root, "notes", row.notes.as_deref().unwrap(), &key).unwrap(),
            " notes\n"
        );
        assert_eq!(
            decrypt(
                &row,
                &root,
                "category",
                row.category.as_deref().unwrap(),
                &key
            )
            .unwrap(),
            ""
        );
        if let Some(value) = &row.totp_secret {
            assert_eq!(
                decrypt(&row, &root, "totp_secret", value, &key).unwrap(),
                "JBSWY3DPEHPK3PXP"
            );
        }
        assert_eq!(row.created_at, "2020-01-02 03:04:05");
        assert_eq!(row.updated_at, "2021-02-03 04:05:06");
    }
    assert_eq!(migrate(&db, &key, 1).await.unwrap(), root);
    let rows: Vec<Option<String>> =
        sqlx::query_scalar("SELECT crypto_id FROM passwords ORDER BY id")
            .fetch_all(&db.pool)
            .await
            .unwrap();
    assert_eq!(rows, ids);
}
#[tokio::test]
async fn every_field_is_bound_and_updates_preserve_uuid_totp_and_nullable_values() {
    let (_dir, db, key) = fixture().await;
    let a = insert(&db, &key, 1, &request()).await.unwrap();
    let b = insert(&db, &key, 1, &request()).await.unwrap();
    let root = migrate(&db, &key, 1).await.unwrap();
    let first = db.get_password(a, 1).await.unwrap().unwrap();
    let second = db.get_password(b, 1).await.unwrap().unwrap();
    for (field, cipher) in [
        ("title", first.title.as_str()),
        ("password", first.password.as_str()),
        ("username", first.username.as_deref().unwrap()),
        ("notes", first.notes.as_deref().unwrap()),
        ("category", first.category.as_deref().unwrap()),
        ("url", first.url.as_deref().unwrap()),
        ("totp_secret", first.totp_secret.as_deref().unwrap()),
    ] {
        assert!(decrypt(&first, &root, field, cipher, &key).is_ok());
        assert!(decrypt(&second, &root, field, cipher, &key).is_err());
        assert!(decrypt(
            &first,
            "00000000-0000-4000-8000-000000000099",
            field,
            cipher,
            &key
        )
        .is_err());
    }
    let mut update = UpdatePasswordRequest {
        id: a,
        title: "updated".into(),
        username: None,
        password: "new synthetic".into(),
        url: Some("".into()),
        notes: None,
        category: Some(" ".into()),
        totp_secret: None,
    };
    assert!(super::update(&db, &key, 1, &update).await.unwrap());
    let changed = db.get_password(a, 1).await.unwrap().unwrap();
    assert_eq!(changed.crypto_id, first.crypto_id);
    assert_eq!(changed.totp_secret, first.totp_secret);
    assert!(changed.username.is_none());
    assert!(changed.notes.is_none());
    assert_eq!(
        decrypt(
            &changed,
            &root,
            "url",
            changed.url.as_deref().unwrap(),
            &key
        )
        .unwrap(),
        ""
    );
    update.totp_secret = Some("".into());
    assert!(super::update(&db, &key, 1, &update).await.unwrap());
    assert!(db
        .get_password(a, 1)
        .await
        .unwrap()
        .unwrap()
        .totp_secret
        .is_none());
}
#[tokio::test]
async fn unknown_formats_downgrades_missing_root_and_oversized_legacy_never_fall_back() {
    let (_dir, db, key) = fixture().await;
    let cipher = crate::crypto::encrypt_data_secure("synthetic", &key).unwrap();
    let id = db
        .create_password(
            1,
            &"x".repeat(record_crypto::MAX_FIELD_BYTES + 1),
            None,
            &cipher,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(migrate(&db, &key, 1).await.is_err());
    assert!(db
        .get_password(id, 1)
        .await
        .unwrap()
        .unwrap()
        .crypto_id
        .is_none());
    sqlx::query("UPDATE passwords SET title='legacy' WHERE id=?")
        .bind(id)
        .execute(&db.pool)
        .await
        .unwrap();
    let root = migrate(&db, &key, 1).await.unwrap();
    let mut row = db.get_password(id, 1).await.unwrap().unwrap();
    for unknown in ["v4:field:unknown", "v2:aad:unknown", "plaintext"] {
        row.password = unknown.into();
        assert!(decrypt(&row, &root, "password", &row.password, &key).is_err());
    }
    sqlx::query("UPDATE crypto_metadata SET password_format=2")
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(migrate(&db, &key, 1).await.is_err());
    sqlx::query("UPDATE crypto_metadata SET password_format=3")
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM crypto_metadata")
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(db.initialize().await.is_err());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM crypto_metadata")
            .fetch_one(&db.pool)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn byte_bounds_preserve_nul_unicode_and_reject_oversized_storage_without_truncation() {
    let (_dir, db, key) = fixture().await;
    let cipher = crate::crypto::encrypt_data_secure("synthetic secret", &key).unwrap();
    let id = db
        .create_password(1, "legacy\0é", None, &cipher, None, Some("notes\0🔐"), None)
        .await
        .unwrap();
    let old = db.get_password(id, 1).await.unwrap().unwrap();
    assert_eq!(old.title, "legacy\0é");
    assert_eq!(old.notes.as_deref(), Some("notes\0🔐"));
    let root = migrate(&db, &key, 1).await.unwrap();
    let row = db.get_password(id, 1).await.unwrap().unwrap();
    assert_eq!(
        decrypt(&row, &root, "title", &row.title, &key).unwrap(),
        "legacy\0é"
    );
    assert_eq!(
        decrypt(&row, &root, "notes", row.notes.as_deref().unwrap(), &key).unwrap(),
        "notes\0🔐"
    );
    sqlx::query("UPDATE sync_control SET applying=1 WHERE id=1")
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE passwords SET notes=CAST(zeroblob(1048576) AS TEXT) WHERE id=?")
        .bind(id)
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(db.get_password(id, 1).await.is_err());
    assert!(db.get_passwords(1).await.is_err());
    let snapshot = crate::sync_journal::snapshot("passwords", "n").unwrap();
    let value: Option<String> =
        sqlx::query_scalar(&format!("SELECT {snapshot} FROM passwords n WHERE id=?"))
            .bind(id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert!(value.is_none());
}

#[tokio::test]
async fn current_schema_never_recreates_a_missing_password_format_as_legacy() {
    let (_dir, db, key) = fixture().await;
    let id = insert(&db, &key, 1, &request()).await.unwrap();
    sqlx::query("ALTER TABLE crypto_metadata DROP COLUMN password_format")
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(initialize_schema(&db.pool).await.is_err());
    let columns = sqlx::query("PRAGMA table_info(crypto_metadata)")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert!(!columns
        .iter()
        .any(|r| r.get::<String, _>("name") == "password_format"));
    assert!(db
        .get_password(id, 1)
        .await
        .unwrap()
        .unwrap()
        .password
        .starts_with("v3:field:"));
}


#[tokio::test]
async fn replacement_preserves_encrypted_previous_value_and_rolls_back_atomically() {
    let (_dir,db,key)=fixture().await;
    let id=insert(&db,&key,1,&request()).await.unwrap();
    let root=migrate(&db,&key,1).await.unwrap();
    let row=db.get_password(id,1).await.unwrap().unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    replace_password_in(&mut tx,&row,&root,"SYNTHETIC_NEW",&key).await.unwrap();
    tx.commit().await.unwrap();
    let next=db.get_password(id,1).await.unwrap().unwrap();
    assert_eq!(decrypt(&next,&root,"password",&next.password,&key).unwrap(),"SYNTHETIC_NEW");
    let (history_id,object,cipher):(String,String,String)=sqlx::query_as("SELECT id,password_crypto_id,payload FROM password_history").fetch_one(&db.pool).await.unwrap();
    assert!(!cipher.contains("synthetic secret"));
    let field = format!("password_{}", object.replace('-', ""));
    let history = Binding { vault: &root, object: &history_id, user: 1, table: "password_history" };
    assert_eq!(history.decrypt(&cipher, &field, &key).unwrap().as_str(), "synthetic secret");
    let other_id = uuid::Uuid::new_v4().to_string();
    let wrong = Binding { object: &other_id, ..history };
    assert!(wrong.decrypt(&cipher, &field, &key).is_err());
    let wrong_field = format!("password_{}", other_id.replace('-', ""));
    assert!(history.decrypt(&cipher, &wrong_field, &key).is_err());
    sqlx::query("CREATE TRIGGER reject_replace BEFORE UPDATE ON passwords BEGIN SELECT RAISE(ABORT,'synthetic failure'); END").execute(&db.pool).await.unwrap();
    let mut tx=db.pool.begin().await.unwrap();
    assert!(replace_password_in(&mut tx,&next,&root,"REJECTED",&key).await.is_err());
    tx.rollback().await.unwrap();
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM password_history").fetch_one(&db.pool).await.unwrap();
    assert_eq!(count,1);
    assert_eq!(db.get_password(id,1).await.unwrap().unwrap().password,next.password);
}
