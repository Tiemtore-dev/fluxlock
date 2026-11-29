use super::*;
async fn fixture() -> (tempfile::TempDir, Database, SecureKey) {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::new(&dir.path().join("vault.db")).await.unwrap();
    db.initialize().await.unwrap();
    db.create_user("fixture", "fixture@example.test", "unused", "unused")
        .await
        .unwrap();
    (dir, db, SecureKey::from_slice(&[54; 32]))
}
fn value() -> serde_json::Value {
    serde_json::json!({"title":"  card é  ","cardholder_name":" holder ","card_number":"4111111111111111","brand":"Visa","last4":"1111","exp_month":"12","exp_year":"2030","cvv":"123","notes":" notes\0🔐 "})
}
async fn legacy(db: &Database, key: &SecureKey, n: i64) -> i64 {
    let mut plain = crate::sync_portable::SecretValue(value());
    plain.0["title"] = format!("  card {n} é  ").into();
    if n % 2 == 0 {
        plain.0["notes"] = serde_json::Value::Null;
    }
    for field in FIELDS {
        if let Some(s) = plain.0[*field].as_str() {
            let cipher =
                crate::crypto::encrypt_field_secure(s, key, 1, "payment_cards", field).unwrap();
            crate::sync_journal::wipe_json(&mut plain.0[*field]);
            plain.0[*field] = cipher.into();
        }
    }
    let get = |f: &str| plain.0[f].as_str().unwrap();
    let id = db
        .create_payment_card(
            1,
            get("title"),
            get("cardholder_name"),
            get("card_number"),
            get("brand"),
            get("last4"),
            get("exp_month"),
            get("exp_year"),
            get("cvv"),
            plain.0["notes"].as_str(),
        )
        .await
        .unwrap();
    sqlx::query("UPDATE payment_cards SET created_at='2020-01-02 03:04:05',updated_at='2021-02-03 04:05:06' WHERE id=?").bind(id).execute(&db.pool).await.unwrap();
    id
}
#[tokio::test]
async fn twenty_legacy_cards_rollback_and_preserve_every_field_uuid_and_date() {
    let (_dir, db, key) = fixture().await;
    for n in 1..=20 {
        legacy(&db, &key, n).await;
    }
    let before: Vec<PaymentCard> = db.get_payment_cards(1).await.unwrap();
    let ops: i64 = sqlx::query_scalar("SELECT count(*) FROM sync_oplog")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    sqlx::query("CREATE TRIGGER fail_card_seventeen BEFORE UPDATE ON payment_cards WHEN OLD.id=17 BEGIN SELECT RAISE(ABORT,'injected card migration failure'); END").execute(&db.pool).await.unwrap();
    assert!(migrate(&db, &key, 1).await.is_err());
    let after = db.get_payment_cards(1).await.unwrap();
    assert_eq!(
        serde_json::to_value(&before).unwrap(),
        serde_json::to_value(&after).unwrap()
    );
    assert!(after.iter().all(|r| r.crypto_id.is_none()));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT card_format FROM crypto_metadata")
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
        ops
    );
    sqlx::query("DROP TRIGGER fail_card_seventeen")
        .execute(&db.pool)
        .await
        .unwrap();
    let root = migrate(&db, &key, 1).await.unwrap();
    let mut objects = Vec::new();
    for n in 1..=20 {
        let row = db.get_payment_card(n, 1).await.unwrap().unwrap();
        objects.push(row.crypto_id.clone());
        let mut expected = value();
        expected["title"] = format!("  card {n} é  ").into();
        if n % 2 == 0 {
            expected["notes"] = serde_json::Value::Null;
        }
        let snapshot = crate::sync_journal::snapshot("payment_cards", "n").unwrap();
        let raw: String = sqlx::query_scalar(&format!(
            "SELECT {snapshot} FROM payment_cards n WHERE id=?"
        ))
        .bind(n)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        let decoded = crate::sync_portable::decode_read(
            "payment_cards",
            &serde_json::from_str(&raw).unwrap(),
            &key,
        )
        .unwrap();
        assert_eq!(decoded.0, expected);
        assert_eq!(row.created_at, "2020-01-02 03:04:05");
        assert_eq!(row.updated_at, "2021-02-03 04:05:06");
        assert!(row.card_number.starts_with("v3:field:"));
        assert!(row.cvv.starts_with("v3:field:"));
    }
    assert_eq!(migrate(&db, &key, 1).await.unwrap(), root);
    assert_eq!(
        sqlx::query_scalar::<_, Option<String>>("SELECT crypto_id FROM payment_cards ORDER BY id")
            .fetch_all(&db.pool)
            .await
            .unwrap(),
        objects
    );
}
#[tokio::test]
async fn all_card_fields_are_bound_strictly_and_edit_keeps_identity() {
    let (_dir, db, key) = fixture().await;
    let a = write(&db, &key, 1, &value(), None).await.unwrap();
    let b = write(&db, &key, 1, &value(), None).await.unwrap();
    let root = migrate(&db, &key, 1).await.unwrap();
    let first = db.get_payment_card(a, 1).await.unwrap().unwrap();
    let second = db.get_payment_card(b, 1).await.unwrap().unwrap();
    let snapshot = crate::sync_journal::snapshot("payment_cards", "n").unwrap();
    let raw: String = sqlx::query_scalar(&format!(
        "SELECT {snapshot} FROM payment_cards n WHERE id=?"
    ))
    .bind(a)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    let raw: serde_json::Value = serde_json::from_str(&raw).unwrap();
    for field in FIELDS {
        let cipher = raw[*field].as_str().unwrap();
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
    let mut changed = value();
    changed["title"] = "updated".into();
    changed["notes"] = serde_json::Value::Null;
    write(&db, &key, 1, &changed, Some(a)).await.unwrap();
    assert_eq!(
        db.get_payment_card(a, 1).await.unwrap().unwrap().crypto_id,
        first.crypto_id
    );
    for invalid in ["v4:field:unknown", "v2:aad:unknown", "plaintext"] {
        assert!(decrypt(&first, &root, "card_number", invalid, &key).is_err());
    }
    for invalid in [serde_json::json!(12), serde_json::json!({"value":"clear"})] {
        let mut bad = value();
        bad["notes"] = invalid;
        assert!(write(&db, &key, 1, &bad, None).await.is_err());
        let mut bad = serde_json::json!({"title":"fixture","password":"synthetic","notes":12});
        assert!(crate::sync_portable::validate("passwords", &bad).is_err());
        bad["notes"] = serde_json::Value::Null;
        assert!(crate::sync_portable::validate("passwords", &bad).is_ok());
    }
    assert_eq!(db.get_payment_cards(1).await.unwrap().len(), 2);
}
#[tokio::test]
async fn card_bounds_corruption_and_missing_metadata_are_never_silently_repaired() {
    let (_dir, db, key) = fixture().await;
    let id = legacy(&db, &key, 1).await;
    let original = db.get_payment_card(id, 1).await.unwrap().unwrap();
    let oversized = crate::crypto::encrypt_field_secure(
        &"x".repeat(record_crypto::MAX_FIELD_BYTES + 1),
        &key,
        1,
        "payment_cards",
        "notes",
    )
    .unwrap();
    sqlx::query("UPDATE payment_cards SET notes=? WHERE id=?")
        .bind(oversized)
        .bind(id)
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(migrate(&db, &key, 1).await.is_err());
    assert!(db
        .get_payment_card(id, 1)
        .await
        .unwrap()
        .unwrap()
        .crypto_id
        .is_none());
    sqlx::query("UPDATE payment_cards SET notes=? WHERE id=?")
        .bind(original.notes)
        .bind(id)
        .execute(&db.pool)
        .await
        .unwrap();
    migrate(&db, &key, 1).await.unwrap();
    sqlx::query("UPDATE crypto_metadata SET card_format=2")
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(migrate(&db, &key, 1).await.is_err());
    sqlx::query("UPDATE crypto_metadata SET card_format=3")
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE sync_control SET applying=1 WHERE id=1")
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE payment_cards SET notes=CAST(zeroblob(1048576) AS TEXT) WHERE id=?")
        .bind(id)
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(db.get_payment_card(id, 1).await.is_err());
    assert!(db.get_payment_cards(1).await.is_err());
    assert!(validate_restored(&db, &key, 1).await.is_err());
    let snapshot = crate::sync_journal::snapshot("payment_cards", "n").unwrap();
    assert!(sqlx::query_scalar::<_, Option<String>>(&format!(
        "SELECT {snapshot} FROM payment_cards n WHERE id=?"
    ))
    .bind(id)
    .fetch_one(&db.pool)
    .await
    .unwrap()
    .is_none());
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
async fn current_schema_refuses_missing_card_format() {
    let (_dir, db, key) = fixture().await;
    write(&db, &key, 1, &value(), None).await.unwrap();
    sqlx::query("ALTER TABLE crypto_metadata DROP COLUMN card_format")
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(initialize_schema(&db.pool).await.is_err());
}
