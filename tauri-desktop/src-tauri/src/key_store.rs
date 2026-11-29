//! Keys are bound to a vault, stable object UUID, owner, table and field.
use crate::{
    database::Database,
    record_crypto::{self, Binding},
    secure_key::SecureKey,
};
use sqlx::{Row, SqliteConnection, SqlitePool};
use zeroize::Zeroizing;
pub const FIELDS: &[&str] = &["key_name", "key_type", "key_data", "algorithm"];
pub fn invalid() -> String {
    "Clé altérée, incompatible ou illisible".into()
}
fn sql(_: sqlx::Error) -> String {
    invalid()
}
pub async fn initialize_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let version: i64 = sqlx::query_scalar("SELECT version FROM crypto_metadata WHERE id=1")
        .fetch_one(&mut *tx)
        .await?;
    for (table, column, statement) in [
        (
            "secure_keys",
            "crypto_id",
            "ALTER TABLE secure_keys ADD COLUMN crypto_id TEXT",
        ),
        (
            "crypto_metadata",
            "key_format",
            "ALTER TABLE crypto_metadata ADD COLUMN key_format INTEGER NOT NULL DEFAULT 2",
        ),
    ] {
        let rows = sqlx::query(&format!("PRAGMA table_info({table})"))
            .fetch_all(&mut *tx)
            .await?;
        if !rows.iter().any(|r| r.get::<String, _>("name") == column) {
            if version >= 6 {
                return Err(sqlx::Error::Protocol(invalid()));
            }
            sqlx::query(statement).execute(&mut *tx).await?;
        }
    }
    let format: i64 = sqlx::query_scalar("SELECT key_format FROM crypto_metadata WHERE id=1")
        .fetch_one(&mut *tx)
        .await?;
    if !matches!(format, 2 | 3) {
        return Err(sqlx::Error::Protocol(invalid()));
    }
    sqlx::query("CREATE UNIQUE INDEX IF NOT EXISTS key_crypto_id ON secure_keys(crypto_id) WHERE crypto_id IS NOT NULL").execute(&mut *tx).await?;
    sqlx::query("UPDATE crypto_metadata SET version=6 WHERE id=1 AND version=5")
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}
pub async fn migrate(db: &Database, key: &SecureKey, user: i64) -> Result<String, String> {
    let mut tx = db.pool.begin().await.map_err(sql)?;
    let root = migrate_in(&mut tx, key, user).await?;
    tx.commit().await.map_err(sql)?;
    Ok(root)
}
pub async fn migrate_in(
    conn: &mut SqliteConnection,
    key: &SecureKey,
    user: i64,
) -> Result<String, String> {
    let (root, _) = record_crypto::metadata(conn).await?;
    let format: i64 = sqlx::query_scalar("SELECT key_format FROM crypto_metadata WHERE id=1")
        .fetch_one(&mut *conn)
        .await
        .map_err(sql)?;
    if format == 3 {
        return Ok(root);
    }
    if format != 2 {
        return Err(invalid());
    }
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Migration des clés requise ; coffre en lecture seule".into());
    }
    sqlx::query("UPDATE crypto_metadata SET key_format=key_format WHERE id=1")
        .execute(&mut *conn)
        .await
        .map_err(sql)?;
    let bad:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM secure_keys WHERE user_id=? AND (id<1 OR crypto_id IS NOT NULL OR length(CAST(key_name AS BLOB))>90000 OR length(CAST(key_data AS BLOB))>90000 OR length(CAST(key_type AS BLOB))>64 OR length(CAST(algorithm AS BLOB))>64 OR key_name LIKE 'v3:%' OR key_data LIKE 'v3:%'))").bind(user).fetch_one(&mut *conn).await.map_err(sql)?;
    if bad {
        return Err(invalid());
    }
    let snapshot = crate::sync_journal::snapshot("secure_keys", "n")?;
    let mut after = 0;
    loop {
        let rows: Vec<(i64, String)> = sqlx::query_as(&format!(
            "SELECT id,{snapshot} FROM secure_keys n WHERE user_id=? AND id>? ORDER BY id LIMIT 16"
        ))
        .bind(user)
        .bind(after)
        .fetch_all(&mut *conn)
        .await
        .map_err(sql)?;
        if rows.is_empty() {
            break;
        }
        for (id, raw) in rows {
            after = id;
            let raw = Zeroizing::new(raw);
            let raw = crate::sync_portable::SecretValue(
                serde_json::from_str(&raw).map_err(|_| invalid())?,
            );
            let mut plain = crate::sync_portable::decode_read("secure_keys", &raw.0, key)?;
            let object = uuid::Uuid::new_v4().to_string();
            let binding = Binding {
                vault: &root,
                object: &object,
                user,
                table: "secure_keys",
            };
            for field in FIELDS {
                let cipher =
                    binding.encrypt(plain.0[*field].as_str().ok_or_else(invalid)?, field, key)?;
                crate::sync_journal::wipe_json(&mut plain.0[*field]);
                plain.0[*field] = cipher.into();
            }
            let changed=sqlx::query("UPDATE secure_keys SET crypto_id=?,key_name=?,key_type=?,key_data=?,algorithm=? WHERE id=? AND user_id=?")
                .bind(object).bind(plain.0["key_name"].as_str()).bind(plain.0["key_type"].as_str()).bind(plain.0["key_data"].as_str()).bind(plain.0["algorithm"].as_str()).bind(id).bind(user).execute(&mut *conn).await.map_err(sql)?;
            if changed.rows_affected() != 1 {
                return Err(invalid());
            }
        }
    }
    sqlx::query("UPDATE crypto_metadata SET key_format=3 WHERE id=1 AND key_format=2")
        .execute(&mut *conn)
        .await
        .map_err(sql)?;
    Ok(root)
}
pub fn decrypt(
    row: &crate::database::SecureKey,
    root: &str,
    field: &str,
    key: &SecureKey,
) -> Result<Zeroizing<String>, String> {
    let cipher = match field {
        "key_name" => &row.key_name,
        "key_type" => &row.key_type,
        "algorithm" => &row.algorithm,
        "key_data" => &row.key_data,
        _ => return Err(invalid()),
    };
    Binding {
        vault: root,
        object: row.crypto_id.as_deref().ok_or_else(invalid)?,
        user: row.user_id,
        table: "secure_keys",
    }
    .decrypt(cipher, field, key)
    .map_err(|_| invalid())
}
pub fn metadata(
    mut row: crate::database::SecureKey,
    root: &str,
    key: &SecureKey,
) -> Result<crate::database::SecureKey, String> {
    let name = decrypt(&row, root, "key_name", key)?.to_string();
    let kind = decrypt(&row, root, "key_type", key)?.to_string();
    let algorithm = decrypt(&row, root, "algorithm", key)?.to_string();
    row.key_name = name;
    row.key_type = kind;
    row.algorithm = algorithm;
    row.key_data.clear();
    Ok(row)
}
pub async fn write(
    db: &Database,
    key: &SecureKey,
    user: i64,
    value: &serde_json::Value,
    id: Option<i64>,
) -> Result<i64, String> {
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Coffre en lecture seule".into());
    }
    let mut tx = db.pool.begin().await.map_err(sql)?;
    let id =
        crate::sync_portable::write_simple(&mut tx, "secure_keys", value, key, user, id).await?;
    tx.commit().await.map_err(sql)?;
    Ok(id)
}
pub async fn validate_restored(db: &Database, key: &SecureKey, user: i64) -> Result<(), String> {
    migrate(db, key, user).await?;
    let snapshot = crate::sync_journal::snapshot("secure_keys", "n")?;
    let mut after = 0;
    loop {
        let rows: Vec<(i64, String)> = sqlx::query_as(&format!(
            "SELECT id,{snapshot} FROM secure_keys n WHERE user_id=? AND id>? ORDER BY id LIMIT 16"
        ))
        .bind(user)
        .bind(after)
        .fetch_all(&db.pool)
        .await
        .map_err(sql)?;
        if rows.is_empty() {
            break;
        }
        for (id, raw) in rows {
            after = id;
            let raw = Zeroizing::new(raw);
            let raw = crate::sync_portable::SecretValue(
                serde_json::from_str(&raw).map_err(|_| invalid())?,
            );
            if !raw.0["crypto_id"].is_string() {
                return Err(invalid());
            }
            let _plain = crate::sync_portable::decode_read("secure_keys", &raw.0, key)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    async fn fixture() -> (tempfile::TempDir, Database, SecureKey) {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::new(&dir.path().join("vault.db")).await.unwrap();
        db.initialize().await.unwrap();
        db.create_user("fixture", "fixture@example.test", "unused", "unused")
            .await
            .unwrap();
        (dir, db, SecureKey::new(vec![54; 32]))
    }
    #[tokio::test]
    async fn migration_rolls_back_corruption_then_binds_all_fields_and_owner_before_agent_activation(
    ) {
        let (_dir, db, key) = fixture().await;
        for name in ["A", "B"] {
            let name =
                crate::crypto::encrypt_field_secure(name, &key, 1, "secure_keys", "key_name")
                    .unwrap();
            let data = crate::crypto::encrypt_field_secure(
                "synthetic opaque key",
                &key,
                1,
                "secure_keys",
                "key_data",
            )
            .unwrap();
            db.create_secure_key(1, &name, "api", &data, "opaque")
                .await
                .unwrap();
        }
        let original = db.get_secure_key_by_id(2, 1).await.unwrap();
        sqlx::query("UPDATE secure_keys SET key_data='corrupt' WHERE id=2")
            .execute(&db.pool)
            .await
            .unwrap();
        assert!(migrate(&db, &key, 1).await.is_err());
        assert!(db
            .get_secure_key_by_id(1, 1)
            .await
            .unwrap()
            .crypto_id
            .is_none());
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT key_format FROM crypto_metadata")
                .fetch_one(&db.pool)
                .await
                .unwrap(),
            2
        );
        sqlx::query("UPDATE secure_keys SET key_data=? WHERE id=2")
            .bind(&original.key_data)
            .execute(&db.pool)
            .await
            .unwrap();
        let root = migrate(&db, &key, 1).await.unwrap();
        let a = db.get_secure_key_by_id(1, 1).await.unwrap();
        let b = db.get_secure_key_by_id(2, 1).await.unwrap();
        assert_ne!(a.crypto_id, b.crypto_id);
        assert_eq!(decrypt(&b, &root, "key_name", &key).unwrap().as_str(), "B");
        for field in FIELDS {
            let mut changed = b.clone();
            match *field {
                "key_name" => changed.key_name = a.key_name.clone(),
                "key_type" => changed.key_type = a.key_type.clone(),
                "key_data" => changed.key_data = a.key_data.clone(),
                "algorithm" => changed.algorithm = a.algorithm.clone(),
                _ => unreachable!(),
            }
            assert!(
                decrypt(&changed, &root, field, &key).is_err(),
                "copied {field} accepted"
            );
        }
        let mut changed = b.clone();
        changed.user_id = 2;
        assert!(decrypt(&changed, &root, "key_data", &key).is_err());
        assert!(decrypt(&b, &uuid::Uuid::new_v4().to_string(), "key_data", &key).is_err());
        sqlx::query("UPDATE secure_keys SET key_data=? WHERE id=2")
            .bind(&a.key_data)
            .execute(&db.pool)
            .await
            .unwrap();
        assert!(validate_restored(&db, &key, 1).await.is_err());
        sqlx::query("UPDATE secure_keys SET crypto_id=NULL,key_name=?,key_type='api',key_data=?,algorithm='opaque' WHERE id=2").bind(&original.key_name).bind(&original.key_data).execute(&db.pool).await.unwrap();
        assert!(
            validate_restored(&db, &key, 1).await.is_err(),
            "downgraded legacy row accepted in a migrated vault"
        );
        sqlx::query("DROP TABLE crypto_metadata")
            .execute(&db.pool)
            .await
            .unwrap();
        assert!(
            crate::record_crypto::initialize_schema(&db.pool)
                .await
                .is_err(),
            "missing root was recreated over modern keys"
        );
    }
}
