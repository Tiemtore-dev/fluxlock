//! Payment cards: stable object binding and atomic, bounded legacy migration.
#[cfg(test)]
mod tests;
use crate::{
    database::{Database, PaymentCard},
    record_crypto::{self, Binding},
    secure_key::SecureKey,
};
use sqlx::{Row, SqliteConnection, SqlitePool};
use zeroize::Zeroizing;

pub const FIELDS: &[&str] = &[
    "title",
    "cardholder_name",
    "card_number",
    "brand",
    "last4",
    "exp_month",
    "exp_year",
    "cvv",
    "notes",
];
pub fn invalid() -> String {
    "Carte altérée, incompatible ou illisible".into()
}
fn sql(_: sqlx::Error) -> String {
    invalid()
}

pub async fn initialize_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let version: i64 = sqlx::query_scalar("SELECT version FROM crypto_metadata WHERE id=1")
        .fetch_one(&mut *tx)
        .await?;
    let columns = sqlx::query("PRAGMA table_info(payment_cards)")
        .fetch_all(&mut *tx)
        .await?;
    if !columns
        .iter()
        .any(|r| r.get::<String, _>("name") == "crypto_id")
    {
        if version >= 5 {
            return Err(sqlx::Error::Protocol(invalid()));
        }
        sqlx::query("ALTER TABLE payment_cards ADD COLUMN crypto_id TEXT")
            .execute(&mut *tx)
            .await?;
    }
    let columns = sqlx::query("PRAGMA table_info(crypto_metadata)")
        .fetch_all(&mut *tx)
        .await?;
    if !columns
        .iter()
        .any(|r| r.get::<String, _>("name") == "card_format")
    {
        let modern:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM payment_cards WHERE crypto_id IS NOT NULL OR card_number LIKE 'v3:%')").fetch_one(&mut *tx).await?;
        if version >= 5 || modern {
            return Err(sqlx::Error::Protocol(invalid()));
        }
        sqlx::query(
            "ALTER TABLE crypto_metadata ADD COLUMN card_format INTEGER NOT NULL DEFAULT 2",
        )
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("CREATE UNIQUE INDEX IF NOT EXISTS card_crypto_id ON payment_cards(crypto_id) WHERE crypto_id IS NOT NULL").execute(&mut *tx).await?;
    sqlx::query("UPDATE crypto_metadata SET version=5 WHERE id=1 AND version=4")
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
    let format: i64 = sqlx::query_scalar("SELECT card_format FROM crypto_metadata WHERE id=1")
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
        return Err("Migration des cartes requise ; coffre en lecture seule".into());
    }
    sqlx::query("UPDATE crypto_metadata SET card_format=card_format WHERE id=1")
        .execute(&mut *conn)
        .await
        .map_err(sql)?;
    let lengths = FIELDS
        .iter()
        .map(|f| format!("length(CAST({f} AS BLOB))>90000"))
        .collect::<Vec<_>>()
        .join(" OR ");
    let oversized:bool=sqlx::query_scalar(&format!("SELECT EXISTS(SELECT 1 FROM payment_cards WHERE user_id=? AND (id<1 OR crypto_id IS NOT NULL OR {lengths} OR length(CAST(created_at AS BLOB))>128 OR length(CAST(updated_at AS BLOB))>128))")).bind(user).fetch_one(&mut *conn).await.map_err(sql)?;
    if oversized {
        return Err(invalid());
    }
    let snapshot = crate::sync_journal::snapshot("payment_cards", "n")?;
    let mut after = 0;
    loop {
        let rows:Vec<(i64,String)>=sqlx::query_as(&format!("SELECT id,{snapshot} FROM payment_cards n WHERE user_id=? AND id>? ORDER BY id LIMIT 16")).bind(user).bind(after).fetch_all(&mut *conn).await.map_err(sql)?;
        if rows.is_empty() {
            break;
        }
        let rows = rows
            .into_iter()
            .map(|(id, raw)| (id, Zeroizing::new(raw)))
            .collect::<Vec<_>>();
        for (id, raw) in rows {
            after = id;
            let raw = crate::sync_portable::SecretValue(
                serde_json::from_str(&raw).map_err(|_| invalid())?,
            );
            // Historical authenticated values are preserved exactly, including
            // blanks/NULL and parameters no longer accepted for new writes.
            let mut plain = crate::sync_portable::decode_read("payment_cards", &raw.0, key)?;
            let object = uuid::Uuid::new_v4().to_string();
            let binding = Binding {
                vault: &root,
                object: &object,
                user,
                table: "payment_cards",
            };
            for field in FIELDS {
                if let Some(clear) = plain.0[*field].as_str() {
                    let cipher = binding.encrypt(clear, field, key).map_err(|_| invalid())?;
                    crate::sync_journal::wipe_json(&mut plain.0[*field]);
                    plain.0[*field] = cipher.into();
                } else if *field != "notes" || !plain.0[*field].is_null() {
                    return Err(invalid());
                }
            }
            let value = |field: &str| plain.0[field].as_str();
            let changed=sqlx::query("UPDATE payment_cards SET crypto_id=?,title=?,cardholder_name=?,card_number=?,brand=?,last4=?,exp_month=?,exp_year=?,cvv=?,notes=? WHERE id=? AND user_id=?").bind(object).bind(value("title")).bind(value("cardholder_name")).bind(value("card_number")).bind(value("brand")).bind(value("last4")).bind(value("exp_month")).bind(value("exp_year")).bind(value("cvv")).bind(value("notes")).bind(id).bind(user).execute(&mut *conn).await.map_err(sql)?;
            if changed.rows_affected() != 1 {
                return Err(invalid());
            }
        }
    }
    sqlx::query("UPDATE crypto_metadata SET card_format=3 WHERE id=1 AND card_format=2")
        .execute(&mut *conn)
        .await
        .map_err(sql)?;
    Ok(root)
}
pub fn stamp(row: &PaymentCard) -> [u8;32] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"fluxlock/autofill/card/v1\0");
    hash.update(row.id.to_be_bytes());
    hash.update(row.user_id.to_be_bytes());
    // Consent applies to the entire selected snapshot, including its label and
    // holder. Hash ciphertexts without decrypting additional private fields.
    for field in [
        row.crypto_id.as_deref(),
        Some(row.title.as_str()),
        Some(row.cardholder_name.as_str()),
        Some(row.card_number.as_str()),
        Some(row.brand.as_str()),
        Some(row.last4.as_str()),
        Some(row.exp_month.as_str()),
        Some(row.exp_year.as_str()),
        Some(row.cvv.as_str()),
        row.notes.as_deref(),
        Some(row.created_at.as_str()),
        Some(row.updated_at.as_str()),
    ] {
        match field {
            Some(value) => {
                hash.update([1]);
                hash.update((value.len() as u64).to_be_bytes());
                hash.update(value.as_bytes());
            }
            None => hash.update([0]),
        }
    }
    hash.finalize().into()
}
pub fn binding<'a>(row: &'a PaymentCard, root: &'a str) -> Result<Binding<'a>, String> {
    Ok(Binding {
        vault: root,
        object: row.crypto_id.as_deref().ok_or_else(invalid)?,
        user: row.user_id,
        table: "payment_cards",
    })
}
pub fn decrypt(
    row: &PaymentCard,
    root: &str,
    field: &str,
    cipher: &str,
    key: &SecureKey,
) -> Result<String, String> {
    binding(row, root)?
        .decrypt(cipher, field, key)
        .map(|s| s.to_string())
        .map_err(|_| invalid())
}
pub fn metadata(mut row: PaymentCard, root: &str, key: &SecureKey) -> Result<PaymentCard, String> {
    row.title = decrypt(&row, root, "title", &row.title, key)?;
    row.cardholder_name = decrypt(&row, root, "cardholder_name", &row.cardholder_name, key)?;
    row.brand = decrypt(&row, root, "brand", &row.brand, key)?;
    row.last4 = decrypt(&row, root, "last4", &row.last4, key)?;
    row.exp_month = decrypt(&row, root, "exp_month", &row.exp_month, key)?;
    row.exp_year = decrypt(&row, root, "exp_year", &row.exp_year, key)?;
    row.notes = row
        .notes
        .as_deref()
        .map(|s| decrypt(&row, root, "notes", s, key))
        .transpose()?;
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
        crate::sync_portable::write_simple(&mut tx, "payment_cards", value, key, user, id).await?;
    tx.commit().await.map_err(sql)?;
    Ok(id)
}
pub async fn validate_restored(db: &Database, key: &SecureKey, user: i64) -> Result<(), String> {
    let root = migrate(db, key, user).await?;
    let mut after = 0;
    loop {
        let rows: Vec<PaymentCard> = sqlx::query_as(&format!(
            "SELECT {} FROM payment_cards WHERE user_id=? AND id>? ORDER BY id LIMIT 16",
            crate::database::card_projection()
        ))
        .bind(user)
        .bind(after)
        .fetch_all(&db.pool)
        .await
        .map_err(sql)?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            crate::database::card_bounds(&row).map_err(sql)?;
            after = row.id;
            let b = binding(&row, &root)?;
            for (field, cipher) in [
                ("title", Some(row.title.as_str())),
                ("cardholder_name", Some(row.cardholder_name.as_str())),
                ("card_number", Some(row.card_number.as_str())),
                ("brand", Some(row.brand.as_str())),
                ("last4", Some(row.last4.as_str())),
                ("exp_month", Some(row.exp_month.as_str())),
                ("exp_year", Some(row.exp_year.as_str())),
                ("cvv", Some(row.cvv.as_str())),
                ("notes", row.notes.as_deref()),
            ] {
                if let Some(cipher) = cipher {
                    let _plain = b.decrypt(cipher, field, key)?;
                }
            }
        }
    }
    Ok(())
}
