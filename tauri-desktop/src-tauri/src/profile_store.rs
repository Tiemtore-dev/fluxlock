//! Autofill contact & postal address profiles: v3 AEAD object-bound storage.
use crate::{
    database::{AutofillProfile, Database},
    record_crypto::{self, Binding},
    secure_key::SecureKey,
};
use sqlx::{SqliteConnection, SqlitePool};
use zeroize::Zeroizing;

pub const TABLE: &str = "autofill_profiles";
pub const FIELDS: &[&str] = &[
    "title",
    "given_name",
    "family_name",
    "organization",
    "email",
    "phone",
    "street_address",
    "postal_code",
    "city",
    "region",
    "country",
];

pub fn invalid() -> String {
    "Profil d’adresse altéré, incompatible ou illisible".into()
}
fn sql(_: sqlx::Error) -> String {
    invalid()
}

pub async fn initialize_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS autofill_profile_crypto_id ON autofill_profiles(crypto_id) WHERE crypto_id IS NOT NULL",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

pub async fn root_in(conn: &mut SqliteConnection) -> Result<String, String> {
    let (root, _) = record_crypto::metadata(conn).await?;
    Ok(root)
}

pub async fn root(db: &Database) -> Result<String, String> {
    let mut conn = db.pool.acquire().await.map_err(sql)?;
    root_in(&mut conn).await
}

pub fn binding<'a>(row: &'a AutofillProfile, root: &'a str) -> Result<Binding<'a>, String> {
    Ok(Binding {
        vault: root,
        object: row.crypto_id.as_deref().ok_or_else(invalid)?,
        user: row.user_id,
        table: TABLE,
    })
}

pub fn decrypt(
    row: &AutofillProfile,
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

pub fn decrypt_optional(
    row: &AutofillProfile,
    root: &str,
    field: &str,
    cipher: Option<&str>,
    key: &SecureKey,
) -> Result<Option<String>, String> {
    cipher.map(|c| decrypt(row, root, field, c, key)).transpose()
}

pub fn metadata(
    mut row: AutofillProfile,
    root: &str,
    key: &SecureKey,
) -> Result<AutofillProfile, String> {
    row.title = decrypt(&row, root, "title", &row.title, key)?;
    row.given_name = decrypt_optional(&row, root, "given_name", row.given_name.as_deref(), key)?;
    row.family_name = decrypt_optional(&row, root, "family_name", row.family_name.as_deref(), key)?;
    row.organization =
        decrypt_optional(&row, root, "organization", row.organization.as_deref(), key)?;
    row.email = decrypt_optional(&row, root, "email", row.email.as_deref(), key)?;
    row.phone = decrypt_optional(&row, root, "phone", row.phone.as_deref(), key)?;
    row.street_address = decrypt_optional(
        &row,
        root,
        "street_address",
        row.street_address.as_deref(),
        key,
    )?;
    row.postal_code = decrypt_optional(&row, root, "postal_code", row.postal_code.as_deref(), key)?;
    row.city = decrypt_optional(&row, root, "city", row.city.as_deref(), key)?;
    row.region = decrypt_optional(&row, root, "region", row.region.as_deref(), key)?;
    row.country = decrypt_optional(&row, root, "country", row.country.as_deref(), key)?;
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
    let id = crate::sync_portable::write_simple(&mut tx, TABLE, value, key, user, id).await?;
    tx.commit().await.map_err(sql)?;
    Ok(id)
}

pub async fn validate_restored(db: &Database, key: &SecureKey, user: i64) -> Result<(), String> {
    let root = root(db).await?;
    let mut after = 0;
    loop {
        let rows: Vec<AutofillProfile> = sqlx::query_as(&format!(
            "SELECT {} FROM autofill_profiles WHERE user_id=? AND id>? ORDER BY id LIMIT 16",
            crate::database::profile_projection()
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
            crate::database::profile_bounds(&row).map_err(sql)?;
            after = row.id;
            let b = binding(&row, &root)?;
            for (field, cipher) in [
                ("title", Some(row.title.as_str())),
                ("given_name", row.given_name.as_deref()),
                ("family_name", row.family_name.as_deref()),
                ("organization", row.organization.as_deref()),
                ("email", row.email.as_deref()),
                ("phone", row.phone.as_deref()),
                ("street_address", row.street_address.as_deref()),
                ("postal_code", row.postal_code.as_deref()),
                ("city", row.city.as_deref()),
                ("region", row.region.as_deref()),
                ("country", row.country.as_deref()),
            ] {
                if let Some(cipher) = cipher {
                    let _plain: Zeroizing<String> = b.decrypt(cipher, field, key)?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn profile_fields_are_bound_to_object_and_reject_column_or_row_substitution() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::new(&dir.path().join("profiles.db"))
            .await
            .unwrap();
        db.initialize().await.unwrap();
        let user = db
            .create_user("alice", "alice@example.test", "hash", "salt")
            .await
            .unwrap();
        let key = SecureKey::new(vec![42; 32]);
        let a = serde_json::json!({
            "title": "Domicile",
            "given_name": "Marie",
            "family_name": "Curie",
            "organization": null,
            "email": "marie@example.test",
            "phone": "+33102030405",
            "street_address": "1 rue Pierre et Marie Curie",
            "postal_code": "75005",
            "city": "Paris",
            "region": "Île-de-France",
            "country": "FR",
        });
        let b = serde_json::json!({
            "title": "Laboratoire",
            "given_name": "Irène",
            "family_name": "Joliot-Curie",
            "organization": "Institut du Radium",
            "email": "irene@example.test",
            "phone": null,
            "street_address": "11 rue Pierre et Marie Curie",
            "postal_code": "75005",
            "city": "Paris",
            "region": null,
            "country": "FR",
        });
        let first = write(&db, &key, user, &a, None).await.unwrap();
        let second = write(&db, &key, user, &b, None).await.unwrap();
        validate_restored(&db, &key, user).await.unwrap();
        let vault_root = root(&db).await.unwrap();
        let row = db.get_autofill_profile(first, user).await.unwrap().unwrap();
        let decoded = metadata(row, &vault_root, &key).unwrap();
        assert_eq!(decoded.title, "Domicile");
        assert_eq!(
            decoded.street_address.as_deref(),
            Some("1 rue Pierre et Marie Curie")
        );

        // Copying street_address ciphertext from second row into first row must fail AEAD check
        sqlx::query("UPDATE autofill_profiles SET street_address=(SELECT street_address FROM autofill_profiles WHERE id=?) WHERE id=?")
            .bind(second)
            .bind(first)
            .execute(&db.pool)
            .await
            .unwrap();
        let tampered = db.get_autofill_profile(first, user).await.unwrap().unwrap();
        assert!(metadata(tampered, &vault_root, &key).is_err());
        assert!(validate_restored(&db, &key, user).await.is_err());
    }
}
