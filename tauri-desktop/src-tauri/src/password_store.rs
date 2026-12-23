//! Complete Passwords object binding and transactional legacy migration.
#[cfg(test)]
mod tests;
use crate::{
    database::{Database, Password},
    record_crypto::{self, Binding},
    secure_key::SecureKey,
    CreatePasswordRequest, UpdatePasswordRequest,
};
use sqlx::{Row, SqliteConnection, SqlitePool};
use zeroize::Zeroizing;
pub const FIELDS: &[&str] = &[
    "title",
    "username",
    "password",
    "url",
    "notes",
    "category",
    "totp_secret",
];
pub fn invalid() -> String {
    "Identifiant altéré, incompatible ou illisible".into()
}
fn sql(_: sqlx::Error) -> String {
    invalid()
}
pub async fn initialize_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let version: i64 = sqlx::query_scalar("SELECT version FROM crypto_metadata WHERE id=1")
        .fetch_one(&mut *tx)
        .await?;
    let columns = sqlx::query("PRAGMA table_info(passwords)")
        .fetch_all(&mut *tx)
        .await?;
    if !columns
        .iter()
        .any(|r| r.get::<String, _>("name") == "crypto_id")
    {
        if version >= 4 {
            return Err(sqlx::Error::Protocol(
                "Identité d’objet des identifiants absente".into(),
            ));
        }
        sqlx::query("ALTER TABLE passwords ADD COLUMN crypto_id TEXT")
            .execute(&mut *tx)
            .await?;
    }
    let columns = sqlx::query("PRAGMA table_info(crypto_metadata)")
        .fetch_all(&mut *tx)
        .await?;
    if !columns
        .iter()
        .any(|r| r.get::<String, _>("name") == "password_format")
    {
        if version >= 4 {
            return Err(sqlx::Error::Protocol("Format d’identifiants absent".into()));
        }
        let modern:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM passwords WHERE crypto_id IS NOT NULL OR password LIKE 'v3:%')").fetch_one(&mut *tx).await?;
        if modern {
            return Err(sqlx::Error::Protocol("Format d’identifiants absent".into()));
        }
        sqlx::query(
            "ALTER TABLE crypto_metadata ADD COLUMN password_format INTEGER NOT NULL DEFAULT 2",
        )
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("CREATE UNIQUE INDEX IF NOT EXISTS password_crypto_id ON passwords(crypto_id) WHERE crypto_id IS NOT NULL").execute(&mut *tx).await?;
    sqlx::query("UPDATE crypto_metadata SET version=4 WHERE id=1 AND version=3")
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
/// Caller owns a transaction; also used inside the sync application's transaction.
pub async fn migrate_in(
    conn: &mut SqliteConnection,
    key: &SecureKey,
    user: i64,
) -> Result<String, String> {
    let (root, _) = record_crypto::metadata(conn).await?;
    let format: i64 = sqlx::query_scalar("SELECT password_format FROM crypto_metadata WHERE id=1")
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
        return Err("Migration des identifiants requise ; coffre en lecture seule".into());
    }
    // Reserve SQLite's writer before examining rows to avoid a stale read upgrade.
    sqlx::query("UPDATE crypto_metadata SET password_format=password_format WHERE id=1")
        .execute(&mut *conn)
        .await
        .map_err(sql)?;
    let oversized:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM passwords WHERE user_id=? AND (id<1 OR crypto_id IS NOT NULL OR length(CAST(title AS BLOB))>90000 OR length(CAST(username AS BLOB))>90000 OR length(CAST(password AS BLOB))>90000 OR length(CAST(url AS BLOB))>90000 OR length(CAST(notes AS BLOB))>90000 OR length(CAST(category AS BLOB))>90000 OR length(CAST(totp_secret AS BLOB))>90000 OR length(CAST(created_at AS BLOB))>128 OR length(CAST(updated_at AS BLOB))>128))").bind(user).fetch_one(&mut *conn).await.map_err(sql)?;
    if oversized {
        return Err(invalid());
    }
    let snapshot = crate::sync_journal::snapshot("passwords", "n")?;
    let mut after = 0;
    loop {
        let rows: Vec<(i64, String)> = sqlx::query_as(&format!(
            "SELECT id,{snapshot} FROM passwords n WHERE user_id=? AND id>? ORDER BY id LIMIT 16"
        ))
        .bind(user)
        .bind(after)
        .fetch_all(&mut *conn)
        .await
        .map_err(sql)?;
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
            // This is the sole live-row legacy decoder; the password is
            // authenticated before historically clear metadata is admitted.
            let mut plain = crate::sync_portable::decode_read("passwords", &raw.0, key)?;
            let object = uuid::Uuid::new_v4().to_string();
            let binding = Binding {
                vault: &root,
                object: &object,
                user,
                table: "passwords",
            };
            for field in FIELDS {
                if let Some(value) = plain.0[*field].as_str() {
                    let cipher = binding.encrypt(value, field, key).map_err(|_| invalid())?;
                    crate::sync_journal::wipe_json(&mut plain.0[*field]);
                    plain.0[*field] = cipher.into();
                } else if !plain.0[*field].is_null() || matches!(*field, "title" | "password") {
                    return Err(invalid());
                }
            }
            let value = |field: &str| plain.0[field].as_str();
            let updated=sqlx::query("UPDATE passwords SET crypto_id=?,title=?,username=?,password=?,url=?,notes=?,category=?,totp_secret=? WHERE id=? AND user_id=?").bind(object).bind(value("title")).bind(value("username")).bind(value("password")).bind(value("url")).bind(value("notes")).bind(value("category")).bind(value("totp_secret")).bind(id).bind(user).execute(&mut *conn).await.map_err(sql)?;
            if updated.rows_affected() != 1 {
                return Err(invalid());
            }
        }
    }
    sqlx::query("UPDATE crypto_metadata SET password_format=3 WHERE id=1 AND password_format=2")
        .execute(&mut *conn)
        .await
        .map_err(sql)?;
    Ok(root)
}
pub fn binding<'a>(row: &'a Password, root: &'a str) -> Result<Binding<'a>, String> {
    Ok(Binding {
        vault: root,
        object: row.crypto_id.as_deref().ok_or_else(invalid)?,
        user: row.user_id,
        table: "passwords",
    })
}
pub fn decrypt(
    row: &Password,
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
pub fn metadata(mut row: Password, root: &str, key: &SecureKey) -> Result<Password, String> {
    row.title = decrypt(&row, root, "title", &row.title, key)?;
    row.username = row
        .username
        .as_deref()
        .map(|v| decrypt(&row, root, "username", v, key))
        .transpose()?;
    row.url = row
        .url
        .as_deref()
        .map(|v| decrypt(&row, root, "url", v, key))
        .transpose()?;
    row.notes = row
        .notes
        .as_deref()
        .map(|v| decrypt(&row, root, "notes", v, key))
        .transpose()?;
    row.category = row
        .category
        .as_deref()
        .map(|v| decrypt(&row, root, "category", v, key))
        .transpose()?;
    row.has_totp = row.totp_secret.as_ref().is_some_and(|s| !s.is_empty());
    row.totp_secret = None;
    Ok(row)
}
fn totp(input: Option<&str>) -> Result<Option<&str>, String> {
    input
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            secure_vault_crypto::TotpConfig::parse(s)
                .map_err(|_| "Configuration TOTP invalide".to_owned())?;
            Ok(s)
        })
        .transpose()
}
pub async fn insert(
    db: &Database,
    key: &SecureKey,
    user: i64,
    request: &CreatePasswordRequest,
) -> Result<i64, String> {
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Coffre en lecture seule".into());
    }
    let mut tx = db.pool.begin().await.map_err(sql)?;
    let id = insert_in(&mut tx, key, user, request).await?;
    tx.commit().await.map_err(sql)?;
    Ok(id)
}

pub(crate) async fn insert_in(
    conn: &mut SqliteConnection,
    key: &SecureKey,
    user: i64,
    request: &CreatePasswordRequest,
) -> Result<i64, String> {
    let totp = totp(request.totp_secret.as_deref())?;
    let root = migrate_in(conn, key, user).await?;
    let object = uuid::Uuid::new_v4().to_string();
    let b = Binding {
        vault: &root,
        object: &object,
        user,
        table: "passwords",
    };
    let seal = |v: &str, f: &str| b.encrypt(v, f, key).map_err(|_| invalid());
    let optional = |v: Option<&str>, f: &str| v.map(|v| seal(v, f)).transpose();
    let result=sqlx::query("INSERT INTO passwords(user_id,crypto_id,title,username,password,url,notes,category,totp_secret)VALUES(?,?,?,?,?,?,?,?,?)").bind(user).bind(&object).bind(seal(&request.title,"title")?).bind(optional(request.username.as_deref(),"username")?).bind(seal(&request.password,"password")?).bind(optional(request.url.as_deref(),"url")?).bind(optional(request.notes.as_deref(),"notes")?).bind(optional(request.category.as_deref(),"category")?).bind(optional(totp,"totp_secret")?).execute(&mut *conn).await.map_err(sql)?;
    Ok(result.last_insert_rowid())
}
pub async fn update(
    db: &Database,
    key: &SecureKey,
    user: i64,
    request: &UpdatePasswordRequest,
) -> Result<bool, String> {
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Coffre en lecture seule".into());
    }
    let mut tx = db.pool.begin().await.map_err(sql)?;
    let changed = update_in(&mut tx, key, user, request).await?;
    tx.commit().await.map_err(sql)?;
    Ok(changed)
}

pub(crate) async fn update_in(
    conn: &mut SqliteConnection,
    key: &SecureKey,
    user: i64,
    request: &UpdatePasswordRequest,
) -> Result<bool, String> {
    let totp = totp(request.totp_secret.as_deref())?;
    let root = migrate_in(conn, key, user).await?;
    let Some(row) = sqlx::query_as::<_, Password>(&format!("SELECT {} FROM passwords WHERE id=? AND user_id=?", crate::database::password_projection()))
        .bind(request.id).bind(user).fetch_optional(&mut *conn).await.map_err(sql)? else {
        return Ok(false);
    };
    crate::database::password_bounds(&row).map_err(sql)?;
    let b = binding(&row, &root)?;
    let seal = |v: &str, f: &str| b.encrypt(v, f, key).map_err(|_| invalid());
    let optional = |v: Option<&str>, f: &str| v.map(|v| seal(v, f)).transpose();
    let result=sqlx::query("UPDATE passwords SET title=?,username=?,password=?,url=?,notes=?,category=?,totp_secret=CASE WHEN ? THEN ? ELSE totp_secret END,updated_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=?").bind(seal(&request.title,"title")?).bind(optional(request.username.as_deref(),"username")?).bind(seal(&request.password,"password")?).bind(optional(request.url.as_deref(),"url")?).bind(optional(request.notes.as_deref(),"notes")?).bind(optional(request.category.as_deref(),"category")?).bind(request.totp_secret.is_some()).bind(optional(totp,"totp_secret")?).bind(request.id).bind(user).execute(&mut *conn).await.map_err(sql)?;
    Ok(result.rows_affected() == 1)
}
/// One authenticated password replacement. Preserve the previous value in the
/// same transaction, with its own vault/user/record-bound encryption.
pub(crate) async fn replace_password_in(
    conn: &mut SqliteConnection,
    row: &Password,
    root: &str,
    password: &str,
    key: &SecureKey,
) -> Result<(), String> {
    crate::database::password_bounds(row).map_err(sql)?;
    let previous = Zeroizing::new(decrypt(row, root, "password", &row.password, key)?);
    if previous.as_str() == password { return Ok(()); }
    let object = row.crypto_id.as_deref().ok_or_else(invalid)?;
    let encrypted = binding(row,root)?.encrypt(password,"password",key)?;
    let history_id=uuid::Uuid::new_v4().to_string();
    // The history UUID and the original password UUID both enter the authenticated context.
    let history_field = format!("password_{}", object.replace('-', ""));
    let history_binding = Binding {
        vault: root,
        object: &history_id,
        user: row.user_id,
        table: "password_history",
    };
    let old_cipher = history_binding.encrypt(&previous, &history_field, key)?;
    sqlx::query("CREATE TABLE IF NOT EXISTS password_history (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, password_crypto_id TEXT NOT NULL, payload TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
        .execute(&mut *conn).await.map_err(sql)?;
    sqlx::query("CREATE TRIGGER IF NOT EXISTS password_history_delete AFTER DELETE ON passwords BEGIN DELETE FROM password_history WHERE user_id=OLD.user_id AND password_crypto_id=OLD.crypto_id; END")
        .execute(&mut *conn).await.map_err(sql)?;
    sqlx::query("INSERT INTO password_history(id,user_id,password_crypto_id,payload) VALUES(?,?,?,?)")
        .bind(history_id).bind(row.user_id).bind(object).bind(old_cipher).execute(&mut *conn).await.map_err(sql)?;
    let updated=sqlx::query("UPDATE passwords SET password=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=? AND crypto_id=? AND password=?")
        .bind(encrypted).bind(row.id).bind(row.user_id).bind(object).bind(&row.password).execute(&mut *conn).await.map_err(sql)?;
    if updated.rows_affected()!=1 {return Err(invalid());}
    sqlx::query("DELETE FROM password_history WHERE user_id=? AND password_crypto_id=? AND rowid NOT IN (SELECT rowid FROM password_history WHERE user_id=? AND password_crypto_id=? ORDER BY rowid DESC LIMIT 20)")
        .bind(row.user_id).bind(object).bind(row.user_id).bind(object).execute(&mut *conn).await.map_err(sql)?;
    Ok(())
}

#[cfg(desktop)]
pub async fn append_authorized_origin(
    db: &Database,
    key: &SecureKey,
    user: i64,
    id: i64,
    expected_updated_at: &str,
    new_origin: &str,
) -> Result<(), String> {
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Coffre en lecture seule".into());
    }
    let canon = crate::autofill::origin::canonical(new_origin)?;
    let mut tx = db.pool.begin().await.map_err(sql)?;
    let root = migrate_in(&mut tx, key, user).await?;
    let row: Password = sqlx::query_as(&format!(
        "SELECT {} FROM passwords WHERE id=? AND user_id=?",
        crate::database::password_projection()
    ))
    .bind(id)
    .bind(user)
    .fetch_optional(&mut *tx)
    .await
    .map_err(sql)?
    .ok_or_else(invalid)?;
    crate::database::password_bounds(&row).map_err(sql)?;
    if row.updated_at != expected_updated_at {
        return Err("La fiche a changé ; recommencez".into());
    }
    let existing = match row.url.as_deref() {
        Some(cipher) => Zeroizing::new(decrypt(&row, &root, "url", cipher, key)?),
        None => return Err(invalid()),
    };
    let mut lines: Vec<String> = existing
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if !crate::autofill::origin::all_canonical(&existing).contains(&canon) {
        if lines.len() >= 16 {
            return Err("Limite d’origines associées atteinte (16 maximum)".into());
        }
        lines.push(canon);
    }
    let joined = Zeroizing::new(lines.join("\n"));
    let sealed = binding(&row, &root)?
        .encrypt(&joined, "url", key)
        .map_err(|_| invalid())?;
    let changed = sqlx::query(
        "UPDATE passwords SET url=?, updated_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=? AND updated_at=?",
    )
    .bind(sealed)
    .bind(id)
    .bind(user)
    .bind(expected_updated_at)
    .execute(&mut *tx)
    .await
    .map_err(sql)?;
    if changed.rows_affected() != 1 {
        return Err("La fiche a changé ; recommencez".into());
    }
    tx.commit().await.map_err(sql)
}
pub async fn validate_restored(db: &Database, key: &SecureKey, user: i64) -> Result<(), String> {
    let root = migrate(db, key, user).await?;
    let mut after = 0;
    loop {
        let rows: Vec<Password> = sqlx::query_as(&format!(
            "SELECT {} FROM passwords WHERE user_id=? AND id>? ORDER BY id LIMIT 16",
            crate::database::password_projection()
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
            crate::database::password_bounds(&row).map_err(sql)?;
            after = row.id;
            for (field, cipher) in [
                ("title", Some(row.title.as_str())),
                ("username", row.username.as_deref()),
                ("password", Some(row.password.as_str())),
                ("url", row.url.as_deref()),
                ("notes", row.notes.as_deref()),
                ("category", row.category.as_deref()),
                ("totp_secret", row.totp_secret.as_deref()),
            ] {
                if let Some(cipher) = cipher {
                    let _clear = Zeroizing::new(decrypt(&row, &root, field, cipher, key)?);
                }
            }
        }
    }
    Ok(())
}
