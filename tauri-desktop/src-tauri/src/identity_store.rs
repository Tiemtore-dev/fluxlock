//! Complete Documents writer/reader and one transactional legacy migration.
use crate::{
    database::{Database, IdentityDocument},
    record_crypto::{self, Binding},
    secure_key::SecureKey,
};
use zeroize::Zeroizing;

const TABLE: &str = "identity_documents";
fn sql_error(_: sqlx::Error) -> String {
    record_crypto::invalid()
}

fn transform(
    doc: &mut IdentityDocument,
    mut call: impl FnMut(&str, &str) -> Result<String, String>,
) -> Result<(), String> {
    doc.doc_type = call(&doc.doc_type, "doc_type")?;
    doc.title = call(&doc.title, "title")?;
    doc.full_name = call(&doc.full_name, "full_name")?;
    doc.document_number = call(&doc.document_number, "document_number")?;
    for (field, value) in [
        ("issuing_authority", &mut doc.issuing_authority),
        ("issue_date", &mut doc.issue_date),
        ("expiry_date", &mut doc.expiry_date),
        ("nationality", &mut doc.nationality),
        ("birth_date", &mut doc.birth_date),
        ("notes", &mut doc.notes),
        ("sd_jwt_credential", &mut doc.sd_jwt_credential),
    ] {
        if let Some(cipher) = value {
            *cipher = call(cipher, field)?;
        }
    }
    Ok(())
}

pub async fn root(db: &Database) -> Result<String, String> {
    let mut conn = db.pool.acquire().await.map_err(sql_error)?;
    let (root, format) = record_crypto::metadata(&mut conn).await?;
    if format != 3 {
        return Err("Ouvrez Documents pour mettre à jour les anciennes fiches".into());
    }
    Ok(root)
}
/// The DB mutex/lifecycle guard remains held by native callers throughout this operation.
pub async fn migrate(db: &Database, key: &SecureKey, user: i64) -> Result<String, String> {
    let mut tx = db.pool.begin().await.map_err(sql_error)?;
    let (root, format) = record_crypto::metadata(&mut tx).await?;
    let oversized:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM identity_documents WHERE id<1 OR user_id<>? OR length(crypto_id)>36 OR length(doc_type)>90000 OR length(title)>90000 OR length(full_name)>90000 OR length(document_number)>90000 OR length(issuing_authority)>90000 OR length(issue_date)>90000 OR length(expiry_date)>90000 OR length(nationality)>90000 OR length(birth_date)>90000 OR length(notes)>90000 OR length(sd_jwt_credential)>90000)").bind(user).fetch_one(&mut *tx).await.map_err(sql_error)?;
    if oversized {
        return Err(record_crypto::invalid());
    }
    if format == 3 {
        let legacy: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM identity_documents WHERE crypto_id IS NULL)",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(sql_error)?;
        if legacy {
            return Err("Réintroduction d'un ancien format de document refusée".into());
        }
        tx.commit().await.map_err(sql_error)?;
        return Ok(root);
    }
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Migration des documents requise ; coffre en lecture seule".into());
    }
    let mut after = 0i64;
    loop {
        let rows: Vec<IdentityDocument> =
            sqlx::query_as("SELECT * FROM identity_documents WHERE id>? ORDER BY id LIMIT 16")
                .bind(after)
                .fetch_all(&mut *tx)
                .await
                .map_err(sql_error)?;
        if rows.is_empty() {
            break;
        }
        for mut doc in rows {
            after = doc.id;
            if doc.user_id != user {
                return Err(record_crypto::invalid());
            }
            if doc.crypto_id.is_some() {
                return Err(record_crypto::invalid());
            }
            let object = uuid::Uuid::new_v4().to_string();
            let binding = Binding {
                vault: &root,
                object: &object,
                user,
                table: TABLE,
            };
            transform(&mut doc, |cipher, field| {
                if cipher.len() > 90_000 {
                    return Err(record_crypto::invalid());
                }
                if cipher.starts_with("v3:") {
                    return Err(record_crypto::invalid());
                }
                let clear = Zeroizing::new(
                    crate::crypto::decrypt_field_secure(cipher, key, user, TABLE, field)
                        .map_err(|_| record_crypto::invalid())?,
                );
                binding.encrypt(&clear, field, key)
            })?;
            let result = sqlx::query("UPDATE identity_documents SET crypto_id=?,doc_type=?,title=?,full_name=?,document_number=?,issuing_authority=?,issue_date=?,expiry_date=?,nationality=?,birth_date=?,notes=?,sd_jwt_credential=? WHERE id=? AND user_id=?")
            .bind(object).bind(doc.doc_type).bind(doc.title).bind(doc.full_name).bind(doc.document_number)
            .bind(doc.issuing_authority).bind(doc.issue_date).bind(doc.expiry_date).bind(doc.nationality)
            .bind(doc.birth_date).bind(doc.notes).bind(doc.sd_jwt_credential).bind(doc.id).bind(user)
            .execute(&mut *tx).await.map_err(sql_error)?;
            if result.rows_affected() != 1 {
                return Err(record_crypto::invalid());
            }
        }
    }
    sqlx::query("UPDATE crypto_metadata SET identity_format=3 WHERE id=1 AND identity_format=2")
        .execute(&mut *tx)
        .await
        .map_err(sql_error)?;
    tx.commit().await.map_err(sql_error)?;
    Ok(root)
}

pub async fn create(
    db: &Database,
    key: &SecureKey,
    user: i64,
    request: &crate::commands::CreateIdentityDocumentRequest,
) -> Result<i64, String> {
    let root = migrate(db, key, user).await?;
    let object = uuid::Uuid::new_v4().to_string();
    let binding = Binding {
        vault: &root,
        object: &object,
        user,
        table: TABLE,
    };
    let seal = |s: &str, field: &str| binding.encrypt(s.trim(), field, key);
    let optional = |s: &Option<String>, field: &str| {
        s.as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| seal(s, field))
            .transpose()
    };
    let result = sqlx::query("INSERT INTO identity_documents(user_id,crypto_id,doc_type,title,full_name,document_number,issuing_authority,issue_date,expiry_date,nationality,birth_date,notes) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)")
        .bind(user).bind(&object).bind(seal(&request.doc_type,"doc_type")?).bind(seal(&request.title,"title")?)
        .bind(seal(&request.full_name,"full_name")?).bind(seal(&request.document_number,"document_number")?)
        .bind(optional(&request.issuing_authority,"issuing_authority")?).bind(optional(&request.issue_date,"issue_date")?)
        .bind(optional(&request.expiry_date,"expiry_date")?).bind(optional(&request.nationality,"nationality")?)
        .bind(optional(&request.birth_date,"birth_date")?).bind(optional(&request.notes,"notes")?)
        .execute(&db.pool).await.map_err(sql_error)?;
    Ok(result.last_insert_rowid())
}

pub fn decrypt(
    doc: &IdentityDocument,
    root: &str,
    field: &str,
    cipher: &str,
    key: &SecureKey,
) -> Result<Zeroizing<String>, String> {
    Binding {
        vault: root,
        object: doc
            .crypto_id
            .as_deref()
            .ok_or_else(record_crypto::invalid)?,
        user: doc.user_id,
        table: TABLE,
    }
    .decrypt(cipher, field, key)
}

pub async fn validate_restored(db: &Database, key: &SecureKey, user: i64) -> Result<(), String> {
    let root = migrate(db, key, user).await?;
    let mut after = 0i64;
    loop {
        let mut rows: Vec<IdentityDocument> =
            sqlx::query_as("SELECT * FROM identity_documents WHERE id>? ORDER BY id LIMIT 16")
                .bind(after)
                .fetch_all(&db.pool)
                .await
                .map_err(sql_error)?;
        if rows.is_empty() {
            break;
        }
        for doc in &mut rows {
            after = doc.id;
            if doc.user_id != user {
                return Err(record_crypto::invalid());
            }
            let object = doc.crypto_id.clone().ok_or_else(record_crypto::invalid)?;
            let binding = Binding {
                vault: &root,
                object: &object,
                user,
                table: TABLE,
            };
            transform(doc, |cipher, field| {
                binding
                    .decrypt(cipher, field, key)
                    .map(|_| cipher.to_owned())
            })?;
        }
    }
    Ok(())
}
