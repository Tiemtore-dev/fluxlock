//! Imported file-to-item relationships. IDs are scoped by the vault owner and
//! authenticated with the vault key, independently of the file's ciphertext.
use crate::{database::Database, secure_key::SecureKey};
use sqlx::{SqliteConnection, SqlitePool};
use zeroize::Zeroizing;

pub(crate) type Owner = (&'static str, i64);

pub(crate) async fn initialize(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS passwords_attachment_owner ON passwords(id,user_id)",
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS imported_attachment_links (
        user_id INTEGER NOT NULL, file_id INTEGER NOT NULL,
        password_id INTEGER, note_id INTEGER, seal TEXT NOT NULL,
        CHECK ((password_id IS NULL) <> (note_id IS NULL)),
        UNIQUE(user_id,file_id,password_id), UNIQUE(user_id,file_id,note_id),
        FOREIGN KEY(file_id,user_id) REFERENCES secure_files(id,user_id) ON DELETE CASCADE,
        FOREIGN KEY(password_id,user_id) REFERENCES passwords(id,user_id) ON DELETE CASCADE,
        FOREIGN KEY(note_id,user_id) REFERENCES secure_notes(id,user_id) ON DELETE CASCADE
    )",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}
fn binding(user: i64, file: i64, owner: Owner) -> String {
    format!(
        "imported-attachment-v1/{user}/{file}/{}/{}",
        owner.0, owner.1
    )
}

pub(crate) async fn link(
    conn: &mut SqliteConnection,
    key: &SecureKey,
    user: i64,
    file: i64,
    owner: Owner,
) -> Result<(), String> {
    let (password, note) = match owner.0 {
        "passwords" => (Some(owner.1), None),
        "secure_notes" => (None, Some(owner.1)),
        _ => return Err("Type de fiche incompatible".into()),
    };
    let seal = crate::crypto::encrypt_data_secure(&binding(user, file, owner), key)
        .map_err(|_| "Chiffrement de liaison impossible")?;
    sqlx::query("INSERT INTO imported_attachment_links(user_id,file_id,password_id,note_id,seal) VALUES(?,?,?,?,?) ON CONFLICT DO NOTHING")
        .bind(user).bind(file).bind(password).bind(note).bind(seal).execute(conn).await.map_err(|_|"Liaison de pièce jointe impossible")?;
    Ok(())
}

pub(crate) async fn all(
    db: &Database,
    key: &SecureKey,
    user: i64,
) -> Result<Vec<(i64, Owner)>, String> {
    let rows:Vec<(i64,Option<i64>,Option<i64>,String)>=sqlx::query_as("SELECT file_id,password_id,note_id,seal FROM imported_attachment_links WHERE user_id=? ORDER BY file_id,password_id,note_id").bind(user).fetch_all(&db.pool).await.map_err(|_|"Liaisons de pièces jointes indisponibles")?;
    let mut out = Vec::with_capacity(rows.len());
    for (file, password, note, seal) in rows {
        let owner = match (password, note) {
            (Some(id), None) => ("passwords", id),
            (None, Some(id)) => ("secure_notes", id),
            _ => return Err("Liaison de pièce jointe invalide".into()),
        };
        let clear = Zeroizing::new(
            crate::crypto::decrypt_data_secure(&seal, key)
                .map_err(|_| "Liaison de pièce jointe altérée")?,
        );
        if *clear != binding(user, file, owner) {
            return Err("Liaison de pièce jointe altérée".into());
        }
        out.push((file, owner));
    }
    Ok(out)
}

/// Snapshot uses local IDs only for verifying the seal. The signed wire payload
/// carries stable synchronization UUIDs; receiving devices allocate local IDs.
pub(crate) fn wire_links(
    raw: &serde_json::Value,
    key: &SecureKey,
) -> Result<Option<serde_json::Value>, String> {
    let Some(rows) = raw.get("__imported_links") else {
        return Ok(None);
    };
    let rows = rows
        .as_array()
        .ok_or("Liaisons de pièces jointes invalides")?;
    if rows.len() > 10_000 {
        return Err("Trop de liaisons de pièces jointes".into());
    }
    let user = raw["user_id"].as_i64().ok_or("Coffre invalide")?;
    let file = raw["id"].as_i64().ok_or("Fichier invalide")?;
    let mut result = Vec::new();
    for row in rows {
        let owner = match (row["password_id"].as_i64(), row["note_id"].as_i64()) {
            (Some(id), None) => ("passwords", id),
            (None, Some(id)) => ("secure_notes", id),
            _ => return Err("Liaison invalide".into()),
        };
        let uuid = row["uuid"]
            .as_str()
            .filter(|s| crate::sync_journal::valid_id(s))
            .ok_or("Identité de fiche absente")?;
        let clear = Zeroizing::new(
            crate::crypto::decrypt_data_secure(
                row["seal"].as_str().ok_or("Liaison invalide")?,
                key,
            )
            .map_err(|_| "Liaison altérée")?,
        );
        if *clear != binding(user, file, owner) {
            return Err("Liaison altérée".into());
        }
        result.push(serde_json::json!({"kind":owner.0,"uuid":uuid}));
    }
    // Missing field is the pre-existing wire contract for ordinary files.
    // An owner deletion cascades on both devices, so an empty set needs no new field.
    Ok((!result.is_empty()).then(|| result.into()))
}

pub(crate) fn validate_wire(value: &serde_json::Value) -> Result<(), String> {
    let rows = value
        .as_array()
        .filter(|a| a.len() <= 10_000)
        .ok_or("Liaisons de pièces jointes invalides")?;
    let mut seen = std::collections::HashSet::new();
    for row in rows {
        let kind = row["kind"]
            .as_str()
            .filter(|s| matches!(*s, "passwords" | "secure_notes"))
            .ok_or("Type de fiche invalide")?;
        let uuid = row["uuid"]
            .as_str()
            .filter(|s| crate::sync_journal::valid_id(s))
            .ok_or("Identité de fiche invalide")?;
        if row.as_object().is_none_or(|o| o.len() != 2) || !seen.insert((kind, uuid)) {
            return Err("Liaison de pièce jointe répétée ou invalide".into());
        }
    }
    Ok(())
}

pub(crate) async fn resolve_wire(
    conn: &mut SqliteConnection,
    user: i64,
    value: &serde_json::Value,
) -> Result<Vec<Owner>, String> {
    validate_wire(value)?;
    let mut owners = Vec::new();
    for row in value.as_array().ok_or("Liaison invalide")? {
        let kind = if row["kind"].as_str() == Some("passwords") {
            "passwords"
        } else {
            "secure_notes"
        };
        let id:Option<i64>=sqlx::query_scalar(&format!("SELECT e.local_id FROM sync_entities e JOIN {kind} r ON r.id=e.local_id AND r.user_id=e.user_id WHERE e.user_id=? AND e.entity_type=? AND e.entity_uuid=?"))
            .bind(user).bind(kind).bind(row["uuid"].as_str()).fetch_optional(&mut *conn).await.map_err(|_|"Liaison indisponible")?;
        if let Some(id) = id {
            owners.push((kind, id));
        } else {
            // A deletion is final for the reference; a missing dependency waits.
            let deleted:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sync_entities e JOIN sync_oplog o ON o.op_id=e.applied_op WHERE e.user_id=? AND e.entity_type=? AND e.entity_uuid=? AND o.op_kind='TOMBSTONE')").bind(user).bind(kind).bind(row["uuid"].as_str()).fetch_one(&mut *conn).await.map_err(|_|"Liaison indisponible")?;
            if !deleted {
                return Err("Fiche de la pièce jointe en attente de synchronisation".into());
            }
        }
    }
    Ok(owners)
}
