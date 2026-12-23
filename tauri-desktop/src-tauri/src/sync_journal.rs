//! Personnel change journal. AFTER triggers capture encrypted snapshots in the
//! business transaction. Wire signatures and portable secrets are sealed locally;
//! numeric SQLite IDs are never used as replicated object identities.
use crate::{database::Database, secure_key::SecureKey};
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqliteConnection, SqlitePool};
use zeroize::{Zeroize, Zeroizing};

pub(crate) const TABLES: &[(&str, &[&str])] = &[
    (
        "passwords",
        &[
            "crypto_id",
            "title",
            "username",
            "password",
            "url",
            "notes",
            "category",
            "totp_secret",
        ],
    ),
    (
        "payment_cards",
        &[
            "crypto_id",
            "title",
            "cardholder_name",
            "card_number",
            "brand",
            "last4",
            "exp_month",
            "exp_year",
            "cvv",
            "notes",
        ],
    ),
    (
        "autofill_profiles",
        &[
            "crypto_id",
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
        ],
    ),
    (
        "identity_documents",
        &[
            "crypto_id",
            "doc_type",
            "title",
            "full_name",
            "document_number",
            "issuing_authority",
            "issue_date",
            "expiry_date",
            "nationality",
            "birth_date",
            "notes",
            "sd_jwt_credential",
        ],
    ),
    (
        "secure_keys",
        &["crypto_id", "key_name", "key_type", "key_data", "algorithm"],
    ),
    (
        "totp_entries",
        &[
            "issuer",
            "account",
            "secret_uri",
            "algorithm",
            "digits",
            "period",
        ],
    ),
    (
        "passkeys",
        &[
            "credential_id",
            "rp_id",
            "rp_name",
            "user_handle",
            "user_name",
            "user_display_name",
            "cose_algorithm",
            "public_key",
            "private_key",
            "sign_count",
            "last_used_at",
        ],
    ),
    (
        "secure_files",
        &[
            "filename",
            "file_path",
            "file_size",
            "mime_type",
            "integrity_hash",
        ],
    ),
    (
        "secure_notes",
        &[
            "crypto_id",
            "encrypted_title",
            "encrypted_body",
            "revision",
            "format_version",
        ],
    ),
];
pub(crate) fn err() -> String {
    "Synchronisation : version invalide, altérée ou non autorisée".into()
}
pub(crate) fn sql(e: sqlx::Error) -> String {
    format!("Synchronisation : stockage indisponible ({e})")
}
pub(crate) fn valid_id(id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok() && id.len() <= 36
}
pub(crate) fn columns(table: &str) -> Result<&'static [&'static str], String> {
    if table == "vault_folders" {
        return Ok(&["folder_uuid", "parent_id", "sealed_name"]);
    }
    TABLES
        .iter()
        .find(|(name, _)| *name == table)
        .map(|(_, cols)| *cols)
        .ok_or_else(err)
}
pub(crate) fn snapshot(table: &str, alias: &str) -> Result<String, String> {
    let cols = columns(table)?;
    let mut args = vec![
        format!("'id',{alias}.id"),
        format!("'user_id',{alias}.user_id"),
    ];
    for col in cols {
        args.push(format!("'{col}',{alias}.{col}"));
    }
    args.push(format!("'created_at',{alias}.created_at"));
    if table == "secure_notes" {
        args.push(format!("'updated_at',{alias}.updated_at"));
    }
    if table=="secure_files" {
        args.push(format!("'__imported_links',json((SELECT json_group_array(json_object('password_id',l.password_id,'note_id',l.note_id,'seal',l.seal,'uuid',e.entity_uuid)) FROM imported_attachment_links l LEFT JOIN sync_entities e ON e.user_id=l.user_id AND ((l.password_id IS NOT NULL AND e.entity_type='passwords' AND e.local_id=l.password_id) OR (l.note_id IS NOT NULL AND e.entity_type='secure_notes' AND e.local_id=l.note_id)) WHERE l.user_id={alias}.user_id AND l.file_id={alias}.id))"));
    }
    args.push(format!("'folder_id',{alias}.folder_id"));
    args.push(format!("'folder_seal',{alias}.folder_seal"));
    args.push("'__root',(SELECT vault_crypto_id FROM crypto_metadata WHERE id=1)".into());
    let snapshot = format!("json_object({})", args.join(","));
    if matches!(
        table,
        "passwords" | "payment_cards" | "autofill_profiles" | "secure_keys"
    ) {
        let mut invalid = cols
            .iter()
            .map(|field| {
                format!(
                    "length(CAST({alias}.{field} AS BLOB))>{}",
                    if *field == "crypto_id" { 36 } else { 90000 }
                )
            })
            .collect::<Vec<_>>();
        invalid.push(format!("length(CAST({alias}.created_at AS BLOB))>128"));
        return Ok(format!(
            "CASE WHEN {} THEN NULL ELSE {snapshot} END",
            invalid.join(" OR ")
        ));
    }
    Ok(snapshot)
}

pub(crate) async fn initialize(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("CREATE TABLE IF NOT EXISTS sync_schema(id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER NOT NULL,space_id TEXT NOT NULL,instance_id TEXT NOT NULL)").execute(&mut *tx).await?;
    sqlx::query("INSERT OR IGNORE INTO sync_schema VALUES(1,1,?,?)")
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(uuid::Uuid::new_v4().to_string())
        .execute(&mut *tx)
        .await?;
    let version: i64 = sqlx::query_scalar("SELECT version FROM sync_schema WHERE id=1")
        .fetch_one(&mut *tx)
        .await?;
    if version != 1 && version != 2 {
        return Err(sqlx::Error::Protocol(
            "Version de journal non prise en charge".into(),
        ));
    }
    for statement in [
        "CREATE TABLE IF NOT EXISTS sync_group_control(id INTEGER PRIMARY KEY CHECK(id=1),ciphertext TEXT)",
        "INSERT OR IGNORE INTO sync_group_control VALUES(1,NULL)",
        "CREATE TABLE IF NOT EXISTS sync_control(id INTEGER PRIMARY KEY CHECK(id=1),applying INTEGER NOT NULL CHECK(applying IN(0,1)))",
        "INSERT OR IGNORE INTO sync_control VALUES(1,0)",
        "CREATE TABLE IF NOT EXISTS sync_entities(entity_uuid TEXT PRIMARY KEY,user_id INTEGER NOT NULL,entity_type TEXT NOT NULL,local_id INTEGER,applied_op TEXT,conflict_reason TEXT,UNIQUE(user_id,entity_type,local_id))",
        "CREATE TABLE IF NOT EXISTS sync_heads(entity_uuid TEXT NOT NULL,op_id TEXT NOT NULL,PRIMARY KEY(entity_uuid,op_id))",
        "CREATE TABLE IF NOT EXISTS sync_content_peers(verifying_key TEXT PRIMARY KEY,enabled INTEGER NOT NULL CHECK(enabled IN(0,1)))",
        "CREATE TABLE IF NOT EXISTS sync_blob_sources(op_id TEXT PRIMARY KEY,source_op TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS sync_runtime(peer TEXT PRIMARY KEY,last_success TEXT,last_error TEXT,remote_pending INTEGER NOT NULL DEFAULT 0,remote_conflicts INTEGER NOT NULL DEFAULT 0)",
        "CREATE TABLE IF NOT EXISTS sync_progress(peer TEXT PRIMARY KEY,instance_id TEXT NOT NULL,seq INTEGER NOT NULL,op_id TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS sync_blob_chunks(op_id TEXT NOT NULL,chunk_index INTEGER NOT NULL,size INTEGER NOT NULL,ciphertext TEXT NOT NULL,PRIMARY KEY(op_id,chunk_index))",
        "CREATE TABLE IF NOT EXISTS sync_incoming(op_id TEXT PRIMARY KEY,peer TEXT NOT NULL,wire_cipher TEXT NOT NULL,complete INTEGER NOT NULL DEFAULT 0)",
    ] { sqlx::query(statement).execute(&mut *tx).await?; }
    let status_cols = sqlx::query("PRAGMA table_info(sync_runtime)")
        .fetch_all(&mut *tx)
        .await?;
    for field in ["remote_pending", "remote_conflicts"] {
        if !status_cols
            .iter()
            .any(|r| r.get::<String, _>("name") == field)
        {
            sqlx::query(&format!(
                "ALTER TABLE sync_runtime ADD COLUMN {field} INTEGER NOT NULL DEFAULT 0"
            ))
            .execute(&mut *tx)
            .await?;
        }
    }
    let cols = sqlx::query("PRAGMA table_info(sync_oplog)")
        .fetch_all(&mut *tx)
        .await?;
    for (name, decl) in [
        ("wire_version", "INTEGER NOT NULL DEFAULT 0"),
        ("space_id", "TEXT NOT NULL DEFAULT ''"),
        ("parents_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("source_snapshot", "TEXT NOT NULL DEFAULT '{}'"),
        ("blob_complete", "INTEGER NOT NULL DEFAULT 1"),
        ("processed", "INTEGER NOT NULL DEFAULT 1"),
    ] {
        if !cols.iter().any(|r| r.get::<String, _>("name") == name) {
            sqlx::query(&format!("ALTER TABLE sync_oplog ADD COLUMN {name} {decl}"))
                .execute(&mut *tx)
                .await?;
        }
    }
    sqlx::query("CREATE INDEX IF NOT EXISTS sync_owner_seq ON sync_oplog(user_id,id)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS sync_object_versions ON sync_oplog(entity_uuid,id)")
        .execute(&mut *tx)
        .await?;
    initialize_folder_journal(&mut tx).await?;
    sqlx::query("CREATE TABLE IF NOT EXISTS sync_folder_migration(version INTEGER PRIMARY KEY)").execute(&mut *tx).await?;
    for (table, cols) in TABLES {
        for (action, alias, kind) in [
            ("INSERT", "NEW", "UPSERT"),
            ("UPDATE", "NEW", "UPSERT"),
            ("DELETE", "OLD", "TOMBSTONE"),
        ] {
            let identity=format!("(SELECT entity_uuid FROM sync_entities WHERE user_id={alias}.user_id AND entity_type='{table}' AND local_id={alias}.id)");
            let valid = match (*table, action) {
                ("secure_files", "INSERT" | "UPDATE") => "length(NEW.filename)>0",
                ("secure_notes", "INSERT" | "UPDATE") => {
                    "length(NEW.encrypted_body)>0 AND length(NEW.encrypted_title)>0"
                }
                _ => "1",
            };
            let changed = if action == "UPDATE" {
                format!("({} OR NEW.folder_id IS NOT OLD.folder_id OR NEW.folder_seal IS NOT OLD.folder_seal OR (NEW.folder_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM sync_folder_migration WHERE version=1)) OR NOT EXISTS(SELECT 1 FROM sync_entities WHERE user_id=NEW.user_id AND entity_type='{table}' AND local_id=NEW.id))",cols.iter().map(|c|format!("NEW.{c} IS NOT OLD.{c}")).collect::<Vec<_>>().join(" OR "))
            } else {
                "1".into()
            };
            let snap = snapshot(table, alias).map_err(sqlx::Error::Protocol)?;
            let snap = if action == "UPDATE" {
                format!("json_set({snap},'$.__folder_changed',CASE WHEN NEW.folder_id IS NOT OLD.folder_id THEN 1 ELSE 0 END)")
            } else { snap };
            let trigger=format!("CREATE TRIGGER IF NOT EXISTS sync_{table}_{action}_v1 AFTER {action} ON {table} WHEN (SELECT applying FROM sync_control WHERE id=1)=0 AND ({valid}) AND {changed} BEGIN
                SELECT CASE WHEN (SELECT count(*) FROM sync_heads WHERE entity_uuid={identity})>1 THEN RAISE(ABORT,'Résolvez le conflit de synchronisation avant de modifier cet objet') END;
                INSERT OR IGNORE INTO sync_entities(entity_uuid,user_id,entity_type,local_id) VALUES(lower(hex(randomblob(16))),{alias}.user_id,'{table}',{alias}.id);
                INSERT INTO sync_oplog(user_id,op_id,entity_type,entity_uuid,op_kind,hlc_timestamp,payload_json,signer_verifying_key,signature_mldsa65,wire_version,space_id,parents_json,source_snapshot)
                  VALUES({alias}.user_id,lower(hex(randomblob(16))),'{table}',{identity},'{kind}',printf('%016x:00000000:local',CAST(strftime('%s','now') AS INTEGER)*1000),{snap},'','',1,(SELECT space_id FROM sync_schema WHERE id=1),COALESCE((SELECT json_group_array(op_id) FROM (SELECT op_id FROM sync_heads WHERE entity_uuid={identity} ORDER BY op_id)),'[]'),{snap});
                DELETE FROM sync_heads WHERE entity_uuid={identity};
                INSERT INTO sync_heads SELECT {identity},op_id FROM sync_oplog WHERE entity_uuid={identity} ORDER BY id DESC LIMIT 1;
                UPDATE sync_entities SET applied_op=(SELECT op_id FROM sync_oplog WHERE entity_uuid={identity} ORDER BY id DESC LIMIT 1),conflict_reason=NULL WHERE entity_uuid={identity};
                END");
            sqlx::query(&format!("DROP TRIGGER IF EXISTS sync_{table}_{action}_v1"))
                .execute(&mut *tx)
                .await?;
            sqlx::query(&trigger).execute(&mut *tx).await?;
        }
        // Idempotent initial inventory, with the same trigger as later writes.
        sqlx::query(&format!("UPDATE {table} SET id=id WHERE NOT EXISTS(SELECT 1 FROM sync_entities WHERE entity_type='{table}' AND user_id={table}.user_id AND local_id={table}.id)")).execute(&mut *tx).await?;
    }
    // Re-publish already-filed records from databases predating folder replication.
    let migrated: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sync_folder_migration WHERE version=1)")
        .fetch_one(&mut *tx).await?;
    if !migrated {
        for (table, _) in TABLES {
            sqlx::query(&format!("UPDATE {table} SET folder_id=folder_id WHERE folder_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM sync_entities e WHERE e.user_id={table}.user_id AND e.entity_type='{table}' AND e.local_id={table}.id AND (SELECT count(*) FROM sync_heads h WHERE h.entity_uuid=e.entity_uuid)>1)"))
                .execute(&mut *tx).await?;
        }
        sqlx::query("INSERT INTO sync_folder_migration VALUES(1)").execute(&mut *tx).await?;
    }
    // Attachment links are finalized after the encrypted note row, in the same tx.
    let note_ids:Vec<(i64,i64)>=sqlx::query_as("SELECT local_id,user_id FROM sync_entities WHERE entity_type='secure_notes' AND local_id IS NOT NULL").fetch_all(&mut *tx).await?;
    for (id, user) in note_ids {
        finish_note(&mut tx, user, id)
            .await
            .map_err(sqlx::Error::Protocol)?;
    }
    tx.commit().await
}

async fn initialize_folder_journal(conn: &mut SqliteConnection) -> Result<(), sqlx::Error> {
    for (action, alias, kind) in [("INSERT","NEW","UPSERT"),("UPDATE","NEW","UPSERT"),("DELETE","OLD","TOMBSTONE")] {
        let changed = if action == "UPDATE" {
            "AND (NEW.sealed_name IS NOT OLD.sealed_name OR NEW.parent_id IS NOT OLD.parent_id OR NOT EXISTS(SELECT 1 FROM sync_entities WHERE entity_uuid=NEW.id))"
        } else { "" };
        let snap = format!("json_object('user_id',{alias}.user_id,'folder_uuid',{alias}.id,'parent_id',{alias}.parent_id,'sealed_name',{alias}.sealed_name,'__root',(SELECT vault_crypto_id FROM crypto_metadata WHERE id=1))");
        let trigger = format!("CREATE TRIGGER sync_vault_folders_{action}_v1 AFTER {action} ON vault_folders
            WHEN (SELECT applying FROM sync_control WHERE id=1)=0 AND {alias}.id<>'default' {changed} BEGIN
            SELECT CASE WHEN (SELECT count(*) FROM sync_heads WHERE entity_uuid={alias}.id)>1 THEN RAISE(ABORT,'Résolvez le conflit de synchronisation avant de modifier ce dossier') END;
            INSERT OR IGNORE INTO sync_entities(entity_uuid,user_id,entity_type) VALUES({alias}.id,{alias}.user_id,'vault_folders');
            SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM sync_entities WHERE entity_uuid={alias}.id AND user_id={alias}.user_id AND entity_type='vault_folders') THEN RAISE(ABORT,'Identité de dossier incohérente') END;
            INSERT INTO sync_oplog(user_id,op_id,entity_type,entity_uuid,op_kind,hlc_timestamp,payload_json,signer_verifying_key,signature_mldsa65,wire_version,space_id,parents_json,source_snapshot)
              VALUES({alias}.user_id,lower(hex(randomblob(16))),'vault_folders',{alias}.id,'{kind}',printf('%016x:00000000:local',CAST(strftime('%s','now') AS INTEGER)*1000),{snap},'','',1,(SELECT space_id FROM sync_schema WHERE id=1),COALESCE((SELECT json_group_array(op_id) FROM (SELECT op_id FROM sync_heads WHERE entity_uuid={alias}.id ORDER BY op_id)),'[]'),{snap});
            DELETE FROM sync_heads WHERE entity_uuid={alias}.id;
            INSERT INTO sync_heads SELECT {alias}.id,op_id FROM sync_oplog WHERE entity_uuid={alias}.id ORDER BY id DESC LIMIT 1;
            UPDATE sync_entities SET applied_op=(SELECT op_id FROM sync_oplog WHERE entity_uuid={alias}.id ORDER BY id DESC LIMIT 1),conflict_reason=NULL WHERE entity_uuid={alias}.id;
            END");
        sqlx::query(&format!("DROP TRIGGER IF EXISTS sync_vault_folders_{action}_v1")).execute(&mut *conn).await?;
        sqlx::query(&trigger).execute(&mut *conn).await?;
    }
    sqlx::query("UPDATE vault_folders SET sealed_name=sealed_name WHERE id<>'default' AND NOT EXISTS(SELECT 1 FROM sync_entities WHERE entity_uuid=vault_folders.id)")
        .execute(conn).await?;
    Ok(())
}

pub(crate) async fn finish_note(
    conn: &mut SqliteConnection,
    user: i64,
    id: i64,
) -> Result<(), String> {
    let file_snapshot = snapshot("secure_files", "f")?;
    let query=format!("UPDATE sync_oplog SET source_snapshot=json_set(source_snapshot,'$.__attachment',json((SELECT {file_snapshot} FROM note_attachments a JOIN secure_files f ON f.id=a.file_id AND f.user_id=a.user_id WHERE a.note_id=? AND a.user_id=?)),'$.__attachment_uuid',(SELECT e.entity_uuid FROM note_attachments a JOIN sync_entities e ON e.local_id=a.file_id AND e.user_id=a.user_id AND e.entity_type='secure_files' WHERE a.note_id=? AND a.user_id=?)),payload_json=source_snapshot WHERE id=(SELECT max(o.id) FROM sync_oplog o JOIN sync_entities e ON e.entity_uuid=o.entity_uuid WHERE e.entity_type='secure_notes' AND e.user_id=? AND e.local_id=? AND o.wire_version=1 AND o.op_id=e.applied_op)");
    sqlx::query(&query)
        .bind(id)
        .bind(user)
        .bind(id)
        .bind(user)
        .bind(user)
        .bind(id)
        .execute(&mut *conn)
        .await
        .map_err(sql)?;
    Ok(())
}

#[derive(sqlx::FromRow)]
pub(crate) struct Pending {
    pub id: i64,
    pub op_id: String,
    pub entity_type: String,
    pub entity_uuid: String,
    pub op_kind: String,
    pub space_id: String,
    pub parents_json: String,
    pub source_snapshot: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WireOp {
    pub version: u8,
    pub space: String,
    pub object: String,
    pub id: String,
    pub table: String,
    pub parents: Vec<String>,
    pub deleted: bool,
    pub wall_ms: u64,
    pub signer: String,
    pub payload: serde_json::Value,
    pub signature: String,
}
pub(crate) fn wipe_json(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(a) => a.iter_mut().for_each(wipe_json),
        serde_json::Value::Object(o) => o.values_mut().for_each(wipe_json),
        _ => {}
    }
}
impl Drop for WireOp {
    fn drop(&mut self) {
        wipe_json(&mut self.payload);
    }
}
impl WireOp {
    pub(crate) fn signing_bytes(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        serde_json::to_vec(&(
            "fluxlock/personnel-sync/1",
            self.version,
            &self.space,
            &self.object,
            &self.id,
            &self.table,
            &self.parents,
            self.deleted,
            self.wall_ms,
            &self.signer,
            &self.payload,
        ))
        .map(Zeroizing::new)
        .map_err(|_| err())
    }
    pub(crate) fn encode(&self) -> Result<Zeroizing<String>, String> {
        serde_json::to_string(self)
            .map(Zeroizing::new)
            .map_err(|_| err())
    }
}
pub(crate) fn seal(text: &str, id: &str, key: &SecureKey) -> Result<String, String> {
    let aad = format!("fluxlock/personnel-sync/local/1/{id}");
    key.use_key(|k| crate::crypto::encrypt_data_with_aad(text, k, aad.as_bytes()))
        .map_err(|_| err())
}
pub(crate) fn open(cipher: &str, id: &str, key: &SecureKey) -> Result<Zeroizing<String>, String> {
    let aad = format!("fluxlock/personnel-sync/local/1/{id}");
    key.use_key(|k| crate::crypto::decrypt_data_with_aad(cipher, k, aad.as_bytes()))
        .map(Zeroizing::new)
        .map_err(|_| err())
}
pub(crate) async fn space(db: &Database) -> Result<String, String> {
    sqlx::query_scalar("SELECT space_id FROM sync_schema WHERE id=1")
        .fetch_one(&db.pool)
        .await
        .map_err(sql)
}
pub(crate) async fn retain_file(db: &Database, path: &str) -> Result<bool, String> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sync_oplog WHERE entity_type='secure_files' AND json_extract(source_snapshot,'$.file_path')=?)").bind(path).fetch_one(&db.pool).await.map_err(sql)
}

#[cfg(test)]
mod tests;

pub(crate) async fn prepare(
    db: &Database,
    key: &SecureKey,
    store: &crate::transfer::trust_store::TrustStore,
    user: i64,
    files: &std::path::Path,
) -> Result<(), String> {
    while prepare_page(db, key, store, user, files).await? != 0 {}
    Ok(())
}
pub(crate) async fn prepare_page(
    db: &Database,
    key: &SecureKey,
    store: &crate::transfer::trust_store::TrustStore,
    user: i64,
    files: &std::path::Path,
) -> Result<usize, String> {
    let signer = store.device_verifying_key_b64()?;
    {
        let rows: Vec<Pending> = sqlx::query_as(
            "SELECT * FROM sync_oplog WHERE user_id=? AND wire_version=1 ORDER BY id LIMIT 64",
        )
        .bind(user)
        .fetch_all(&db.pool)
        .await
        .map_err(sql)?;
        let count = rows.len();
        for row in rows {
            let raw: serde_json::Value = serde_json::from_str(&row.source_snapshot)
                .map_err(|_| format!("{} (instantané {})", err(), row.entity_type))?;
            if raw["user_id"].as_i64() != Some(user) {
                return Err(format!("{} (propriétaire {})", err(), row.entity_type));
            }
            if row.entity_type == "passkeys" && row.op_kind == "TOMBSTONE" {
                let any_replicated: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM sync_oplog WHERE user_id=? AND entity_uuid=? AND wire_version=2)",
                )
                .bind(user)
                .bind(&row.entity_uuid)
                .fetch_one(&db.pool)
                .await
                .map_err(sql)?;
                let any_local_only: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM sync_oplog WHERE user_id=? AND entity_uuid=? AND wire_version=-1)",
                )
                .bind(user)
                .bind(&row.entity_uuid)
                .fetch_one(&db.pool)
                .await
                .map_err(sql)?;
                if any_local_only && !any_replicated {
                    sqlx::query(
                        "UPDATE sync_oplog SET wire_version=-1 WHERE id=? AND wire_version=1",
                    )
                    .bind(row.id)
                    .execute(&db.pool)
                    .await
                    .map_err(sql)?;
                    continue;
                }
            }
            let mut payload = if row.op_kind == "TOMBSTONE" {
                crate::sync_portable::SecretValue(serde_json::Value::Null)
            } else if row.entity_type == "passkeys"
                && raw["private_key"]
                    .as_str()
                    .is_some_and(|s| !s.starts_with("v3:passkey:"))
            {
                // Pre-v3 passkeys require site re-enrollment and are strictly local to this device.
                sqlx::query("UPDATE sync_oplog SET wire_version=-1 WHERE id=? AND wire_version=1")
                    .bind(row.id)
                    .execute(&db.pool)
                    .await
                    .map_err(sql)?;
                continue;
            } else {
                match crate::sync_portable::decode_for_replication(&row.entity_type, &raw, key) {
                    Ok(v) => v,
                    Err(reason)
                        if row.entity_type == "passkeys"
                            && reason == "Passkey propre à cet appareil, non réplicable" =>
                    {
                        sqlx::query(
                            "UPDATE sync_oplog SET wire_version=-1 WHERE id=? AND wire_version=1",
                        )
                        .bind(row.id)
                        .execute(&db.pool)
                        .await
                        .map_err(sql)?;
                        continue;
                    }
                    Err(reason) if reason == err() => {
                        return Err(format!("{} (table {})", err(), row.entity_type));
                    }
                    Err(reason) => return Err(reason),
                }
            };
            if row.entity_type == "secure_files" && row.op_kind != "TOMBSTONE" {
                let root = files.to_owned();
                let source = raw.clone();
                let hash_key = key.use_key(|k| Ok::<_, String>(SecureKey::from_slice(k)))?;
                let cancellation = crate::sync_blobs::CancelWork::new();
                let cancelled = cancellation.0.clone();
                let (hash, size) = tokio::task::spawn_blocking(move || {
                    crate::sync_blobs::native_hash(&source, &hash_key, &root, cancelled)
                })
                .await
                .map_err(|_| err())?
                .map_err(|error| format!("Préparation du document (version locale {}) : {error}", row.id))?;
                if raw["file_size"].as_u64() != Some(size) {
                    // Keep the original snapshot/record and make recovery visible.
                    // A single-version warning is inspectable, not auto-resolvable.
                    sqlx::query("UPDATE sync_entities SET conflict_reason=coalesce(conflict_reason,?) WHERE entity_uuid=? AND user_id=? AND EXISTS(SELECT 1 FROM secure_files f WHERE f.id=sync_entities.local_id AND f.user_id=sync_entities.user_id AND substr(f.filename,1,6)<>'file3:')")
                        .bind("Document ancien : taille historique incohérente. La synchronisation conserve les octets déchiffrés authentifiés et utilise leur taille mesurée. Vérifiez ce document ; le fichier local et son historique sont conservés.")
                        .bind(&row.entity_uuid).bind(user).execute(&db.pool).await.map_err(sql)?;
                }
                // Retain a bounded, encrypted stream before publishing a local file version.
                // Resolutions and subsequent forwarding never depend on an obsolete native row.
                let have: i64 = sqlx::query_scalar(
                    "SELECT coalesce(sum(size),0) FROM sync_blob_chunks WHERE op_id=?",
                )
                .bind(&row.op_id)
                .fetch_one(&db.pool)
                .await
                .map_err(sql)?;
                if have != size as i64 {
                    sqlx::query("DELETE FROM sync_blob_chunks WHERE op_id=?")
                        .bind(&row.op_id)
                        .execute(&db.pool)
                        .await
                        .map_err(sql)?;
                }
                if have != size as i64 && size > 0 {
                    let mut stream = crate::sync_blobs::start(
                        db,
                        &row.op_id,
                        &serde_json::from_str(&row.source_snapshot).map_err(|_| err())?,
                        key,
                        files,
                    )
                    .await?;
                    let mut index = 0;
                    let mut ended = false;
                    while let Some(piece) = stream.rx.recv().await {
                        match piece {
                            crate::sync_blobs::Piece::Data(bytes) => {
                                crate::sync_blobs::save_chunk(db, &row.op_id, index, &bytes, key)
                                    .await?;
                                index += 1;
                            }
                            crate::sync_blobs::Piece::End => {
                                ended = true;
                                break;
                            }
                            crate::sync_blobs::Piece::Error(e) => return Err(e),
                        }
                    }
                    stream.task.await.map_err(|_| err())?;
                    if !ended {
                        return Err(err());
                    }
                }
                crate::sync_blobs::verify(db, &row.op_id, key, size, &hash).await?;
                payload.0["blob_sha256"] = serde_json::json!(hash);
                payload.0["file_size"] = serde_json::json!(size);
                if let Some(links)=crate::imported_attachments::wire_links(&raw,key)? { payload.0["imported_links"]=links; }
            }
            if row.op_kind != "TOMBSTONE" && row.entity_type != "vault_folders" {
                if let Some(folder) = crate::folder_store::sync_membership(&row.entity_type, &raw, key)? {
                    payload.0["folder"] = folder;
                }
            }
            let raw_parents: Vec<String> =
                serde_json::from_str(&row.parents_json).map_err(|_| err())?;
            let mut parents = Vec::with_capacity(raw_parents.len());
            for parent in raw_parents {
                let local_only: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM sync_oplog WHERE user_id=? AND op_id=? AND wire_version=-1)",
                )
                .bind(user)
                .bind(&parent)
                .fetch_one(&db.pool)
                .await
                .map_err(sql)?;
                if !local_only {
                    parents.push(parent);
                }
            }
            let wall: String =
                sqlx::query_scalar("SELECT hlc_timestamp FROM sync_oplog WHERE id=?")
                    .bind(row.id)
                    .fetch_one(&db.pool)
                    .await
                    .map_err(sql)?;
            let wall = u64::from_str_radix(wall.split(':').next().ok_or_else(err)?, 16)
                .map_err(|_| err())?;
            let mut op = WireOp {
                version: 1,
                space: row.space_id.clone(),
                object: row.entity_uuid.clone(),
                id: row.op_id.clone(),
                table: row.entity_type.clone(),
                parents,
                deleted: row.op_kind == "TOMBSTONE",
                wall_ms: wall,
                signer: signer.clone(),
                payload: payload.take(),
                signature: String::new(),
            };
            op.signature = store.sign_registry_sync(&op.signing_bytes()?)?;
            let encoded = op.encode()?;
            if encoded.len() > 8 * 1024 * 1024 {
                return Err("Métadonnées d’objet trop volumineuses pour la synchronisation".into());
            }
            let cipher = seal(&encoded, &op.id, key)?;
            sqlx::query("UPDATE sync_oplog SET payload_json=?,signer_verifying_key=?,signature_mldsa65='sealed',wire_version=2 WHERE id=? AND wire_version=1").bind(cipher).bind(&signer).bind(row.id).execute(&db.pool).await.map_err(sql)?;
        }
        Ok(count)
    }
}
pub(crate) fn verify(
    op: &WireOp,
    store: &crate::transfer::trust_store::TrustStore,
    expected_space: &str,
    authority: Option<&crate::sync_group::Authority>,
) -> Result<(), String> {
    if let Some(authority) = authority {
        if authority.genesis.group != expected_space || !authority.is_member(&op.signer) {
            return Err("Signataire non admis ou révoqué dans le groupe".into());
        }
    }
    if op.version != 1
        || op.space != expected_space
        || !valid_id(&op.space)
        || !valid_id(&op.id)
        || !valid_id(&op.object)
        || op.parents.len() > 64
        || op.parents.iter().any(|p| !valid_id(p) || p == &op.id)
        || op
            .parents
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != op.parents.len()
    {
        return Err(err());
    }
    columns(&op.table)?;
    if op.table == "vault_folders" {
        if !crate::folder_store::valid_folder_uuid(&op.object)
            || (!op.deleted && op.payload["folder_uuid"].as_str() != Some(op.object.as_str())) {
            return Err(err());
        }
    }
    let now = u64::try_from(chrono::Utc::now().timestamp_millis()).map_err(|_| err())?;
    if op.wall_ms > now.saturating_add(crate::transfer::vault_sync::MAX_HLC_DRIFT_MS) {
        return Err("Horloge du pair hors de la fenêtre autorisée".into());
    }
    if op.deleted {
        if !op.payload.is_null() {
            return Err(err());
        }
    } else {
        crate::sync_portable::validate(&op.table, &op.payload)?;
    }
    let bytes = op.signing_bytes()?;
    if authority.is_some() || op.signer == store.device_verifying_key_b64()? {
        use base64::Engine;
        let vk = base64::engine::general_purpose::STANDARD
            .decode(&op.signer)
            .map_err(|_| err())?;
        let sig = base64::engine::general_purpose::STANDARD
            .decode(&op.signature)
            .map_err(|_| err())?;
        if !secure_vault_crypto::verify_ml_dsa(&vk, &bytes, &sig).map_err(|_| err())? {
            return Err(err());
        }
    } else {
        store.verify_registry_sync(&op.signer, &bytes, &op.signature)?;
    }
    Ok(())
}
async fn verify_current(db: &Database, store: &crate::transfer::trust_store::TrustStore, op: &WireOp) -> Result<(), String> {
    let authority = crate::sync_group::load(db, store).await?;
    verify(op, store, &space(db).await?, authority.as_deref())?;
    if authority.is_none() && op.signer != store.device_verifying_key_b64()? {
        authorize_peer(db, store, &op.signer).await?;
    }
    Ok(())
}
pub(crate) async fn read_op(db: &Database, key: &SecureKey, id: &str) -> Result<WireOp, String> {
    let cipher: String =
        sqlx::query_scalar("SELECT payload_json FROM sync_oplog WHERE op_id=? AND wire_version=2")
            .bind(id)
            .fetch_one(&db.pool)
            .await
            .map_err(sql)?;
    serde_json::from_str(&open(&cipher, id, key)?).map_err(|_| err())
}
pub(crate) async fn authorize_peer(
    db: &Database,
    store: &crate::transfer::trust_store::TrustStore,
    peer: &str,
) -> Result<(), String> {
    if !store.is_sync_enabled()
        || !store
            .list_sync_devices()
            .iter()
            .any(|d| d.verifying_key == peer)
    {
        return Err("Appareil retiré ou synchronisation désactivée".into());
    }
    let enabled: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM sync_content_peers WHERE verifying_key=? AND enabled=1)",
    )
    .bind(peer)
    .fetch_one(&db.pool)
    .await
    .map_err(sql)?;
    if !enabled {
        return Err("Synchronisation du contenu non autorisée pour cet appareil".into());
    }
    crate::sync_group::authorize(db, store, peer).await?;
    Ok(())
}
pub(crate) async fn stage(
    db: &Database,
    key: &SecureKey,
    store: &crate::transfer::trust_store::TrustStore,
    user: i64,
    peer: &str,
    op: &WireOp,
) -> Result<u64, String> {
    authorize_peer(db, store, peer).await?;
    verify_current(db, store, op).await?;
    let encoded = op.encode()?;
    if let Some(cipher) = sqlx::query_scalar::<_, String>(
        "SELECT payload_json FROM sync_oplog WHERE op_id=? AND wire_version=2",
    )
    .bind(&op.id)
    .fetch_optional(&db.pool)
    .await
    .map_err(sql)?
    {
        if open(&cipher, &op.id, key)?.as_str() != encoded.as_str() {
            return Err("UUID de version réutilisé avec un autre contenu".into());
        }
        return Ok(u64::MAX);
    }
    let old: Option<(String, String)> =
        sqlx::query_as("SELECT peer,wire_cipher FROM sync_incoming WHERE op_id=?")
            .bind(&op.id)
            .fetch_optional(&db.pool)
            .await
            .map_err(sql)?;
    if let Some((_, cipher)) = old {
        if open(&cipher, &op.id, key)?.as_str() != encoded.as_str() {
            return Err(err());
        }
    } else {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sync_oplog WHERE op_id=?)")
                .bind(&op.id)
                .fetch_one(&db.pool)
                .await
                .map_err(sql)?;
        if exists {
            return Err("Une version locale non préparée porte le même UUID".into());
        }
        sqlx::query("INSERT INTO sync_incoming(op_id,peer,wire_cipher) VALUES(?,?,?)")
            .bind(&op.id)
            .bind(peer)
            .bind(seal(&encoded, &op.id, key)?)
            .execute(&db.pool)
            .await
            .map_err(sql)?;
    }
    let bytes: i64 =
        sqlx::query_scalar("SELECT coalesce(sum(size),0) FROM sync_blob_chunks WHERE op_id=?")
            .bind(&op.id)
            .fetch_one(&db.pool)
            .await
            .map_err(sql)?;
    let _ = user;
    u64::try_from(bytes).map_err(|_| err())
}
pub(crate) async fn promote(
    db: &Database,
    key: &SecureKey,
    store: &crate::transfer::trust_store::TrustStore,
    user: i64,
    peer: &str,
    op: &WireOp,
) -> Result<(), String> {
    authorize_peer(db, store, peer).await?;
    verify_current(db, store, op).await?;
    if !op.deleted && op.table == "secure_files" {
        let size = op.payload["file_size"].as_u64().ok_or_else(err)?;
        let hash = op.payload["blob_sha256"]
            .as_str()
            .filter(|s| s.len() == 64)
            .ok_or_else(err)?;
        if crate::sync_blobs::verify(db, &op.id, key, size, hash)
            .await
            .is_err()
        {
            // Keep the signed descriptor, restart the incomplete blob from zero.
            sqlx::query("DELETE FROM sync_blob_chunks WHERE op_id=? AND EXISTS(SELECT 1 FROM sync_incoming WHERE op_id=?)").bind(&op.id).bind(&op.id).execute(&db.pool).await.map_err(sql)?;
            return Err("Intégrité du fichier reçue invalide ; reprise complète requise".into());
        }
    }
    let cipher = seal(&op.encode()?, &op.id, key)?;
    let mut tx = db.pool.begin().await.map_err(sql)?;
    let other: Option<(i64, String)> =
        sqlx::query_as("SELECT user_id,entity_type FROM sync_entities WHERE entity_uuid=?")
            .bind(&op.object)
            .fetch_optional(&mut *tx)
            .await
            .map_err(sql)?;
    if other.is_some_and(|(u, t)| u != user || t != op.table) {
        return Err(err());
    }
    sqlx::query(
        "INSERT OR IGNORE INTO sync_entities(entity_uuid,user_id,entity_type) VALUES(?,?,?)",
    )
    .bind(&op.object)
    .bind(user)
    .bind(&op.table)
    .execute(&mut *tx)
    .await
    .map_err(sql)?;
    sqlx::query("INSERT OR IGNORE INTO sync_oplog(user_id,op_id,entity_type,entity_uuid,op_kind,hlc_timestamp,payload_json,signer_verifying_key,signature_mldsa65,wire_version,space_id,parents_json,source_snapshot,processed) VALUES(?,?,?,?,?,?,?,?, 'sealed',2,?,?, '{}',0)")
        .bind(user).bind(&op.id).bind(&op.table).bind(&op.object).bind(if op.deleted{"TOMBSTONE"}else{"UPSERT"}).bind(format!("{:016x}:00000000:remote",op.wall_ms)).bind(cipher).bind(&op.signer).bind(&op.space).bind(serde_json::to_string(&op.parents).map_err(|_|err())?).execute(&mut *tx).await.map_err(sql)?;
    sqlx::query("DELETE FROM sync_incoming WHERE op_id=?")
        .bind(&op.id)
        .execute(&mut *tx)
        .await
        .map_err(sql)?;
    tx.commit().await.map_err(sql)
}

pub(crate) async fn apply_value(
    db: &Database,
    conn: &mut SqliteConnection,
    key: &SecureKey,
    user: i64,
    op: &WireOp,
    files: &std::path::Path,
) -> Result<Option<crate::sync_blobs::Prepared>, String> {
    if op.table == "vault_folders" {
        crate::folder_store::sync_apply(conn, key, user, &op.object, (!op.deleted).then_some(&op.payload)).await?;
        return Ok(None);
    }
    // Folder dependencies can arrive in a later journal page. Keep the version
    // pending until its folder is authenticated and present.
    if let Some(folder) = op.payload.get("folder").and_then(serde_json::Value::as_str) {
        let present: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM vault_folders WHERE id=? AND user_id=?)")
            .bind(folder).bind(user).fetch_one(&mut *conn).await.map_err(sql)?;
        if !present { return Err("Dossier de cette fiche en attente de synchronisation".into()); }
    }
    let mapped: Option<i64> = sqlx::query_scalar(
        "SELECT local_id FROM sync_entities WHERE entity_uuid=? AND user_id=? AND entity_type=?",
    )
    .bind(&op.object)
    .bind(user)
    .bind(&op.table)
    .fetch_one(&mut *conn)
    .await
    .map_err(sql)?;
    let id = if let Some(id) = mapped {
        let exists: bool = sqlx::query_scalar(&format!(
            "SELECT EXISTS(SELECT 1 FROM {} WHERE id=? AND user_id=?)",
            op.table
        ))
        .bind(id)
        .bind(user)
        .fetch_one(&mut *conn)
        .await
        .map_err(sql)?;
        if exists {
            Some(id)
        } else {
            None
        }
    } else {
        None
    };
    if op.deleted {
        if let Some(id) = id {
            sqlx::query(&format!(
                "DELETE FROM {} WHERE id=? AND user_id=?",
                op.table
            ))
            .bind(id)
            .bind(user)
            .execute(&mut *conn)
            .await
            .map_err(sql)?;
        }
        return Ok(None);
    }
    let mut file = None;
    let id = match op.table.as_str() {
        "secure_files" => {
            let owners=if let Some(links)=op.payload.get("imported_links") {Some(crate::imported_attachments::resolve_wire(conn,user,links).await?)}else{None};
            let size = op.payload["file_size"].as_u64().ok_or_else(err)?;
            let hash = op.payload["blob_sha256"].as_str().ok_or_else(err)?;
            let prepared =
                crate::sync_blobs::materialize(db, &op.id, key, files, size, hash).await?;
            let path = prepared.path.to_str().ok_or_else(err)?;
            let name = op.payload["filename"].as_str().ok_or_else(err)?;
            let mime = op.payload["mime_type"].as_str();
            let hash = op.payload["integrity_hash"].as_str();
            let id = if let Some(id) = id {
                sqlx::query("UPDATE secure_files SET file_path=?,file_size=?,mime_type=?,integrity_hash=? WHERE id=? AND user_id=?").bind(path).bind(size as i64).bind(mime).bind(hash).bind(id).bind(user).execute(&mut *conn).await.map_err(sql)?;
                id
            } else {
                sqlx::query("INSERT INTO secure_files(user_id,filename,file_path,file_size,mime_type,integrity_hash) VALUES(?,'',?,?,?,?)").bind(user).bind(path).bind(size as i64).bind(mime).bind(hash).execute(&mut *conn).await.map_err(sql)?.last_insert_rowid()
            };
            crate::file_catalog::bind_in_transaction(conn, key, id, user, name).await?;
            if let Some(owners)=owners {
                sqlx::query("DELETE FROM imported_attachment_links WHERE user_id=? AND file_id=?").bind(user).bind(id).execute(&mut *conn).await.map_err(sql)?;
                for owner in owners {crate::imported_attachments::link(conn,key,user,id,owner).await?;}
            }
            file = Some(prepared);
            id
        }
        "secure_notes" => {
            let attachment = if let Some(uuid) = op.payload["attachment"].as_str() {
                let id:Option<i64>=sqlx::query_scalar("SELECT e.local_id FROM sync_entities e JOIN secure_files f ON f.id=e.local_id AND f.user_id=e.user_id WHERE e.entity_uuid=? AND e.user_id=? AND e.entity_type='secure_files'").bind(uuid).bind(user).fetch_optional(&mut *conn).await.map_err(sql)?.flatten();
                Some(id.ok_or("Pièce jointe en attente ou supprimée ; version conservée")?)
            } else {
                None
            };
            crate::commands::notes::sync_write(
                conn,
                key,
                user,
                id,
                op.payload["title"].as_str().ok_or_else(err)?,
                op.payload["body"].as_str().ok_or_else(err)?,
                attachment,
            )
            .await?
        }
        _ => {
            crate::sync_portable::write_simple(conn, &op.table, &op.payload, key, user, id).await?
        }
    };
    if let Some(folder) = op.payload.get("folder") {
        crate::folder_store::assign(conn, key, user, &op.table, id, folder.as_str()).await?;
    }
    sqlx::query("UPDATE sync_entities SET local_id=? WHERE entity_uuid=? AND user_id=?")
        .bind(id)
        .bind(&op.object)
        .bind(user)
        .execute(&mut *conn)
        .await
        .map_err(sql)?;
    Ok(file)
}

pub(crate) async fn apply_ready(
    db: &Database,
    key: &SecureKey,
    store: &crate::transfer::trust_store::TrustStore,
    user: i64,
    files: &std::path::Path,
) -> Result<usize, String> {
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Coffre en lecture seule ; versions reçues conservées en attente".into());
    }
    let mut total = 0;
    crate::identity_store::migrate(db, key, user).await?;
    let mut after = 0i64;
    loop {
        let rows:Vec<(i64,String)>=sqlx::query_as("SELECT id,op_id FROM sync_oplog WHERE user_id=? AND processed=0 AND wire_version=2 AND id>? ORDER BY id LIMIT 256").bind(user).bind(after).fetch_all(&db.pool).await.map_err(sql)?;
        if rows.is_empty() {
            break;
        }
        let mut progress = false;
        for (seq, id) in rows {
            after = seq;
            let op = read_op(db, key, &id).await?;
            verify_current(db, store, &op).await?;
            let mut tx = db.pool.begin().await.map_err(sql)?;
            let mut missing = false;
            for parent in &op.parents {
                let row: Option<(String, i64)> = sqlx::query_as(
                    "SELECT entity_uuid,processed FROM sync_oplog WHERE op_id=? AND user_id=?",
                )
                .bind(parent)
                .bind(user)
                .fetch_optional(&mut *tx)
                .await
                .map_err(sql)?;
                match row {
                    Some((object, 1)) if object == op.object => {}
                    Some((object, _)) if object != op.object => return Err(err()),
                    _ => missing = true,
                }
            }
            if missing {
                continue;
            }
            sqlx::query("UPDATE sync_control SET applying=1 WHERE id=1")
                .execute(&mut *tx)
                .await
                .map_err(sql)?;
            for parent in &op.parents {
                sqlx::query("DELETE FROM sync_heads WHERE entity_uuid=? AND op_id=?")
                    .bind(&op.object)
                    .bind(parent)
                    .execute(&mut *tx)
                    .await
                    .map_err(sql)?;
            }
            sqlx::query("INSERT OR IGNORE INTO sync_heads VALUES(?,?)")
                .bind(&op.object)
                .bind(&op.id)
                .execute(&mut *tx)
                .await
                .map_err(sql)?;
            let count: i64 =
                sqlx::query_scalar("SELECT count(*) FROM sync_heads WHERE entity_uuid=?")
                    .bind(&op.object)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(sql)?;
            let mut prepared = None;
            if count == 1 {
                match apply_value(db, &mut tx, key, user, &op, files).await {
                    Ok(file) => prepared = file,
                    Err(error) => {
                        drop(tx);
                        sqlx::query("UPDATE sync_entities SET conflict_reason=? WHERE entity_uuid=? AND user_id=?").bind(error).bind(&op.object).bind(user).execute(&db.pool).await.map_err(sql)?;
                        continue;
                    }
                }
                sqlx::query("UPDATE sync_entities SET applied_op=?,conflict_reason=NULL WHERE entity_uuid=?").bind(&op.id).bind(&op.object).execute(&mut *tx).await.map_err(sql)?;
            } else {
                sqlx::query("UPDATE sync_entities SET conflict_reason='Versions concurrentes à résoudre' WHERE entity_uuid=?").bind(&op.object).execute(&mut *tx).await.map_err(sql)?;
            }
            sqlx::query("UPDATE sync_oplog SET processed=1 WHERE op_id=?")
                .bind(&op.id)
                .execute(&mut *tx)
                .await
                .map_err(sql)?;
            sqlx::query("UPDATE sync_control SET applying=0 WHERE id=1")
                .execute(&mut *tx)
                .await
                .map_err(sql)?;
            // An uncertain COMMIT keeps only ciphertext, recovered as an orphan if needed.
            if let Some(file) = prepared.as_mut() {
                file.committed = true;
            }
            tx.commit().await.map_err(sql)?;
            total += 1;
            progress = true;
        }
        if progress {
            after = 0;
        }
    }
    Ok(total)
}

// One rule for the UI hint and the authoritative transactional check.
pub(crate) const SPACE_STARTED_QUERY: &str = "SELECT EXISTS(SELECT 1 FROM sync_oplog WHERE wire_version=2) OR EXISTS(SELECT 1 FROM sync_content_peers WHERE enabled=1) OR EXISTS(SELECT 1 FROM sync_schema WHERE version=2)";

#[cfg(test)]
pub(crate) async fn join_space(db: &Database, group: &str) -> Result<(), String> {
    let mut tx = db.pool.begin().await.map_err(sql)?;
    join_space_in_transaction(&mut tx, group).await?;
    tx.commit().await.map_err(sql)
}

/// Adoption and peer consent must be committed by the same caller transaction.
pub(crate) async fn join_space_in_transaction(
    conn: &mut SqliteConnection,
    group: &str,
) -> Result<(), String> {
    if !valid_id(group) {
        return Err("Identifiant de groupe invalide".into());
    }
    let current: String = sqlx::query_scalar("SELECT space_id FROM sync_schema WHERE id=1")
        .fetch_one(&mut *conn)
        .await
        .map_err(sql)?;
    if current == group {
        return Ok(());
    }
    let published: bool = sqlx::query_scalar(SPACE_STARTED_QUERY)
        .fetch_one(&mut *conn).await.map_err(sql)?;
    if published {
        return Err("Ce coffre participe déjà à un groupe. Désactiver un pair ne permet pas de déplacer son historique dans un autre groupe.".into());
    }
    sqlx::query("UPDATE sync_schema SET space_id=?,instance_id=? WHERE id=1")
        .bind(group)
        .bind(uuid::Uuid::new_v4().to_string())
        .execute(&mut *conn)
        .await
        .map_err(sql)?;
    sqlx::query("UPDATE sync_oplog SET space_id=? WHERE wire_version=1")
        .bind(group)
        .execute(&mut *conn)
        .await
        .map_err(sql)?;
    Ok(())
}

pub(crate) async fn resolve(
    db: &Database,
    key: &SecureKey,
    store: &crate::transfer::trust_store::TrustStore,
    user: i64,
    object: &str,
    chosen: &str,
    files: &std::path::Path,
) -> Result<(), String> {
    prepare(db, key, store, user, files).await?;
    let mut tx = db.pool.begin().await.map_err(sql)?;
    let parents:Vec<String>=sqlx::query_scalar("SELECT h.op_id FROM sync_heads h JOIN sync_entities e ON e.entity_uuid=h.entity_uuid WHERE h.entity_uuid=? AND e.user_id=? ORDER BY h.op_id").bind(object).bind(user).fetch_all(&mut *tx).await.map_err(sql)?;
    if parents.len() < 2 || parents.len() > 64 || !parents.iter().any(|id| id == chosen) {
        return Err("Le conflit a changé ; rechargez ses versions".into());
    }
    let cipher:String=sqlx::query_scalar("SELECT payload_json FROM sync_oplog WHERE op_id=? AND user_id=? AND entity_uuid=? AND wire_version=2 AND processed=1").bind(chosen).bind(user).bind(object).fetch_one(&mut *tx).await.map_err(sql)?;
    let mut op: WireOp = serde_json::from_str(&open(&cipher, chosen, key)?).map_err(|_| err())?;
    verify_current(db, store, &op).await?;
    let previous = op.id.clone();
    op.id = uuid::Uuid::new_v4().to_string();
    op.parents = parents;
    op.signer = store.device_verifying_key_b64()?;
    op.wall_ms = u64::try_from(chrono::Utc::now().timestamp_millis()).map_err(|_| err())?;
    op.signature = store.sign_registry_sync(&op.signing_bytes()?)?;
    // File revisions refer to their already verified encrypted chunk history.
    if op.table == "secure_files" && !op.deleted {
        sqlx::query("INSERT INTO sync_blob_sources VALUES(?,?)")
            .bind(&op.id)
            .bind(&previous)
            .execute(&mut *tx)
            .await
            .map_err(sql)?;
    }
    sqlx::query("UPDATE sync_control SET applying=1 WHERE id=1")
        .execute(&mut *tx)
        .await
        .map_err(sql)?;
    // Materialization uses a pooled reader; make the blob alias visible only after commit.
    // For a selected file, use its existing version to reconstruct bytes in this tx.
    let new_id = op.id.clone();
    if op.table == "secure_files" {
        op.id = previous.clone();
    }
    let mut prepared = apply_value(db, &mut tx, key, user, &op, files).await?;
    op.id = new_id;
    let cipher = seal(&op.encode()?, &op.id, key)?;
    sqlx::query("INSERT INTO sync_oplog(user_id,op_id,entity_type,entity_uuid,op_kind,hlc_timestamp,payload_json,signer_verifying_key,signature_mldsa65,wire_version,space_id,parents_json,source_snapshot,processed) VALUES(?,?,?,?,?,?,?,?, 'sealed',2,?,?, '{}',1)")
 .bind(user).bind(&op.id).bind(&op.table).bind(&op.object).bind(if op.deleted{"TOMBSTONE"}else{"UPSERT"}).bind(format!("{:016x}:00000000:local",op.wall_ms)).bind(cipher).bind(&op.signer).bind(&op.space).bind(serde_json::to_string(&op.parents).map_err(|_|err())?).execute(&mut *tx).await.map_err(sql)?;
    sqlx::query("DELETE FROM sync_heads WHERE entity_uuid=?")
        .bind(object)
        .execute(&mut *tx)
        .await
        .map_err(sql)?;
    sqlx::query("INSERT INTO sync_heads VALUES(?,?)")
        .bind(object)
        .bind(&op.id)
        .execute(&mut *tx)
        .await
        .map_err(sql)?;
    sqlx::query("UPDATE sync_entities SET applied_op=?,conflict_reason=NULL WHERE entity_uuid=? AND user_id=?").bind(&op.id).bind(object).bind(user).execute(&mut *tx).await.map_err(sql)?;
    sqlx::query("UPDATE sync_control SET applying=0 WHERE id=1")
        .execute(&mut *tx)
        .await
        .map_err(sql)?;
    if let Some(file) = prepared.as_mut() {
        file.committed = true;
    }
    tx.commit().await.map_err(sql)
}
