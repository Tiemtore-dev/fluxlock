//! Vault-local organization. Folder names and their parent binding are sealed
//! with the existing record AEAD; all membership changes are transactional.
use crate::{database::Database, record_crypto::Binding, secure_key::SecureKey, AppState};
use serde::{Deserialize, Serialize};
use sqlx::{SqliteConnection, SqlitePool};
use std::collections::{HashMap, HashSet};
use tauri::State;
use zeroize::Zeroizing;

const MAX_FOLDERS: usize = 10_000;
const MAX_DEPTH: usize = 32;
const MAX_NAME: usize = 256;
pub(crate) const DEFAULT_FOLDER: &str = "default";
const DEFAULT_NAME: &str = "Par défaut";

fn sql(_: sqlx::Error) -> String {
    "Organisation du coffre indisponible".into()
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Folder {
    pub id: String,
    pub parent_id: Option<String>,
    pub name: String,
}

#[derive(Serialize)]
pub struct FolderMember {
    pub kind: String,
    pub id: i64,
    pub folder_id: Option<String>,
    pub title: Option<String>,
}

#[derive(Serialize)]
pub struct FolderOverview {
    pub folders: Vec<Folder>,
    pub members: Vec<FolderMember>,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum FolderAction {
    Create {
        name: String,
        parent_id: Option<String>,
    },
    Edit {
        id: String,
        name: String,
        parent_id: Option<String>,
    },
    Delete {
        id: String,
    },
    Assign {
        kind: String,
        id: i64,
        folder_id: Option<String>,
    },
}

pub(crate) async fn initialize(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS vault_folders (
        id TEXT PRIMARY KEY NOT NULL, user_id INTEGER NOT NULL,
        parent_id TEXT REFERENCES vault_folders(id) ON DELETE RESTRICT,
        sealed_name TEXT NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )",
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT OR IGNORE INTO vault_folders(id,user_id,parent_id,sealed_name) SELECT 'default',id,NULL,'' FROM users")
        .execute(&mut *tx).await?;
    for (table, _) in crate::sync_journal::TABLES {
        let columns: Vec<(i64, String, String, i64, Option<String>, i64)> =
            sqlx::query_as(&format!("PRAGMA table_info({table})"))
                .fetch_all(&mut *tx)
                .await?;
        if !columns.iter().any(|(_, name, ..)| name == "folder_id") {
            sqlx::query(&format!("ALTER TABLE {table} ADD COLUMN folder_id TEXT REFERENCES vault_folders(id) ON DELETE SET NULL"))
                .execute(&mut *tx).await?;
        }
        if !columns.iter().any(|(_, name, ..)| name == "folder_seal") {
            sqlx::query(&format!("ALTER TABLE {table} ADD COLUMN folder_seal TEXT"))
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query(&format!(
            "CREATE INDEX IF NOT EXISTS {table}_folder ON {table}(user_id,folder_id)"
        ))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

/// A newly created single-owner vault gets its system folder in the same
/// transaction as the account. NULL in a record's folder_id represents this
/// folder, including legacy rows and creation paths that have no folder choice.
pub(crate) async fn create_default(
    conn: &mut SqliteConnection,
    user: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO vault_folders(id,user_id,parent_id,sealed_name) VALUES('default',?,NULL,'')",
    )
    .bind(user)
    .execute(conn)
    .await?;
    Ok(())
}

fn validate_name(name: &str) -> Result<(), String> {
    if name.trim().is_empty() || name.len() > MAX_NAME || name.chars().any(char::is_control) {
        return Err("Nom de dossier invalide (256 octets maximum)".into());
    }
    Ok(())
}

fn validate_tree(folders: &[Folder]) -> Result<(), String> {
    if folders.len() > MAX_FOLDERS {
        return Err("Nombre maximal de dossiers atteint".into());
    }
    let by_id: HashMap<_, _> = folders
        .iter()
        .map(|folder| (folder.id.as_str(), folder))
        .collect();
    let mut siblings = HashSet::new();
    for folder in folders {
        validate_name(&folder.name)?;
        if !siblings.insert((folder.parent_id.as_deref(), folder.name.as_str())) {
            return Err("Deux dossiers portent le même nom dans ce dossier parent".into());
        }
        let mut parent = folder.parent_id.as_deref();
        let mut depth = 1;
        while let Some(id) = parent {
            if depth >= MAX_DEPTH || id == folder.id {
                return Err("Arborescence cyclique ou trop profonde".into());
            }
            parent = by_id
                .get(id)
                .ok_or("Dossier parent introuvable")?
                .parent_id
                .as_deref();
            depth += 1;
        }
    }
    Ok(())
}

pub(crate) async fn load(
    conn: &mut SqliteConnection,
    key: &SecureKey,
    user: i64,
) -> Result<Vec<Folder>, String> {
    let (root, _) = crate::record_crypto::metadata(conn).await?;
    let rows: Vec<(String, Option<String>, String)> = sqlx::query_as(
        "SELECT id,parent_id,sealed_name FROM vault_folders WHERE user_id=? LIMIT 10001",
    )
    .bind(user)
    .fetch_all(&mut *conn)
    .await
    .map_err(sql)?;
    let mut folders = Vec::with_capacity(rows.len());
    for (id, parent_id, sealed) in rows {
        if id == DEFAULT_FOLDER {
            if parent_id.is_some() || !sealed.is_empty() {
                return Err("Dossier système altéré".into());
            }
            folders.push(Folder {
                id,
                parent_id,
                name: DEFAULT_NAME.into(),
            });
            continue;
        }
        let binding = Binding {
            vault: &root,
            object: &id,
            user,
            table: "vault_folders",
        };
        let clear = binding.decrypt(&sealed, "name", key)?;
        let (name, authenticated_parent): (String, Option<String>) =
            serde_json::from_str(&clear).map_err(|_| "Dossier altéré")?;
        if parent_id != authenticated_parent {
            return Err("Dossier altéré".into());
        }
        folders.push(Folder {
            id,
            parent_id,
            name,
        });
    }
    if !folders.iter().any(|folder| folder.id == DEFAULT_FOLDER) {
        return Err("Dossier système absent".into());
    }
    validate_tree(&folders)?;
    Ok(folders)
}

async fn save(
    conn: &mut SqliteConnection,
    key: &SecureKey,
    user: i64,
    folder: &Folder,
) -> Result<(), String> {
    let (root, _) = crate::record_crypto::metadata(conn).await?;
    let binding = Binding {
        vault: &root,
        object: &folder.id,
        user,
        table: "vault_folders",
    };
    let clear = Zeroizing::new(
        serde_json::to_string(&(&folder.name, &folder.parent_id))
            .map_err(|_| "Dossier invalide")?,
    );
    let sealed = binding.encrypt(&clear, "name", key)?;
    // An outer INSERT ... ON CONFLICT can override conflict handling in SQLite
    // triggers. Use a real UPDATE for existing folders so the journal's
    // INSERT OR IGNORE remains idempotent on locally edited remote folders.
    let updated =
        sqlx::query("UPDATE vault_folders SET parent_id=?,sealed_name=? WHERE id=? AND user_id=?")
            .bind(&folder.parent_id)
            .bind(&sealed)
            .bind(&folder.id)
            .bind(user)
            .execute(&mut *conn)
            .await
            .map_err(sql)?;
    if updated.rows_affected() == 0 {
        sqlx::query("INSERT INTO vault_folders(id,user_id,parent_id,sealed_name) VALUES(?,?,?,?)")
            .bind(&folder.id)
            .bind(user)
            .bind(&folder.parent_id)
            .bind(sealed)
            .execute(&mut *conn)
            .await
            .map_err(sql)?;
    }
    Ok(())
}

pub(crate) fn table(kind: &str) -> Result<&'static str, String> {
    crate::sync_journal::TABLES
        .iter()
        .find(|(table, _)| *table == kind)
        .map(|(table, _)| *table)
        .ok_or_else(|| "Type de fiche invalide".into())
}

pub(crate) async fn assign(
    conn: &mut SqliteConnection,
    key: &SecureKey,
    user: i64,
    kind: &str,
    id: i64,
    folder: Option<&str>,
) -> Result<(), String> {
    let table = table(kind)?;
    let folder = folder.filter(|folder| *folder != DEFAULT_FOLDER);
    if let Some(folder) = folder {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM vault_folders WHERE id=? AND user_id=?)",
        )
        .bind(folder)
        .bind(user)
        .fetch_one(&mut *conn)
        .await
        .map_err(sql)?;
        if !exists {
            return Err("Dossier introuvable".into());
        }
    }
    let (root, _) = crate::record_crypto::metadata(conn).await?;
    let seal = folder
        .map(|folder| {
            let binding = Binding {
                vault: &root,
                object: folder,
                user,
                table,
            };
            binding.encrypt(&id.to_string(), "folder_member", key)
        })
        .transpose()?;
    let result = sqlx::query(&format!(
        "UPDATE {table} SET folder_id=?,folder_seal=? WHERE id=? AND user_id=?"
    ))
    .bind(folder)
    .bind(seal)
    .bind(id)
    .bind(user)
    .execute(&mut *conn)
    .await
    .map_err(sql)?;
    if result.rows_affected() != 1 {
        return Err("Fiche introuvable".into());
    }
    if table == "secure_notes" {
        let applying: i64 = sqlx::query_scalar("SELECT applying FROM sync_control WHERE id=1")
            .fetch_one(&mut *conn)
            .await
            .map_err(sql)?;
        if applying == 0 {
            crate::sync_journal::finish_note(conn, user, id).await?;
        }
    }
    Ok(())
}

fn verify_member(
    root: &str,
    key: &SecureKey,
    user: i64,
    table: &str,
    id: i64,
    folder: Option<&str>,
    seal: Option<&str>,
) -> Result<(), String> {
    match (folder, seal) {
        (None, None) => Ok(()),
        (Some(folder), Some(seal)) => {
            let binding = Binding {
                vault: root,
                object: folder,
                user,
                table,
            };
            if binding.decrypt(seal, "folder_member", key)?.as_str() != id.to_string() {
                return Err("Rattachement de dossier altéré".into());
            }
            Ok(())
        }
        _ => Err("Rattachement de dossier altéré".into()),
    }
}

/// Decode only authenticated organization metadata captured by the change journal.
pub(crate) fn sync_membership(
    table: &str,
    raw: &serde_json::Value,
    key: &SecureKey,
) -> Result<Option<serde_json::Value>, String> {
    let Some(folder_value) = raw.get("folder_id") else {
        return Ok(None);
    };
    let folder = folder_value.as_str();
    let seal = raw["folder_seal"].as_str();
    if !raw["folder_seal"].is_null() && seal.is_none() {
        return Err("Rattachement de dossier invalide".into());
    }
    if !folder_value.is_null() && folder.is_none() {
        return Err("Rattachement de dossier invalide".into());
    }
    verify_member(
        raw["__root"].as_str().ok_or("Coffre invalide")?,
        key,
        raw["user_id"].as_i64().ok_or("Propriétaire invalide")?,
        table,
        raw["id"].as_i64().ok_or("Fiche invalide")?,
        folder,
        seal,
    )?;
    if folder.is_some() || raw["__folder_changed"].as_i64() == Some(1) {
        return Ok(Some(folder_value.clone()));
    }
    Ok(None)
}

pub(crate) fn sync_plain(
    raw: &serde_json::Value,
    key: &SecureKey,
) -> Result<serde_json::Value, String> {
    let id = raw["folder_uuid"].as_str().ok_or("Dossier invalide")?;
    let root = raw["__root"].as_str().ok_or("Coffre invalide")?;
    let user = raw["user_id"].as_i64().ok_or("Propriétaire invalide")?;
    let binding = Binding {
        vault: root,
        object: id,
        user,
        table: "vault_folders",
    };
    let clear = binding.decrypt(
        raw["sealed_name"].as_str().ok_or("Dossier invalide")?,
        "name",
        key,
    )?;
    let (name, parent): (String, Option<String>) =
        serde_json::from_str(&clear).map_err(|_| "Dossier altéré")?;
    if raw["parent_id"].as_str() != parent.as_deref() {
        return Err("Parent de dossier altéré".into());
    }
    let value = serde_json::json!({"folder_uuid":id,"name":name,"parent_id":parent});
    sync_validate(&value)?;
    Ok(value)
}

pub(crate) fn sync_validate(value: &serde_json::Value) -> Result<(), String> {
    let object = value.as_object().ok_or("Dossier invalide")?;
    if object.len() != 3 || !object.contains_key("parent_id") {
        return Err("Dossier invalide".into());
    }
    let id = value["folder_uuid"]
        .as_str()
        .ok_or("Identité de dossier invalide")?;
    if !valid_folder_uuid(id) {
        return Err("Identité de dossier invalide".into());
    }
    validate_name(value["name"].as_str().ok_or("Nom de dossier invalide")?)?;
    if !value["parent_id"].is_null() {
        let parent = value["parent_id"]
            .as_str()
            .ok_or("Parent de dossier invalide")?;
        if parent == id || (parent != DEFAULT_FOLDER && !valid_folder_uuid(parent)) {
            return Err("Parent de dossier invalide".into());
        }
    }
    Ok(())
}

pub(crate) fn valid_folder_uuid(id: &str) -> bool {
    uuid::Uuid::parse_str(id)
        .is_ok_and(|uuid| uuid.get_version_num() == 4 && uuid.to_string() == id)
}

pub(crate) async fn sync_apply(
    conn: &mut SqliteConnection,
    key: &SecureKey,
    user: i64,
    id: &str,
    value: Option<&serde_json::Value>,
) -> Result<(), String> {
    if !valid_folder_uuid(id) {
        return Err("Identité de dossier invalide".into());
    }
    let mut folders = load(conn, key, user).await?;
    if let Some(value) = value {
        sync_validate(value)?;
        if value["folder_uuid"].as_str() != Some(id) {
            return Err("Identité de dossier altérée".into());
        }
        let folder = Folder {
            id: id.into(),
            name: value["name"].as_str().ok_or("Nom invalide")?.into(),
            parent_id: value["parent_id"].as_str().map(str::to_owned),
        };
        folders.retain(|f| f.id != id);
        folders.push(folder.clone());
        validate_tree(&folders)?;
        save(conn, key, user, &folder).await
    } else if folders.iter().any(|f| f.id == id) {
        change(conn, key, user, FolderAction::Delete { id: id.into() }).await
    } else {
        Ok(())
    }
}

pub(crate) async fn membership(
    conn: &mut SqliteConnection,
    key: &SecureKey,
    user: i64,
    kind: &str,
    id: i64,
) -> Result<Option<String>, String> {
    let table = table(kind)?;
    let (root, _) = crate::record_crypto::metadata(conn).await?;
    let (folder, seal): (Option<String>, Option<String>) = sqlx::query_as(&format!(
        "SELECT folder_id,folder_seal FROM {table} WHERE id=? AND user_id=?"
    ))
    .bind(id)
    .bind(user)
    .fetch_one(conn)
    .await
    .map_err(sql)?;
    verify_member(
        &root,
        key,
        user,
        table,
        id,
        folder.as_deref(),
        seal.as_deref(),
    )?;
    Ok(folder)
}

pub(crate) fn validate_path(parts: &[&str]) -> Result<(), String> {
    if parts.len() > MAX_DEPTH {
        return Err("Chemin de dossier trop profond".into());
    }
    for part in parts {
        validate_name(part)?;
    }
    Ok(())
}

pub(crate) async fn ensure_path(
    conn: &mut SqliteConnection,
    key: &SecureKey,
    user: i64,
    parts: &[&str],
) -> Result<Option<String>, String> {
    validate_path(parts)?;
    let mut folders = load(conn, key, user).await?;
    ensure_path_cached(conn, key, user, parts, &mut folders).await
}

pub(crate) async fn ensure_path_cached(
    conn: &mut SqliteConnection,
    key: &SecureKey,
    user: i64,
    parts: &[&str],
    folders: &mut Vec<Folder>,
) -> Result<Option<String>, String> {
    validate_path(parts)?;
    let mut parent = None;
    for part in parts {
        if let Some(folder) = folders
            .iter()
            .find(|f| f.parent_id == parent && f.name == *part)
        {
            parent = Some(folder.id.clone());
        } else {
            if folders.len() >= MAX_FOLDERS {
                return Err("Nombre maximal de dossiers atteint".into());
            }
            let folder = Folder {
                id: uuid::Uuid::new_v4().to_string(),
                parent_id: parent,
                name: (*part).to_owned(),
            };
            save(conn, key, user, &folder).await?;
            parent = Some(folder.id.clone());
            folders.push(folder);
        }
    }
    Ok(parent)
}

pub(crate) async fn password_paths(
    db: &Database,
    key: &SecureKey,
    user: i64,
) -> Result<HashMap<i64, String>, String> {
    let mut tx = db.pool.begin().await.map_err(sql)?;
    let folders = load(&mut tx, key, user).await?;
    let by_id: HashMap<_, _> = folders.iter().map(|f| (f.id.as_str(), f)).collect();
    let (root, _) = crate::record_crypto::metadata(&mut tx).await?;
    let rows: Vec<(i64, Option<String>, Option<String>)> = sqlx::query_as("SELECT id,folder_id,folder_seal FROM passwords WHERE user_id=? AND (folder_id IS NOT NULL OR folder_seal IS NOT NULL)")
        .bind(user).fetch_all(&mut *tx).await.map_err(sql)?;
    let mut paths = HashMap::new();
    for (id, folder, seal) in rows {
        verify_member(
            &root,
            key,
            user,
            "passwords",
            id,
            folder.as_deref(),
            seal.as_deref(),
        )?;
        let mut parent = folder.as_deref();
        let mut path = Vec::new();
        while let Some(id) = parent {
            let folder = by_id.get(id).ok_or("Dossier introuvable")?;
            path.push(folder.name.as_str());
            parent = folder.parent_id.as_deref();
        }
        path.reverse();
        paths.insert(
            id,
            serde_json::to_string(&path).map_err(|_| "Dossier invalide")?,
        );
    }
    tx.commit().await.map_err(sql)?;
    Ok(paths)
}

pub(crate) async fn validate_restored(
    db: &Database,
    key: &SecureKey,
    user: i64,
) -> Result<(), String> {
    let mut conn = db.pool.acquire().await.map_err(sql)?;
    let (root, _) = crate::record_crypto::metadata(&mut conn).await?;
    load(&mut conn, key, user).await?;
    let foreign: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM vault_folders WHERE user_id<>?)")
            .bind(user)
            .fetch_one(&mut *conn)
            .await
            .map_err(sql)?;
    if foreign {
        return Err("Propriétaire de dossier invalide".into());
    }
    for (table, _) in crate::sync_journal::TABLES {
        let invalid: bool = sqlx::query_scalar(&format!("SELECT EXISTS(SELECT 1 FROM {table} t LEFT JOIN vault_folders f ON t.folder_id=f.id AND t.user_id=f.user_id WHERE t.folder_id IS NOT NULL AND f.id IS NULL)"))
            .fetch_one(&mut *conn).await.map_err(sql)?;
        if invalid {
            return Err("Rattachement de dossier invalide".into());
        }
        let rows: Vec<(i64, Option<String>, Option<String>)> = sqlx::query_as(&format!("SELECT id,folder_id,folder_seal FROM {table} WHERE user_id=? AND (folder_id IS NOT NULL OR folder_seal IS NOT NULL)"))
            .bind(user).fetch_all(&mut *conn).await.map_err(sql)?;
        for (id, folder, seal) in rows {
            verify_member(
                &root,
                key,
                user,
                table,
                id,
                folder.as_deref(),
                seal.as_deref(),
            )?;
        }
    }
    Ok(())
}

/// Source hierarchy is rebuilt using destination identities and destination AEAD.
/// Empty folders are included; paths already present in the destination are reused.
pub(crate) async fn merge_tree(
    source: &Database,
    source_key: &SecureKey,
    source_user: i64,
    conn: &mut SqliteConnection,
    key: &SecureKey,
    user: i64,
) -> Result<HashMap<String, String>, String> {
    let mut source_conn = source.pool.acquire().await.map_err(sql)?;
    let mut pending = load(&mut source_conn, source_key, source_user).await?;
    let mut dest = load(conn, key, user).await?;
    let mut mapping = HashMap::<String, String>::new();
    while !pending.is_empty() {
        let before = pending.len();
        let mut next = Vec::new();
        for folder in pending {
            let parent = match folder.parent_id.as_ref() {
                Some(id) => match mapping.get(id) {
                    Some(id) => Some(id.clone()),
                    None => {
                        next.push(folder);
                        continue;
                    }
                },
                None => None,
            };
            let id = if let Some(existing) = dest
                .iter()
                .find(|f| f.parent_id == parent && f.name == folder.name)
            {
                existing.id.clone()
            } else {
                let new = Folder {
                    id: uuid::Uuid::new_v4().to_string(),
                    parent_id: parent,
                    name: folder.name.clone(),
                };
                if dest.len() >= MAX_FOLDERS {
                    return Err("Nombre maximal de dossiers atteint".into());
                }
                save(conn, key, user, &new).await?;
                let id = new.id.clone();
                dest.push(new);
                id
            };
            mapping.insert(folder.id, id);
        }
        if next.len() == before {
            return Err("Arborescence source invalide".into());
        }
        pending = next;
    }
    Ok(mapping)
}

pub(crate) async fn merge_membership(
    source: &Database,
    source_key: &SecureKey,
    source_user: i64,
    source_id: i64,
    conn: &mut SqliteConnection,
    key: &SecureKey,
    user: i64,
    target_id: i64,
    kind: &str,
    mapping: &HashMap<String, String>,
) -> Result<(), String> {
    let mut source_conn = source.pool.acquire().await.map_err(sql)?;
    if let Some(id) = membership(&mut source_conn, source_key, source_user, kind, source_id).await?
    {
        let target = mapping.get(&id).ok_or("Dossier source absent")?;
        // Preserve the destination's organization when a duplicate is already filed.
        if membership(conn, key, user, kind, target_id)
            .await?
            .is_none()
        {
            assign(conn, key, user, kind, target_id, Some(target)).await?;
        }
    }
    Ok(())
}

async fn change(
    conn: &mut SqliteConnection,
    key: &SecureKey,
    user: i64,
    action: FolderAction,
) -> Result<(), String> {
    let mut folders = load(conn, key, user).await?;
    match action {
        FolderAction::Create { name, parent_id } => {
            let folder = Folder {
                id: uuid::Uuid::new_v4().to_string(),
                parent_id,
                name,
            };
            folders.push(folder.clone());
            validate_tree(&folders)?;
            save(conn, key, user, &folder).await?;
        }
        FolderAction::Edit {
            id,
            name,
            parent_id,
        } => {
            if id == DEFAULT_FOLDER {
                return Err("Le dossier par défaut est protégé".into());
            }
            let folder = folders
                .iter_mut()
                .find(|f| f.id == id)
                .ok_or("Dossier introuvable")?;
            folder.name = name;
            folder.parent_id = parent_id;
            let updated = folder.clone();
            validate_tree(&folders)?;
            save(conn, key, user, &updated).await?;
        }
        FolderAction::Delete { id } => {
            if id == DEFAULT_FOLDER {
                return Err("Le dossier par défaut est protégé".into());
            }
            if folders.iter().any(|f| f.parent_id.as_deref() == Some(&id)) {
                return Err("Déplacez d'abord les sous-dossiers".into());
            }
            for (table, _) in crate::sync_journal::TABLES {
                let occupied: bool = sqlx::query_scalar(&format!(
                    "SELECT EXISTS(SELECT 1 FROM {table} WHERE folder_id=? AND user_id=?)"
                ))
                .bind(&id)
                .bind(user)
                .fetch_one(&mut *conn)
                .await
                .map_err(sql)?;
                if occupied {
                    return Err("Déplacez d'abord les fiches du dossier".into());
                }
            }
            let result = sqlx::query("DELETE FROM vault_folders WHERE id=? AND user_id=?")
                .bind(&id)
                .bind(user)
                .execute(&mut *conn)
                .await
                .map_err(sql)?;
            if result.rows_affected() != 1 {
                return Err("Dossier introuvable".into());
            }
        }
        FolderAction::Assign {
            kind,
            id,
            folder_id,
        } => {
            assign(conn, key, user, &kind, id, folder_id.as_deref()).await?;
        }
    }
    Ok(())
}

#[tauri::command]
pub async fn list_vault_folders(
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<FolderOverview, String> {
    let _lifecycle = crate::vault::access(state.inner(), &context).await?;
    let user = crate::validate_session(state.inner()).await?;
    let key = crate::get_or_fetch_vault_key(state.inner(), user).await?;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    let mut tx = db.pool.begin().await.map_err(sql)?;
    let folders = load(&mut tx, &key, user).await?;
    let (root, _) = crate::record_crypto::metadata(&mut tx).await?;
    let valid: HashSet<_> = folders.iter().map(|f| f.id.as_str()).collect();
    let mut members = Vec::new();
    for (table, _) in crate::sync_journal::TABLES {
        let rows: Vec<(i64, Option<String>, Option<String>)> = sqlx::query_as(&format!(
            "SELECT id,folder_id,folder_seal FROM {table} WHERE user_id=? ORDER BY id"
        ))
        .bind(user)
        .fetch_all(&mut *tx)
        .await
        .map_err(sql)?;
        for (id, folder_id, seal) in rows {
            verify_member(
                &root,
                &key,
                user,
                table,
                id,
                folder_id.as_deref(),
                seal.as_deref(),
            )?;
            if folder_id.as_deref().is_some_and(|id| !valid.contains(id)) {
                return Err("Rattachement de dossier invalide".into());
            }
            let title = if *table == "totp_entries" {
                let (issuer, account): (String, String) = sqlx::query_as(
                    "SELECT issuer,account FROM totp_entries WHERE id=? AND user_id=?",
                )
                .bind(id)
                .bind(user)
                .fetch_one(&mut *tx)
                .await
                .map_err(sql)?;
                let issuer =
                    crate::crypto::decrypt_field_secure(&issuer, &key, user, table, "issuer")
                        .map_err(|_| "Émetteur OTP altéré")?;
                let account =
                    crate::crypto::decrypt_field_secure(&account, &key, user, table, "account")
                        .map_err(|_| "Compte OTP altéré")?;
                Some(format!("{issuer} · {account}"))
            } else {
                None
            };
            members.push(FolderMember {
                kind: (*table).into(),
                id,
                folder_id: Some(folder_id.unwrap_or_else(|| DEFAULT_FOLDER.into())),
                title,
            });
        }
    }
    tx.commit().await.map_err(sql)?;
    Ok(FolderOverview { folders, members })
}

#[tauri::command]
pub async fn change_vault_folder(
    request: FolderAction,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<(), String> {
    let _lifecycle = crate::vault::access(state.inner(), &context).await?;
    let user = crate::validate_session(state.inner()).await?;
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Coffre en lecture seule".into());
    }
    let key = crate::get_or_fetch_vault_key(state.inner(), user).await?;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or("Coffre indisponible")?;
    let mut tx = db.pool.begin().await.map_err(sql)?;
    change(&mut tx, &key, user, request).await?;
    tx.commit().await.map_err(sql)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn folder_tree_rejects_cycles_tampering_and_nonempty_deletion() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::new(&dir.path().join("vault.db")).await.unwrap();
        db.initialize().await.unwrap();
        let user = db
            .create_user("fixture", "fixture@example.test", "hash", "salt")
            .await
            .unwrap();
        let key = SecureKey::from_slice(&[23; 32]);
        let mut tx = db.pool.begin().await.unwrap();
        let leaf = ensure_path(&mut tx, &key, user, &["Privé", "Finance"])
            .await
            .unwrap()
            .unwrap();
        let parent = load(&mut tx, &key, user)
            .await
            .unwrap()
            .into_iter()
            .find(|f| f.name == "Privé")
            .unwrap();
        assert!(change(
            &mut tx,
            &key,
            user,
            FolderAction::Edit {
                id: parent.id.clone(),
                name: parent.name,
                parent_id: Some(leaf.clone())
            }
        )
        .await
        .is_err());
        let record = crate::password_store::insert_in(
            &mut tx,
            &key,
            user,
            &crate::CreatePasswordRequest {
                title: "fixture".into(),
                username: None,
                password: "synthetic".into(),
                url: None,
                notes: None,
                category: None,
                totp_secret: None,
            },
        )
        .await
        .unwrap();
        assign(&mut tx, &key, user, "passwords", record, Some(&leaf))
            .await
            .unwrap();
        assert!(change(
            &mut tx,
            &key,
            user,
            FolderAction::Delete { id: leaf.clone() }
        )
        .await
        .is_err());
        assert!(
            assign(&mut tx, &key, user, "passwords", record, Some("wrong"))
                .await
                .is_err()
        );
        tx.commit().await.unwrap();
        validate_restored(&db, &key, user).await.unwrap();
        let stored: String = sqlx::query_scalar("SELECT sealed_name FROM vault_folders WHERE id=?")
            .bind(&leaf)
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert!(!stored.contains("Finance"));
        assert!(
            validate_restored(&db, &SecureKey::from_slice(&[24; 32]), user)
                .await
                .is_err()
        );
        sqlx::query("UPDATE passwords SET folder_id=? WHERE id=?")
            .bind(&parent.id)
            .bind(record)
            .execute(&db.pool)
            .await
            .unwrap();
        assert!(validate_restored(&db, &key, user).await.is_err());
        sqlx::query("UPDATE passwords SET folder_id=? WHERE id=?")
            .bind(&leaf)
            .bind(record)
            .execute(&db.pool)
            .await
            .unwrap();
        let mut tx = db.pool.begin().await.unwrap();
        assign(&mut tx, &key, user, "passwords", record, None)
            .await
            .unwrap();
        change(&mut tx, &key, user, FolderAction::Delete { id: leaf })
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert!(db.get_password(record, user).await.unwrap().is_some());
    }
}
