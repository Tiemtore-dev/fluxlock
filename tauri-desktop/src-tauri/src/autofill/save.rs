//! Native-only save review. Modern records expose only metadata here.
//! The existing legacy migration may decrypt legacy records before this review.
use super::*;
pub(super) struct SaveCandidate {
    pub handle: String,
    pub title: String,
    pub hint: String,
    id: i64,
    stamp: String,
}
impl Drop for SaveCandidate {
    fn drop(&mut self) {
        self.title.zeroize();
        self.hint.zeroize();
    }
}
fn save_stamp(row: &crate::database::Password) -> Result<String, String> {
    // Include metadata and record identity, not only the three fill fields.
    let bytes = Zeroizing::new(
        serde_json::to_vec(&(row.crypto_id.as_deref(), row)).map_err(|_| "Fiche invalide")?,
    );
    Ok(hex::encode(Sha256::digest(&bytes)))
}
pub(super) async fn prepare(
    db: &Database,
    key: &SecureKey,
    user: i64,
    origin: &str,
    username: &str,
) -> Result<Vec<SaveCandidate>, String> {
    let root = crate::password_store::migrate(db, key, user).await?;
    let rows = db
        .get_passwords(user)
        .await
        .map_err(|_| "Identifiants indisponibles")?;
    if rows.len() > 10000 {
        return Err("Trop d’identifiants pour cette revue".into());
    }
    let mut result = Vec::new();
    for row in rows {
        let Some(url) = row.url.as_deref() else {
            continue;
        };
        let url = Zeroizing::new(crate::password_store::decrypt(
            &row, &root, "url", url, key,
        )?);
        if !super::origin::all_canonical(&url).iter().any(|o| o == origin) {
            continue;
        }
        let account = Zeroizing::new(
            row.username
                .as_deref()
                .map(|v| crate::password_store::decrypt(&row, &root, "username", v, key))
                .transpose()?
                .unwrap_or_default(),
        );
        if account.as_str() != username {
            continue;
        }
        let title = crate::password_store::decrypt(&row, &root, "title", &row.title, key)?;
        if title.len() > 4096 {
            return Err("Titre de fiche trop volumineux".into());
        }
        result.push(SaveCandidate {
            handle: token(),
            title,
            hint: format!("Fiche n°{} · créée le {} UTC", row.id, row.created_at),
            id: row.id,
            stamp: save_stamp(&row)?,
        });
        if result.len() > 128 {
            return Err(
                "Trop de fiches correspondantes ; gérez les doublons dans le coffre".into(),
            );
        }
    }
    Ok(result)
}
pub(super) async fn commit(
    db: &Database,
    key: &SecureKey,
    user: i64,
    origin: &str,
    username: &str,
    password: &str,
    choices: &[SaveCandidate],
    selection: &str,
    expires: Instant,
) -> Result<(), String> {
    if super::origin::canonical(origin)? != origin
        || username.len() > 1024
        || username.chars().any(char::is_control)
        || password.is_empty()
        || password.len() > 16384
        || Instant::now() >= expires
    {
        return Err("Enregistrement expiré ou invalide".into());
    }
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Coffre en lecture seule".into());
    }
    if db
        .check_account_locked(user)
        .await
        .map_err(|_| "Compte indisponible")?
    {
        return Err("Compte temporairement bloqué".into());
    }
    let root = crate::password_store::migrate(db, key, user).await?;
    if selection == "create" {
        if Instant::now() >= expires {
            return Err("Enregistrement expiré".into());
        }
        let request = crate::CreatePasswordRequest {
            title: origin.strip_prefix("https://").unwrap_or(origin).to_owned(),
            username: if username.is_empty() {
                None
            } else {
                Some(username.to_owned())
            },
            password: password.to_owned(),
            url: Some(origin.to_owned()),
            notes: None,
            category: Some("Web".into()),
            totp_secret: None,
        };
        let id = crate::password_store::insert(db, key, user, &request).await?;
        let _ = db.log_action(user, "CREATE", "password", Some(id)).await;
        return Ok(());
    }
    let choice = choices
        .iter()
        .find(|c| c.handle == selection)
        .ok_or("Choisissez une fiche précise ou une nouvelle fiche")?;
    let mut transaction = db
        .pool
        .begin()
        .await
        .map_err(|_| "Enregistrement indisponible")?;
    let row: crate::database::Password = sqlx::query_as(&format!(
        "SELECT {} FROM passwords WHERE id=? AND user_id=?",
        crate::database::password_projection()
    ))
    .bind(choice.id)
    .bind(user)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| "Fiche indisponible")?
    .ok_or("Fiche supprimée")?;
    if save_stamp(&row)? != choice.stamp {
        return Err("La fiche a changé ; recommencez la revue".into());
    }
    let account = Zeroizing::new(
        row.username
            .as_deref()
            .map(|v| crate::password_store::decrypt(&row, &root, "username", v, key))
            .transpose()?
            .unwrap_or_default(),
    );
    let stored_origin = Zeroizing::new(crate::password_store::decrypt(
        &row,
        &root,
        "url",
        row.url.as_deref().ok_or("Site absent")?,
        key,
    )?);
    if account.as_str() != username
        || !super::origin::all_canonical(&stored_origin)
            .iter()
            .any(|o| o == origin)
    {
        return Err("La fiche ne correspond pas au compte et au site".into());
    }
    let locked: bool = sqlx::query_scalar("SELECT account_locked FROM users WHERE id=?")
        .bind(user)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| "Compte indisponible")?;
    if locked || Instant::now() >= expires {
        return Err("Compte bloqué ou autorisation expirée".into());
    }
    let encrypted =
        crate::password_store::binding(&row, &root)?.encrypt(password, "password", key)?;
    let changed = sqlx::query("UPDATE passwords SET password=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=? AND crypto_id=?")
        .bind(encrypted).bind(row.id).bind(user).bind(&row.crypto_id).execute(&mut *transaction).await.map_err(|_| "Enregistrement impossible")?;
    if changed.rows_affected() != 1 || Instant::now() >= expires {
        return Err("La fiche a changé ou la demande a expiré".into());
    }
    transaction
        .commit()
        .await
        .map_err(|_| "Enregistrement non confirmé")?;
    let _ = db
        .log_action(user, "UPDATE", "password", Some(row.id))
        .await;
    Ok(())
}
