use super::{Configuration, Status};
use crate::{vault::VaultContext, AppState};
use serde::Deserialize;
use tauri::{State, WebviewWindow};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Change {
    GitConfigure {
        id: i64,
        options: super::git::Options,
    },
    GitPolicy {
        repository: String,
        revoke: bool,
        git: String,
    },
    Enable {
        configuration: Configuration,
    },
    Stop,
    Revoke {
        id: i64,
    },
    Decide {
        id: String,
        allow: bool,
    },
}
fn main_window(window: &WebviewWindow) -> Result<(), String> {
    if window.label() != "main" {
        return Err("Fenêtre développeur non autorisée".into());
    }
    Ok(())
}
#[tauri::command]
pub async fn ssh_agent_status(
    window: WebviewWindow,
    state: State<'_, AppState>,
    context: VaultContext,
) -> Result<Status, String> {
    main_window(&window)?;
    let _lease = crate::vault::access(&state, &context).await?;
    Ok(state.ssh_agent.status().await)
}
#[tauri::command]
pub async fn ssh_agent_change(
    window: WebviewWindow,
    state: State<'_, AppState>,
    context: VaultContext,
    change: Change,
    password: Option<String>,
) -> Result<Status, String> {
    let password = password.map(Zeroizing::new);
    main_window(&window)?;
    // Capture a current session for the password check. Do not hold this read
    // lease across enable's own read acquisition: a queued writer must win.
    {
        let _lease = crate::vault::access(&state, &context).await?;
        if matches!(
            &change,
            Change::Enable { .. }
                | Change::Decide { allow: true, .. }
                | Change::GitConfigure { .. }
                | Change::GitPolicy { .. }
        ) {
            let password = password
                .as_ref()
                .filter(|p| !p.is_empty())
                .ok_or("Mot de passe maître requis")?;
            let database = state.db.lock().await;
            let db = database.as_ref().ok_or("Coffre indisponible")?;
            let owner = db
                .get_vault_owner()
                .await
                .map_err(|_| "Compte indisponible")?
                .ok_or("Compte absent")?;
            let key = crate::commands::auth::verify_vault_password(db, &owner, password).await?;
            drop(key);
        }
    }
    drop(password);
    match change {
        Change::GitConfigure { id, options } => {
            let public = super::Manager::public_key(&state, &context, id).await?;
            super::git::configure(&state, &context, options, public).await?;
            Ok(state.ssh_agent.status().await)
        }
        Change::GitPolicy {
            repository,
            revoke,
            git,
        } => {
            super::git::undo_or_revoke(&state, &context, &repository, revoke, &git).await?;
            Ok(state.ssh_agent.status().await)
        }
        Change::Enable { configuration } => {
            state.ssh_agent.enable(&state, context, configuration).await
        }
        Change::Stop => {
            let _lease = crate::vault::access(&state, &context).await?;
            state.ssh_agent.stop().await
        }
        Change::Revoke { id } => {
            let _lease = crate::vault::access(&state, &context).await?;
            state.ssh_agent.revoke(&context, id).await?;
            Ok(state.ssh_agent.status().await)
        }
        Change::Decide { id, allow } => {
            let _lease = crate::vault::access(&state, &context).await?;
            state.ssh_agent.decide(&context, &id, allow).await?;
            Ok(state.ssh_agent.status().await)
        }
    }
}
