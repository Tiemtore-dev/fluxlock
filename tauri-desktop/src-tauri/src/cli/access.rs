//! One owner, one native vault session, and no token stored by the CLI on disk.
use super::model::{Action, Failure, Request};
use crate::{vault::VaultContext, AppState};
use serde_json::{json, Value};

pub struct Authorization {
    pub context: VaultContext,
    pub owns_session: bool,
}
fn fail(code: u8, message: &str) -> Failure {
    Failure {
        code,
        message: message.into(),
    }
}
/// TLS proves the host's vault key; authorization still verifies the owner and
/// binds the command to the exact unlock that negotiated that channel.
pub async fn authorize_remote(
    state: &AppState,
    request: &Request,
    context: &VaultContext,
) -> Result<Authorization, Failure> {
    let _life = crate::vault::access(state, context)
        .await
        .map_err(Failure::from)?;
    if request
        .vault
        .as_deref()
        .is_some_and(|id| id != context.vault_id)
    {
        return Err(fail(3, "Autre coffre refusé sur ce canal"));
    }
    let database = state.db.lock().await;
    let db = database
        .as_ref()
        .ok_or_else(|| fail(4, "Coffre indisponible"))?;
    let owner = db
        .get_vault_owner()
        .await
        .map_err(|_| fail(6, "Coffre illisible"))?
        .ok_or_else(|| fail(4, "Compte absent"))?;
    // The mandatory client CertificateVerify proves possession of the vault's
    // dedicated client key. Routine actions never transport the master password.
    if request.action.requires_service_password() {
        crate::commands::auth::verify_vault_password(db, &owner, &request.password)
            .await
            .map_err(|_| fail(3, "Authentification refusée"))?;
    }
    Ok(Authorization {
        context: context.clone(),
        owns_session: false,
    })
}
pub async fn authorize(state: &AppState, request: &Request) -> Result<Authorization, Failure> {
    if request.version != 1 || request.ttl == 0 || request.ttl > 3600 {
        return Err(fail(2, "Version ou durée CLI invalide"));
    }
    // An already unlocked GUI session needs a read lease, so a CLI read does
    // not interrupt an unrelated synchronization worker.
    {
        let _read = state.auth_lifecycle.read().await;
        let selected = state
            .selected_vault
            .lock()
            .await
            .as_ref()
            .map(|v| v.descriptor.id.clone());
        let token = state.session_token.lock().await.clone();
        if let (Some(selected), Some(token)) = (selected, token) {
            if request.vault.as_deref().is_none_or(|id| id == selected) {
                let context = VaultContext {
                    vault_id: selected,
                    token: Some(token),
                };
                if matches!(request.action, Action::Lock) {
                    return Ok(Authorization {
                        context,
                        owns_session: false,
                    });
                }
                crate::vault::check_context(state, &context, true)
                    .await
                    .map_err(Failure::from)?;
                crate::validate_session(state)
                    .await
                    .map_err(Failure::from)?;
                let database = state.db.lock().await;
                let db = database
                    .as_ref()
                    .ok_or_else(|| fail(4, "Coffre indisponible"))?;
                let owner = db
                    .get_vault_owner()
                    .await
                    .map_err(|_| fail(6, "Coffre illisible"))?
                    .ok_or_else(|| fail(4, "Compte absent"))?;
                crate::commands::auth::verify_vault_password(db, &owner, &request.password)
                    .await
                    .map_err(|_| fail(3, "Authentification refusée"))?;
                return Ok(Authorization {
                    context,
                    owns_session: false,
                });
            }
        }
    }
    let _life = state.auth_lifecycle.write().await;
    let selected = state
        .selected_vault
        .lock()
        .await
        .as_ref()
        .map(|v| v.descriptor.id.clone());
    let desired = request.vault.clone().or(selected.clone());
    let desired =
        desired.ok_or_else(|| fail(4, "Aucun coffre sélectionné ; utilisez vault create"))?;
    if selected.as_deref() != Some(&desired) {
        crate::vault::select(state, &desired)
            .await
            .map_err(Failure::from)?;
    }
    let token = state.session_token.lock().await.clone();
    let context = VaultContext {
        vault_id: desired,
        token,
    };
    if matches!(request.action, Action::Lock) {
        crate::vault::check_context(state, &context, false)
            .await
            .map_err(Failure::from)?;
        return Ok(Authorization {
            context,
            owns_session: false,
        });
    }
    if request.password.is_empty() {
        return Err(fail(
            3,
            "Mot de passe requis : TTY masqué ou --password-stdin",
        ));
    }
    if context.token.is_some() {
        crate::vault::check_context(state, &context, true)
            .await
            .map_err(Failure::from)?;
        crate::validate_session(state)
            .await
            .map_err(Failure::from)?;
        let database = state.db.lock().await;
        let db = database
            .as_ref()
            .ok_or_else(|| fail(4, "Coffre indisponible"))?;
        let owner = db
            .get_vault_owner()
            .await
            .map_err(|_| fail(6, "Coffre illisible"))?
            .ok_or_else(|| fail(4, "Compte absent"))?;
        crate::commands::auth::verify_vault_password(db, &owner, &request.password)
            .await
            .map_err(|_| fail(3, "Authentification refusée"))?;
        Ok(Authorization {
            context,
            owns_session: false,
        })
    } else {
        let response = crate::commands::auth::unlock(
            state,
            &context,
            crate::LoginRequest {
                password: request.password.clone(),
            },
        )
        .await
        .map_err(Failure::from)?;
        if !response.success {
            return Err(fail(3, "Authentification refusée"));
        }
        Ok(Authorization {
            context: VaultContext {
                vault_id: context.vault_id,
                token: response.token,
            },
            owns_session: true,
        })
    }
}
pub async fn cleanup(state: &AppState, auth: &Authorization) {
    if !auth.owns_session {
        return;
    }
    let _life = state.auth_lifecycle.write().await;
    let current = state.session_token.lock().await.clone();
    if current.as_deref() == auth.context.token.as_deref() {
        crate::commands::session::lock_session(state).await;
    }
}
pub async fn overview(state: &AppState) -> Result<Value, String> {
    let _life = state.auth_lifecycle.read().await;
    let selected = state
        .selected_vault
        .lock()
        .await
        .as_ref()
        .map(|v| v.descriptor.clone());
    let unlocked = state
        .vault_session
        .lock()
        .await
        .as_ref()
        .map(|s| s.vault_id.clone());
    Ok(
        json!({"version":env!("CARGO_PKG_VERSION"),"selected_vault":selected,"unlocked_vault_id":unlocked,"session_on_disk":false}),
    )
}
pub async fn vaults(state: &AppState) -> Result<Value, String> {
    let _life = state.auth_lifecycle.read().await;
    // The public catalogue is read through the same validated model, never by a CLI SQL path.
    crate::vault::catalog_descriptors(state).await
}
