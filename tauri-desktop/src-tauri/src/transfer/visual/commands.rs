//! Camera frames are processed locally, bounded before allocation/decoding.
use super::*;
use crate::{vault::VaultContext, AppState};
use tauri::State;
static DECODE: std::sync::LazyLock<std::sync::Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| std::sync::Arc::new(tokio::sync::Semaphore::new(1)));
async fn hub(
    state: &AppState,
    context: &VaultContext,
) -> Result<std::sync::Arc<tokio::sync::Mutex<Hub>>, String> {
    crate::vault::check_context(state, context, true).await?;
    if *state.isolation_mode.lock().await {
        return Err("Lecture QR bloquée en mode isolation".into());
    }
    let manager = state.transfer_manager.lock().await;
    Ok(manager
        .as_ref()
        .ok_or("Transferts indisponibles")?
        .visual
        .clone())
}
#[tauri::command]
pub(crate) async fn qr_offer(
    session_id: String,
    state: State<'_, AppState>,
    context: VaultContext,
) -> Result<Modules, String> {
    let _life = crate::vault::access(&state, &context).await?;
    hub(&state, &context)
        .await?
        .lock()
        .await
        .modules(&session_id)
}
#[tauri::command]
pub(crate) async fn qr_camera_begin(
    state: State<'_, AppState>,
    context: VaultContext,
) -> Result<String, String> {
    let _life = crate::vault::access(&state, &context).await?;
    hub(&state, &context).await?.lock().await.start_scan()
}
#[tauri::command]
pub(crate) async fn qr_camera_stop(
    scan_id: String,
    state: State<'_, AppState>,
    context: VaultContext,
) -> Result<(), String> {
    let hub = hub(&state, &context).await?;
    let mut hub = hub.lock().await;
    if hub.scan.as_ref().is_some_and(|(id, _)| id == &scan_id) {
        hub.scan = None;
    }
    Ok(())
}
#[tauri::command]
pub(crate) async fn qr_decode_frame(
    scan_id: String,
    width: usize,
    height: usize,
    pixels: Vec<u8>,
    operation: Operation,
    state: State<'_, AppState>,
    context: VaultContext,
) -> Result<Option<Read>, String> {
    let pixels = Zeroizing::new(pixels);
    if width == 0
        || height == 0
        || width > MAX_SIDE
        || height > MAX_SIDE
        || width.checked_mul(height) != Some(pixels.len())
    {
        return Err("Image QR trop grande ou invalide".into());
    }
    let hub = hub(&state, &context).await?;
    hub.lock().await.check_scan(&scan_id)?;
    let permit = DECODE
        .clone()
        .try_acquire_owned()
        .map_err(|_| "Lecture QR déjà en cours")?;
    // Owned permit stays in the worker even if the IPC future is cancelled. No queued frames.
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        read_frame(width, height, &pixels)
    })
    .await
    .map_err(|_| "Lecture QR interrompue")?;
    crate::vault::check_context(&state, &context, true).await?;
    if *state.isolation_mode.lock().await {
        return Err("Lecture QR annulée".into());
    }
    let Some(raw) = result? else {
        hub.lock().await.check_scan(&scan_id)?;
        return Ok(None);
    };
    if operation == Operation::GroupJoin {
        let locator = GroupLocator::parse(&raw)?;
        let mut hub = hub.lock().await;
        hub.check_scan(&scan_id)?;
        hub.scan = None;
        Ok(Some(Read::Group {
            group: GroupInfo {
                group: locator.group,
            },
        }))
    } else {
        let payload = Payload::parse(std::str::from_utf8(&raw).map_err(|_| error())?)?;
        let mut hub = hub.lock().await;
        hub.decoded(&scan_id, payload, operation)
            .map(|ticket| Some(Read::Session { ticket }))
    }
}
#[tauri::command]
pub(crate) async fn qr_connect_transfer(
    ticket_id: String,
    state: State<'_, AppState>,
    context: VaultContext,
) -> Result<super::super::commands::ConnectResponse, String> {
    let hub = hub(&state, &context).await?;
    let payload = hub.lock().await.reserve(&ticket_id, Operation::Transfer)?;
    let result = super::super::commands::transfer_connect_service(
        super::super::commands::ConnectRequest {
            wormhole_code: payload.code.clone(),
            peer_addr: None,
            peer_port: None,
        },
        &state,
        context,
        Some(payload.binding.clone()),
    )
    .await;
    hub.lock().await.finish(&ticket_id, result.is_ok());
    result
}
#[tauri::command]
pub(crate) async fn qr_join_pairing(
    ticket_id: String,
    state: State<'_, AppState>,
    context: VaultContext,
) -> Result<super::super::commands::SyncPairingResult, String> {
    let hub = hub(&state, &context).await?;
    let payload = hub.lock().await.reserve(&ticket_id, Operation::Pairing)?;
    let result = super::super::commands::transfer_join_sync_pairing_bound(
        payload.code.clone(),
        &state,
        context,
        Some(payload.binding.clone()),
    )
    .await;
    hub.lock().await.finish(&ticket_id, result.is_ok());
    result
}

#[tauri::command]
pub(crate) async fn qr_group_code(
    state: State<'_, AppState>,
    context: VaultContext,
) -> Result<Modules, String> {
    let status = crate::sync_group::commands::status_service(&state, context).await?;
    let locator = GroupLocator {
        format: "fluxlock-group".into(),
        version: 1,
        group: status.group,
    };
    let raw = serde_json::to_vec(&locator).map_err(|_| error())?;
    GroupLocator::parse(&raw)?;
    let qr = qrcode::QrCode::with_error_correction_level(&raw, qrcode::EcLevel::M)
        .map_err(|_| error())?;
    Ok(Modules {
        width: qr.width(),
        dark: qr
            .to_colors()
            .into_iter()
            .map(|c| u8::from(c == qrcode::Color::Dark))
            .collect(),
        expires_in: 300,
    })
}
