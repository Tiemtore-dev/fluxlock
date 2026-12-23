//! WebKitGTK denies user media by default. Keep an explicit native permission
//! dialog, restricted to the main app origin and a current Rust scan lease.
use gtk::prelude::*;
use tauri::Manager;
use webkit2gtk::{PermissionRequestExt, SettingsExt, UserMediaPermissionRequestExt, WebViewExt};
fn scan(
    app: &tauri::AppHandle,
) -> Option<(std::sync::Arc<tokio::sync::Mutex<super::Hub>>, String)> {
    let state = app.try_state::<crate::AppState>()?;
    if *state.isolation_mode.try_lock().ok()? || state.session_token.try_lock().ok()?.is_none() {
        return None;
    }
    let manager = state.transfer_manager.try_lock().ok()?;
    let hub = manager.as_ref()?.visual.clone();
    let id = {
        let hub = hub.try_lock().ok()?;
        let (id, deadline) = hub.scan.as_ref()?;
        if *deadline <= tokio::time::Instant::now() {
            return None;
        }
        id.clone()
    };
    Some((hub, id))
}
pub(crate) fn install(app: &tauri::AppHandle) -> Result<(), String> {
    let main = app
        .get_webview_window("main")
        .ok_or("Fenêtre principale absente")?;
    let native_window = main.clone();
    let app = app.clone();
    main.with_webview(move|platform|{
        let Ok(parent) = native_window.gtk_window() else { return; };
        let web=platform.inner();
        if let Some(settings)=WebViewExt::settings(&web){settings.set_enable_media_stream(true);}
        web.connect_permission_request(move|view,request|{
            let Some(media)=request.downcast_ref::<webkit2gtk::UserMediaPermissionRequest>() else{return false;};
            let trusted=view.uri().and_then(|uri|tauri::Url::parse(&uri).ok()).is_some_and(|url|{
                (url.scheme()=="tauri"&&url.host_str()==Some("localhost")) ||
                (url.scheme()=="https"&&url.host_str()==Some("tauri.localhost")) ||
                (cfg!(debug_assertions)&&url.scheme()=="http"&&url.host_str()==Some("localhost")&&url.port()==Some(5173))
            });
            let lease=scan(&app);
            if !trusted||!media.is_for_video_device()||media.is_for_audio_device()||lease.is_none(){request.deny();return true;}
            let Some((hub,id))=lease else { request.deny(); return true; };
            let request=request.clone();let current_app=app.clone();
            let dialog=gtk::MessageDialog::builder().transient_for(&parent).modal(true)
                .message_type(gtk::MessageType::Question).buttons(gtk::ButtonsType::YesNo)
                .text("Autoriser la caméra pour scanner ce QR FluxLock ?")
                .secondary_text("L’aperçu et le décodage restent sur cet appareil. Aucun microphone n’est demandé.").build();
            dialog.connect_response(move|dialog,response|{
                let allowed=response==gtk::ResponseType::Yes && scan(&current_app).is_some_and(|(_,current)|current==id)
                    && hub.try_lock().is_ok_and(|hub|hub.scan.as_ref().is_some_and(|(current,deadline)|current==&id&&*deadline>tokio::time::Instant::now()));
                if allowed{request.allow();}else{request.deny();}dialog.close();
            });dialog.show();true
        });
    }).map_err(|_|"Installation des permissions caméra impossible".into())
}
