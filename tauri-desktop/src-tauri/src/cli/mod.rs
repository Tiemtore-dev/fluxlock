//! Personnel CLI, using the same native vault services as the GUI.
mod access;
mod host;
mod dispatch;
mod model;
mod process;
mod output;
mod program;
pub(crate) mod rpc;
#[cfg(desktop)]
pub(crate) mod service;
mod tls;
#[cfg(windows)]
pub(crate) mod windows_peer;
/// Sole console entry point, called by the fluxlock binary.
pub fn main(args: impl IntoIterator<Item = std::ffi::OsString>) -> i32 {
    match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime.block_on(program::run(args)),
        Err(_) => {
            eprintln!("Initialisation du CLI impossible");
            6
        }
    }
}
#[cfg(desktop)]
pub async fn boot(app: tauri::AppHandle) {
    use tauri::Manager;
    let root = match crate::hidden_storage::get_hidden_database_dir() {
        Ok(root) => root,
        Err(_) => return,
    };
    loop {
        if app
            .state::<crate::AppState>()
            .vault_catalog
            .lock()
            .await
            .is_some()
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let _ssh_supervisor = crate::ssh_agent::supervise(app.clone(), root.clone());
    let ssh_agent = app.state::<crate::AppState>().ssh_agent.clone();
    let controller = app.state::<crate::AppState>().cli_service.clone();
    controller.supervise(app, root).await;
    let _ = ssh_agent.stop().await;
}
mod input;
