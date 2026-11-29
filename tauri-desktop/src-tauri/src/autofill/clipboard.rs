//! Blind native clipboard writer with concealed markers and bounded ownership auto-wipe.
//! Browser popups never receive plaintext card PAN/CVV or copied secrets.
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::Duration,
};
#[cfg(all(not(test), not(target_os = "macos")))]
use sha2::{Digest, Sha256};
#[cfg(all(not(test), not(target_os = "macos")))]
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

static GENERATION: AtomicU64 = AtomicU64::new(0);

#[cfg(all(not(test), target_os = "macos"))]
static OWNED_CHANGE_COUNT: Mutex<Option<i64>> = Mutex::new(None);

#[cfg(all(not(test), not(target_os = "macos")))]
static OWNED_DIGEST: Mutex<Option<[u8; 32]>> = Mutex::new(None);

#[cfg(test)]
static TEST_CLIPBOARD: Mutex<Option<(u64, Zeroizing<String>)>> = Mutex::new(None);

#[cfg(all(not(test), target_os = "macos"))]
extern "C" {
    fn fluxlock_clipboard_write_concealed(utf8_text: *const std::os::raw::c_char) -> std::os::raw::c_long;
    fn fluxlock_clipboard_clear_if_unchanged(expected_change_count: std::os::raw::c_long) -> bool;
}

pub fn copy_concealed<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    secret: &str,
    ttl_seconds: u64,
) -> Result<(), String> {
    if secret.is_empty() || secret.len() > 4096 || secret.bytes().any(|b| b == 0) {
        return Err("Valeur à copier invalide".into());
    }
    let gen = GENERATION.fetch_add(1, Ordering::SeqCst).wrapping_add(1);

    #[cfg(test)]
    {
        let _ = app;
        *TEST_CLIPBOARD.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((gen, Zeroizing::new(secret.to_owned())));
    }

    #[cfg(all(not(test), target_os = "macos"))]
    {
        let _ = app;
        let cstr = std::ffi::CString::new(secret).map_err(|_| "Valeur à copier invalide")?;
        let raw = Zeroizing::new(cstr.into_bytes_with_nul());
        let count = unsafe { fluxlock_clipboard_write_concealed(raw.as_ptr().cast()) };
        drop(raw);
        if count < 0 {
            return Err("Presse-papiers système indisponible".into());
        }
        *OWNED_CHANGE_COUNT
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(count as i64);
    }

    #[cfg(all(not(test), not(target_os = "macos")))]
    {
        use tauri_plugin_clipboard_manager::ClipboardExt;
        let digest: [u8; 32] = Sha256::digest(secret.as_bytes()).into();
        app.clipboard()
            .write_text(secret)
            .map_err(|_| "Presse-papiers système indisponible".to_string())?;
        *OWNED_DIGEST.lock().unwrap_or_else(|e| e.into_inner()) = Some(digest);
    }

    let app_clone = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(ttl_seconds.clamp(5, 60))).await;
        if GENERATION.load(Ordering::SeqCst) == gen {
            clear_with_handle(Some(&app_clone));
        }
    });
    Ok(())
}

pub fn clear_owned() {
    GENERATION.fetch_add(1, Ordering::SeqCst);
    clear_with_handle::<tauri::Wry>(None);
}

fn clear_with_handle<R: tauri::Runtime>(app: Option<&tauri::AppHandle<R>>) {
    #[cfg(test)]
    {
        let _ = app;
        TEST_CLIPBOARD
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
    }

    #[cfg(all(not(test), target_os = "macos"))]
    {
        let _ = app;
        if let Some(expected) = OWNED_CHANGE_COUNT
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            unsafe {
                let _ = fluxlock_clipboard_clear_if_unchanged(expected as std::os::raw::c_long);
            }
        }
    }

    #[cfg(all(not(test), not(target_os = "macos")))]
    {
        if let Some(expected) = OWNED_DIGEST
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            if let Some(app) = app {
                use tauri_plugin_clipboard_manager::ClipboardExt;
                if let Ok(current) = app.clipboard().read_text() {
                    let current = Zeroizing::new(current);
                    let current_digest: [u8; 32] = Sha256::digest(current.as_bytes()).into();
                    if current_digest.ct_eq(&expected).into() {
                        let _ = app.clipboard().write_text("");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
pub fn test_snapshot() -> Option<String> {
    TEST_CLIPBOARD
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|(_, text)| (**text).clone())
}
