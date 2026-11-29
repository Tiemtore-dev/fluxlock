//! Narrow JNI boundary used only by the non-exported native auth activity.
use super::*;
use ::jni::{
    objects::{JByteArray, JClass, JString},
    sys::jbyteArray,
    JNIEnv,
};
use std::sync::OnceLock;

static STATE: OnceLock<AppState> = OnceLock::new();
static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
pub(crate) fn shared_state(config: &crate::config::Config) -> &'static AppState {
    STATE.get_or_init(|| AppState::fresh(config))
}
pub(crate) fn runtime() -> &'static tokio::runtime::Runtime {
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_stack_size(8 * 1024 * 1024)
            .enable_all()
            .build()
            .expect("Android runtime")
    })
}
#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Begin {
        target: Target,
    },
    Authenticate {
        request: String,
    },
    Accounts {
        request: String,
        enroll: bool,
    },
    Consume {
        request: String,
        handle: String,
        consent: bool,
    },
    Cancel {
        request: String,
    },
}
async fn execute(
    root: &str,
    request: Request,
    password: Zeroizing<Vec<u8>>,
) -> Result<Zeroizing<String>, String> {
    let state = shared_state(&crate::config::Config::from_env());
    let c = &state.autofill.coordinator;
    if let Request::Begin { .. } = &request {
        let _life = state.auth_lifecycle.write().await;
        if state.vault_catalog.lock().await.is_none() {
            let path = std::path::Path::new(root);
            if !path.is_absolute() || root.len() > 4096 {
                return Err(invalid());
            }
            crate::vault::initialize(state, &path.join("SecureVault")).await?;
        }
    }
    let result = Zeroizing::new(
        match request {
            Request::Begin { target } => {
                let prompt = c.begin(state, target).await?;
                let id = prompt.request.clone();
                runtime().spawn(async move {
                    loop {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        if shared_state(&crate::config::Config::from_env())
                            .autofill
                            .coordinator
                            .expire(state, &id)
                            .await
                        {
                            break;
                        }
                    }
                });
                serde_json::to_string(&prompt)
            }
            Request::Authenticate { request } => {
                let text = std::str::from_utf8(&password).map_err(|_| invalid())?;
                c.authenticate(state, &request, Zeroizing::new(text.to_owned()))
                    .await?;
                Ok("null".into())
            }
            Request::Accounts { request, enroll } => {
                serde_json::to_string(&c.accounts(state, &request, enroll).await?)
            }
            Request::Consume {
                request,
                handle,
                consent,
            } => serde_json::to_string(&c.consume(state, &request, &handle, consent).await?),
            Request::Cancel { request } => {
                c.cancel_request(state, &request).await;
                Ok("null".into())
            }
        }
        .map_err(|_| invalid())?,
    );
    Ok(Zeroizing::new(format!(
        "{{\"ok\":true,\"value\":{}}}",
        result.as_str()
    )))
}

#[no_mangle]
pub extern "system" fn Java_com_fluxlock_app_autofill_NativeVault_exchange(
    mut env: JNIEnv,
    _class: JClass,
    directory: JString,
    input: JString,
    secret: JByteArray,
) -> jbyteArray {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        || -> Result<Zeroizing<String>, String> {
            if env
                .call_method(&input, "length", "()I", &[])
                .and_then(|v| v.i())
                .map_err(|_| invalid())?
                > 8192
                || env
                    .call_method(&directory, "length", "()I", &[])
                    .and_then(|v| v.i())
                    .map_err(|_| invalid())?
                    > 4096
                || env.get_array_length(&secret).map_err(|_| invalid())? > 4096
            {
                return Err(invalid());
            }
            let root: String = env.get_string(&directory).map_err(|_| invalid())?.into();
            let raw: String = env.get_string(&input).map_err(|_| invalid())?.into();
            let request = serde_json::from_str(&raw).map_err(|_| invalid())?;
            let secret = Zeroizing::new(env.convert_byte_array(&secret).map_err(|_| invalid())?);
            runtime().block_on(execute(&root, request, secret))
        },
    ))
    .unwrap_or_else(|_| Err(invalid()));
    let output = result.unwrap_or_else(|message| {
        Zeroizing::new(serde_json::json!({"ok":false,"error":message}).to_string())
    });
    match env.byte_array_from_slice(output.as_bytes()) {
        Ok(bytes) => bytes.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}
