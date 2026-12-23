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
        #[serde(default)]
        totp: bool,
        #[serde(default)]
        save: bool,
    },
    TotpAvailable { target: Target },
    PasskeyAvailable { target: Target, mode: String, options_json: String },
    BeginPasskey { target: Target, mode: String, options_json: String },
    BeginCard { target: Target, fields: Vec<String> },
    ConsumeCard { request: String, handle: String },
    CompletePasskey { request: String, mode: String, #[serde(default)] handle: Option<String>, options_json: String, client_data_hash: String },
    Authenticate {
        request: String,
    },
    AuthenticateBiometric { request: String },
    Accounts {
        request: String,
        enroll: bool,
    },
    Consume {
        request: String,
        handle: String,
        consent: bool,
    },
    CommitSave { request: String, selection: String, username: String },
    Cancel {
        request: String,
    },
}
fn schedule_expiry(id: &str) {
    let id = id.to_owned();
    runtime().spawn(async move {
        let state = shared_state(&crate::config::Config::from_env());
        loop {
            tokio::time::sleep(Duration::from_millis(250)).await;
            if state.autofill.coordinator.expire(state, &id).await { break; }
        }
    });
}

async fn execute(
    root: &str,
    request: Request,
    password: Zeroizing<Vec<u8>>,
) -> Result<Zeroizing<String>, String> {
    let state = shared_state(&crate::config::Config::from_env());
    let c = &state.autofill.coordinator;
    if matches!(&request, Request::Begin { .. } | Request::TotpAvailable { .. } | Request::PasskeyAvailable { .. } | Request::BeginPasskey { .. } | Request::BeginCard { .. }) {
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
            Request::TotpAvailable { target } => serde_json::to_string(&c.totp_available(state, &target).await?),
            Request::PasskeyAvailable { target, mode, options_json } => serde_json::to_string(&c.passkey_available(state, &target, &mode, &options_json).await?),
            Request::BeginCard { target, fields } => {
                let prompt=c.begin_card(state,target,fields).await?;
                schedule_expiry(&prompt.request);
                serde_json::to_string(&prompt)
            }
            Request::ConsumeCard { request, handle } => serde_json::to_string(&c.consume_card(state,&request,&handle).await?),
            Request::BeginPasskey { target, mode, options_json } => {
                let prompt = c.begin_passkey(state, target, &mode, &options_json).await?;
                schedule_expiry(&prompt.request);
                serde_json::to_string(&prompt)
            }
            Request::CompletePasskey { request, mode, handle, options_json, client_data_hash } => {
                let hash: [u8; 32] = hex::decode(client_data_hash).map_err(|_| invalid())?.try_into().map_err(|_| invalid())?;
                serde_json::to_string(&c.complete_passkey(state, &request, &mode, handle.as_deref(), &options_json, hash).await?)
            }
            Request::Begin { target, totp, save } => {
                let prompt = c.begin_action(state, target, totp, save).await?;
                schedule_expiry(&prompt.request);
                serde_json::to_string(&prompt)
            }
            Request::Authenticate { request } => {
                let text = std::str::from_utf8(&password).map_err(|_| invalid())?;
                c.authenticate(state, &request, Zeroizing::new(text.to_owned()))
                    .await?;
                Ok("null".into())
            }
            Request::AuthenticateBiometric { request } => {
                let text = std::str::from_utf8(&password).map_err(|_| invalid())?;
                c.authenticate_biometric(state, &request, Zeroizing::new(text.to_owned())).await?;
                Ok("null".into())
            }
            Request::Accounts { request, enroll } => {
                serde_json::to_string(&c.accounts(state, &request, enroll).await?)
            }
            Request::Consume {
                request,
                handle,
                consent,
            } => {
                let credential = c.consume(state, &request, &handle, consent).await?;
                if let Some(code) = credential.code.as_deref() {
                    #[derive(Serialize)]
                    struct Code<'a> { code: &'a str }
                    serde_json::to_string(&Code { code })
                } else { serde_json::to_string(&credential) }
            },
            Request::CommitSave { request, selection, username } => {
                let text = std::str::from_utf8(&password).map_err(|_| invalid())?;
                c.commit_save(state, &request, &selection, &username, Zeroizing::new(text.to_owned())).await?;
                Ok("null".into())
            }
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
                > 32768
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
