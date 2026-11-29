//! Real updater signature verification; only the Tauri runtime is a fixture.
use serde_json::{json, Value};
use std::time::Duration;
use tauri::test::{mock_builder, mock_context, noop_assets, MockRuntime};
use tauri_plugin_updater::UpdaterExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn production_config() -> Value {
    serde_json::from_str::<Value>(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tauri.conf.json"
    )))
    .unwrap()["plugins"]["updater"]
        .clone()
}

#[test]
fn production_updater_requires_signed_versions_and_verified_https() {
    let config: tauri_plugin_updater::Config = serde_json::from_value(production_config()).unwrap();
    assert!(config.require_signed_version);
    assert!(!config.allow_downgrades);
    assert!(!config.dangerous_accept_invalid_certs);
    assert!(!config.dangerous_accept_invalid_hostnames);
    assert!(!config.dangerous_insecure_transport_protocol);
    assert!(!config.endpoints.is_empty());
    assert!(config.endpoints.iter().all(|url| url.scheme() == "https"));
}

struct Server(tokio::task::JoinHandle<()>);
impl Drop for Server {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn offered(
    signature: &str,
    announced: &str,
    payload: &[u8],
    strict: bool,
) -> (
    tauri::App<MockRuntime>,
    Option<tauri_plugin_updater::Update>,
    Server,
) {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/update-signatures.json"
    ))
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let metadata = serde_json::to_vec(&json!({
        "version": announced,
        "url": format!("http://{address}/artifact"),
        "signature": fixture["signatures"][signature],
    }))
    .unwrap();
    let payload = payload.to_vec();
    let server = Server(tokio::spawn(async move {
        for _ in 0..2 {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            loop {
                let byte = tokio::time::timeout(Duration::from_secs(5), client.read_u8())
                    .await
                    .unwrap()
                    .unwrap();
                request.push(byte);
                assert!(request.len() <= 8192);
                if request.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let body = if request.starts_with(b"GET /latest ") {
                &metadata
            } else {
                assert!(request.starts_with(b"GET /artifact "));
                &payload
            };
            client
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            client.write_all(body).await.unwrap();
            client.shutdown().await.unwrap();
        }
    }));
    let mut config = production_config();
    config["pubkey"] = fixture["public_key"].clone();
    config["endpoints"] = json!([format!("http://{address}/latest")]);
    // HTTP is allowed only in this loopback fixture's in-memory config.
    // Production remains HTTPS-only (separate typed-config assertion above).
    config["dangerousInsecureTransportProtocol"] = json!(true);
    config["requireSignedVersion"] = json!(strict);
    let mut context = mock_context(noop_assets());
    context.package_info_mut().version = "2.5.0".parse().unwrap();
    context
        .config_mut()
        .plugins
        .0
        .insert("updater".into(), config);
    let app = mock_builder()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .build(context)
        .unwrap();
    let update = app
        .updater_builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
        .check()
        .await
        .unwrap();
    (app, update, server)
}

#[tokio::test]
async fn actual_updater_download_rejects_rollback_missing_version_and_tampering() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/update-signatures.json"
    ))
    .unwrap();
    let payload = fixture["payload"].as_str().unwrap().as_bytes();
    {
        let (_app, update, _server) = offered("good", "2.5.1", payload, true).await;
        assert_eq!(
            update.unwrap().download(|_, _| {}, || {}).await.unwrap(),
            payload
        );
    }
    for (signature, version, bytes) in [
        ("legacy", "99.0.0", payload),
        ("good", "99.0.0", payload),
        ("forged_comment", "2.5.1", payload),
        ("good", "2.5.1", b"tampered bytes".as_slice()),
    ] {
        let (_app, update, _server) = offered(signature, version, bytes, true).await;
        assert!(update.unwrap().download(|_, _| {}, || {}).await.is_err());
    }
    {
        // Demonstrate why strict=true is needed: compatibility mode accepts a
        // genuine historical signature under a forged future manifest version.
        let (_app, update, _server) = offered("legacy", "99.0.0", payload, false).await;
        assert_eq!(
            update.unwrap().download(|_, _| {}, || {}).await.unwrap(),
            payload
        );
    }
    {
        let (_app, update, _server) = offered("older", "0.0.1", payload, true).await;
        assert!(update.is_none());
    }
    // No install() or filesystem replacement is performed in any case.
}
