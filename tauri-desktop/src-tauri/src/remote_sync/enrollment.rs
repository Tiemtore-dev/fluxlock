//! Native provider enrollment. The RC server exists only during configuration.
use super::{provider::Kind, *};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::BTreeMap, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    process::{Child, Command},
};
use zeroize::{Zeroize, Zeroizing};

const ERROR: &str = "L’enrôlement du fournisseur a échoué ou les permissions sont insuffisantes";
const REMOTE: &str = "fluxlock";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Setup {
    fields: BTreeMap<String, String>,
}
impl Drop for Setup {
    fn drop(&mut self) {
        for value in self.fields.values_mut() {
            value.zeroize();
        }
    }
}
fn random_secret() -> Result<String, String> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.try_fill_bytes(&mut *bytes).map_err(|_| invalid())?;
    Ok(URL_SAFE_NO_PAD.encode(&*bytes))
}
fn parameters(kind: Kind, setup: &Setup) -> Result<BTreeMap<String, String>, String> {
    let allowed: &[&str] = match kind {
        Kind::Webdav | Kind::Nextcloud => &["url", "user", "pass"],
        Kind::Nas => &["host", "user", "pass", "domain", "port"],
        Kind::Sftp => &["host", "user", "pass", "port", "known_hosts_file"],
        Kind::S3 => &[
            "provider",
            "endpoint",
            "region",
            "access_key_id",
            "secret_access_key",
        ],
        Kind::GoogleDrive | Kind::Dropbox => &["client_id", "client_secret"],
        Kind::Onedrive => &["client_id", "client_secret", "drive_type"],
        Kind::Kdrive => &["client_id", "drive_id"],
    };
    if setup.fields.len() > allowed.len()
        || setup.fields.iter().any(|(k, v)| {
            !allowed.contains(&k.as_str()) || v.len() > 4096 || v.chars().any(char::is_control)
        })
    {
        return Err(invalid());
    }
    let mut result = setup.fields.clone();
    result.retain(|_, value| !value.is_empty());
    let required: &[&str] = match kind {
        Kind::Webdav | Kind::Nextcloud => &["url", "user", "pass"],
        Kind::Nas => &["host", "user", "pass"],
        Kind::Sftp => &["host", "user", "pass", "known_hosts_file"],
        Kind::S3 => &["provider", "access_key_id", "secret_access_key"],
        Kind::GoogleDrive => &["client_id", "client_secret"],
        Kind::Dropbox | Kind::Onedrive => &["client_id"],
        Kind::Kdrive => &["client_id", "drive_id"],
    };
    if required.iter().any(|key| !result.contains_key(*key)) {
        return Err("Renseignez les identifiants requis par le fournisseur".into());
    }
    match kind {
        Kind::Webdav | Kind::Nextcloud => {
            result.insert(
                "vendor".into(),
                if kind == Kind::Nextcloud {
                    "nextcloud"
                } else {
                    "other"
                }
                .into(),
            );
        }
        Kind::S3 => {
            result.insert("env_auth".into(), "false".into());
        }
        Kind::GoogleDrive => {
            result.insert("scope".into(), "drive.file".into());
        }
        Kind::Onedrive => {
            result.insert(
                "access_scopes".into(),
                "Files.ReadWrite.AppFolder offline_access".into(),
            );
        }
        Kind::Kdrive => {
            result.insert("root_folder_id".into(), "private".into());
        }
        _ => {}
    }
    Ok(result)
}

fn ensure_tls_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
}
fn http_client() -> Result<reqwest::Client, String> {
    ensure_tls_provider();
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(45))
        .build()
        .map_err(|_| ERROR.into())
}
async fn bounded_json(mut response: reqwest::Response) -> Result<Value, String> {
    if !response.status().is_success() {
        return Err(ERROR.into());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(|_| ERROR.to_owned())? {
        if bytes.len() + chunk.len() > 256 * 1024 {
            return Err(invalid());
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| invalid())
}
struct Rc {
    _child: Child,
    client: reqwest::Client,
    url: String,
    password: Zeroizing<String>,
}
impl Rc {
    async fn start(binary: &Path, path: &Path) -> Result<Self, String> {
        ensure_tls_provider();
        let certificate =
            rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).map_err(|_| invalid())?;
        let cert = certificate.serialize_pem().map_err(|_| invalid())?;
        let key = Zeroizing::new(certificate.serialize_private_key_pem());
        let dir = path.parent().ok_or_else(invalid)?;
        let mut cert_file = tempfile::NamedTempFile::new_in(dir).map_err(storage_error)?;
        let mut key_file = tempfile::NamedTempFile::new_in(dir).map_err(storage_error)?;
        cert_file
            .write_all(cert.as_bytes())
            .map_err(storage_error)?;
        key_file.write_all(key.as_bytes()).map_err(storage_error)?;
        let password = Zeroizing::new(random_secret()?);
        let mut cmd = Command::new(binary);
        super::provider::clear_rclone_env(&mut cmd);
        cmd.kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .env("RCLONE_RC_USER", "fluxlock")
            .env("RCLONE_RC_PASS", password.as_str())
            .args(["rcd", "--rc-addr", "127.0.0.1:0", "--rc-cert"])
            .arg(cert_file.path())
            .arg("--rc-key")
            .arg(key_file.path())
            .arg("--config")
            .arg(path)
            .args([
                "--ask-password=false",
                "--log-level=NOTICE",
                "--no-check-certificate=false",
            ]);
        let mut child = cmd.spawn().map_err(|_| ERROR.to_owned())?;
        let mut lines = BufReader::new(child.stderr.take().ok_or_else(invalid)?).lines();
        let url = tokio::time::timeout(Duration::from_secs(15), async {
            while let Some(line) = lines.next_line().await.map_err(storage_error)? {
                if let Some(url) = line.split("Serving remote control on ").nth(1) {
                    let u = url::Url::parse(url.trim()).map_err(|_| invalid())?;
                    if u.scheme() != "https"
                        || u.host_str() != Some("127.0.0.1")
                        || u.port().is_none()
                        || u.path() != "/"
                    {
                        return Err(invalid());
                    }
                    return Ok(u.to_string());
                }
            }
            Err(ERROR.into())
        })
        .await
        .map_err(|_| ERROR.to_owned())??;
        // Drain without recording output; the child is killed when Rc is dropped.
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .tls_certs_only([
                reqwest::Certificate::from_pem(cert.as_bytes()).map_err(|_| invalid())?
            ])
            .timeout(Duration::from_secs(240))
            .build()
            .map_err(|_| invalid())?;
        Ok(Self {
            _child: child,
            client,
            url,
            password,
        })
    }
    async fn call(&self, method: &str, body: &Value) -> Result<Value, String> {
        bounded_json(
            self.client
                .post(format!("{}{method}", self.url))
                .basic_auth("fluxlock", Some(self.password.as_str()))
                .json(body)
                .send()
                .await
                .map_err(|_| ERROR.to_owned())?,
        )
        .await
    }
}

struct OAuth {
    authorize: &'static str,
    token: &'static str,
    scopes: &'static str,
}
fn oauth(kind: Kind) -> Option<OAuth> {
    Some(match kind {
        Kind::GoogleDrive => OAuth { authorize: "https://accounts.google.com/o/oauth2/v2/auth", token: "https://oauth2.googleapis.com/token", scopes: "https://www.googleapis.com/auth/drive.file" },
        Kind::Dropbox => OAuth { authorize: "https://www.dropbox.com/oauth2/authorize", token: "https://api.dropboxapi.com/oauth2/token", scopes: "account_info.read files.content.read files.content.write files.metadata.read files.metadata.write" },
        Kind::Kdrive => OAuth { authorize: "https://login.infomaniak.com/authorize", token: "https://login.infomaniak.com/token", scopes: "drive" },
        Kind::Onedrive => OAuth { authorize: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize", token: "https://login.microsoftonline.com/common/oauth2/v2.0/token", scopes: "Files.ReadWrite.AppFolder offline_access" },
        _ => return None,
    })
}
fn verify_scopes(kind: Kind, granted: &str, required: &str) -> Result<(), String> {
    let normalize = |s: &str| {
        s.split_whitespace()
            .map(|part| {
                part.strip_prefix("https://graph.microsoft.com/")
                    .unwrap_or(part)
                    .to_owned()
            })
            .filter(|part| kind != Kind::Onedrive || part != "offline_access")
            .collect::<BTreeSet<_>>()
    };
    if normalize(granted) != normalize(required) {
        return Err("Les autorisations OAuth accordées ne correspondent pas aux permissions minimales demandées".into());
    }
    Ok(())
}
async fn callback(listener: TcpListener, state: &str) -> Result<Zeroizing<String>, String> {
    loop {
        let (mut socket, peer) = listener.accept().await.map_err(storage_error)?;
        if !peer.ip().is_loopback() {
            continue;
        }
        let request = tokio::time::timeout(Duration::from_secs(3), async {
            let mut bytes = Vec::new();
            let mut buffer = [0u8; 1024];
            while bytes.len() < 8192 && !bytes.ends_with(b"\r\n\r\n") {
                let n = socket.read(&mut buffer).await.map_err(storage_error)?;
                if n == 0 {
                    break;
                }
                bytes.extend_from_slice(&buffer[..n]);
            }
            Ok::<_, String>(Zeroizing::new(bytes))
        })
        .await;
        let Ok(Ok(bytes)) = request else {
            continue;
        };
        let text = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
        let target = text
            .lines()
            .next()
            .and_then(|line| line.strip_prefix("GET "))
            .and_then(|line| line.split_once(' '))
            .map(|(target, _)| target)
            .unwrap_or("");
        if !target.starts_with("/?") {
            continue;
        }
        let u = url::Url::parse(&format!("http://127.0.0.1{target}")).map_err(|_| invalid())?;
        let mut values = BTreeMap::new();
        let mut duplicate = false;
        for (key, value) in u.query_pairs().into_owned() {
            duplicate |= values.insert(key, value).is_some();
        }
        use subtle::ConstantTimeEq;
        if duplicate
            || !values
                .get("state")
                .is_some_and(|value| bool::from(value.as_bytes().ct_eq(state.as_bytes())))
        {
            continue;
        }
        let result = values
            .get("code")
            .filter(|code| !code.is_empty() && code.len() <= 4096)
            .map(|code| Zeroizing::new(code.clone()))
            .ok_or("Autorisation refusée".to_owned());
        let message = if result.is_ok() {
            "Revenez dans FluXlock."
        } else {
            "Autorisation refusée."
        };
        let _ = socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{message}", message.len()).as_bytes()).await;
        return result;
    }
}
async fn authorize(
    kind: Kind,
    p: &mut BTreeMap<String, String>,
    open_browser: impl FnOnce(String) -> Result<(), String>,
) -> Result<(), String> {
    let spec = oauth(kind).ok_or_else(invalid)?;
    let port = if matches!(kind, Kind::Dropbox | Kind::Kdrive) {
        53682
    } else {
        0
    };
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(storage_error)?;
    let redirect = format!(
        "http://{}:{}/",
        if matches!(kind, Kind::Onedrive | Kind::Dropbox | Kind::Kdrive) {
            "localhost"
        } else {
            "127.0.0.1"
        },
        listener.local_addr().map_err(storage_error)?.port()
    );
    let state = Zeroizing::new(random_secret()?);
    let verifier = Zeroizing::new(random_secret()?);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let id = p.get("client_id").ok_or_else(invalid)?.clone();
    let mut url = url::Url::parse(spec.authorize).map_err(|_| invalid())?;
    url.query_pairs_mut()
        .append_pair("client_id", &id)
        .append_pair("response_type", "code")
        .append_pair("redirect_uri", &redirect)
        .append_pair("scope", spec.scopes)
        .append_pair("state", &state)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    if kind == Kind::GoogleDrive {
        url.query_pairs_mut()
            .append_pair("access_type", "offline")
            .append_pair("prompt", "consent");
    }
    if kind == Kind::Dropbox {
        url.query_pairs_mut()
            .append_pair("token_access_type", "offline");
    }
    open_browser(url.to_string())?;
    let code = tokio::time::timeout(Duration::from_secs(240), callback(listener, &state))
        .await
        .map_err(|_| "Délai d’autorisation dépassé".to_owned())??;
    let body = {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("client_id", &id)
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", &code)
            .append_pair("redirect_uri", &redirect)
            .append_pair("code_verifier", &verifier);
        if let Some(secret) = p.get("client_secret") {
            form.append_pair("client_secret", secret);
        }
        form.finish()
    };
    let client = http_client()?;
    let response = bounded_json(
        client
            .post(spec.token)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|_| ERROR.to_owned())?,
    )
    .await?;
    verify_scopes(kind, response["scope"].as_str().unwrap_or(""), spec.scopes)?;
    let access = response["access_token"]
        .as_str()
        .filter(|v| !v.is_empty())
        .ok_or_else(invalid)?;
    let refresh = response["refresh_token"]
        .as_str()
        .filter(|v| !v.is_empty())
        .ok_or("Le fournisseur n’a pas délivré de jeton de renouvellement")?;
    let expires = response["expires_in"]
        .as_i64()
        .filter(|v| (1..=86400).contains(v))
        .ok_or_else(invalid)?;
    if kind == Kind::Onedrive {
        let root = bounded_json(
            client
                .get("https://graph.microsoft.com/v1.0/me/drive/special/approot")
                .bearer_auth(access)
                .send()
                .await
                .map_err(|_| ERROR.to_owned())?,
        )
        .await?;
        p.insert(
            "root_folder_id".into(),
            root["id"].as_str().ok_or_else(invalid)?.into(),
        );
        p.insert(
            "drive_id".into(),
            root["parentReference"]["driveId"]
                .as_str()
                .ok_or_else(invalid)?
                .into(),
        );
        let drive_type = root["parentReference"]["driveType"]
            .as_str()
            .filter(|s| matches!(*s, "personal" | "business"))
            .ok_or("Type de lecteur OneDrive non confirmé")?;
        p.insert("drive_type".into(), drive_type.into());
    }
    let expiry = (chrono::Utc::now() + chrono::Duration::seconds(expires)).to_rfc3339();
    p.insert("token".into(), json!({"access_token":access,"refresh_token":refresh,"token_type":"Bearer","expiry":expiry}).to_string());
    Ok(())
}

pub(super) async fn enroll(
    app: &tauri::AppHandle,
    kind: Kind,
    setup: &Setup,
    path: &Path,
) -> Result<Zeroizing<String>, String> {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    return Err("L’enrôlement par Rclone est disponible sur ordinateur".into());
    let mut fields = parameters(kind, setup)?;
    let password = Zeroizing::new(random_secret()?);
    let binary = provider::binary()?;
    provider::check_binary_version(&binary).await?;
    let rc = Rc::start(&binary, path).await?;
    rc.call(
        "config/unlock",
        &json!({"configPassword":password.as_str()}),
    )
    .await?;
    if oauth(kind).is_some() {
        use tauri_plugin_shell::ShellExt;
        authorize(kind, &mut fields, |url| {
            #[allow(deprecated)]
            app.shell()
                .open(url, None)
                .map_err(|_| "Impossible d’ouvrir le navigateur système".to_owned())
        })
        .await?;
    }
    // The file is saved before Rclone returns its post-configuration question.
    // A supplied OAuth token and provider identifiers are sufficient at runtime.
    // Never continue its separate authorization flow after checking our grant.
    rc.call("config/create", &json!({"name":REMOTE,"type":kind.backend(),"parameters":fields,"opt":{"nonInteractive":true,"obscure":true,"noOutput":true}})).await?;
    for value in fields.values_mut() {
        value.zeroize();
    }
    drop(rc);
    Ok(password)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    #[ignore = "requires verified Rclone binary and local sockets"]
    async fn real_enrollment_creates_encrypted_profile_over_authenticated_tls() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory
            .path()
            .canonicalize()
            .unwrap()
            .join("connection.conf");
        let binary = provider::binary().unwrap();
        let rc = Rc::start(&binary, &path).await.unwrap();
        let password = random_secret().unwrap();
        rc.call("config/unlock", &json!({"configPassword":password}))
            .await
            .unwrap();
        rc.call("config/create", &json!({"name":REMOTE,"type":"webdav","parameters":{"url":"https://example.test/dav","vendor":"other","user":"fixture","pass":"synthetic-password"},"opt":{"nonInteractive":true,"obscure":true,"noOutput":true}})).await.unwrap();
        let token = json!({"access_token":"synthetic-access","refresh_token":"synthetic-refresh","token_type":"Bearer","expiry":"2030-01-01T00:00:00Z"}).to_string();
        for (name, kind, mut parameters) in [
            (
                "google",
                Kind::GoogleDrive,
                json!({"client_id":"fixture","client_secret":"fixture","scope":"drive.file"}),
            ),
            ("dropbox", Kind::Dropbox, json!({"client_id":"fixture"})),
            (
                "onedrive",
                Kind::Onedrive,
                json!({"client_id":"fixture","access_scopes":"Files.ReadWrite.AppFolder offline_access","root_folder_id":"fixture-root","drive_id":"fixture-drive","drive_type":"personal"}),
            ),
            (
                "kdrive",
                Kind::Kdrive,
                json!({"client_id":"fixture","drive_id":"1","root_folder_id":"private"}),
            ),
        ] {
            parameters["token"] = json!(token);
            rc.call("config/create", &json!({"name":name,"type":kind.backend(),"parameters":parameters,"opt":{"nonInteractive":true,"obscure":true,"noOutput":true}})).await.unwrap();
            let stored = rc.call("config/get", &json!({"name":name})).await.unwrap();
            assert_eq!(stored["type"], kind.backend());
            assert!(stored["token"]
                .as_str()
                .is_some_and(|value| value.contains("synthetic-access")));
        }
        drop(rc);
        let ciphertext = std::fs::read(&path).unwrap();
        assert!(ciphertext.starts_with(b"# Encrypted rclone configuration File"));
        assert!(!ciphertext
            .windows(b"synthetic-password".len())
            .any(|w| w == b"synthetic-password"));
        let settings = provider::Settings {
            kind: Kind::Webdav,
            config_file: path.clone(),
            managed_config: Some(path),
            remote: REMOTE.into(),
            prefix: "fixture".into(),
            credential_id: uuid::Uuid::new_v4().to_string(),
            app_folder_confirmed: false,
        };
        provider::Rclone::authenticate(settings, Zeroizing::new(password))
            .await
            .unwrap();
    }
    #[tokio::test]
    async fn callback_rejects_incorrect_state_and_accepts_the_matching_code() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let request = tokio::spawn(async move {
            for target in [
                "/?state=wrong&code=invalid",
                "/?state=correct&state=wrong&code=invalid",
                "/?state=correct&code=valid-code",
            ] {
                let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
                socket
                    .write_all(
                        format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes(),
                    )
                    .await
                    .unwrap();
                let mut response = Vec::new();
                socket.read_to_end(&mut response).await.unwrap();
            }
        });
        let code = tokio::time::timeout(Duration::from_secs(5), callback(listener, "correct"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(code.as_str(), "valid-code");
        request.await.unwrap();
    }
    #[cfg(target_os = "macos")]
    #[tokio::test]
    #[ignore = "requires an explicitly authorized Google desktop OAuth JSON and interactive owner consent"]
    async fn real_google_account_enrollment_and_encrypted_roundtrip() {
        let source = std::env::var_os("FLUXLOCK_GOOGLE_OAUTH_TEST_JSON")
            .expect("Provide an authorized desktop OAuth JSON path");
        let mut bytes = Zeroizing::new(Vec::new());
        open_regular(Path::new(&source))
            .unwrap()
            .take(65537)
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(bytes.len() <= 65536);
        let credentials: Value = serde_json::from_slice(&bytes).unwrap();
        let installed = credentials
            .get("installed")
            .expect("Desktop application OAuth registration required");
        let mut fields = BTreeMap::from([
            (
                "client_id".into(),
                installed["client_id"].as_str().unwrap().to_owned(),
            ),
            (
                "client_secret".into(),
                installed["client_secret"].as_str().unwrap().to_owned(),
            ),
            ("scope".into(), "drive.file".into()),
        ]);
        authorize(Kind::GoogleDrive, &mut fields, |url| {
            let status = std::process::Command::new("/usr/bin/open")
                .arg(url)
                .status()
                .map_err(storage_error)?;
            if status.success() {
                Ok(())
            } else {
                Err(ERROR.into())
            }
        })
        .await
        .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory
            .path()
            .canonicalize()
            .unwrap()
            .join("connection.conf");
        let password = Zeroizing::new(random_secret().unwrap());
        let rc = Rc::start(&provider::binary().unwrap(), &path)
            .await
            .unwrap();
        rc.call(
            "config/unlock",
            &json!({"configPassword":password.as_str()}),
        )
        .await
        .unwrap();
        rc.call("config/create", &json!({"name":REMOTE,"type":"drive","parameters":fields,"opt":{"nonInteractive":true,"obscure":true,"noOutput":true}})).await.unwrap();
        for value in fields.values_mut() {
            value.zeroize();
        }
        drop(rc);
        let settings = provider::Settings {
            kind: Kind::GoogleDrive,
            config_file: path.clone(),
            managed_config: Some(path),
            remote: REMOTE.into(),
            prefix: format!("FluXlock-qualification/{}", uuid::Uuid::new_v4()),
            credential_id: uuid::Uuid::new_v4().to_string(),
            app_folder_confirmed: false,
        };
        let remote = provider::Rclone::authenticate(settings, password)
            .await
            .unwrap();
        remote.create_root().await.unwrap();
        let key = crate::secure_key::SecureKey::from_slice(&[42u8; 32]);
        let cipher =
            crate::crypto::encrypt_data_secure("synthetic FluXlock qualification", &key).unwrap();
        let file = directory.path().join("source");
        std::fs::write(&file, cipher.as_bytes()).unwrap();
        let name = archive_name(&file).unwrap();
        remote.publish(file, name.clone()).await.unwrap();
        assert!(remote.list().await.unwrap().contains(&name));
        let target = directory.path().join("download");
        remote
            .download(&name, target.clone(), cipher.len() as u64)
            .await
            .unwrap();
        assert_eq!(std::fs::read(target).unwrap(), cipher.as_bytes());
    }
    #[test]
    fn scope_policy_rejects_excess_and_missing_permissions() {
        let spec = oauth(Kind::GoogleDrive).unwrap();
        assert!(verify_scopes(Kind::GoogleDrive, spec.scopes, spec.scopes).is_ok());
        assert!(verify_scopes(
            Kind::GoogleDrive,
            "https://www.googleapis.com/auth/drive",
            spec.scopes
        )
        .is_err());
        assert!(verify_scopes(Kind::GoogleDrive, "", spec.scopes).is_err());
        assert!(verify_scopes(
            Kind::Onedrive,
            "https://graph.microsoft.com/Files.ReadWrite.AppFolder",
            "Files.ReadWrite.AppFolder offline_access"
        )
        .is_ok());
    }
    #[test]
    fn enrollment_fields_are_provider_specific() {
        let fields = BTreeMap::from([
            ("url".into(), "https://example.test/dav".into()),
            ("user".into(), "fixture".into()),
            ("pass".into(), "synthetic".into()),
        ]);
        let mut setup = Setup { fields };
        assert!(parameters(Kind::Webdav, &setup).is_ok());
        setup
            .fields
            .insert("bearer_token_command".into(), "evil".into());
        assert!(parameters(Kind::Webdav, &setup).is_err());
    }
}
