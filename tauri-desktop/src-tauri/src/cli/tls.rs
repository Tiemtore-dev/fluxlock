//! Authenticated local transport. No application bytes precede TLS validation.
//! Vault identity proves an existing unlock; a separate private process seed
//! authenticates management and password-verified one-shot commands while locked.
use crate::{secure_key::SecureKey, AppState};
use base64::{engine::general_purpose::STANDARD, Engine};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls_cli::{rustls, LazyConfigAcceptor, TlsConnector};
use zeroize::Zeroizing;

const NAME: &str = "fluxlock-cli.local";
const NEGOTIATION: Duration = Duration::from_secs(20);
const ALPN: &[u8] = b"fluxlock-cli/2";
const HOST_ALPN: &[u8] = b"fluxlock-cli-host/2";
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    // Both ends are ours: require the hybrid group, without classical fallback.
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(provider)
}
fn refused() -> String {
    "Canal CLI non authentifié : ouvrez localement le même coffre dans l’application ou fluxlock serve --unlock".into()
}

// rcgen's imported PKCS#8 buffer is an ordinary Vec. Use the common core's
// zeroizing signing key instead, so certificate creation need not retain it.
struct CertificateSigner {
    pair: secure_vault_crypto::Ed25519KeyPair,
    public: [u8; 32],
}
impl rcgen::RemoteKeyPair for CertificateSigner {
    fn public_key(&self) -> &[u8] {
        &self.public
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(self.pair.sign(message))
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ED25519
    }
}

#[cfg(test)]
fn identity(
    key: &SecureKey,
    client: bool,
) -> Result<(CertificateDer<'static>, Zeroizing<Vec<u8>>), String> {
    identity_for(key, client, false)
}
fn identity_for(
    key: &SecureKey,
    client: bool,
    host: bool,
) -> Result<(CertificateDer<'static>, Zeroizing<Vec<u8>>), String> {
    // RFC8410 §7: PKCS#8 OneAsymmetricKey containing a 32-byte Ed25519 seed.
    let seed = key.use_key(|raw| {
        secure_vault_crypto::derive_key_hkdf(
            raw,
            Some(if host {
                b"fluxlock/host-ipc/2"
            } else {
                b"fluxlock/local-ipc/2"
            }),
            if client {
                b"fluxlock/cli-tls/client-ed25519/1"
            } else {
                b"fluxlock/cli-tls/server-ed25519/1"
            },
            32,
        )
        .map_err(|_| refused())
    })?;
    let mut der = Zeroizing::new(vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ]);
    der.extend_from_slice(seed.expose_secret());
    let mut params = rcgen::CertificateParams::new(vec![NAME.into()]);
    params.alg = &rcgen::PKCS_ED25519;
    params.serial_number = Some(1u64.into());
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "FluXlock local CLI");
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![if client {
        rcgen::ExtendedKeyUsagePurpose::ClientAuth
    } else {
        rcgen::ExtendedKeyUsagePurpose::ServerAuth
    }];
    let seed_bytes: &[u8; 32] = seed.expose_secret().try_into().map_err(|_| refused())?;
    let pair = secure_vault_crypto::Ed25519KeyPair::from_seed(seed_bytes);
    let public = pair.export_public_key();
    params.key_pair = Some(
        rcgen::KeyPair::from_remote(Box::new(CertificateSigner { pair, public }))
            .map_err(|_| refused())?,
    );
    let certificate = rcgen::Certificate::from_params(params).map_err(|_| refused())?;
    let certificate = CertificateDer::from(certificate.serialize_der().map_err(|_| refused())?);
    Ok((certificate, der))
}

#[cfg(test)]
pub(super) async fn accept<T: AsyncRead + AsyncWrite + Unpin>(
    state: &AppState,
    stream: T,
) -> Result<
    (
        tokio_rustls_cli::server::TlsStream<T>,
        crate::vault::VaultContext,
    ),
    String,
> {
    let (stream, context) = accept_service(state, stream, None).await?;
    Ok((stream, context.ok_or_else(refused)?))
}

pub(super) async fn accept_service<T: AsyncRead + AsyncWrite + Unpin>(
    state: &AppState,
    stream: T,
    host_key: Option<&SecureKey>,
) -> Result<
    (
        tokio_rustls_cli::server::TlsStream<T>,
        Option<crate::vault::VaultContext>,
    ),
    String,
> {
    tokio::time::timeout(NEGOTIATION, async {
        let start = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream)
            .await
            .map_err(|_| refused())?;
        let host = start
            .client_hello()
            .alpn()
            .is_some_and(|mut names| names.any(|name| name == HOST_ALPN));
        let (key, context) = if host {
            let key = host_key.ok_or_else(refused)?;
            (
                key.use_key(|k| Ok::<_, String>(SecureKey::from_slice(k)))?,
                None,
            )
        } else {
            let _life = state.auth_lifecycle.read().await;
            crate::validate_session(state).await?;
            let session = state.vault_session.lock().await;
            let session = session.as_ref().ok_or_else(refused)?;
            (
                session
                    .key
                    .use_key(|k| Ok::<_, String>(SecureKey::from_slice(k)))?,
                Some(crate::vault::VaultContext {
                    vault_id: session.vault_id.clone(),
                    token: state.session_token.lock().await.clone(),
                }),
            )
        };
        let alpn = if host { HOST_ALPN } else { ALPN };
        let config = server_config(&key, host)?;
        drop(key);
        let tls = start
            .into_stream(Arc::new(config))
            .await
            .map_err(|_| refused())?;
        if tls.get_ref().1.alpn_protocol() != Some(alpn) {
            return Err(refused());
        }
        Ok((tls, context))
    })
    .await
    .map_err(|_| refused())?
}

fn server_config(key: &SecureKey, host: bool) -> Result<rustls::ServerConfig, String> {
    let (certificate, der) = identity_for(key, false, host)?;
    let (client_certificate, _) = identity_for(key, true, host)?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(client_certificate).map_err(|_| refused())?;
    let verifier =
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .map_err(|_| refused())?;
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| refused())?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![certificate],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.to_vec())),
        )
        .map_err(|_| refused())?;
    config.alpn_protocols = vec![if host { HOST_ALPN } else { ALPN }.to_vec()];
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(config)
}

pub(super) async fn local_key(
    root: &Path,
    request: &mut super::model::Request,
) -> Result<SecureKey, String> {
    use sqlx::{sqlite::SqliteConnectOptions, Connection};
    let password = &request.password;
    if password.is_empty() || password.len() > 4096 {
        return Err(refused());
    }
    let (id, directory) = crate::vault::ipc_vault_identity(root, request.vault.as_deref())?;
    // Pin the default selection too, including a reconnect while the GUI locks
    // or switches vaults. A password shared by two vaults cannot retarget a call.
    request.vault = Some(id);
    let file = directory.join("sv.db");
    let metadata = std::fs::symlink_metadata(&file).map_err(|_| refused())?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(refused());
    }
    let mut db = sqlx::SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(file)
            .read_only(true)
            .create_if_missing(false)
            .busy_timeout(NEGOTIATION),
    )
    .await
    .map_err(|_| refused())?;
    let rows: Vec<(String,String)> = sqlx::query_as("SELECT CASE WHEN length(CAST(password_hash AS BLOB))<=16384 THEN password_hash END,CASE WHEN length(CAST(crypto_salt AS BLOB))<=256 THEN crypto_salt END FROM users ORDER BY id LIMIT 2")
        .fetch_all(&mut db).await.map_err(|_| refused())?;
    db.close().await.map_err(|_| refused())?;
    if rows.len() != 1 {
        return Err(refused());
    }
    let (hash, salt) = &rows[0];
    let config = crate::crypto::verified_argon2_config(password, hash).map_err(|_| refused())?;
    let salt = STANDARD.decode(salt).map_err(|_| refused())?;
    crate::crypto::derive_key_with_config(password, &salt, &config).map_err(|_| refused())
}

pub(super) async fn connect_with_key<T: AsyncRead + AsyncWrite + Unpin>(
    key: &SecureKey,
    stream: T,
) -> Result<tokio_rustls_cli::client::TlsStream<T>, String> {
    connect_identity(key, stream, false).await
}

pub(super) async fn connect_host<T: AsyncRead + AsyncWrite + Unpin>(
    root: &Path,
    stream: T,
) -> Result<tokio_rustls_cli::client::TlsStream<T>, String> {
    let key = super::host::read(root)?;
    connect_identity(&key, stream, true).await
}

async fn connect_identity<T: AsyncRead + AsyncWrite + Unpin>(
    key: &SecureKey,
    stream: T,
    host: bool,
) -> Result<tokio_rustls_cli::client::TlsStream<T>, String> {
    let (certificate, _) = identity_for(key, false, host)?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).map_err(|_| refused())?;
    let (client_certificate, client_der) = identity_for(key, true, host)?;
    let mut config = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| refused())?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![client_certificate],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_der.to_vec())),
        )
        .map_err(|_| refused())?;
    config.alpn_protocols = vec![if host { HOST_ALPN } else { ALPN }.to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    let tls = tokio::time::timeout(
        NEGOTIATION,
        TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from(NAME).map_err(|_| refused())?, stream),
    )
    .await
    .map_err(|_| refused())?
    .map_err(|_| refused())?;
    if tls.get_ref().1.alpn_protocol() != Some(if host { HOST_ALPN } else { ALPN }) {
        return Err(refused());
    }
    Ok(tls)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn locked_host_channel_still_requires_mutual_tls_and_the_process_identity() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let state = crate::vault::tests::state();
        let key = SecureKey::from_slice(&[81; 32]);
        let wrong = SecureKey::from_slice(&[82; 32]);
        for valid in [true, false] {
            let (client, server) = tokio::io::duplex(16384);
            let (c, s) = tokio::join!(
                connect_identity(if valid { &key } else { &wrong }, client, true),
                accept_service(&state, server, Some(&key))
            );
            assert_eq!(c.is_ok(), valid);
            if valid {
                let mut c = c.unwrap();
                let (mut s, context) = s.unwrap();
                assert!(context.is_none());
                assert_eq!(
                    c.get_ref().1.protocol_version(),
                    Some(rustls::ProtocolVersion::TLSv1_3)
                );
                assert_eq!(
                    c.get_ref()
                        .1
                        .negotiated_key_exchange_group()
                        .unwrap()
                        .name(),
                    rustls::NamedGroup::X25519MLKEM768
                );
                c.write_all(b"authenticated").await.unwrap();
                let mut received = [0; 13];
                s.read_exact(&mut received).await.unwrap();
                assert_eq!(&received, b"authenticated");
            }
        }
    }

    #[tokio::test]
    async fn real_tls_pins_vault_identity_and_rejects_wrong_vault_and_cleartext() {
        let state = crate::AppState::new(&crate::config::Config::from_env());
        let key = SecureKey::new(vec![42; 32]);
        *state.vault_session.lock().await = Some(crate::vault::VaultSession {
            vault_id: "fixture".into(),
            user_id: 1,
            key: SecureKey::new(vec![42; 32]),
        });
        *state.current_user_id.lock().await = Some(1);
        *state.session_token.lock().await = Some("fixture".into());
        for wrong in [false, true] {
            let (client, server) = tokio::io::duplex(16384);
            let other = SecureKey::new(vec![43; 32]);
            let (c, s) = tokio::join!(
                connect_with_key(if wrong { &other } else { &key }, client),
                accept(&state, server)
            );
            assert_eq!(c.is_ok(), !wrong);
            if !wrong {
                assert!(s.is_ok());
                assert_eq!(
                    c.as_ref().unwrap().get_ref().1.protocol_version(),
                    Some(rustls::ProtocolVersion::TLSv1_3)
                );
                assert_eq!(
                    c.as_ref()
                        .unwrap()
                        .get_ref()
                        .1
                        .negotiated_key_exchange_group()
                        .unwrap()
                        .name(),
                    rustls::NamedGroup::X25519MLKEM768
                );
            }
        }
        let (mut client, server) = tokio::io::duplex(16384);
        use tokio::io::AsyncWriteExt;
        client
            .write_all(b"\0\0\0\x10{\"password\":\"x\"}")
            .await
            .unwrap();
        drop(client);
        assert!(accept(&state, server).await.is_err());
        state.vault_session.lock().await.take();
        let (_, server) = tokio::io::duplex(16384);
        assert!(accept(&state, server).await.is_err());
    }

    #[tokio::test]
    async fn anonymous_clients_are_rejected_and_modified_ciphertext_never_yields_plaintext() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let state = crate::AppState::new(&crate::config::Config::from_env());
        let key = SecureKey::new(vec![42; 32]);
        *state.vault_session.lock().await = Some(crate::vault::VaultSession {
            vault_id: "fixture".into(),
            user_id: 1,
            key: SecureKey::new(vec![42; 32]),
        });
        *state.current_user_id.lock().await = Some(1);
        *state.session_token.lock().await = Some("fixture".into());
        let (cert, _) = identity(&key, false).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let mut config = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![ALPN.to_vec()];
        let (c, s) = tokio::io::duplex(16384);
        let (_, server) = tokio::join!(
            TlsConnector::from(Arc::new(config)).connect(ServerName::try_from(NAME).unwrap(), c),
            accept(&state, s)
        );
        assert!(server.is_err(), "anonymous TLS client was accepted");

        let (c, proxy_c) = tokio::io::duplex(16384);
        let (proxy_s, s) = tokio::io::duplex(16384);
        let tamper = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = tamper.clone();
        let (mut cr, mut cw) = tokio::io::split(proxy_c);
        let (mut sr, mut sw) = tokio::io::split(proxy_s);
        let backward = tokio::spawn(async move { tokio::io::copy(&mut sr, &mut cw).await });
        let forward = tokio::spawn(async move {
            let mut buf = [0; 16384];
            loop {
                let n = cr.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                if flag.load(std::sync::atomic::Ordering::Acquire) {
                    buf[n - 1] ^= 1;
                }
                sw.write_all(&buf[..n]).await?;
            }
            Ok::<_, std::io::Error>(())
        });
        let (c, s) = tokio::join!(connect_with_key(&key, c), accept(&state, s));
        let mut c = c.unwrap();
        let (mut s, _) = s.unwrap();
        tamper.store(true, std::sync::atomic::Ordering::Release);
        c.write_all(b"synthetic integrity payload").await.unwrap();
        c.flush().await.unwrap();
        let mut output = [0; 26];
        assert!(tokio::time::timeout(NEGOTIATION, s.read_exact(&mut output))
            .await
            .unwrap()
            .is_err());
        assert_eq!(
            output, [0; 26],
            "modified TLS data released application plaintext"
        );
        forward.abort();
        backward.abort();
    }
}
