//! The agent is a separate local protocol. Owner-only transport and native
//! lifecycle permissions remain necessary even though only public replies cross.
use super::{
    manager::{Signed, Transport},
    wire, Manager,
};
use crate::cli::rpc::StateSource;
use std::{
    path::{Path, PathBuf},
    sync::{atomic::Ordering, Arc},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    task::JoinSet,
};
use zeroize::Zeroizing;
const IO_TIMEOUT: Duration = Duration::from_secs(30);
pub struct Supervisor(tokio::task::JoinHandle<()>);
impl Drop for Supervisor {
    fn drop(&mut self) {
        self.0.abort();
    }
}
struct RuntimeGuard(Arc<Manager>);
impl Drop for RuntimeGuard {
    fn drop(&mut self) {
        self.0.runtime.store(false, Ordering::Release);
        let previous = self.0.transport.borrow().clone();
        self.0.transport.send_replace(Transport {
            generation: previous.generation,
            running: false,
            endpoint: None,
            error: previous.error,
        });
    }
}
#[cfg(unix)]
fn endpoint(root: &Path) -> Result<PathBuf, String> {
    Ok(crate::cli::rpc::endpoint(root)?.with_extension("ssh.sock"))
}
#[cfg(windows)]
fn endpoint(root: &Path) -> Result<String, String> {
    Ok(format!("{}-ssh", crate::cli::rpc::endpoint(root)?))
}
#[cfg(not(any(unix, windows)))]
fn endpoint(_root: &Path) -> Result<String, String> {
    Err("Agent SSH non pris en charge".into())
}
pub fn supervise<S: StateSource>(source: S, root: PathBuf) -> Supervisor {
    let manager = source.state().ssh_agent.clone();
    manager.runtime.store(true, Ordering::Release);
    Supervisor(tokio::spawn(async move {
        let _runtime = RuntimeGuard(manager.clone());
        loop {
            // Register before inspecting desired state so activation cannot lose
            // its notification in the gap before waiting.
            let changed = manager.changed.notified();
            tokio::pin!(changed);
            let (enabled, generation) = manager.desired().await;
            if !enabled {
                let old = manager.transport.borrow().clone();
                if old.generation != generation || old.running {
                    manager.transport.send_replace(Transport {
                        generation,
                        running: false,
                        endpoint: None,
                        error: None,
                    });
                }
                tokio::select! {_=&mut changed=>{},_=tokio::time::sleep(Duration::from_secs(1))=>manager.prune_pending().await}
                continue;
            }
            let endpoint = match endpoint(&root) {
                Ok(endpoint) => endpoint,
                Err(error) => {
                    manager.failure(generation, error).await;
                    continue;
                }
            };
            let mut serving =
                Box::pin(serve(source.clone(), manager.clone(), endpoint, generation));
            let outcome = tokio::select! {result=&mut serving=>Some(result),_=&mut changed=>None};
            drop(serving); // socket/pipe and all accepted clients close first
            if let Some(Err(error)) = outcome {
                manager.failure(generation, error).await;
            }
        }
    }))
}
async fn read<R: AsyncRead + Unpin>(stream: &mut R) -> Result<Zeroizing<Vec<u8>>, String> {
    tokio::time::timeout(IO_TIMEOUT, async {
        let len = stream
            .read_u32()
            .await
            .map_err(|_| "Client SSH interrompu")? as usize;
        if len == 0 || len > wire::MAX_FRAME {
            return Err(wire::invalid());
        }
        let mut bytes = Zeroizing::new(vec![0; len]);
        stream
            .read_exact(&mut bytes)
            .await
            .map_err(|_| wire::invalid())?;
        Ok(bytes)
    })
    .await
    .map_err(|_| "Délai du message SSH dépassé".to_owned())?
}
pub(super) async fn write<W: AsyncWrite + Unpin>(
    stream: &mut W,
    bytes: &[u8],
) -> Result<(), String> {
    if bytes.is_empty() || bytes.len() > wire::MAX_FRAME {
        return Err(wire::invalid());
    }
    tokio::time::timeout(IO_TIMEOUT, async {
        stream.write_u32(bytes.len() as u32).await?;
        stream.write_all(bytes).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| "Écriture SSH expirée")?
    .map_err(|_| "Client SSH interrompu".into())
}
async fn cancelled<S: StateSource>(
    source: &S,
    manager: &Manager,
    generation: u64,
    key: Option<(i64, &str)>,
) {
    loop {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let state = source.state();
        if state.auth_lifecycle.try_read().is_err()
            || !manager.delivery_valid(generation, key).await
            || crate::validate_session(state).await.is_err()
        {
            return;
        }
        if let Some((id, nonce)) = key {
            if !manager.key_current(state, id, nonce).await {
                return;
            }
        }
    }
}
#[derive(Default)]
struct Connection {
    binding: Option<wire::Binding>,
    blocked: bool,
    used: bool,
}
pub(super) async fn connection<S: StateSource, T: AsyncRead + AsyncWrite + Unpin>(
    source: S,
    manager: Arc<Manager>,
    mut stream: T,
) -> Result<(), String> {
    let mut connection = Connection::default();
    loop {
        let bytes = read(&mut stream).await?;
        let mut response = Zeroizing::new(vec![wire::FAILURE]);
        let mut signed = None;
        let mut sensitive = false;
        let generation = manager.desired().await.1;
        match wire::parse(&bytes) {
            Ok(wire::Request::Query) => response = Zeroizing::new(wire::query()),
            Ok(wire::Request::Bind {
                host,
                session,
                signature,
                forwarding,
            }) => {
                // Record forwarding even while the vault has no session/grant.
                // A later unlock must not turn this connection into a local one.
                if connection.blocked
                    || connection.binding.is_some()
                    || connection.used
                    || forwarding
                {
                    connection.blocked = true;
                    response[0] = wire::EXTENSION_FAILURE;
                } else {
                    match wire::Binding::verify(host, session, signature) {
                        Ok(binding) => {
                            connection.binding = Some(binding);
                            response[0] = wire::SUCCESS;
                        }
                        Err(_) => {
                            connection.blocked = true;
                            response[0] = wire::EXTENSION_FAILURE;
                        }
                    }
                }
            }
            Ok(wire::Request::Identities) if !connection.blocked => {
                let identities = manager.identities(source.state()).await.unwrap_or_default();
                sensitive = !identities.is_empty();
                response = Zeroizing::new(wire::identities(&identities));
            }
            Ok(wire::Request::Sign { key, data }) if !connection.blocked => {
                if let Ok(purpose) = wire::purpose(data, key, connection.binding.as_ref()) {
                    connection.used = true;
                    let result = tokio::select! {
                        result=manager.sign(source.state(),key,data,purpose)=>result,
                        _=cancelled(&source,&manager,generation,None)=>return Err("Signature SSH annulée".into()),
                        _=stream.read_u8()=>return Err("Client SSH interrompu ou pipeline pendant consentement".into()),
                    };
                    if let Ok(result) = result {
                        sensitive = true;
                        signed = Some(result);
                    }
                }
            }
            Ok(wire::Request::Remove(key)) if !connection.blocked => {
                if manager.remove_public(Some(key)).await {
                    response[0] = wire::SUCCESS;
                }
            }
            Ok(wire::Request::RemoveAll) if !connection.blocked => {
                manager.remove_public(None).await;
                response[0] = wire::SUCCESS;
            }
            _ => {}
        }
        if let Some(Signed {
            response: signature,
            lease,
            generation,
            key_id,
            nonce,
        }) = signed
        {
            let _lease = lease;
            if !manager
                .delivery_valid(generation, Some((key_id, &nonce)))
                .await
                || crate::validate_session(source.state()).await.is_err()
                || !manager.key_current(source.state(), key_id, &nonce).await
            {
                return Err("Signature SSH retirée avant remise".into());
            }
            tokio::select! {result=write(&mut stream,&signature)=>result?,_=cancelled(&source,&manager,generation,Some((key_id,&nonce)))=>return Err("Remise SSH annulée".into())}
        } else if sensitive {
            let _lease = source.state().auth_lifecycle.clone().read_owned().await;
            if !manager.delivery_valid(generation, None).await
                || crate::validate_session(source.state()).await.is_err()
            {
                return Err("Agent SSH verrouillé avant remise".into());
            }
            tokio::select! {result=write(&mut stream,&response)=>result?,_=cancelled(&source,&manager,generation,None)=>return Err("Remise SSH annulée".into())}
        } else {
            write(&mut stream, &response).await?;
        }
    }
}
#[cfg(unix)]
async fn serve<S: StateSource>(
    source: S,
    manager: Arc<Manager>,
    endpoint: PathBuf,
    generation: u64,
) -> Result<(), String> {
    let (listener, _socket) = crate::cli::rpc::bind_socket(endpoint.clone()).await?;
    manager.transport.send_replace(Transport {
        generation,
        running: true,
        endpoint: Some(endpoint.to_string_lossy().into_owned()),
        error: None,
    });
    let mut jobs = JoinSet::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            accepted=listener.accept(),if jobs.len()<16=>{let(stream,_)=accepted.map_err(|_|"Écoute SSH interrompue")?;if crate::cli::rpc::peer(&stream).is_err(){continue;}let owner=source.clone();let service=manager.clone();jobs.spawn(async move{let _=connection(owner,service,stream).await;});},
            _=jobs.join_next(),if !jobs.is_empty()=>{},
            _=tick.tick()=>manager.prune_pending().await,
        }
    }
}
#[cfg(windows)]
async fn serve<S: StateSource>(
    source: S,
    manager: Arc<Manager>,
    endpoint: String,
    generation: u64,
) -> Result<(), String> {
    let mut listener = crate::autofill::windows_pipe::create(&endpoint, true)?;
    manager.transport.send_replace(Transport {
        generation,
        running: true,
        endpoint: Some(endpoint.clone()),
        error: None,
    });
    let mut jobs = JoinSet::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            connected=listener.connect(),if jobs.len()<16=>{connected.map_err(|_|"Écoute SSH interrompue")?;let stream=std::mem::replace(&mut listener,crate::autofill::windows_pipe::create(&endpoint,false)?);if crate::cli::windows_peer::verify_client(&stream).is_err(){continue;}let owner=source.clone();let service=manager.clone();jobs.spawn(async move{let _=connection(owner,service,stream).await;});},
            _=jobs.join_next(),if !jobs.is_empty()=>{},
            _=tick.tick()=>manager.prune_pending().await,
        }
    }
}
#[cfg(not(any(unix, windows)))]
async fn serve<S: StateSource>(
    _source: S,
    _manager: Arc<Manager>,
    _endpoint: String,
    _generation: u64,
) -> Result<(), String> {
    Err("Agent SSH indisponible sur cette plateforme".into())
}
