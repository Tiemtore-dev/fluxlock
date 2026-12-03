//! A local owner-only service. No WebView can select arbitrary native methods.
use super::{
    access,
    model::{json, Action, Failure, Reply, Request},
};
use crate::AppState;
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinSet;
use zeroize::Zeroizing;
const MAX_FRAME: usize = 64 * 1024 * 1024 + 65536;
const IO_TIMEOUT: Duration = Duration::from_secs(30);

pub trait StateSource: Clone + Send + Sync + 'static {
    fn state(&self) -> &AppState;
    fn changed(&self, _locked: bool) {}
}
impl StateSource for Arc<AppState> {
    fn state(&self) -> &AppState {
        self
    }
}
#[cfg(desktop)]
impl StateSource for tauri::AppHandle {
    fn state(&self) -> &AppState {
        tauri::Manager::state::<AppState>(self).inner()
    }
    fn changed(&self, locked: bool) {
        use tauri::Emitter;
        let _ = self.emit(
            "fluxlock-cli-change",
            if locked { "locked" } else { "changed" },
        );
    }
}

async fn read<T: serde::de::DeserializeOwned, R: AsyncRead + Unpin>(
    io: &mut R,
) -> Result<T, String> {
    read_deadline(io, IO_TIMEOUT).await
}
async fn read_deadline<T: serde::de::DeserializeOwned, R: AsyncRead + Unpin>(
    io: &mut R,
    deadline: Duration,
) -> Result<T, String> {
    let bytes = tokio::time::timeout(deadline, async {
        let len = io
            .read_u32()
            .await
            .map_err(|_| "Lecture du canal interrompue")? as usize;
        if len == 0 || len > MAX_FRAME {
            return Err("Message CLI trop volumineux");
        }
        let mut bytes = Zeroizing::new(vec![0; len]);
        io.read_exact(&mut bytes)
            .await
            .map_err(|_| "Message CLI incomplet")?;
        Ok(bytes)
    })
    .await
    .map_err(|_| "Délai de lecture CLI dépassé")??;
    serde_json::from_slice(&bytes).map_err(|_| "Message CLI invalide".into())
}
async fn write<T: serde::Serialize, W: AsyncWrite + Unpin>(
    io: &mut W,
    value: &T,
) -> Result<(), String> {
    let bytes = Zeroizing::new(serde_json::to_vec(value).map_err(|_| "Réponse CLI invalide")?);
    if bytes.len() > MAX_FRAME {
        return Err("Réponse trop volumineuse ; réduisez la pagination".into());
    }
    tokio::time::timeout(IO_TIMEOUT, async {
        io.write_u32(bytes.len() as u32).await?;
        io.write_all(&bytes).await?;
        io.flush().await
    })
    .await
    .map_err(|_| "Délai d’écriture CLI dépassé")?
    .map_err(|_| "Canal CLI interrompu".into())
}

pub async fn execute(state: &AppState, request: &mut Request) -> Reply {
    ready(state, request, None).await.0
}
async fn ready(
    state: &AppState,
    request: &mut Request,
    remote: Option<&crate::vault::VaultContext>,
) -> (Reply, Option<crate::vault::VaultContext>) {
    let mut delivery = None;
    let result=async{
  if request.version!=1||request.ttl==0||request.ttl>3600{return Err(Failure{code:2,message:"Protocole ou délai CLI invalide".into()});}
  match &request.action{
   Action::Put{record,..}|Action::GenerateKey{record}|Action::ImportTotp{record}|Action::CsvImport{record} if !record.is_object()=>return Err(Failure{code:2,message:"Objet JSON requis pour cette commande".into()}),
   Action::Vaults=>return access::vaults(state).await.map_err(Failure::from),
   Action::SelectVault{id}=>{
    if request.vault.as_deref().is_some_and(|v|v!=id){return Err(Failure{code:2,message:"Les deux identifiants de coffre sont contradictoires".into()});}
    let _life=state.auth_lifecycle.write().await;
    // A CLI assertion of the current selection must not remount or lock it.
    // Native selection still remounts after restore and requires a locked vault.
    if state.db.lock().await.is_some(){
     if let Some(current)=state.selected_vault.lock().await.as_ref().filter(|v|v.descriptor.id==*id){return json(&current.descriptor).map_err(Failure::from);}
    }
    return crate::vault::select(state,id).await.and_then(json).map_err(Failure::from);
   },
   Action::Status=>return access::overview(state).await.map_err(Failure::from),
   Action::BackupInspect{path}=>return crate::backup_manager::read_backup_metadata(&super::dispatch::source(path).map_err(Failure::from)?).and_then(json).map_err(Failure::from),
   Action::CreateVault{name,username,email}=>{
    let _life=state.auth_lifecycle.write().await;
    let created=crate::vault::create(state,crate::vault::CreateVaultRequest{name:name.clone(),username:username.clone(),email:email.clone(),password:std::mem::take(&mut request.password)}).await.map_err(Failure::from)?;
    let result=json(&created.vault).map_err(Failure::from);
    // A one-shot creation never publishes a reusable CLI token.
    crate::commands::session::lock_session(state).await;return result;
   },_=>{}
  }
  let auth=if let Some(context)=remote{access::authorize_remote(state,request,context).await?}else{access::authorize(state,request).await?};
  if auth.owns_session&&matches!(&request.action,Action::SyncPairStart{..}|Action::SyncVisibility{enabled:true}|Action::SshStart{..}){
   let ssh=matches!(&request.action,Action::SshStart{..});
   access::cleanup(state,&auth).await;
   return Err(Failure{code:5,message:if ssh{
    "L’agent SSH exige l’application ouverte, serve --unlock, ou ssh start --foreground avec une durée bornée".into()
   }else{
    "Cette action continue exige le GUI déverrouillé ou serve --unlock avec une durée bornée".into()
   }});
  }
  // A restore owns an exclusive native transaction and must reach rollback or
  // publication. Dropping it on a CLI timer could leave the GUI's pool closed.
  let restoring=matches!(&request.action,Action::BackupRestore{..});
  let timeout=request.ttl;
  let operation=super::dispatch::dispatch(state,auth.context.clone(),request);
  let mut result=if restoring {operation.await.map_err(Failure::from)} else {
   tokio::time::timeout(Duration::from_secs(timeout),operation).await.map_err(|_|Failure{code:5,message:"Durée autorisée de la commande dépassée".into()}).and_then(|r|r.map_err(Failure::from))
  };
  if result.is_ok()&&!matches!(&request.action,Action::Lock|Action::BackupRestore{..}){
   let _life=state.auth_lifecycle.read().await;
   if crate::vault::check_context(state,&auth.context,true).await.is_err()||crate::validate_session(state).await.is_err(){
    if let Ok(value)=&mut result{crate::sync_journal::wipe_json(value);}
    result=Err(Failure{code:5,message:"Le coffre a été verrouillé ou changé avant la remise du résultat".into()});
   }
  }
  access::cleanup(state,&auth).await;
  if result.is_ok()&&!matches!(&request.action,Action::Lock|Action::BackupRestore{..}){
    delivery=Some(crate::vault::VaultContext{vault_id:auth.context.vault_id.clone(),token:if auth.owns_session{None}else{auth.context.token.clone()}});
  }
  result
 }.await;
    use zeroize::Zeroize;
    request.password.zeroize();
    request.action.wipe();
    (Reply::result(result), delivery)
}
#[cfg(test)]
async fn connection<S: StateSource, T: AsyncRead + AsyncWrite + Unpin>(
    source: S,
    stream: T,
) -> Result<(), String> {
    connection_with_context(source, stream, None).await
}
async fn connection_with_context<S: StateSource, T: AsyncRead + AsyncWrite + Unpin>(
    source: S,
    mut stream: T,
    remote: Option<crate::vault::VaultContext>,
) -> Result<(), String> {
    let mut request: Request = read(&mut stream).await?;
    if let Some(context) = &remote {
        let _lease = crate::vault::access(source.state(), context).await?;
        if request
            .vault
            .as_deref()
            .is_some_and(|id| id != context.vault_id)
        {
            return Err("Autre coffre refusé sur ce canal".into());
        }
    }
    let changes = !matches!(
        &request.action,
        Action::Vaults
            | Action::Status
            | Action::BackupInspect { .. }
            | Action::List { .. }
            | Action::Get { .. }
            | Action::TotpCode { .. }
            | Action::FileExport { .. }
            | Action::NoteExport { .. }
            | Action::CsvExport { .. }
            | Action::SyncStatus
            | Action::SyncPeers
            | Action::SyncConflicts { .. }
            | Action::SyncVersion { .. }
            | Action::SyncPairStatus { .. }
            | Action::Credentials { .. }
            | Action::SshStatus
            | Action::SshPublic { .. }
    );
    let (reply, delivery) = ready(source.state(), &mut request, remote.as_ref()).await;
    if changes {
        source.changed(source.state().session_token.lock().await.is_none());
    }
    if let Some(context) = delivery {
        let state = source.state();
        let life = state.auth_lifecycle.read().await;
        let current = state.session_token.lock().await.clone();
        if crate::vault::check_context(state, &context, false)
            .await
            .is_err()
            || current != context.token
        {
            drop(life);
            return write(
                &mut stream,
                &Reply::result(Err(Failure {
                    code: 5,
                    message: "Contexte modifié avant la remise du résultat".into(),
                })),
            )
            .await;
        }
        // Hold authorization until the last byte is queued. A fair-lock writer
        // (GUI lock/switch) cancels a stalled output instead of waiting for it.
        let revoked = async {
            loop {
                tokio::time::sleep(Duration::from_millis(10)).await;
                if state.auth_lifecycle.try_read().is_err()
                    || (context.token.is_some() && crate::validate_session(state).await.is_err())
                {
                    break;
                }
            }
        };
        tokio::select! {result=write(&mut stream,&reply)=>result,_=revoked=>Err("Remise CLI annulée par le verrouillage".into())}
    } else {
        write(&mut stream, &reply).await
    }
}

async fn secure_connection<S: StateSource, T: AsyncRead + AsyncWrite + Unpin>(
    source: S,
    stream: T,
    identity: Arc<super::host::Identity>,
    commands: Arc<tokio::sync::Mutex<()>>,
) -> Result<(), String> {
    let (stream, context) = super::tls::accept_service(source.state(), stream, Some(&identity.key)).await?;
    // Never let a second CLI request borrow a one-shot session and outlive its cleanup.
    let _command = commands.lock().await;
    connection_with_context(source, stream, context).await
}

/// Probe availability without sending application data or trusting a reply.
pub async fn available(root: &Path) -> Result<bool, String> {
    if !root.exists() {
        return Ok(false);
    }
    #[cfg(unix)]
    let connected = tokio::net::UnixStream::connect(endpoint(root)?).await;
    #[cfg(windows)]
    let connected = tokio::net::windows::named_pipe::ClientOptions::new().open(endpoint(root)?);
    #[cfg(any(unix, windows))]
    return match connected {
        Ok(_) => Ok(true),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(false)
        }
        Err(_) => Err("Canal CLI occupé ou inaccessible".into()),
    };
    #[cfg(not(any(unix, windows)))]
    Ok(false)
}

fn root_hash(root: &Path) -> Result<String, String> {
    let root = root.canonicalize().map_err(|_| "Racine CLI inaccessible")?;
    #[cfg(unix)]
    let bytes = {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(&root).map_err(|_| "Profil CLI inaccessible")?;
        format!("fluxlock/profile/1/{}/{}", m.dev(), m.ino()).into_bytes()
    };
    #[cfg(windows)]
    let bytes = {
        use std::os::windows::ffi::OsStrExt;
        root.as_os_str()
            .encode_wide()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<u8>>()
    };
    #[cfg(not(any(unix, windows)))]
    let bytes = root
        .to_str()
        .ok_or("Chemin du profil non UTF-8")?
        .as_bytes()
        .to_vec();
    Ok(hex::encode(Sha256::digest(bytes))[..24].to_owned())
}

#[cfg(unix)]
pub(crate) fn endpoint(root: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let uid = unsafe { libc::geteuid() };
    let dir = PathBuf::from(format!("/tmp/fluxlock-cli-{uid}"));
    crate::vault::private_directory(&dir)?;
    let meta = std::fs::symlink_metadata(&dir).map_err(|_| "Répertoire CLI inaccessible")?;
    if meta.uid() != uid || meta.permissions().mode() & 0o777 != 0o700 {
        return Err("Répertoire CLI occupé ou permissions incorrectes".into());
    }
    Ok(dir.join(format!("{}.sock", root_hash(root)?)))
}
#[cfg(unix)]
pub(crate) struct SocketGuard {
    path: PathBuf,
    inode: u64,
}
#[cfg(unix)]
impl Drop for SocketGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if std::fs::symlink_metadata(&self.path)
            .is_ok_and(|m| m.ino() == self.inode && m.file_type().is_socket())
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}
#[cfg(unix)]
pub(crate) fn peer(stream: &tokio::net::UnixStream) -> Result<(), String> {
    if stream
        .peer_cred()
        .map_err(|_| "Identité du canal inaccessible")?
        .uid()
        != unsafe { libc::geteuid() }
    {
        return Err("Autre utilisateur système refusé".into());
    }
    Ok(())
}
#[cfg(unix)]
pub async fn request(root: &Path, request: &mut Request) -> Result<Option<Reply>, String> {
    let path = endpoint(root)?;
    let stream = match tokio::net::UnixStream::connect(&path).await {
        Ok(s) => s,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(None)
        }
        Err(_) => return Err("Canal CLI indisponible".into()),
    };
    peer(&stream)?;
    let (mut stream, host) = if request.action.host_channel() {
        (super::tls::connect_host(root, stream).await?, true)
    } else {
        let key = super::tls::local_key(root, request).await?;
        match super::tls::connect_with_key(&key, stream).await {
            Ok(tls) => (tls, false),
            Err(_) => {
                // Locked GUI: reconnect using the separate authenticated process identity.
                // No application data has been sent. Never fall back to direct SQLite access.
                let stream = tokio::net::UnixStream::connect(&path).await.map_err(|_| "Canal CLI indisponible")?;
                peer(&stream)?;
                (super::tls::connect_host(root, stream).await?, true)
            }
        }
    };
    if !host && !request.action.requires_service_password() {
        use zeroize::Zeroize;
        request.password.zeroize();
    }
    let deadline = if matches!(&request.action, Action::BackupRestore { .. }) {
        Duration::from_secs(86400)
    } else {
        Duration::from_secs(request.ttl.saturating_add(60).min(3660))
    };
    let result = write(&mut stream, request).await;
    use zeroize::Zeroize;
    request.password.zeroize();
    request.action.wipe();
    result?;
    read_deadline(&mut stream, deadline).await.map(Some)
}
#[cfg(unix)]
pub(crate) async fn bind_socket(
    path: PathBuf,
) -> Result<(tokio::net::UnixListener, SocketGuard), String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if !meta.file_type().is_socket() || meta.uid() != unsafe { libc::geteuid() } {
            return Err("Endpoint CLI occupé".into());
        }
        match tokio::net::UnixStream::connect(&path).await {
            Ok(_) => return Err("Un service CLI est déjà actif".into()),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                ) => {}
            Err(_) => return Err("Endpoint CLI inaccessible".into()),
        }
        std::fs::remove_file(&path).map_err(|_| "Endpoint CLI non récupérable")?;
    }
    let listener = tokio::net::UnixListener::bind(&path).map_err(|_| "Écoute CLI refusée")?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| "Protection du socket CLI impossible")?;
    let socket = SocketGuard {
        inode: std::fs::symlink_metadata(&path)
            .map_err(|_| "Socket CLI inaccessible")?
            .ino(),
        path,
    };
    Ok((listener, socket))
}

#[cfg(unix)]
pub(crate) fn endpoint_display(root: &Path) -> Result<String, String> {
    Ok(endpoint(root)?.to_string_lossy().into_owned())
}

#[cfg(unix)]
pub(crate) async fn serve_local_ready<S: StateSource>(
    source: S,
    root: PathBuf,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    ready: Option<tokio::sync::oneshot::Sender<String>>,
) -> Result<(), String> {
    let path = endpoint(&root)?;
    let display = path.to_string_lossy().into_owned();
    let (listener, _socket) = bind_socket(path).await?;
    let identity = Arc::new(super::host::Identity::publish(&root)?);
    let commands = Arc::new(tokio::sync::Mutex::new(()));
    if let Some(tx) = ready {
        let _ = tx.send(display);
    }
    let mut jobs = JoinSet::new();
    loop {
        tokio::select! {
         accepted=listener.accept(),if jobs.len()<4=>{let(stream,_)=accepted.map_err(|_|"Écoute CLI interrompue")?;if peer(&stream).is_err(){continue;}let source=source.clone();let identity=identity.clone();let commands=commands.clone();jobs.spawn(async move{let _=secure_connection(source,stream,identity,commands).await;});},
         _=jobs.join_next(),if !jobs.is_empty()=>{},
         _=shutdown.changed()=>break,
        }
    }
    // Stop accepting first, then let accepted mutations reach their native
    // cleanup/rollback. Dropping JoinSet would abort them at an arbitrary await.
    while jobs.join_next().await.is_some() {}
    Ok(())
}

#[cfg(windows)]
pub(crate) fn endpoint(root: &Path) -> Result<String, String> {
    Ok(format!(r"\\.\pipe\fluxlock-cli-{}", root_hash(root)?))
}
#[cfg(windows)]
pub(crate) fn endpoint_display(root: &Path) -> Result<String, String> {
    endpoint(root)
}
#[cfg(windows)]
pub async fn request(root: &Path, request: &mut Request) -> Result<Option<Reply>, String> {
    let client = match tokio::net::windows::named_pipe::ClientOptions::new().open(endpoint(root)?) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("Canal CLI occupé ou inaccessible".into()),
    };
    super::windows_peer::verify_server(&client)?;
    let (mut client, host) = if request.action.host_channel() {
        (super::tls::connect_host(root, client).await?, true)
    } else {
        let key = super::tls::local_key(root, request).await?;
        match super::tls::connect_with_key(&key, client).await {
            Ok(tls) => (tls, false),
            Err(_) => {
                let client = tokio::net::windows::named_pipe::ClientOptions::new().open(endpoint(root)?)
                    .map_err(|_| "Canal CLI indisponible")?;
                super::windows_peer::verify_server(&client)?;
                (super::tls::connect_host(root, client).await?, true)
            }
        }
    };
    if !host && !request.action.requires_service_password() {
        use zeroize::Zeroize;
        request.password.zeroize();
    }
    let deadline = if matches!(&request.action, Action::BackupRestore { .. }) {
        Duration::from_secs(86400)
    } else {
        Duration::from_secs(request.ttl.saturating_add(60).min(3660))
    };
    let result = write(&mut client, request).await;
    use zeroize::Zeroize;
    request.password.zeroize();
    request.action.wipe();
    result?;
    read_deadline(&mut client, deadline).await.map(Some)
}
#[cfg(windows)]
pub(crate) async fn serve_local_ready<S: StateSource>(
    source: S,
    root: PathBuf,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    ready: Option<tokio::sync::oneshot::Sender<String>>,
) -> Result<(), String> {
    let name = endpoint(&root)?;
    let mut listener = crate::autofill::windows_pipe::create(&name, true)?;
    let identity = Arc::new(super::host::Identity::publish(&root)?);
    let commands = Arc::new(tokio::sync::Mutex::new(()));
    if let Some(tx) = ready {
        let _ = tx.send(name.clone());
    }
    let mut jobs = JoinSet::new();
    loop {
        tokio::select! {
         connected=listener.connect(),if jobs.len()<4=>{connected.map_err(|_|"Écoute CLI interrompue")?;let stream=std::mem::replace(&mut listener,crate::autofill::windows_pipe::create(&name,false)?);if super::windows_peer::verify_client(&stream).is_err(){continue;}let source=source.clone();let identity=identity.clone();let commands=commands.clone();jobs.spawn(async move{let _=secure_connection(source,stream,identity,commands).await;});},
         _=jobs.join_next(),if !jobs.is_empty()=>{},
         _=shutdown.changed()=>break,
        }
    }
    // Stop accepting first, then let accepted mutations reach their native
    // cleanup/rollback. Dropping JoinSet would abort them at an arbitrary await.
    while jobs.join_next().await.is_some() {}
    Ok(())
}
#[cfg(not(any(unix, windows)))]
pub(crate) fn endpoint_display(_root: &Path) -> Result<String, String> {
    Err("Service local non pris en charge sur cette plateforme".into())
}
#[cfg(not(any(unix, windows)))]
pub async fn request(_root: &Path, _request: &mut Request) -> Result<Option<Reply>, String> {
    Ok(None)
}
#[cfg(not(any(unix, windows)))]
pub(crate) async fn serve_local_ready<S: StateSource>(
    _source: S,
    _root: PathBuf,
    _shutdown: tokio::sync::watch::Receiver<bool>,
    _ready: Option<tokio::sync::oneshot::Sender<String>>,
) -> Result<(), String> {
    Err("Service local non pris en charge sur cette plateforme".into())
}

async fn serve_local<S: StateSource>(
    source: S,
    root: PathBuf,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), String> {
    serve_local_ready(source, root, shutdown, None).await
}

pub async fn serve_until<S: StateSource>(
    source: S,
    root: PathBuf,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), String> {
    let manager = source.state().ssh_agent.clone();
    let supervisor = crate::ssh_agent::supervise(source.clone(), root.clone());
    let result = serve_local(source, root, shutdown).await;
    let _ = manager.stop().await;
    drop(supervisor);
    result
}
pub async fn serve<S: StateSource>(source: S, root: PathBuf) -> Result<(), String> {
    let (_keep, shutdown) = tokio::sync::watch::channel(false);
    serve_until(source, root, shutdown).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        pin::Pin,
        sync::{
            atomic::{AtomicBool, Ordering},
            Mutex,
        },
        task::{Context, Poll},
    };
    use tokio::io::{DuplexStream, ReadBuf};
    struct Gate {
        inner: DuplexStream,
        attempted: Arc<tokio::sync::Notify>,
        open: Arc<AtomicBool>,
        waiter: Arc<Mutex<Option<std::task::Waker>>>,
    }
    impl AsyncRead for Gate {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            b: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, b)
        }
    }
    impl AsyncWrite for Gate {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            b: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.attempted.notify_one();
            if !self.open.load(Ordering::Acquire) {
                *self.waiter.lock().unwrap() = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_write(cx, b)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }
    #[tokio::test]
    async fn a_reply_stalled_before_delivery_cannot_release_a_secret_after_gui_lock() {
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(crate::vault::tests::state());
        crate::vault::initialize(&state, dir.path()).await.unwrap();
        let created = crate::vault::create(
            &state,
            crate::vault::CreateVaultRequest {
                name: "CLI fixture".into(),
                username: "fixture".into(),
                email: "fixture@example.test".into(),
                password: "synthetic CLI master password".into(),
            },
        )
        .await
        .unwrap();
        let context = crate::vault::VaultContext {
            vault_id: created.vault.id.clone(),
            token: created.auth.token.clone(),
        };
        let id = crate::commands::create_password_service(
            crate::CreatePasswordRequest {
                title: "Fixture".into(),
                username: None,
                password: "synthetic CLI secret".into(),
                url: None,
                notes: None,
                category: None,
                totp_secret: None,
            },
            &state,
            context,
        )
        .await
        .unwrap();
        let (mut client, server) = tokio::io::duplex(32768);
        let attempted = Arc::new(tokio::sync::Notify::new());
        let open = Arc::new(AtomicBool::new(false));
        let waiter = Arc::new(Mutex::new(None));
        let gate = Gate {
            inner: server,
            attempted: attempted.clone(),
            open: open.clone(),
            waiter: waiter.clone(),
        };
        let handler_state = state.clone();
        let handler = tokio::spawn(async move { connection(handler_state, gate).await });
        let request = Request {
            version: 1,
            vault: Some(created.vault.id),
            password: "synthetic CLI master password".into(),
            action: Action::Get {
                kind: super::super::model::Kind::Passwords,
                id,
                reveal: true,
            },
            ttl: 30,
        };
        write(&mut client, &request).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), attempted.notified())
            .await
            .unwrap();
        let locking = state.clone();
        let lock = tokio::spawn(async move {
            let _life = locking.auth_lifecycle.write().await;
            crate::commands::session::lock_session(&locking).await;
        });
        tokio::time::timeout(Duration::from_secs(2), lock)
            .await
            .expect("Une sortie bloquée ne doit pas empêcher le verrouillage")
            .unwrap();
        open.store(true, Ordering::Release);
        if let Some(waker) = waiter.lock().unwrap().take() {
            waker.wake();
        }
        let reply: Result<Reply, _> = read(&mut client).await;
        let _ = handler.await;
        assert!(
            reply.is_err() || !reply.as_ref().unwrap().ok,
            "Une réponse sensible a été remise après le verrouillage GUI"
        );
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn graceful_shutdown_finishes_an_accepted_native_command_before_dropping_its_state() {
        #[derive(Clone)]
        struct Observed {
            state: Arc<AppState>,
            accepted: Arc<tokio::sync::Notify>,
            armed: Arc<AtomicBool>,
        }
        impl StateSource for Observed {
            fn state(&self) -> &AppState {
                if self.armed.load(Ordering::Acquire) {
                    self.accepted.notify_one();
                }
                &self.state
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(crate::vault::tests::state());
        crate::vault::initialize(&state, dir.path()).await.unwrap();
        let _created = crate::vault::create(
            &state,
            crate::vault::CreateVaultRequest {
                name: "TLS shutdown fixture".into(),
                username: "fixture".into(),
                email: "fixture@example.test".into(),
                password: "synthetic shutdown master".into(),
            },
        )
        .await
        .unwrap();
        let tls_key = state
            .vault_session
            .lock()
            .await
            .as_ref()
            .unwrap()
            .key
            .use_key(|key| Ok::<_, String>(crate::secure_key::SecureKey::from_slice(key)))
            .unwrap();
        let path = endpoint(dir.path()).unwrap();
        let root = dir.path().to_owned();
        let accepted = Arc::new(tokio::sync::Notify::new());
        let armed = Arc::new(AtomicBool::new(false));
        let source = Observed {
            state: state.clone(),
            accepted: accepted.clone(),
            armed: armed.clone(),
        };
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        let server = tokio::spawn(async move { serve_until(source, root, shutdown).await });
        let client = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(client) = tokio::net::UnixStream::connect(&path).await {
                    break client;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let mut client = super::super::tls::connect_with_key(&tls_key, client)
            .await
            .unwrap();
        let lease = state.auth_lifecycle.write().await;
        armed.store(true, Ordering::Release);
        let request = Request {
            version: 1,
            vault: None,
            password: String::new(),
            action: Action::Status,
            ttl: 30,
        };
        write(&mut client, &request).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), accepted.notified())
            .await
            .unwrap();
        stop.send(true).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !server.is_finished(),
            "Le service a abandonné une commande native acceptée"
        );
        drop(lease);
        let reply: Reply = read(&mut client).await.unwrap();
        assert!(reply.ok);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn routine_rpc_uses_real_mutual_tls_without_transporting_the_master() {
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(crate::vault::tests::state());
        crate::vault::initialize(&state, dir.path()).await.unwrap();
        crate::vault::create(
            &state,
            crate::vault::CreateVaultRequest {
                name: "Wire fixture".into(),
                username: "fixture".into(),
                email: "fixture@example.test".into(),
                password: "synthetic wire master".into(),
            },
        )
        .await
        .unwrap();
        let (listener, _socket) = bind_socket(endpoint(dir.path()).unwrap()).await.unwrap();
        let serving = state.clone();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (mut stream, _) = super::super::tls::accept(&serving, stream).await.unwrap();
            let received: Request = read(&mut stream).await.unwrap();
            assert!(
                received.password.is_empty(),
                "routine IPC transported a master password"
            );
            write(
                &mut stream,
                &Reply::result(Ok(serde_json::json!({"authenticated":true}))),
            )
            .await
            .unwrap();
        });
        let mut command = Request {
            version: 1,
            vault: None,
            password: "synthetic wire master".into(),
            action: Action::List { kind: super::super::model::Kind::Passwords, offset: 0, limit: 10 },
            ttl: 30,
        };
        let result = request(dir.path(), &mut command).await.unwrap().unwrap();
        assert!(result.ok && result.data["authenticated"] == true);
        assert!(command.password.is_empty());
        task.await.unwrap();
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn locked_gui_supports_management_switching_and_password_verified_one_shots() {
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(crate::vault::tests::state());
        crate::vault::initialize(&state, dir.path()).await.unwrap();
        let password = "synthetic locked GUI master";
        let create = || crate::vault::CreateVaultRequest {
            name: "IPC fixture".into(), username: "fixture".into(),
            email: "fixture@example.test".into(), password: password.into(),
        };
        let first = crate::vault::create(&state, create()).await.unwrap();
        crate::commands::session::lock_session(&state).await;
        let second = crate::vault::create(&state, create()).await.unwrap();
        let token = state.session_token.lock().await.clone();
        let mut status = Request { version: 1, vault: None, password: String::new(), action: Action::Status, ttl: 30 };
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let source = state.clone();
        let root = dir.path().to_owned();
        let serving = tokio::spawn(async move { serve_local_ready(source, root, shutdown, Some(tx)).await });
        tokio::time::timeout(Duration::from_secs(5), rx).await.unwrap().unwrap();
        assert!(request(dir.path(), &mut status).await.unwrap().unwrap().ok);
        let command = |action, password: &str| Request { version: 1, vault: None, password: password.into(), action, ttl: 30 };
        let mut list = command(Action::Vaults, "");
        assert!(request(dir.path(), &mut list).await.unwrap().unwrap().ok);
        let mut same = command(Action::SelectVault { id: second.vault.id.clone() }, "");
        assert!(request(dir.path(), &mut same).await.unwrap().unwrap().ok);
        assert_eq!(*state.session_token.lock().await, token, "idempotent selection locked the GUI");
        let mut other = command(Action::SelectVault { id: first.vault.id.clone() }, "");
        assert!(!request(dir.path(), &mut other).await.unwrap().unwrap().ok);
        let mut lock = command(Action::Lock, "");
        assert!(request(dir.path(), &mut lock).await.unwrap().unwrap().ok);
        assert!(request(dir.path(), &mut other).await.unwrap().unwrap().ok);
        // Knowing the transport seed alone must never unlock or reveal a vault.
        let raw = tokio::net::UnixStream::connect(endpoint(dir.path()).unwrap()).await.unwrap();
        let mut raw = super::super::tls::connect_host(dir.path(), raw).await.unwrap();
        write(&mut raw, &command(Action::List { kind: super::super::model::Kind::Passwords, offset: 0, limit: 10 }, "")).await.unwrap();
        let refused: Reply = read(&mut raw).await.unwrap();
        assert!(!refused.ok);
        assert!(state.session_token.lock().await.is_none());
        let mut read = command(Action::List { kind: super::super::model::Kind::Passwords, offset: 0, limit: 10 }, password);
        assert!(request(dir.path(), &mut read).await.unwrap().unwrap().ok);
        assert_eq!(read.vault.as_deref(), Some(first.vault.id.as_str()));
        assert!(read.password.is_empty());
        assert!(state.session_token.lock().await.is_none(), "one-shot left GUI unlocked");
        assert!(state.vault_session.lock().await.is_none());
        let mut wrong = command(Action::Unlock, "incorrect synthetic master");
        assert!(request(dir.path(), &mut wrong).await.is_err());
        assert!(state.session_token.lock().await.is_none());
        let mut retry = command(Action::Unlock, password);
        assert!(request(dir.path(), &mut retry).await.unwrap().unwrap().ok);
        assert!(state.session_token.lock().await.is_none());
        stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), serving).await.unwrap().unwrap().unwrap();
        assert!(super::super::host::read(dir.path()).is_err());
    }

}
