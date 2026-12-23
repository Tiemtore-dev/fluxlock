//! Commands — Commandes Tauri exposées au frontend.
//!
//! C1: transfer_create_offer       — Crée une offre (sender): TCP/TLS listener + mDNS + wormhole
//! C2: transfer_connect             — Connecte et handshake (receiver)
//! C3: transfer_confirm_and_execute — Confirme safety number + transfère (sender ou receiver)
//! C4: transfer_scan_local_network  — Scan mDNS + IPv6
//! C7: transfer_get_status          — Statut d'un transfert en cours
//! C8: transfer_cancel              — Annule un transfert
//! C16: transfer_start_sync_pairing — Démarre l'appairage sync (initiateur, background)
//! C17: transfer_join_sync_pairing  — Rejoint l'appairage sync (joiner, bloquant)
//!
//! ## Architecture de sécurité
//! Toutes les connexions passent par TLS (transport.rs) + SecureSession
//! (ChaCha20-Poly1305) pour les messages post-handshake.

use serde::{Serialize, Deserialize};
use tokio::sync::Mutex;
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

use super::discovery::{DiscoveryService, DiscoveredPeer};
use super::handshake;
use super::trust_store::TrustStore;
use super::transport::{TransportListener, TransportConnection, connect_to_peer};
use super::protocol::{self, TransferMessage, TransferItem, TransferItemType, DEFAULT_TRANSFER_PORT, CHUNK_DATA_SIZE};
use super::session::SecureSession;
use super::{ConnectionMethod, TransferState, TransferInfo, WORMHOLE_TTL_SECS};



type TransferPasswordPayload = crate::CreatePasswordRequest;

/// Fail closed for authenticated fields, and retain the full linked TOTP URI.
async fn pack_password(
    db: &crate::database::Database, key: &crate::secure_key::SecureKey, user_id: i64, id: i64,
) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let root=crate::password_store::migrate(db,key,user_id).await?;
    let pw = db.get_password(id,user_id).await.map_err(|_|"Lecture du mot de passe impossible")?.ok_or("Mot de passe sélectionné absent")?;
    let read=|value:&str,field:&str|crate::password_store::decrypt(&pw,&root,field,value,key);
    let mut payload = TransferPasswordPayload { title:String::new(), username:None, password:String::new(), url:None, notes:None, category:None, totp_secret:None };
    payload.title = read(&pw.title,"title")?;
    payload.password = read(&pw.password,"password")?;
    payload.username = pw.username.as_deref().map(|v| read(v,"username")).transpose()?;
    payload.url = pw.url.as_deref().map(|v| read(v,"url")).transpose()?;
    payload.notes = pw.notes.as_deref().map(|v| read(v,"notes")).transpose()?;
    payload.category = pw.category.as_deref().map(|v| read(v,"category")).transpose()?;
    payload.totp_secret = pw.totp_secret.as_deref().filter(|s| !s.is_empty()).map(|v| read(v,"totp_secret")).transpose()?;
    if let Some(secret) = payload.totp_secret.as_deref() {
        secure_vault_crypto::TotpConfig::parse(secret).map_err(|_| "Configuration TOTP altérée")?;
    }
    serde_json::to_vec(&payload).map(zeroize::Zeroizing::new).map_err(|_| "Sérialisation du mot de passe impossible".into())
}

/// Métadonnées d'un fichier sérialisées en tête du flux de transfert
#[derive(Debug, Serialize, Deserialize)]
struct TransferFileMetadata {
    pub filename: String,       // nom chiffré (on le re-chiffrera côté receiver)
    pub original_size: i64,
    pub mime_type: Option<String>,
    pub integrity_hash: Option<String>,
}

impl Drop for TransferFileMetadata {
    fn drop(&mut self) {
        self.filename.zeroize();
        if let Some(ref mut m) = self.mime_type { m.zeroize(); }
        if let Some(ref mut h) = self.integrity_hash { h.zeroize(); }
    }
}

/// Rôle dans le transfert
#[derive(Debug, Clone, PartialEq)]
pub enum TransferRole {
    Sender,
    Receiver,
}

/// État global du module de transfert
pub struct TransferManager {
    pub(crate) visual: Arc<Mutex<super::visual::Hub>>,
    pub(crate) pending_pairings: Arc<Mutex<HashMap<String, super::pairing::Pending>>>,
    pub(crate) group: Arc<Mutex<crate::sync_group::flow::Hub>>,
    pub discovery: DiscoveryService,
    pub trust_store: Arc<Mutex<TrustStore>>,
    pub active_transfers: Arc<Mutex<HashMap<String, TransferInfo>>>,
    /// Only one local offer can own the advertised endpoint.
    active_offer: Arc<Mutex<Option<(String, tokio::task::JoinHandle<()>)>>>,
    registry_sync_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    pub(crate) sync_activity: crate::sync_activity::Tracker,
    /// Active transport connections keyed by transfer_id
    pub active_connections: Arc<Mutex<HashMap<String, TransportConnection>>>,
    /// Active secure sessions keyed by transfer_id (post-handshake)
    pub active_sessions: Arc<Mutex<HashMap<String, SecureSession>>>,
    /// Transfer roles keyed by transfer_id
    pub transfer_roles: Arc<Mutex<HashMap<String, TransferRole>>>,
    /// Pending items to transfer keyed by transfer_id → (item_type, item_ids)
    pub pending_items: Arc<Mutex<HashMap<String, (String, Vec<i64>)>>>,
    pub incoming_items: Arc<Mutex<HashMap<String, Vec<TransferItemType>>>>,
    /// Whether this device is visible on the network (mDNS discoverable)
    pub visible: Arc<Mutex<bool>>,
    pub peer_name: String,
}

impl TransferManager {
    pub fn new(app_data_dir: &std::path::Path, peer_name: &str) -> Result<Self, String> {
        let trust_store = TrustStore::load(app_data_dir)?;
        let visible = Arc::new(Mutex::new(false));
        let discovery = DiscoveryService::new(peer_name, visible.clone());

        Ok(Self {
            visual: Default::default(),
            pending_pairings: Default::default(),
            group: Default::default(),
            discovery,
            trust_store: Arc::new(Mutex::new(trust_store)),
            active_transfers: Arc::new(Mutex::new(HashMap::new())),
            active_offer: Arc::new(Mutex::new(None)),
            registry_sync_task: Mutex::new(None),
            sync_activity: Default::default(),
            active_connections: Arc::new(Mutex::new(HashMap::new())),
            active_sessions: Arc::new(Mutex::new(HashMap::new())),
            transfer_roles: Arc::new(Mutex::new(HashMap::new())),
            pending_items: Arc::new(Mutex::new(HashMap::new())),
            incoming_items: Arc::new(Mutex::new(HashMap::new())),
            visible,
            peer_name: peer_name.to_string(),
        })
    }

    pub(crate) async fn start_registry_sync(&self, state: &crate::AppState) -> Result<(), String> {
        let mut task = self.registry_sync_task.lock().await;
        if task.as_ref().is_some_and(|task| !task.is_finished()) {
            return Ok(());
        }
        let token = state.session_token.lock().await.clone().ok_or("Session inactive")?;
        let fingerprint = self.trust_store.lock().await.local_sync_fingerprint()?;
        self.discovery.set_trust_info(Some(fingerprint), Vec::new()).await;
        let listener = TransportListener::bind(0).await?;
        let worker = super::registry_sync::RegistrySync {
            group: self.group.clone(),
            trust_store: self.trust_store.clone(),
            session_token: state.session_token.clone(),
            isolation: state.isolation_mode.clone(),
            token,
            content: Some(super::content_sync::Runtime::new(state, self.sync_activity.clone()).await?),
        };
        *task = Some(tokio::spawn(worker.run(listener, self.discovery.clone())));
        Ok(())
    }

    pub(crate) async fn stop_registry_sync(&self) {
        if let Some(task) = self.registry_sync_task.lock().await.take() {
            task.abort();
            let _ = task.await;
        }
        self.discovery.advertise_registry_sync(0).await;
        self.sync_activity.reset();
        *self.group.lock().await = Default::default();
    }

    pub(crate) async fn stop_offers(&self) {
        let mut offer = self.active_offer.lock().await;
        if let Some((id, task)) = offer.take() {
            task.abort();
            let _ = task.await;
            if let Some(info) = self.active_transfers.lock().await.get_mut(&id) {
                info.state = TransferState::Failed { reason: "Offre annulée".into() };
            }
        }
        self.discovery.clear_offer().await;
        *self.visual.lock().await = Default::default();
    }

}

// I/O must yield to an explicit cancellation, isolation, expiry, or a pending
// lifecycle writer (lock/switch). Tokio's fair RwLock prevents new readers when
// a writer is queued. Only network waits are cancelled: filesystem/DB commits
// finish under the existing lifecycle guard, never as detached blocking work.
pub(super) async fn transfer_io<T>(
    state: &crate::AppState, context: &crate::vault::VaultContext, id: &str,
    future: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T, String> {
    guarded_network_io(state, context, Some(id), future).await
}

async fn guarded_network_io<T>(
    state: &crate::AppState,
    context: &crate::vault::VaultContext,
    id: Option<&str>,
    future: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T, String> {
    tokio::pin!(future);
    let mut interval = tokio::time::interval(Duration::from_millis(50));
    loop {
        if state.auth_lifecycle.try_read().is_err() {
            return Err("Transfert annulé par le verrouillage ou changement de coffre".into());
        }
        crate::vault::check_context(state, context, true).await?;
        crate::validate_session(state).await?;
        if *state.isolation_mode.lock().await { return Err("Transfert annulé en mode isolation".into()); }
        {
            let guard = state.transfer_manager.lock().await;
            let manager = guard.as_ref().ok_or("Transfert annulé")?;
            if let Some(id) = id {
                if !manager.transfer_roles.lock().await.contains_key(id) && !manager.pending_pairings.lock().await.contains_key(id) { return Err("Transfert annulé".into()); }
            }
        }
        tokio::select! {
            biased;
            _ = interval.tick() => {},
            result = &mut future => return result,
        }
    }
}

struct SensitiveMessage(TransferMessage);
impl Drop for SensitiveMessage {
    fn drop(&mut self) {
        if let TransferMessage::DataChunk { data, .. } = &mut self.0 { data.zeroize(); }
    }
}

const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(12);
const DIRECT_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OfferKind {
    Transfer,
    Pairing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PairingProtocol {
    Legacy,
    SignedRegistry,
}

const OFFER_ACK_CAPABILITY: &str = "offer-ready-v1";

struct PeerHello {
    visual: bool,
    name: String,
    pairing_protocol: PairingProtocol,
    acknowledge_offer: bool,
    secure_notes: bool,
}

fn capabilities(kind: OfferKind) -> Vec<String> {
    let mut capabilities = vec!["pqc-kem".into(), "chacha20".into(), super::visual::CAPABILITY.into()];
    if kind == OfferKind::Pairing {
        capabilities.extend(["sync-pair-v2".into(), "sync-pair".into(), "sync-pair-confirm-v1".into()]);
    } else {
        capabilities.extend([OFFER_ACK_CAPABILITY.into(), "secure-notes-v1".into(), "credentials-totp-v2".into()]);
    }
    capabilities
}

fn read_hello(message: TransferMessage, kind: OfferKind) -> Result<PeerHello, String> {
    let TransferMessage::Hello { peer_name, protocol_version, capabilities } = message else {
        return Err("Le pair n’a pas envoyé de message Hello".into());
    };
    if protocol_version != protocol::PROTOCOL_VERSION {
        return Err("Version du protocole incompatible. Mettez à jour les deux appareils.".into());
    }
    if kind == OfferKind::Pairing && !capabilities.iter().any(|c| c == "sync-pair-confirm-v1") {
        return Err("Mettez à jour les deux appareils pour confirmer explicitement leur identité".into());
    }
    let pairing = if capabilities.iter().any(|capability| capability == "sync-pair-v2") {
        Some(PairingProtocol::SignedRegistry)
    } else if capabilities.iter().any(|capability| capability == "sync-pair") {
        Some(PairingProtocol::Legacy)
    } else {
        None
    };
    if kind == OfferKind::Transfer && !capabilities.iter().any(|c| c == "credentials-totp-v2") {
        return Err("Mettez à jour les deux appareils pour préserver les TOTP et les confirmations de transfert".into());
    }
    let pairing_protocol = match (kind, pairing) {
        (OfferKind::Pairing, Some(pairing)) => pairing,
        (OfferKind::Transfer, None) => PairingProtocol::Legacy,
        _ => return Err("Le code correspond à un autre type d’offre (transfert ou appairage).".into()),
    };
    Ok(PeerHello {
        visual: capabilities.iter().any(|c| c == super::visual::CAPABILITY),
        name: peer_name,
        pairing_protocol,
        acknowledge_offer: capabilities.iter().any(|capability| capability == OFFER_ACK_CAPABILITY),
        secure_notes: capabilities.iter().any(|capability| capability == "secure-notes-v1"),
    })
}

fn parse_access_code(raw_code: &str) -> Result<(&str, Option<DiscoveredPeer>), String> {
    let raw_code = raw_code.trim();
    let Some((code, endpoint)) = raw_code.split_once('@') else {
        return Ok((raw_code, None));
    };
    let address: std::net::SocketAddr = endpoint.parse()
        .map_err(|_| "Adresse ou port invalide dans le code temporaire")?;
    if address.port() == 0 {
        return Err("Port invalide dans le code temporaire".into());
    }
    let addr = match address {
        std::net::SocketAddr::V6(v6) if v6.scope_id() != 0 => format!("{}%{}", v6.ip(), v6.scope_id()),
        _ => address.ip().to_string(),
    };
    Ok((code, Some(DiscoveredPeer {
        name: "Adresse du code".into(),
        addr,
        port: address.port(),
        method: "Direct".into(),
        verified: false,
    })))
}

async fn listen_for_offer(
    listener: &TransportListener,
    deadline: tokio::time::Instant,
) -> Result<TransportConnection, String> {
    let reverse = async {
        loop {
            if let Ok(peer) = super::discovery::discover_receiver_peer(10).await {
                if let Ok(connection) = connect_to_peer(&peer).await {
                    return connection;
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    };
    tokio::time::timeout_at(deadline, async {
        tokio::select! {
            result = listener.accept() => result,
            result = reverse => Ok(result),
        }
    }).await.map_err(|_| "Le code temporaire a expiré".to_string())?
}

struct NegotiatedOffer {
    visual: Option<super::visual::Binding>,
    connection: TransportConnection,
    session: SecureSession,
    safety_number: String,
    peer_name: String,
    pairing_protocol: PairingProtocol,
    first_message: TransferMessage,
}

async fn negotiate_offer(
    mut connection: TransportConnection, code: &str, name: &str, kind: OfferKind,
) -> Result<NegotiatedOffer, String> {
    let stream = &mut connection.stream;
    protocol::write_message(stream, &TransferMessage::Hello {
        protocol_version: protocol::PROTOCOL_VERSION,
        peer_name: name.to_owned(),
        capabilities: capabilities(kind),
    }).await?;
    let peer = read_hello(protocol::read_message(stream).await?, kind)?;

    let responder = handshake::HandshakeResponder::new(code)?;
    protocol::write_message(stream, &TransferMessage::SpakeMessage {
        body: responder.spake_message().to_vec(),
    }).await?;
    let TransferMessage::SpakeMessage { body } = protocol::read_message(stream).await? else {
        return Err("Protocole invalide : message SPAKE2 attendu".into());
    };
    let TransferMessage::KemEncapsulation { ek_bytes } = protocol::read_message(stream).await? else {
        return Err("Protocole invalide : encapsulation KEM attendue".into());
    };
    let (mut result, ct_bytes) = responder.complete_handshake(&body, &ek_bytes)?;
    protocol::write_message(stream, &TransferMessage::KemCiphertext { ct_bytes }).await?;
    let mut session = SecureSession::new(result.session_key, false)?;
    result.session_key.zeroize();
    let mut first_message = session.recv_message(stream).await?;
    let visual = if let TransferMessage::VisualSession { payload } = first_message {
        let binding = super::visual::verify_binding(&payload, &connection.channel_binding)?;
        if (kind == OfferKind::Transfer) != (binding.operation == super::visual::Operation::Transfer) { return Err("Type de session visuelle incorrect".into()); }
        first_message = session.recv_message(stream).await?; Some(binding)
    } else { None };
    if visual.as_ref().is_some_and(|binding| binding.issuer_name != peer.name) { return Err("Le nom annoncé diffère de l’identité de l’offre signée".into()); }
    let valid = matches!(
        (kind, &first_message),
        (OfferKind::Transfer, TransferMessage::TransferOffer { .. })
            | (OfferKind::Pairing, TransferMessage::SyncPairRequest { .. })
    );
    if !valid {
        return Err("Le pair n’a pas transmis l’offre attendue".into());
    }
    if kind == OfferKind::Transfer && peer.acknowledge_offer {
        session.send_message(stream, &TransferMessage::OfferReady).await?;
    }
    Ok(NegotiatedOffer {
        visual, connection, session, safety_number: result.safety_number.clone(),
        peer_name: peer.name, pairing_protocol: peer.pairing_protocol, first_message,
    })
}

async fn initiate_offer(
    stream: &mut Box<dyn super::transport::AsyncReadWrite>, code: &str, name: &str, kind: OfferKind,
) -> Result<(PeerHello, SecureSession, String), String> {
    let peer = read_hello(protocol::read_message(stream).await?, kind)?;
    protocol::write_message(stream, &TransferMessage::Hello {
        protocol_version: protocol::PROTOCOL_VERSION,
        peer_name: name.to_owned(),
        capabilities: capabilities(kind),
    }).await?;
    let TransferMessage::SpakeMessage { body } = protocol::read_message(stream).await? else {
        return Err("Protocole invalide : message SPAKE2 attendu".into());
    };
    let initiator = handshake::HandshakeInitiator::new(code)?;
    protocol::write_message(stream, &TransferMessage::SpakeMessage {
        body: initiator.spake_message().to_vec(),
    }).await?;
    let spake = initiator.complete_spake2(&body)?;
    protocol::write_message(stream, &TransferMessage::KemEncapsulation {
        ek_bytes: spake.ek_bytes.clone(),
    }).await?;
    let TransferMessage::KemCiphertext { ct_bytes } = protocol::read_message(stream).await? else {
        return Err("Protocole invalide : encapsulation KEM attendue".into());
    };
    let mut result = spake.finalize_with_kem(&ct_bytes)?;
    let session = SecureSession::new(result.session_key, true)?;
    result.session_key.zeroize();
    Ok((peer, session, result.safety_number.clone()))
}

async fn send_transfer_offer(
    stream: &mut Box<dyn super::transport::AsyncReadWrite>,
    session: &mut SecureSession,
    items: Vec<TransferItem>,
    total_size: u64,
    acknowledge_offer: bool,
) -> Result<(), String> {
    session.send_message(stream, &TransferMessage::TransferOffer { items, total_size }).await?;
    if acknowledge_offer && !matches!(session.recv_message(stream).await?, TransferMessage::OfferReady) {
        return Err("Le destinataire n’a pas confirmé l’offre de transfert".into());
    }
    Ok(())
}

// A cancelled network future must also retire its temporary advertisement.
struct ReceiverAdvertisement {
    discovery: DiscoveryService,
    port: u16,
    armed: bool,
}
impl Drop for ReceiverAdvertisement {
    fn drop(&mut self) {
        if self.armed {
            let discovery = self.discovery.clone();
            let port = self.port;
            tokio::spawn(async move { discovery.unregister_receiver_mdns(port).await; });
        }
    }
}

async fn receive_offer(
    discovery: &DiscoveryService,
    code: &str,
    name: &str,
    kind: OfferKind,
    direct_peers: Vec<DiscoveredPeer>,
) -> Result<NegotiatedOffer, String> {
    // Validate the code even when there is no network candidate.
    handshake::HandshakeResponder::new(code)?;
    if let Err(error) = discovery.start_mdns_discovery().await {
        eprintln!("[TRANSFER] Démarrage de la découverte : {error}");
    }
    let deadline = tokio::time::Instant::now() + DIRECT_DISCOVERY_TIMEOUT;
    let mut attempted = HashSet::new();
    let mut last_error = None;
    loop {
        let mut peers = direct_peers.clone();
        peers.extend(discovery.get_discovered_peers().await);
        for peer in peers {
            if peer.port == 0 || !attempted.insert((peer.addr.clone(), peer.port)) {
                continue;
            }
            let result = tokio::time::timeout(NEGOTIATION_TIMEOUT, async {
                let conn = connect_to_peer(&peer).await?;
                negotiate_offer(conn, code, name, kind).await
            }).await.unwrap_or_else(|_| Err("Délai de négociation avec le pair dépassé".into()));
            match result {
                Ok(offer) => return Ok(offer),
                Err(error) => last_error = Some(error),
            }
            if attempted.len() >= 8 {
                break;
            }
        }
        if tokio::time::Instant::now() >= deadline || attempted.len() >= 8 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let listener = TransportListener::bind(0).await?;
    let port = listener.local_port;
    let mut advertisement = ReceiverAdvertisement { discovery: discovery.clone(), port, armed: true };
    if let Err(error) = discovery.register_receiver_mdns(port).await {
        return Err(last_error.unwrap_or(error));
    }
    let reverse_deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let result = loop {
        let Ok(connection) = tokio::time::timeout_at(reverse_deadline, listener.accept()).await else {
            break Err(last_error.unwrap_or_else(|| {
                "Aucune offre joignable. Vérifiez que l’autre appareil attend la connexion.".into()
            }));
        };
        let connection = match connection {
            Ok(connection) => connection,
            Err(error) => break Err(error),
        };
        let deadline = reverse_deadline.min(tokio::time::Instant::now() + NEGOTIATION_TIMEOUT);
        match tokio::time::timeout_at(deadline, negotiate_offer(connection, code, name, kind)).await {
            Ok(Ok(offer)) => break Ok(offer),
            Ok(Err(error)) => last_error = Some(error),
            Err(_) => last_error = Some("Délai de négociation inverse dépassé".into()),
        }
    };
    discovery.unregister_receiver_mdns(port).await;
    advertisement.armed = false;
    result

}

const MAX_PASSWORD_WIRE_BYTES: usize = 256 * 1024;
const MAX_TRANSFER_METADATA_BYTES: usize = 8 * 1024;
const MAX_NOTE_HEADER_WIRE_BYTES: usize = 12 + crate::commands::notes::MAX_BODY_JSON_BYTES;

fn max_wire_bytes_for_item(kind: &TransferItemType) -> u64 {
    match kind {
        TransferItemType::Password => MAX_PASSWORD_WIRE_BYTES as u64,
        TransferItemType::SecureFile => {
            (4 + MAX_TRANSFER_METADATA_BYTES) as u64
                + crate::file_catalog::MAX_STREAM_PLAINTEXT_BYTES
        }
        TransferItemType::SecureNote => {
            (MAX_NOTE_HEADER_WIRE_BYTES as u64) + crate::file_catalog::MAX_STREAM_PLAINTEXT_BYTES
        }
        _ => 0,
    }
}

fn validate_transfer_chunk(
    expected_item: u32,
    expected_chunk: u32,
    accumulated: u64,
    max_item_bytes: u64,
    item: u32,
    chunk: u32,
    size: usize,
    finished: bool,
    last: bool,
    last_chunk: bool,
) -> Result<(), String> {
    let next_total = accumulated
        .checked_add(size as u64)
        .ok_or_else(|| "Taille de transfert invalide".to_owned())?;
    if finished
        || item != expected_item
        || chunk != expected_chunk
        || size == 0
        || size > CHUNK_DATA_SIZE
        || (last && !last_chunk)
        || next_total > max_item_bytes
    {
        return Err("Séquence de blocs ou taille de transfert invalide".into());
    }
    Ok(())
}

enum StreamPiece {
    Data(zeroize::Zeroizing<Vec<u8>>),
    End,
    Error(String),
}

struct ChunkingChannelWriter {
    tx: tokio::sync::mpsc::Sender<StreamPiece>,
    buffer: zeroize::Zeroizing<Vec<u8>>,
    cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl ChunkingChannelWriter {
    fn new(
        tx: tokio::sync::mpsc::Sender<StreamPiece>,
        cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        Self {
            tx,
            buffer: zeroize::Zeroizing::new(Vec::with_capacity(CHUNK_DATA_SIZE)),
            cancelled,
        }
    }

    fn finish(mut self) -> Result<(), String> {
        if self.cancelled.load(std::sync::atomic::Ordering::Acquire) {
            return Err("Transfert annulé".into());
        }
        if !self.buffer.is_empty() {
            let tail = zeroize::Zeroizing::new(std::mem::take(&mut *self.buffer));
            self.tx
                .blocking_send(StreamPiece::Data(tail))
                .map_err(|_| "Transfert interrompu".to_owned())?;
        }
        self.tx
            .blocking_send(StreamPiece::End)
            .map_err(|_| "Transfert interrompu".to_owned())
    }
}

impl std::io::Write for ChunkingChannelWriter {
    fn write(&mut self, mut data: &[u8]) -> std::io::Result<usize> {
        let total = data.len();
        while !data.is_empty() {
            if self.cancelled.load(std::sync::atomic::Ordering::Acquire) {
                return Err(std::io::Error::other("Transfert annulé"));
            }
            let space = CHUNK_DATA_SIZE - self.buffer.len();
            let take = space.min(data.len());
            self.buffer.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buffer.len() == CHUNK_DATA_SIZE {
                let full = zeroize::Zeroizing::new(std::mem::replace(
                    &mut *self.buffer,
                    Vec::with_capacity(CHUNK_DATA_SIZE),
                ));
                self.tx
                    .blocking_send(StreamPiece::Data(full))
                    .map_err(|_| std::io::Error::other("Transfert interrompu"))?;
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.cancelled.load(std::sync::atomic::Ordering::Acquire) {
            return Err(std::io::Error::other("Transfert annulé"));
        }
        Ok(())
    }
}

struct ChannelReader {
    rx: tokio::sync::mpsc::Receiver<StreamPiece>,
    current: zeroize::Zeroizing<Vec<u8>>,
    offset: usize,
    ended: bool,
}

impl ChannelReader {
    fn new(rx: tokio::sync::mpsc::Receiver<StreamPiece>) -> Self {
        Self {
            rx,
            current: zeroize::Zeroizing::new(Vec::new()),
            offset: 0,
            ended: false,
        }
    }
}

impl std::io::Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.offset == self.current.len() {
            if self.ended {
                return Ok(0);
            }
            match self.rx.blocking_recv() {
                Some(StreamPiece::Data(bytes)) => {
                    self.current = bytes;
                    self.offset = 0;
                }
                Some(StreamPiece::End) => {
                    self.ended = true;
                    return Ok(0);
                }
                Some(StreamPiece::Error(err)) => return Err(std::io::Error::other(err)),
                None => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "Transfert interrompu",
                    ))
                }
            }
        }
        let n = out.len().min(self.current.len() - self.offset);
        out[..n].copy_from_slice(&self.current[self.offset..self.offset + n]);
        self.offset += n;
        Ok(n)
    }
}

async fn update_transfer_progress(
    state: &crate::AppState,
    transfer_id: &str,
    bytes_done: u64,
    total_bytes: u64,
) {
    let pct = if total_bytes > 0 {
        ((bytes_done.min(total_bytes).saturating_mul(99)) / total_bytes) as u8
    } else {
        50
    };
    let tm_guard = state.transfer_manager.lock().await;
    if let Some(tm) = tm_guard.as_ref() {
        if let Some(info) = tm.active_transfers.lock().await.get_mut(transfer_id) {
            info.state = TransferState::Transferring {
                progress_pct: pct,
                bytes_sent: bytes_done,
                total_bytes,
            };
        }
    }
}

/// Sends a streamed item using 1-chunk lookahead so `is_last_chunk = true` is
/// never transmitted unless the entire authenticated decryption + digest succeeded.
async fn send_stream_from_rx(
    state: &crate::AppState,
    context: &crate::vault::VaultContext,
    transfer_id: &str,
    stream: &mut Box<dyn super::transport::AsyncReadWrite>,
    secure_session: &mut SecureSession,
    mut rx: tokio::sync::mpsc::Receiver<StreamPiece>,
    item_index: u32,
    is_last_item: bool,
    bytes_sent_so_far: &mut u64,
    total_offer_bytes: u64,
) -> Result<u32, String> {
    let first = transfer_io(state, context, transfer_id, async {
        rx.recv()
            .await
            .ok_or_else(|| "Flux d’envoi interrompu".to_owned())
    })
    .await?;
    let mut current = match first {
        StreamPiece::Data(chunk) => chunk,
        StreamPiece::Error(err) => return Err(err),
        StreamPiece::End => return Err("Élément de transfert vide".into()),
    };
    let mut chunk_index = 0u32;
    loop {
        let next = transfer_io(state, context, transfer_id, async {
            rx.recv()
                .await
                .ok_or_else(|| "Flux d’envoi interrompu".to_owned())
        })
        .await?;
        match next {
            StreamPiece::Error(err) => return Err(err),
            StreamPiece::End => {
                let len = current.len() as u64;
                let integrity_hash = hex::encode(secure_vault_crypto::blake3_hash(&current));
                let msg = SensitiveMessage(TransferMessage::DataChunk {
                    item_index,
                    chunk_index,
                    data: std::mem::take(&mut *current),
                    is_last: is_last_item,
                    integrity_hash,
                    is_last_chunk: true,
                });
                transfer_io(
                    state,
                    context,
                    transfer_id,
                    secure_session.send_message(stream, &msg.0),
                )
                .await?;
                *bytes_sent_so_far = bytes_sent_so_far.saturating_add(len);
                update_transfer_progress(state, transfer_id, *bytes_sent_so_far, total_offer_bytes)
                    .await;
                return Ok(chunk_index + 1);
            }
            StreamPiece::Data(next_chunk) => {
                let len = current.len() as u64;
                let integrity_hash = hex::encode(secure_vault_crypto::blake3_hash(&current));
                let msg = SensitiveMessage(TransferMessage::DataChunk {
                    item_index,
                    chunk_index,
                    data: std::mem::take(&mut *current),
                    is_last: false,
                    integrity_hash,
                    is_last_chunk: false,
                });
                transfer_io(
                    state,
                    context,
                    transfer_id,
                    secure_session.send_message(stream, &msg.0),
                )
                .await?;
                chunk_index = chunk_index
                    .checked_add(1)
                    .ok_or_else(|| "Trop de blocs dans le transfert".to_owned())?;
                *bytes_sent_so_far = bytes_sent_so_far.saturating_add(len);
                update_transfer_progress(state, transfer_id, *bytes_sent_so_far, total_offer_bytes)
                    .await;
                current = next_chunk;
            }
        }
    }
}

type FileEncryptWorkerResult = Result<((u64, String), crate::commands::files::StagedOutput), String>;

enum IncomingFileRx {
    Header(zeroize::Zeroizing<Vec<u8>>),
    Streaming {
        _cancel: crate::sync_blobs::CancelWork,
        tx: Option<tokio::sync::mpsc::Sender<StreamPiece>>,
        worker: tokio::task::JoinHandle<FileEncryptWorkerResult>,
        metadata: TransferFileMetadata,
        output_path: std::path::PathBuf,
        written: u64,
    },
}

enum IncomingNoteRx {
    Header(zeroize::Zeroizing<Vec<u8>>),
    ReadyWithoutAttachment {
        metadata: crate::commands::notes::PortableNote,
    },
    StreamingAttachment {
        _cancel: crate::sync_blobs::CancelWork,
        tx: Option<tokio::sync::mpsc::Sender<StreamPiece>>,
        worker: tokio::task::JoinHandle<Result<crate::commands::notes::PreparedFile, String>>,
        metadata: crate::commands::notes::PortableNote,
        written: u64,
    },
}

enum IncomingItemRx {
    Password(zeroize::Zeroizing<Vec<u8>>),
    File(IncomingFileRx),
    Note(IncomingNoteRx),
}

impl IncomingItemRx {
    fn start(expected: &TransferItemType) -> Result<Self, String> {
        match expected {
            TransferItemType::Password => Ok(Self::Password(zeroize::Zeroizing::new(Vec::new()))),
            TransferItemType::SecureFile => Ok(Self::File(IncomingFileRx::Header(
                zeroize::Zeroizing::new(Vec::new()),
            ))),
            TransferItemType::SecureNote => Ok(Self::Note(IncomingNoteRx::Header(
                zeroize::Zeroizing::new(Vec::new()),
            ))),
            _ => Err("Type d’élément de transfert non pris en charge".into()),
        }
    }

    async fn abort_and_join(self) {
        match self {
            Self::Password(mut buf) => buf.zeroize(),
            Self::File(file_rx) => match file_rx {
                IncomingFileRx::Header(mut hdr) => hdr.zeroize(),
                IncomingFileRx::Streaming {
                    _cancel,
                    tx,
                    worker,
                    ..
                } => {
                    drop(tx);
                    drop(_cancel);
                    let _ = worker.await;
                }
            },
            Self::Note(note_rx) => match note_rx {
                IncomingNoteRx::Header(mut hdr) => hdr.zeroize(),
                IncomingNoteRx::ReadyWithoutAttachment { .. } => {}
                IncomingNoteRx::StreamingAttachment {
                    _cancel,
                    tx,
                    worker,
                    ..
                } => {
                    drop(tx);
                    drop(_cancel);
                    let _ = worker.await;
                }
            },
        }
    }
}

#[cfg(test)]
pub(crate) async fn native_test_connection_pair() -> Result<((TransportConnection, SecureSession), (TransportConnection, SecureSession)), String> {
    let listener = TransportListener::bind(0).await?;
    let peer = DiscoveredPeer { name:"local test".into(), addr:"127.0.0.1".into(), port:listener.local_port, method:"Direct".into(), verified:false };
    let code = handshake::generate_wormhole_code();
    let outgoing = async {
        let mut connection = listener.accept().await?;
        let (_,mut session,safety) = initiate_offer(&mut connection.stream,&code,"sender",OfferKind::Transfer).await?;
        send_transfer_offer(&mut connection.stream,&mut session,vec![],0,true).await?;
        Ok::<_,String>((connection,session,safety))
    };
    let incoming = async { negotiate_offer(connect_to_peer(&peer).await?,&code,"receiver",OfferKind::Transfer).await };
    let (outgoing,incoming)=tokio::join!(outgoing,incoming);
    let (connection,session,safety)=outgoing?;let incoming=incoming?;
    if safety != incoming.safety_number { return Err("Codes de vérification différents".into()); }
    Ok(((connection,session),(incoming.connection,incoming.session)))
}

#[cfg(test)]
mod transfer_limits_tests {
    use super::*;

    #[test]
    fn pairing_without_explicit_confirmation_capability_is_rejected() {
        assert!(read_hello(TransferMessage::Hello {
            protocol_version: protocol::PROTOCOL_VERSION, peer_name: "synthetic old peer".into(),
            capabilities: vec!["sync-pair-v2".into(), "sync-pair".into()],
        }, OfferKind::Pairing).is_err(), "Pairing must not silently bypass dual consent");
    }

    #[tokio::test]
    async fn tcp_offer_requires_the_receiver_to_authenticate_before_confirming() {
        let listener = TransportListener::bind(0).await.unwrap();
        let peer = DiscoveredPeer {
            name: "instance de test".into(),
            addr: "127.0.0.1".into(),
            port: listener.local_port,
            method: "Direct".into(),
            verified: false,
        };
        let code = handshake::generate_wormhole_code();
        let wrong_code = loop {
            let candidate = handshake::generate_wormhole_code();
            if candidate != code { break candidate; }
        };
        for (receiver_code, should_connect) in [(&wrong_code, false), (&code, true)] {
            let (sender, receiver) = tokio::time::timeout(Duration::from_secs(5), async {
                let (mut sender, receiver) = tokio::try_join!(listener.accept(), connect_to_peer(&peer))
                    .expect("the IPv4 loopback client should complete TCP/TLS negotiation");
                assert_eq!(sender.channel_binding, receiver.channel_binding);
                let outgoing = async {
                    let (hello, mut session, number) =
                        initiate_offer(&mut sender.stream, &code, "sender", OfferKind::Transfer).await?;
                    send_transfer_offer(&mut sender.stream, &mut session, vec![TransferItem {
                        item_type: TransferItemType::Password, name: "fixture".into(),
                        size: 12, integrity_hash: String::new(),
                    }], 12, hello.acknowledge_offer).await?;
                    let confirmation = session.recv_message(&mut sender.stream).await?;
                    assert!(matches!(confirmation, TransferMessage::SafetyNumberConfirm { confirmed: true }));
                    Ok::<_, String>(number)
                };
                let incoming = async {
                    let mut offer = negotiate_offer(receiver, receiver_code, "receiver", OfferKind::Transfer).await?;
                    assert!(matches!(offer.first_message, TransferMessage::TransferOffer { total_size: 12, .. }));
                    offer.session.send_message(&mut offer.connection.stream,
                        &TransferMessage::SafetyNumberConfirm { confirmed: true }).await?;
                    Ok::<_, String>(offer.safety_number)
                };
                tokio::join!(outgoing, incoming)
            }).await.unwrap();
            if should_connect {
                assert_eq!(sender.unwrap(), receiver.unwrap());
            } else {
                assert!(sender.is_err());
                assert!(receiver.is_err());
            }
        }
    }


    #[tokio::test]
    async fn visual_transfer_authenticates_same_engine_and_rejects_identity_substitution_before_consent(){
        let dir=tempfile::tempdir().unwrap();let mut store=TrustStore::load(dir.path()).unwrap();store.unlock(&crate::secure_key::SecureKey::from_slice(&[71;32])).unwrap();
        for substitution in [false,true]{
            let listener=TransportListener::bind(0).await.unwrap();let code=handshake::generate_wormhole_code();let mut hub=super::super::visual::Hub::default();
            let id=uuid::Uuid::new_v4().to_string();hub.register(&id,super::super::visual::Operation::Transfer,&code,"sender",&store.device_verifying_key_b64().unwrap()).unwrap();
            let expected=hub.offers[&id].payload.binding.clone();let mut presented=expected.clone();if substitution{presented.session=uuid::Uuid::new_v4().to_string();}
            let peer=DiscoveredPeer{name:"synthetic".into(),addr:"127.0.0.1".into(),port:listener.local_port,method:"Direct".into(),verified:false};
            let (mut sender,receiver)=tokio::try_join!(listener.accept(),connect_to_peer(&peer)).unwrap();
            let outgoing=async{
                let (hello,mut session,_)=initiate_offer(&mut sender.stream,&code,"sender",OfferKind::Transfer).await?;
                let proof=super::super::visual::binding_proof(&store,&presented,&sender.channel_binding)?;
                session.send_message(&mut sender.stream,&TransferMessage::VisualSession{payload:proof}).await?;
                send_transfer_offer(&mut sender.stream,&mut session,vec![TransferItem{item_type:TransferItemType::Password,name:"synthetic".into(),size:1,integrity_hash:String::new()}],1,hello.acknowledge_offer).await?;
                // The only consent message here is an explicit rejection from the receiver. No data frame is sent.
                Ok::<_,String>(session.recv_message(&mut sender.stream).await?)
            };
            let incoming=async{
                let mut offer=negotiate_offer(receiver,&code,"receiver",OfferKind::Transfer).await?;
                let checked=super::super::visual::check_expected(Some(&expected),offer.visual.as_ref());
                offer.session.send_message(&mut offer.connection.stream,&TransferMessage::SafetyNumberConfirm{confirmed:false}).await?;
                Ok::<_,String>(checked.is_ok())
            };
            let (sent,received)=tokio::time::timeout(Duration::from_secs(5),async{tokio::join!(outgoing,incoming)}).await.unwrap();
            assert!(matches!(sent.unwrap(),TransferMessage::SafetyNumberConfirm{confirmed:false}));assert_eq!(received.unwrap(),!substitution);
        }
    }
    #[test]
    fn chunks_must_be_ordered_bounded_and_end_on_item_boundary() {
        let cap = 1024u64;
        assert!(validate_transfer_chunk(1, 2, 12, cap, 1, 2, 10, false, true, true).is_ok());
        assert!(validate_transfer_chunk(1, 2, 12, cap, 1, 3, 10, false, false, true).is_err());
        assert!(validate_transfer_chunk(1, 2, 12, cap, 0, 2, 10, false, false, true).is_err());
        assert!(validate_transfer_chunk(1, 2, 12, cap, 1, 2, 10, false, true, false).is_err());
        assert!(validate_transfer_chunk(1, 2, 12, cap, 1, 2, 10, true, false, true).is_err());
        assert!(validate_transfer_chunk(1, 2, cap, cap, 1, 2, 10, false, false, true).is_err());
    }
}

/// Requête de création d'offre
#[derive(Debug, Deserialize)]
pub struct CreateOfferRequest {
    pub item_type: String,
    pub item_ids: Vec<i64>,
    /// If true, embed the public IPv6 address in the wormhole code for cross-network transfers
    #[serde(default)]
    pub cross_network: bool,
}

/// Réponse de création d'offre
#[derive(Debug, Serialize)]
pub struct CreateOfferResponse {
    pub transfer_id: String,
    pub wormhole_code: String,
    pub connection_method: String,
}

/// Requête de connexion
#[derive(Debug, Deserialize)]
pub struct ConnectRequest {
    pub wormhole_code: String,
    /// Optional: direct peer address from mDNS discovery (Peers tab click-to-connect)
    pub peer_addr: Option<String>,
    /// Optional: direct peer port from mDNS discovery
    pub peer_port: Option<u16>,
}

/// Réponse de connexion
#[derive(Debug, Serialize)]
pub struct ConnectResponse {
    pub transfer_id: String,
    pub safety_number: String,
    pub peer_name: String,
    pub connection_method: String,
    pub items: Vec<TransferItemInfo>,
    pub total_size: u64,
}

/// Info d'item pour le frontend
#[derive(Debug, Clone, Serialize)]
pub struct TransferItemInfo {
    pub name: String,
    pub item_type: String,
    pub size: u64,
}

/// C1 : Crée une offre de transfert (côté sender)
///
/// 1. Génère un code wormhole
/// 2. Lance un TCP/TLS listener
/// 3. Enregistre le service mDNS
/// 4. Spawne un background task qui accepte la connexion, fait le handshake
///    sender-side (SPAKE2 initiator + ML-KEM), et prépare la session.
#[tauri::command]
pub async fn transfer_create_offer(
    request: CreateOfferRequest,
    state: tauri::State<'_, crate::AppState>,
    context: crate::vault::VaultContext,
) -> Result<CreateOfferResponse, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    // Vérifier le mode isolation réseau
    if *state.isolation_mode.lock().await {
        return Err("Mode isolation activé — transferts réseau désactivés".to_string());
    }
    // Vérifier l'authentification
    crate::validate_session(&state).await?;

    let user_id = state.current_user_id.lock().await
        .ok_or("Non authentifié")?;

    // Fetch items from DB to build real TransferOffer
    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;

    if request.item_ids.is_empty() || request.item_ids.len() > 128
        || request.item_ids.iter().any(|id| *id <= 0)
        || request.item_ids.iter().collect::<HashSet<_>>().len() != request.item_ids.len()
    { return Err("Sélection de transfert invalide (1 à 128 éléments distincts)".into()); }
    let transfer_items = match request.item_type.as_str() {
        "passwords" => {
            let all_passwords = db.get_passwords(user_id).await
                .map_err(|e| format!("Erreur DB: {}", e))?;
            all_passwords.into_iter()
                .filter(|p| request.item_ids.contains(&p.id))
                .map(|p| TransferItem {
                    item_type: TransferItemType::Password,
                    name: p.title.clone(),
                    size: p.password.len() as u64,
                    integrity_hash: String::new(),
                })
                .collect::<Vec<_>>()
        }
        "files" => {
            let all_files = db.get_secure_files(user_id).await
                .map_err(|e| format!("Erreur DB fichiers: {}", e))?;
            all_files.into_iter()
                .filter(|f| request.item_ids.contains(&f.id))
                .map(|f| TransferItem {
                    item_type: TransferItemType::SecureFile,
                    name: f.filename.clone(),
                    size: f.file_size as u64,
                    integrity_hash: f.integrity_hash.clone().unwrap_or_default(),
                })
                .collect::<Vec<_>>()
        }
        "notes" => {
            if request.item_ids.is_empty() || request.item_ids.len() > 128 { return Err("Sélectionnez de 1 à 128 notes".into()); }
            let key = crate::get_or_fetch_vault_key(&state, user_id).await?;
            let mut result = Vec::new();
            let mut seen = HashSet::new();
            for id in &request.item_ids {
                if !seen.insert(*id) { return Err("Une note apparaît plusieurs fois".into()); }
                let note = crate::commands::notes::read_detail(&state, db, &key, user_id, *id).await?;
                result.push(TransferItem { item_type: TransferItemType::SecureNote, name: "Note chiffrée".into(),
                    size: note.body.len() as u64 + note.attachment.as_ref().map_or(0, |f| f.file_size as u64), integrity_hash: String::new() });
            }
            result
        }
        _ => return Err("Type de transfert non pris en charge".into()),
    };
    if transfer_items.len() != request.item_ids.len() { return Err("Un élément sélectionné est absent de ce coffre".into()); }
    let total_size = transfer_items.iter().try_fold(0u64, |sum, item| sum.checked_add(item.size)).ok_or("Taille de transfert invalide")?;

    // Log l'action
    let _ = db.log_action(user_id, "TRANSFER_OFFER_CREATE", "transfer", None).await;
    drop(db_guard);

    let tm_guard = state.transfer_manager.lock().await;
    let tm = tm_guard.as_ref().ok_or("Module de transfert non initialisé")?;

    // Générer le code wormhole
    let base_wormhole_code = handshake::generate_wormhole_code();
    let transfer_id = uuid::Uuid::new_v4().to_string();

    let mut active_offer = tm.active_offer.lock().await;
    if active_offer.is_some() {
        return Err("Une offre est déjà en attente sur cet appareil.".into());
    }

    // Start TCP/TLS listener
    let listener = match TransportListener::bind(DEFAULT_TRANSFER_PORT).await {
        Ok(l) => l,
        Err(_) => TransportListener::bind(0).await
            .map_err(|e| format!("Erreur listener : {}", e))?,
    };
    let actual_port = listener.local_port;
    eprintln!("[TRANSFER] Sender listener bound on port {}", actual_port);

    // Start mDNS discovery + register this device on the ACTUAL port
    if let Err(e) = tm.discovery.start_mdns_discovery().await {
        eprintln!("[TRANSFER] start_mdns_discovery failed: {}", e);
    }
    if let Err(e) = tm.discovery.advertise_offer(actual_port).await {
        eprintln!("[TRANSFER] register_mdns_service_on_port({}) failed: {}", actual_port, e);
    }

    // Wormhole code: clean code for same-network, IPv6 appended only for cross-network
    let wormhole_code = if request.cross_network {
        if let Some(v6) = super::discovery::get_public_ipv6_address() {
            eprintln!("[TRANSFER] Cross-network: public IPv6 = {}", v6);
            format!("{}@[{}]:{}", base_wormhole_code, v6, actual_port)
        } else {
            eprintln!("[TRANSFER] Cross-network requested but no public IPv6 found");
            base_wormhole_code.clone()
        }
    } else {
        eprintln!("[TRANSFER] Same-network: clean wormhole code");
        base_wormhole_code.clone()
    };

    // Store pending items for C3
    tm.pending_items.lock().await.insert(
        transfer_id.clone(),
        (request.item_type.clone(), request.item_ids.clone()),
    );

    // Store listener for accept phase
    let listener = Arc::new(listener);

    // Enregistrer le transfert
    let now_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    tm.active_transfers.lock().await.insert(transfer_id.clone(), TransferInfo {
        peer_verifying_key: None,        transfer_id: transfer_id.clone(),
        state: TransferState::WaitingForPeer,
        connection_method: ConnectionMethod::MdnsLocal,
        safety_number: None,
        peer_name: None,
        created_at: now_epoch,
    });

    // Mark as sender
    tm.transfer_roles.lock().await.insert(transfer_id.clone(), TransferRole::Sender);

    // Clone shared state for background task
    let active_transfers = tm.active_transfers.clone();
    let active_connections = tm.active_connections.clone();
    let active_sessions = tm.active_sessions.clone();
    let tid = transfer_id.clone();
    let wc = base_wormhole_code.clone(); // SPAKE2 uses base code only (without #ip:port)
    let peer_name_clone = tm.peer_name.clone();
    let offer_items = transfer_items.clone();
    let offer_total_size = total_size;

    // Spawn background task: accept incoming connection OR discover receiver + connect out
    let discovery = tm.discovery.clone();
    let active_slot = tm.active_offer.clone();
    let visual = tm.visual.clone();
    let visual_store = tm.trust_store.clone();
    visual.lock().await.register(&transfer_id, super::visual::Operation::Transfer, &base_wormhole_code, &tm.peer_name, &visual_store.lock().await.device_verifying_key_b64()?)?;
    let task = tokio::spawn(async move {
        let result: Result<(), String> = async {
            // ═══ V-03 SPAKE2 rate-limiting ═══
            // Retry loop with exponential backoff to throttle brute-force attempts.
            // An attacker trying random wormhole codes will be delayed exponentially
            // and locked out after MAX_HANDSHAKE_ATTEMPTS failures.
            const MAX_HANDSHAKE_ATTEMPTS: u32 = 5;
            const BASE_BACKOFF_MS: u64 = 1000; // 1s → 2s → 4s → 8s → 16s
            let deadline = tokio::time::Instant::now()
                + std::time::Duration::from_secs(WORMHOLE_TTL_SECS);
            let mut handshake_failures: u32 = 0;

            loop {
                // Check global deadline
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return Err(format!(
                        "Code wormhole expiré après {} secondes",
                        WORMHOLE_TTL_SECS
                    ));
                }
                let remaining = deadline - now;

                eprintln!(
                    "[TRANSFER] Sender background: waiting for connection (failures={}/{}, remaining={:?})",
                    handshake_failures, MAX_HANDSHAKE_ATTEMPTS, remaining
                );

                let conn = match listen_for_offer(&listener, deadline).await {
                    Ok(c) => c,
                    Err(e) => {
                        if tokio::time::Instant::now() >= deadline { return Err(e); }
                        // Connection-level error (not handshake); count as failure too
                        handshake_failures += 1;
                        eprintln!(
                            "[TRANSFER] ⚠️ Connexion échouée (tentative {}/{}): {}",
                            handshake_failures, MAX_HANDSHAKE_ATTEMPTS, e
                        );
                        if handshake_failures >= MAX_HANDSHAKE_ATTEMPTS {
                            return Err(format!(
                                "Trop de tentatives échouées ({}/{}), possible attaque — abandon",
                                handshake_failures, MAX_HANDSHAKE_ATTEMPTS
                            ));
                        }
                        let delay = BASE_BACKOFF_MS * (1u64 << (handshake_failures - 1));
                        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                        continue;
                    }
                };

                let peer_addr_log = conn.peer_addr.clone();
                eprintln!("[TRANSFER] Sender: connected to {}! Starting handshake...", peer_addr_log);

                // ─── Attempt full SPAKE2 + ML-KEM handshake ───
                let handshake_result: Result<(), String> = tokio::time::timeout_at(deadline.min(tokio::time::Instant::now() + NEGOTIATION_TIMEOUT), async {
                    let mut conn = conn;
                    let stream = &mut conn.stream;

                    if let Some(info) = active_transfers.lock().await.get_mut(&tid) {
                        info.state = TransferState::Handshaking;
                    }
                    let (peer, mut secure_session, safety_number) =
                        initiate_offer(stream, &wc, &peer_name_clone, OfferKind::Transfer).await?;
                    if peer.visual {
                        let binding = visual.lock().await.offers.get(&tid).ok_or("Offre visuelle expirée")?.payload.binding.clone();
                        let payload = super::visual::binding_proof(&*visual_store.lock().await, &binding, &conn.channel_binding)?;
                        secure_session.send_message(stream, &TransferMessage::VisualSession { payload }).await?;
                    }
                    if offer_items.iter().any(|item| item.item_type == TransferItemType::SecureNote) && !peer.secure_notes {
                        return Err("Le destinataire doit être mis à jour pour recevoir des notes".into());
                    }
                    send_transfer_offer(
                        stream, &mut secure_session, offer_items.clone(), offer_total_size, peer.acknowledge_offer,
                    ).await?;

                    if tokio::time::Instant::now() >= deadline { return Err("Code temporaire expiré".into()); }
                    active_connections.lock().await.insert(tid.clone(), conn);
                    active_sessions.lock().await.insert(tid.clone(), secure_session);
                    if let Some(info) = active_transfers.lock().await.get_mut(&tid) {
                        info.state = TransferState::ConfirmingSafetyNumber;
                        info.safety_number = Some(safety_number);
                        info.peer_name = Some(peer.name);
                    }

                    Ok(())
                }).await.unwrap_or_else(|_| Err("Délai de négociation dépassé".into()));

                match handshake_result {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        handshake_failures += 1;
                        eprintln!(
                            "[TRANSFER] ⚠️ Handshake échoué depuis {} (tentative {}/{}): {}",
                            peer_addr_log, handshake_failures, MAX_HANDSHAKE_ATTEMPTS, e
                        );
                        if handshake_failures >= MAX_HANDSHAKE_ATTEMPTS {
                            return Err(format!(
                                "Trop de tentatives de handshake échouées ({}/{}), possible attaque par force brute — abandon",
                                handshake_failures, MAX_HANDSHAKE_ATTEMPTS
                            ));
                        }
                        // Exponential backoff: 1s, 2s, 4s, 8s, 16s
                        let delay = BASE_BACKOFF_MS * (1u64 << (handshake_failures - 1));
                        eprintln!(
                            "[TRANSFER] Rate-limit: backoff {}ms avant prochaine tentative",
                            delay
                        );
                        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                        // Continue loop: accept next connection
                    }
                }
            } // end rate-limit loop
        }.await;

        if let Err(e) = result {
            if let Some(info) = active_transfers.lock().await.get_mut(&tid) {
                info.state = TransferState::Failed { reason: e };
            }
        }
        visual.lock().await.offers.remove(&tid);
        let mut active = active_slot.lock().await;
        if active.as_ref().is_some_and(|(id, _)| id == &tid) {
            discovery.clear_offer().await;
            active.take();
        }
    });
    *active_offer = Some((transfer_id.clone(), task));

    Ok(CreateOfferResponse {
        transfer_id,
        wormhole_code,
        connection_method: format!("Local TLS (port {})", actual_port),
    })
}

/// C2 : Connecte au pair et lance le handshake (côté receiver)
///
/// 1. Scan réseau (mDNS + IPv6)
/// 2. Connecte au sender via TLS
/// 3. Échange SPAKE2 + ML-KEM handshake
/// 4. Reçoit l'offre via SecureSession (chiffrée)
/// 5. Retourne safety number pour confirmation
#[tauri::command]
pub async fn transfer_connect(
    request: ConnectRequest,
    state: tauri::State<'_, crate::AppState>,
    context: crate::vault::VaultContext,
) -> Result<ConnectResponse, String> {
    transfer_connect_service(request, state.inner(), context, None).await
}
pub(crate) async fn transfer_connect_service(mut request: ConnectRequest, state: &crate::AppState, context: crate::vault::VaultContext, expected: Option<super::visual::Binding>) -> Result<ConnectResponse, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    // Vérifier le mode isolation réseau
    if *state.isolation_mode.lock().await {
        return Err("Mode isolation activé — transferts réseau désactivés".to_string());
    }
    // Vérifier l'authentification
    crate::validate_session(&state).await?;

    let session_token = state.session_token.lock().await.clone();
    let (discovery, name) = {
        let tm = state.transfer_manager.lock().await;
        let tm = tm.as_ref().ok_or("Module de transfert non initialisé")?;
        (tm.discovery.clone(), tm.peer_name.clone())
    };
    let raw_code = Zeroizing::new(std::mem::take(&mut request.wormhole_code));
    let (code, endpoint) = parse_access_code(&raw_code)?;
    let direct_peer = request.peer_addr.zip(request.peer_port).map(|(addr, port)| DiscoveredPeer {
        name: "Pair découvert".into(), addr, port, method: "Direct".into(), verified: false,
    });
    let offer = guarded_network_io(state, &context, None, receive_offer(&discovery, code, &name, OfferKind::Transfer,
        endpoint.into_iter().chain(direct_peer).collect())).await?;
    super::visual::check_expected(expected.as_ref(), offer.visual.as_ref())?;
    let NegotiatedOffer {
        connection, session: secure_session, safety_number, peer_name: sender_name,
        first_message: TransferMessage::TransferOffer { items, total_size }, ..
    } = offer else {
        return Err("Offre de transfert invalide".into());
    };
    if items.is_empty() || items.len() > 128 { return Err("Offre vide ou trop volumineuse".into()); }
    let incoming_types = items.iter().map(|i| i.item_type.clone()).collect();
    let items = items.into_iter().map(|i| TransferItemInfo {
        name: i.name, item_type: format!("{:?}", i.item_type), size: i.size,
    }).collect();
    let method = connection.method.clone();
    let connection_method = method.to_string();
    let user_id = crate::validate_session(&state).await?;
    let tm_guard = state.transfer_manager.lock().await;
    if *state.isolation_mode.lock().await || *state.session_token.lock().await != session_token {
        return Err("Transfert annulé".into());
    }
    let tm = tm_guard.as_ref().ok_or("Module de transfert non initialisé")?;
    let transfer_id = uuid::Uuid::new_v4().to_string();
    tm.active_connections.lock().await.insert(transfer_id.clone(), connection);
    tm.active_sessions.lock().await.insert(transfer_id.clone(), secure_session);
    tm.transfer_roles.lock().await.insert(transfer_id.clone(), TransferRole::Receiver);
    tm.incoming_items.lock().await.insert(transfer_id.clone(), incoming_types);

    // Record transfer state
    tm.active_transfers.lock().await.insert(transfer_id.clone(), TransferInfo {
        peer_verifying_key: None,        transfer_id: transfer_id.clone(),
        state: TransferState::ConfirmingSafetyNumber,
        connection_method: method,
        safety_number: Some(safety_number.clone()),
        peer_name: Some(sender_name.clone()),
        created_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    });

    drop(tm_guard);
    if let Some(db) = state.db.lock().await.as_ref() {
        let _ = db.log_action(user_id, "TRANSFER_CONNECT", "transfer", None).await;
    }

    Ok(ConnectResponse {
        transfer_id,
        safety_number,
        peer_name: sender_name,
        connection_method,
        items,
        total_size,
    })
}

/// C3 : Confirme le safety number et exécute le transfert
///
/// Gère les deux rôles :
/// - **Receiver** : envoie confirmation, reçoit les chunks chiffrés via SecureSession,
///   re-chiffre avec la clé vault locale et stocke dans la DB
/// - **Sender** : attend la confirmation, lit les items du vault, les déchiffre,
///   les envoie via SecureSession
#[tauri::command]
pub async fn transfer_confirm_and_execute(
    transfer_id: String,
    confirmed: bool,
    state: tauri::State<'_, crate::AppState>,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    crate::validate_session(&state).await?;
    if *state.isolation_mode.lock().await {
        return Err("Transfert bloqué en mode isolation".into());
    }

    let tm_guard = state.transfer_manager.lock().await;
    let tm = tm_guard.as_ref().ok_or("Module de transfert non initialisé")?;

    if !confirmed {
        // Annuler le transfert
        tm.active_transfers.lock().await.remove(&transfer_id);
        tm.active_connections.lock().await.remove(&transfer_id);
        tm.active_sessions.lock().await.remove(&transfer_id);
        tm.transfer_roles.lock().await.remove(&transfer_id);
        tm.pending_items.lock().await.remove(&transfer_id);
        tm.incoming_items.lock().await.remove(&transfer_id);
        return Ok(false);
    }

    // Determine our role
    let role = tm.transfer_roles.lock().await.get(&transfer_id).cloned()
        .ok_or("Transfert inconnu ou annulé")?;

    // Take ownership of connection and session (remove from maps to avoid holding locks during I/O)
    let conn = tm.active_connections.lock().await.remove(&transfer_id);
    let session = tm.active_sessions.lock().await.remove(&transfer_id);

    let (mut stream, mut secure_session) = match (conn, session) {
        (Some(c), Some(s)) => (c.stream, s),
        _ => return Err("Connexion ou session de transfert introuvable".to_string()),
    };

    // Get user_id and DB access
    let user_id = state.current_user_id.lock().await
        .ok_or("Non authentifié")?;

    // Update state
    if let Some(info) = tm.active_transfers.lock().await.get_mut(&transfer_id) {
        info.state = TransferState::Transferring {
            progress_pct: 0,
            bytes_sent: 0,
            total_bytes: 0,
        };
    }

    // Drop tm_guard before long I/O operations to not hold the lock
    drop(tm_guard);

    let result: Result<bool, String> = async {
    match role {
        TransferRole::Receiver => {
            if crate::security_monitor::get_security_monitor().is_readonly().await {
                return Err("Le coffre est en lecture seule".into());
            }
            let expected_items = {
                let manager = state.transfer_manager.lock().await;
                let manager = manager.as_ref().ok_or("Module de transfert absent")?;
                let items = manager.incoming_items.lock().await.remove(&transfer_id).ok_or("Offre de transfert absente")?;
                items
            };
            // === RECEIVER: send confirmation, receive data, store in vault ===

            // Send safety number confirmation via SecureSession
            let confirm_msg = TransferMessage::SafetyNumberConfirm { confirmed: true };
            transfer_io(&state, &context, &transfer_id, secure_session.send_message(&mut stream, &confirm_msg)).await?;

            // Send transfer accept via SecureSession
            let accept = TransferMessage::TransferAccept { accepted: true };
            transfer_io(&state, &context, &transfer_id, secure_session.send_message(&mut stream, &accept)).await?;

            // Get vault key for re-encryption
            let vault_key = crate::get_or_fetch_vault_key(&state, user_id).await
                .map_err(|e| format!("Erreur récupération clé vault: {}", e))?;

            // Receive encrypted data chunks and stream them directly to SENC v2 staging
            let expected_total_bytes: u64 = {
                // Best-effort progress denominator; never trusted for bounds enforcement
                0
            };
            let _ = expected_total_bytes;
            let mut active_item: Option<IncomingItemRx> = None;
            let mut item_accumulated_bytes = 0u64;
            let mut next_chunk = 0u32;
            let mut received_count = 0u32;
            let mut final_item_received = false;
            let mut total_received_bytes = 0u64;
            let rx_loop_res: Result<(), String> = async {
                loop {
                    match transfer_io(&state, &context, &transfer_id, secure_session.recv_message(&mut stream)).await {
                    Ok(TransferMessage::DataChunk { item_index, chunk_index, data, is_last, integrity_hash, is_last_chunk }) => {
                        let data = zeroize::Zeroizing::new(data);
                        let expected = expected_items.get(item_index as usize).ok_or("Élément absent de l’offre")?;
                        if is_last && item_index as usize + 1 != expected_items.len() {
                            return Err("Le contenu ne correspond pas à l’offre de transfert".into());
                        }
                        let max_item_bytes = max_wire_bytes_for_item(expected);
                        validate_transfer_chunk(
                            received_count,
                            next_chunk,
                            item_accumulated_bytes,
                            max_item_bytes,
                            item_index,
                            chunk_index,
                            data.len(),
                            final_item_received,
                            is_last,
                            is_last_chunk,
                        )?;
                        item_accumulated_bytes = item_accumulated_bytes.saturating_add(data.len() as u64);
                        total_received_bytes = total_received_bytes.saturating_add(data.len() as u64);

                        // VULN-012: Rejeter les chunks sans hash d'intégrité
                        let hash_ok = if integrity_hash.is_empty() {
                            eprintln!("[TRANSFER] REJET: chunk sans integrity_hash (item {})", item_index);
                            false
                        } else {
                            let computed = hex::encode(secure_vault_crypto::blake3_hash(&data));
                            computed.len() == integrity_hash.len()
                                && bool::from(subtle::ConstantTimeEq::ct_eq(computed.as_bytes(), integrity_hash.as_bytes()))
                        };

                        if !hash_ok {
                            return Err("Contrôle d’intégrité du bloc de transfert en échec".into());
                        }

                        if chunk_index == 0 {
                            // Early wire-type guard against offer/payload type confusion
                            let starts_note = data.starts_with(crate::commands::notes::NOTE_WIRE_MAGIC);
                            let starts_json = data.first() == Some(&b'{');
                            match expected {
                                TransferItemType::Password if !starts_json || starts_note => {
                                    return Err("Le type reçu ne correspond pas à l’offre".into());
                                }
                                TransferItemType::SecureFile if starts_json || starts_note => {
                                    return Err("Le type reçu ne correspond pas à l’offre".into());
                                }
                                TransferItemType::SecureNote if data.len() >= 8 && !starts_note => {
                                    return Err("Le contenu ne correspond pas à l’offre de transfert".into());
                                }
                                _ => {}
                            }
                            active_item = Some(IncomingItemRx::start(expected)?);
                        }

                        next_chunk = next_chunk
                            .checked_add(1)
                            .ok_or("Trop de blocs dans l’élément reçu")?;

                        let item_state = active_item.as_mut().ok_or("État de réception absent")?;
                        match item_state {
                            IncomingItemRx::Password(buf) => {
                                buf.extend_from_slice(&data);
                            }
                            IncomingItemRx::File(file_rx) => {
                                let transition = if let IncomingFileRx::Header(hdr) = file_rx {
                                    hdr.extend_from_slice(&data);
                                    if hdr.len() >= 4 {
                                        let meta_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                                        if meta_len == 0 || meta_len > MAX_TRANSFER_METADATA_BYTES {
                                            return Err("Métadonnées de fichier invalides ou trop volumineuses".into());
                                        }
                                        if hdr.len() >= 4 + meta_len {
                                            let metadata: TransferFileMetadata =
                                                serde_json::from_slice(&hdr[4..4 + meta_len])
                                                    .map_err(|_| "Métadonnées de fichier invalides".to_owned())?;
                                            if metadata.original_size < 0
                                                || (metadata.original_size as u64) > crate::file_catalog::MAX_STREAM_PLAINTEXT_BYTES
                                                || !crate::commands::files::valid_export_name(&metadata.filename)
                                            {
                                                return Err("Métadonnées de fichier incohérentes".into());
                                            }
                                            let remainder = zeroize::Zeroizing::new(hdr[4 + meta_len..].to_vec());
                                            Some((metadata, remainder))
                                        } else {
                                            None
                                        }
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                };

                                if let Some((metadata, remainder)) = transition {
                                    let files_dir = crate::commands::files::files_dir(&state).await?;
                                    let output_path = files_dir.join(format!("{}.senc", uuid::Uuid::new_v4()));
                                    let out_clone = output_path.clone();
                                    let worker_key = vault_key.use_key(|b| Ok::<_, String>(crate::secure_key::SecureKey::from_slice(b)))?;
                                    let cancel = crate::sync_blobs::CancelWork::new();
                                    let flag = cancel.0.clone();
                                    let (tx, rx) = tokio::sync::mpsc::channel::<StreamPiece>(2);
                                    let worker = tokio::task::spawn_blocking(move || -> FileEncryptWorkerResult {
                                        let mut staged = crate::commands::files::StagedOutput::new(&out_clone)?;
                                        let mut reader = ChannelReader::new(rx);
                                        let res = {
                                            let mut writer = std::io::BufWriter::with_capacity(
                                                65536,
                                                crate::commands::files::CancelWriter {
                                                    inner: staged.file_mut(),
                                                    flag: flag.clone(),
                                                },
                                            );
                                            let out = crate::crypto::encrypt_file_stream_with_hash(
                                                &worker_key,
                                                &mut reader,
                                                &mut writer,
                                                0,
                                            )
                                            .map_err(|e| format!("Chiffrement streaming: {e}"))?;
                                            std::io::Write::flush(&mut writer).map_err(|e| e.to_string())?;
                                            out
                                        };
                                        crate::commands::files::check_cancelled(&flag)?;
                                        staged.sync()?;
                                        Ok((res, staged))
                                    });
                                    *file_rx = IncomingFileRx::Streaming {
                                        _cancel: cancel,
                                        tx: Some(tx),
                                        worker,
                                        metadata,
                                        output_path,
                                        written: 0,
                                    };
                                    if !remainder.is_empty() {
                                        if let IncomingFileRx::Streaming { tx, metadata, written, .. } = file_rx {
                                            let next_written = written
                                                .checked_add(remainder.len() as u64)
                                                .filter(|&w| w <= metadata.original_size as u64)
                                                .ok_or("Métadonnées de fichier incohérentes")?;
                                            let sender = tx.as_ref().ok_or("Flux fichier fermé")?.clone();
                                            transfer_io(&state, &context, &transfer_id, async move {
                                                sender
                                                    .send(StreamPiece::Data(remainder))
                                                    .await
                                                    .map_err(|_| "Écriture du fichier reçu interrompue".to_owned())
                                            })
                                            .await?;
                                            *written = next_written;
                                        }
                                    }
                                } else if let IncomingFileRx::Streaming { tx, metadata, written, .. } = file_rx {
                                    let next_written = written
                                        .checked_add(data.len() as u64)
                                        .filter(|&w| w <= metadata.original_size as u64)
                                        .ok_or("Métadonnées de fichier incohérentes")?;
                                    let sender = tx.as_ref().ok_or("Flux fichier fermé")?.clone();
                                    let payload = zeroize::Zeroizing::new(data.to_vec());
                                    transfer_io(&state, &context, &transfer_id, async move {
                                        sender
                                            .send(StreamPiece::Data(payload))
                                            .await
                                            .map_err(|_| "Écriture du fichier reçu interrompue".to_owned())
                                    })
                                    .await?;
                                    *written = next_written;
                                }
                            }
                            IncomingItemRx::Note(note_rx) => {
                                let transition = if let IncomingNoteRx::Header(hdr) = note_rx {
                                    hdr.extend_from_slice(&data);
                                    if hdr.len() >= 8 && !hdr.starts_with(crate::commands::notes::NOTE_WIRE_MAGIC) {
                                        return Err("Le contenu ne correspond pas à l’offre de transfert".into());
                                    }
                                    if hdr.len() >= 12 {
                                        let json_len = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
                                        if json_len == 0 || json_len > crate::commands::notes::MAX_BODY_JSON_BYTES {
                                            return Err("Métadonnées de note trop volumineuses ou tronquées".into());
                                        }
                                        if hdr.len() >= 12 + json_len {
                                            let metadata = crate::commands::notes::parse_portable_note_meta(&hdr[12..12 + json_len])?;
                                            let remainder = zeroize::Zeroizing::new(hdr[12 + json_len..].to_vec());
                                            Some((metadata, remainder))
                                        } else {
                                            None
                                        }
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                };

                                if let Some((metadata, remainder)) = transition {
                                    if let Some(att_name) = metadata.attachment_name.clone() {
                                        let files_dir = crate::commands::files::files_dir(&state).await?;
                                        let worker_key = vault_key.use_key(|b| Ok::<_, String>(crate::secure_key::SecureKey::from_slice(b)))?;
                                        let cancel = crate::sync_blobs::CancelWork::new();
                                        let flag = cancel.0.clone();
                                        let (tx, rx) = tokio::sync::mpsc::channel::<StreamPiece>(2);
                                        let worker = tokio::task::spawn_blocking(move || {
                                            let mut reader = ChannelReader::new(rx);
                                            crate::commands::notes::prepare_file_cancellable(
                                                &files_dir,
                                                &worker_key,
                                                att_name,
                                                &mut reader,
                                                Some(flag),
                                            )
                                        });
                                        *note_rx = IncomingNoteRx::StreamingAttachment {
                                            _cancel: cancel,
                                            tx: Some(tx),
                                            worker,
                                            metadata,
                                            written: 0,
                                        };
                                        if !remainder.is_empty() {
                                            if let IncomingNoteRx::StreamingAttachment { tx, metadata, written, .. } = note_rx {
                                                let next_written = written
                                                    .checked_add(remainder.len() as u64)
                                                    .filter(|&w| w <= metadata.attachment_size)
                                                    .ok_or("Pièce jointe de note incohérente")?;
                                                let sender = tx.as_ref().ok_or("Flux pièce jointe fermé")?.clone();
                                                transfer_io(&state, &context, &transfer_id, async move {
                                                    sender
                                                        .send(StreamPiece::Data(remainder))
                                                        .await
                                                        .map_err(|_| "Écriture de la pièce jointe interrompue".to_owned())
                                                })
                                                .await?;
                                                *written = next_written;
                                            }
                                        }
                                    } else {
                                        if !remainder.is_empty() {
                                            return Err("Pièce jointe de note incohérente".into());
                                        }
                                        *note_rx = IncomingNoteRx::ReadyWithoutAttachment { metadata };
                                    }
                                } else if let IncomingNoteRx::StreamingAttachment { tx, metadata, written, .. } = note_rx {
                                    let next_written = written
                                        .checked_add(data.len() as u64)
                                        .filter(|&w| w <= metadata.attachment_size)
                                        .ok_or("Pièce jointe de note incohérente")?;
                                    let sender = tx.as_ref().ok_or("Flux pièce jointe fermé")?.clone();
                                    let payload = zeroize::Zeroizing::new(data.to_vec());
                                    transfer_io(&state, &context, &transfer_id, async move {
                                        sender
                                            .send(StreamPiece::Data(payload))
                                            .await
                                            .map_err(|_| "Écriture de la pièce jointe interrompue".to_owned())
                                    })
                                    .await?;
                                    *written = next_written;
                                } else if matches!(note_rx, IncomingNoteRx::ReadyWithoutAttachment { .. }) {
                                    return Err("Pièce jointe de note incohérente".into());
                                }
                            }
                        }

                        if is_last_chunk {
                            next_chunk = 0;
                            item_accumulated_bytes = 0;
                            if crate::security_monitor::get_security_monitor().is_readonly().await {
                                return Err("Le coffre est en lecture seule".into());
                            }
                            let finished_item = active_item.take().ok_or("État de réception absent")?;
                            match finished_item {
                                IncomingItemRx::Password(mut complete_data) => {
                                    let payload: TransferPasswordPayload =
                                        serde_json::from_slice(&complete_data)
                                            .map_err(|_| "Mot de passe reçu invalide".to_owned())?;
                                    complete_data.zeroize();
                                    let db_guard = state.db.lock().await;
                                    let db = db_guard.as_ref().ok_or("Base de données indisponible")?;
                                    let pw_id = crate::commands::passwords::insert_password(db, &vault_key, user_id, &payload).await?;
                                    received_count += 1;
                                    let _ = db.log_action(user_id, "TRANSFER_RECEIVE", "password", Some(pw_id)).await;
                                }
                                IncomingItemRx::File(file_rx) => match file_rx {
                                    IncomingFileRx::Header(_) => {
                                        return Err("Métadonnées de fichier tronquées".into());
                                    }
                                    IncomingFileRx::Streaming { _cancel, mut tx, worker, metadata, output_path, written } => {
                                        if written != metadata.original_size as u64 {
                                            return Err("Métadonnées de fichier incohérentes".into());
                                        }
                                        if let Some(sender) = tx.take() {
                                            transfer_io(&state, &context, &transfer_id, async move {
                                                sender
                                                    .send(StreamPiece::End)
                                                    .await
                                                    .map_err(|_| "Finalisation du fichier interrompue".to_owned())
                                            })
                                            .await?;
                                        }
                                        let ((bytes_encrypted, computed_blake3), staged) =
                                            transfer_io(&state, &context, &transfer_id, async move {
                                                worker.await.map_err(|e| format!("Thread fichier: {e}"))?
                                            })
                                            .await?;
                                        drop(_cancel);
                                        if bytes_encrypted != metadata.original_size as u64 {
                                            return Err("Taille de fichier reçu incohérente".into());
                                        }
                                        if let Some(expected_hash) = metadata.integrity_hash.as_deref().filter(|h| !h.is_empty()) {
                                            let matches = expected_hash.len() == computed_blake3.len()
                                                && bool::from(subtle::ConstantTimeEq::ct_eq(
                                                    computed_blake3.as_bytes(),
                                                    expected_hash.as_bytes(),
                                                ));
                                            if !matches {
                                                return Err("Contrôle d’intégrité global du fichier en échec".into());
                                            }
                                        }
                                        if crate::security_monitor::get_security_monitor().is_readonly().await {
                                            return Err("Le coffre est en lecture seule".into());
                                        }
                                        staged.publish(&output_path)?;
                                        let output_path_str = output_path
                                            .to_str()
                                            .ok_or_else(|| "Chemin sortie invalide".to_string())?;
                                        let effective_hash = metadata
                                            .integrity_hash
                                            .as_deref()
                                            .filter(|h| !h.is_empty())
                                            .unwrap_or(&computed_blake3);
                                        let db_guard = state.db.lock().await;
                                        let db = db_guard.as_ref().ok_or("Base de données indisponible")?;
                                        let sf_id = crate::file_catalog::create(
                                            db,
                                            &vault_key,
                                            user_id,
                                            &metadata.filename,
                                            output_path_str,
                                            metadata.original_size,
                                            metadata.mime_type.as_deref(),
                                            Some(effective_hash),
                                        )
                                        .await
                                        .map_err(|e| {
                                            let _ = std::fs::remove_file(&output_path);
                                            e
                                        })?;
                                        received_count += 1;
                                        let _ = db.log_action(user_id, "TRANSFER_RECEIVE", "file", Some(sf_id)).await;
                                    }
                                },
                                IncomingItemRx::Note(note_rx) => {
                                    let (metadata, prepared) = match note_rx {
                                        IncomingNoteRx::Header(_) => {
                                            return Err("Format de transfert Notes invalide".into());
                                        }
                                        IncomingNoteRx::ReadyWithoutAttachment { metadata } => (metadata, None),
                                        IncomingNoteRx::StreamingAttachment { _cancel, mut tx, worker, metadata, written } => {
                                            if written != metadata.attachment_size {
                                                return Err("Pièce jointe de note incohérente".into());
                                            }
                                            if let Some(sender) = tx.take() {
                                                transfer_io(&state, &context, &transfer_id, async move {
                                                    sender
                                                        .send(StreamPiece::End)
                                                        .await
                                                        .map_err(|_| "Finalisation de la pièce jointe interrompue".to_owned())
                                                })
                                                .await?;
                                            }
                                            let prepared = transfer_io(&state, &context, &transfer_id, async move {
                                                worker.await.map_err(|e| format!("Thread pièce jointe: {e}"))?
                                            })
                                            .await?;
                                            drop(_cancel);
                                            if prepared.size as u64 != metadata.attachment_size {
                                                return Err("Taille de pièce jointe reçue incohérente".into());
                                            }
                                            (metadata, Some(prepared))
                                        }
                                    };
                                    if crate::security_monitor::get_security_monitor().is_readonly().await {
                                        return Err("Le coffre est en lecture seule".into());
                                    }
                                    let note_req = crate::commands::notes::SaveNoteRequest {
                                        id: None,
                                        revision: None,
                                        title: metadata.title.clone(),
                                        body: metadata.body.clone(),
                                        attachment_file_id: None,
                                        attachment_path: None,
                                        attachment_name: None,
                                        attachment_data: None,
                                    };
                                    let guard = state.db.lock().await;
                                    let db = guard.as_ref().ok_or("Base indisponible")?;
                                    crate::commands::notes::save_with_file(
                                        &state,
                                        db,
                                        &vault_key,
                                        user_id,
                                        &note_req,
                                        prepared,
                                    )
                                    .await?;
                                    received_count += 1;
                                }
                            }
                            if received_count != item_index + 1 {
                                return Err("L’élément reçu n’a pas été enregistré".into());
                            }
                            final_item_received = is_last;
                            let ack = TransferMessage::Ack { item_index, integrity_ok: true };
                            transfer_io(&state, &context, &transfer_id, secure_session.send_message(&mut stream, &ack)).await?;
                        }

                        if is_last {
                            let tm_guard2 = state.transfer_manager.lock().await;
                            if let Some(tm2) = tm_guard2.as_ref() {
                                if let Some(info) = tm2.active_transfers.lock().await.get_mut(&transfer_id) {
                                    info.state = TransferState::Transferring {
                                        progress_pct: 100,
                                        bytes_sent: total_received_bytes,
                                        total_bytes: total_received_bytes,
                                    };
                                }
                            }
                        }
                    }
                    Ok(TransferMessage::TransferComplete) => {
                        if !final_item_received || active_item.is_some() || received_count as usize != expected_items.len() {
                            return Err("Fin du transfert prématurée".into());
                        }
                        let tm_guard2 = state.transfer_manager.lock().await;
                        if let Some(tm2) = tm_guard2.as_ref() {
                            if let Some(info) = tm2.active_transfers.lock().await.get_mut(&transfer_id) {
                                info.state = TransferState::Completed;
                            }
                        }
                        drop(tm_guard2);
                        transfer_io(&state, &context, &transfer_id, secure_session.send_message(&mut stream, &TransferMessage::TransferCompleteAck)).await?;
                        eprintln!("[TRANSFER] Receiver: transfer complete — {} items stored", received_count);
                        break;
                    }
                    Ok(TransferMessage::Error { message, .. }) => {
                        let tm_guard2 = state.transfer_manager.lock().await;
                        if let Some(tm2) = tm_guard2.as_ref() {
                            if let Some(info) = tm2.active_transfers.lock().await.get_mut(&transfer_id) {
                                info.state = TransferState::Failed { reason: message.clone() };
                            }
                        }
                        return Err(format!("Transfert échoué : {}", message));
                    }
                    Err(e) => return Err(format!("Transfert interrompu : {e}")),
                    _ => return Err("Message inattendu pendant le transfert".into()),
                }
                }
                Ok(())
            }
            .await;
            if let Some(unfinished) = active_item.take() {
                unfinished.abort_and_join().await;
            }
            rx_loop_res?;

            // Final audit log for the whole receive operation
            let db_guard = state.db.lock().await;
            if let Some(db) = db_guard.as_ref() {
                let _ = db.log_action(user_id, "TRANSFER_RECEIVE_COMPLETE", "transfer", None).await;
            }
        }
        TransferRole::Sender => {
            // === SENDER: wait for confirmation, send actual data from vault ===

            // Wait for receiver's safety number confirmation
            let confirm_msg = transfer_io(&state, &context, &transfer_id, secure_session.recv_message(&mut stream)).await?;
            match confirm_msg {
                TransferMessage::SafetyNumberConfirm { confirmed: true } => {}
                TransferMessage::SafetyNumberConfirm { confirmed: false } => {
                    return Err("Le pair a rejeté le safety number".to_string());
                }
                _ => return Err("Protocole invalide : confirmation attendue".to_string()),
            }

            // Wait for transfer accept
            let accept_msg = transfer_io(&state, &context, &transfer_id, secure_session.recv_message(&mut stream)).await?;
            match accept_msg {
                TransferMessage::TransferAccept { accepted: true } => {}
                TransferMessage::TransferAccept { accepted: false } => {
                    return Err("Le pair a refusé le transfert".to_string());
                }
                _ => return Err("Protocole invalide : acceptation attendue".to_string()),
            }

            // Get pending items for this transfer
            let tm_guard2 = state.transfer_manager.lock().await;
            let tm2 = tm_guard2.as_ref().ok_or("Module de transfert non initialisé")?;
            let pending = tm2.pending_items.lock().await.remove(&transfer_id);
            drop(tm_guard2);

            let (item_type, item_ids) = pending.unwrap_or_else(|| ("passwords".to_string(), vec![]));

            // Get vault key to decrypt items before sending
            let vault_key = crate::get_or_fetch_vault_key(&state, user_id).await
                .map_err(|e| format!("Erreur récupération clé vault: {}", e))?;

            let mut sent_count = 0u32;
            let mut bytes_sent_so_far = 0u64;

            if item_type == "passwords" {
                let db_guard = state.db.lock().await;
                let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;

                for (idx, pw_id) in item_ids.iter().enumerate() {
                    if db.get_password(*pw_id, user_id).await.map_err(|_| "Lecture du mot de passe impossible")?.is_some() {
                        let mut data = pack_password(db, &vault_key, user_id, *pw_id).await?;

                        let num_chunks = (data.len() + CHUNK_DATA_SIZE - 1) / CHUNK_DATA_SIZE;
                        let is_last_item = idx == item_ids.len() - 1;

                        for ci in 0..num_chunks {
                            let start = ci * CHUNK_DATA_SIZE;
                            let end = ((ci + 1) * CHUNK_DATA_SIZE).min(data.len());
                            let chunk_data = &data[start..end];

                            let integrity_hash = hex::encode(secure_vault_crypto::blake3_hash(chunk_data));
                            let is_last_chunk = ci == num_chunks - 1;

                            let chunk = SensitiveMessage(TransferMessage::DataChunk {
                                item_index: idx as u32,
                                chunk_index: ci as u32,
                                data: chunk_data.to_vec(),
                                is_last: is_last_chunk && is_last_item,
                                integrity_hash,
                                is_last_chunk,
                            });
                            transfer_io(&state, &context, &transfer_id, secure_session.send_message(&mut stream, &chunk.0)).await?;
                            bytes_sent_so_far = bytes_sent_so_far.saturating_add(chunk_data.len() as u64);
                        }
                        data.zeroize();

                        match transfer_io(&state, &context, &transfer_id, secure_session.recv_message(&mut stream)).await {
                            Ok(TransferMessage::Ack { integrity_ok: true, item_index }) if item_index == idx as u32 => {
                                sent_count += 1;
                                eprintln!("[TRANSFER] Sender: sent item {}/{} ({} chunk(s))", idx + 1, item_ids.len(), num_chunks);
                            }
                            _ => return Err("Le pair n’a pas confirmé l’enregistrement du mot de passe".into()),
                        }

                        let _ = db.log_action(user_id, "TRANSFER_SEND", "password", Some(*pw_id)).await;
                    }
                }
                drop(db_guard);
            } else if item_type == "notes" {
                let mut total_offer_bytes = 0u64;
                {
                    let guard = state.db.lock().await;
                    let db = guard.as_ref().ok_or("Base indisponible")?;
                    for id in &item_ids {
                        let detail = crate::commands::notes::read_detail(&state, db, &vault_key, user_id, *id).await?;
                        total_offer_bytes = total_offer_bytes
                            .saturating_add(detail.body.len() as u64)
                            .saturating_add(detail.attachment.as_ref().map_or(0, |f| f.file_size.max(0) as u64));
                    }
                }
                for (index, id) in item_ids.iter().enumerate() {
                    let is_last_item = index + 1 == item_ids.len();
                    let (header, att_source) = {
                        let guard = state.db.lock().await;
                        let db = guard.as_ref().ok_or("Base indisponible")?;
                        let detail = crate::commands::notes::read_detail(&state, db, &vault_key, user_id, *id).await?;
                        let header = crate::commands::notes::encode_portable_note_header(&detail)?;
                        let att_source = if let Some(att) = detail.attachment.as_ref() {
                            let file = db
                                .get_secure_file(att.id, user_id)
                                .await
                                .map_err(|e| e.to_string())?
                                .ok_or("Pièce jointe absente")?;
                            let path = crate::commands::files::encrypted_file_path(&state, &file.file_path).await?;
                            Some((file, path, att.blob_hash.clone(), att.file_size))
                        } else {
                            None
                        };
                        (header, att_source)
                    };
                    let cancel = crate::sync_blobs::CancelWork::new();
                    let flag = cancel.0.clone();
                    let (tx, rx) = tokio::sync::mpsc::channel::<StreamPiece>(2);
                    let worker_key = vault_key.use_key(|b| Ok::<_, String>(crate::secure_key::SecureKey::from_slice(b)))?;
                    let producer = tokio::task::spawn_blocking(move || {
                        let outcome: Result<(), String> = (|| {
                            let mut writer = ChunkingChannelWriter::new(tx.clone(), flag);
                            std::io::Write::write_all(&mut writer, &header).map_err(|e| e.to_string())?;
                            drop(header);
                            if let Some((file, path, blob_hash, expected_size)) = att_source {
                                struct CountingWriter<'a, W> {
                                    inner: &'a mut W,
                                    count: u64,
                                }
                                impl<W: std::io::Write> std::io::Write for CountingWriter<'_, W> {
                                    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                                        let n = self.inner.write(buf)?;
                                        self.count = self.count.saturating_add(n as u64);
                                        Ok(n)
                                    }
                                    fn flush(&mut self) -> std::io::Result<()> {
                                        self.inner.flush()
                                    }
                                }
                                let mut counting = CountingWriter { inner: &mut writer, count: 0 };
                                crate::file_catalog::decrypt_verified_note_into(
                                    &file,
                                    &path,
                                    &worker_key,
                                    &mut counting,
                                    &blob_hash,
                                )?;
                                if i64::try_from(counting.count).ok() != Some(expected_size) {
                                    return Err("Taille de pièce jointe incohérente".into());
                                }
                            }
                            writer.finish()
                        })();
                        if let Err(err) = outcome {
                            let _ = tx.blocking_send(StreamPiece::Error(err));
                        }
                    });
                    let send_res = send_stream_from_rx(
                        &state,
                        &context,
                        &transfer_id,
                        &mut stream,
                        &mut secure_session,
                        rx,
                        index as u32,
                        is_last_item,
                        &mut bytes_sent_so_far,
                        total_offer_bytes,
                    )
                    .await;
                    drop(cancel);
                    let join_res = producer.await.map_err(|e| format!("Producteur note: {e}"));
                    let _num_chunks = send_res?;
                    join_res?;
                    match transfer_io(&state, &context, &transfer_id, secure_session.recv_message(&mut stream)).await? {
                        TransferMessage::Ack { item_index, integrity_ok: true } if item_index == index as u32 => sent_count += 1,
                        _ => return Err("La note n’a pas été enregistrée par le destinataire".into()),
                    }
                }
            } else if item_type == "files" {
                // === FILE TRANSFER: streaming SENC v2 decrypt -> bounded channel -> SecureSession ===
                let mut total_offer_bytes = 0u64;
                {
                    let db_guard = state.db.lock().await;
                    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;
                    for file_id in &item_ids {
                        if let Ok(Some(f)) = db.get_secure_file(*file_id, user_id).await {
                            if f.file_size < 0 || (f.file_size as u64) > crate::file_catalog::MAX_STREAM_PLAINTEXT_BYTES {
                                return Err("Taille de fichier invalide pour le transfert".into());
                            }
                            total_offer_bytes = total_offer_bytes.saturating_add(f.file_size as u64);
                        }
                    }
                }

                for (idx, file_id) in item_ids.iter().enumerate() {
                    let is_last_item = idx == item_ids.len() - 1;
                    let prepared_source = {
                        let db_guard = state.db.lock().await;
                        let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;
                        match db.get_secure_file(*file_id, user_id).await.map_err(|e| e.to_string())? {
                            Some(file) => {
                                if file.file_size < 0 || (file.file_size as u64) > crate::file_catalog::MAX_STREAM_PLAINTEXT_BYTES {
                                    return Err("Taille de fichier invalide pour le transfert".into());
                                }
                                let decrypted_filename = crate::file_catalog::read_metadata(&file, &vault_key)?.filename;
                                let file_path = crate::commands::files::encrypted_file_path(&state, &file.file_path).await?;
                                Some((file, decrypted_filename, file_path))
                            }
                            None => None,
                        }
                    };

                    if let Some((file, decrypted_filename, file_path)) = prepared_source {
                        let expected_size = file.file_size;
                        let metadata = TransferFileMetadata {
                            filename: decrypted_filename,
                            original_size: expected_size,
                            mime_type: file.mime_type.clone(),
                            integrity_hash: file.integrity_hash.clone(),
                        };
                        let meta_json = zeroize::Zeroizing::new(
                            serde_json::to_vec(&metadata).map_err(|e| format!("Sérialisation metadata: {e}"))?,
                        );
                        if meta_json.len() > MAX_TRANSFER_METADATA_BYTES {
                            return Err("Métadonnées de fichier trop volumineuses".into());
                        }
                        let meta_len = (meta_json.len() as u32).to_le_bytes();

                        let cancel = crate::sync_blobs::CancelWork::new();
                        let flag = cancel.0.clone();
                        let (tx, rx) = tokio::sync::mpsc::channel::<StreamPiece>(2);
                        let worker_key = vault_key.use_key(|b| Ok::<_, String>(crate::secure_key::SecureKey::from_slice(b)))?;
                        let producer = tokio::task::spawn_blocking(move || {
                            let outcome: Result<(), String> = (|| {
                                struct CountingWriter<'a, W> {
                                    inner: &'a mut W,
                                    count: u64,
                                }
                                impl<W: std::io::Write> std::io::Write for CountingWriter<'_, W> {
                                    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                                        let n = self.inner.write(buf)?;
                                        self.count = self.count.saturating_add(n as u64);
                                        Ok(n)
                                    }
                                    fn flush(&mut self) -> std::io::Result<()> {
                                        self.inner.flush()
                                    }
                                }
                                let mut writer = ChunkingChannelWriter::new(tx.clone(), flag);
                                std::io::Write::write_all(&mut writer, &meta_len).map_err(|e| e.to_string())?;
                                std::io::Write::write_all(&mut writer, &meta_json).map_err(|e| e.to_string())?;
                                drop(meta_json);
                                let mut counting = CountingWriter { inner: &mut writer, count: 0 };
                                crate::file_catalog::decrypt_into(&file, &file_path, &worker_key, &mut counting)?;
                                if i64::try_from(counting.count).ok() != Some(expected_size) {
                                    return Err("Taille du fichier déchiffré incohérente".into());
                                }
                                writer.finish()
                            })();
                            if let Err(err) = outcome {
                                let _ = tx.blocking_send(StreamPiece::Error(err));
                            }
                        });

                        let send_res = send_stream_from_rx(
                            &state,
                            &context,
                            &transfer_id,
                            &mut stream,
                            &mut secure_session,
                            rx,
                            idx as u32,
                            is_last_item,
                            &mut bytes_sent_so_far,
                            total_offer_bytes,
                        )
                        .await;
                        drop(cancel);
                        let join_res = producer.await.map_err(|e| format!("Producteur fichier: {e}"));
                        let num_chunks = send_res?;
                        join_res?;

                        match transfer_io(&state, &context, &transfer_id, secure_session.recv_message(&mut stream)).await {
                            Ok(TransferMessage::Ack { integrity_ok: true, item_index }) if item_index == idx as u32 => {
                                sent_count += 1;
                                eprintln!("[TRANSFER] Sender: sent file {}/{} ({} chunk(s))", idx + 1, item_ids.len(), num_chunks);
                            }
                            _ => return Err("Le pair n’a pas confirmé l’enregistrement du fichier".into()),
                        }
                        let db_guard = state.db.lock().await;
                        if let Some(db) = db_guard.as_ref() {
                            let _ = db.log_action(user_id, "TRANSFER_SEND", "file", Some(*file_id)).await;
                        }
                    }
                }
            }

            if sent_count == 0 || sent_count as usize != item_ids.len() {
                return Err("Certains éléments sélectionnés n’ont pas été envoyés".into());
            }
            // Send TransferComplete
            let complete = TransferMessage::TransferComplete;
            transfer_io(&state, &context, &transfer_id, secure_session.send_message(&mut stream, &complete)).await?;
            if !matches!(transfer_io(&state, &context, &transfer_id, secure_session.recv_message(&mut stream)).await?, TransferMessage::TransferCompleteAck) {
                return Err("Le destinataire n’a pas confirmé la fin complète du transfert".into());
            }

            let tm_guard3 = state.transfer_manager.lock().await;
            if let Some(tm3) = tm_guard3.as_ref() {
                if let Some(info) = tm3.active_transfers.lock().await.get_mut(&transfer_id) {
                    info.state = TransferState::Completed;
                }
            }
            drop(tm_guard3);

            eprintln!("[TRANSFER] Sender: transfer complete — {} items sent", sent_count);

            // Final audit log
            let db_guard = state.db.lock().await;
            if let Some(db) = db_guard.as_ref() {
                let _ = db.log_action(user_id, "TRANSFER_SEND_COMPLETE", "transfer", None).await;
            }
        }
    }

    Ok(true)
    }.await;

    // Cleanup
    let tm_guard4 = state.transfer_manager.lock().await;
    if let Some(tm4) = tm_guard4.as_ref() {
        tm4.transfer_roles.lock().await.remove(&transfer_id);
        tm4.pending_items.lock().await.remove(&transfer_id);
        tm4.incoming_items.lock().await.remove(&transfer_id);
    }

    if let Err(error) = &result {
        if let Some(tm) = tm_guard4.as_ref() {
            if let Some(info) = tm.active_transfers.lock().await.get_mut(&transfer_id) {
                info.state = TransferState::Failed { reason: error.clone() };
            }
        }
    }
    result
}

/// C4 : Scan le réseau local pour trouver des pairs
#[tauri::command]
pub async fn transfer_scan_local_network(
    state: tauri::State<'_, crate::AppState>,
    context: crate::vault::VaultContext,
) -> Result<Vec<DiscoveredPeer>, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    // Vérifier le mode isolation réseau
    if *state.isolation_mode.lock().await {
        return Err("Mode isolation activé — scan réseau désactivé".to_string());
    }
    // Vérifier l'authentification
    crate::validate_session(&state).await?;

    let tm_guard = state.transfer_manager.lock().await;
    let tm = tm_guard.as_ref().ok_or("Module de transfert non initialisé")?;

    // Ensure discovery is running (mDNS + UDP beacon)
    let first_start = !tm.discovery.is_started().await;
    if let Err(e) = tm.discovery.start_mdns_discovery().await {
        eprintln!("[TRANSFER] start_mdns_discovery failed: {}", e);
    }

    // On first start, give beacon/mDNS 2s to receive initial responses
    if first_start {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }

    let peers = tm.discovery.get_discovered_peers().await;
    Ok(peers)
}

/// C7 : Statut d'un transfert en cours
#[tauri::command]
pub async fn transfer_get_status(
    transfer_id: String,
    state: tauri::State<'_, crate::AppState>,
    context: crate::vault::VaultContext,
) -> Result<Option<TransferInfo>, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    crate::validate_session(&state).await?;
    let tm_guard = state.transfer_manager.lock().await;
    if let Some(ref tm) = *tm_guard {
        let transfers = tm.active_transfers.lock().await;
        Ok(transfers.get(&transfer_id).cloned())
    } else {
        Ok(None)
    }
}

/// C8 : Annule un transfert en cours
#[tauri::command]
pub async fn transfer_cancel(
    transfer_id: String,
    state: tauri::State<'_, crate::AppState>,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    crate::validate_session(&state).await?;
    let tm_guard = state.transfer_manager.lock().await;
    if let Some(ref tm) = *tm_guard {
        let mut offer = tm.active_offer.lock().await;
        if offer.as_ref().is_some_and(|(id, _)| id == &transfer_id) {
            if let Some((_, task)) = offer.take() {
                task.abort();
                let _ = task.await;
            }
            tm.discovery.clear_offer().await;
        }
        let removed = tm.active_transfers.lock().await.remove(&transfer_id).is_some();
        tm.active_connections.lock().await.remove(&transfer_id);
        tm.active_sessions.lock().await.remove(&transfer_id);
        tm.transfer_roles.lock().await.remove(&transfer_id);
        tm.pending_items.lock().await.remove(&transfer_id);
        tm.incoming_items.lock().await.remove(&transfer_id);
        tm.pending_pairings.lock().await.remove(&transfer_id);
        tm.visual.lock().await.offers.remove(&transfer_id);
        Ok(removed)
    } else {
        Ok(false)
    }
}

/// C9 : Active/désactive la visibilité sur le réseau local (mDNS)
#[tauri::command]
pub async fn transfer_set_visibility(
    visible: bool,
    state: tauri::State<'_, crate::AppState>,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    transfer_set_visibility_service(visible, state.inner(), context).await
}

pub(crate) async fn transfer_set_visibility_service(
    visible: bool,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    // Vérifier le mode isolation réseau
    if *state.isolation_mode.lock().await {
        return Err("Mode isolation activé — visibilité réseau désactivée".to_string());
    }
    crate::validate_session(&state).await?;

    let tm_guard = state.transfer_manager.lock().await;
    let tm = tm_guard.as_ref().ok_or("Module de transfert non initialisé")?;

    if visible {
        tm.discovery.start_mdns_discovery().await?;
        tm.start_registry_sync(&state).await?;
        *tm.visible.lock().await = true;
    } else {
        *tm.visible.lock().await = false;
        tm.stop_registry_sync().await;
    }

    Ok(visible)
}

/// C10 : Retourne l'état de visibilité actuel
#[tauri::command]
pub async fn transfer_get_visibility(
    state: tauri::State<'_, crate::AppState>,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    transfer_get_visibility_service(state.inner(), context).await
}

pub(crate) async fn transfer_get_visibility_service(
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    let tm_guard = state.transfer_manager.lock().await;
    let tm = tm_guard.as_ref().ok_or("Module de transfert non initialisé")?;
    let visible = *tm.visible.lock().await;
    Ok(visible)
}
/// Info d'un appareil de synchronisation pour le frontend
#[derive(Debug, Clone, Serialize)]
pub struct SyncDeviceInfo {
    pub name: String,
    pub verifying_key: String,
    pub added_at: String,
    pub last_sync: Option<String>,
}

/// Paramètres de synchronisation pour le frontend
#[derive(Debug, Serialize)]
pub struct SyncSettings {
    pub enabled: bool,
    pub devices: Vec<SyncDeviceInfo>,
    pub device_verifying_key: String,
}

/// C12 : Récupère les paramètres de synchronisation
#[tauri::command]
pub async fn transfer_get_sync_settings(
    state: tauri::State<'_, crate::AppState>,
    context: crate::vault::VaultContext,
) -> Result<SyncSettings, String> {
    transfer_get_sync_settings_service(state.inner(), context).await
}

pub(crate) async fn transfer_get_sync_settings_service(
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<SyncSettings, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    crate::validate_session(&state).await?;

    let tm_guard = state.transfer_manager.lock().await;
    let tm = tm_guard.as_ref().ok_or("Module de transfert non initialisé")?;
    let store = tm.trust_store.lock().await;

    if !store.is_unlocked() {
        return Err("Trust store non déverrouillé".to_string());
    }

    let device_vk = store.device_verifying_key_b64()?;
    let devices: Vec<SyncDeviceInfo> = store.list_sync_devices().into_iter().map(|d| {
        SyncDeviceInfo {
            name: d.name,
            verifying_key: d.verifying_key,
            added_at: d.added_at,
            last_sync: d.last_sync,
        }
    }).collect();

    Ok(SyncSettings {
        enabled: store.is_sync_enabled(),
        devices,
        device_verifying_key: device_vk,
    })
}

/// C13 : Active ou désactive la synchronisation
#[tauri::command]
pub async fn transfer_set_sync_enabled(
    enabled: bool,
    state: tauri::State<'_, crate::AppState>,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    transfer_set_sync_enabled_service(enabled, state.inner(), context).await
}

pub(crate) async fn transfer_set_sync_enabled_service(
    enabled: bool,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    crate::validate_session(&state).await?;

    let tm_guard = state.transfer_manager.lock().await;
    let tm = tm_guard.as_ref().ok_or("Module de transfert non initialisé")?;
    let mut store = tm.trust_store.lock().await;

    store.set_sync_enabled(enabled)?;
    eprintln!("[SYNC] Synchronisation {}", if enabled { "activée" } else { "désactivée" });
    Ok(enabled)
}

/// C14 : Ajoute un appareil autorisé pour la synchronisation
#[tauri::command]
pub async fn transfer_add_sync_device(
    name: String,
    verifying_key: String,
    state: tauri::State<'_, crate::AppState>,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    crate::validate_session(&state).await?;

    let tm_guard = state.transfer_manager.lock().await;
    let tm = tm_guard.as_ref().ok_or("Module de transfert non initialisé")?;
    let mut store = tm.trust_store.lock().await;

    store.add_sync_device(&name, &verifying_key)?;
    eprintln!("[SYNC] Appareil '{}' ajouté aux appareils autorisés", name);
    Ok(true)
}

/// C15 : Supprime un appareil autorisé de la synchronisation
#[tauri::command]
pub async fn transfer_remove_sync_device(
    verifying_key: String,
    state: tauri::State<'_, crate::AppState>,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    transfer_remove_sync_device_service(verifying_key, state.inner(), context).await
}

pub(crate) async fn transfer_remove_sync_device_service(
    verifying_key: String,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    crate::validate_session(&state).await?;

    let tm_guard = state.transfer_manager.lock().await;
    let tm = tm_guard.as_ref().ok_or("Module de transfert non initialisé")?;
    let mut store = tm.trust_store.lock().await;

    let removed=store.remove_sync_device(&verifying_key)?;drop(store);
    if let Some(db)=state.db.lock().await.as_ref(){sqlx::query("DELETE FROM sync_content_peers WHERE verifying_key=?").bind(&verifying_key).execute(&db.pool).await.map_err(crate::sync_journal::sql)?;}
    Ok(removed)
}

// ─────────────────────────────────────────────────────────
// C16 / C17 : Appairage automatique de sync via wormhole codes
// ─────────────────────────────────────────────────────────

/// Réponse de l'appairage (côté initiateur)
#[derive(Debug, Serialize)]
pub struct SyncPairingOffer {
    pub local_port: u16,
    pub pairing_id: String,
    pub wormhole_code: String,
}

/// Résultat de l'appairage (côté joiner)
#[derive(Debug, Serialize)]
pub struct SyncPairingResult {
    pub pairing_id: String,
    pub safety_number: String,
    pub device_verifying_key: String,
    pub pending: bool,
    pub success: bool,
    pub device_name: String,
}

/// C16 : Démarre l'appairage sync (côté initiateur).
///
/// 1. Génère un code wormhole (avec IPv6 si cross_network)
/// 2. Lance un TLS listener
/// 3. Spawne un background task qui attend la connexion, fait le handshake
///    PQC complet (SPAKE2 + ML-KEM-768), puis échange les clés ML-DSA-65
///    via SyncPairRequest/SyncPairResponse dans la SecureSession.
/// 4. Les deux appareils s'ajoutent mutuellement comme appareils autorisés.
#[tauri::command]
pub async fn transfer_start_sync_pairing(
    cross_network: bool,
    state: tauri::State<'_, crate::AppState>,
    context: crate::vault::VaultContext,
) -> Result<SyncPairingOffer, String> {
    transfer_start_sync_pairing_service(cross_network, state.inner(), context).await
}

pub(crate) async fn transfer_start_sync_pairing_service(
    cross_network: bool,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<SyncPairingOffer, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    // Vérifier le mode isolation réseau
    if *state.isolation_mode.lock().await {
        return Err("Mode isolation activé — appairage sync désactivé".to_string());
    }
    // Vérifier l'authentification
    crate::validate_session(&state).await?;

    let tm_guard = state.transfer_manager.lock().await;
    let tm = tm_guard.as_ref().ok_or("Module de transfert non initialisé")?;

    if tm.pending_pairings.lock().await.len() >= 32 { return Err("Trop d’appairages en attente ; annulez une session".into()); }
    // Vérifier que le trust store est déverrouillé et obtenir notre clé ML-DSA
    let (our_vk_b64, our_name) = {
        let store = tm.trust_store.lock().await;
        if !store.is_unlocked() {
            return Err("Trust store non déverrouillé".to_string());
        }
        (store.device_verifying_key_b64()?, tm.peer_name.clone())
    };

    let base_wormhole_code = handshake::generate_wormhole_code();
    let pairing_id = uuid::Uuid::new_v4().to_string();

    let mut active_offer = tm.active_offer.lock().await;
    if active_offer.is_some() {
        return Err("Une offre est déjà en attente sur cet appareil.".into());
    }

    // Start TCP/TLS listener
    let listener = match TransportListener::bind(DEFAULT_TRANSFER_PORT).await {
        Ok(l) => l,
        Err(_) => TransportListener::bind(0).await
            .map_err(|e| format!("Erreur listener : {}", e))?,
    };
    let actual_port = listener.local_port;
    eprintln!("[SYNC-PAIR] Initiator: listener on port {}", actual_port);

    // Start mDNS
    if let Err(e) = tm.discovery.start_mdns_discovery().await {
        eprintln!("[SYNC-PAIR] start_mdns_discovery failed: {}", e);
    }
    if let Err(e) = tm.discovery.advertise_offer(actual_port).await {
        eprintln!("[SYNC-PAIR] register_mdns_service_on_port({}) failed: {}", actual_port, e);
    }

    // Build wormhole code with optional IPv6 for cross-network
    let wormhole_code = if cross_network {
        if let Some(v6) = super::discovery::get_public_ipv6_address() {
            eprintln!("[SYNC-PAIR] Cross-network: public IPv6 = {}", v6);
            format!("{}@[{}]:{}", base_wormhole_code, v6, actual_port)
        } else {
            eprintln!("[SYNC-PAIR] Cross-network requested but no public IPv6 found");
            base_wormhole_code.clone()
        }
    } else {
        base_wormhole_code.clone()
    };

    let listener = Arc::new(listener);

    // Register pairing transfer state
    let now_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    tm.active_transfers.lock().await.insert(pairing_id.clone(), TransferInfo {
        peer_verifying_key: None,        transfer_id: pairing_id.clone(),
        state: TransferState::WaitingForPeer,
        connection_method: ConnectionMethod::MdnsLocal,
        safety_number: None,
        peer_name: None,
        created_at: now_epoch,
    });

    // Clone for background task
    let active_transfers = tm.active_transfers.clone();
    let active_connections = tm.active_connections.clone();
    let active_sessions = tm.active_sessions.clone();
    let pending_pairings = tm.pending_pairings.clone();
    let expiry = super::pairing::Expiry::new(tm);
    let trust_store = tm.trust_store.clone();
    let pid = pairing_id.clone();
    let wc = base_wormhole_code.clone();
    let vk_b64 = our_vk_b64;
    let name = our_name;
    let session_token = state.session_token.clone();
    let pairing_token = session_token.lock().await.clone();
    let isolation = state.isolation_mode.clone();


    // ── Background task: accept connection → handshake → exchange ML-DSA keys ──
    let discovery = tm.discovery.clone();
    let active_slot = tm.active_offer.clone();
    let visual = tm.visual.clone();
    let visual_store = tm.trust_store.clone();
    visual.lock().await.register(&pairing_id, super::visual::Operation::Pairing, &base_wormhole_code, &tm.peer_name, &visual_store.lock().await.device_verifying_key_b64()?)?;
    let task = tokio::spawn(async move {
        let result: Result<(), String> = async {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(WORMHOLE_TTL_SECS);
            for attempt in 0..5 {
                let mut conn = listen_for_offer(&listener, deadline).await?;
                let negotiation_deadline = deadline.min(tokio::time::Instant::now() + NEGOTIATION_TIMEOUT);
                let result = tokio::time::timeout_at(negotiation_deadline, async {
                    let stream = &mut conn.stream;
                    let (peer, mut secure_session, safety_number) =
                        initiate_offer(stream, &wc, &name, OfferKind::Pairing).await?;
                    if peer.visual {
                        let binding = visual.lock().await.offers.get(&pid).ok_or("Offre visuelle expirée")?.payload.binding.clone();
                        let payload = super::visual::binding_proof(&*visual_store.lock().await, &binding, &conn.channel_binding)?;
                        secure_session.send_message(stream, &TransferMessage::VisualSession { payload }).await?;
                    }
                    let pairing_protocol = peer.pairing_protocol;
                    if let Some(info) = active_transfers.lock().await.get_mut(&pid) {
                        info.state = TransferState::Handshaking;
                        info.peer_name = Some(peer.name);
                    }

                    // ── Exchange ML-DSA-65 keys via encrypted channel ──
                    // Initiator sends SyncPairRequest
                    if *isolation.lock().await || *session_token.lock().await != pairing_token
                        || !active_transfers.lock().await.contains_key(&pid)
                    {
                        return Err("Appairage annulé".into());
                    }
                    let request = TransferMessage::SyncPairRequest {
                        device_name: name.clone(),
                        verifying_key_b64: vk_b64.clone(),
                        trust_data: match pairing_protocol {
                            PairingProtocol::SignedRegistry => trust_store.lock().await.export_for_sync()?,
                            PairingProtocol::Legacy => String::new(),
                        },
                    };
                    secure_session.send_message(stream, &request).await?;

                    // Wait for SyncPairResponse from joiner
                    let response = secure_session.recv_message(stream).await?;
                    match response {
                        TransferMessage::SyncPairResponse { device_name, verifying_key_b64, accepted, trust_data } => {
                            if !accepted {
                                return Err("L'autre appareil a refusé l'appairage".to_string());
                            }

                            if *isolation.lock().await || *session_token.lock().await != pairing_token
                                || !active_transfers.lock().await.contains_key(&pid)
                            {
                                return Err("Appairage annulé".into());
                            }
                            super::trust_store::decode_sync_key(&verifying_key_b64)?;
                            if device_name.is_empty() || device_name.len() > 256 || tokio::time::Instant::now() >= deadline { return Err("Identité invalide ou appairage expiré".into()); }
                            let display_key = verifying_key_b64.clone();
                            let pending = super::pairing::Pending { protocol: pairing_protocol, initiator: true,
                                own_name: name.clone(), own_key: vk_b64.clone(), peer_name: device_name.clone(),
                                peer_key: verifying_key_b64, registry: trust_data, binding: conn.channel_binding, deadline };
                            { let mut staged = pending_pairings.lock().await; if staged.len() >= 32 { return Err("Trop d’appairages en attente".into()); } staged.insert(pid.clone(), pending); }
                            active_connections.lock().await.insert(pid.clone(), conn);
                            active_sessions.lock().await.insert(pid.clone(), secure_session);
                            expiry.arm(pid.clone(), deadline);
                            if let Some(info) = active_transfers.lock().await.get_mut(&pid) {
                                info.state = TransferState::ConfirmingSafetyNumber;
                                info.safety_number = Some(safety_number);
                                info.peer_verifying_key = Some(display_key);
                                info.peer_name = Some(device_name);
                            }
                        }
                        _ => return Err("Réponse d'appairage invalide".to_string()),
                    }

                    Ok(())
                }).await.unwrap_or_else(|_| Err("Délai d’appairage dépassé".into()));
                match result {
                    Ok(()) => return Ok(()),
                    Err(error) if attempt == 4 => return Err(error),
                    Err(error) => {
                        eprintln!("[SYNC-PAIR] Échec de la négociation : {error}");
                        tokio::time::sleep(Duration::from_secs(1 << attempt)).await;
                    }
                }
            }
            unreachable!("The last pairing attempt returns a result")
        }.await;

        if let Err(e) = result {
            eprintln!("[SYNC-PAIR] Initiator error: {}", e);
            if let Some(info) = active_transfers.lock().await.get_mut(&pid) {
                info.state = TransferState::Failed { reason: e };
            }
        }
        visual.lock().await.offers.remove(&pid);
        let mut active = active_slot.lock().await;
        if active.as_ref().is_some_and(|(id, _)| id == &pid) {
            discovery.clear_offer().await;
            active.take();
        }
    });
    *active_offer = Some((pairing_id.clone(), task));

    Ok(SyncPairingOffer {
        local_port: actual_port,        pairing_id,
        wormhole_code,
    })
}

/// C17 : Rejoint un appairage sync (côté joiner).
///
/// 1. Parse le wormhole code (avec IPv6 cross-network si présent)
/// 2. Connecte au pair via TLS (4 stratégies de fallback)
/// 3. Fait le handshake PQC (SPAKE2 + ML-KEM-768) comme responder
/// 4. Reçoit la SyncPairRequest, renvoie SyncPairResponse
/// 5. Les deux appareils s'ajoutent mutuellement
#[tauri::command]
pub async fn transfer_join_sync_pairing(
    wormhole_code: String,
    state: tauri::State<'_, crate::AppState>,
    context: crate::vault::VaultContext,
) -> Result<SyncPairingResult, String> {
    transfer_join_sync_pairing_service(wormhole_code, state.inner(), context).await
}

pub(crate) async fn transfer_join_sync_pairing_service(
    wormhole_code: String,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<SyncPairingResult, String> {
    transfer_join_sync_pairing_bound(wormhole_code, state, context, None).await
}
pub(crate) async fn transfer_join_sync_pairing_bound(wormhole_code: String, state: &crate::AppState, context: crate::vault::VaultContext, expected: Option<super::visual::Binding>) -> Result<SyncPairingResult, String> {
    let wormhole_code = Zeroizing::new(wormhole_code);
    let _lifecycle = crate::vault::access(&state, &context).await?;
    // Vérifier le mode isolation réseau
    if *state.isolation_mode.lock().await {
        return Err("Mode isolation activé — appairage sync désactivé".to_string());
    }
    // Vérifier l'authentification
    crate::validate_session(&state).await?;

    let session_token = state.session_token.lock().await.clone();
    let (discovery, our_vk_b64, our_name) = {
        let guard = state.transfer_manager.lock().await;
        let tm = guard.as_ref().ok_or("Module de transfert non initialisé")?;
        if tm.pending_pairings.lock().await.len() >= 32 { return Err("Trop d’appairages en attente".into()); }
        let store = tm.trust_store.lock().await;
        if !store.is_unlocked() {
            return Err("Registre de confiance verrouillé".into());
        }
        (tm.discovery.clone(), store.device_verifying_key_b64()?, tm.peer_name.clone())
    };
    let (code, endpoint) = parse_access_code(&wormhole_code)?;
    let offer = guarded_network_io(state, &context, None, receive_offer(&discovery, code, &our_name, OfferKind::Pairing,
        endpoint.into_iter().collect())).await?;
    super::visual::check_expected(expected.as_ref(), offer.visual.as_ref())?;
    let NegotiatedOffer {
        mut connection, session: mut secure_session, pairing_protocol, safety_number: offer_safety,
        first_message: TransferMessage::SyncPairRequest {
            device_name: initiator_device_name, verifying_key_b64: initiator_vk_b64, trust_data,
        }, ..
    } = offer else {
        return Err("Requête d’appairage invalide".into());
    };
    crate::validate_session(&state).await?;
    if *state.isolation_mode.lock().await || *state.session_token.lock().await != session_token {
        return Err("Appairage annulé".into());
    }
    super::trust_store::decode_sync_key(&initiator_vk_b64)?;
    if let Some(binding) = expected.as_ref() { if super::visual::key_hash(&initiator_vk_b64)? != binding.issuer_hash || initiator_device_name != binding.issuer_name { return Err("Identité différente du QR".into()); } }
    if initiator_device_name.is_empty() || initiator_device_name.len() > 256 { return Err("Identité d’appairage invalide".into()); }
    let pairing_id = uuid::Uuid::new_v4().to_string();
    let safety_number = offer_safety;
    let local_export = {
        let manager = state.transfer_manager.lock().await;
        let tm = manager.as_ref().ok_or("Transferts indisponibles")?;
        let store = tm.trust_store.lock().await;
        match pairing_protocol { PairingProtocol::SignedRegistry => store.export_for_sync()?, PairingProtocol::Legacy => String::new() }
    };
    secure_session.send_message(&mut connection.stream, &TransferMessage::SyncPairResponse {
        device_name: our_name.clone(), verifying_key_b64: our_vk_b64.clone(), accepted: true, trust_data: local_export,
    }).await?;
    let manager = state.transfer_manager.lock().await;
    let tm = manager.as_ref().ok_or("Transferts indisponibles")?;
    let mut staged = tm.pending_pairings.lock().await;
    if staged.len() >= 32 { return Err("Trop d’appairages en attente".into()); }
    staged.insert(pairing_id.clone(), super::pairing::Pending {
        protocol: pairing_protocol, initiator: false, own_name: our_name, own_key: our_vk_b64,
        peer_name: initiator_device_name.clone(), peer_key: initiator_vk_b64.clone(), registry: trust_data,
        binding: connection.channel_binding, deadline: tokio::time::Instant::now() + Duration::from_secs(WORMHOLE_TTL_SECS),
    });
    drop(staged);
    tm.active_connections.lock().await.insert(pairing_id.clone(), connection);
    tm.active_sessions.lock().await.insert(pairing_id.clone(), secure_session);
    super::pairing::Expiry::new(tm).arm(pairing_id.clone(), tokio::time::Instant::now() + Duration::from_secs(WORMHOLE_TTL_SECS));
    tm.active_transfers.lock().await.insert(pairing_id.clone(), TransferInfo {peer_verifying_key:Some(initiator_vk_b64.clone()),transfer_id:pairing_id.clone(),
        state:TransferState::ConfirmingSafetyNumber,connection_method:ConnectionMethod::MdnsLocal,
        safety_number:Some(safety_number.clone()),peer_name:Some(initiator_device_name.clone()),
        created_at:std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()});
    Ok(SyncPairingResult { pairing_id, safety_number, device_verifying_key: initiator_vk_b64, pending:true,
        success:false, device_name:initiator_device_name })
}

// ─────────────────────────────────────────────────────────
// C18 : Auto-sync avec un pair appairé découvert sur le même réseau

pub(super) fn finish_pairing(
    store: &mut TrustStore, protocol: PairingProtocol, name: &str, key: &str, trust_data: &str,
) -> Result<(), String> {
    match protocol {
        PairingProtocol::SignedRegistry => store.pair_and_merge(name, key, trust_data).map(|_| ()),
        PairingProtocol::Legacy if trust_data.is_empty() => store.pair_device(name, key),
        PairingProtocol::Legacy => Err("Registre inattendu pour un appairage de première génération".into()),
    }
}
