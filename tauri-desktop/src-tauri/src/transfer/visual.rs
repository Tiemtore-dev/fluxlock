//! Offline visual transport for existing sessions, never an authorization by
//! itself. The code stays in Rust; the UI receives pixels or opaque ticket IDs.
use super::trust_store::TrustStore;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tokio::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};
pub(crate) mod commands;

pub(crate) const MAX_PAYLOAD: usize = 1024;
pub(crate) const MAX_SIDE: usize = 768;
pub(crate) const CAPABILITY: &str = "visual-session-v1";
fn error() -> String {
    "QR FluxLock invalide, incompatible ou hors du contexte attendu".into()
}
fn hash_valid(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) fn key_hash(key: &str) -> Result<String, String> {
    Ok(hex::encode(secure_vault_crypto::blake3_hash(
        &super::trust_store::decode_sync_key(key)?,
    )))
}
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Operation {
    Transfer,
    Pairing,
    GroupJoin,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    pub version: u8,
    pub session: String,
    pub operation: Operation,
    pub issuer_name: String,
    pub issuer_hash: String,
}
impl Binding {
    pub fn validate(&self) -> Result<(), String> {
        if self.version != 1
            || !crate::sync_group::id(&self.session)
            || !hash_valid(&self.issuer_hash)
            || self.issuer_name.is_empty()
            || self.issuer_name.len() > 128
            || self.issuer_name.chars().any(char::is_control)
        {
            return Err(error());
        }
        if self.operation == Operation::GroupJoin {
            return Err(error());
        }
        Ok(())
    }
    fn signing_bytes(&self, tls: &[u8; 32]) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&("fluxlock/visual-session/initiator/v1", self, tls))
            .map_err(|_| error())
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Payload {
    pub format: String,
    pub binding: Binding,
    pub code: String,
}
impl Drop for Payload {
    fn drop(&mut self) {
        self.code.zeroize();
    }
}
impl Payload {
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.len() > MAX_PAYLOAD || !raw.starts_with('{') {
            return Err(error());
        }
        let payload: Self = serde_json::from_str(raw).map_err(|_| error())?;
        payload.validate()?;
        Ok(payload)
    }
    pub fn validate(&self) -> Result<(), String> {
        self.binding.validate()?;
        if self.format != "fluxlock-local"
            || self.code.len() > 160
            || self.code.len() < 8
            || !self
                .code
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || !self.code.contains('-')
        {
            return Err(error());
        }
        Ok(())
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    binding: Binding,
    key: String,
    signature: String,
}
pub(crate) fn binding_proof(
    store: &TrustStore,
    binding: &Binding,
    tls: &[u8; 32],
) -> Result<Vec<u8>, String> {
    binding.validate()?;
    let key = store.device_verifying_key_b64()?;
    if key_hash(&key)? != binding.issuer_hash {
        return Err(error());
    }
    let proof = Proof {
        binding: binding.clone(),
        key,
        signature: store.sign_group_control(&binding.signing_bytes(tls)?)?,
    };
    serde_json::to_vec(&proof).map_err(|_| error())
}
pub(crate) fn verify_binding(raw: &[u8], tls: &[u8; 32]) -> Result<Binding, String> {
    if raw.len() > 16 * 1024 {
        return Err(error());
    }
    let proof: Proof = serde_json::from_slice(raw).map_err(|_| error())?;
    proof.binding.validate()?;
    if key_hash(&proof.key)? != proof.binding.issuer_hash || proof.signature.len() > 8192 {
        return Err(error());
    }
    let key = super::trust_store::decode_sync_key(&proof.key)?;
    let signature = B64.decode(&proof.signature).map_err(|_| error())?;
    if !secure_vault_crypto::verify_ml_dsa(&key, &proof.binding.signing_bytes(tls)?, &signature)
        .map_err(|_| error())?
    {
        return Err(error());
    }
    Ok(proof.binding)
}
pub(crate) fn check_expected(
    expected: Option<&Binding>,
    actual: Option<&Binding>,
) -> Result<(), String> {
    if let Some(expected) = expected {
        if actual != Some(expected) {
            return Err("Le QR ne correspond pas à cette session ou à l’identité attendue".into());
        }
    }
    Ok(())
}
pub(crate) struct Offer {
    pub payload: Payload,
    pub deadline: Instant,
}
pub(crate) struct Ticket {
    pub payload: Payload,
    pub deadline: Instant,
    pub in_flight: bool,
    pub attempts: u8,
}
#[derive(Default)]
pub(crate) struct Hub {
    pub offers: HashMap<String, Offer>,
    pub tickets: HashMap<String, Ticket>,
    pub scan: Option<(String, Instant)>,
}
#[derive(Serialize)]
pub(crate) struct Modules {
    pub width: usize,
    pub dark: Vec<u8>,
    pub expires_in: u64,
}
impl Drop for Modules {
    fn drop(&mut self) {
        self.dark.zeroize();
    }
}
#[derive(Serialize)]
pub(crate) struct TicketInfo {
    pub id: String,
    pub binding: Binding,
    pub expires_in: u64,
}
impl Hub {
    pub fn prune(&mut self) {
        let now = Instant::now();
        self.offers.retain(|_, o| o.deadline > now);
        self.tickets.retain(|_, t| t.deadline > now);
        if self.scan.as_ref().is_some_and(|(_, d)| *d <= now) {
            self.scan = None;
        }
    }
    pub fn register(
        &mut self,
        id: &str,
        operation: Operation,
        code: &str,
        name: &str,
        key: &str,
    ) -> Result<(), String> {
        self.prune();
        let binding = Binding {
            version: 1,
            session: id.into(),
            operation,
            issuer_name: name.into(),
            issuer_hash: key_hash(key)?,
        };
        let payload = Payload {
            format: "fluxlock-local".into(),
            binding,
            code: code.into(),
        };
        payload.validate()?;
        if !self.offers.is_empty() {
            return Err("Une offre visuelle est déjà active".into());
        }
        self.offers.insert(
            id.into(),
            Offer {
                payload,
                deadline: Instant::now() + Duration::from_secs(super::WORMHOLE_TTL_SECS),
            },
        );
        Ok(())
    }
    pub fn modules(&mut self, id: &str) -> Result<Modules, String> {
        self.prune();
        let offer = self
            .offers
            .get(id)
            .ok_or("Offre expirée, consommée ou annulée")?;
        let raw = Zeroizing::new(serde_json::to_vec(&offer.payload).map_err(|_| error())?);
        if raw.len() > MAX_PAYLOAD {
            return Err(error());
        }
        let qr = qrcode::QrCode::with_error_correction_level(&*raw, qrcode::EcLevel::M)
            .map_err(|_| error())?;
        Ok(Modules {
            width: qr.width(),
            dark: qr
                .to_colors()
                .into_iter()
                .map(|c| u8::from(c == qrcode::Color::Dark))
                .collect(),
            expires_in: offer
                .deadline
                .saturating_duration_since(Instant::now())
                .as_secs(),
        })
    }
    pub fn start_scan(&mut self) -> Result<String, String> {
        self.prune();
        if self.scan.is_some() {
            return Err("Un scanner est déjà actif".into());
        }
        let id = uuid::Uuid::new_v4().to_string();
        self.scan = Some((id.clone(), Instant::now() + Duration::from_secs(300)));
        Ok(id)
    }
    pub fn check_scan(&mut self, id: &str) -> Result<(), String> {
        self.prune();
        if self.scan.as_ref().is_none_or(|(s, _)| s != id) {
            return Err("Lecture caméra annulée ou expirée".into());
        }
        Ok(())
    }
    pub fn decoded(
        &mut self,
        scan: &str,
        payload: Payload,
        operation: Operation,
    ) -> Result<TicketInfo, String> {
        self.check_scan(scan)?;
        payload.validate()?;
        if payload.binding.operation != operation {
            return Err("Ce QR concerne une autre opération FluxLock".into());
        }
        let existing = self
            .tickets
            .iter()
            .find(|(_, t)| t.payload.binding.session == payload.binding.session);
        let id = if let Some((id, ticket)) = existing {
            if ticket.in_flight
                || ticket.payload.binding != payload.binding
                || ticket.payload.code != payload.code
            {
                return Err("Cette session est déjà en cours ou son QR a été substitué".into());
            }
            id.clone()
        } else {
            if self.tickets.len() >= 8 {
                return Err("Trop de QR en attente".into());
            }
            let id = uuid::Uuid::new_v4().to_string();
            self.tickets.insert(
                id.clone(),
                Ticket {
                    payload,
                    deadline: Instant::now() + Duration::from_secs(300),
                    in_flight: false,
                    attempts: 0,
                },
            );
            id
        };
        let ticket = self.tickets.get(&id).ok_or_else(error)?;
        let info = TicketInfo {
            id: id.clone(),
            binding: ticket.payload.binding.clone(),
            expires_in: ticket
                .deadline
                .saturating_duration_since(Instant::now())
                .as_secs(),
        };
        self.scan = None;
        Ok(info)
    }
    pub fn reserve(&mut self, id: &str, operation: Operation) -> Result<Payload, String> {
        self.prune();
        let ticket = self
            .tickets
            .get_mut(id)
            .ok_or("QR expiré ou déjà consommé")?;
        if ticket.in_flight || ticket.attempts >= 5 || ticket.payload.binding.operation != operation
        {
            return Err("QR occupé, trop de tentatives ou opération incorrecte".into());
        }
        ticket.in_flight = true;
        ticket.attempts += 1;
        Ok(ticket.payload.clone())
    }
    pub fn finish(&mut self, id: &str, success: bool) {
        if success {
            self.tickets.remove(id);
        } else if let Some(t) = self.tickets.get_mut(id) {
            if t.attempts >= 5 {
                self.tickets.remove(id);
            } else {
                t.in_flight = false;
            }
        }
    }
}
pub(crate) fn read_frame(
    width: usize,
    height: usize,
    pixels: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    if width == 0
        || height == 0
        || width > MAX_SIDE
        || height > MAX_SIDE
        || width.checked_mul(height) != Some(pixels.len())
    {
        return Err("Dimensions de lecture QR invalides".into());
    }
    let mut image =
        rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| pixels[y * width + x]);
    let grids = image.detect_grids();
    if grids.is_empty() {
        return Ok(None);
    }
    if grids.len() != 1 {
        return Err("Cadrez un seul QR FluxLock".into());
    }
    let mut raw = Zeroizing::new(Vec::new());
    grids[0]
        .decode_to(&mut *raw)
        .map_err(|_| "QR illisible : ajustez la lumière et le cadrage")?;
    if raw.len() > MAX_PAYLOAD {
        return Err(error());
    }
    Ok(Some(raw))
}
#[cfg(test)]
pub(crate) fn decode_frame(
    width: usize,
    height: usize,
    pixels: &[u8],
) -> Result<Option<Payload>, String> {
    read_frame(width, height, pixels)?
        .map(|raw| Payload::parse(std::str::from_utf8(&raw).map_err(|_| error())?))
        .transpose()
}
/// Public locator: deliberately carries no pairing code and grants no authority.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GroupLocator {
    pub format: String,
    pub version: u8,
    pub group: String,
}
impl GroupLocator {
    pub fn parse(raw: &[u8]) -> Result<Self, String> {
        if raw.len() > MAX_PAYLOAD {
            return Err(error());
        }
        let locator: Self = serde_json::from_slice(raw).map_err(|_| error())?;
        if locator.format != "fluxlock-group"
            || locator.version != 1
            || !crate::sync_group::id(&locator.group)
        {
            return Err(error());
        }
        Ok(locator)
    }
}
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum Read {
    Session { ticket: TicketInfo },
    Group { group: GroupInfo },
}
#[derive(Serialize)]
pub(crate) struct GroupInfo {
    pub group: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    fn payload() -> Payload {
        Payload {
            format: "fluxlock-local".into(),
            binding: Binding {
                version: 1,
                session: "11111111-1111-4111-8111-111111111111".into(),
                operation: Operation::Transfer,
                issuer_name: "Synthetic".into(),
                issuer_hash: "a".repeat(64),
            },
            code: "123-alpha-bravo-charlie-delta".into(),
        }
    }
    #[test]
    fn round_trip_modules_decode_locally_and_parser_is_strict() {
        let raw = serde_json::to_string(&payload()).unwrap();
        let qr = qrcode::QrCode::new(raw.as_bytes()).unwrap();
        let side = (qr.width() + 8) * 5;
        let mut pixels = vec![255; side * side];
        for y in 0..qr.width() {
            for x in 0..qr.width() {
                if qr[(x, y)] == qrcode::Color::Dark {
                    for dy in 0..5 {
                        for dx in 0..5 {
                            pixels[((y + 4) * 5 + dy) * side + (x + 4) * 5 + dx] = 0;
                        }
                    }
                }
            }
        }
        let decoded = decode_frame(side, side, &pixels).unwrap().unwrap();
        assert_eq!(decoded.code, "123-alpha-bravo-charlie-delta");
        assert!(decoded.binding.operation == Operation::Transfer);
        let mut value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        value["binding"]["version"] = 2.into();
        assert!(Payload::parse(&value.to_string()).is_err());
        assert!(Payload::parse("https://example.invalid").is_err());
        assert!(Payload::parse(&"x".repeat(MAX_PAYLOAD + 1)).is_err());
        value["binding"]["version"] = 1.into();
        value["url"] = "https://example.invalid".into();
        assert!(Payload::parse(&value.to_string()).is_err());
        assert!(decode_frame(usize::MAX, 2, &[]).is_err());
    }

    #[test]
    fn rotated_reduced_contrast_frames_decode_locally_and_measure_synthetic_latency() {
        let raw = serde_json::to_vec(&payload()).unwrap();
        let qr = qrcode::QrCode::with_error_correction_level(raw, qrcode::EcLevel::M).unwrap();
        let side = (qr.width() + 8) * 4;
        let mut pixels = vec![180; side * side];
        for y in 0..qr.width() {
            for x in 0..qr.width() {
                if qr[(x, y)] == qrcode::Color::Dark {
                    for dy in 0..4 {
                        for dx in 0..4 {
                            pixels[(side - 1 - ((x + 4) * 4 + dx)) * side + (y + 4) * 4 + dy] = 40;
                        }
                    }
                }
            }
        }
        let mut millis = Vec::new();
        for _ in 0..20 {
            let start = std::time::Instant::now();
            let decoded = decode_frame(side, side, &pixels).unwrap().unwrap();
            assert!(decoded.binding.operation == Operation::Transfer);
            millis.push(start.elapsed().as_secs_f64() * 1000.0);
        }
        millis.sort_by(f64::total_cmp);
        println!("synthetic gray rotated frame {side}x{side}, debug build, n=20, median_ms={:.3}, p95_ms={:.3}; not physical scan latency",millis[10],millis[18]);
        assert!(decode_frame(64, 64, &vec![0; 4096]).unwrap().is_none());
    }
    #[test]
    fn signature_rejects_substitution_cross_session_role_context_identity_and_tls_replay() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = TrustStore::load(dir.path()).unwrap();
        store
            .unlock(&crate::secure_key::SecureKey::from_slice(&[61; 32]))
            .unwrap();
        let mut binding = payload().binding.clone();
        binding.issuer_hash = key_hash(&store.device_verifying_key_b64().unwrap()).unwrap();
        let raw = binding_proof(&store, &binding, &[9; 32]).unwrap();
        let actual = verify_binding(&raw, &[9; 32]).unwrap();
        assert!(actual == binding);
        assert!(verify_binding(&raw, &[8; 32]).is_err());
        for field in [
            "session",
            "operation",
            "issuer_name",
            "issuer_hash",
            "version",
        ] {
            let mut changed: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            changed["binding"][field] = match field {
                "session" => "22222222-2222-4222-8222-222222222222".into(),
                "operation" => "pairing".into(),
                "issuer_name" => "substituted".into(),
                "issuer_hash" => "b".repeat(64).into(),
                _ => 2.into(),
            };
            assert!(
                verify_binding(&serde_json::to_vec(&changed).unwrap(), &[9; 32]).is_err(),
                "{field}"
            );
        }
        assert!(check_expected(Some(&binding), None).is_err());
        let mut other = binding.clone();
        other.operation = Operation::Pairing;
        assert!(check_expected(Some(&other), Some(&actual)).is_err());
        assert!(check_expected(Some(&binding), Some(&actual)).is_ok());
        let mut reflection: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        reflection["signature"] = store
            .sign_group_control(
                &serde_json::to_vec(&("fluxlock/visual-session/responder/v1", &binding, [9u8; 32]))
                    .unwrap(),
            )
            .unwrap()
            .into();
        assert!(verify_binding(&serde_json::to_vec(&reflection).unwrap(), &[9; 32]).is_err());
    }
    #[test]
    fn public_group_locator_never_becomes_a_pairing_code_and_does_not_accept_session_qr() {
        let locator = GroupLocator {
            format: "fluxlock-group".into(),
            version: 1,
            group: "11111111-1111-4111-8111-111111111111".into(),
        };
        let raw = serde_json::to_vec(&locator).unwrap();
        assert!(GroupLocator::parse(&raw).is_ok());
        assert!(Payload::parse(std::str::from_utf8(&raw).unwrap()).is_err());
        assert!(GroupLocator::parse(&serde_json::to_vec(&payload()).unwrap()).is_err());
        let mut unknown: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        unknown["code"] = "unwanted-secret".into();
        assert!(GroupLocator::parse(&serde_json::to_vec(&unknown).unwrap()).is_err());
    }
    #[test]
    fn bounded_parser_fuzz_and_attempt_budget_do_not_panic_or_extend_tickets() {
        let mut random = 0xdeadbeef_u64;
        for i in 0..10000 {
            let length = i % 1100;
            let mut bytes = vec![0; length];
            for byte in &mut bytes {
                random ^= random << 13;
                random ^= random >> 7;
                random ^= random << 17;
                *byte = random as u8;
            }
            let _ = GroupLocator::parse(&bytes);
            if let Ok(raw) = std::str::from_utf8(&bytes) {
                let _ = Payload::parse(raw);
            }
        }
        let mut hub = Hub::default();
        let scan = hub.start_scan().unwrap();
        let info = hub.decoded(&scan, payload(), Operation::Transfer).unwrap();
        let deadline = hub.tickets[&info.id].deadline;
        for _ in 0..5 {
            hub.reserve(&info.id, Operation::Transfer).unwrap();
            hub.finish(&info.id, false);
        }
        assert!(hub.reserve(&info.id, Operation::Transfer).is_err());
        assert!(deadline > Instant::now());
        let scan = hub.start_scan().unwrap();
        hub.scan.as_mut().unwrap().1 = Instant::now() - Duration::from_secs(1);
        assert!(hub.check_scan(&scan).is_err());
    }

    #[test]
    fn bounded_synthetic_image_fuzz_handles_tiny_noise_and_invalid_dimensions_without_panicking() {
        let mut seed = 0x1234_5678_u64;
        for side in 1..=64 {
            let mut frame = vec![0; side * side];
            for byte in &mut frame {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *byte = seed as u8;
            }
            let _ = read_frame(side, side, &frame);
        }
        assert!(read_frame(0, 1, &[]).is_err());
        assert!(read_frame(MAX_SIDE + 1, 1, &[]).is_err());
        assert!(read_frame(2, 2, &[0; 3]).is_err());
    }
    #[test]
    fn tickets_separate_operations_expire_bound_attempts_and_consume_once() {
        let mut hub = Hub::default();
        let scan = hub.start_scan().unwrap();
        assert!(hub.start_scan().is_err());
        assert!(hub.decoded(&scan, payload(), Operation::Pairing).is_err());
        let ticket = hub.decoded(&scan, payload(), Operation::Transfer).unwrap();
        assert!(hub.reserve(&ticket.id, Operation::Pairing).is_err());
        assert!(hub.reserve(&ticket.id, Operation::Transfer).is_ok());
        assert!(hub.reserve(&ticket.id, Operation::Transfer).is_err());
        hub.finish(&ticket.id, false);
        assert!(hub.reserve(&ticket.id, Operation::Transfer).is_ok());
        hub.finish(&ticket.id, true);
        assert!(hub.reserve(&ticket.id, Operation::Transfer).is_err());
        let scan = hub.start_scan().unwrap();
        let ticket = hub.decoded(&scan, payload(), Operation::Transfer).unwrap();
        hub.tickets.get_mut(&ticket.id).unwrap().deadline = Instant::now() - Duration::from_secs(1);
        assert!(hub.reserve(&ticket.id, Operation::Transfer).is_err());
        let scan = hub.start_scan().unwrap();
        hub.scan = None;
        assert!(hub.decoded(&scan, payload(), Operation::Transfer).is_err());
    }
}

#[cfg(target_os = "linux")]
pub(crate) mod linux;
