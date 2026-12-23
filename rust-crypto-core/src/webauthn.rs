//! WebAuthn cryptographic encoding for a software authenticator.
//! The caller supplies RP options and evidence of user presence/verification.
//! This module does not certify an authenticator or establish user consent itself.
use crate::errors::{CryptoError, Result};
use crate::signatures::ed25519::KeyPair as Ed25519KeyPair;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::pkcs8::EncodePublicKey as EdEncodePublicKey;
use p256::pkcs8::EncodePublicKey as P256EncodePublicKey;
use p256::{
    ecdsa::{
        signature::{Signer, Verifier},
        Signature, SigningKey,
    },
    elliptic_curve::Generate,
};
use rand::RngCore;
use rsa::{
    pkcs1v15::{SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey},
    pkcs8::{DecodePrivateKey as RsaDecodePrivateKey, EncodePrivateKey as RsaEncodePrivateKey, EncodePublicKey as RsaEncodePublicKey},
    signature::{RandomizedSigner, SignatureEncoding as RsaSignatureEncoding, Verifier as RsaVerifier},
    traits::PublicKeyParts,
    RsaPrivateKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// No identifying attestation is issued (WebAuthn `fmt: none`).
pub const FLUXLOCK_PASSKEY_AAGUID: [u8; 16] = [0; 16];
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;

#[derive(Clone, Copy, Debug, Default)]
pub struct AuthenticatorEvidence {
    pub user_present: bool,
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub backed_up: bool,
}
impl AuthenticatorEvidence {
    fn flags(self) -> Result<u8> {
        if (self.user_verified && !self.user_present) || (self.backed_up && !self.backup_eligible) {
            return Err(invalid());
        }
        Ok(if self.user_present { FLAG_UP } else { 0 }
            | if self.user_verified { FLAG_UV } else { 0 }
            | if self.backup_eligible { FLAG_BE } else { 0 }
            | if self.backed_up { FLAG_BS } else { 0 })
    }
}
fn invalid() -> CryptoError {
    CryptoError::InvalidData("Contexte ou format WebAuthn invalide".into())
}

/// Bounded canonical base64url, without padding or whitespace.
pub fn decode_webauthn_bytes(value: &str, min: usize, max: usize) -> Result<Vec<u8>> {
    if value.len() > max.saturating_mul(4).saturating_add(2) / 3 {
        return Err(invalid());
    }
    let bytes = URL_SAFE_NO_PAD.decode(value).map_err(|_| invalid())?;
    if bytes.len() < min || bytes.len() > max || URL_SAFE_NO_PAD.encode(&bytes) != value {
        return Err(invalid());
    }
    Ok(bytes)
}

/// Validate a canonical secure origin and its RP ID, including the public suffix boundary.
pub fn validate_passkey_context(rp_id: &str, origin: &str, challenge: &str) -> Result<()> {
    if rp_id.is_empty()
        || rp_id.len() > 253
        || rp_id != rp_id.to_ascii_lowercase()
        || !rp_id.is_ascii()
        || rp_id.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || origin.len() > 4096
        || origin.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
    {
        return Err(invalid());
    }
    let url = url::Url::parse(origin).map_err(|_| invalid())?;
    let host = url.domain().ok_or_else(invalid)?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.origin().ascii_serialization() != origin
        || !(url.scheme() == "https" || (url.scheme() == "http" && host == "localhost"))
        || !(host == rp_id
            || host
                .strip_suffix(rp_id)
                .is_some_and(|prefix| prefix.ends_with('.')))
        || (rp_id != "localhost" && psl::domain_str(rp_id).is_none())
    {
        return Err(invalid());
    }
    decode_webauthn_bytes(challenge, 16, 1024)?;
    Ok(())
}

/// Extract the registrable domain (eTLD+1) of a canonical HTTPS origin using the Public Suffix List.
pub fn registrable_https_domain(origin: &str) -> Option<String> {
    if origin.len() > 4096 || origin.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return None;
    }
    let url = url::Url::parse(origin).ok()?;
    let host = url.domain()?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !host.is_ascii()
        || host.ends_with('.')
        || url.origin().ascii_serialization() != origin
    {
        return None;
    }
    psl::domain_str(&host.to_ascii_lowercase()).map(str::to_owned)
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CreatedPasskey {
    pub credential_id_b64url: String,
    pub rp_id: String,
    pub rp_name: String,
    pub user_handle_b64url: String,
    pub user_name: String,
    pub user_display_name: String,
    pub cose_algorithm: i32,
    pub public_key_b64url: String,
    pub cose_public_key_b64url: String,
    pub public_key_spki_b64url: String,
    /// Backend-only seed, never serialized or printed by Debug.
    #[serde(skip)]
    pub private_key_b64url: String,
    pub authenticator_data_b64url: String,
    pub client_data_json_b64url: String,
    pub attestation_object_b64url: String,
}
impl std::fmt::Debug for CreatedPasskey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreatedPasskey")
            .field("rp_id", &self.rp_id)
            .field("cose_algorithm", &self.cose_algorithm)
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}
impl Drop for CreatedPasskey {
    fn drop(&mut self) {
        self.private_key_b64url.zeroize();
    }
}
impl CreatedPasskey {
    pub fn credential_json(&self, cred_props: bool) -> serde_json::Value {
        serde_json::json!({
            "id":self.credential_id_b64url,"rawId":self.credential_id_b64url,"type":"public-key",
            "authenticatorAttachment":"platform",
            "response":{"clientDataJSON":self.client_data_json_b64url,"attestationObject":self.attestation_object_b64url,
                "authenticatorData":self.authenticator_data_b64url,"publicKey":self.public_key_spki_b64url,
                "publicKeyAlgorithm":self.cose_algorithm,"transports":["internal"]},
            "clientExtensionResults":if cred_props { serde_json::json!({"credProps":{"rk":true}}) } else { serde_json::json!({}) }
        })
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyAssertion {
    pub credential_id_b64url: String,
    pub rp_id: String,
    pub authenticator_data_b64url: String,
    pub client_data_json_b64url: String,
    pub signature_b64url: String,
    pub user_handle_b64url: Option<String>,
    pub new_sign_count: u32,
}
impl PasskeyAssertion {
    pub fn credential_json(&self) -> serde_json::Value {
        serde_json::json!({"id":self.credential_id_b64url,"rawId":self.credential_id_b64url,"type":"public-key",
            "authenticatorAttachment":"platform","clientExtensionResults":{},
            "response":{"clientDataJSON":self.client_data_json_b64url,"authenticatorData":self.authenticator_data_b64url,
                "signature":self.signature_b64url,"userHandle":self.user_handle_b64url}})
    }
}

pub fn encode_cose_ed25519_public_key(public_key: &[u8; 32]) -> Vec<u8> {
    let mut cbor = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
    cbor.extend_from_slice(public_key);
    cbor
}
fn encode_cose_p256_public_key(public_key: &[u8]) -> Result<Vec<u8>> {
    if public_key.len() != 65 || public_key[0] != 4 {
        return Err(invalid());
    }
    let mut cbor = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
    cbor.extend_from_slice(&public_key[1..33]);
    cbor.extend_from_slice(&[0x22, 0x58, 0x20]);
    cbor.extend_from_slice(&public_key[33..]);
    Ok(cbor)
}
fn encode_cose_rsa_public_key(modulus: &[u8], exponent: &[u8]) -> Result<Vec<u8>> {
    use ciborium::value::Value;
    fn strip(bytes: &[u8]) -> &[u8] {
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        &bytes[first..]
    }
    let n = strip(modulus);
    let e = strip(exponent);
    if n.len() != 256 || e.is_empty() || e.len() > 8 {
        return Err(invalid());
    }
    let object = Value::Map(vec![
        (Value::Integer(1.into()), Value::Integer(3.into())),
        (Value::Integer(3.into()), Value::Integer((-257).into())),
        (Value::Integer((-1).into()), Value::Bytes(n.to_vec())),
        (Value::Integer((-2).into()), Value::Bytes(e.to_vec())),
    ]);
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&object, &mut bytes).map_err(|_| invalid())?;
    Ok(bytes)
}
fn encode_attestation(auth_data: &[u8]) -> Result<Vec<u8>> {
    use ciborium::value::Value;
    let object = Value::Map(vec![
        (Value::Text("fmt".into()), Value::Text("none".into())),
        (Value::Text("attStmt".into()), Value::Map(vec![])),
        (
            Value::Text("authData".into()),
            Value::Bytes(auth_data.to_vec()),
        ),
    ]);
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&object, &mut bytes).map_err(|_| invalid())?;
    Ok(bytes)
}

/// Reconstruct the public key, also used to verify a persisted public/private association.
pub fn passkey_public_key(private: &str, algorithm: i32) -> Result<Vec<u8>> {
    match algorithm {
        -8 => {
            let bytes = Zeroizing::new(decode_webauthn_bytes(private, 32, 32)?);
            Ok(Ed25519KeyPair::from_bytes(&Zeroizing::new(
                <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| invalid())?,
            ))?
            .export_public_key()
            .to_vec())
        }
        -7 => {
            let bytes = Zeroizing::new(decode_webauthn_bytes(private, 32, 32)?);
            Ok(SigningKey::from_slice(&bytes)
                .map_err(|_| invalid())?
                .verifying_key()
                .to_sec1_point(false)
                .as_ref()
                .to_vec())
        }
        -257 => {
            let der = Zeroizing::new(decode_webauthn_bytes(private, 512, 4096)?);
            let key = RsaPrivateKey::from_pkcs8_der(&der).map_err(|_| invalid())?;
            if key.size() != 256 {
                return Err(invalid());
            }
            key.validate().map_err(|_| invalid())?;
            let spki =
                RsaEncodePublicKey::to_public_key_der(&key.to_public_key()).map_err(|_| invalid())?;
            Ok(spki.as_bytes().to_vec())
        }
        _ => Err(invalid()),
    }
}

/// Legacy low-level API: no presence, verification or backup evidence is inferred.
pub fn create_passkey_credential(
    rp_id: &str,
    rp_name: &str,
    user_handle: &[u8],
    user_name: &str,
    user_display_name: &str,
    challenge_b64url: &str,
    origin: &str,
) -> Result<CreatedPasskey> {
    create_passkey_with_evidence(
        rp_id,
        rp_name,
        user_handle,
        user_name,
        user_display_name,
        challenge_b64url,
        origin,
        -8,
        AuthenticatorEvidence::default(),
    )
}

pub fn create_passkey_with_evidence(
    rp_id: &str,
    rp_name: &str,
    user_handle: &[u8],
    user_name: &str,
    user_display_name: &str,
    challenge_b64url: &str,
    origin: &str,
    algorithm: i32,
    evidence: AuthenticatorEvidence,
) -> Result<CreatedPasskey> {
    validate_passkey_context(rp_id, origin, challenge_b64url)?;
    if user_handle.is_empty()
        || user_handle.len() > 64
        || user_name.len() > 1024
        || user_display_name.len() > 1024
        || rp_name.len() > 1024
    {
        return Err(invalid());
    }
    let flags = evidence.flags()? | FLAG_AT;
    let (public, private, cose, spki) = match algorithm {
        -8 => {
            let key = Ed25519KeyPair::generate();
            let public = key.export_public_key();
            let spki = key.public_key.to_public_key_der().map_err(|_| invalid())?;
            let raw_seed = Zeroizing::new(key.export_private_key());
            (
                public.to_vec(),
                Zeroizing::new(raw_seed.to_vec()),
                encode_cose_ed25519_public_key(&public),
                spki.as_bytes().to_vec(),
            )
        }
        -7 => {
            let key = SigningKey::generate();
            let public = key.verifying_key().to_sec1_point(false);
            let public: &[u8] = public.as_ref();
            let raw_seed: Zeroizing<[u8; 32]> = Zeroizing::new(key.to_bytes().into());
            let spki = key
                .verifying_key()
                .to_public_key_der()
                .map_err(|_| invalid())?;
            (
                public.to_vec(),
                Zeroizing::new(raw_seed.to_vec()),
                encode_cose_p256_public_key(public)?,
                spki.as_bytes().to_vec(),
            )
        }
        -257 => {
            let key = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).map_err(|_| invalid())?;
            let pkcs8 = RsaEncodePrivateKey::to_pkcs8_der(&key).map_err(|_| invalid())?;
            let pub_key = key.to_public_key();
            let spki = RsaEncodePublicKey::to_public_key_der(&pub_key).map_err(|_| invalid())?;
            let cose = encode_cose_rsa_public_key(&pub_key.n().to_bytes_be(), &pub_key.e().to_bytes_be())?;
            let spki_bytes = spki.as_bytes().to_vec();
            (
                spki_bytes.clone(),
                Zeroizing::new(pkcs8.as_bytes().to_vec()),
                cose,
                spki_bytes,
            )
        }
        _ => return Err(invalid()),
    };
    let mut credential_id = [0; 32];
    rand::rngs::OsRng.fill_bytes(&mut credential_id);
    let mut auth_data = Vec::with_capacity(37 + 16 + 2 + 32 + cose.len());
    auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    auth_data.push(flags);
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&FLUXLOCK_PASSKEY_AAGUID);
    auth_data.extend_from_slice(&32u16.to_be_bytes());
    auth_data.extend_from_slice(&credential_id);
    auth_data.extend_from_slice(&cose);
    let client_data = serde_json::to_vec(&serde_json::json!({"type":"webauthn.create","challenge":challenge_b64url,"origin":origin,"crossOrigin":false})).map_err(|_| invalid())?;
    Ok(CreatedPasskey {
        credential_id_b64url: URL_SAFE_NO_PAD.encode(credential_id),
        rp_id: rp_id.into(),
        rp_name: rp_name.into(),
        user_handle_b64url: URL_SAFE_NO_PAD.encode(user_handle),
        user_name: user_name.into(),
        user_display_name: user_display_name.into(),
        cose_algorithm: algorithm,
        public_key_b64url: URL_SAFE_NO_PAD.encode(&public),
        cose_public_key_b64url: URL_SAFE_NO_PAD.encode(cose),
        public_key_spki_b64url: URL_SAFE_NO_PAD.encode(spki),
        private_key_b64url: URL_SAFE_NO_PAD.encode(&*private),
        authenticator_data_b64url: URL_SAFE_NO_PAD.encode(&auth_data),
        client_data_json_b64url: URL_SAFE_NO_PAD.encode(client_data),
        attestation_object_b64url: URL_SAFE_NO_PAD.encode(encode_attestation(&auth_data)?),
    })
}

pub fn authenticate_passkey_assertion(
    rp_id: &str,
    credential_id_b64url: &str,
    private_key_b64url: &str,
    current_sign_count: u32,
    challenge_b64url: &str,
    origin: &str,
    user_handle_b64url: Option<&str>,
) -> Result<PasskeyAssertion> {
    authenticate_passkey_with_evidence(
        rp_id,
        credential_id_b64url,
        private_key_b64url,
        current_sign_count,
        challenge_b64url,
        origin,
        user_handle_b64url,
        -8,
        AuthenticatorEvidence::default(),
    )
}
pub fn authenticate_passkey_with_evidence(
    rp_id: &str,
    credential_id_b64url: &str,
    private_key_b64url: &str,
    current_sign_count: u32,
    challenge_b64url: &str,
    origin: &str,
    user_handle_b64url: Option<&str>,
    algorithm: i32,
    evidence: AuthenticatorEvidence,
) -> Result<PasskeyAssertion> {
    authenticate_passkey_with_counter_policy(
        rp_id,
        credential_id_b64url,
        private_key_b64url,
        current_sign_count,
        challenge_b64url,
        origin,
        user_handle_b64url,
        algorithm,
        evidence,
        SignatureCounterPolicy::Increment,
    )
}

#[derive(Clone, Copy, Debug)]
pub enum SignatureCounterPolicy {
    Increment,
    Unsupported,
}

pub fn authenticate_passkey_with_counter_policy(
    rp_id: &str,
    credential_id_b64url: &str,
    private_key_b64url: &str,
    current_sign_count: u32,
    challenge_b64url: &str,
    origin: &str,
    user_handle_b64url: Option<&str>,
    algorithm: i32,
    evidence: AuthenticatorEvidence,
    counter_policy: SignatureCounterPolicy,
) -> Result<PasskeyAssertion> {
    authenticate_passkey_for_client(rp_id, credential_id_b64url, private_key_b64url, current_sign_count,
        challenge_b64url, origin, user_handle_b64url, algorithm, evidence, counter_policy, None)
}

/// Android Credential Manager passes the client-data digest for a verified
/// privileged browser. The caller must establish that trust before selecting
/// this path. The ordinary browser path builds and hashes its own JSON.
pub fn authenticate_passkey_for_client(
    rp_id: &str,
    credential_id_b64url: &str,
    private_key_b64url: &str,
    current_sign_count: u32,
    challenge_b64url: &str,
    origin: &str,
    user_handle_b64url: Option<&str>,
    algorithm: i32,
    evidence: AuthenticatorEvidence,
    counter_policy: SignatureCounterPolicy,
    client_data_hash: Option<&[u8; 32]>,
) -> Result<PasskeyAssertion> {
    validate_passkey_context(rp_id, origin, challenge_b64url)?;
    decode_webauthn_bytes(credential_id_b64url, 1, 1023)?;
    if let Some(handle) = user_handle_b64url {
        decode_webauthn_bytes(handle, 1, 64)?;
    }
    let new_sign_count = match counter_policy {
        SignatureCounterPolicy::Increment => {
            current_sign_count.checked_add(1).ok_or_else(invalid)?
        }
        SignatureCounterPolicy::Unsupported => 0,
    };
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    auth_data.push(evidence.flags()?);
    auth_data.extend_from_slice(&new_sign_count.to_be_bytes());
    let client_data = serde_json::to_vec(&serde_json::json!({"type":"webauthn.get","challenge":challenge_b64url,"origin":origin,"crossOrigin":false})).map_err(|_| invalid())?;
    let mut signed_payload = auth_data.clone();
    if let Some(hash) = client_data_hash {
        signed_payload.extend_from_slice(hash);
    } else {
        signed_payload.extend_from_slice(&Sha256::digest(&client_data));
    }
    let signature = match algorithm {
        -8 => {
            let private = Zeroizing::new(decode_webauthn_bytes(private_key_b64url, 32, 32)?);
            let seed =
                Zeroizing::new(<[u8; 32]>::try_from(private.as_slice()).map_err(|_| invalid())?);
            let key = Ed25519KeyPair::from_bytes(&seed)?;
            let signature = key.sign(&signed_payload);
            key.public_key
                .verify_strict(
                    &signed_payload,
                    &ed25519_dalek::Signature::from_slice(&signature).map_err(|_| invalid())?,
                )
                .map_err(|_| CryptoError::SignatureVerificationFailed)?;
            signature
        }
        -7 => {
            let private = Zeroizing::new(decode_webauthn_bytes(private_key_b64url, 32, 32)?);
            let key = SigningKey::from_slice(&private).map_err(|_| invalid())?;
            let signature: Signature = key.sign(&signed_payload);
            key.verifying_key()
                .verify(&signed_payload, &signature)
                .map_err(|_| CryptoError::SignatureVerificationFailed)?;
            signature.to_der().as_bytes().to_vec()
        }
        -257 => {
            let der = Zeroizing::new(decode_webauthn_bytes(private_key_b64url, 512, 4096)?);
            let key = RsaPrivateKey::from_pkcs8_der(&der).map_err(|_| invalid())?;
            if key.size() != 256 {
                return Err(invalid());
            }
            key.validate().map_err(|_| invalid())?;
            let verifying_key = RsaVerifyingKey::<Sha256>::new(key.to_public_key());
            let signing_key = RsaSigningKey::<Sha256>::new(key);
            let sig = signing_key.sign_with_rng(&mut rand::rngs::OsRng, &signed_payload);
            RsaVerifier::verify(&verifying_key, &signed_payload, &sig)
                .map_err(|_| CryptoError::SignatureVerificationFailed)?;
            RsaSignatureEncoding::to_vec(&sig)
        }
        _ => return Err(invalid()),
    };
    Ok(PasskeyAssertion {
        credential_id_b64url: credential_id_b64url.into(),
        rp_id: rp_id.into(),
        authenticator_data_b64url: URL_SAFE_NO_PAD.encode(auth_data),
        client_data_json_b64url: if client_data_hash.is_some() { URL_SAFE_NO_PAD.encode(b"{}") } else { URL_SAFE_NO_PAD.encode(client_data) },
        signature_b64url: URL_SAFE_NO_PAD.encode(signature),
        user_handle_b64url: user_handle_b64url.map(str::to_owned),
        new_sign_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signatures::ed25519::verify_signature_from_bytes;

    fn synthetic() -> CreatedPasskey {
        create_passkey_credential(
            "example.test",
            "Synthetic RP",
            b"opaque-rp-user-id",
            "alice",
            "Alice",
            &URL_SAFE_NO_PAD.encode([7; 32]),
            "https://example.test",
        )
        .unwrap()
    }

    #[test]
    fn verified_platform_client_digest_is_signed_without_forging_client_data() {
        let created=synthetic();
        let challenge=URL_SAFE_NO_PAD.encode([5;32]);
        let hash=[42u8;32];
        let assertion=authenticate_passkey_for_client("example.test",&created.credential_id_b64url,
            &created.private_key_b64url,0,&challenge,"https://example.test",Some(&created.user_handle_b64url),-8,
            AuthenticatorEvidence::default(),SignatureCounterPolicy::Increment,Some(&hash)).unwrap();
        assert_eq!(URL_SAFE_NO_PAD.decode(&assertion.client_data_json_b64url).unwrap(),b"{}");
        let mut payload=URL_SAFE_NO_PAD.decode(&assertion.authenticator_data_b64url).unwrap();
        payload.extend_from_slice(&hash);
        let private=URL_SAFE_NO_PAD.decode(&created.private_key_b64url).unwrap();
        let seed: [u8;32]=private.try_into().unwrap();
        let pair=Ed25519KeyPair::from_bytes(&seed).unwrap();
        let sig=ed25519_dalek::Signature::from_slice(&URL_SAFE_NO_PAD.decode(&assertion.signature_b64url).unwrap()).unwrap();
        assert!(pair.public_key.verify_strict(&payload,&sig).is_ok());
        payload[37]^=1;
        assert!(pair.public_key.verify_strict(&payload,&sig).is_err());
    }

    #[test]
    fn multi_device_credentials_can_use_a_constant_zero_counter_without_changing_legacy_policy() {
        let created = synthetic();
        let challenge = URL_SAFE_NO_PAD.encode([5; 32]);
        let evidence = AuthenticatorEvidence {
            user_present: true,
            user_verified: true,
            backup_eligible: true,
            backed_up: false,
        };
        let assertion = authenticate_passkey_with_counter_policy(
            "example.test",
            &created.credential_id_b64url,
            &created.private_key_b64url,
            u32::MAX,
            &challenge,
            "https://example.test",
            Some(&created.user_handle_b64url),
            -8,
            evidence,
            SignatureCounterPolicy::Unsupported,
        )
        .unwrap();
        assert_eq!(assertion.new_sign_count, 0);
        assert_eq!(
            &URL_SAFE_NO_PAD
                .decode(&assertion.authenticator_data_b64url)
                .unwrap()[33..37],
            &[0; 4]
        );
        assert!(authenticate_passkey_with_evidence(
            "example.test",
            &created.credential_id_b64url,
            &created.private_key_b64url,
            u32::MAX,
            &challenge,
            "https://example.test",
            Some(&created.user_handle_b64url),
            -8,
            evidence
        )
        .is_err());
    }

    #[test]
    fn rp_validation_enforces_public_suffix_and_label_boundaries() {
        let challenge = URL_SAFE_NO_PAD.encode([3; 32]);
        for (rp, origin) in [
            ("example.com", "https://login.example.com"),
            ("tenant.github.io", "https://login.tenant.github.io"),
            ("localhost", "http://localhost:8080"),
        ] {
            assert!(validate_passkey_context(rp, origin, &challenge).is_ok());
        }
        for (rp, origin) in [
            ("com", "https://example.com"),
            ("github.io", "https://tenant.github.io"),
            ("example.com", "https://notexample.com"),
            ("example.com", "http://example.com"),
            ("example.com", "https://example.com/path"),
            ("example.com", "https://user@example.com"),
            ("example.com", "https://example.com:443"),
            ("127.0.0.1", "https://127.0.0.1"),
        ] {
            assert!(
                validate_passkey_context(rp, origin, &challenge).is_err(),
                "accepted {rp} {origin}"
            );
        }
        for bad in ["AQ==", "AQ ", "AR", "", &URL_SAFE_NO_PAD.encode([0; 65])] {
            assert!(decode_webauthn_bytes(bad, 1, 64).is_err());
        }
    }
    #[test]
    fn contradictory_evidence_is_rejected_and_es256_is_der_with_none_attestation() {
        for evidence in [
            AuthenticatorEvidence {
                user_verified: true,
                ..Default::default()
            },
            AuthenticatorEvidence {
                backed_up: true,
                ..Default::default()
            },
        ] {
            assert!(evidence.flags().is_err());
        }
        let evidence = AuthenticatorEvidence {
            user_present: true,
            user_verified: true,
            backup_eligible: true,
            backed_up: false,
        };
        let created = create_passkey_with_evidence(
            "example.test",
            "RP",
            b"opaque",
            "alice",
            "Alice",
            &URL_SAFE_NO_PAD.encode([4; 32]),
            "https://example.test",
            -7,
            evidence,
        )
        .unwrap();
        let bytes = URL_SAFE_NO_PAD
            .decode(&created.attestation_object_b64url)
            .unwrap();
        let object: ciborium::Value = ciborium::de::from_reader(bytes.as_slice()).unwrap();
        let map = object.as_map().unwrap();
        assert!(map
            .iter()
            .any(|(k, v)| k.as_text() == Some("fmt") && v.as_text() == Some("none")));
        let auth = URL_SAFE_NO_PAD
            .decode(&created.authenticator_data_b64url)
            .unwrap();
        assert_eq!(&auth[37..53], &[0; 16]);
        assert_eq!(auth[32], 0x4d);
        let assertion = authenticate_passkey_with_evidence(
            "example.test",
            &created.credential_id_b64url,
            &created.private_key_b64url,
            0,
            &URL_SAFE_NO_PAD.encode([5; 32]),
            "https://example.test",
            Some(&created.user_handle_b64url),
            -7,
            evidence,
        )
        .unwrap();
        let signature = URL_SAFE_NO_PAD.decode(assertion.signature_b64url).unwrap();
        assert!(Signature::from_der(&signature).is_ok());
        assert_eq!(
            passkey_public_key(&created.private_key_b64url, -7).unwrap(),
            URL_SAFE_NO_PAD.decode(&created.public_key_b64url).unwrap()
        );
    }
    #[test]
    fn created_passkey_serialization_and_debug_do_not_expose_private_seed() {
        let created = synthetic();
        let json = serde_json::to_string(&created).unwrap();
        assert!(
            !json.contains(&created.private_key_b64url),
            "private seed exposed by serialization"
        );
        assert!(
            !format!("{created:?}").contains(&created.private_key_b64url),
            "private seed exposed by Debug"
        );
    }

    #[test]
    fn raw_generation_does_not_claim_verification_or_backup_without_evidence() {
        let created = synthetic();
        let data = URL_SAFE_NO_PAD
            .decode(&created.authenticator_data_b64url)
            .unwrap();
        assert_eq!(data[32] & (FLAG_UV | FLAG_BE | FLAG_BS), 0);
    }

    #[test]
    fn registration_rejects_foreign_origin_and_invalid_challenge_or_user_handle() {
        for (origin, challenge, handle) in [
            (
                "https://attacker.test",
                URL_SAFE_NO_PAD.encode([7; 32]),
                vec![1; 16],
            ),
            (
                "https://example.test",
                "not valid base64!".into(),
                vec![1; 16],
            ),
            ("https://example.test", String::new(), vec![1; 16]),
            (
                "https://example.test",
                URL_SAFE_NO_PAD.encode([7; 32]),
                vec![1; 65],
            ),
        ] {
            assert!(
                create_passkey_credential(
                    "example.test",
                    "Synthetic",
                    &handle,
                    "alice",
                    "Alice",
                    &challenge,
                    origin
                )
                .is_err(),
                "invalid ceremony context accepted"
            );
        }
    }

    #[test]
    fn assertion_rejects_counter_exhaustion_and_foreign_origin() {
        let created = synthetic();
        let challenge = URL_SAFE_NO_PAD.encode([8; 32]);
        assert!(authenticate_passkey_assertion(
            "example.test",
            &created.credential_id_b64url,
            &created.private_key_b64url,
            u32::MAX,
            &challenge,
            "https://example.test",
            Some(&created.user_handle_b64url)
        )
        .is_err());
        assert!(authenticate_passkey_assertion(
            "example.test",
            &created.credential_id_b64url,
            &created.private_key_b64url,
            0,
            &challenge,
            "https://attacker.test",
            Some(&created.user_handle_b64url)
        )
        .is_err());
    }

    #[test]
    fn test_webauthn_passkey_create_and_assert_roundtrip() {
        let created = create_passkey_credential(
            "github.com",
            "GitHub",
            b"user-uuid-1234",
            "alice@example.com",
            "Alice",
            "dGVzdC1jaGFsbGVuZ2UtMTIz",
            "https://github.com",
        )
        .unwrap();

        assert_eq!(created.cose_algorithm, -8);
        assert!(!created.credential_id_b64url.is_empty());

        let assertion = authenticate_passkey_assertion(
            "github.com",
            &created.credential_id_b64url,
            &created.private_key_b64url,
            0,
            "YW5vdGhlci1jaGFsbGVuZ2U",
            "https://github.com",
            Some(&created.user_handle_b64url),
        )
        .unwrap();

        assert_eq!(assertion.new_sign_count, 1);

        // Vérifier que la signature WebAuthn est valide avec la clé publique du credential
        let auth_data = URL_SAFE_NO_PAD
            .decode(&assertion.authenticator_data_b64url)
            .unwrap();
        let client_json = URL_SAFE_NO_PAD
            .decode(&assertion.client_data_json_b64url)
            .unwrap();
        let client_hash = Sha256::digest(&client_json);
        let mut signed_data = Vec::new();
        signed_data.extend_from_slice(&auth_data);
        signed_data.extend_from_slice(&client_hash);

        let sig = URL_SAFE_NO_PAD.decode(&assertion.signature_b64url).unwrap();
        let pub_key: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&created.public_key_b64url)
            .unwrap()
            .try_into()
            .unwrap();
        assert!(verify_signature_from_bytes(&signed_data, &sig, &pub_key));
    }

    #[test]
    fn rs256_passkey_create_assert_and_registrable_domain_boundaries() {
        assert_eq!(
            registrable_https_domain("https://auth.login.example.com"),
            Some("example.com".into())
        );
        assert_eq!(
            registrable_https_domain("https://app.tenant.github.io"),
            Some("tenant.github.io".into())
        );
        assert_eq!(registrable_https_domain("http://example.com"), None);
        assert_eq!(registrable_https_domain("https://127.0.0.1"), None);
        assert_eq!(registrable_https_domain("https://github.io"), None);

        let evidence = AuthenticatorEvidence {
            user_present: true,
            user_verified: true,
            backup_eligible: true,
            backed_up: false,
        };
        let created = create_passkey_with_evidence(
            "example.test",
            "Enterprise RP",
            b"rsa-user",
            "bob",
            "Bob",
            &URL_SAFE_NO_PAD.encode([11; 32]),
            "https://example.test",
            -257,
            evidence,
        )
        .unwrap();
        assert_eq!(created.cose_algorithm, -257);
        assert_eq!(
            passkey_public_key(&created.private_key_b64url, -257).unwrap(),
            URL_SAFE_NO_PAD.decode(&created.public_key_b64url).unwrap()
        );
        let assertion = authenticate_passkey_with_counter_policy(
            "example.test",
            &created.credential_id_b64url,
            &created.private_key_b64url,
            0,
            &URL_SAFE_NO_PAD.encode([12; 32]),
            "https://example.test",
            Some(&created.user_handle_b64url),
            -257,
            evidence,
            SignatureCounterPolicy::Unsupported,
        )
        .unwrap();
        let sig_bytes = URL_SAFE_NO_PAD.decode(&assertion.signature_b64url).unwrap();
        assert_eq!(sig_bytes.len(), 256);
    }
}
