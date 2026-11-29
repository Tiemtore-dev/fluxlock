//! Bounded RFC9987 messages. This parser never receives a private key.
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use sha2::{Digest, Sha256};
pub const MAX_FRAME: usize = 256 * 1024;
pub const FAILURE: u8 = 5;
pub const SUCCESS: u8 = 6;
pub const EXTENSION_FAILURE: u8 = 28;
pub const BIND: &[u8] = b"session-bind@openssh.com";
pub fn invalid() -> String {
    "Message agent SSH invalide ou non pris en charge".into()
}
pub struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }
    pub fn take(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .offset
            .checked_add(len)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(invalid)?;
        let data = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(data)
    }
    pub fn byte(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    pub fn uint(&mut self) -> Result<u32, String> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().map_err(|_| invalid())?,
        ))
    }
    pub fn string(&mut self, max: usize) -> Result<&'a [u8], String> {
        let len = self.uint()? as usize;
        if len > max {
            return Err(invalid());
        }
        self.take(len)
    }
    pub fn finish(&self) -> Result<(), String> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(invalid())
        }
    }
}
pub fn string(out: &mut Vec<u8>, data: &[u8]) {
    out.extend((data.len() as u32).to_be_bytes());
    out.extend(data);
}
pub fn fingerprint(key: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(key)))
}
pub fn ed_public(key: &[u8]) -> Result<&[u8; 32], String> {
    let mut r = Reader::new(key);
    if r.string(32)? != b"ssh-ed25519" {
        return Err(invalid());
    }
    let key = r.string(32)?.try_into().map_err(|_| invalid())?;
    r.finish()?;
    Ok(key)
}
pub enum Request<'a> {
    Identities,
    Sign {
        key: &'a [u8],
        data: &'a [u8],
    },
    Remove(&'a [u8]),
    RemoveAll,
    Query,
    Bind {
        host: &'a [u8],
        session: &'a [u8],
        signature: &'a [u8],
        forwarding: bool,
    },
    UnsupportedExtension,
    Unsupported,
}
pub fn parse(bytes: &[u8]) -> Result<Request<'_>, String> {
    if bytes.len() > MAX_FRAME {
        return Err(invalid());
    }
    let mut r = Reader::new(bytes);
    let op = match r.byte()? {
        11 => Request::Identities,
        13 => {
            let key = r.string(1024)?;
            ed_public(key)?;
            let data = r.string(128 * 1024)?;
            if r.uint()? != 0 {
                return Err(invalid());
            }
            Request::Sign { key, data }
        }
        18 => {
            let key = r.string(1024)?;
            ed_public(key)?;
            Request::Remove(key)
        }
        19 => Request::RemoveAll,
        27 => match r.string(128)? {
            b"query" => Request::Query,
            BIND => {
                let host = r.string(8192)?;
                let session = r.string(64)?;
                let signature = r.string(8192)?;
                let forwarding = match r.byte()? {
                    0 => false,
                    1 => true,
                    _ => return Err(invalid()),
                };
                Request::Bind {
                    host,
                    session,
                    signature,
                    forwarding,
                }
            }
            _ => return Ok(Request::UnsupportedExtension),
        },
        _ => return Ok(Request::Unsupported),
    };
    r.finish()?;
    Ok(op)
}
#[derive(Clone)]
pub struct Binding {
    pub host: Vec<u8>,
    pub session: Vec<u8>,
    pub fingerprint: String,
}
impl Binding {
    pub fn verify(host: &[u8], session: &[u8], signature: &[u8]) -> Result<Self, String> {
        let public = ed_public(host)?;
        if !(20..=64).contains(&session.len()) {
            return Err(invalid());
        }
        let mut sig = Reader::new(signature);
        if sig.string(32)? != b"ssh-ed25519" {
            return Err(invalid());
        }
        let raw = sig.string(64)?;
        sig.finish()?;
        if !secure_vault_crypto::signatures::ed25519::verify_ssh_signature_strict(
            session, raw, public,
        ) {
            return Err(invalid());
        }
        Ok(Self {
            host: host.to_vec(),
            session: session.to_vec(),
            fingerprint: fingerprint(host),
        })
    }
}
#[derive(Clone, serde::Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Purpose {
    Git {
        hash: String,
    },
    Ssh {
        username: String,
        host_fingerprint: String,
    },
}
pub fn purpose(data: &[u8], key: &[u8], binding: Option<&Binding>) -> Result<Purpose, String> {
    if let Some(data) = data.strip_prefix(b"SSHSIG") {
        // Never reuse a session-bound authentication channel for another purpose.
        if binding.is_some() {
            return Err(invalid());
        }
        let mut r = Reader::new(data);
        if r.string(128)? != b"git" || !r.string(1024)?.is_empty() {
            return Err(invalid());
        }
        let hash = r.string(16)?;
        let digest = r.string(64)?;
        r.finish()?;
        if !matches!((hash, digest.len()), (b"sha256", 32) | (b"sha512", 64)) {
            return Err(invalid());
        }
        return Ok(Purpose::Git {
            hash: String::from_utf8(hash.to_vec()).map_err(|_| invalid())?,
        });
    }
    let binding = binding.ok_or_else(invalid)?;
    let mut r = Reader::new(data);
    if r.string(64)? != binding.session.as_slice() || r.byte()? != 50 {
        return Err(invalid());
    }
    let username = std::str::from_utf8(r.string(256)?).map_err(|_| invalid())?;
    if username.is_empty()
        || username.chars().any(char::is_control)
        || r.string(64)? != b"ssh-connection"
    {
        return Err(invalid());
    }
    let method = r.string(128)?;
    if !matches!(
        method,
        b"publickey" | b"publickey-hostbound-v00@openssh.com"
    ) || r.byte()? != 1
        || r.string(32)? != b"ssh-ed25519"
        || r.string(1024)? != key
    {
        return Err(invalid());
    }
    if method == b"publickey-hostbound-v00@openssh.com"
        && r.string(8192)? != binding.host.as_slice()
    {
        return Err(invalid());
    }
    r.finish()?;
    Ok(Purpose::Ssh {
        username: username.into(),
        host_fingerprint: binding.fingerprint.clone(),
    })
}
pub fn identities(keys: &[(Vec<u8>, String)]) -> Vec<u8> {
    let mut out = vec![12];
    out.extend((keys.len() as u32).to_be_bytes());
    for (key, name) in keys {
        string(&mut out, key);
        string(&mut out, name.as_bytes());
    }
    out
}
pub fn signature(signature: &[u8]) -> Vec<u8> {
    let mut blob = Vec::new();
    string(&mut blob, b"ssh-ed25519");
    string(&mut blob, signature);
    let mut out = vec![14];
    string(&mut out, &blob);
    out
}
pub fn query() -> Vec<u8> {
    let mut out = vec![29];
    string(&mut out, b"query");
    string(&mut out, BIND);
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    fn ssh_data(key: &[u8], binding: &Binding, hostbound: bool) -> Vec<u8> {
        let mut data = Vec::new();
        string(&mut data, &binding.session);
        data.push(50);
        string(&mut data, b"fixture");
        string(&mut data, b"ssh-connection");
        string(
            &mut data,
            if hostbound {
                b"publickey-hostbound-v00@openssh.com"
            } else {
                b"publickey"
            },
        );
        data.push(1);
        string(&mut data, b"ssh-ed25519");
        string(&mut data, key);
        if hostbound {
            string(&mut data, &binding.host);
        }
        data
    }
    #[test]
    fn frames_reject_truncation_overflow_flags_and_trailing_data() {
        let pair = secure_vault_crypto::Ed25519KeyPair::generate();
        let key = pair.to_ssh_public_wire_bytes();
        let mut packet = vec![13];
        string(&mut packet, &key);
        string(&mut packet, b"fixture");
        packet.extend(0u32.to_be_bytes());
        assert!(matches!(parse(&packet), Ok(Request::Sign { .. })));
        for end in 0..packet.len() {
            assert!(parse(&packet[..end]).is_err());
        }
        packet.push(0);
        assert!(parse(&packet).is_err());
        packet.pop();
        let len = packet.len();
        packet[len - 1] = 2;
        assert!(parse(&packet).is_err());
        assert!(parse(&[13, 255, 255, 255, 255]).is_err());
        assert!(parse(&vec![0; MAX_FRAME + 1]).is_err());
        assert!(matches!(parse(&[17]), Ok(Request::Unsupported)));
        let mut ext = vec![27];
        string(&mut ext, b"unsupported@example.test");
        assert!(matches!(parse(&ext), Ok(Request::UnsupportedExtension)));
    }
    #[test]
    fn binding_verifies_host_signature_and_never_accepts_changed_data() {
        let host = secure_vault_crypto::Ed25519KeyPair::generate();
        let key = host.to_ssh_public_wire_bytes();
        let session = vec![71; 32];
        let mut sig = Vec::new();
        string(&mut sig, b"ssh-ed25519");
        string(&mut sig, &host.sign(&session));
        let binding = Binding::verify(&key, &session, &sig).unwrap();
        assert_eq!(binding.session, session);
        assert!(Binding::verify(&key, &[72; 32], &sig).is_err());
        sig[30] ^= 1;
        assert!(Binding::verify(&key, &session, &sig).is_err());
    }
    #[test]
    fn binding_rejects_low_order_host_keys() {
        let mut weak = [0u8; 32];
        weak[0] = 1;
        let mut host = Vec::new();
        string(&mut host, b"ssh-ed25519");
        string(&mut host, &weak);
        let mut signature = [0u8; 64];
        signature[0] = 1;
        let mut sig = Vec::new();
        string(&mut sig, b"ssh-ed25519");
        string(&mut sig, &signature);
        assert!(Binding::verify(&host, &[0; 32], &sig).is_err());
    }
    #[test]
    fn signing_domains_bind_session_username_key_host_and_git_namespace() {
        let pair = secure_vault_crypto::Ed25519KeyPair::generate();
        let key = pair.to_ssh_public_wire_bytes();
        let binding = Binding {
            host: key.clone(),
            session: vec![5; 32],
            fingerprint: fingerprint(&key),
        };
        for hostbound in [false, true] {
            let data = ssh_data(&key, &binding, hostbound);
            assert!(matches!(
                purpose(&data, &key, Some(&binding)),
                Ok(Purpose::Ssh { .. })
            ));
            assert!(purpose(&data, &key, None).is_err());
            let mut wrong = binding.clone();
            wrong.session[0] ^= 1;
            assert!(purpose(&data, &key, Some(&wrong)).is_err());
        }
        let mut git = b"SSHSIG".to_vec();
        string(&mut git, b"git");
        string(&mut git, b"");
        string(&mut git, b"sha512");
        string(&mut git, &[0; 64]);
        assert!(matches!(purpose(&git, &key, None), Ok(Purpose::Git { .. })));
        assert!(purpose(&git, &key, Some(&binding)).is_err());
        git[10] = b'x';
        assert!(purpose(&git, &key, None).is_err());
    }
}
