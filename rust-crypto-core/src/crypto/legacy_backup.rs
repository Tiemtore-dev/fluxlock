//! Detached in-place compatibility API for file-backed legacy backup messages.
//! Cryptography is delegated to the same RustCrypto AEAD implementations.
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use crate::errors::CryptoError;

/// `bytes` is nonce(12) || ciphertext || tag(16). Returns the plaintext range.
/// The caller owns private writable storage and must discard it on any error.
pub fn decrypt_in_place(key: &[u8; 32], bytes: &mut [u8], chacha: bool) -> Result<std::ops::Range<usize>, CryptoError> {
    if bytes.len() < 28 { return Err(CryptoError::AuthenticationFailed); }
    let end = bytes.len() - 16;
    let mut nonce = [0; 12]; nonce.copy_from_slice(&bytes[..12]);
    let mut tag = [0; 16]; tag.copy_from_slice(&bytes[end..]);
    let payload = &mut bytes[12..end];
    if chacha {
        chacha20poly1305::ChaCha20Poly1305::new(key.into())
            .decrypt_in_place_detached((&nonce).into(), b"", payload, (&tag).into())
    } else {
        aes_gcm::Aes256Gcm::new(key.into())
            .decrypt_in_place_detached((&nonce).into(), b"", payload, (&tag).into())
    }.map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(12..end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chacha20poly1305::aead::Aead;
    #[test]
    fn legacy_detached_apis_match_existing_aead_and_refuse_tampering() {
        let key = [41u8;32]; let nonce = [17u8;12];
        for chacha in [false,true] {
            let plain=b"legacy base64 payload";
            let cipher=if chacha {chacha20poly1305::ChaCha20Poly1305::new((&key).into()).encrypt((&nonce).into(),plain.as_slice())}
                else {aes_gcm::Aes256Gcm::new((&key).into()).encrypt((&nonce).into(),plain.as_slice())}.unwrap();
            let mut bytes=nonce.to_vec();bytes.extend_from_slice(&cipher);
            let mut corrupt=bytes.clone();*corrupt.last_mut().unwrap()^=1;
            assert!(decrypt_in_place(&key,&mut corrupt,chacha).is_err());
            assert!(decrypt_in_place(&[0;32],&mut bytes.clone(),chacha).is_err());
            let range=decrypt_in_place(&key,&mut bytes,chacha).unwrap();assert_eq!(&bytes[range],plain);
        }
    }
}
