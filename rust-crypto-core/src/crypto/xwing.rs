//! X-Wing KEM, draft-connolly-cfrg-xwing-kem-11, sections 5.1–5.5.
//! Uses the existing ML-KEM and X25519 implementations.
use crate::crypto::kem::{self, KemCiphertext, KemPrivateKey, KemPublicKey};
use crate::{CryptoError, Result};
use rand::{rngs::OsRng, RngCore};
use sha3_zeroize::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use subtle::ConstantTimeEq;
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};
use zeroize::Zeroizing;

pub const PUBLIC_SIZE: usize = 1216;
pub const CIPHERTEXT_SIZE: usize = 1120;

fn invalid() -> CryptoError {
    CryptoError::InvalidData("Invalid X-Wing key or ciphertext".into())
}

pub fn random_seed() -> Result<Zeroizing<[u8; 32]>> {
    let mut seed = Zeroizing::new([0; 32]);
    OsRng
        .try_fill_bytes(&mut *seed)
        .map_err(|e| CryptoError::RandomGenerationError(e.to_string()))?;
    Ok(seed)
}

fn expand(seed: &[u8; 32]) -> Result<(KemPrivateKey, Zeroizing<[u8; 32]>, [u8; 32])> {
    let mut expanded = Zeroizing::new([0u8; 96]);
    let mut shake = Shake256::default();
    Update::update(&mut shake, seed);
    shake.finalize_xof().read(&mut *expanded);
    let ml = KemPrivateKey::from_bytes(&expanded[..64])?;
    let x = Zeroizing::new(<[u8; 32]>::try_from(&expanded[64..]).map_err(|_| invalid())?);
    let public = x25519(*x, X25519_BASEPOINT_BYTES);
    Ok((ml, x, public))
}

pub fn public_key(seed: &[u8; 32]) -> Result<Vec<u8>> {
    let (ml, _, x) = expand(seed)?;
    let mut public = ml.public_key_bytes();
    public.extend_from_slice(&x);
    Ok(public)
}

fn split_public(public: &[u8]) -> Result<(KemPublicKey, [u8; 32])> {
    if public.len() != PUBLIC_SIZE {
        return Err(invalid());
    }
    let ml = KemPublicKey::from_bytes(&public[..1184])?;
    let x = public[1184..].try_into().map_err(|_| invalid())?;
    Ok((ml, x))
}

fn dh(secret: &[u8; 32], public: [u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let ss = Zeroizing::new(x25519(*secret, public));
    // Reject non-contributory keys per RFC 7748 §6.1.
    if bool::from(ss.ct_eq(&[0; 32])) {
        return Err(invalid());
    }
    Ok(ss)
}

pub fn validate_public(public: &[u8]) -> Result<()> {
    let (_, x) = split_public(public)?;
    dh(&[0x42; 32], x)?;
    Ok(())
}

fn combine(ml: &[u8; 32], x: &[u8; 32], ct: &[u8; 32], pk: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut digest = Sha3_256::new();
    for part in [
        ml.as_slice(),
        x,
        ct,
        pk,
        &[0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c],
    ] {
        Digest::update(&mut digest, part);
    }
    Zeroizing::new(digest.finalize().into())
}

pub fn encapsulate(public: &[u8]) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>)> {
    let (ml, pk_x) = split_public(public)?;
    let ephemeral = random_seed()?;
    let ct_x = x25519(*ephemeral, X25519_BASEPOINT_BYTES);
    let ss_x = dh(&ephemeral, pk_x)?;
    let (ss_ml, ct_ml) = kem::encapsulate(&ml)?;
    let ss = combine(ss_ml.as_bytes(), &ss_x, &ct_x, &pk_x);
    let mut ct = ct_ml.as_bytes().to_vec();
    ct.extend_from_slice(&ct_x);
    Ok((ss, ct))
}

pub fn decapsulate(seed: &[u8; 32], ct: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if ct.len() != CIPHERTEXT_SIZE {
        return Err(invalid());
    }
    let (ml, x, pk_x) = expand(seed)?;
    let ct_x = ct[1088..].try_into().map_err(|_| invalid())?;
    let ss_x = dh(&x, ct_x)?;
    let ss_ml = kem::decapsulate(&ml, &KemCiphertext::from_bytes(&ct[..1088]))?;
    Ok(combine(ss_ml.as_bytes(), &ss_x, &ct_x, &pk_x))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip_and_rejection() {
        let seed = random_seed().unwrap();
        let pk = public_key(&seed).unwrap();
        let (ss, mut ct) = encapsulate(&pk).unwrap();
        assert_eq!(*ss, *decapsulate(&seed, &ct).unwrap());
        assert_ne!(*ss, *decapsulate(&random_seed().unwrap(), &ct).unwrap());
        ct[1088..].fill(0);
        assert!(decapsulate(&seed, &ct).is_err());
        assert!(validate_public(&[0; PUBLIC_SIZE]).is_err());
    }

    #[test]
    fn draft_appendix_c_vectors() {
        // Seeds, SHA-256 digests of full pk/ct, and shared secrets from
        // draft-connolly-cfrg-xwing-kem-11 Appendix C, retrieved 2026-12-22.
        let vectors = [
            (
                "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
                "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
                "2e816deebcd76c5c80d0cd2d174478871658e8e2ff42bc9d4a6e486372e856bb",
                "17cd532d657e44c897ca6583e548a5424fc70bf54f99515a4d2bcf99e3469f33",
                "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384",
            ),
            (
                "badfd6dfaac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea",
                "17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdefaee7eef47cb0fca9767be1fda69419dfb927e9df07348b196691abaeb580b32d",
                "c42ba5f8430d7d2c83739338203819f090e8303ce9c8b02107c272bfa5376916",
                "1661ea86d608a1924ba30840cb0a65f13ae051e3aec9cf0f064efc0bc92f2154",
                "f2e86241c64d60f6649fbc6c5b7d17180b780a3f34355e64a85749949c45f150",
            ),
            (
                "ef58538b8d23f87732ea63b02b4fa0f4873360e2841928cd60dd4cee8cc0d4c9",
                "22a96188d032675c8ac850933c7aff1533b94c834adbb69c6115bad4692d8619f90b0cdf8a7b9c264029ac185b70b83f2801f2f4b3f70c593ea3aeeb613a7f1b",
                "6b080d6b84f095342092fa7a22423e58bd681397ad0ef00eac92bd254db4fa95",
                "d3ca5578500344b5896cffc4fd740c9311946b82951df155e6fd86a7966b43c6",
                "953f7f4e8c5b5049bdc771d1dffada0dd961477d1a2ae0988baa7ea6898d893f",
            ),
        ];
        for (seed, eseed, pk_digest, ct_digest, expected) in vectors {
            let seed: [u8; 32] = hex::decode(seed).unwrap().try_into().unwrap();
            let eseed = hex::decode(eseed).unwrap();
            let pk = public_key(&seed).unwrap();
            assert_eq!(hex::encode(crate::sha256_hash(&pk)), pk_digest);
            use ml_kem::TryKeyInit;
            let ml =
                ml_kem::EncapsulationKey::<ml_kem::MlKem768>::new_from_slice(&pk[..1184]).unwrap();
            let (ct_ml, ss_ml) = ml.encapsulate_deterministic(&eseed[..32].try_into().unwrap());
            let x: [u8; 32] = eseed[32..].try_into().unwrap();
            let ct_x = x25519(x, X25519_BASEPOINT_BYTES);
            let pk_x = pk[1184..].try_into().unwrap();
            let ss_x = dh(&x, pk_x).unwrap();
            let mut ct = ct_ml.to_vec();
            ct.extend_from_slice(&ct_x);
            assert_eq!(hex::encode(crate::sha256_hash(&ct)), ct_digest);
            assert_eq!(
                hex::encode(&*combine(ss_ml.as_ref(), &ss_x, &ct_x, &pk_x)),
                expected
            );
            assert_eq!(hex::encode(&*decapsulate(&seed, &ct).unwrap()), expected);
        }
    }
}
