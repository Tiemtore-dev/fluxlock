//! Validation of the existing vault key export formats, without trusting their labels.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use zeroize::Zeroizing;

use crate::{CryptoError, Ed25519KeyPair, KemPrivateKey, KemPublicKey, MlDsaKeyPair, Result};

fn invalid() -> CryptoError {
    CryptoError::InvalidData(
        "Format de clé invalide ou parties publique/privée incompatibles".into(),
    )
}

fn pem_bytes(input: &str, label: &str) -> Result<Zeroizing<Vec<u8>>> {
    let prefix = format!("-----BEGIN {label}-----");
    let suffix = format!("-----END {label}-----");
    let body = input
        .trim()
        .strip_prefix(&prefix)
        .and_then(|value| value.strip_suffix(&suffix))
        .ok_or_else(invalid)?;
    let compact = Zeroizing::new(
        body.chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>(),
    );
    STANDARD
        .decode(compact.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| invalid())
}

fn parts(material: &str) -> Result<(&str, &str)> {
    let (private, public) = material.split_once("|||").ok_or_else(invalid)?;
    if private.trim().is_empty() || public.trim().is_empty() || public.contains("|||") {
        return Err(invalid());
    }
    Ok((private, public))
}

/// Validate material using a canonical algorithm name supplied by the caller's type contract.
///
/// Existing raw Ed25519/X25519/ML-KEM envelopes are vault-specific, not PKCS#8.
/// OpenSSH private-only input is accepted and gets its derived public key appended.
/// No opaque fallback is performed here. Input and decoded buffers are bounded.
pub fn normalize_key_material(algorithm: &str, material: &str) -> Result<Zeroizing<String>> {
    if material.len() > 65_536 || material.trim().is_empty() {
        return Err(invalid());
    }
    match algorithm {
        "ssh-ed25519" => {
            let (private, public) = if material.contains("|||") {
                let (private, public) = parts(material)?;
                (private, Some(public))
            } else {
                (material, None)
            };
            let private = private.trim();
            if !private.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
                || !private.ends_with("-----END OPENSSH PRIVATE KEY-----")
            {
                return Err(invalid());
            }
            let pair = Ed25519KeyPair::from_openssh_private_key(private).map_err(|_| invalid())?;
            let parsed = ssh_key::PrivateKey::from_openssh(private).map_err(|_| invalid())?;
            let expected = pair.to_ssh_public_wire_bytes();
            if parsed.public_key().to_bytes().map_err(|_| invalid())? != expected {
                return Err(invalid());
            }
            let public = if let Some(public) = public {
                if public.trim().lines().count() != 1 {
                    return Err(invalid());
                }
                let public =
                    ssh_key::PublicKey::from_openssh(public.trim()).map_err(|_| invalid())?;
                if public.to_bytes().map_err(|_| invalid())? != expected {
                    return Err(invalid());
                }
                public.to_openssh().map_err(|_| invalid())?
            } else {
                parsed.public_key().to_openssh().map_err(|_| invalid())?
            };
            let private = parsed
                .to_openssh(ssh_key::LineEnding::LF)
                .map_err(|_| invalid())?;
            Ok(Zeroizing::new(format!("{}|||{}", &*private, public)))
        }
        "Ed25519" => {
            let (private, public) = parts(material)?;
            let private = pem_bytes(private, "ED25519 PRIVATE KEY")?;
            let public = pem_bytes(public, "ED25519 PUBLIC KEY")?;
            let seed =
                Zeroizing::new(<[u8; 32]>::try_from(private.as_slice()).map_err(|_| invalid())?);
            let pair = Ed25519KeyPair::from_seed(&seed);
            if public.as_slice() != pair.export_public_key() {
                return Err(invalid());
            }
            Ok(Zeroizing::new(material.trim().to_owned()))
        }
        "X25519" => {
            let (private, public) = parts(material)?;
            let private = pem_bytes(private, "X25519 PRIVATE KEY")?;
            let public = pem_bytes(public, "X25519 PUBLIC KEY")?;
            let scalar =
                Zeroizing::new(<[u8; 32]>::try_from(private.as_slice()).map_err(|_| invalid())?);
            let expected = x25519_dalek::x25519(*scalar, x25519_dalek::X25519_BASEPOINT_BYTES);
            if public.as_slice() != expected {
                return Err(invalid());
            }
            Ok(Zeroizing::new(material.trim().to_owned()))
        }
        "ML-DSA-65" => {
            let (private, public) = parts(material)?;
            let private = pem_bytes(private, "PRIVATE KEY")?;
            let public = pem_bytes(public, "PUBLIC KEY")?;
            let pair = MlDsaKeyPair::from_pkcs8_der(&private).map_err(|_| invalid())?;
            crate::signatures::ml_dsa::validate_verifying_key(&public).map_err(|_| invalid())?;
            if *public != pair.verifying_key_bytes().map_err(|_| invalid())? {
                return Err(invalid());
            }
            Ok(Zeroizing::new(material.trim().to_owned()))
        }
        "ML-KEM-768" => {
            let (private, public) = parts(material)?;
            let private = pem_bytes(private, "ML-KEM-768 PRIVATE KEY")?;
            let public = pem_bytes(public, "ML-KEM-768 PUBLIC KEY")?;
            let pair = KemPrivateKey::from_bytes(&private).map_err(|_| invalid())?;
            KemPublicKey::from_bytes(&public).map_err(|_| invalid())?;
            if *public != pair.public_key_bytes() {
                return Err(invalid());
            }
            Ok(Zeroizing::new(material.trim().to_owned()))
        }
        "AES-256-GCM" | "ChaCha20-Poly1305" | "random-256" => {
            let bytes = Zeroizing::new(hex::decode(material.trim()).map_err(|_| invalid())?);
            if bytes.len() != 32 {
                return Err(invalid());
            }
            Ok(Zeroizing::new(hex::encode(&*bytes)))
        }
        _ => Err(invalid()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pem(label: &str, bytes: &[u8]) -> String {
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----",
            STANDARD.encode(bytes)
        )
    }

    #[test]
    fn malformed_and_oversized_material_is_rejected_without_panics() {
        for algorithm in [
            "ssh-ed25519",
            "Ed25519",
            "X25519",
            "ML-DSA-65",
            "ML-KEM-768",
            "AES-256-GCM",
            "ChaCha20-Poly1305",
            "random-256",
            "unknown",
        ] {
            for input in [
                String::new(),
                " \n ".into(),
                "|||".into(),
                "🔑".repeat(100),
                "A".repeat(65_537),
            ] {
                let error = normalize_key_material(algorithm, &input).unwrap_err();
                assert_eq!(error.to_string(), invalid().to_string());
            }
        }
    }

    #[test]
    fn symmetric_import_requires_exact_length_and_normalizes_hex_case() {
        for algorithm in ["AES-256-GCM", "ChaCha20-Poly1305", "random-256"] {
            assert_eq!(
                &*normalize_key_material(algorithm, &format!("  {}\n", "AB".repeat(32))).unwrap(),
                &"ab".repeat(32)
            );
            for input in [
                "aa".repeat(31),
                "aa".repeat(33),
                "gg".repeat(32),
                format!("{}|||", "aa".repeat(32)),
            ] {
                assert!(normalize_key_material(algorithm, &input).is_err());
            }
        }
    }

    #[test]
    fn private_only_ssh_import_derives_public_and_restores_final_newline() {
        let pair = Ed25519KeyPair::generate();
        let (private, _) = pair.to_openssh_keypair("synthetic").unwrap();
        let normalized = normalize_key_material("ssh-ed25519", private.trim_end()).unwrap();
        let (restored, public) = normalized.split_once("|||").unwrap();
        assert!(restored.ends_with("-----END OPENSSH PRIVATE KEY-----\n"));
        let parsed = ssh_key::PublicKey::from_openssh(public).unwrap();
        assert_eq!(parsed.to_bytes().unwrap(), pair.to_ssh_public_wire_bytes());
        assert!(
            normalize_key_material("ssh-ed25519", &format!("{}\ntrailing data", &*private))
                .is_err()
        );
        assert!(
            normalize_key_material("ssh-ed25519", &format!("leading data\n{}", &*private)).is_err()
        );
    }

    #[test]
    fn raw_key_envelopes_reject_extra_parts_wrong_labels_lengths_and_base64() {
        let pair = Ed25519KeyPair::from_seed(&[42; 32]);
        let private = pem("ED25519 PRIVATE KEY", &[42; 32]);
        let public = pem("ED25519 PUBLIC KEY", &pair.export_public_key());
        let valid = format!("{private}|||{public}");
        assert!(normalize_key_material("Ed25519", &valid).is_ok());
        for input in [
            format!("{valid}|||extra"),
            format!("{private}|||{public}\nextra"),
            valid.replace("ED25519 PRIVATE KEY", "PRIVATE KEY"),
            format!("{}|||{public}", pem("ED25519 PRIVATE KEY", &[42; 31])),
            format!("{private}|||{}", pem("ED25519 PUBLIC KEY", &[0; 32])),
            valid.replace(&STANDARD.encode([42; 32]), "invalid!"),
        ] {
            assert!(normalize_key_material("Ed25519", &input).is_err());
        }
        assert!(normalize_key_material(
            "ML-DSA-65",
            &format!(
                "{}|||{}",
                pem("PRIVATE KEY", &[0; 32]),
                pem("PUBLIC KEY", &[0; 32])
            )
        )
        .is_err());
        assert!(normalize_key_material(
            "ML-KEM-768",
            &format!(
                "{}|||{}",
                pem("ML-KEM-768 PRIVATE KEY", &[0; 63]),
                pem("ML-KEM-768 PUBLIC KEY", &[0; 1184])
            )
        )
        .is_err());
    }
}
