use crate::database::SecureKey;
use crate::generate_random_key_bytes;
use crate::security_monitor::get_security_monitor;
use crate::{AppState, CreateKeyRequest, ImportKeyRequest};
use base64::{engine::general_purpose, Engine as _};
use tauri::State;
use zeroize::Zeroizing;

pub(crate) fn valid_key_name(name: &str) -> bool {
    !name.trim().is_empty() && name.trim().len() <= 256 && !name.chars().any(char::is_control)
}

/// Explicit type/algorithm contract. Legacy names are aliases, never fallback algorithms.
pub(crate) fn key_spec(
    kind: &str,
    algorithm: &str,
    importing: bool,
) -> Result<(&'static str, &'static str), String> {
    let kind = kind.trim().to_ascii_lowercase();
    let algorithm = algorithm.trim().to_ascii_lowercase();
    match (kind.as_str(), algorithm.as_str()) {
        ("ssh", "" | "ed25519" | "ssh-ed25519") => Ok(("ssh", "ssh-ed25519")),
        ("signature", "" | "ml-dsa-65") | ("gpg" | "pqc-dsa", "ml-dsa-65") | ("pqc-dsa", "") => {
            Ok(("signature", "ML-DSA-65"))
        }
        ("signature" | "gpg", "ed25519") | ("gpg", "") => Ok(("signature", "Ed25519")),
        ("encryption", "ml-kem-768") | ("pqc-kem", "" | "ml-kem-768") => {
            Ok(("encryption", "ML-KEM-768"))
        }
        ("encryption", "x25519") => Ok(("encryption", "X25519")),
        ("encryption", "aes-256-gcm") => Ok(("encryption", "AES-256-GCM")),
        ("encryption", "" | "chacha20-poly1305") => Ok(("encryption", "ChaCha20-Poly1305")),
        // Historical API generation returned random bytes, never provider-issued credentials.
        ("api", "" | "random-256" | "aes-256-gcm" | "chacha20-poly1305") => {
            Ok(("api", "random-256"))
        }
        ("api", "opaque") if importing => Ok(("api", "opaque")),
        ("opaque", "opaque") if importing => Ok(("opaque", "opaque")),
        _ => Err("Combinaison de type et d'algorithme non prise en charge".into()),
    }
}

/// Formate des octets binaires en bloc PEM RFC 7468 (lignes de 64 caractères).
fn encode_pem_block(label: &str, der_or_raw: &[u8]) -> Zeroizing<String> {
    let b64 = Zeroizing::new(general_purpose::STANDARD.encode(der_or_raw));
    let mut out = String::with_capacity(b64.len() + label.len() * 2 + 64);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----");
    Zeroizing::new(out)
}

/// Génère une paire de clés ou une clé symétrique authentique selon le type et l'algorithme demandés.
///
/// Normes implémentées :
/// - `ssh` / `ssh-ed25519` : paire Ed25519 RFC 8032 exportée au format OpenSSH `openssh-key-v1` + `ssh-ed25519` (RFC 8709)
/// - `ML-DSA-65` : paire de signature post-quantique NIST FIPS 204 (PKCS#8 DER PEM + SPKI DER PEM)
/// - `ML-KEM-768` : paire d'encapsulation post-quantique NIST FIPS 203 (Decapsulation Key PEM + Encapsulation Key PEM)
/// - `X25519` : paire Diffie-Hellman RFC 7748 §5 avec clamping scalaire
/// - Signature Ed25519 : graine/publique dans les enveloppes propres au coffre
/// - `api` : jeton local CSPRNG de 256 bits, sans activation chez un fournisseur
/// - `encryption` symétrique : clé CSPRNG de 256 bits (32 octets)
pub(crate) fn generate_key_material(
    key_name: &str,
    key_type: &str,
    algorithm: &str,
) -> Result<(Zeroizing<String>, String), String> {
    if !valid_key_name(key_name) {
        return Err("Nom de clé invalide".into());
    }
    let (_, algo) = key_spec(key_type, algorithm, false)?;

    if algo == "ssh-ed25519" {
        let kp = secure_vault_crypto::Ed25519KeyPair::generate();
        // The display name stays intact in the database. The export's delimiter
        // must never occur in the OpenSSH comment stored in private|||public.
        let comment = key_name.replace("|||", " ");
        let (priv_openssh, pub_openssh) = kp
            .to_openssh_keypair(&comment)
            .map_err(|e| format!("Erreur génération clé OpenSSH Ed25519: {e}"))?;
        let combined = Zeroizing::new(format!("{}|||{}", &*priv_openssh, pub_openssh));
        return Ok((combined, "ssh-ed25519".to_string()));
    }

    if algo == "ML-DSA-65" {
        let kp = secure_vault_crypto::MlDsaKeyPair::generate()
            .map_err(|e| format!("Erreur génération ML-DSA-65: {e}"))?;
        let sk_der = kp
            .to_pkcs8_der()
            .map_err(|e| format!("Erreur export PKCS#8 ML-DSA-65: {e}"))?;
        let vk_der = kp
            .verifying_key_bytes()
            .map_err(|e| format!("Erreur export SPKI ML-DSA-65: {e}"))?;
        let priv_pem = encode_pem_block("PRIVATE KEY", &sk_der);
        let pub_pem = encode_pem_block("PUBLIC KEY", &vk_der);
        let combined = Zeroizing::new(format!("{}|||{}", &*priv_pem, &*pub_pem));
        return Ok((combined, "ML-DSA-65".to_string()));
    }

    if algo == "ML-KEM-768" {
        let (pubkey, privkey) = secure_vault_crypto::generate_recipient_keypair()
            .map_err(|e| format!("Erreur génération ML-KEM-768: {e}"))?;
        let sk_bytes = privkey.to_bytes();
        let pk_bytes = pubkey.to_bytes();
        let priv_pem = encode_pem_block("ML-KEM-768 PRIVATE KEY", &sk_bytes);
        let pub_pem = encode_pem_block("ML-KEM-768 PUBLIC KEY", &pk_bytes);
        let combined = Zeroizing::new(format!("{}|||{}", &*priv_pem, &*pub_pem));
        return Ok((combined, "ML-KEM-768".to_string()));
    }

    if algo.eq_ignore_ascii_case("X25519") {
        let (secret, public) = secure_vault_crypto::generate_static_keypair_bytes()
            .map_err(|e| format!("Erreur génération X25519: {e}"))?;
        let priv_pem = encode_pem_block("X25519 PRIVATE KEY", &*secret);
        let pub_pem = encode_pem_block("X25519 PUBLIC KEY", &public);
        let combined = Zeroizing::new(format!("{}|||{}", &*priv_pem, &*pub_pem));
        return Ok((combined, "X25519".to_string()));
    }

    if algo == "Ed25519" {
        let kp = secure_vault_crypto::Ed25519KeyPair::generate();
        let sk_seed = Zeroizing::new(kp.export_private_key());
        let pk_bytes = kp.export_public_key();
        let priv_pem = encode_pem_block("ED25519 PRIVATE KEY", &*sk_seed);
        let pub_pem = encode_pem_block("ED25519 PUBLIC KEY", &pk_bytes);
        let combined = Zeroizing::new(format!("{}|||{}", &*priv_pem, &*pub_pem));
        return Ok((combined, "Ed25519".to_string()));
    }

    // Clé symétrique 256 bits (API token ou clé de chiffrement AES-256-GCM / ChaCha20-Poly1305)
    let raw_key = Zeroizing::new(generate_random_key_bytes());
    let hex_key = Zeroizing::new(hex::encode(&*raw_key));
    Ok((hex_key, algo.to_string()))
}

#[tauri::command]
pub async fn create_secure_key(
    request: CreateKeyRequest,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<i64, String> {
    create_secure_key_service(request, state.inner(), context).await
}

pub(crate) async fn create_secure_key_service(
    request: CreateKeyRequest,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<i64, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    if get_security_monitor().is_readonly().await {
        return Err("🚨 Système en mode lecture seule (protection ransomware)".to_string());
    }
    let user_id = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;

    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;

    let key_name_trimmed = request.key_name.trim();
    if !valid_key_name(&request.key_name) {
        return Err("Nom de clé invalide".into());
    }

    let (key_type, algorithm) = key_spec(&request.key_type, &request.algorithm, false)?;
    let (key_data, effective_algorithm) =
        generate_key_material(key_name_trimmed, key_type, algorithm)?;

    // Same native session key and per-object format used by CLI and agent.
    let encryption_key = crate::get_or_fetch_vault_key(&state, user_id).await?;

    let value = crate::sync_portable::SecretValue(
        serde_json::json!({"key_name":key_name_trimmed,"key_type":key_type,"key_data":key_data.as_str(),"algorithm":effective_algorithm}),
    );
    let secure_key_id =
        crate::key_store::write(db, &encryption_key, user_id, &value.0, None).await?;

    // Log l'action
    let _ = db
        .log_action(user_id, "CREATE", "key", Some(secure_key_id))
        .await;

    Ok(secure_key_id)
}

#[tauri::command]
pub async fn import_secure_key(
    request: ImportKeyRequest,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<i64, String> {
    import_secure_key_service(request, state.inner(), context).await
}

pub(crate) async fn import_secure_key_service(
    mut request: ImportKeyRequest,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<i64, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    if get_security_monitor().is_readonly().await {
        return Err("🚨 Système en mode lecture seule (protection ransomware)".to_string());
    }
    let user_id = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;

    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;

    let key_name_trimmed = request.key_name.trim();
    if !valid_key_name(&request.key_name) {
        return Err("Nom de clé invalide".into());
    }
    let raw = Zeroizing::new(std::mem::take(&mut request.key_data));
    if raw.trim().is_empty() || raw.len() > 65536 {
        return Err("Données de clé invalides ou trop volumineuses".into());
    }

    let (key_type, algorithm) = key_spec(&request.key_type, &request.algorithm, true)?;
    let material = if algorithm == "opaque" {
        raw
    } else {
        secure_vault_crypto::key_material::normalize_key_material(algorithm, &raw)
            .map_err(|_| "Format de clé invalide ou paire incohérente".to_string())?
    };

    // Import writes all fields with the same stable object binding.
    let encryption_key = crate::get_or_fetch_vault_key(&state, user_id).await?;

    let value = crate::sync_portable::SecretValue(
        serde_json::json!({"key_name":key_name_trimmed,"key_type":key_type,"key_data":material.as_str(),"algorithm":algorithm}),
    );
    let secure_key_id =
        crate::key_store::write(db, &encryption_key, user_id, &value.0, None).await?;

    // Log l'action
    let _ = db
        .log_action(user_id, "IMPORT", "key", Some(secure_key_id))
        .await;

    Ok(secure_key_id)
}

#[tauri::command]
pub async fn get_secure_keys(
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<Vec<SecureKey>, String> {
    get_secure_keys_service(state.inner(), context).await
}

pub(crate) async fn get_secure_keys_service(
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<Vec<SecureKey>, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    let user_id = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;

    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;

    let encryption_key = crate::get_or_fetch_vault_key(&state, user_id).await?;
    let root = crate::key_store::migrate(db, &encryption_key, user_id).await?;
    let keys = db
        .get_secure_keys(user_id)
        .await
        .map_err(|e| format!("Erreur récupération clés: {}", e))?;

    // Only authenticated metadata leaves Rust, never private key material.
    let mut decrypted_keys = Vec::new();
    for key in keys {
        decrypted_keys.push(crate::key_store::metadata(key, &root, &encryption_key)?);
    }

    Ok(decrypted_keys)
}

#[tauri::command]
pub async fn decrypt_key(
    id: i64,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<String, String> {
    decrypt_key_service(id, state.inner(), context).await
}

pub(crate) async fn decrypt_key_service(
    id: i64,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<String, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    let user_id = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;

    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;

    let encryption_key = crate::get_or_fetch_vault_key(&state, user_id).await?;
    let root = crate::key_store::migrate(db, &encryption_key, user_id).await?;
    // Récupérer la clé depuis la base
    let key = db
        .get_secure_key_by_id(id, user_id)
        .await
        .map_err(|e| format!("Erreur récupération clé: {}", e))?;

    let decrypted_key =
        crate::key_store::decrypt(&key, &root, "key_data", &encryption_key)?.to_string();

    #[cfg(debug_assertions)]
    debug_log!("🔓 Clé {} déchiffrée pour utilisateur {}", id, user_id);

    Ok(decrypted_key)
}

#[tauri::command]
pub async fn delete_secure_key(
    id: i64,
    state: State<'_, AppState>,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    delete_secure_key_service(id, state.inner(), context).await
}

pub(crate) async fn delete_secure_key_service(
    id: i64,
    state: &crate::AppState,
    context: crate::vault::VaultContext,
) -> Result<bool, String> {
    let _lifecycle = crate::vault::access(&state, &context).await?;
    if get_security_monitor().is_readonly().await {
        return Err("🚨 Système en mode lecture seule (protection ransomware)".to_string());
    }
    let user_id = state
        .current_user_id
        .lock()
        .await
        .ok_or("Non authentifié")?;

    let db_guard = state.db.lock().await;
    let db = db_guard.as_ref().ok_or("Base de données non initialisée")?;

    let deleted = db
        .delete_secure_key(id, user_id)
        .await
        .map_err(|e| format!("Erreur suppression clé: {}", e))?;

    // Log l'action
    let _ = db.log_action(user_id, "DELETE", "key", Some(id)).await;

    Ok(deleted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_display_name_cannot_break_the_export_separator() {
        let (material, _) =
            generate_key_material("deploy|||production", "ssh", "ssh-ed25519").unwrap();
        assert!(secure_vault_crypto::key_material::normalize_key_material(
            "ssh-ed25519",
            &material
        )
        .is_ok());
    }

    #[test]
    fn unsupported_key_type_algorithm_is_rejected() {
        for (kind, algorithm) in [
            ("ssh", "RSA-4096"),
            ("api", "ML-KEM-768"),
            ("encryption", "Ed25519"),
            ("gpg", "RSA-4096"),
            ("unknown", "AES-256-GCM"),
        ] {
            assert!(
                generate_key_material("test", kind, algorithm).is_err(),
                "accepted {kind}/{algorithm}"
            );
        }
    }

    #[test]
    fn ssh_export_accepted_by_independent_parser() {
        let (material, _) =
            generate_key_material("interop synthétique", "ssh", "ssh-ed25519").unwrap();
        let (private, public) = material.split_once("|||").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("synthetic-key");
        std::fs::write(&path, private).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let output = std::process::Command::new("ssh-keygen")
            .args(["-y", "-P", "", "-f"])
            .arg(&path)
            .output()
            .expect("OpenSSH ssh-keygen is required for this interoperability test");
        assert!(
            output.status.success(),
            "ssh-keygen rejected the exported private key: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let derived = String::from_utf8(output.stdout).unwrap();
        assert_eq!(
            derived.split_whitespace().take(2).collect::<Vec<_>>(),
            public.split_whitespace().take(2).collect::<Vec<_>>()
        );
    }

    #[test]
    fn independent_ssh_import_accepts_private_only_and_refuses_encrypted_keys() {
        let dir = tempfile::tempdir().unwrap();
        for (filename, passphrase) in [("plain", ""), ("encrypted", "synthetic passphrase")] {
            let path = dir.path().join(filename);
            let output = std::process::Command::new("ssh-keygen")
                .args([
                    "-q",
                    "-t",
                    "ed25519",
                    "-N",
                    passphrase,
                    "-C",
                    "synthetic",
                    "-f",
                ])
                .arg(&path)
                .output()
                .expect("OpenSSH ssh-keygen is required for this interoperability test");
            assert!(
                output.status.success(),
                "ssh-keygen fixture generation failed"
            );
            let private = Zeroizing::new(std::fs::read_to_string(&path).unwrap());
            let normalized =
                secure_vault_crypto::key_material::normalize_key_material("ssh-ed25519", &private);
            if passphrase.is_empty() {
                let material = normalized.unwrap();
                let public = std::fs::read_to_string(path.with_extension("pub")).unwrap();
                assert_eq!(material.split_once("|||").unwrap().1, public.trim_end());
            } else {
                assert!(normalized.is_err());
            }
        }
    }

    #[test]
    fn generates_authentic_openssh_ed25519_keypair() {
        let (material, algo) = generate_key_material("prod-deploy", "ssh", "ssh-ed25519").unwrap();
        assert_eq!(algo, "ssh-ed25519");
        let (priv_part, pub_part) = material
            .split_once("|||")
            .expect("must contain private|||public");
        assert!(priv_part.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
        assert!(priv_part.ends_with("\n-----END OPENSSH PRIVATE KEY-----\n"));
        assert!(pub_part.starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"));
        assert!(pub_part.ends_with(" prod-deploy"));
    }

    #[test]
    fn generates_authentic_post_quantum_ml_dsa_65_and_ml_kem_768_keys() {
        let (dsa_mat, dsa_algo) = generate_key_material("pq-sign", "gpg", "ML-DSA-65").unwrap();
        assert_eq!(dsa_algo, "ML-DSA-65");
        let (dsa_priv, dsa_pub) = dsa_mat.split_once("|||").unwrap();
        assert!(dsa_priv.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        assert!(dsa_pub.starts_with("-----BEGIN PUBLIC KEY-----\n"));

        let (kem_mat, kem_algo) =
            generate_key_material("pq-kem", "encryption", "ML-KEM-768").unwrap();
        assert_eq!(kem_algo, "ML-KEM-768");
        let (kem_priv, kem_pub) = kem_mat.split_once("|||").unwrap();
        assert!(kem_priv.starts_with("-----BEGIN ML-KEM-768 PRIVATE KEY-----\n"));
        assert!(kem_pub.starts_with("-----BEGIN ML-KEM-768 PUBLIC KEY-----\n"));
    }

    #[test]
    fn generates_authentic_x25519_and_ed25519_keypairs() {
        let (x_mat, x_algo) = generate_key_material("dh-peer", "encryption", "X25519").unwrap();
        assert_eq!(x_algo, "X25519");
        assert!(x_mat.contains("-----BEGIN X25519 PRIVATE KEY-----"));
        assert!(x_mat.contains("|||-----BEGIN X25519 PUBLIC KEY-----"));

        let (ed_mat, ed_algo) = generate_key_material("gpg-sign", "gpg", "Ed25519").unwrap();
        assert_eq!(ed_algo, "Ed25519");
        assert!(ed_mat.contains("-----BEGIN ED25519 PRIVATE KEY-----"));
        assert!(ed_mat.contains("|||-----BEGIN ED25519 PUBLIC KEY-----"));
    }
}
