//! Versioned field encryption. Catalog names and local numeric row IDs are not
//! cryptographic identities. Legacy decoding belongs only in explicit migrations.
use crate::secure_key::SecureKey;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rand::RngCore;
use secure_vault_crypto::crypto::cipher::{decrypt_with_aad, encrypt_with_aad, EncryptedBlob};
use sqlx::{Row, SqliteConnection, SqlitePool};
use zeroize::Zeroizing;

const PREFIX: &str = "v3:field:";
pub const MAX_FIELD_BYTES: usize = 65_536;

pub fn invalid() -> String {
    "Champ de document altéré, incompatible ou illisible".into()
}
fn canonical_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|id| {
        id.get_version_num() == 4
            && id.get_variant() == uuid::Variant::RFC4122
            && id.to_string() == value
    })
}

/// Atomic, idempotent schema migration. No error from ALTER is discarded.
pub async fn initialize_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("CREATE TABLE IF NOT EXISTS crypto_metadata (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, vault_crypto_id TEXT NOT NULL, identity_format INTEGER NOT NULL)")
        .execute(&mut *tx).await?;
    let columns = sqlx::query("PRAGMA table_info(identity_documents)")
        .fetch_all(&mut *tx)
        .await?;
    if !columns
        .iter()
        .any(|row| row.get::<String, _>("name") == "crypto_id")
    {
        sqlx::query("ALTER TABLE identity_documents ADD COLUMN crypto_id TEXT")
            .execute(&mut *tx)
            .await?;
    }
    let existing: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM crypto_metadata WHERE id=1)")
            .fetch_one(&mut *tx)
            .await?;
    if !existing {
        for table in ["passwords", "payment_cards", "secure_keys"] {
            let columns = sqlx::query(&format!("PRAGMA table_info({table})"))
                .fetch_all(&mut *tx)
                .await?;
            if columns
                .iter()
                .any(|r| r.get::<String, _>("name") == "crypto_id")
            {
                let modern: bool = sqlx::query_scalar(&format!(
                    "SELECT EXISTS(SELECT 1 FROM {table} WHERE crypto_id IS NOT NULL)"
                ))
                .fetch_one(&mut *tx)
                .await?;
                if modern {
                    return Err(sqlx::Error::Protocol(
                        "Identité cryptographique du coffre absente".into(),
                    ));
                }
            }
        }
        let modern: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM identity_documents WHERE crypto_id IS NOT NULL OR document_number LIKE 'v3:%') OR EXISTS(SELECT 1 FROM passwords WHERE password LIKE 'v3:%') OR EXISTS(SELECT 1 FROM payment_cards WHERE card_number LIKE 'v3:%') OR EXISTS(SELECT 1 FROM secure_keys WHERE key_name LIKE 'v3:%' OR key_data LIKE 'v3:%')")
            .fetch_one(&mut *tx).await?;
        if modern {
            return Err(sqlx::Error::Protocol(
                "Identité cryptographique du coffre absente".into(),
            ));
        }
        sqlx::query("INSERT INTO crypto_metadata(id,version,vault_crypto_id,identity_format) VALUES(1,3,?,2)")
            .bind(uuid::Uuid::new_v4().to_string()).execute(&mut *tx).await?;
    }
    metadata(&mut tx).await.map_err(sqlx::Error::Protocol)?;
    sqlx::query("CREATE UNIQUE INDEX IF NOT EXISTS identity_crypto_id ON identity_documents(crypto_id) WHERE crypto_id IS NOT NULL")
        .execute(&mut *tx).await?;
    tx.commit().await
}

pub async fn metadata(conn: &mut SqliteConnection) -> Result<(String, i64), String> {
    let (version, root, identity_format): (i64, String, i64) = sqlx::query_as(
        "SELECT version,vault_crypto_id,identity_format FROM crypto_metadata WHERE id=1 AND length(vault_crypto_id)=36",
    )
    .fetch_optional(conn)
    .await
    .map_err(|_| invalid())?
    .ok_or_else(invalid)?;
    if !matches!(version, 3 | 4 | 5 | 6)
        || !canonical_uuid(&root)
        || !matches!(identity_format, 2 | 3)
    {
        return Err(invalid());
    }
    Ok((root, identity_format))
}

pub struct Binding<'a> {
    pub vault: &'a str,
    pub object: &'a str,
    pub user: i64,
    pub table: &'a str,
}
impl Binding<'_> {
    fn context(&self, field: &str) -> Result<Vec<u8>, String> {
        let identifier = |s: &str| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        };
        if !canonical_uuid(self.vault)
            || !canonical_uuid(self.object)
            || self.user < 1
            || !identifier(self.table)
            || !identifier(field)
        {
            return Err(invalid());
        }
        serde_json::to_vec(&(
            "fluxlock/field/v3/hkdf-sha3-256/chacha20poly1305",
            self.vault,
            self.object,
            self.user,
            self.table,
            field,
        ))
        .map_err(|_| invalid())
    }
    pub fn encrypt(&self, value: &str, field: &str, key: &SecureKey) -> Result<String, String> {
        if value.len() > MAX_FIELD_BYTES {
            return Err(invalid());
        }
        let context = self.context(field)?;
        let mut salt = [0u8; 32];
        rand::rngs::OsRng
            .try_fill_bytes(&mut salt)
            .map_err(|_| invalid())?;
        let blob = key.use_key(|master| {
            let subkey = secure_vault_crypto::derive_key_hkdf(master, Some(&salt), &context, 32)
                .map_err(|_| invalid())?;
            let bytes: &[u8; 32] = subkey.expose_secret().try_into().map_err(|_| invalid())?;
            encrypt_with_aad(bytes, value.as_bytes(), &context).map_err(|_| invalid())
        })?;
        let mut bytes = Vec::with_capacity(32 + blob.serialized_len());
        bytes.extend_from_slice(&salt);
        bytes.extend_from_slice(&blob.to_bytes());
        Ok(format!("{PREFIX}{}", STANDARD.encode(bytes)))
    }
    pub fn decrypt(
        &self,
        cipher: &str,
        field: &str,
        key: &SecureKey,
    ) -> Result<Zeroizing<String>, String> {
        let context = self.context(field)?;
        let encoded = cipher
            .strip_prefix(PREFIX)
            .filter(|s| s.len() <= ((MAX_FIELD_BYTES + 60 + 2) / 3) * 4)
            .ok_or_else(invalid)?;
        let bytes = STANDARD.decode(encoded).map_err(|_| invalid())?;
        if bytes.len() < 60
            || bytes.len() > MAX_FIELD_BYTES + 60
            || STANDARD.encode(&bytes) != encoded
        {
            return Err(invalid());
        }
        let (salt, payload) = bytes.split_at(32);
        let blob = EncryptedBlob::from_bytes(payload).map_err(|_| invalid())?;
        let plain = key.use_key(|master| {
            let subkey = secure_vault_crypto::derive_key_hkdf(master, Some(salt), &context, 32)
                .map_err(|_| invalid())?;
            let bytes: &[u8; 32] = subkey.expose_secret().try_into().map_err(|_| invalid())?;
            decrypt_with_aad(bytes, &blob, &context).map_err(|_| invalid())
        })?;
        let text = std::str::from_utf8(&plain).map_err(|_| invalid())?;
        Ok(Zeroizing::new(text.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn object_fields_reject_every_context_substitution_and_unknown_format() {
        let key = SecureKey::new(vec![51; 32]);
        let other = SecureKey::new(vec![52; 32]);
        let vault = "00000000-0000-4000-8000-000000000001";
        let object = "00000000-0000-4000-8000-000000000002";
        let binding = Binding {
            vault,
            object,
            user: 1,
            table: "identity_documents",
        };
        let cipher = binding
            .encrypt("synthetic number", "document_number", &key)
            .unwrap();
        assert_eq!(
            binding
                .decrypt(&cipher, "document_number", &key)
                .unwrap()
                .as_str(),
            "synthetic number"
        );
        assert!(Binding {
            object: "00000000-0000-4000-8000-000000000003",
            ..binding
        }
        .decrypt(&cipher, "document_number", &key)
        .is_err());
        assert!(Binding {
            vault: "00000000-0000-4000-8000-000000000004",
            ..binding
        }
        .decrypt(&cipher, "document_number", &key)
        .is_err());
        assert!(Binding { user: 2, ..binding }
            .decrypt(&cipher, "document_number", &key)
            .is_err());
        assert!(Binding {
            table: "payment_cards",
            ..binding
        }
        .decrypt(&cipher, "document_number", &key)
        .is_err());
        assert!(binding.decrypt(&cipher, "title", &key).is_err());
        assert!(binding.decrypt(&cipher, "document_number", &other).is_err());
        for unknown in [
            cipher.replace("v3:", "v4:"),
            cipher.replace("v3:field:", "v2:aad:"),
            "v3:field:AAAA".into(),
        ] {
            assert!(binding.decrypt(&unknown, "document_number", &key).is_err());
        }
        let mut bytes = STANDARD
            .decode(cipher.strip_prefix(PREFIX).unwrap())
            .unwrap();
        bytes[0] ^= 1;
        assert!(binding
            .decrypt(
                &format!("{PREFIX}{}", STANDARD.encode(bytes)),
                "document_number",
                &key
            )
            .is_err());
        let empty = binding.encrypt("", "notes", &key).unwrap();
        assert_eq!(binding.decrypt(&empty, "notes", &key).unwrap().as_str(), "");
        assert!(binding
            .encrypt(&"x".repeat(MAX_FIELD_BYTES + 1), "notes", &key)
            .is_err());
    }
}
