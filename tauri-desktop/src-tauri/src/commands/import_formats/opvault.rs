//! Read a ZIP containing an OPVault directory without executing its JavaScript.
use super::super::import_json::{encode_csv, list, text, write_header, ArchiveFile, Converted};
use aes::cipher::{block_padding::NoPadding, BlockDecryptMut, KeyIvInit};
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::{hmac, pbkdf2};
use serde_json::Value;
use sha2::{Digest, Sha512};
use std::{collections::HashMap, num::NonZeroU32};
use zeroize::Zeroizing;

type Member = (String, Zeroizing<Vec<u8>>);
const INVALID: &str = "OPVault altéré, incomplet ou mot de passe incorrect";

fn json(bytes: &[u8]) -> Result<crate::sync_portable::SecretValue, String> {
    serde_json::from_slice(bytes)
        .map(crate::sync_portable::SecretValue)
        .map_err(|_| INVALID.into())
}
fn wrapped(
    bytes: &[u8],
    prefix: &str,
    suffix: &str,
) -> Result<crate::sync_portable::SecretValue, String> {
    let value = std::str::from_utf8(bytes).map_err(|_| INVALID)?.trim();
    json(
        value
            .strip_prefix(prefix)
            .and_then(|v| v.strip_suffix(suffix))
            .ok_or(INVALID)?
            .as_bytes(),
    )
}
fn verify(data: &[u8], key: &[u8]) -> Result<(), String> {
    let (body, mac) = data.split_at(data.len().checked_sub(32).ok_or(INVALID)?);
    hmac::verify(&hmac::Key::new(hmac::HMAC_SHA256, &key[32..]), body, mac)
        .map_err(|_| INVALID.into())
}
fn verify_item(item: &Value, overview_key: &[u8]) -> Result<(), String> {
    let expected = decode(&item["hmac"])?;
    let object = item.as_object().ok_or(INVALID)?;
    let mut members = object
        .iter()
        .filter(|(key, _)| key.as_str() != "hmac")
        .collect::<Vec<_>>();
    members.sort_unstable_by(|a, b| a.0.cmp(b.0));
    let key = hmac::Key::new(hmac::HMAC_SHA256, &overview_key[32..]);
    let mut ctx = hmac::Context::with_key(&key);
    for (name, value) in members {
        ctx.update(name.as_bytes());
        match value {
            Value::String(v) => ctx.update(v.as_bytes()),
            Value::Number(v) => ctx.update(v.to_string().as_bytes()),
            Value::Bool(v) => ctx.update(if *v { b"1" } else { b"0" }),
            _ => return Err(INVALID.into()),
        }
    }
    use subtle::ConstantTimeEq;
    if !bool::from(ctx.sign().as_ref().ct_eq(expected.as_slice())) {
        return Err(INVALID.into());
    }
    Ok(())
}
fn cbc(cipher: &[u8], iv: &[u8], key: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut data = Zeroizing::new(cipher.to_vec());
    cbc::Decryptor::<aes::Aes256>::new_from_slices(&key[..32], iv)
        .map_err(|_| INVALID)?
        .decrypt_padded_mut::<NoPadding>(&mut data)
        .map_err(|_| INVALID)?;
    Ok(data)
}
fn opdata(data: &[u8], key: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if data.len() < 80 || !data.starts_with(b"opdata01") {
        return Err(INVALID.into());
    }
    let size = usize::try_from(u64::from_le_bytes(
        data[8..16].try_into().map_err(|_| INVALID)?,
    ))
    .map_err(|_| INVALID)?;
    let ciphertext = &data[32..data.len() - 32];
    if ciphertext.len() % 16 != 0 || size >= ciphertext.len() || ciphertext.len() - size > 16 {
        return Err(INVALID.into());
    }
    verify(data, key)?;
    let plain = cbc(ciphertext, &data[16..32], key)?;
    Ok(Zeroizing::new(plain[plain.len() - size..].to_vec()))
}
fn decode(value: &Value) -> Result<Zeroizing<Vec<u8>>, String> {
    STANDARD
        .decode(value.as_str().ok_or(INVALID)?)
        .map(Zeroizing::new)
        .map_err(|_| INVALID.into())
}
fn data_json(value: &Value, key: &[u8]) -> Result<crate::sync_portable::SecretValue, String> {
    json(&opdata(&decode(value)?, key)?)
}
fn attach(
    bytes: &[u8],
    item_key: &[u8],
    overview_key: &[u8],
    file_name: &str,
) -> Result<(String, Zeroizing<Vec<u8>>), String> {
    if bytes.len() < 16 || !bytes.starts_with(b"OPCLDAT") || !matches!(bytes[7], 1 | 2) {
        return Err(INVALID.into());
    }
    let metadata_len = u16::from_le_bytes(bytes[8..10].try_into().map_err(|_| INVALID)?) as usize;
    let icon_len = u32::from_le_bytes(bytes[12..16].try_into().map_err(|_| INVALID)?) as usize;
    let metadata_end = 16 + metadata_len;
    let icon_end = metadata_end
        .checked_add(icon_len)
        .filter(|&n| n <= bytes.len())
        .ok_or(INVALID)?;
    let metadata = json(&bytes[16..metadata_end])?;
    let expected = format!(
        "{}_{}.attachment",
        text(&metadata.0["itemUUID"]),
        text(&metadata.0["uuid"])
    );
    if file_name != expected {
        return Err(INVALID.into());
    }
    if metadata.0["trashed"].as_bool() == Some(true) {
        return Err("Pièce jointe OPVault supprimée".into());
    }
    if icon_len > 0 {
        opdata(&bytes[metadata_end..icon_end], item_key)?;
    }
    let overview = data_json(&metadata.0["overview"], overview_key)?;
    let name = text(&overview.0["filename"]);
    if !crate::commands::files::valid_export_name(name) {
        return Err(INVALID.into());
    }
    Ok((name.to_owned(), opdata(&bytes[icon_end..], item_key)?))
}

pub(in crate::commands) fn convert(
    entries: &[Member],
    password: &str,
) -> Result<Converted, String> {
    let profiles: Vec<_> = entries
        .iter()
        .filter(|(name, _)| name == "default/profile.js" || name.ends_with("/default/profile.js"))
        .collect();
    if profiles.len() != 1 {
        return Err("Un seul profil OPVault default est attendu".into());
    }
    let (profile_path, profile_bytes) = profiles[0];
    let prefix = profile_path.strip_suffix("profile.js").ok_or(INVALID)?;
    let profile = wrapped(profile_bytes, "var profile=", ";")?;
    let source = &profile.0;
    let rounds = source["iterations"]
        .as_u64()
        .filter(|&n| n > 0 && n <= 5_000_000)
        .ok_or(INVALID)? as u32;
    let salt = decode(&source["salt"])?;
    if !(8..=128).contains(&salt.len()) {
        return Err(INVALID.into());
    }
    let mut derived = Zeroizing::new([0; 64]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA512,
        NonZeroU32::new(rounds).ok_or(INVALID)?,
        &salt,
        password.as_bytes(),
        &mut *derived,
    );
    let master = Zeroizing::new(<[u8; 64]>::from(Sha512::digest(&*opdata(
        &decode(&source["masterKey"])?,
        &*derived,
    )?)));
    let overview = Zeroizing::new(<[u8; 64]>::from(Sha512::digest(&*opdata(
        &decode(&source["overviewKey"])?,
        &*derived,
    )?)));
    let mut folders = Zeroizing::new(Vec::new());
    let mut folder_names = HashMap::new();
    if let Some((_, bytes)) = entries
        .iter()
        .find(|(n, _)| n == &format!("{prefix}folders.js"))
    {
        let data = wrapped(bytes, "loadFolders(", ");")?;
        for (id, value) in data.0.as_object().ok_or(INVALID)? {
            let clear = data_json(&value["overview"], &*overview)?;
            let title = text(&clear.0["title"]);
            if !title.is_empty() {
                folder_names.insert(id.clone(), title.to_owned());
                folders.push(vec![title.to_owned()]);
            }
        }
    }
    let mut output = Zeroizing::new(Vec::new());
    let mut writer = csv::Writer::from_writer(&mut *output);
    write_header(&mut writer)?;
    let mut files = Vec::new();
    let mut warnings = Vec::new();
    let mut row = 0usize;
    let mut seen = std::collections::HashSet::new();
    for (name, bytes) in entries {
        let Some(band) = name.strip_prefix(prefix) else {
            continue;
        };
        if !band.starts_with("band_") || !band.ends_with(".js") {
            continue;
        }
        let data = wrapped(bytes, "ld(", ");")?;
        for (id, item) in data.0.as_object().ok_or(INVALID)? {
            if id != text(&item["uuid"]) || !seen.insert(id.clone()) || seen.len() > 10_000 {
                return Err(INVALID.into());
            }
            verify_item(item, &*overview)?;
            if item["trashed"].as_bool() == Some(true) {
                warnings.push("Entrée OPVault supprimée ignorée".into());
                continue;
            }
            let key = decode(&item["k"])?;
            if key.len() != 112 {
                return Err(INVALID.into());
            }
            verify(&key, &*master)?;
            let item_key = cbc(&key[16..80], &key[..16], &*master)?;
            let d = data_json(&item["d"], &item_key)?;
            let o = data_json(&item["o"], &*overview)?;
            let details = &d.0;
            let summary = &o.0;
            let field = |designation: &str| {
                list(&details["fields"])
                    .iter()
                    .find(|f| text(&f["designation"]) == designation)
                    .map(|f| text(&f["value"]))
                    .unwrap_or("")
            };
            let pw = if field("password").is_empty() {
                text(&details["password"])
            } else {
                field("password")
            };
            let kind = match text(&item["category"]) {
                "001" | "005" if !pw.is_empty() => "login",
                "003" => "note",
                _ => "incompatible",
            };
            let mut fields = Zeroizing::new(String::new());
            let mut otp = "";
            for section in list(&details["sections"]) {
                for f in list(&section["fields"]) {
                    let value = &f["v"];
                    if text(value).starts_with("otpauth://") {
                        otp = text(value);
                    } else {
                        super::super::import_json::append(&mut fields, text(&f["t"]), value);
                    }
                }
            }
            super::super::import_json::append(&mut fields, "Autres URL", &summary["URLs"]);
            let folder = folder_names
                .get(text(&item["folder"]).trim())
                .map(String::as_str)
                .unwrap_or("");
            let path = if folder.is_empty() {
                vec![]
            } else {
                vec![folder.to_owned()]
            };
            let path_json = Zeroizing::new(serde_json::to_string(&path).map_err(|_| INVALID)?);
            writer
                .write_record([
                    folder,
                    kind,
                    text(&summary["title"]),
                    text(&details["notesPlain"]),
                    fields.as_str(),
                    text(&summary["url"]),
                    field("username"),
                    pw,
                    otp,
                    path_json.as_str(),
                ])
                .map_err(|_| INVALID)?;
            for (attachment_name, attachment_bytes) in entries.iter().filter(|(n, _)| {
                n.strip_prefix(prefix)
                    .is_some_and(|n| n.starts_with(&format!("{id}_")) && n.ends_with(".attachment"))
            }) {
                let file_name = attachment_name.strip_prefix(prefix).ok_or(INVALID)?;
                let (name, bytes) = attach(attachment_bytes, &item_key, &*overview, file_name)?;
                files.push(ArchiveFile {
                    owner_row: Some(row),
                    name,
                    folders: path.clone(),
                    bytes,
                });
            }
            row += 1;
        }
    }
    writer.flush().map_err(|_| INVALID)?;
    drop(writer);
    Ok(Converted {
        csv: encode_csv(output)?,
        label: "1Password OPVault",
        warnings,
        folders,
        files,
    })
}
