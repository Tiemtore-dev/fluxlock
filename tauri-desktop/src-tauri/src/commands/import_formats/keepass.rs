use super::{generic, Fields, Lookup};

pub(super) fn map(get: Lookup<'_>) -> Fields {
    generic::map(get)
}

pub(super) fn folder(get: Lookup<'_>) -> Option<String> {
    get("group").or_else(|| get("folder"))
}

use super::super::import_json::{encode_csv, write_header, ArchiveFile, Converted};
use keepass::{Database, DatabaseKey};
use zeroize::Zeroizing;

pub(in crate::commands) fn kdbx(
    bytes: &[u8],
    password: Option<&str>,
    keyfile: Option<&[u8]>,
) -> Result<Converted, String> {
    let mut key = DatabaseKey::new();
    if let Some(password) = password {
        key = key.with_password(password);
    }
    if let Some(file) = keyfile {
        if file.len() > 1024 * 1024 {
            return Err("Fichier-clé KeePass trop volumineux".into());
        }
        key = key
            .with_keyfile(&mut std::io::Cursor::new(file))
            .map_err(|_| "Fichier-clé KeePass invalide")?;
    }
    let db = Database::parse(bytes, key)
        .map_err(|_| "Base KDBX incompatible, altérée, trop volumineuse ou clé incorrecte")?;
    let mut output = Zeroizing::new(Vec::new());
    let mut writer = csv::Writer::from_writer(&mut *output);
    write_header(&mut writer)?;
    let mut warnings = Vec::new();
    let mut folders = Zeroizing::new(Vec::new());
    let mut files = Vec::new();
    let mut bytes_total = 0usize;
    let mut row = 0usize;
    let mut pending = vec![(db.root().id(), Vec::<String>::new())];
    while let Some((group_id, mut path)) = pending.pop() {
        let group = db.group(group_id).ok_or("Groupe KeePass absent")?;
        if !group.name.is_empty() {
            path.push(group.name.clone());
        }
        if path.len() > 32 || folders.len() >= 10_000 {
            return Err("Arborescence KeePass trop volumineuse".into());
        }
        if !path.is_empty() {
            folders.push(path.clone());
        }
        let path_json =
            Zeroizing::new(serde_json::to_string(&path).map_err(|_| "Chemin invalide")?);
        let category = path.join("/");
        for entry in group.entries() {
            row += 1;
            if row > 10_000 {
                return Err("Trop d’entrées KeePass".into());
            }
            let password = entry.get_password().unwrap_or_default();
            let kind = if password.is_empty() { "note" } else { "login" };
            let mut notes = Zeroizing::new(entry.get("Notes").unwrap_or_default().to_owned());
            if kind == "note" {
                for (label, value) in [
                    ("Identifiant", entry.get_username()),
                    ("URL", entry.get_url()),
                ] {
                    if let Some(value) = value {
                        notes.push_str(&format!("\n{label} : {value}"));
                    }
                }
            }
            let mut fields = Zeroizing::new(String::new());
            let mut names = entry.fields.keys().collect::<Vec<_>>();
            names.sort();
            for name in names {
                if matches!(
                    name.as_str(),
                    "Title" | "UserName" | "Password" | "URL" | "Notes" | "otp"
                ) {
                    continue;
                }
                if let Some(value) = entry.get(name) {
                    fields.push_str(&format!("\n{name} : {value}"));
                }
            }
            if !entry.tags.is_empty() {
                fields.push_str(&format!("\nTags : {}", entry.tags.join(", ")));
            }
            if entry.history.is_some() {
                warnings.push(format!("Entrée {row} : historique KeePass non importé"));
            }
            for (name, attachment) in entry.attachments_named() {
                let data: &[u8] = attachment.get();
                bytes_total = bytes_total
                    .checked_add(data.len())
                    .ok_or("Fichiers trop volumineux")?;
                if bytes_total > 64 * 1024 * 1024 || files.len() >= 10_000 {
                    return Err("Pièces jointes KeePass trop volumineuses".into());
                }
                if !crate::commands::files::valid_export_name(name) {
                    warnings.push(format!("Entrée {row} : nom de pièce jointe incompatible"));
                    continue;
                }
                files.push(ArchiveFile {
                    owner_row: Some(row - 1),
                    name: name.to_owned(),
                    folders: path.clone(),
                    bytes: Zeroizing::new(data.to_vec()),
                });
                notes.push_str(&format!("\nPièce jointe importée : {name}"));
            }
            writer
                .write_record([
                    category.as_str(),
                    kind,
                    entry.get_title().unwrap_or("Entrée KeePass"),
                    notes.as_str(),
                    fields.as_str(),
                    entry.get_url().unwrap_or_default(),
                    entry.get_username().unwrap_or_default(),
                    password,
                    entry.get_raw_otp_value().unwrap_or_default(),
                    path_json.as_str(),
                ])
                .map_err(|_| "Conversion KeePass impossible")?;
        }
        pending.extend(
            group
                .groups()
                .map(|child| (child.id(), path.clone()))
                .collect::<Vec<_>>(),
        );
    }
    writer
        .flush()
        .map_err(|_| "Conversion KeePass impossible")?;
    drop(writer);
    Ok(Converted {
        csv: encode_csv(output)?,
        label: "KeePass KDBX",
        warnings,
        folders,
        files,
    })
}
