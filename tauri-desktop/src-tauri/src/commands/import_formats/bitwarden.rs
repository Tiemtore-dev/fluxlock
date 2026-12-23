use super::{Fields, Lookup};

pub(super) fn map(get: Lookup<'_>) -> Fields {
    (
        get("name").unwrap_or_default(),
        get("login_username"),
        get("login_password").unwrap_or_default(),
        get("login_uri"),
        get("notes"),
        get("folder").or_else(|| get("collections")),
    )
}

use super::super::import_json::{append, list, text};
use serde_json::Value;
use zeroize::Zeroizing;

pub(in crate::commands) fn json<W: std::io::Write>(
    root: &Value,
    items: &[Value],
    writer: &mut csv::Writer<W>,
    warnings: &mut Vec<String>,
    paths: &mut Vec<Vec<String>>,
) -> Result<(), String> {
    for folder in list(&root["folders"]) {
        let name = text(&folder["name"]);
        if !name.is_empty() {
            paths.push(
                name.split('/')
                    .filter(|part| !part.is_empty())
                    .map(str::to_owned)
                    .collect(),
            );
        }
    }
    for (index, item) in items.iter().enumerate() {
        let kind = match item["type"].as_i64() {
            Some(1) => "login",
            Some(2) => "note",
            _ => "incompatible",
        };
        let folder = list(&root["folders"])
            .iter()
            .find(|f| f["id"] == item["folderId"])
            .map(|f| text(&f["name"]))
            .unwrap_or_default();
        let login = &item["login"];
        let urls = list(&login["uris"]);
        let url = urls.first().map(|u| text(&u["uri"])).unwrap_or_default();
        let mut notes = Zeroizing::new(text(&item["notes"]).to_owned());
        if urls.len() > 1 {
            let extra = crate::sync_portable::SecretValue(Value::Array(urls[1..].to_vec()));
            append(&mut notes, "Autres URI", &extra.0);
        }
        let mut fields = Zeroizing::new(String::new());
        for field in list(&item["fields"]) {
            append(&mut fields, text(&field["name"]), &field["value"]);
        }
        if !list(&login["fido2Credentials"]).is_empty() {
            warnings.push(format!("Entrée {} : passkeys non importées", index + 1));
        }
        if !list(&item["attachments"]).is_empty() {
            warnings.push(format!(
                "Entrée {} : pièces jointes non présentes dans cet import JSON",
                index + 1
            ));
        }
        if !list(&item["passwordHistory"]).is_empty() {
            warnings.push(format!(
                "Entrée {} : historique de mots de passe non importé",
                index + 1
            ));
        }
        writer
            .write_record([
                folder,
                kind,
                text(&item["name"]),
                notes.as_str(),
                fields.as_str(),
                url,
                text(&login["username"]),
                text(&login["password"]),
                text(&login["totp"]),
                &Zeroizing::new(
                    serde_json::to_string(
                        &folder
                            .split('/')
                            .filter(|part| !part.is_empty())
                            .collect::<Vec<_>>(),
                    )
                    .map_err(|_| "Dossier invalide")?,
                ),
            ])
            .map_err(|_| "Conversion impossible")?;
    }

    Ok(())
}
