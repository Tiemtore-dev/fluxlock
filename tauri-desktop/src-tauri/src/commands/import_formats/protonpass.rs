use super::{generic, Fields, Lookup};

pub(super) fn map(get: Lookup<'_>) -> Fields {
    generic::map(get)
}

pub(super) fn folder(get: Lookup<'_>) -> Option<String> {
    get("vault").or_else(|| get("folder"))
}

use super::super::import_json::{append, list, text};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use zeroize::Zeroizing;

fn path_for(
    vault_name: &str,
    folders: &HashMap<&str, &Value>,
    id: Option<&str>,
) -> Result<Vec<String>, String> {
    let mut path = Vec::new();
    let mut parent = id;
    let mut seen = HashSet::new();
    while let Some(id) = parent {
        if !seen.insert(id) || path.len() >= 31 {
            return Err("Hiérarchie Proton Pass cyclique ou trop profonde".into());
        }
        let folder = folders.get(id).ok_or("Dossier Proton Pass absent")?;
        path.push(text(&folder["name"]).to_owned());
        parent = folder["parentFolderId"].as_str();
    }
    path.push(vault_name.to_owned());
    path.reverse();
    Ok(path)
}

pub(in crate::commands) fn json<W: std::io::Write>(
    vaults: &serde_json::Map<String, Value>,
    writer: &mut csv::Writer<W>,
    warnings: &mut Vec<String>,
    paths: &mut Vec<Vec<String>>,
) -> Result<(), String> {
    let mut index = 0usize;
    for vault in vaults.values() {
        let vault_name = text(&vault["name"]);
        if vault_name.is_empty() {
            return Err("Nom de coffre Proton Pass absent".into());
        }
        paths.push(vec![vault_name.to_owned()]);
        let folders: HashMap<&str, &Value> = list(&vault["folders"])
            .iter()
            .filter_map(|f| f["folderId"].as_str().map(|id| (id, f)))
            .collect();
        if folders.len() != list(&vault["folders"]).len() {
            return Err("Identifiants de dossier Proton Pass invalides".into());
        }
        for id in folders.keys() {
            paths.push(path_for(vault_name, &folders, Some(id))?);
        }
        for item in list(&vault["items"]) {
            index += 1;
            if index > 10_000 {
                return Err("Trop d’entrées Proton Pass".into());
            }
            let data = &item["data"];
            let meta = &data["metadata"];
            let content = &data["content"];
            let kind = match text(&data["type"]) {
                "login" => "login",
                "note" => "note",
                _ => "incompatible",
            };
            let path = path_for(vault_name, &folders, item["folderId"].as_str())?;
            let path_json =
                Zeroizing::new(serde_json::to_string(&path).map_err(|_| "Dossier invalide")?);
            let mut notes = Zeroizing::new(text(&meta["note"]).to_owned());
            let mut fields = Zeroizing::new(String::new());
            append(&mut fields, "Champs supplémentaires", &data["extraFields"]);
            append(&mut fields, "Sections", &content["sections"]);
            append(&mut fields, "Tags", &meta["tags"]);
            let username = ["itemUsername", "itemEmail", "username"]
                .into_iter()
                .find_map(|key| content[key].as_str().filter(|s| !s.is_empty()))
                .unwrap_or_default();
            if !text(&content["itemEmail"]).is_empty() && text(&content["itemEmail"]) != username {
                append(&mut fields, "E-mail", &content["itemEmail"]);
            }
            let urls = list(&content["autofillUrls"]);
            let url = urls
                .first()
                .map(|u| text(&u["url"]))
                .filter(|s| !s.is_empty())
                .or_else(|| list(&content["urls"]).first().map(text))
                .unwrap_or_default();
            append(
                &mut notes,
                "URI et modes d’autoremplissage",
                &content["autofillUrls"],
            );
            if urls.is_empty() && list(&content["urls"]).len() > 1 {
                append(&mut notes, "Autres URI", &content["urls"]);
            }
            if !list(&content["passkeys"]).is_empty() {
                warnings.push(format!("Entrée {index} : passkeys non importées"));
            }
            if !list(&item["files"]).is_empty() {
                append(&mut notes, "Fichiers source", &item["files"]);
            }
            writer
                .write_record([
                    path.join("/").as_str(),
                    kind,
                    text(&meta["name"]),
                    notes.as_str(),
                    fields.as_str(),
                    url,
                    username,
                    text(&content["password"]),
                    text(&content["totpUri"]),
                    path_json.as_str(),
                ])
                .map_err(|_| "Conversion Proton Pass impossible")?;
        }
    }
    Ok(())
}
