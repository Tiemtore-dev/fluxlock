use super::{Fields, Lookup};

pub(super) fn map(get: Lookup<'_>) -> Fields {
    (
        get("title").unwrap_or_default(),
        get("username"),
        get("password").unwrap_or_default(),
        get("website").or_else(|| get("url")),
        get("notes").or_else(|| get("notesplain")),
        get("category")
            .or_else(|| get("tags"))
            .or_else(|| get("type")),
    )
}

use super::super::import_json::{append, list, text};
use serde_json::Value;
use zeroize::Zeroizing;

pub(in crate::commands) fn json<W: std::io::Write>(
    accounts: &[Value],
    writer: &mut csv::Writer<W>,
    warnings: &mut Vec<String>,
    paths: &mut Vec<Vec<String>>,
) -> Result<(), String> {
    let mut index = 0;
    for account in accounts {
        for vault in list(&account["vaults"]) {
            let name = text(&vault["attrs"]["name"]);
            if !name.is_empty() {
                paths.push(vec![name.to_owned()]);
            }
            for item in list(&vault["items"]) {
                index += 1;
                let kind = match text(&item["categoryUuid"]) {
                    "001" => "login",
                    "003" => "note",
                    _ => "incompatible",
                };
                let overview = &item["overview"];
                let details = &item["details"];
                let field = |name: &str| {
                    list(&details["loginFields"])
                        .iter()
                        .find(|f| f["designation"].as_str() == Some(name))
                        .map(|f| text(&f["value"]))
                        .unwrap_or_default()
                };
                let mut custom = Zeroizing::new(String::new());
                let mut otp = "";
                for section in list(&details["sections"]) {
                    for f in list(&section["fields"]) {
                        let value = &f["value"];
                        if let Some(secret) = value["totp"].as_str() {
                            otp = secret;
                        } else {
                            append(&mut custom, text(&f["title"]), value);
                        }
                    }
                }
                let mut notes = Zeroizing::new(text(&details["notesPlain"]).to_owned());
                append(&mut notes, "Tags", &overview["tags"]);
                let urls = list(&overview["urls"]);
                if urls.len() > 1 {
                    let extra = crate::sync_portable::SecretValue(Value::Array(urls[1..].to_vec()));
                    append(&mut notes, "Autres URI", &extra.0);
                }
                if !details["documentAttributes"].is_null() {
                    warnings.push(format!(
                        "Entrée {index} : document externe à importer séparément"
                    ));
                }
                if !list(&details["passwordHistory"]).is_empty() {
                    warnings.push(format!(
                        "Entrée {index} : historique de mots de passe non importé"
                    ));
                }
                writer
                    .write_record([
                        text(&vault["attrs"]["name"]),
                        kind,
                        text(&overview["title"]),
                        notes.as_str(),
                        custom.as_str(),
                        urls.first().map(|u| text(&u["url"])).unwrap_or_default(),
                        field("username"),
                        field("password"),
                        otp,
                        &Zeroizing::new(
                            serde_json::to_string(
                                &[text(&vault["attrs"]["name"])]
                                    .into_iter()
                                    .filter(|name| !name.is_empty())
                                    .collect::<Vec<_>>(),
                            )
                            .map_err(|_| "Dossier invalide")?,
                        ),
                    ])
                    .map_err(|_| "Conversion impossible")?;
            }
        }
    }

    Ok(())
}
