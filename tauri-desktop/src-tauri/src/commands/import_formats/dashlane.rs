use super::{generic, Fields, Lookup};

pub(super) fn map(get: Lookup<'_>) -> Fields {
    generic::map(get)
}

pub(super) fn folder(get: Lookup<'_>) -> Option<String> {
    get("category").or_else(|| get("folder"))
}

use super::super::import_json::{encode_csv, write_header, Converted};
use zeroize::Zeroizing;

pub(in crate::commands) fn archive(
    entries: &[(String, Zeroizing<Vec<u8>>)],
) -> Result<Converted, String> {
    let mut output = Zeroizing::new(Vec::new());
    let mut writer = csv::Writer::from_writer(&mut *output);
    write_header(&mut writer)?;
    let mut warnings = Vec::new();
    let mut row = 0usize;
    for (name, data) in entries {
        let name = name
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !name.ends_with(".csv") {
            continue;
        }
        let kind = if name == "credentials.csv" {
            "login"
        } else if matches!(
            name.as_str(),
            "securenotes.csv" | "secure_notes.csv" | "secure-notes.csv"
        ) {
            "note"
        } else {
            warnings.push(format!("Fichier Dashlane {name} : catégorie non convertie"));
            continue;
        };
        let mut reader = csv::ReaderBuilder::new()
            .trim(csv::Trim::Headers)
            .from_reader(data.as_slice());
        let header = reader
            .headers()
            .map_err(|_| "CSV Dashlane invalide")?
            .iter()
            .map(|s| s.trim_start_matches('\u{feff}').to_ascii_lowercase())
            .collect::<Vec<_>>();
        let mut unique = std::collections::HashSet::new();
        if !header.iter().all(|field| unique.insert(field)) {
            return Err("Colonnes Dashlane en double".into());
        }
        for record in reader.records() {
            let record = record.map_err(|_| "Ligne Dashlane invalide")?;
            row += 1;
            if row > 10_000 {
                return Err("Trop d’entrées Dashlane".into());
            }
            let get = |name: &str| {
                header
                    .iter()
                    .position(|h| h == name)
                    .and_then(|i| record.get(i))
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            };
            let (title, username, password, url, notes, category) = map(&get);
            let mut fields = Zeroizing::new(String::new());
            let otp = ["otp", "otpsecret", "otpurl", "totp", "otpauth"]
                .iter()
                .find_map(|name| get(name))
                .unwrap_or_default();
            for (column, value) in header.iter().zip(record.iter()) {
                if !value.is_empty()
                    && ![
                        "title",
                        "name",
                        "username",
                        "login",
                        "email",
                        "password",
                        "url",
                        "website",
                        "notes",
                        "note",
                        "category",
                        "folder",
                        "otp",
                        "otpsecret",
                        "otpurl",
                        "totp",
                        "otpauth",
                    ]
                    .contains(&column.as_str())
                {
                    fields.push_str(&format!("\n{column} : {value}"));
                }
            }
            let path = category.as_deref().unwrap_or_default();
            let path_json = Zeroizing::new(
                serde_json::to_string(
                    &path
                        .split('/')
                        .filter(|p| !p.is_empty())
                        .collect::<Vec<_>>(),
                )
                .map_err(|_| "Dossier invalide")?,
            );
            writer
                .write_record([
                    path,
                    kind,
                    &title,
                    notes.as_deref().unwrap_or_default(),
                    fields.as_str(),
                    url.as_deref().unwrap_or_default(),
                    username.as_deref().unwrap_or_default(),
                    &password,
                    &otp,
                    path_json.as_str(),
                ])
                .map_err(|_| "Conversion Dashlane impossible")?;
        }
    }
    writer
        .flush()
        .map_err(|_| "Conversion Dashlane impossible")?;
    drop(writer);
    Ok(Converted {
        csv: encode_csv(output)?,
        label: "Dashlane ZIP",
        warnings,
        folders: Zeroizing::new(Vec::new()),
        files: Vec::new(),
    })
}
