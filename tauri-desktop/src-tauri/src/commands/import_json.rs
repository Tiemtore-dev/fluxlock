//! Adapters for documented plaintext structured exports. The ingestion and
//! duplicate decisions use the same encrypted storage path as CSV imports.
use serde_json::Value;
use zeroize::Zeroizing;

pub(super) struct ArchiveFile {
    pub owner_row: Option<usize>,
    pub name: String,
    pub folders: Vec<String>,
    pub bytes: Zeroizing<Vec<u8>>,
}

pub(super) struct Converted {
    pub csv: Zeroizing<String>,
    pub label: &'static str,
    pub warnings: Vec<String>,
    pub folders: Zeroizing<Vec<Vec<String>>>,
    pub files: Vec<ArchiveFile>,
}

pub(super) fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}
pub(super) fn list(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}
pub(super) fn append(notes: &mut String, label: &str, value: &Value) {
    if !value.is_null() && value.as_array().is_none_or(|a| !a.is_empty()) {
        notes.push('\n');
        notes.push_str(label);
        notes.push_str(": ");
        notes.push_str(&Zeroizing::new(value.to_string()));
    }
}

pub(super) fn convert(input: &str) -> Result<Converted, String> {
    let document = crate::sync_portable::SecretValue(
        serde_json::from_str(input.trim_start_matches('\u{feff}'))
            .map_err(|_| "Export JSON invalide")?,
    );
    let root = &document.0;
    if root["encrypted"].as_bool() == Some(true) {
        return Err("Export Bitwarden chiffré : format non pris en charge directement".into());
    }
    let mut output = Zeroizing::new(Vec::new());
    let mut writer = csv::Writer::from_writer(&mut *output);
    write_header(&mut writer)?;
    let mut warnings = Vec::new();
    let mut folders = Zeroizing::new(Vec::new());
    let label;
    if let Some(items) = root["items"].as_array() {
        label = "Bitwarden JSON";
        super::import_formats::bitwarden::json(
            root,
            items,
            &mut writer,
            &mut warnings,
            &mut folders,
        )?;
    } else if let Some(accounts) = root["accounts"].as_array() {
        label = "1Password 1PUX (export.data)";
        super::import_formats::onepassword::json(
            accounts,
            &mut writer,
            &mut warnings,
            &mut folders,
        )?;
    } else if let Some(vaults) = root["vaults"].as_object() {
        label = "Proton Pass JSON";
        super::import_formats::protonpass::json(vaults, &mut writer, &mut warnings, &mut folders)?;
    } else {
        return Err("Structure JSON non reconnue. Formats pris en charge : Bitwarden JSON, Proton Pass JSON et 1PUX export.data".into());
    }
    writer.flush().map_err(|_| "Conversion impossible")?;
    drop(writer);
    if output.len() > 20 * 1024 * 1024 {
        return Err("Export converti trop volumineux".into());
    }
    let csv = Zeroizing::new(
        String::from_utf8(std::mem::take(&mut *output)).map_err(|_| "Conversion impossible")?,
    );
    Ok(Converted {
        csv,
        label,
        warnings,
        folders,
        files: Vec::new(),
    })
}

pub(super) fn write_header<W: std::io::Write>(writer: &mut csv::Writer<W>) -> Result<(), String> {
    writer
        .write_record([
            "folder",
            "type",
            "name",
            "notes",
            "fields",
            "login_uri",
            "login_username",
            "login_password",
            "login_totp",
            "folder_path_json",
        ])
        .map_err(|_| "Conversion impossible".into())
}

pub(super) fn encode_csv(output: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>, String> {
    if output.len() > 20 * 1024 * 1024 {
        return Err("Export converti trop volumineux".into());
    }
    let mut output = output;
    String::from_utf8(std::mem::take(&mut *output))
        .map(Zeroizing::new)
        .map_err(|_| "Conversion impossible".into())
}
