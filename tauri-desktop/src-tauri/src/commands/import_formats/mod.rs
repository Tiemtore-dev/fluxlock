//! Provider-specific import adapters. Common validation, authentication and
//! publication remain in csv_io.
use super::csv_io::CsvFormat;

pub(super) mod bitwarden;
pub(super) mod bitwarden_encrypted;
mod chromium;
pub(super) mod dashlane;
mod firefox;
mod fluxlock;
mod generic;
pub(super) mod keepass;
mod keepassxc;
mod lastpass;
pub(super) mod onepassword;
pub(super) mod opvault;
pub(super) mod dash_encrypted;
pub(super) mod protonpass;
mod safari;

type Lookup<'a> = &'a dyn Fn(&str) -> Option<String>;
type Fields = (
    String,
    Option<String>,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
);

pub(super) fn map(format: &CsvFormat, get: Lookup<'_>) -> Fields {
    match format {
        CsvFormat::Chromium => chromium::map(get),
        CsvFormat::Firefox => firefox::map(get),
        CsvFormat::Bitwarden => bitwarden::map(get),
        CsvFormat::LastPass => lastpass::map(get),
        CsvFormat::OnePassword => onepassword::map(get),
        CsvFormat::FluXlock => fluxlock::map(get),
        CsvFormat::KeePass => keepass::map(get),
        CsvFormat::KeePassXC => keepassxc::map(get),
        CsvFormat::Dashlane => dashlane::map(get),
        CsvFormat::ProtonPass => protonpass::map(get),
        CsvFormat::Safari => safari::map(get),
        CsvFormat::Generic => generic::map(get),
    }
}

pub(super) fn folder(format: &CsvFormat, get: Lookup<'_>) -> Option<String> {
    match format {
        CsvFormat::Bitwarden | CsvFormat::FluXlock | CsvFormat::Generic => get("folder"),
        CsvFormat::LastPass => get("grouping"),
        CsvFormat::OnePassword => get("vault").or_else(|| get("folder")),
        CsvFormat::KeePass => keepass::folder(get),
        CsvFormat::KeePassXC => keepassxc::folder(get),
        CsvFormat::Dashlane => dashlane::folder(get),
        CsvFormat::ProtonPass => protonpass::folder(get),
        CsvFormat::Safari => safari::folder(get),
        CsvFormat::Chromium | CsvFormat::Firefox => None,
    }
}

pub(super) fn parts<'a>(format: &CsvFormat, path: &'a str) -> Vec<&'a str> {
    // KeePass generic CSV documents backslash group paths; KeePassXC
    // exports slash-separated paths. Bitwarden also uses slash nesting.
    if *format == CsvFormat::KeePass && path.contains('\\') {
        path.split('\\').filter(|part| !part.is_empty()).collect()
    } else {
        path.split('/').filter(|part| !part.is_empty()).collect()
    }
}
