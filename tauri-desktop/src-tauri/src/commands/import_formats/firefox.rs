use super::{Fields, Lookup};

pub(super) fn map(get: Lookup<'_>) -> Fields {
    {
        let url = get("url");
        let title = match (url.as_deref(), get("httprealm")) {
            (Some(url), Some(realm)) => {
                format!("{} ({realm})", super::super::csv_io::title_from_url(url))
            }
            _ => String::new(),
        };
        (
            title,
            get("username"),
            get("password").unwrap_or_default(),
            url,
            None,
            None,
        )
    }
}
