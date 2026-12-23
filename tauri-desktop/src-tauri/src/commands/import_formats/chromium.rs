use super::{Fields, Lookup};

pub(super) fn map(get: Lookup<'_>) -> Fields {
    (
        get("name").unwrap_or_default(),
        get("username"),
        get("password").unwrap_or_default(),
        get("url"),
        get("note").or_else(|| get("notes")),
        None,
    )
}
