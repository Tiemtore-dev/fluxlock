use super::{Fields, Lookup};

pub(super) fn map(get: Lookup<'_>) -> Fields {
    (
        get("title").unwrap_or_default(),
        get("username"),
        get("password").unwrap_or_default(),
        get("url"),
        get("notes"),
        get("category"),
    )
}
