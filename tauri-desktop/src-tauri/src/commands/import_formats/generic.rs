use super::{Fields, Lookup};

pub(super) fn map(get: Lookup<'_>) -> Fields {
    let title = get("title")
        .or_else(|| get("name"))
        .or_else(|| get("service"))
        .or_else(|| get("site"))
        .or_else(|| get("account"))
        .unwrap_or_default();
    let username = get("username")
        .or_else(|| get("login"))
        .or_else(|| get("email"))
        .or_else(|| get("user"))
        .or_else(|| get("login name"));
    let password = get("password").or_else(|| get("pass")).unwrap_or_default();
    let url = get("url")
        .or_else(|| get("uri"))
        .or_else(|| get("website"))
        .or_else(|| get("web site"));
    let notes = get("notes")
        .or_else(|| get("note"))
        .or_else(|| get("comment"))
        .or_else(|| get("comments"));
    let category = get("category")
        .or_else(|| get("folder"))
        .or_else(|| get("group"))
        .or_else(|| get("vault"))
        .or_else(|| get("tags"));
    (title, username, password, url, notes, category)
}
