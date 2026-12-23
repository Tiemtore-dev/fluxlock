use super::{generic, Fields, Lookup};

pub(super) fn map(get: Lookup<'_>) -> Fields {
    generic::map(get)
}

pub(super) fn folder(_get: Lookup<'_>) -> Option<String> {
    None
}
