# SQLx SQLite dependency security override

The Rust source is SQLx 0.7.4, upstream commit
`635dba5b2682033101a1271e9fb4bf2516c0b840`, directory `sqlx-sqlite`.
Registry archive SHA-256:
`b244ef0a8414da0bed4bb1910426e890b19e5e9bccc27ada6b797d05c55ae0aa`.
`UPSTREAM-SHA256.txt` records every packaged upstream file. The unmodified
`Cargo.toml.orig` and `.cargo_vcs_info.json` preserve upstream provenance.
Licenses were copied from the corresponding SQLx 0.7.4 distribution.

Only the normalized `Cargo.toml` dependency requirement changes:
`libsqlite3-sys = "0.27.0"` becomes `"=0.39.1"`. Features stay unchanged.
This bundles SQLite 3.54.1 instead of 3.44.0, including the fix for
[RUSTSEC-2026-0459](https://rustsec.org/advisories/RUSTSEC-2026-0459.html).
SQLite C source SHA3-256 matches the
[official release](https://www.sqlite.org/releaselog/3_54_1.html).

Rust 1.91.1 satisfies libsqlite3-sys 0.39.1's Rust 1.88 minimum. SQLx 0.9.1
requires Rust 1.94 and was not selected. The dependency override is maintained
locally; reconsider it when an upstream SQLx release supports a patched SQLite
and the project's toolchain. Replacing it requires native regression tests,
runtime SQLite version verification, Android build and lockfile review.
This is not a complete audit of SQLx or SQLite.
