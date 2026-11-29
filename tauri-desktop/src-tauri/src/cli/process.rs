//! Explicit human automation: credential selection is separate from process
//! launch. No shell, no secret argv, no default inheritance of the parent's env.
use super::model::{Failure, Kind};
use crate::sync_portable::SecretValue;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    path::Path,
    process::{Command, Stdio},
};
use zeroize::{Zeroize, Zeroizing};
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub name: String,
    pub kind: Kind,
    pub id: i64,
    pub field: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub bindings: Vec<Binding>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}
impl Drop for Manifest {
    fn drop(&mut self) {
        for value in self.env.values_mut() {
            value.zeroize();
        }
    }
}
fn failure(code: u8, message: &str) -> Failure {
    Failure {
        code,
        message: message.into(),
    }
}
fn env_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .enumerate()
            .all(|(i, c)| c == b'_' || c.is_ascii_uppercase() || (i > 0 && c.is_ascii_digit()))
}
fn reserved(name: &str) -> bool {
    matches!(
        name,
        "PATH"
            | "HOME"
            | "SHELL"
            | "ENV"
            | "BASH_ENV"
            | "COMSPEC"
            | "SYSTEMROOT"
            | "WINDIR"
            | "PYTHONPATH"
            | "PYTHONHOME"
            | "NODE_OPTIONS"
            | "NODE_PATH"
            | "RUBYOPT"
            | "PERL5OPT"
            | "SSH_AUTH_SOCK"
    ) || name.starts_with("LD_")
        || name.starts_with("DYLD_")
}
pub fn validate(bindings: &[Binding]) -> Result<(), String> {
    if bindings.len() > 64 {
        return Err("Maximum64 variables de credentials".into());
    }
    let mut names = BTreeSet::new();
    for binding in bindings {
        let allowed: &[&str] = match binding.kind {
            Kind::Passwords => &["password", "username", "url", "totp_secret"],
            Kind::Notes => &["body"],
            Kind::Totp => &["code", "secret_uri"],
            Kind::Cards => &["card_number", "cvv", "cardholder_name"],
            Kind::Documents => &["document_number", "full_name"],
            Kind::Keys => &["key_data"],
            Kind::Files | Kind::Passkeys => &[],
        };
        if binding.id < 1
            || !env_name(&binding.name)
            || reserved(&binding.name)
            || !names.insert(&binding.name)
            || !allowed.contains(&binding.field.as_str())
        {
            return Err("Binding de credential invalide ou variable réservée".into());
        }
    }
    Ok(())
}
pub struct Plan {
    command: Command,
    values: Vec<Zeroizing<String>>,
}
impl Plan {
    pub fn new(
        program: &Path,
        args: &[OsString],
        cwd: Option<&Path>,
        stdin: Option<&Path>,
        inherit_stdin: bool,
        inherit_env: bool,
        manifest: &Manifest,
    ) -> Result<Self, Failure> {
        validate(&manifest.bindings)
            .map_err(|_| failure(2, "Bindings de credentials invalides"))?;
        if !program.is_absolute() {
            return Err(failure(2, "Le programme doit avoir un chemin absolu"));
        }
        let executable = program
            .canonicalize()
            .map_err(|_| failure(127, "Programme introuvable"))?;
        if !executable.is_file() {
            return Err(failure(126, "Programme non exécutable"));
        }
        #[cfg(windows)]
        if executable
            .extension()
            .and_then(|s| s.to_str())
            .is_none_or(|s| !s.eq_ignore_ascii_case("exe"))
        {
            return Err(failure(
                2,
                "Sous Windows, choisissez un programme .exe (aucun script batch implicite)",
            ));
        }
        let mut command = Command::new(executable);
        command.args(args);
        if let Some(cwd) = cwd {
            let cwd = cwd
                .canonicalize()
                .map_err(|_| failure(6, "Répertoire courant inaccessible"))?;
            if !cwd.is_dir() {
                return Err(failure(2, "Répertoire courant invalide"));
            }
            command.current_dir(cwd);
        }
        if !inherit_env {
            command.env_clear();
            for name in [
                "LANG",
                "LC_ALL",
                "TERM",
                "SYSTEMROOT",
                "WINDIR",
                "TEMP",
                "TMP",
            ] {
                if let Some(value) = std::env::var_os(name) {
                    command.env(name, value);
                }
            }
            #[cfg(unix)]
            command.env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
        }
        let mut names: BTreeSet<&str> = manifest.bindings.iter().map(|b| b.name.as_str()).collect();
        for (name, value) in &manifest.env {
            if !env_name(name)
                || !names.insert(name)
                || value.contains('\0')
                || value.len() > 1024 * 1024
            {
                return Err(failure(2, "Variable d’environnement invalide ou en double"));
            }
            command.env(name, value);
        }
        if let Some(input) = stdin {
            let input = super::dispatch::source(
                input
                    .to_str()
                    .ok_or_else(|| failure(2, "Chemin non UTF-8"))?,
            )
            .map_err(|_| failure(6, "Entrée du programme inaccessible"))?;
            command.stdin(Stdio::from(
                crate::backup_stream::open_source(&input)
                    .map_err(|_| failure(6, "Entrée du programme inaccessible"))?,
            ));
        } else {
            command.stdin(if inherit_stdin {
                Stdio::inherit()
            } else {
                Stdio::null()
            });
        }
        command.stdout(Stdio::inherit()).stderr(Stdio::inherit());
        Ok(Self {
            command,
            values: Vec::new(),
        })
    }
    pub fn credentials(
        &mut self,
        mut values: SecretValue,
        bindings: &[Binding],
    ) -> Result<(), Failure> {
        let object = values
            .0
            .as_object_mut()
            .ok_or_else(|| failure(5, "Credentials illisibles"))?;
        if object.len() != bindings.len() {
            return Err(failure(5, "Credentials incomplets"));
        }
        for binding in bindings {
            let value = object
                .remove(&binding.name)
                .ok_or_else(|| failure(5, "Credential absent"))?;
            let value = match value {
                Value::String(value) => Zeroizing::new(value),
                mut other => {
                    crate::sync_journal::wipe_json(&mut other);
                    return Err(failure(5, "Credential non textuel"));
                }
            };
            if value.contains('\0') || value.len() > 1024 * 1024 {
                return Err(failure(
                    5,
                    "Credential incompatible avec l’environnement du programme",
                ));
            }
            self.command.env(&binding.name, value.as_str());
            self.values.push(value);
        }
        Ok(())
    }
    pub fn launch(mut self) -> Result<i32, Failure> {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            let error = self.command.exec();
            Err(failure(
                if error.kind() == std::io::ErrorKind::NotFound {
                    127
                } else {
                    126
                },
                "Impossible de démarrer le programme",
            ))
        }
        #[cfg(not(unix))]
        {
            self.command
                .status()
                .map(|status| status.code().unwrap_or(1))
                .map_err(|_| failure(126, "Impossible de démarrer le programme"))
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bindings_reject_duplicates_seeds_from_passkeys_and_loader_variables() {
        for name in [
            "LD_PRELOAD",
            "DYLD_LIBRARY_PATH",
            "PATH",
            "HOME",
            "bad-name",
        ] {
            assert!(validate(&[Binding {
                name: name.into(),
                kind: Kind::Passwords,
                id: 1,
                field: "password".into()
            }])
            .is_err());
        }
        assert!(validate(&[Binding {
            name: "TOKEN".into(),
            kind: Kind::Passkeys,
            id: 1,
            field: "private_key".into()
        }])
        .is_err());
        let binding = || Binding {
            name: "TOKEN".into(),
            kind: Kind::Passwords,
            id: 1,
            field: "password".into(),
        };
        assert!(validate(&[binding(), binding()]).is_err());
        assert!(validate(&[binding()]).is_ok());
    }
}
