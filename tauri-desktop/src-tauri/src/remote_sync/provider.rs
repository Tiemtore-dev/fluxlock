//! Direct storage APIs through the maintained Rclone native transport helper.
//! Only a previously encrypted configuration, an opaque object path and
//! ciphertext enter the helper. It is never used to sync a live vault directory.
use super::*;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, ffi::OsString, process::Stdio, time::Duration};
use tokio::{io::AsyncReadExt, process::Command};
use zeroize::Zeroizing;

const OUTPUT_MAX: usize = 40 * 1024 * 1024;
const ERROR: &str = "Connexion au fournisseur refusée, indisponible ou intégrité invalide";

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Webdav,
    Nextcloud,
    Kdrive,
    GoogleDrive,
    Dropbox,
    Onedrive,
    Nas,
    Sftp,
    S3,
}
impl Kind {
    pub(super) fn backend(self) -> &'static str {
        match self {
            Self::Webdav | Self::Nextcloud => "webdav",
            Self::Kdrive => "kdrive",
            Self::GoogleDrive => "drive",
            Self::Dropbox => "dropbox",
            Self::Onedrive => "onedrive",
            Self::Nas => "smb",
            Self::Sftp => "sftp",
            Self::S3 => "s3",
        }
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    pub kind: Kind,
    pub config_file: PathBuf,
    #[serde(default)]
    pub managed_config: Option<PathBuf>,
    pub remote: String,
    pub prefix: String,
    pub credential_id: String,
    pub app_folder_confirmed: bool,
}
#[derive(Serialize)]
pub struct PublicSettings {
    pub kind: Kind,
    pub config_file: PathBuf,
    pub remote: String,
    pub prefix: String,
    pub app_folder_confirmed: bool,
}
impl From<&Settings> for PublicSettings {
    fn from(s: &Settings) -> Self {
        Self {
            kind: s.kind,
            config_file: s.config_file.clone(),
            remote: s.remote.clone(),
            prefix: s.prefix.clone(),
            app_folder_confirmed: s.app_folder_confirmed,
        }
    }
}
impl Settings {
    fn active_config(&self) -> &Path {
        self.managed_config.as_deref().unwrap_or(&self.config_file)
    }
    pub fn validate(&self) -> Result<(), String> {
        if !self
            .remote
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
            || self.remote.len() > 64
            || !self
                .remote
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("Le nom de connexion Rclone doit utiliser des lettres, chiffres, tirets ou underscores".into());
        }
        if self.prefix.is_empty()
            || self.prefix.len() > 1024
            || self.prefix.split('/').any(|s| {
                s.is_empty()
                    || s == "."
                    || s == ".."
                    || s.contains(['\\', ':'])
                    || s.chars().any(char::is_control)
            })
        {
            return Err("Choisissez un dossier distant dédié, sans chemin relatif".into());
        }
        if self.kind == Kind::S3 && self.prefix.split('/').count() < 2 {
            return Err("Indiquez le bucket S3 et son préfixe réservé aux sauvegardes".into());
        }
        if !self.config_file.is_absolute()
            || self
                .managed_config
                .as_ref()
                .is_some_and(|path| !path.is_absolute())
            || uuid::Uuid::parse_str(&self.credential_id).is_err()
        {
            return Err(invalid());
        }
        if self.kind == Kind::Dropbox && !self.app_folder_confirmed {
            return Err(
                "Utilisez une application Dropbox limitée à son dossier (App Folder)".into(),
            );
        }
        Ok(())
    }
}

pub(crate) fn credential_entry(id: &str) -> Result<keyring::Entry, String> {
    if uuid::Uuid::parse_str(id).is_err() {
        return Err(invalid());
    }
    let service = if crate::hidden_storage::TEST_BUILD {
        "com.fluxlock.remote-storage.test"
    } else {
        "com.fluxlock.remote-storage"
    };
    keyring::Entry::new(service, id)
        .map_err(|_| "Trousseau des identifiants cloud indisponible".into())
}
pub(crate) fn store_password(id: &str, password: &str) -> Result<(), String> {
    credential_entry(id)?
        .set_password(password)
        .map_err(|_| "Impossible de protéger le mot de passe de connexion dans le trousseau".into())
}
pub(crate) fn forget_password(id: &str) -> Result<(), String> {
    match credential_entry(id)?.delete_password() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(_) => Err("Impossible de supprimer l’identifiant cloud du trousseau".into()),
    }
}

pub(super) fn binary() -> Result<PathBuf, String> {
    #[cfg(test)]
    if let Some(path) = std::env::var_os("FLUXLOCK_RCLONE_TEST_BIN") {
        return PathBuf::from(path).canonicalize().map_err(storage_error);
    }
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(if cfg!(windows) {
                "rclone.exe"
            } else {
                "rclone"
            }));
        }
    }
    #[cfg(unix)]
    candidates.extend(
        [
            "/opt/homebrew/bin/rclone",
            "/usr/local/bin/rclone",
            "/usr/bin/rclone",
        ]
        .map(PathBuf::from),
    );
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("ProgramFiles") {
        candidates.push(PathBuf::from(root).join("rclone").join("rclone.exe"));
    }
    candidates
        .into_iter()
        .find_map(|p| p.canonicalize().ok().filter(|p| p.is_file()))
        .ok_or_else(|| "Rclone 1.76.1 ou ultérieur est requis pour les connexions directes".into())
}

pub(super) fn clear_rclone_env(cmd: &mut Command) {
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("RCLONE_")
        {
            cmd.env_remove(key);
        }
    }
}
pub(super) async fn check_binary_version(binary: &Path) -> Result<(), String> {
    let operation = async {
        let mut command = Command::new(binary);
        clear_rclone_env(&mut command);
        let mut child = command
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .args(["--config", "", "version"])
            .spawn()
            .map_err(storage_error)?;
        let mut version = Vec::new();
        child
            .stdout
            .take()
            .ok_or_else(invalid)?
            .take(8193)
            .read_to_end(&mut version)
            .await
            .map_err(storage_error)?;
        if version.len() > 8192 || !child.wait().await.map_err(storage_error)?.success() {
            return Err(invalid());
        }
        Ok::<_, String>(version)
    };
    let version = tokio::time::timeout(Duration::from_secs(15), operation)
        .await
        .map_err(|_| invalid())??;
    let version = std::str::from_utf8(&version).map_err(|_| invalid())?;
    let version = version
        .lines()
        .next()
        .and_then(|s| s.strip_prefix("rclone v"))
        .ok_or_else(invalid)?;
    let parts: Vec<_> = version.split('.').collect();
    if parts.len() != 3
        || parts.iter().any(|p| p.parse::<u32>().is_err())
        || parts[0] != "1"
        || parts[1].parse::<u32>().unwrap_or(0) < 76
        || (parts[1] == "76" && parts[2] == "0")
    {
        return Err("Rclone stable 1.76.1 ou ultérieur requis".into());
    }
    Ok(())
}
fn config_fields(text: &str) -> BTreeMap<&str, &str> {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k.trim(), v.trim()))
        .collect()
}
fn validate_policy(settings: &Settings, text: &str) -> Result<(), String> {
    let fields = config_fields(text);
    let get = |key: &str| fields.get(key).copied().unwrap_or("");
    // Accept only the connection options needed by this transport. In particular,
    // rclone WebDAV bearer_token_command and SFTP ssh can launch local processes.
    let allowed: &[&str] = match settings.kind {
        Kind::Webdav | Kind::Nextcloud => &["url", "vendor", "user", "pass", "bearer_token"],
        Kind::GoogleDrive => &[
            "client_id",
            "client_secret",
            "token",
            "scope",
            "root_folder_id",
        ],
        Kind::Dropbox => &["client_id", "client_secret", "token"],
        Kind::Onedrive => &[
            "client_id",
            "client_secret",
            "token",
            "access_scopes",
            "root_folder_id",
            "drive_id",
            "drive_type",
            "region",
            "tenant",
        ],
        Kind::Kdrive => &[
            "client_id",
            "client_secret",
            "token",
            "drive_id",
            "root_folder_id",
        ],
        Kind::Nas => &["host", "user", "pass", "port", "domain", "spn"],
        Kind::Sftp => &[
            "host",
            "user",
            "port",
            "pass",
            "key_file",
            "key_file_pass",
            "key_pem",
            "known_hosts_file",
            "host_keys",
            "pin_host_key",
            "disable_hashcheck",
        ],
        Kind::S3 => &[
            "provider",
            "env_auth",
            "access_key_id",
            "secret_access_key",
            "session_token",
            "region",
            "endpoint",
            "location_constraint",
            "force_path_style",
            "acl",
        ],
    };
    if fields
        .keys()
        .any(|key| !matches!(*key, "type" | "description") && !allowed.contains(key))
    {
        return Err(
            "La configuration contient une option non autorisée pour ce fournisseur".into(),
        );
    }
    let explicitly_false =
        |key: &str| matches!(get(key), "" | "false" | "False" | "FALSE" | "0" | "f" | "F");
    if get("type") != settings.kind.backend() {
        return Err("Le type de connexion ne correspond pas au fournisseur sélectionné".into());
    }
    let https = |url: &str| {
        url::Url::parse(url).is_ok_and(|u| {
            u.scheme() == "https"
                && u.host_str().is_some()
                && u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none()
        })
    };
    match settings.kind {
        Kind::Webdav | Kind::Nextcloud => {
            if !https(get("url")) {
                return Err("WebDAV doit utiliser une URL HTTPS authentifiée".into());
            }
            if settings.kind == Kind::Nextcloud && get("vendor") != "nextcloud" {
                return Err("Sélectionnez le type WebDAV Nextcloud dans la configuration".into());
            }
        }
        Kind::GoogleDrive => {
            if !matches!(get("scope"), "drive.file" | "drive.appfolder")
                || get("client_id").is_empty()
                || !get("service_account_file").is_empty()
                || !get("service_account_credentials").is_empty()
            {
                return Err("Google Drive exige une application dédiée et la portée drive.file ou drive.appfolder".into());
            }
        }
        Kind::Onedrive => {
            let scopes: BTreeSet<_> = get("access_scopes").split_whitespace().collect();
            if scopes != BTreeSet::from(["Files.ReadWrite.AppFolder", "offline_access"])
                || get("client_id").is_empty()
                || get("root_folder_id").is_empty()
            {
                return Err("OneDrive exige Files.ReadWrite.AppFolder, offline_access et l’identifiant du dossier applicatif".into());
            }
        }
        Kind::Dropbox => {
            if get("client_id").is_empty() || !settings.app_folder_confirmed {
                return Err("Utilisez une application Dropbox dédiée de type App Folder".into());
            }
        }
        Kind::Kdrive => {
            if get("root_folder_id") == "common" {
                return Err("Choisissez un dossier kDrive privé ou dédié".into());
            }
        }
        Kind::Sftp => {
            let hosts = get("known_hosts_file");
            if (hosts.is_empty() || hosts == "none") && get("host_keys").is_empty() {
                return Err("SFTP exige une clé hôte vérifiée ou un fichier known_hosts".into());
            }
            if !explicitly_false("pin_host_key") {
                return Err("SFTP : vérification préalable de la clé hôte requise".into());
            }
        }
        Kind::S3 => {
            if !get("endpoint").is_empty() && !https(get("endpoint")) {
                return Err("Le point d’accès S3 doit utiliser HTTPS".into());
            }
            if !explicitly_false("env_auth")
                || get("access_key_id").is_empty()
                || get("secret_access_key").is_empty()
            {
                return Err(
                    "Utilisez des identifiants S3 dédiés au bucket et au préfixe de sauvegarde"
                        .into(),
                );
            }
        }
        Kind::Nas => {}
    }
    if matches!(
        settings.kind,
        Kind::GoogleDrive | Kind::Dropbox | Kind::Onedrive | Kind::Kdrive
    ) && !get("endpoint").is_empty()
    {
        return Err("Utilisez le point d’accès API officiel du fournisseur".into());
    }
    // External auth/token endpoints can otherwise redirect provider credentials.
    for field in ["auth_url", "token_url"] {
        if !get(field).is_empty() {
            return Err("Utilisez les points d’accès OAuth officiels du fournisseur".into());
        }
    }
    Ok(())
}

pub(super) struct Rclone {
    binary: PathBuf,
    settings: Settings,
    password: Zeroizing<String>,
}
impl Rclone {
    pub async fn open(settings: Settings) -> Result<Self, String> {
        let id = settings.credential_id.clone();
        let password = blocking(move || {
            credential_entry(&id)?
                .get_password()
                .map(Zeroizing::new)
                .map_err(|_| "Identifiant cloud absent ou trousseau verrouillé".into())
        })
        .await?;
        Self::authenticate(settings, password).await
    }
    pub async fn authenticate(
        settings: Settings,
        password: Zeroizing<String>,
    ) -> Result<Self, String> {
        settings.validate()?;
        #[cfg(not(test))]
        if settings.managed_config.is_none() {
            return Err("Sélectionnez de nouveau la configuration cloud chiffrée".into());
        }
        if password.is_empty() {
            return Err("Mot de passe de la configuration cloud requis".into());
        }
        let binary = binary()?;
        let path = settings
            .active_config()
            .canonicalize()
            .map_err(storage_error)?;
        if path != settings.active_config() || !path.is_file() {
            return Err("Configuration cloud introuvable ou déplacée".into());
        }
        let this = Self {
            binary,
            settings,
            password,
        };
        check_binary_version(&this.binary).await?;
        this.output(
            &["config".into(), "encryption".into(), "check".into()],
            8192,
            Duration::from_secs(30),
        )
        .await
        .map_err(|_| {
            "La configuration Rclone doit être chiffrée et son mot de passe valide".to_owned()
        })?;
        let redacted = Zeroizing::new(
            this.output(
                &[
                    "config".into(),
                    "redacted".into(),
                    this.settings.remote.clone().into(),
                ],
                128 * 1024,
                Duration::from_secs(30),
            )
            .await?,
        );
        validate_policy(
            &this.settings,
            std::str::from_utf8(&redacted).map_err(|_| invalid())?,
        )?;
        Ok(this)
    }
    fn command(&self, args: &[OsString]) -> Command {
        let mut cmd = Command::new(&self.binary);
        cmd.kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        // Avoid ambient rclone options altering the chosen account, path or TLS settings.
        clear_rclone_env(&mut cmd);
        cmd.env("RCLONE_CONFIG_PASS", self.password.as_str());
        cmd.arg("--config")
            .arg(self.settings.active_config())
            .args([
                "--ask-password=false",
                "--no-check-certificate=false",
                "--contimeout=15s",
                "--timeout=60s",
                "--retries=2",
                "--low-level-retries=3",
                "--log-level=ERROR",
            ]);
        if self.settings.kind == Kind::S3 {
            cmd.args(["--s3-no-check-bucket", "--s3-env-auth=false"]);
        }
        if self.settings.kind == Kind::Sftp {
            cmd.args(["--sftp-pin-host-key=false", "--sftp-disable-hashcheck=true"]);
        }
        cmd.args(args);
        cmd
    }
    async fn output(
        &self,
        args: &[OsString],
        limit: usize,
        deadline: Duration,
    ) -> Result<Vec<u8>, String> {
        let operation = async {
            let mut child = self.command(args).spawn().map_err(|_| ERROR.to_owned())?;
            let stdout = child.stdout.take().ok_or_else(invalid)?;
            let mut result = Vec::new();
            stdout
                .take(limit as u64 + 1)
                .read_to_end(&mut result)
                .await
                .map_err(storage_error)?;
            if result.len() > limit {
                let _ = child.kill().await;
                return Err(invalid());
            }
            if !child.wait().await.map_err(storage_error)?.success() {
                return Err(ERROR.into());
            }
            Ok(result)
        };
        tokio::time::timeout(deadline, operation)
            .await
            .map_err(|_| "Délai de la connexion au fournisseur dépassé".to_owned())?
    }
    fn path(&self, relative: &str) -> String {
        if relative.is_empty() {
            format!("{}:{}", self.settings.remote, self.settings.prefix)
        } else {
            format!(
                "{}:{}/{}",
                self.settings.remote, self.settings.prefix, relative
            )
        }
    }
    pub async fn create_root(&self) -> Result<(), String> {
        self.output(
            &["mkdir".into(), self.path("").into()],
            8192,
            Duration::from_secs(120),
        )
        .await?;
        Ok(())
    }
    async fn list_names(
        &self,
        relative: &str,
        suffix: &str,
        max: usize,
    ) -> Result<BTreeSet<String>, String> {
        #[derive(Deserialize)]
        struct Item {
            #[serde(rename = "Name")]
            name: String,
            #[serde(rename = "Path")]
            path: String,
            #[serde(rename = "IsDir")]
            directory: bool,
        }
        let bytes = self
            .output(
                &[
                    "lsjson".into(),
                    self.path(relative).into(),
                    "--files-only".into(),
                ],
                OUTPUT_MAX,
                Duration::from_secs(120),
            )
            .await?;
        let items: Vec<Item> = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if items.len() > max {
            return Err("Trop d’objets dans le stockage distant".into());
        }
        let mut names = BTreeSet::new();
        for item in items {
            if let Some(id) = item
                .name
                .strip_suffix(suffix)
                .filter(|id| incremental::hash_name(id))
            {
                if item.directory || item.path != item.name || !names.insert(id.to_owned()) {
                    return Err("Objets distants dupliqués ou ambigus".into());
                }
            }
        }
        Ok(names)
    }
    async fn cat(&self, relative: &str, count: usize) -> Result<Vec<u8>, String> {
        self.output(
            &[
                "cat".into(),
                self.path(relative).into(),
                "--count".into(),
                count.to_string().into(),
            ],
            count,
            Duration::from_secs(120),
        )
        .await
    }
    async fn stream(
        &self,
        relative: &str,
        expected: u64,
        mut output: impl Write + Send,
    ) -> Result<[u8; 32], String> {
        let operation = async {
            let bound = expected.checked_add(1).ok_or_else(invalid)?;
            let args = [
                "cat".into(),
                self.path(relative).into(),
                "--count".into(),
                bound.to_string().into(),
            ];
            let mut child = self.command(&args).spawn().map_err(|_| ERROR.to_owned())?;
            let mut read = child.stdout.take().ok_or_else(invalid)?.take(bound);
            let mut sha = Sha256::new();
            let mut size = 0u64;
            let mut buf = vec![0u8; 65536];
            loop {
                let n = read.read(&mut buf).await.map_err(storage_error)?;
                if n == 0 {
                    break;
                }
                size += n as u64;
                if size > expected {
                    let _ = child.kill().await;
                    return Err(invalid());
                }
                sha.update(&buf[..n]);
                output.write_all(&buf[..n]).map_err(storage_error)?;
            }
            if !child.wait().await.map_err(storage_error)?.success() || size != expected {
                return Err(invalid());
            }
            output.flush().map_err(storage_error)?;
            Ok(sha.finalize().into())
        };
        tokio::time::timeout(Duration::from_secs(30 * 60), operation)
            .await
            .map_err(|_| "Délai de transfert dépassé".to_owned())?
    }
    async fn put_file(
        &self,
        source: &Path,
        relative: &str,
        expected: [u8; 32],
        size: u64,
    ) -> Result<(), String> {
        self.output(
            &[
                "copyto".into(),
                source.as_os_str().to_owned(),
                self.path(relative).into(),
                "--immutable".into(),
                "--ignore-existing".into(),
                "--checksum".into(),
            ],
            8192,
            Duration::from_secs(30 * 60),
        )
        .await?;
        // Providers differ in hash support; confirm the exact ciphertext.
        if self.stream(relative, size, std::io::sink()).await? != expected {
            return Err(
                "Le fournisseur contient un objet différent ; aucun remplacement demandé".into(),
            );
        }
        Ok(())
    }
}
impl Storage for Rclone {
    async fn list(&self) -> Result<BTreeSet<String>, String> {
        Ok(self
            .list_names("", ".svbackup", MAX_OBJECTS)
            .await?
            .into_iter()
            .map(|n| format!("{n}.svbackup"))
            .collect())
    }
    async fn read_prefix(&self, name: &str, max: usize) -> Result<Vec<u8>, String> {
        if !valid_name(name) || max > envelope::PREFIX_MAX {
            return Err(invalid());
        }
        self.cat(name, max).await
    }
    async fn download(
        &self,
        name: &str,
        destination: PathBuf,
        expected: u64,
    ) -> Result<(), String> {
        if !valid_name(name) {
            return Err(invalid());
        }
        let parent = destination.parent().ok_or_else(invalid)?;
        check_directory(parent)?;
        let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(storage_error)?;
        let hash = self.stream(name, expected, &mut temp).await?;
        if format!("{}.svbackup", hex::encode(hash)) != name {
            return Err(invalid());
        }
        temp.as_file().sync_all().map_err(storage_error)?;
        match temp.persist_noclobber(&destination) {
            Ok(_) => Ok(()),
            Err(e)
                if e.error.kind() == std::io::ErrorKind::AlreadyExists
                    && archive_name(&destination)? == name =>
            {
                Ok(())
            }
            Err(e) => Err(storage_error(e.error)),
        }
    }
    async fn publish(&self, source: PathBuf, name: String) -> Result<(), String> {
        if !valid_name(&name) || archive_name(&source)? != name {
            return Err(invalid());
        }
        let hash: [u8; 32] = hex::decode(name.trim_end_matches(".svbackup"))
            .map_err(|_| invalid())?
            .try_into()
            .map_err(|_| invalid())?;
        let size = open_regular(&source)?
            .metadata()
            .map_err(storage_error)?
            .len();
        self.put_file(&source, &name, hash, size).await
    }
    async fn list_blocks(&self, namespace: &str) -> Result<BTreeSet<String>, String> {
        if !incremental::valid_namespace(namespace) {
            return Err(invalid());
        }
        self.output(
            &["mkdir".into(), self.path(namespace).into()],
            8192,
            Duration::from_secs(120),
        )
        .await?;
        self.list_names(namespace, ".svchunk", incremental::MAX_BLOCKS)
            .await
    }
    async fn read_block(&self, namespace: &str, name: &str) -> Result<Vec<u8>, String> {
        if !incremental::valid_namespace(namespace) || !incremental::hash_name(name) {
            return Err(invalid());
        }
        let bytes = self
            .cat(
                &format!("{namespace}/{name}.svchunk"),
                incremental::BLOCK_MAX + 1,
            )
            .await?;
        if bytes.len() > incremental::BLOCK_MAX {
            return Err(invalid());
        }
        Ok(bytes)
    }
    async fn create_block(
        &self,
        namespace: &str,
        name: &str,
        bytes: Vec<u8>,
    ) -> Result<bool, String> {
        if !incremental::valid_namespace(namespace)
            || !incremental::hash_name(name)
            || !(41..=incremental::BLOCK_MAX).contains(&bytes.len())
        {
            return Err(invalid());
        }
        let mut temp = tempfile::NamedTempFile::new().map_err(storage_error)?;
        temp.write_all(&bytes).map_err(storage_error)?;
        temp.as_file().sync_all().map_err(storage_error)?;
        self.put_file(
            temp.path(),
            &format!("{namespace}/{name}.svchunk"),
            Sha256::digest(&bytes).into(),
            bytes.len() as u64,
        )
        .await?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn settings(kind: Kind, config_file: PathBuf) -> Settings {
        Settings {
            kind,
            config_file,
            managed_config: None,
            remote: "fixture".into(),
            prefix: "backups".into(),
            credential_id: uuid::Uuid::new_v4().to_string(),
            app_folder_confirmed: true,
        }
    }
    #[test]
    fn provider_profiles_reject_broad_scopes_plain_http_and_unverified_ssh_hosts() {
        let path = std::env::temp_dir().join("fixture.conf");
        for (kind,config) in [
            (Kind::Webdav,"type = webdav\nurl = https://example.test/dav"),
            (Kind::Nextcloud,"type = webdav\nurl = https://example.test/dav\nvendor = nextcloud"),
            (Kind::Kdrive,"type = kdrive\nroot_folder_id = private"),
            (Kind::GoogleDrive,"type = drive\nclient_id = fixture\nscope = drive.file"),
            (Kind::Dropbox,"type = dropbox\nclient_id = fixture"),
            (Kind::Onedrive,"type = onedrive\nclient_id = fixture\naccess_scopes = Files.ReadWrite.AppFolder offline_access\nroot_folder_id = fixture"),
            (Kind::Nas,"type = smb"),
            (Kind::Sftp,"type = sftp\nknown_hosts_file = /fixture/known_hosts"),
            (Kind::S3,"type = s3\nendpoint = https://s3.example.test\naccess_key_id = fixture\nsecret_access_key = REDACTED"),
        ]{assert!(validate_policy(&settings(kind,path.clone()),config).is_ok(), "{:?}",kind.backend());}
        for (kind,config) in [
            (Kind::Webdav,"type = webdav\nurl = http://example.test"),
            (Kind::Webdav,"type = webdav\nurl = https://example.test\nbearer_token_command = /bin/sh"),
            (Kind::Webdav,"type = webdav\nurl = https://example.test\nauth_redirect = true"),
            (Kind::Sftp,"type = sftp\nknown_hosts_file = fixture\npin_host_key = TRUE"),
            (Kind::S3,"type = s3\naccess_key_id = fixture\nsecret_access_key = REDACTED\nenv_auth = 1"),
            (Kind::Nextcloud,"type = webdav\nurl = https://example.test\nvendor = other"),
            (Kind::GoogleDrive,"type = drive\nclient_id = fixture\nscope = drive"),
            (Kind::Onedrive,"type = onedrive\nclient_id = fixture\naccess_scopes = Files.ReadWrite.All offline_access\nroot_folder_id = fixture"),
            (Kind::Sftp,"type = sftp\nknown_hosts_file = none"),
            (Kind::Sftp,"type = sftp\npin_host_key = true\nknown_hosts_file = fixture"),
            (Kind::Kdrive,"type = kdrive\nroot_folder_id = common"),
            (Kind::S3,"type = s3\nendpoint = http://s3.example.test"),
            (Kind::Dropbox,"type = dropbox"),
        ]{assert!(validate_policy(&settings(kind,path.clone()),config).is_err());}
        let mut bad = settings(Kind::Webdav, path.clone());
        bad.remote = "--config".into();
        assert!(bad.validate().is_err());
        bad.remote = "good".into();
        bad.prefix = "../outside".into();
        assert!(bad.validate().is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "requires the verified Rclone binary specified by FLUXLOCK_RCLONE_TEST_BIN and local network permission"]
    async fn real_webdav_transport_lists_uploads_downloads_and_rejects_different_ciphertext() {
        use std::process::{Command as StdCommand, Stdio as StdStdio};
        let binary = binary().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let server_root = workspace.path().join("server");
        std::fs::create_dir(&server_root).unwrap();
        let server_root = server_root.canonicalize().unwrap();
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        drop(socket);
        let child = StdCommand::new(&binary)
            .args(["serve", "webdav"])
            .arg(&server_root)
            .args([
                "--addr",
                &addr.to_string(),
                "--user",
                "fixture",
                "--pass",
                "synthetic-fixture",
            ])
            .stdin(StdStdio::null())
            .stdout(StdStdio::null())
            .stderr(StdStdio::null())
            .spawn()
            .unwrap();
        struct Server(std::process::Child);
        impl Drop for Server {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let _server = Server(child);
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if tokio::net::TcpStream::connect(addr).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        let config = workspace.path().join("fixture.conf");
        let run = |args: &[&str]| {
            let status = StdCommand::new(&binary)
                .arg("--config")
                .arg(&config)
                .args(args)
                .stdin(StdStdio::null())
                .stdout(StdStdio::null())
                .stderr(StdStdio::null())
                .status()
                .unwrap();
            assert!(status.success());
        };
        run(&[
            "config",
            "create",
            "fixture",
            "webdav",
            "url",
            &format!("http://{addr}"),
            "user",
            "fixture",
            "pass",
            "synthetic-fixture",
            "--obscure",
        ]);
        run(&[
            "config",
            "encryption",
            "set",
            "--password-command",
            "/usr/bin/printf synthetic-config-secret",
        ]);
        // Loopback HTTP is permitted only in this synthetic transport test.
        let remote = Rclone {
            binary,
            settings: settings(Kind::Webdav, config.canonicalize().unwrap()),
            password: Zeroizing::new("synthetic-config-secret".into()),
        };
        remote
            .output(
                &["config".into(), "encryption".into(), "check".into()],
                8192,
                Duration::from_secs(10),
            )
            .await
            .unwrap();
        remote.create_root().await.unwrap();
        let source = workspace.path().join("cipher");
        std::fs::write(&source, b"synthetic encrypted archive").unwrap();
        let name = archive_name(&source).unwrap();
        remote.publish(source.clone(), name.clone()).await.unwrap();
        assert_eq!(remote.list().await.unwrap(), BTreeSet::from([name.clone()]));
        assert_eq!(remote.read_prefix(&name, 9).await.unwrap(), b"synthetic");
        let dest = workspace
            .path()
            .canonicalize()
            .unwrap()
            .join("recovered.svbackup");
        remote
            .download(
                &name,
                dest.clone(),
                std::fs::metadata(&source).unwrap().len(),
            )
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(&dest).unwrap(),
            std::fs::read(&source).unwrap()
        );
        remote.publish(source, name.clone()).await.unwrap();
        std::fs::write(
            server_root.join("backups").join(&name),
            b"different ciphertext",
        )
        .unwrap();
        assert!(remote.publish(dest, name).await.is_err());
        let namespace = format!("repo-{}", "a".repeat(64));
        let block = "b".repeat(64);
        assert!(remote.list_blocks(&namespace).await.unwrap().is_empty());
        let bytes = vec![5; 1024];
        remote
            .create_block(&namespace, &block, bytes.clone())
            .await
            .unwrap();
        assert_eq!(remote.read_block(&namespace, &block).await.unwrap(), bytes);
        assert!(remote
            .create_block(&namespace, &block, vec![6; 1024])
            .await
            .is_err());
    }
    #[cfg(unix)]
    struct TestServer(std::process::Child);
    #[cfg(unix)]
    impl Drop for TestServer {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    #[cfg(unix)]
    async fn start_test_server(
        binary: &Path,
        root: &Path,
        backend: &str,
        extra: &[std::ffi::OsString],
    ) -> (TestServer, std::net::SocketAddr) {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        drop(socket);
        let child = std::process::Command::new(binary)
            .args(["--config", "", "serve", backend])
            .arg(root)
            .args(["--addr", &address.to_string()])
            .args(extra)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let server = TestServer(child);
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if tokio::net::TcpStream::connect(address).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        (server, address)
    }
    #[cfg(unix)]
    fn encrypted_test_config(binary: &Path, path: &Path, args: &[std::ffi::OsString]) {
        let run = |args: &[std::ffi::OsString]| {
            let result = std::process::Command::new(binary)
                .arg("--config")
                .arg(path)
                .args(args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(result.success());
        };
        let mut create = vec!["config".into(), "create".into(), "fixture".into()];
        create.extend(args.iter().cloned());
        create.push("--obscure".into());
        run(&create);
        run(&[
            "config".into(),
            "encryption".into(),
            "set".into(),
            "--password-command".into(),
            "/usr/bin/printf synthetic-config-secret".into(),
        ]);
    }
    #[cfg(unix)]
    async fn transport_contract(remote: &Rclone, root: &Path) {
        remote.create_root().await.unwrap();
        let source = root.join("ciphertext");
        std::fs::write(&source, b"synthetic encrypted archive").unwrap();
        let name = archive_name(&source).unwrap();
        remote.publish(source.clone(), name.clone()).await.unwrap();
        assert!(remote.list().await.unwrap().contains(&name));
        let path = root.join("download");
        remote
            .download(
                &name,
                path.clone(),
                std::fs::metadata(&source).unwrap().len(),
            )
            .await
            .unwrap();
        assert_eq!(std::fs::read(path).unwrap(), std::fs::read(source).unwrap());
        let namespace = format!("repo-{}", "c".repeat(64));
        let block = "d".repeat(64);
        assert!(remote.list_blocks(&namespace).await.unwrap().is_empty());
        remote
            .create_block(&namespace, &block, vec![7; 1024])
            .await
            .unwrap();
        assert_eq!(
            remote.read_block(&namespace, &block).await.unwrap(),
            vec![7; 1024]
        );
        assert!(remote
            .create_block(&namespace, &block, vec![8; 1024])
            .await
            .is_err());
    }
    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "requires verified Rclone, ssh-keygen and local sockets"]
    async fn real_sftp_transport_checks_the_pinned_host_key() {
        let binary = binary().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path().canonicalize().unwrap();
        let server_dir = root.join("server");
        std::fs::create_dir(&server_dir).unwrap();
        let host_key = root.join("host_key");
        let result = std::process::Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&host_key)
            .status()
            .unwrap();
        assert!(result.success());
        let (_server, addr) = start_test_server(
            &binary,
            &server_dir,
            "sftp",
            &[
                "--key".into(),
                host_key.as_os_str().to_owned(),
                "--user".into(),
                "fixture".into(),
                "--pass".into(),
                "synthetic-fixture".into(),
            ],
        )
        .await;
        let public = std::fs::read_to_string(root.join("host_key.pub")).unwrap();
        let key = public
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        let known = root.join("known_hosts");
        std::fs::write(&known, format!("[127.0.0.1]:{} {}\n", addr.port(), key)).unwrap();
        let path = root.join("fixture.conf");
        encrypted_test_config(
            &binary,
            &path,
            &[
                "sftp".into(),
                "host".into(),
                "127.0.0.1".into(),
                "port".into(),
                addr.port().to_string().into(),
                "user".into(),
                "fixture".into(),
                "pass".into(),
                "synthetic-fixture".into(),
                "known_hosts_file".into(),
                known.as_os_str().to_owned(),
            ],
        );
        let settings = settings(Kind::Sftp, path);
        let remote =
            Rclone::authenticate(settings, Zeroizing::new("synthetic-config-secret".into()))
                .await
                .unwrap();
        transport_contract(&remote, &root).await;
        // Removing the pin must prevent a second connection.
        std::fs::write(&known, "").unwrap();
        assert!(remote.list().await.is_err());
    }
    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "requires verified Rclone and local sockets"]
    async fn real_s3_transport_against_local_authenticated_object_store() {
        let binary = binary().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path().canonicalize().unwrap();
        let server_dir = root.join("server");
        std::fs::create_dir_all(server_dir.join("fixture-bucket")).unwrap();
        let (_server, addr) = start_test_server(
            &binary,
            &server_dir,
            "s3",
            &[
                "--auth-key".into(),
                "fixture-access,synthetic-fixture-secret".into(),
            ],
        )
        .await;
        let path = root.join("fixture.conf");
        encrypted_test_config(
            &binary,
            &path,
            &[
                "s3".into(),
                "provider".into(),
                "Other".into(),
                "endpoint".into(),
                format!("http://{addr}").into(),
                "access_key_id".into(),
                "fixture-access".into(),
                "secret_access_key".into(),
                "synthetic-fixture-secret".into(),
                "region".into(),
                "us-east-1".into(),
                "force_path_style".into(),
                "true".into(),
            ],
        );
        let mut settings = settings(Kind::S3, path);
        settings.prefix = "fixture-bucket/backups".into();
        // HTTP is deliberately confined to this synthetic local test endpoint.
        let remote = Rclone {
            binary,
            settings,
            password: Zeroizing::new("synthetic-config-secret".into()),
        };
        transport_contract(&remote, &root).await;
    }
}
