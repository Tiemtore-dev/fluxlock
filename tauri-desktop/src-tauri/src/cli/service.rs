//! Desktop supervision of the local CLI mTLS bridge and companion binary installation.
use crate::{vault::VaultContext, AppState};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tauri::{State, WebviewWindow};
use tokio::sync::{oneshot, watch, Mutex, Notify};

const POLICY_FILE: &str = "cli-service.json";
const MAX_POLICY_BYTES: u64 = 4096;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedPolicy {
    version: u8,
    enabled: bool,
}

impl Default for PersistedPolicy {
    fn default() -> Self {
        Self {
            version: 1,
            enabled: true,
        }
    }
}

#[derive(Clone, Default)]
struct RuntimeState {
    generation: u64,
    running: bool,
    endpoint: Option<String>,
    error: Option<String>,
}

struct ControlInner {
    enabled: bool,
    generation: u64,
    loaded: bool,
}

impl Default for ControlInner {
    fn default() -> Self {
        Self {
            enabled: true,
            generation: 0,
            loaded: false,
        }
    }
}

pub struct Controller {
    inner: Mutex<ControlInner>,
    changed: Notify,
    runtime: AtomicBool,
    transport: watch::Sender<RuntimeState>,
}

impl Default for Controller {
    fn default() -> Self {
        let (transport, _) = watch::channel(RuntimeState::default());
        Self {
            inner: Mutex::new(ControlInner::default()),
            changed: Notify::new(),
            runtime: AtomicBool::new(false),
            transport,
        }
    }
}

struct RuntimeGuard<'a>(&'a Controller);

impl Drop for RuntimeGuard<'_> {
    fn drop(&mut self) {
        self.0.runtime.store(false, Ordering::Release);
        let previous = self.0.transport.borrow().clone();
        self.0.transport.send_replace(RuntimeState {
            generation: previous.generation,
            running: false,
            endpoint: None,
            error: previous.error,
        });
    }
}

#[derive(Clone, Serialize)]
pub struct CliServiceStatus {
    pub enabled: bool,
    pub running: bool,
    pub endpoint: Option<String>,
    pub error: Option<String>,
    pub bundled_available: bool,
    pub bundled_path: Option<String>,
    pub install_path: Option<String>,
    pub command_installed: bool,
    pub install_matches_bundle: bool,
    pub in_path: bool,
    pub path_hint: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum CliServiceChange {
    SetEnabled {
        enabled: bool,
    },
    InstallCommand {
        #[serde(default)]
        replace: bool,
    },
    UninstallCommand,
}

pub fn cli_binary_name() -> &'static str {
    if cfg!(windows) {
        "fluxlock.exe"
    } else {
        "fluxlock"
    }
}

pub fn cli_alias_name() -> &'static str {
    if cfg!(windows) {
        "fl.exe"
    } else {
        "fl"
    }
}

fn random_stage_suffix() -> String {
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn read_policy(root: &Path) -> Result<PersistedPolicy, String> {
    let path = root.join(POLICY_FILE);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PersistedPolicy::default())
        }
        Err(_) => return Err("Politique du service CLI inaccessible".into()),
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_POLICY_BYTES {
        return Err("Fichier de politique CLI invalide".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let uid = unsafe { libc::geteuid() };
        if meta.uid() != uid || meta.permissions().mode() & 0o077 != 0 {
            return Err("Permissions de la politique CLI invalides".into());
        }
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    crate::backup_stream::open_source(&path)?
        .take(MAX_POLICY_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Lecture de la politique CLI impossible".to_string())?;
    if bytes.len() as u64 > MAX_POLICY_BYTES {
        return Err("Politique CLI trop volumineuse".into());
    }
    let policy: PersistedPolicy =
        serde_json::from_slice(&bytes).map_err(|_| "Politique CLI corrompue".to_string())?;
    if policy.version != 1 {
        return Err("Version de politique CLI non prise en charge".into());
    }
    Ok(policy)
}

fn write_policy(root: &Path, policy: &PersistedPolicy) -> Result<(), String> {
    crate::vault::private_directory(root)?;
    let dest = root.join(POLICY_FILE);
    if let Ok(meta) = std::fs::symlink_metadata(&dest) {
        if meta.file_type().is_symlink() || meta.is_dir() {
            return Err("Cible de politique CLI invalide".into());
        }
    }
    let staged = root.join(format!(".{POLICY_FILE}.stage-{}", random_stage_suffix()));
    let encoded = serde_json::to_vec_pretty(policy)
        .map_err(|_| "Sérialisation de la politique CLI impossible".to_string())?;
    let write_res = (|| -> Result<(), String> {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&staged)
                .map_err(|_| "Création temporaire de la politique CLI impossible".to_string())?
        };
        #[cfg(not(unix))]
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staged)
            .map_err(|_| "Création temporaire de la politique CLI impossible".to_string())?;
        file.write_all(&encoded)
            .and_then(|_| file.write_all(b"\n"))
            .and_then(|_| file.sync_all())
            .map_err(|_| "Écriture de la politique CLI impossible".to_string())?;
        drop(file);
        std::fs::rename(&staged, &dest)
            .map_err(|_| "Publication de la politique CLI impossible".to_string())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&staged);
    }
    write_res
}

fn has_valid_executable_header(path: &Path) -> Result<bool, String> {
    let mut file = crate::backup_stream::open_source(path)?;
    let mut header = [0u8; 64];
    let n = file
        .read(&mut header)
        .map_err(|_| "En-tête du binaire CLI illisible".to_string())?;
    if n >= 8 && &header[..4] == b"\xcf\xfa\xed\xfe" {
        let cpu = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        return Ok(matches!(cpu, 0x0100_000c | 0x0100_0007));
    }
    if n >= 20 && &header[..6] == b"\x7fELF\x02\x01" {
        let machine = u16::from_le_bytes([header[18], header[19]]);
        return Ok(matches!(machine, 62 | 183));
    }
    if n == 64 && &header[..2] == b"MZ" {
        let offset = u32::from_le_bytes([header[60], header[61], header[62], header[63]]) as u64;
        if !(64..=1024 * 1024).contains(&offset) {
            return Ok(false);
        }
        use std::io::{Seek, SeekFrom};
        if file.seek(SeekFrom::Start(offset)).is_err() {
            return Ok(false);
        }
        let mut pe = [0u8; 6];
        if file.read_exact(&mut pe).is_err() {
            return Ok(false);
        }
        return Ok(&pe[..4] == b"PE\0\0" && (&pe[4..] == b"\x64\x86" || &pe[4..] == b"\x64\xaa"));
    }
    Ok(false)
}

pub fn validate_cli_executable(path: &Path) -> Result<PathBuf, String> {
    let meta = std::fs::symlink_metadata(path).map_err(|_| "Binaire fluxlock introuvable")?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("Le binaire fluxlock doit être un fichier exécutable régulier".into());
    }
    if path.file_name().and_then(|n| n.to_str()) != Some(cli_binary_name()) {
        return Err("Nom du binaire CLI inattendu".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let uid = unsafe { libc::geteuid() };
        let mode = meta.permissions().mode();
        if (meta.uid() != uid && meta.uid() != 0) || mode & 0o022 != 0 || mode & 0o111 == 0 {
            return Err("Permissions ou propriétaire du binaire CLI non sûrs".into());
        }
    }
    if !has_valid_executable_header(path)? {
        return Err("Format d’exécutable natif fluxlock invalide".into());
    }
    path.canonicalize()
        .map_err(|_| "Chemin canonique du binaire CLI inaccessible".into())
}

pub fn resolve_bundled_cli_binary() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?.canonicalize().ok()?;
    let sibling = exe.parent()?.join(cli_binary_name());
    validate_cli_executable(&sibling).ok()
}

pub fn default_install_dir() -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        let local = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .ok_or("Variable LOCALAPPDATA absente")?;
        let base = PathBuf::from(local);
        if !base.is_absolute() {
            return Err("Répertoire LOCALAPPDATA invalide".into());
        }
        Ok(base.join("FluXlock").join("bin"))
    }
    #[cfg(not(windows))]
    {
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .ok_or("Variable HOME absente")?;
        let base = PathBuf::from(home);
        if !base.is_absolute() || base == Path::new("/") {
            return Err("Répertoire HOME invalide".into());
        }
        Ok(base.join(".local").join("bin"))
    }
}

fn ensure_safe_dir_step(dir: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(
                    "Le répertoire d’installation CLI ne peut pas être un lien symbolique".into(),
                );
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                let uid = unsafe { libc::geteuid() };
                if meta.uid() != uid || meta.permissions().mode() & 0o022 != 0 {
                    return Err(
                        "Le répertoire d’installation CLI doit appartenir à votre compte sans écriture partagée"
                            .into(),
                    );
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(dir)
                    .map_err(|_| "Création du répertoire d’installation CLI impossible".to_string())
            }
            #[cfg(not(unix))]
            {
                std::fs::create_dir(dir)
                    .map_err(|_| "Création du répertoire d’installation CLI impossible".to_string())
            }
        }
        Err(_) => Err("Répertoire d’installation CLI inaccessible".into()),
    }
}

fn ensure_safe_install_dir(bin_dir: &Path) -> Result<(), String> {
    if !bin_dir.is_absolute() {
        return Err("Chemin d’installation CLI non absolu".into());
    }
    if let Some(parent) = bin_dir.parent() {
        if !parent.exists() {
            ensure_safe_dir_step(parent)?;
        } else {
            let meta = std::fs::symlink_metadata(parent)
                .map_err(|_| "Répertoire parent d’installation CLI inaccessible")?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err("Le répertoire parent d’installation CLI est invalide".into());
            }
        }
    }
    ensure_safe_dir_step(bin_dir)
}

fn file_sha256(path: &Path) -> Result<[u8; 32], String> {
    let mut file = crate::backup_stream::open_source(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|_| "Lecture du binaire CLI impossible".to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

fn source_is_ephemeral_mount(source: &Path) -> bool {
    source
        .to_str()
        .is_some_and(|s| s.starts_with("/tmp/.mount_") || s.starts_with("/var/tmp/.mount_"))
}

fn install_matches_source(dest: &Path, canonical_source: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(dest) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return std::fs::read_link(dest)
            .ok()
            .and_then(|target| {
                if target.is_absolute() {
                    target.canonicalize().ok()
                } else {
                    dest.parent()?.join(target).canonicalize().ok()
                }
            })
            .is_some_and(|resolved| resolved == canonical_source);
    }
    if meta.is_file() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.uid() != unsafe { libc::geteuid() } {
                return false;
            }
        }
        if let (Ok(a), Ok(b)) = (file_sha256(dest), file_sha256(canonical_source)) {
            return a == b;
        }
    }
    false
}

fn is_fluxlock_managed_install(dest: &Path, bundled: Option<&Path>) -> Result<bool, String> {
    let meta = std::fs::symlink_metadata(dest)
        .map_err(|_| "Entrée CLI installée inaccessible".to_string())?;
    if meta.is_dir() {
        return Err("Refus de supprimer un répertoire à l’emplacement du CLI".into());
    }
    if let Some(source) = bundled {
        if install_matches_source(dest, source) {
            return Ok(true);
        }
    }
    // A recognizable filename is not proof of ownership. This also protects
    // an unrelated fl symlink targeting a file that happens to be named fluxlock.
    Ok(false)
}

pub fn install_cli_binary_into(
    source: &Path,
    bin_dir: &Path,
    replace: bool,
) -> Result<PathBuf, String> {
    let canonical_source = validate_cli_executable(source)?;
    ensure_safe_install_dir(bin_dir)?;
    // Check BOTH names before publishing either. Never overwrite a foreign fl
    // merely because the primary command was absent or already up to date.
    for name in [cli_binary_name(), cli_alias_name()] {
        let dest = bin_dir.join(name);
        match std::fs::symlink_metadata(&dest) {
            Ok(meta) => {
                if meta.is_dir() || (!replace && !install_matches_source(&dest, &canonical_source))
                {
                    return Err(format!(
                        "Emplacement {name} occupé ; examinez-le avant remplacement"
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("Emplacement du CLI inaccessible".into()),
        }
    }
    install_cli_entry(&canonical_source, bin_dir, cli_alias_name(), replace)?;
    install_cli_entry(&canonical_source, bin_dir, cli_binary_name(), replace)
}

fn install_cli_entry(
    canonical_source: &Path,
    bin_dir: &Path,
    name: &str,
    replace: bool,
) -> Result<PathBuf, String> {
    let dest = bin_dir.join(name);
    if let Ok(meta) = std::fs::symlink_metadata(&dest) {
        if meta.is_dir() {
            return Err("Un répertoire occupe déjà l’emplacement du binaire CLI".into());
        }
        if !install_matches_source(&dest, &canonical_source) && !replace {
            return Err(
                "Un autre fichier existe déjà à cet emplacement ; confirmez le remplacement".into(),
            );
        }
    }

    let staged = bin_dir.join(format!(".{}.stage-{}", name, random_stage_suffix()));
    let stage_res = (|| -> Result<(), String> {
        #[cfg(unix)]
        if !source_is_ephemeral_mount(&canonical_source) {
            std::os::unix::fs::symlink(&canonical_source, &staged)
                .map_err(|_| "Création du lien symbolique fluxlock impossible".to_string())?;
            return std::fs::rename(&staged, &dest)
                .map_err(|_| "Activation du lien fluxlock impossible".to_string());
        }

        let mut reader = crate::backup_stream::open_source(&canonical_source)?;
        #[cfg(unix)]
        let mut writer = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o755)
                .open(&staged)
                .map_err(|_| "Création temporaire du binaire CLI impossible".to_string())?
        };
        #[cfg(not(unix))]
        let mut writer = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staged)
            .map_err(|_| "Création temporaire du binaire CLI impossible".to_string())?;
        std::io::copy(&mut reader, &mut writer)
            .and_then(|_| writer.sync_all())
            .map_err(|_| "Copie du binaire fluxlock impossible".to_string())?;
        drop(writer);
        std::fs::rename(&staged, &dest)
            .map_err(|_| "Installation atomique de fluxlock impossible".to_string())
    })();
    if stage_res.is_err() {
        let _ = std::fs::remove_file(&staged);
    }
    stage_res?;
    Ok(dest)
}

pub fn uninstall_cli_binary_from(
    expected_source: Option<&Path>,
    bin_dir: &Path,
) -> Result<(), String> {
    if !bin_dir.exists() {
        return Ok(());
    }
    ensure_safe_dir_step(bin_dir)?;
    // Preflight both entries before removing either one.
    for name in [cli_alias_name(), cli_binary_name()] {
        let dest = bin_dir.join(name);
        match std::fs::symlink_metadata(&dest) {
            Ok(_) => {
                if !is_fluxlock_managed_install(&dest, expected_source)? {
                    return Err(format!(
                        "Le fichier {name} provient d’une installation externe ; retrait refusé"
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("Emplacement du CLI inaccessible".into()),
        }
    }
    for name in [cli_alias_name(), cli_binary_name()] {
        uninstall_cli_entry(expected_source, &bin_dir.join(name))?;
    }
    Ok(())
}

fn uninstall_cli_entry(expected_source: Option<&Path>, dest: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(&dest) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("Emplacement du binaire CLI inaccessible".into()),
    }
    if !is_fluxlock_managed_install(&dest, expected_source)? {
        return Err(
            "Ce fichier fluxlock provient d’une installation externe ; supprimez-le manuellement ou utilisez l’installeur autonome"
                .into(),
        );
    }
    std::fs::remove_file(&dest).map_err(|_| "Suppression de la commande fluxlock impossible".into())
}

pub fn is_dir_in_path(bin_dir: &Path) -> bool {
    let Some(raw_path) = std::env::var_os("PATH") else {
        return false;
    };
    let canonical_bin = bin_dir.canonicalize().ok();
    std::env::split_paths(&raw_path).any(|entry| {
        if entry == bin_dir {
            return true;
        }
        match (&canonical_bin, entry.canonicalize().ok()) {
            (Some(a), Some(b)) => *a == b,
            _ => false,
        }
    })
}

fn path_export_hint(bin_dir: &Path) -> String {
    #[cfg(windows)]
    {
        format!("$env:Path += \";{}\"", bin_dir.display())
    }
    #[cfg(not(windows))]
    {
        if std::env::var_os("HOME")
            .map(PathBuf::from)
            .is_some_and(|home| home.join(".local").join("bin") == bin_dir)
        {
            "export PATH=\"$HOME/.local/bin:$PATH\"".into()
        } else {
            format!("export PATH=\"{}:$PATH\"", bin_dir.display())
        }
    }
}

impl Controller {
    async fn ensure_loaded(&self, root: &Path) -> Result<(bool, u64), String> {
        let mut inner = self.inner.lock().await;
        if !inner.loaded {
            let policy = read_policy(root)?;
            inner.enabled = policy.enabled;
            inner.loaded = true;
        }
        Ok((inner.enabled, inner.generation))
    }

    pub async fn status_for(
        &self,
        root: &Path,
        bundled: Option<&Path>,
        bin_dir: Option<&Path>,
    ) -> CliServiceStatus {
        let policy_res = self.ensure_loaded(root).await;
        let (enabled, policy_err) = match policy_res {
            Ok((enabled, _)) => (enabled, None),
            Err(err) => (false, Some(err)),
        };
        let transport = self.transport.borrow().clone();
        let running = transport.running && self.runtime.load(Ordering::Acquire);
        let endpoint = if running {
            transport.endpoint
        } else {
            super::rpc::endpoint_display(root).ok()
        };
        let error = policy_err.or(transport.error);

        let bundled_available = bundled.is_some();
        let bundled_path = bundled.map(|p| p.to_string_lossy().into_owned());

        let (install_path, command_installed, install_matches_bundle, in_path, path_hint) =
            if let Some(dir) = bin_dir {
                let dest = dir.join(cli_binary_name());
                let alias = dir.join(cli_alias_name());
                let exists = [&dest, &alias].iter().any(|entry| {
                    std::fs::symlink_metadata(entry).is_ok_and(|m| {
                        m.is_file() || (m.file_type().is_symlink() && entry.exists())
                    })
                });
                let matches = bundled.is_some_and(|src| {
                    install_matches_source(&dest, src) && install_matches_source(&alias, src)
                });
                let listed = is_dir_in_path(dir);
                (
                    Some(dest.to_string_lossy().into_owned()),
                    exists,
                    matches,
                    listed,
                    if listed {
                        None
                    } else {
                        Some(path_export_hint(dir))
                    },
                )
            } else {
                (None, false, false, false, None)
            };

        CliServiceStatus {
            enabled,
            running,
            endpoint,
            error,
            bundled_available,
            bundled_path,
            install_path,
            command_installed,
            install_matches_bundle,
            in_path,
            path_hint,
        }
    }

    pub async fn status(&self, root: &Path) -> CliServiceStatus {
        let bundled = resolve_bundled_cli_binary();
        let bin_dir = default_install_dir().ok();
        self.status_for(root, bundled.as_deref(), bin_dir.as_deref())
            .await
    }

    pub async fn set_enabled(&self, root: &Path, enabled: bool) -> Result<(), String> {
        write_policy(
            root,
            &PersistedPolicy {
                version: 1,
                enabled,
            },
        )?;
        let generation = {
            let mut inner = self.inner.lock().await;
            inner.enabled = enabled;
            inner.loaded = true;
            inner.generation = inner.generation.wrapping_add(1);
            inner.generation
        };
        self.changed.notify_one();

        if !self.runtime.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut rx = self.transport.subscribe();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let state = rx.borrow().clone();
                if state.generation > generation {
                    return Ok(());
                }
                if state.generation == generation {
                    if let Some(err) = state.error {
                        return Err(err);
                    }
                    if state.running == enabled {
                        return Ok(());
                    }
                }
                rx.changed()
                    .await
                    .map_err(|_| "Superviseur du service CLI interrompu".to_string())?;
            }
        })
        .await
        .map_err(|_| "Délai d’application de l’état du service CLI dépassé".to_string())?
    }

    pub async fn supervise<S: super::rpc::StateSource>(&self, source: S, root: PathBuf) {
        self.runtime.store(true, Ordering::Release);
        let _guard = RuntimeGuard(self);
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            let (enabled, generation) = match self.ensure_loaded(&root).await {
                Ok(pair) => pair,
                Err(err) => {
                    self.transport.send_replace(RuntimeState {
                        generation: 0,
                        running: false,
                        endpoint: None,
                        error: Some(err),
                    });
                    tokio::select! {
                        _ = &mut changed => {},
                        _ = tokio::time::sleep(Duration::from_secs(2)) => {},
                    }
                    continue;
                }
            };

            if !enabled {
                self.transport.send_replace(RuntimeState {
                    generation,
                    running: false,
                    endpoint: None,
                    error: None,
                });
                changed.await;
                continue;
            }

            let (stop_tx, stop_rx) = watch::channel(false);
            let (ready_tx, mut ready_rx) = oneshot::channel::<String>();
            let mut serving = Box::pin(super::rpc::serve_local_ready(
                source.clone(),
                root.clone(),
                stop_rx,
                Some(ready_tx),
            ));
            let mut ready_open = true;
            let mut serve_err: Option<String> = None;

            loop {
                tokio::select! {
                    ep = &mut ready_rx, if ready_open => {
                        ready_open = false;
                        if let Ok(endpoint) = ep {
                            self.transport.send_replace(RuntimeState {
                                generation,
                                running: true,
                                endpoint: Some(endpoint),
                                error: None,
                            });
                        }
                    }
                    res = &mut serving => {
                        if let Err(err) = res {
                            serve_err = Some(err);
                        }
                        break;
                    }
                    _ = &mut changed => {
                        let _ = stop_tx.send(true);
                        let _ = serving.await;
                        break;
                    }
                }
            }

            if let Some(err) = serve_err {
                self.transport.send_replace(RuntimeState {
                    generation,
                    running: false,
                    endpoint: None,
                    error: Some(err),
                });
                let retry_changed = self.changed.notified();
                tokio::select! {
                    _ = retry_changed => {},
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {},
                }
            }
        }
    }
}

fn main_window(window: &WebviewWindow) -> Result<(), String> {
    if window.label() != "main" {
        return Err("Fenêtre développeur non autorisée".into());
    }
    Ok(())
}

async fn ensure_writable() -> Result<(), String> {
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        Err("Action indisponible : coffre en lecture seule".into())
    } else {
        Ok(())
    }
}

#[tauri::command]
pub async fn cli_service_status(
    window: WebviewWindow,
    state: State<'_, AppState>,
    context: VaultContext,
) -> Result<CliServiceStatus, String> {
    main_window(&window)?;
    let _lease = crate::vault::access(&state, &context).await?;
    crate::validate_session(&state).await?;
    let root = crate::hidden_storage::get_hidden_database_dir()?;
    Ok(state.cli_service.status(&root).await)
}

#[tauri::command]
pub async fn cli_service_change(
    window: WebviewWindow,
    state: State<'_, AppState>,
    context: VaultContext,
    change: CliServiceChange,
) -> Result<CliServiceStatus, String> {
    main_window(&window)?;
    let _lease = crate::vault::access(&state, &context).await?;
    crate::validate_session(&state).await?;
    ensure_writable().await?;
    let root = crate::hidden_storage::get_hidden_database_dir()?;

    match change {
        CliServiceChange::SetEnabled { enabled } => {
            state.cli_service.set_enabled(&root, enabled).await?;
        }
        CliServiceChange::InstallCommand { replace } => {
            let source = resolve_bundled_cli_binary().ok_or_else(|| {
                "Le binaire compagnon fluxlock n’est pas présent dans ce paquet applicatif ; compilez-le ou utilisez l’archive CLI autonome"
                    .to_string()
            })?;
            let bin_dir = default_install_dir()?;
            tokio::task::spawn_blocking(move || {
                install_cli_binary_into(&source, &bin_dir, replace)
            })
            .await
            .map_err(|_| "Tâche d’installation du CLI interrompue".to_string())??;
        }
        CliServiceChange::UninstallCommand => {
            let bundled = resolve_bundled_cli_binary();
            let bin_dir = default_install_dir()?;
            tokio::task::spawn_blocking(move || {
                uninstall_cli_binary_from(bundled.as_deref(), &bin_dir)
            })
            .await
            .map_err(|_| "Tâche de désinstallation du CLI interrompue".to_string())??;
        }
    }

    Ok(state.cli_service.status(&root).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn write_synthetic_cli(dir: &Path) -> PathBuf {
        let path = dir.join(cli_binary_name());
        #[cfg(target_os = "macos")]
        let bytes = {
            let mut b = vec![0xcf, 0xfa, 0xed, 0xfe];
            let cpu: u32 = if cfg!(target_arch = "aarch64") {
                0x0100_000c
            } else {
                0x0100_0007
            };
            b.extend_from_slice(&cpu.to_le_bytes());
            b.resize(64, 0);
            b
        };
        #[cfg(all(unix, not(target_os = "macos")))]
        let bytes = {
            let mut b = vec![0u8; 64];
            b[..6].copy_from_slice(b"\x7fELF\x02\x01");
            let machine: u16 = if cfg!(target_arch = "aarch64") {
                183
            } else {
                62
            };
            b[18..20].copy_from_slice(&machine.to_le_bytes());
            b
        };
        #[cfg(windows)]
        let bytes = {
            let mut b = vec![0u8; 70];
            b[..2].copy_from_slice(b"MZ");
            b[60..64].copy_from_slice(&64u32.to_le_bytes());
            b[64..70].copy_from_slice(b"PE\0\0\x64\x86");
            b
        };
        std::fs::write(&path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        path
    }

    #[tokio::test]
    async fn cli_service_controller_toggles_listener_and_persists_policy() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("profile");
        crate::vault::private_directory(&root).unwrap();

        let state = Arc::new(crate::vault::tests::state());
        let controller = Arc::new(Controller::default());

        let task_controller = controller.clone();
        let task_state = state.clone();
        let task_root = root.clone();
        let handle = tokio::spawn(async move {
            task_controller.supervise(task_state, task_root).await;
        });

        // Wait until default enabled=true listener comes up
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if controller.status(&root).await.running {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("CLI listener must start by default");

        assert!(super::super::rpc::available(&root).await.unwrap());

        // Disable at runtime -> listener unbinds and policy persists false
        controller.set_enabled(&root, false).await.unwrap();
        let disabled = controller.status(&root).await;
        assert!(!disabled.enabled);
        assert!(!disabled.running);
        assert!(!super::super::rpc::available(&root).await.unwrap());
        assert!(!read_policy(&root).unwrap().enabled);

        // Re-enable at runtime -> listener binds again and policy persists true
        controller.set_enabled(&root, true).await.unwrap();
        let reenabled = controller.status(&root).await;
        assert!(reenabled.enabled);
        assert!(reenabled.running);
        assert!(super::super::rpc::available(&root).await.unwrap());
        assert!(read_policy(&root).unwrap().enabled);

        handle.abort();
    }

    #[test]
    fn cli_installer_enforces_headers_permissions_and_foreign_file_protection() {
        let temp = tempfile::tempdir().unwrap();
        let bundle_dir = temp.path().join("bundle");
        let bin_dir = temp.path().join("bin");
        std::fs::create_dir_all(&bundle_dir).unwrap();

        let source = write_synthetic_cli(&bundle_dir);
        let installed = install_cli_binary_into(&source, &bin_dir, false).unwrap();
        let alias = bin_dir.join(cli_alias_name());
        assert!(installed.exists());
        assert!(install_matches_source(
            &alias,
            &source.canonicalize().unwrap()
        ));
        assert!(install_matches_source(
            &installed,
            &source.canonicalize().unwrap()
        ));

        // Idempotent re-install without replace succeeds when pointing to same source
        install_cli_binary_into(&source, &bin_dir, false).unwrap();

        // Replace installed command with an unrelated foreign file -> must refuse without replace=true
        std::fs::remove_file(&installed).unwrap();
        std::fs::write(&installed, b"foreign binary").unwrap();
        assert!(install_cli_binary_into(&source, &bin_dir, false).is_err());
        assert!(
            uninstall_cli_binary_from(Some(&source.canonicalize().unwrap()), &bin_dir).is_err()
        );

        // Explicit replace=true succeeds, then uninstall succeeds cleanly
        install_cli_binary_into(&source, &bin_dir, true).unwrap();
        uninstall_cli_binary_from(Some(&source.canonicalize().unwrap()), &bin_dir).unwrap();
        assert!(std::fs::symlink_metadata(&installed).is_err());
        assert!(std::fs::symlink_metadata(&alias).is_err());

        // A foreign alias is checked before the primary is published/deleted.
        std::fs::write(&alias, b"foreign alias").unwrap();
        assert!(install_cli_binary_into(&source, &bin_dir, false).is_err());
        assert!(!installed.exists());
        install_cli_binary_into(&source, &bin_dir, true).unwrap();
        std::fs::remove_file(&alias).unwrap();
        std::fs::write(&alias, b"foreign alias").unwrap();
        assert!(uninstall_cli_binary_from(Some(&source), &bin_dir).is_err());
        assert!(installed.exists());

        #[cfg(unix)]
        {
            let foreign_dir = temp.path().join("foreign-fluxlock");
            std::fs::create_dir(&foreign_dir).unwrap();
            let foreign = foreign_dir.join(cli_binary_name());
            std::fs::write(&foreign, b"foreign application").unwrap();
            std::fs::remove_file(&alias).unwrap();
            std::os::unix::fs::symlink(&foreign, &alias).unwrap();
            assert!(!is_fluxlock_managed_install(&alias, Some(&source)).unwrap());
            assert!(!is_fluxlock_managed_install(&alias, None).unwrap());
            assert!(uninstall_cli_binary_from(Some(&source), &bin_dir).is_err());
            assert!(alias.is_symlink() && installed.exists() && foreign.exists());
        }

        // World-writable binary must be rejected on Unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o777)).unwrap();
            assert!(validate_cli_executable(&source).is_err());
        }
    }
}
