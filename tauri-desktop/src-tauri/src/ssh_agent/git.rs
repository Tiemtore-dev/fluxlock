//! Local repository configuration, explicit programs and reversible public policy.
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::{Zeroize, Zeroizing};
const MAX: u64 = 1024 * 1024;
const KEYS: [&str; 7] = [
    "gpg.format",
    "user.signingkey",
    "gpg.ssh.program",
    "gpg.ssh.allowedsignersfile",
    "gpg.ssh.revocationfile",
    "commit.gpgsign",
    "tag.gpgsign",
];
fn err() -> String {
    "Configuration Git refusée ou dépôt modifié ; aucun détail de configuration sensible n’est affiché".into()
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Options {
    pub repository: String,
    pub git: String,
    pub ssh_keygen: String,
    pub principal: String,
    pub valid_days: u32,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    version: u8,
    git_dir: PathBuf,
    git: PathBuf,
    policy: PathBuf,
    public_key: String,
    before: BTreeMap<String, Vec<String>>,
    after: BTreeMap<String, Vec<String>>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SealedReceipt {
    version: u8,
    ciphertext: String,
}
async fn receipt_key(
    state: &crate::AppState,
    dir: &Path,
) -> Result<crate::secure_key::SecureKey, String> {
    let user = crate::validate_session(state).await?;
    let master = crate::get_or_fetch_vault_key(state, user).await?;
    let database = state.db.lock().await;
    let db = database.as_ref().ok_or_else(err)?;
    let mut connection = db.pool.acquire().await.map_err(|_| err())?;
    let (root, _) = crate::record_crypto::metadata(&mut connection).await?;
    let info = serde_json::to_vec(&(
        "fluxlock/git-receipt/2",
        &root,
        user,
        dir.to_str().ok_or_else(err)?,
    ))
    .map_err(|_| err())?;
    master.use_key(|key| {
        let derived =
            secure_vault_crypto::derive_key_hkdf(key, Some(b"fluxlock/local-policy/2"), &info, 32)
                .map_err(|_| err())?;
        Ok(crate::secure_key::SecureKey::from_slice(
            derived.expose_secret(),
        ))
    })
}
impl Drop for Receipt {
    fn drop(&mut self) {
        for values in self.before.values_mut().chain(self.after.values_mut()) {
            values.zeroize();
        }
    }
}
#[derive(Serialize)]
pub struct ResultInfo {
    repository: PathBuf,
    receipt: PathBuf,
    policy: PathBuf,
    revoked: bool,
    restored: bool,
}
fn read(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let metadata = fs::symlink_metadata(path).map_err(|_| err())?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > MAX {
        return Err(err());
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(|_| err())?;
    if !file.metadata().map_err(|_| err())?.is_file() {
        return Err(err());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX as usize + 1));
    file.take(MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| err())?;
    if bytes.len() > MAX as usize {
        return Err(err());
    }
    Ok(bytes)
}
fn executable(path: &str) -> Result<PathBuf, String> {
    let path = Path::new(path);
    if !path.is_absolute() {
        return Err("Choisissez le chemin absolu du programme Git/ssh-keygen".into());
    }
    let path = path.canonicalize().map_err(|_| err())?;
    if !path.is_file() {
        return Err(err());
    }
    #[cfg(windows)]
    if !path
        .extension()
        .is_some_and(|v| v.eq_ignore_ascii_case("exe"))
    {
        return Err(err());
    }
    Ok(path)
}
fn repository(path: &str) -> Result<(PathBuf, PathBuf), String> {
    let root = Path::new(path).canonicalize().map_err(|_| err())?;
    let dir = root.join(".git");
    let m = fs::symlink_metadata(&dir).map_err(|_| {
        "Choisissez un dépôt Git ordinaire (worktrees liés et bare non pris en charge)".to_owned()
    })?;
    if !m.is_dir() || m.file_type().is_symlink() {
        return Err("Choisissez un dépôt Git ordinaire, sans redirection .git".into());
    }
    read(&dir.join("config"))?;
    if dir
        .join("config.worktree")
        .try_exists()
        .map_err(|_| err())?
    {
        return Err("Configuration worktree Git non prise en charge automatiquement".into());
    }
    Ok((root, dir))
}
struct Lock {
    path: PathBuf,
    file: Option<std::fs::File>,
    published: bool,
}
impl Lock {
    fn new(dir: &Path) -> Result<Self, String> {
        let path = dir.join("config.lock");
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(&path)
            .map_err(|_| "Configuration Git occupée ; réessayez".to_owned())?;
        Ok(Self {
            path,
            file: Some(file),
            published: false,
        })
    }
    fn publish(&mut self, bytes: &[u8], config: &Path) -> Result<(), String> {
        let file = self.file.as_mut().ok_or_else(err)?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| err())?;
        self.file.take();
        fs::rename(&self.path, config).map_err(|_| err())?;
        self.published = true;
        Ok(())
    }
}
impl Drop for Lock {
    fn drop(&mut self) {
        self.file.take();
        if !self.published && self.path.exists() {
            let _ = crate::sensitive_temp::erase(&self.path);
        }
    }
}
struct Output {
    status: std::process::ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}
impl Drop for Output {
    fn drop(&mut self) {
        self.stdout.zeroize();
        self.stderr.zeroize();
    }
}
async fn command(git: &Path, args: &[&std::ffi::OsStr]) -> Result<Output, String> {
    let mut process = tokio::process::Command::new(git);
    process
        .env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("PATH", if cfg!(windows) { "" } else { "/usr/bin:/bin" })
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .args(args)
        .kill_on_drop(true);
    #[cfg(windows)]
    for name in ["SystemRoot", "WINDIR"] {
        if let Some(value) = std::env::var_os(name) {
            process.env(name, value);
        }
    }
    let mut child = process.spawn().map_err(|_| err())?;
    let stdout = child.stdout.take().ok_or_else(err)?;
    let stderr = child.stderr.take().ok_or_else(err)?;
    async fn bounded<R: tokio::io::AsyncRead + Unpin>(
        stream: R,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        use tokio::io::AsyncReadExt;
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX as usize + 1));
        stream
            .take(MAX + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(|_| err())?;
        if bytes.len() > MAX as usize {
            return Err("Sortie du programme Git trop volumineuse".into());
        }
        Ok(bytes)
    }
    let (status, mut stdout, mut stderr) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::try_join!(
            async { child.wait().await.map_err(|_| err()) },
            bounded(stdout),
            bounded(stderr)
        )
    })
    .await
    .map_err(|_| "Programme Git expiré".to_owned())??;
    Ok(Output {
        status,
        stdout: std::mem::take(&mut *stdout),
        stderr: std::mem::take(&mut *stderr),
    })
}
async fn get(git: &Path, file: &Path, key: &str) -> Result<Vec<String>, String> {
    let mut output = command(
        git,
        &[
            "config".as_ref(),
            "--file".as_ref(),
            file.as_os_str(),
            "--no-includes".as_ref(),
            "--null".as_ref(),
            "--get-all".as_ref(),
            key.as_ref(),
        ],
    )
    .await?;
    if output.status.code() == Some(1) {
        return Ok(vec![]);
    }
    if !output.status.success() || output.stdout.len() > MAX as usize {
        return Err(err());
    }
    let bytes = Zeroizing::new(std::mem::take(&mut output.stdout));
    if !bytes.ends_with(&[0]) {
        return Err(err());
    }
    bytes[..bytes.len() - 1]
        .split(|b| *b == 0)
        .map(|v| String::from_utf8(v.to_vec()).map_err(|_| err()))
        .collect()
}
async fn set(git: &Path, file: &Path, key: &str, values: &[String]) -> Result<(), String> {
    let output = command(
        git,
        &[
            "config".as_ref(),
            "--file".as_ref(),
            file.as_os_str(),
            "--no-includes".as_ref(),
            "--unset-all".as_ref(),
            key.as_ref(),
        ],
    )
    .await?;
    if !output.status.success() && output.status.code() != Some(5) {
        return Err(err());
    }
    for value in values {
        let output = command(
            git,
            &[
                "config".as_ref(),
                "--file".as_ref(),
                file.as_os_str(),
                "--no-includes".as_ref(),
                "--add".as_ref(),
                key.as_ref(),
                value.as_ref(),
            ],
        )
        .await?;
        if !output.status.success() {
            return Err(err());
        }
    }
    Ok(())
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|_| err())?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| err())
}
pub async fn configure(
    state: &crate::AppState,
    context: &crate::vault::VaultContext,
    options: Options,
    public_key: String,
) -> Result<ResultInfo, String> {
    let _lease = crate::vault::access(state, context).await?;
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Coffre en lecture seule".into());
    }
    if options.principal.is_empty()
        || options.principal.len() > 254
        || !options
            .principal
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"@._+-".contains(&c))
        || !(1..=3650).contains(&options.valid_days)
    {
        return Err("Principal Git ou durée de validité invalide".into());
    }
    let git = executable(&options.git)?;
    let keygen = executable(&options.ssh_keygen)?;
    let (root, dir) = repository(&options.repository)?;
    let mut lock = Lock::new(&dir)?;
    let config = dir.join("config");
    let original = read(&config)?;
    let receipt_path = dir.join("fluxlock-signing.json");
    if receipt_path.try_exists().map_err(|_| err())? {
        return Err(
            "Une configuration FluXlock existe ; restaurez-la avant d’en créer une autre".into(),
        );
    }
    let scratch = crate::sensitive_temp::SensitiveDir::new_in(&dir).map_err(|_| err())?;
    let stage = scratch.path().join("config");
    write_new(&stage, &original)?;
    let mut before = BTreeMap::new();
    for key in KEYS {
        before.insert(key.into(), get(&git, &stage, key).await?);
    }
    // Values after a local include could override signing policy. Refuse those
    // files rather than claiming that ignored includes have been constrained.
    if !get(&git, &stage, "include.path").await?.is_empty() {
        return Err("Retirez les includes locaux avant la configuration automatique Git".into());
    }
    let out = command(
        &git,
        &[
            "config".as_ref(),
            "--file".as_ref(),
            stage.as_os_str(),
            "--no-includes".as_ref(),
            "--name-only".as_ref(),
            "--get-regexp".as_ref(),
            "^includeif\\.".as_ref(),
        ],
    )
    .await?;
    if out.status.success() {
        return Err(
            "Les includes conditionnels locaux exigent une configuration Git manuelle".into(),
        );
    }
    if out.status.code() != Some(1) {
        return Err(err());
    }
    let policy = dir.join(format!("fluxlock-signing-{}", uuid::Uuid::new_v4()));
    crate::vault::private_directory(&policy)?;
    let public_key = public_key
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    let until = (chrono::Utc::now() + chrono::Duration::days(options.valid_days as i64))
        .format("%Y%m%d%H%M%SZ")
        .to_string();
    write_new(
        &policy.join("allowed_signers"),
        format!(
            "{} namespaces=\"git\",valid-before=\"{}\" {}\n",
            options.principal, until, public_key
        )
        .as_bytes(),
    )?;
    write_new(&policy.join("revoked_keys"), b"")?;
    let after: BTreeMap<String, Vec<String>> = [
        ("gpg.format", "ssh".into()),
        ("user.signingkey", format!("key::{public_key}")),
        (
            "gpg.ssh.program",
            keygen.to_str().ok_or_else(err)?.to_owned(),
        ),
        (
            "gpg.ssh.allowedsignersfile",
            policy
                .join("allowed_signers")
                .to_str()
                .ok_or_else(err)?
                .to_owned(),
        ),
        (
            "gpg.ssh.revocationfile",
            policy
                .join("revoked_keys")
                .to_str()
                .ok_or_else(err)?
                .to_owned(),
        ),
        ("commit.gpgsign", "true".into()),
        ("tag.gpgsign", "true".into()),
    ]
    .into_iter()
    .map(|(k, v)| (k.into(), vec![v]))
    .collect();
    for (key, values) in &after {
        set(&git, &stage, key, values).await?;
    }
    if read(&config)?.as_slice() != original.as_slice() {
        return Err(err());
    }
    let receipt = Receipt {
        version: 1,
        git_dir: dir.clone(),
        git,
        policy: policy.clone(),
        public_key,
        before,
        after,
    };
    let plain = Zeroizing::new(serde_json::to_string(&receipt).map_err(|_| err())?);
    // Authentication also covers every value later restored to Git config.
    let key = receipt_key(state, &dir).await?;
    let sealed = SealedReceipt {
        version: 2,
        ciphertext: crate::crypto::encrypt_data_secure(&plain, &key).map_err(|_| err())?,
    };
    let encoded = serde_json::to_vec(&sealed).map_err(|_| err())?;
    if encoded.len() > MAX as usize {
        return Err("Reçu Git trop volumineux".into());
    }
    write_new(&receipt_path, &encoded)?;
    // Receipt precedes the atomic config commit. If interrupted here, undo
    // also accepts unchanged original values and completes recovery.
    crate::validate_session(state).await?;
    lock.publish(&read(&stage)?, &config)?;
    Ok(ResultInfo {
        repository: root,
        receipt: receipt_path,
        policy,
        revoked: false,
        restored: false,
    })
}
pub async fn undo_or_revoke(
    state: &crate::AppState,
    context: &crate::vault::VaultContext,
    repository_path: &str,
    revoke: bool,
    git_path: &str,
) -> Result<ResultInfo, String> {
    let _lease = crate::vault::access(state, context).await?;
    if crate::security_monitor::get_security_monitor()
        .is_readonly()
        .await
    {
        return Err("Coffre en lecture seule".into());
    }
    let (root, dir) = repository(repository_path)?;
    let mut lock = Lock::new(&dir)?;
    let receipt_path = dir.join("fluxlock-signing.json");
    // Legacy plaintext receipts cannot be authenticated retroactively. Preserve
    // them for manual recovery; never execute or restore their instructions.
    let sealed: SealedReceipt = serde_json::from_slice(&read(&receipt_path)?).map_err(|_| {
        "Reçu Git non authentifié ; examinez la configuration pour une restauration manuelle"
    })?;
    if sealed.version != 2 || !sealed.ciphertext.starts_with("v2:") {
        return Err(err());
    }
    let key = receipt_key(state, &dir).await?;
    let plain = Zeroizing::new(
        crate::crypto::decrypt_data_secure(&sealed.ciphertext, &key).map_err(|_| err())?,
    );
    let receipt: Receipt = serde_json::from_str(&plain).map_err(|_| err())?;
    if receipt.version != 1
        || receipt.git_dir != dir
        || receipt.policy.parent() != Some(dir.as_path())
        || !receipt
            .policy
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.starts_with("fluxlock-signing-"))
        || receipt.before.len() != KEYS.len()
        || receipt.after.len() != KEYS.len()
        || KEYS
            .iter()
            .any(|k| !receipt.before.contains_key(*k) || !receipt.after.contains_key(*k))
    {
        return Err(err());
    }
    let metadata = fs::symlink_metadata(&receipt.policy).map_err(|_| err())?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(err());
    }
    // A repository receipt is untrusted input, never executable authority.
    // The owner must independently select the program for this invocation.
    let git = executable(git_path)?;
    let config = dir.join("config");
    let original = read(&config)?;
    let scratch = crate::sensitive_temp::SensitiveDir::new_in(&dir).map_err(|_| err())?;
    let stage = scratch.path().join("config");
    write_new(&stage, &original)?;
    let mut active = true;
    let mut original_values = true;
    for key in KEYS {
        let values = get(&git, &stage, key).await?;
        active &= values == receipt.after[key];
        original_values &= values == receipt.before[key];
    }
    if !active && !original_values {
        return Err("La configuration Git a été modifiée depuis l’activation ; restauration refusée pour préserver vos changements".into());
    }
    crate::validate_session(state).await?;
    if revoke {
        if !active {
            return Err("Cette configuration Git n’est pas active".into());
        }
        let path = receipt.policy.join("revoked_keys");
        let _current = read(&path)?;
        let mut stage = tempfile::NamedTempFile::new_in(&receipt.policy).map_err(|_| err())?;
        stage
            .write_all(format!("{}\n", receipt.public_key).as_bytes())
            .and_then(|_| stage.as_file().sync_all())
            .map_err(|_| err())?;
        stage.persist(&path).map_err(|_| err())?;
    } else {
        for (key, values) in &receipt.before {
            set(&git, &stage, key, values).await?;
        }
        if read(&config)?.as_slice() != original.as_slice() {
            return Err(err());
        }
        crate::validate_session(state).await?;
        lock.publish(&read(&stage)?, &config)?;
        fs::remove_file(&receipt_path).map_err(|_| err())?;
    }
    Ok(ResultInfo {
        repository: root,
        receipt: receipt_path,
        policy: receipt.policy.clone(),
        revoked: revoke,
        restored: !revoke,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn published_lock_never_removes_a_later_git_writers_lock() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config");
        let mut first = Lock::new(dir.path()).unwrap();
        first.publish(b"[core]\n", &config).unwrap();
        let second = Lock::new(dir.path()).unwrap();
        drop(first);
        assert!(dir.path().join("config.lock").exists());
        assert!(Lock::new(dir.path()).is_err());
        drop(second);
        assert!(!dir.path().join("config.lock").exists());
        assert_eq!(&*read(&config).unwrap(), b"[core]\n");
    }
    #[cfg(unix)]
    #[test]
    fn unpublished_config_lock_is_overwritten_before_removal() {
        use std::io::{Seek, SeekFrom};
        let dir = tempfile::tempdir().unwrap();
        let mut lock = Lock::new(dir.path()).unwrap();
        lock.file
            .as_mut()
            .unwrap()
            .write_all(b"synthetic config secret")
            .unwrap();
        let mut witness = std::fs::File::open(&lock.path).unwrap();
        drop(lock);
        witness.seek(SeekFrom::Start(0)).unwrap();
        let mut bytes = Vec::new();
        witness.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes.len(), 23);
        assert!(bytes.iter().all(|b| *b == 0));
        assert!(!dir.path().join("config.lock").exists());
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn subprocess_output_is_bounded_and_rejected_before_timeout() {
        let started = std::time::Instant::now();
        let result = command(Path::new("/usr/bin/yes"), &[]).await;
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
