use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};
#[derive(Clone, Copy, Deserialize, Serialize, ValueEnum, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Passwords,
    Notes,
    Totp,
    Files,
    Cards,
    Documents,
    Keys,
    Passkeys,
}
impl Kind {
    pub fn table(self) -> &'static str {
        match self {
            Self::Passwords => "passwords",
            Self::Notes => "secure_notes",
            Self::Totp => "totp_entries",
            Self::Files => "secure_files",
            Self::Cards => "payment_cards",
            Self::Documents => "identity_documents",
            Self::Keys => "secure_keys",
            Self::Passkeys => "passkeys",
        }
    }
}
#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Vaults,
    Status,
    Unlock,
    Lock,
    SelectVault {
        id: String,
    },
    CreateVault {
        name: String,
        username: String,
        email: String,
    },
    RenameVault {
        name: String,
    },
    List {
        kind: Kind,
        offset: i64,
        limit: i64,
    },
    Get {
        kind: Kind,
        id: i64,
        reveal: bool,
    },
    Put {
        kind: Kind,
        id: Option<i64>,
        record: Value,
    },
    Delete {
        kind: Kind,
        id: i64,
        revision: Option<i64>,
    },
    GenerateKey {
        record: Value,
    },
    ImportTotp {
        record: Value,
    },
    TotpCode {
        id: i64,
        source: String,
    },
    PasskeyRegister {
        origin: String,
        options: Value,
    },
    PasskeyAuthenticate {
        id: i64,
        origin: String,
        options: Value,
    },
    FileAdd {
        path: String,
    },
    FileExport {
        id: i64,
        path: String,
    },
    NoteExport {
        id: i64,
        path: String,
    },
    BackupCreate {
        path: String,
    },
    BackupRestore {
        path: String,
        archive_password: String,
        #[serde(default)]
        mode: crate::commands::RestoreMode,
        #[serde(default)]
        new_vault_name: Option<String>,
    },
    BackupInspect {
        path: String,
    },
    CsvImport {
        record: Value,
    },
    CsvExport {
        record: Value,
    },
    Credentials {
        bindings: Vec<super::process::Binding>,
    },
    SshStatus,
    SshPublic {
        id: i64,
    },
    GitConfigure {
        id: i64,
        options: crate::ssh_agent::git::Options,
    },
    GitPolicy {
        repository: String,
        revoke: bool,
        git: String,
    },
    SshStart {
        configuration: crate::ssh_agent::Configuration,
    },
    SshStop,
    SshRevoke {
        id: i64,
    },
    SshDecide {
        id: String,
        allow: bool,
    },
    SyncStatus,
    SyncPeers,
    SyncConfigure {
        peer: String,
        enabled: bool,
        group: Option<String>,
    },
    SyncConflicts {
        after: Option<String>,
    },
    SyncVersion {
        id: String,
        reveal: bool,
    },
    SyncResolve {
        object: String,
        chosen: String,
    },
    SyncPairStart {
        cross_network: bool,
    },
    SyncPairJoin {
        code: String,
    },
    SyncPairStatus {
        id: String,
    },
    SyncVisibility {
        enabled: bool,
    },
}
impl Action {
    /// These operations use the process identity even with a locked vault.
    pub(super) fn host_channel(&self) -> bool {
        matches!(self, Self::Vaults | Self::Status | Self::SelectVault { .. } | Self::Lock
            | Self::BackupInspect { .. } | Self::CreateVault { .. })
    }
    pub(super) fn requires_service_password(&self) -> bool {
        matches!(
            self,
            Self::CreateVault { .. }
                | Self::PasskeyRegister { .. }
                | Self::PasskeyAuthenticate { .. }
                | Self::BackupCreate { .. }
                | Self::BackupRestore { .. }
                | Self::CsvImport { .. }
                | Self::CsvExport { .. }
        )
    }
    pub(super) fn wipe(&mut self) {
        match self {
            Self::Put { record, .. }
            | Self::GenerateKey { record }
            | Self::ImportTotp { record }
            | Self::CsvImport { record }
            | Self::CsvExport { record } => crate::sync_journal::wipe_json(record),
            Self::PasskeyRegister { options, .. } | Self::PasskeyAuthenticate { options, .. } => {
                crate::sync_journal::wipe_json(options)
            }
            Self::BackupRestore {
                archive_password, ..
            } => archive_password.zeroize(),
            Self::SyncPairJoin { code } => code.zeroize(),
            _ => {}
        }
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u8,
    pub vault: Option<String>,
    pub password: String,
    pub action: Action,
    pub ttl: u64,
}
impl Drop for Request {
    fn drop(&mut self) {
        self.password.zeroize();
        self.action.wipe();
    }
}
#[derive(Deserialize, Serialize)]
pub struct Failure {
    pub code: u8,
    pub message: String,
}
impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self { code: 5, message }
    }
}
impl From<&str> for Failure {
    fn from(message: &str) -> Self {
        Self::from(message.to_owned())
    }
}
#[derive(Deserialize, Serialize)]
pub struct Reply {
    pub ok: bool,
    pub data: Value,
    pub error: Option<Failure>,
}
impl Drop for Reply {
    fn drop(&mut self) {
        crate::sync_journal::wipe_json(&mut self.data);
    }
}
impl Reply {
    pub fn result(result: Result<Value, Failure>) -> Self {
        match result {
            Ok(data) => Self {
                ok: true,
                data,
                error: None,
            },
            Err(error) => Self {
                ok: false,
                data: Value::Null,
                error: Some(error),
            },
        }
    }
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        serde_json::to_vec(self)
            .map(Zeroizing::new)
            .map_err(|_| "Réponse CLI illisible".into())
    }
}
pub fn parse<T: serde::de::DeserializeOwned>(value: &Value) -> Result<T, String> {
    let encoded = Zeroizing::new(serde_json::to_vec(value).map_err(|_| "Entrée JSON invalide")?);
    serde_json::from_slice(&encoded).map_err(|_| "Champs JSON invalides pour cette commande".into())
}
pub fn json<T: Serialize>(value: T) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|_| "Réponse non sérialisable".into())
}
