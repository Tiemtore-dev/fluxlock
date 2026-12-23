use super::{
    model::{self, Action, Failure, Kind, Reply, Request},
    rpc,
};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::{
    io::{self, BufRead, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use zeroize::Zeroizing;
const MAX_INPUT: u64 = 64 * 1024 * 1024;
#[derive(Parser)]
#[command(
    name = "fluxlock",
    version,
    about = "CLI Personnel — mêmes coffres et services natifs que l’application"
)]
pub struct Program {
    /// Racine du catalogue (défaut : profil de l’application)
    #[arg(long, global = true)]
    root: Option<PathBuf>,
    /// UUID du coffre ; aucune base alternative n’est créée
    #[arg(long, global = true)]
    vault: Option<String>,
    /// Lire le mot de passe maître sur la première ligne stdin
    #[arg(long, global = true, conflicts_with = "password_json_stdin")]
    password_stdin: bool,
    /// Première ligne stdin = chaîne JSON (permet un mot de passe contenant un retour à la ligne)
    #[arg(long, global = true, conflicts_with = "password_stdin")]
    password_json_stdin: bool,
    /// Sortie JSON compacte pour les scripts (texte lisible par défaut)
    #[arg(long, global = true)]
    json: bool,
    /// Durée maximale de la commande (1–3600 secondes)
    #[arg(long,global=true,default_value_t=300,value_parser=clap::value_parser!(u64).range(1..=3600))]
    timeout: u64,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Catalogue et choix explicite du coffre
    Vault {
        #[command(subcommand)]
        command: Vault,
    },
    /// État sans secret
    Status,
    /// Vérifier le mot de passe pour une commande ; aucune session sur disque
    Unlock,
    /// Verrouiller le coffre sélectionné
    Lock,
    /// Service local pour CLI/GUI ; --unlock ouvre une session bornée en mémoire
    Serve {
        #[arg(long)]
        unlock: bool,
        #[arg(long,default_value_t=300,value_parser=clap::value_parser!(u64).range(1..=3600))]
        ttl: u64,
    },
    /// CRUD des types Personnel (fichiers et passkeys suivent leurs commandes dédiées)
    Item {
        #[command(subcommand)]
        command: Item,
    },
    Key {
        #[command(subcommand)]
        command: Key,
    },
    Totp {
        #[command(subcommand)]
        command: Totp,
    },
    /// Client WebAuthn manuel ; --origin est déclaré par l’utilisateur, sans vérification d’un navigateur
    Passkey {
        #[command(subcommand)]
        command: Passkey,
    },
    File {
        #[command(subcommand)]
        command: File,
    },
    Backup {
        #[command(subcommand)]
        command: Backup,
    },
    Csv {
        #[command(subcommand)]
        command: Csv,
    },
    Sync {
        #[command(subcommand)]
        command: Sync,
    },
    /// Agent SSH Personnel : clés choisies, TTL et budget, confirmation par défaut
    Ssh {
        #[command(subcommand)]
        command: Ssh,
    },
    /// Signatures SSH : configuration locale réversible d’un dépôt choisi
    Git {
        #[command(subcommand)]
        command: Git,
    },
    /// Exécuter un programme avec les seuls credentials choisis dans le manifeste JSON
    #[command(alias = "exec")]
    Run {
        #[arg(long, default_value = "-")]
        input: PathBuf,
        #[arg(long)]
        cwd: Option<PathBuf>,
        #[arg(long, conflicts_with = "inherit_stdin")]
        stdin_file: Option<PathBuf>,
        /// TTY seulement ; le pipe du mot de passe ne passe jamais au programme
        #[arg(long)]
        inherit_stdin: bool,
        #[arg(long)]
        inherit_env: bool,
        #[arg(required = true, last = true)]
        program: Vec<std::ffi::OsString>,
    },
    /// Complétions bash/zsh/fish
    Completion {
        #[arg(value_parser=["bash","zsh","fish"])]
        shell: String,
    },
    /// Requête structurée complète depuis stdin (protocole documenté)
    Rpc,
}
#[derive(Subcommand)]
enum Vault {
    List,
    Select {
        /// Identifiant positionnel ou --vault ID
        id: Option<String>,
    },
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        username: String,
        #[arg(long)]
        email: String,
    },
    Rename {
        name: String,
    },
}
#[derive(Subcommand)]
enum Item {
    List {
        kind: Kind,
        #[arg(long, default_value_t = 0)]
        offset: i64,
        #[arg(long, default_value_t = 100)]
        limit: i64,
    },
    Get {
        kind: Kind,
        id: i64,
        #[arg(long)]
        reveal: bool,
    },
    Create {
        kind: Kind,
        #[arg(long, default_value = "-")]
        input: PathBuf,
    },
    Update {
        kind: Kind,
        id: i64,
        #[arg(long, default_value = "-")]
        input: PathBuf,
    },
    Delete {
        kind: Kind,
        id: i64,
        #[arg(long)]
        revision: Option<i64>,
    },
}
#[derive(Subcommand)]
enum Key {
    Generate {
        #[arg(long)]
        name: String,
        #[arg(long)]
        kind: String,
        #[arg(long)]
        algorithm: String,
    },
    Import {
        #[arg(long, default_value = "-")]
        input: PathBuf,
    },
    Export {
        id: i64,
    },
}
#[derive(Subcommand)]
enum Totp {
    Code {
        id: i64,
        #[arg(long,default_value="standalone",value_parser=["standalone","password"])]
        source: String,
    },
    Import {
        #[arg(long, default_value = "-")]
        input: PathBuf,
    },
}
#[derive(Subcommand)]
enum Passkey {
    Register {
        #[arg(long)]
        origin: String,
        #[arg(long, default_value = "-")]
        input: PathBuf,
    },
    Authenticate {
        id: i64,
        #[arg(long)]
        origin: String,
        #[arg(long, default_value = "-")]
        input: PathBuf,
    },
}
#[derive(Subcommand)]
enum File {
    Add {
        path: PathBuf,
    },
    Export {
        id: i64,
        #[arg(long)]
        output: PathBuf,
    },
    Attachment {
        note_id: i64,
        #[arg(long)]
        output: PathBuf,
    },
}
#[derive(Subcommand)]
enum Backup {
    Create {
        #[arg(long)]
        output: PathBuf,
    },
    Restore {
        path: PathBuf,
        #[arg(long, default_value = "-")]
        input: PathBuf,
        #[arg(long)]
        same_password: bool,
        #[arg(long, conflicts_with = "new_vault")]
        merge: bool,
        #[arg(long, value_name = "NAME")]
        new_vault: Option<String>,
    },
    Inspect {
        path: PathBuf,
    },
}
#[derive(Subcommand)]
enum Csv {
    Import {
        #[arg(long, default_value = "-")]
        input: PathBuf,
    },
    Export {
        #[arg(long)]
        confirm_plaintext: bool,
    },
}
#[derive(Subcommand)]
enum Sync {
    Status,
    Peers,
    Enable {
        peer: String,
        #[arg(long)]
        group: Option<String>,
    },
    Disable {
        peer: String,
    },
    Conflicts {
        #[arg(long)]
        after: Option<String>,
    },
    Version {
        id: String,
        #[arg(long)]
        reveal: bool,
    },
    Resolve {
        object: String,
        chosen: String,
    },
    PairStart {
        #[arg(long)]
        cross_network: bool,
    },
    PairJoin,
    PairStatus {
        id: String,
    },
    Visible,
    Hidden,
}
#[derive(Subcommand)]
enum Ssh {
    Status,
    /// Exporter uniquement la clé publique OpenSSH, sans activer l’agent
    Public {
        id: i64,
    },
    Start {
        #[arg(long, value_delimiter = ',', required = true)]
        ids: Vec<i64>,
        #[arg(long, default_value_t = 300, value_parser=clap::value_parser!(u64).range(1..=3600))]
        ttl: u64,
        #[arg(long, default_value_t = 1, value_parser=clap::value_parser!(u32).range(1..=100))]
        max_signatures: u32,
        #[arg(long, default_value="ssh", value_parser=["ssh","git","both"])]
        purpose: String,
        /// Consentement explicite pour signer sans nouvelle confirmation, dans le TTL/budget
        #[arg(long)]
        without_confirmation: bool,
        /// Héberger l’agent SSH et le service local au premier plan lorsqu’aucune application ni serve --unlock ne tourne
        #[arg(long)]
        foreground: bool,
    },
    Stop,
    Revoke {
        id: i64,
    },
    Requests,
    Approve {
        id: String,
    },
    Deny {
        id: String,
    },
}
#[derive(Subcommand)]
enum Git {
    Configure {
        id: i64,
        #[arg(long, default_value = "-")]
        input: PathBuf,
    },
    Restore {
        repository: PathBuf,
        /// Programme choisi indépendamment du reçu stocké dans le dépôt
        #[arg(long)]
        git: String,
    },
    Revoke {
        repository: PathBuf,
        #[arg(long)]
        git: String,
    },
}
fn error(code: u8, message: &str) -> Failure {
    Failure {
        code,
        message: message.into(),
    }
}
fn input(reader: &mut impl BufRead, path: &Path) -> Result<Value, Failure> {
    let bytes = if path == Path::new("-") {
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_INPUT as usize + 1));
        reader
            .take(MAX_INPUT + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| error(6, "Lecture stdin impossible"))?;
        bytes
    } else {
        let path =
            super::dispatch::source(path.to_str().ok_or_else(|| error(2, "Chemin non UTF-8"))?)
                .map_err(Failure::from)?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_INPUT as usize + 1));
        std::fs::File::open(path)
            .map_err(|_| error(6, "Entrée inaccessible"))?
            .take(MAX_INPUT + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| error(6, "Lecture impossible"))?;
        bytes
    };
    if bytes.len() > MAX_INPUT as usize {
        return Err(error(2, "Entrée JSON trop volumineuse"));
    }
    serde_json::from_slice(&bytes).map_err(|_| {
        error(
            2,
            "JSON invalide ; aucune donnée saisie n’est incluse dans le diagnostic",
        )
    })
}
fn secret(
    reader: &mut impl BufRead,
    stdin: bool,
    json: bool,
    needed: bool,
) -> Result<Zeroizing<String>, Failure> {
    if !needed {
        return Ok(Zeroizing::new(String::new()));
    }
    let mut value = if stdin || json {
        let mut line = Zeroizing::new(String::with_capacity(24580));
        reader
            .take(24580)
            .read_line(&mut line)
            .map_err(|_| error(6, "Lecture du mot de passe impossible"))?;
        if line.len() > 24579 {
            return Err(error(2, "Mot de passe trop long"));
        }
        while line.ends_with(['\n', '\r']) {
            line.pop();
        }
        if json {
            Zeroizing::new(
                serde_json::from_str::<String>(&line)
                    .map_err(|_| error(2, "Première ligne : chaîne JSON requise"))?,
            )
        } else {
            line
        }
    } else {
        if !io::stdin().is_terminal() {
            return Err(error(
                3,
                "Entrée non interactive : utilisez --password-stdin ou --password-json-stdin",
            ));
        }
        Zeroizing::new(
            rpassword::prompt_password("Mot de passe maître : ")
                .map_err(|_| error(6, "TTY inaccessible"))?,
        )
    };
    if value.is_empty() || value.len() > 4096 {
        value.clear();
        return Err(error(3, "Mot de passe vide ou trop long"));
    }
    Ok(value)
}
fn path(path: &Path) -> Result<String, Failure> {
    let path = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()
            .map_err(|_| error(6, "Répertoire courant inaccessible"))?
            .join(path)
    };
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| error(2, "Chemin non UTF-8"))
}
impl Program {
    fn needs_password(&self) -> bool {
        !matches!(
            &self.command,
            Command::Status
                | Command::Vault {
                    command: Vault::List | Vault::Select { .. }
                }
                | Command::Lock
                | Command::Completion { .. }
                | Command::Backup {
                    command: Backup::Inspect { .. }
                }
                | Command::Serve { unlock: false, .. }
                | Command::Rpc
        )
    }
    fn action(&self, reader: &mut impl BufRead, password: &str) -> Result<Action, Failure> {
        Ok(match &self.command {
            Command::Status => Action::Status,
            Command::Unlock => Action::Unlock,
            Command::Lock => Action::Lock,
            Command::Vault { command } => match command {
                Vault::List => Action::Vaults,
                Vault::Select { id } => {
                    if matches!((id.as_deref(), self.vault.as_deref()), (Some(a), Some(b)) if a != b) {
                        return Err(error(2, "Les deux identifiants de coffre sont contradictoires"));
                    }
                    Action::SelectVault {
                        id: id.clone().or_else(|| self.vault.clone())
                            .ok_or_else(|| error(2, "Indiquez vault select ID ou vault select --vault ID"))?,
                    }
                },
                Vault::Create {
                    name,
                    username,
                    email,
                } => Action::CreateVault {
                    name: name.clone(),
                    username: username.clone(),
                    email: email.clone(),
                },
                Vault::Rename { name } => Action::RenameVault { name: name.clone() },
            },
            Command::Item { command } => match command {
                Item::List {
                    kind,
                    offset,
                    limit,
                } => Action::List {
                    kind: *kind,
                    offset: *offset,
                    limit: *limit,
                },
                Item::Get { kind, id, reveal } => Action::Get {
                    kind: *kind,
                    id: *id,
                    reveal: *reveal,
                },
                Item::Create { kind, input: p } => Action::Put {
                    kind: *kind,
                    id: None,
                    record: input(reader, p)?,
                },
                Item::Update { kind, id, input: p } => Action::Put {
                    kind: *kind,
                    id: Some(*id),
                    record: input(reader, p)?,
                },
                Item::Delete { kind, id, revision } => Action::Delete {
                    kind: *kind,
                    id: *id,
                    revision: *revision,
                },
            },
            Command::Key { command } => match command {
                Key::Generate {
                    name,
                    kind,
                    algorithm,
                } => Action::GenerateKey {
                    record: json!({"key_name":name,"key_type":kind,"algorithm":algorithm}),
                },
                Key::Import { input: p } => Action::Put {
                    kind: Kind::Keys,
                    id: None,
                    record: input(reader, p)?,
                },
                Key::Export { id } => Action::Get {
                    kind: Kind::Keys,
                    id: *id,
                    reveal: true,
                },
            },
            Command::Totp { command } => match command {
                Totp::Code { id, source } => Action::TotpCode {
                    id: *id,
                    source: source.clone(),
                },
                Totp::Import { input: p } => Action::ImportTotp {
                    record: input(reader, p)?,
                },
            },
            Command::Passkey { command } => match command {
                Passkey::Register { origin, input: p } => Action::PasskeyRegister {
                    origin: origin.clone(),
                    options: input(reader, p)?,
                },
                Passkey::Authenticate {
                    id,
                    origin,
                    input: p,
                } => Action::PasskeyAuthenticate {
                    id: *id,
                    origin: origin.clone(),
                    options: input(reader, p)?,
                },
            },
            Command::File { command } => match command {
                File::Add { path: p } => Action::FileAdd { path: path(p)? },
                File::Export { id, output } => Action::FileExport {
                    id: *id,
                    path: path(output)?,
                },
                File::Attachment { note_id, output } => Action::NoteExport {
                    id: *note_id,
                    path: path(output)?,
                },
            },
            Command::Backup { command } => match command {
                Backup::Create { output } => Action::BackupCreate {
                    path: path(output)?,
                },
                Backup::Inspect { path: p } => Action::BackupInspect { path: path(p)? },
                Backup::Restore {
                    path: p,
                    input: data,
                    same_password,
                    merge,
                    new_vault,
                } => {
                    let record = if *same_password {
                        crate::sync_portable::SecretValue(json!({"archive_password":password}))
                    } else {
                        crate::sync_portable::SecretValue(input(reader, data)?)
                    };
                    let archive_password = record.0["archive_password"]
                        .as_str()
                        .ok_or_else(|| error(2, "archive_password requis dans le JSON stdin"))?
                        .to_owned();
                    Action::BackupRestore {
                        path: path(p)?,
                        archive_password,
                        mode: if new_vault.is_some() { crate::commands::RestoreMode::NewVault } else if *merge { crate::commands::RestoreMode::Merge } else { crate::commands::RestoreMode::Replace },
                        new_vault_name: new_vault.clone(),
                    }
                }
            },
            Command::Csv { command } => match command {
                Csv::Import { input: p } => Action::CsvImport {
                    record: input(reader, p)?,
                },
                Csv::Export { confirm_plaintext } => Action::CsvExport {
                    record: serde_json::json!({"confirm_plaintext": confirm_plaintext}),
                },
            },
            Command::Git { command } => match command {
                Git::Configure { id, input: p } => Action::GitConfigure {
                    id: *id,
                    options: model::parse(&input(reader, p)?).map_err(Failure::from)?,
                },
                Git::Restore { repository, git } => Action::GitPolicy {
                    repository: path(repository)?,
                    revoke: false,
                    git: git.clone(),
                },
                Git::Revoke { repository, git } => Action::GitPolicy {
                    repository: path(repository)?,
                    revoke: true,
                    git: git.clone(),
                },
            },
            Command::Ssh { command } => match command {
                Ssh::Status | Ssh::Requests => Action::SshStatus,
                Ssh::Public { id } => Action::SshPublic { id: *id },
                Ssh::Start {
                    ids,
                    ttl,
                    max_signatures,
                    purpose,
                    without_confirmation,
                    foreground: _,
                } => Action::SshStart {
                    configuration: crate::ssh_agent::Configuration {
                        ids: ids.clone(),
                        ttl: *ttl,
                        max_signatures: *max_signatures,
                        without_confirmation: *without_confirmation,
                        ssh: purpose != "git",
                        git: purpose != "ssh",
                    },
                },
                Ssh::Stop => Action::SshStop,
                Ssh::Revoke { id } => Action::SshRevoke { id: *id },
                Ssh::Approve { id } => Action::SshDecide {
                    id: id.clone(),
                    allow: true,
                },
                Ssh::Deny { id } => Action::SshDecide {
                    id: id.clone(),
                    allow: false,
                },
            },
            Command::Sync { command } => match command {
                Sync::Status => Action::SyncStatus,
                Sync::Peers => Action::SyncPeers,
                Sync::Enable { peer, group } => Action::SyncConfigure {
                    peer: peer.clone(),
                    enabled: true,
                    group: group.clone(),
                },
                Sync::Disable { peer } => Action::SyncConfigure {
                    peer: peer.clone(),
                    enabled: false,
                    group: None,
                },
                Sync::Conflicts { after } => Action::SyncConflicts {
                    after: after.clone(),
                },
                Sync::Version { id, reveal } => Action::SyncVersion {
                    id: id.clone(),
                    reveal: *reveal,
                },
                Sync::Resolve { object, chosen } => Action::SyncResolve {
                    object: object.clone(),
                    chosen: chosen.clone(),
                },
                Sync::PairStart { cross_network } => Action::SyncPairStart {
                    cross_network: *cross_network,
                },
                Sync::PairJoin => {
                    let record = crate::sync_portable::SecretValue(input(reader, Path::new("-"))?);
                    Action::SyncPairJoin {
                        code: record.0["code"]
                            .as_str()
                            .ok_or_else(|| error(2, "Champ code requis dans stdin"))?
                            .into(),
                    }
                }
                Sync::PairStatus { id } => Action::SyncPairStatus { id: id.clone() },
                Sync::Visible => Action::SyncVisibility { enabled: true },
                Sync::Hidden => Action::SyncVisibility { enabled: false },
            },
            Command::Serve { .. }
            | Command::Completion { .. }
            | Command::Rpc
            | Command::Run { .. } => return Err(error(2, "Mode CLI distinct")),
        })
    }
}
fn print(reply: &Reply, json: bool) -> Result<(), Failure> {
    let result = if json {
        let bytes = reply.encode().map_err(Failure::from)?;
        let mut stdout = io::stdout().lock();
        stdout.write_all(&bytes)
            .and_then(|_| stdout.write_all(b"\n"))
            .and_then(|_| stdout.flush())
    } else if reply.error.is_some() {
        let mut stderr = io::stderr().lock();
        super::output::human(&mut stderr, reply).and_then(|_| stderr.flush())
    } else {
        let mut stdout = io::stdout().lock();
        super::output::human(&mut stdout, reply).and_then(|_| stdout.flush())
    };
    result.map_err(|_| error(6, "Sortie interrompue (pipe fermé)"))
}
fn completion(shell: &str) -> String {
    let words="vault status unlock lock serve item key totp passkey file backup csv sync ssh git completion rpc run exec list select create rename get update delete generate import export code register authenticate add attachment restore inspect peers enable disable conflicts version resolve pair-start pair-join pair-status visible hidden --root --vault --json --password-stdin --password-json-stdin --timeout --help --version --input --reveal --revision --offset --limit --output --ttl --unlock --origin --name --kind --algorithm --username --email --same-password --group --after --cross-network --cwd --stdin-file --inherit-stdin --inherit-env start stop revoke requests approve deny --ids --max-signatures --purpose --without-confirmation --foreground configure public";
    match shell{"bash"=>format!("_fluxlock_complete() {{ COMPREPLY=( $(compgen -W '{words}' -- \"${{COMP_WORDS[COMP_CWORD]}}\") ); }}\ncomplete -F _fluxlock_complete fluxlock fl\n"),"zsh"=>format!("#compdef fluxlock fl\n_arguments '*:commande:({words})'\n"),_=>format!("complete -c fluxlock -f -a '{words}'\ncomplete -c fl -w fluxlock\n")}
}
async fn state(root: &Path) -> Result<Arc<crate::AppState>, Failure> {
    crate::vault::private_directory(root).map_err(Failure::from)?;
    let mut config = crate::config::Config::from_env();
    config.cache_enabled = false;
    let state = Arc::new(crate::AppState::new(&config));
    {
        let _life = state.auth_lifecycle.write().await;
        crate::vault::initialize(&state, root)
            .await
            .map_err(Failure::from)?;
    }
    Ok(state)
}
pub async fn run(args: impl IntoIterator<Item = std::ffi::OsString>) -> i32 {
    let cli = match Program::try_parse_from(args) {
        Ok(cli) => cli,
        Err(e) => {
            let code = e.exit_code();
            let _ = e.print();
            return code;
        }
    };
    let compact = cli.json || matches!(&cli.command, Command::Rpc);
    let mut process_exit = None;
    let result=async{
  if let Command::Completion{shell}=&cli.command{io::stdout().write_all(completion(shell).as_bytes()).map_err(|_|error(6,"Sortie interrompue"))?;return Ok(None);}
  let root=match &cli.root{Some(root)=>{let root=if root.is_absolute(){root.clone()}else{std::env::current_dir().map_err(|_|error(6,"Répertoire courant inaccessible"))?.join(root)};root},None=>crate::hidden_storage::get_hidden_database_dir().map_err(Failure::from)?};
  let mut reader=super::input::Input::stdin().map_err(|_|error(6,"Stdin inaccessible"))?;
  if matches!(&cli.command,Command::Rpc){
   let data=crate::sync_portable::SecretValue(input(&mut reader,Path::new("-"))?);let mut request:Request=model::parse(&data.0).map_err(Failure::from)?;drop(data);drop(reader);
   if let Some(reply)=rpc::request(&root,&mut request).await.map_err(Failure::from)?{return Ok(Some(reply));}
   let state=state(&root).await?;return Ok(Some(rpc::execute(&state,&mut request).await));
  }
  let owner=rpc::available(&root).await.map_err(Failure::from)?;
  let password=secret(&mut reader,cli.password_stdin,cli.password_json_stdin,cli.needs_password())?;
  if let Command::Run{input:p,cwd,stdin_file,inherit_stdin,inherit_env,program}=&cli.command {
   if *inherit_stdin && (cli.password_stdin || cli.password_json_stdin || p==Path::new("-") || !io::stdin().is_terminal()) {return Err(error(2,"--inherit-stdin exige un TTY, un manifeste en fichier et l’authentification masquée"));}
   let data=crate::sync_portable::SecretValue(input(&mut reader,p)?);
   let mut manifest:super::process::Manifest=model::parse(&data.0).map_err(Failure::from)?;drop(data);
   let executable=Path::new(program.first().ok_or_else(||error(2,"Programme requis"))?);
   let mut plan=super::process::Plan::new(executable,&program[1..],cwd.as_deref(),stdin_file.as_deref(),*inherit_stdin,*inherit_env,&manifest)?;
   let mut request=Request{version:1,vault:cli.vault.clone(),password:password.to_string(),action:Action::Credentials{bindings:std::mem::take(&mut manifest.bindings)},ttl:cli.timeout};
   drop(reader);drop(password);
   let mut reply=if root.exists(){rpc::request(&root,&mut request).await.map_err(Failure::from)?}else{None};
   if reply.is_none(){let backend=state(&root).await?;reply=Some(rpc::execute(&backend,&mut request).await);}
   let mut reply=reply.ok_or_else(||error(5,"Credentials indisponibles"))?;
   if !reply.ok{return Ok(Some(reply));}
   let Action::Credentials{bindings}=&request.action else{return Err(error(5,"Contrat de credentials invalide"));};
   plan.credentials(crate::sync_portable::SecretValue(std::mem::take(&mut reply.data)),bindings)?;
   drop(reply);drop(request);drop(manifest);
   process_exit=Some(plan.launch()?);return Ok(None);
  }
  if let Command::Ssh {
   command: Ssh::Start {
    ids,
    ttl,
    max_signatures,
    purpose,
    without_confirmation,
    foreground: true,
   },
  } = &cli.command
  {
   if owner {
    return Err(error(
     5,
     "Un service FluXlock ou serve --unlock est déjà actif : relancez ssh start sans --foreground",
    ));
   }
   let state = state(&root).await?;
   let mut unlock_req = Request {
    version: 1,
    vault: cli.vault.clone(),
    password: password.to_string(),
    action: Action::Unlock,
    ttl: *ttl,
   };
   let auth_res = super::access::authorize(&state, &unlock_req).await;
   {
    use zeroize::Zeroize;
    unlock_req.password.zeroize();
   }
   drop(password);
   drop(reader);
   let mut authorization = Some(auth_res?);
   let auth_context = authorization
    .as_ref()
    .map(|a| a.context.clone())
    .ok_or_else(|| error(5, "Autorisation de session indisponible"))?;
   let configuration = crate::ssh_agent::Configuration {
    ids: ids.clone(),
    ttl: *ttl,
    max_signatures: *max_signatures,
    without_confirmation: *without_confirmation,
    ssh: purpose != "git",
    git: purpose != "ssh",
   };
   let (stop, shutdown) = tokio::sync::watch::channel(false);
   let mut serving = Box::pin(rpc::serve_until(state.clone(), root.clone(), shutdown));
   let ready_wait = tokio::time::timeout(Duration::from_secs(5), async {
    loop {
     if rpc::available(&root).await.unwrap_or(false) {
      return Ok(());
     }
     tokio::time::sleep(Duration::from_millis(20)).await;
    }
   });
   let startup_ok = tokio::select! {
    res = &mut serving => Err(res.err().map(Failure::from).unwrap_or_else(|| error(5, "Service SSH autonome interrompu"))),
    waited = ready_wait => waited.map_err(|_| error(5, "Délai d’initialisation du service SSH autonome dépassé")).and_then(|r| r),
   };
   if let Err(failure) = startup_ok {
    let _ = stop.send(true);
    if let Some(auth) = authorization.take() {
     super::access::cleanup(&state, &auth).await;
    }
    return Err(failure);
   }
   let status = match state.ssh_agent.enable(&state, auth_context, configuration).await {
    Ok(status) => status,
    Err(err) => {
     let _ = stop.send(true);
     let _ = serving.await;
     if let Some(auth) = authorization.take() {
      super::access::cleanup(&state, &auth).await;
     }
     return Err(Failure::from(err));
    }
   };
   let initial_reply = Reply::result(model::json(&status).map_err(Failure::from));
   print(&initial_reply, compact)?;
   eprintln!("Agent SSH autonome actif (TTL {}s).", *ttl);
   let mut stopping = false;
   let mut expires = tokio::time::interval(Duration::from_millis(200));
   let started = std::time::Instant::now();
   let serve_result = loop {
    tokio::select! {
     result = &mut serving => break result.map_err(Failure::from),
     _ = tokio::signal::ctrl_c(), if !stopping => {
      stopping = true;
      let _ = stop.send(true);
      eprintln!("Arrêt demandé ; révocation immédiate des clés SSH actives.");
     }
     _ = expires.tick(), if !stopping => {
      let agent_status = state.ssh_agent.status().await;
      if started.elapsed() >= Duration::from_secs(*ttl)
       || crate::validate_session(&state).await.is_err()
       || !agent_status.enabled
       || agent_status.keys.is_empty()
      {
       stopping = true;
       if let Some(auth) = authorization.take() {
        super::access::cleanup(&state, &auth).await;
       }
       let _ = stop.send(true);
      }
     }
    }
   };
   drop(serving);
   if let Some(auth) = authorization.take() {
    super::access::cleanup(&state, &auth).await;
   }
   serve_result?;
   return Ok(None);
  }
  if let Command::Serve{unlock,ttl}=&cli.command{
   if !unlock{return Err(error(2,"serve exige --unlock : authentifiez la session localement avant d’accepter des commandes"));}
   let state=state(&root).await?;
   let mut authorization=if *unlock{
    let mut request=Request{version:1,vault:cli.vault.clone(),password:password.to_string(),action:Action::Unlock,ttl:*ttl};
    let auth_res=super::access::authorize(&state,&request).await;
    {use zeroize::Zeroize;request.password.zeroize();}
    Some(auth_res?)
   }else{None};
   drop(password);drop(reader);
   eprintln!("Service CLI local actif ; aucune session n’est stockée sur disque.");
   let (stop,shutdown)=tokio::sync::watch::channel(false);
   let mut stopping=false;
   let mut serving=Box::pin(rpc::serve_until(state.clone(),root.clone(),shutdown));
   let mut expires=tokio::time::interval(Duration::from_millis(200));let started=std::time::Instant::now();
   let result=loop{tokio::select!{
     result=&mut serving=>break result.map_err(Failure::from),
     _=tokio::signal::ctrl_c(),if !stopping=>{stopping=true;let _=stop.send(true);eprintln!("Arrêt demandé ; fin des opérations natives en cours.");},
     _=expires.tick()=>{if authorization.is_some()&&(started.elapsed()>=Duration::from_secs(*ttl)||crate::validate_session(&state).await.is_err()){if let Some(auth)=authorization.take(){super::access::cleanup(&state,&auth).await;}}}
   }};
   drop(serving);
   if let Some(auth)=authorization.take(){super::access::cleanup(&state,&auth).await;}result?;return Ok(None);
  }
  let mut request=Request{version:1,vault:cli.vault.clone(),password:password.to_string(),action:cli.action(&mut reader,&password)?,ttl:cli.timeout};
  drop(password);drop(reader);
  // Only an absent owner endpoint permits standalone mode. An authentication or
  // peer-identity error never falls through to a direct database connection.
  if root.exists(){if let Some(reply)=rpc::request(&root,&mut request).await.map_err(Failure::from)?{return Ok(Some(reply));}}
  let state=state(&root).await?;Ok(Some(rpc::execute(&state,&mut request).await))
 }.await;
    let reply = match result {
        Ok(Some(reply)) => reply,
        Ok(None) => return process_exit.unwrap_or(0),
        Err(failure) => Reply::result(Err(failure)),
    };
    let code = reply.error.as_ref().map_or(0, |e| e.code);
    match print(&reply, compact) {
        Ok(()) => code as i32,
        Err(error) => {
            eprintln!("{}", error.message);
            error.code as i32
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn selection(args: &[&str]) -> Result<String, Failure> {
        let cli = Program::try_parse_from(args).unwrap();
        assert!(!cli.needs_password());
        match cli.action(&mut &b""[..], "")? {
            Action::SelectVault { id } => Ok(id),
            _ => panic!("wrong command"),
        }
    }

    #[test]
    fn vault_select_accepts_both_selectors_and_rejects_missing_or_conflicting_ids() {
        for args in [
            vec!["fluxlock", "vault", "select", "legacy"],
            vec!["fluxlock", "vault", "select", "--vault", "legacy"],
            vec!["fluxlock", "--vault", "legacy", "vault", "select"],
            vec!["fluxlock", "--vault", "legacy", "vault", "select", "legacy"],
        ] {
            assert_eq!(selection(&args).ok().as_deref(), Some("legacy"));
        }
        assert_eq!(selection(&["fluxlock", "vault", "select"]).err().unwrap().code, 2);
        assert_eq!(selection(&["fluxlock", "--vault", "other", "vault", "select", "legacy"]).err().unwrap().code, 2);
    }

    #[test]
    fn both_command_names_parse_and_completions_register_the_alias() {
        for name in ["fluxlock", "fl"] {
            let cli = Program::try_parse_from([name, "--json", "status"]).unwrap();
            assert!(cli.json);
            assert!(!cli.needs_password());
        }
        assert!(completion("bash").contains("complete -F _fluxlock_complete fluxlock fl"));
        assert!(completion("zsh").contains("#compdef fluxlock fl"));
        assert!(completion("fish").contains("complete -c fl -w fluxlock"));
    }
}
