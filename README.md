<p align="center">
  <img src="docs/images/logo-256.png" width="84" height="84" alt="FluXlock">
</p>

<h1 align="center">FluXlock</h1>

<p align="center">
  Coffre local pour mots de passe, fichiers, notes, codes 2FA, passkeys et clés cryptographiques.
</p>

<p align="center">
  <a href="https://github.com/Tiemtore-dev/fluxlock-releases/releases/latest">Télécharger</a>
  · <a href="#cli">CLI</a>
  · <a href="docs/USER_GUIDE.md">Guide utilisateur</a>
  · <a href="CHANGELOG.md">Changelog</a>
  · <a href="LICENSE">Licence AGPLv3</a>
</p>

FluXlock fonctionne en local sur macOS, Windows, Linux et Android (v2.8.0), avec une extension navigateur pour Chromium et Firefox (v0.7.0) et une interface terminal (`fluxlock` / `fl`) sur ordinateur. Les données sont chiffrées sur l’appareil à partir du mot de passe maître (ou de la biométrie système quand elle est disponible). Entre appareils, les échanges passent par des sauvegardes `.svbackup` ou par un transfert chiffré sur le réseau local.

<p align="center">
  <img src="docs/images/fluxlock-bureau-2.3.png" width="880" alt="Capture de l’interface FluXlock sur ordinateur">
</p>

## Installation

Prenez le fichier qui correspond à votre système dans la [dernière release officielle](https://github.com/Tiemtore-dev/fluxlock-releases/releases/latest) :

| Système | Fichier |
| --- | --- |
| macOS Apple Silicon | `FluXlock_*_aarch64.dmg` |
| macOS Intel | `FluXlock_*_x64.dmg` |
| Windows 64 bits | `FluXlock_*_x64-setup.exe` (auto-mise à jour : `*_x64_en-US.msi.zip`) |
| Linux 64 bits | `FluXlock_*_amd64.AppImage` (auto-mise à jour : `*_amd64.AppImage.tar.gz`) |
| Android 7+ (`minSdk 24`) | `FluXlock_*_android.apk` |
| CLI autonome | `FluXlock-cli_*.zip` |

Les builds « FluXlock Test » de GitHub Actions utilisent un profil de coffre séparé : pour votre coffre habituel, installez une release officielle.

Au premier lancement, créez un coffre avec un mot de passe maître d’au moins 12 caractères (nécessaire pour ouvrir le coffre et restaurer ses sauvegardes). Plusieurs coffres peuvent coexister sur le même appareil, un seul étant déverrouillé à la fois.

## Ce que gère le coffre

- **Mots de passe** : ajout, recherche, génération, dossiers/sous-dossiers et import CSV/archives (Brave, Chrome, Firefox, Apple/Safari, Bitwarden, 1Password, LastPass, KeePass, KeePassXC, Dashlane, Proton Pass, FluXlock).
- **Fichiers et notes** : chiffrement de fichiers au format `SENC v2` par blocs de 64 Kio, notes chiffrées avec pièces jointes rattachées.
- **TOTP, cartes et identités** : codes 2FA autonomes ou liés à un mot de passe, cartes de paiement et documents d’identité.
- **Passkeys** : stockage et utilisation WebAuthn via l’application et l’extension.
- **Clés cryptographiques** : génération et stockage de clés `ssh-ed25519`, `Ed25519`, `X25519`, `ML-KEM-768` et `ML-DSA-65`.
- **Agent SSH et Git** : exposition temporaire de clés `ssh-ed25519` choisies (TTL, limite de signatures, confirmation par défaut) et configuration locale réversible de la signature Git.
- **Transferts, synchronisation et sauvegardes** : échanges locaux appairés par code ou QR, résolution manuelle des conflits, sauvegardes locales `.svbackup` et sauvegardes distantes.
- **Biométrie, langues et thèmes** : Touch ID, Windows Hello ou capteur Android selon la plateforme (le mot de passe maître reste toujours utilisable), interface français/anglais, modes clair/sombre/système et quatre variantes de couleur (`default`, `ocean`, `amethyst`, `sunset`).
- **Extension navigateur (v0.7.0)** : remplissage pour Chromium et Firefox via le relais natif local. Détails de build et d’installation dans [browser-extension/README.md](browser-extension/README.md).

## CLI

Le binaire terminal s’appelle `fluxlock`, avec l’alias `fl`. Il utilise les mêmes coffres et services natifs que l’application graphique (qui s’appelle `fluxlock-desktop`). Le CLI est réservé à macOS, Windows et Linux : il ne peut pas être compilé pour Android ou iOS.

### Installation

- Depuis l’application : dans les paramètres développeur (`~/.local/bin` sous macOS/Linux, `%LOCALAPPDATA%\FluXlock\bin` sous Windows).
- Depuis l’archive `FluXlock-cli_*.zip` : `python3 install-cli.py --install`.
- Depuis les sources :
  ```sh
  cargo build --locked --bin fluxlock --manifest-path tauri-desktop/src-tauri/Cargo.toml
  ```

Les installateurs refusent d’écraser une commande `fl` étrangère sans remplacement explicite. Les anciennes installations `securevault-cli` ne sont pas supprimées automatiquement.

### Sorties et options globales

Les réponses sont affichées en texte lisible par défaut (tableaux Unicode, erreurs sur `stderr`, neutralisation des caractères de contrôle). Pour les scripts, passez `--json` explicitement, même si `stdout` est redirigé. La commande `rpc` sort toujours du JSON.

Aucune session n’est écrite sur disque : `serve --unlock` ouvre une session bornée en mémoire.

| Option | Rôle |
| --- | --- |
| `--root <CHEMIN>` | Racine du catalogue de coffres (défaut : profil de l’application). |
| `--vault <UUID>` | UUID du coffre ciblé. |
| `--password-stdin` | Lit le mot de passe maître sur la première ligne de `stdin`. |
| `--password-json-stdin` | Lit la première ligne de `stdin` comme chaîne JSON (utile si le mot de passe contient un saut de ligne). |
| `--json` | Sortie JSON compacte. |
| `--timeout <1-3600>` | Délai maximal en secondes (défaut : `300`). |

### Commandes disponibles

Types `<KIND>` acceptés par `item` : `passwords`, `notes`, `totp`, `files`, `cards`, `documents`, `keys`, `passkeys`.

**Coffres et session**
- `fluxlock vault list` — liste les coffres (sans mot de passe).
- `fluxlock vault select [ID | --vault ID]` — sélectionne le coffre actif (sans mot de passe).
- `fluxlock vault create --name <NOM> --username <USER> --email <EMAIL>` — crée un coffre.
- `fluxlock vault rename <NOM>` — renomme le coffre actif.
- `fluxlock status` — état du coffre sans secret.
- `fluxlock unlock` — vérifie le mot de passe pour une commande.
- `fluxlock lock` — verrouille le coffre sélectionné.
- `fluxlock serve --unlock [--ttl <1-3600>]` — démarre le service local en mémoire (défaut : `300` s).

**Éléments (`item`)**
- `fluxlock item list <KIND> [--offset <N>] [--limit <N>]` — défaut : `offset=0`, `limit=100`.
- `fluxlock item get <KIND> <ID> [--reveal]` — `--reveal` affiche les champs secrets.
- `fluxlock item create <KIND> [--input <FICHIER|->]` — crée un élément depuis JSON.
- `fluxlock item update <KIND> <ID> [--input <FICHIER|->]` — met à jour un élément depuis JSON.
- `fluxlock item delete <KIND> <ID> [--revision <N>]` — supprime un élément.

**Clés, TOTP, passkeys et fichiers**
- `fluxlock key generate --name <NOM> --kind <TYPE> --algorithm <ALGO>`
- `fluxlock key import [--input <FICHIER|->]`
- `fluxlock key export <ID>`
- `fluxlock totp code <ID> [--source standalone|password]`
- `fluxlock totp import [--input <FICHIER|->]`
- `fluxlock passkey register --origin <ORIGIN> [--input <FICHIER|->]` *(l’origine est déclarée manuellement)*
- `fluxlock passkey authenticate <ID> --origin <ORIGIN> [--input <FICHIER|->]`
- `fluxlock file add <PATH>`
- `fluxlock file export <ID> --output <PATH>`
- `fluxlock file attachment <NOTE_ID> --output <PATH>`

**Sauvegardes et CSV**
- `fluxlock backup create --output <PATH>` — écrit une archive `.svbackup` (refuse d’écraser un fichier existant).
- `fluxlock backup inspect <PATH>` — lit les métadonnées sans mot de passe.
- `fluxlock backup restore <PATH> [--input <FICHIER|->] [--same-password] [--merge | --new-vault <NAME>]` — sans `--same-password`, le JSON d’entrée doit contenir `archive_password`.
- `fluxlock csv import [--input <FICHIER|->]`
- `fluxlock csv export --confirm-plaintext`

**Synchronisation et appairage (`sync`)**
- `fluxlock sync status`
- `fluxlock sync peers`
- `fluxlock sync enable <PEER> [--group <GROUPE>]`
- `fluxlock sync disable <PEER>`
- `fluxlock sync conflicts [--after <CURSEUR>]`
- `fluxlock sync version <ID> [--reveal]`
- `fluxlock sync resolve <OBJECT> <CHOSEN>`
- `fluxlock sync pair-start [--cross-network]`
- `fluxlock sync pair-join` — lit `{"code": "..."}` sur `stdin`.
- `fluxlock sync pair-status <ID>`
- `fluxlock sync visible` / `fluxlock sync hidden`

**Agent SSH et Git**
- `fluxlock ssh status`
- `fluxlock ssh public <ID>` — exporte la clé publique OpenSSH sans démarrer l’agent.
- `fluxlock ssh start --ids <ID,...> [--ttl <1-3600>] [--max-signatures <1-100>] [--purpose ssh|git|both] [--without-confirmation] [--foreground]`
- `fluxlock ssh stop`
- `fluxlock ssh revoke <ID>`
- `fluxlock ssh requests`
- `fluxlock ssh approve <ID>` / `fluxlock ssh deny <ID>`
- `fluxlock git configure <ID> [--input <FICHIER|->]`
- `fluxlock git restore <REPOSITORY> --git <BINAIRE>`
- `fluxlock git revoke <REPOSITORY> --git <BINAIRE>`

**Exécution avec secrets et utilitaires**
- `fluxlock run [--input <FICHIER|->] [--cwd <DIR>] [--stdin-file <PATH> | --inherit-stdin] [--inherit-env] -- <PROGRAMME> [ARGS...]` *(alias : `exec`)* — `--inherit-stdin` exige un TTY, un manifeste en fichier et la saisie masquée du mot de passe.
- `fluxlock completion <bash|zsh|fish>` — génère la complétion pour `fluxlock` et `fl`.
- `fluxlock rpc` — lit une requête structurée complète en JSON sur `stdin`.

### Exemples

```sh
fluxlock vault list
fl status
fluxlock item list passwords
fluxlock item get passwords 1 --reveal
fluxlock --json status
fluxlock totp code 3 --source password
fluxlock backup create --output ./sauvegarde.svbackup
fluxlock ssh start --ids 2 --ttl 600 --max-signatures 5 --purpose both --foreground
fluxlock completion bash
```

## Cryptographie

- **Coffre local et sauvegardes** : `Argon2id` (profil `argon2id-m65536-t3-p4` dans `backup_stream.rs`) et `ChaCha20-Poly1305` pour les nouveaux enregistrements.
- **Fichiers (`SENC v2`)** : clé dérivée par fichier avec `HKDF-SHA3-256`, chiffrement par blocs de 64 Kio en `ChaCha20-Poly1305`, vérification `SHA-256` et `BLAKE3` en une passe (`DualHashReader`). Les anciens fichiers `SENC v1` restent lisibles.
- **Transferts locaux** : handshake `SPAKE2` + `ML-KEM-768` dérivé via `HKDF`, chiffrement de session `ChaCha20-Poly1305` et empreinte `BLAKE3`.
- **Canal CLI local** : mTLS 1.3 (`X25519MLKEM768`, ALPN `fluxlock-cli/2`) et effacement mémoire (`zeroize`).

## Développement

Prérequis : Node.js, Rust stable et les [dépendances système Tauri v2](https://v2.tauri.app/start/prerequisites/).

```sh
cd tauri-desktop
npm ci
npm run tauri -- dev
```

Build et tests :

```sh
cd tauri-desktop
npm run build
cargo test --locked --manifest-path src-tauri/Cargo.toml
```

Tests du noyau cryptographique depuis la racine :

```sh
cargo test --locked --manifest-path rust-crypto-core/Cargo.toml
```

| Dossier | Contenu |
| --- | --- |
| [tauri-desktop/src](tauri-desktop/src) | Interface React / TypeScript |
| [tauri-desktop/src-tauri](tauri-desktop/src-tauri) | Application Tauri, CLI (`src/cli`), agent SSH, sync et projet Android |
| [rust-crypto-core](rust-crypto-core) | Primitives et formats cryptographiques Rust |
| [autofill-protocol](autofill-protocol) | Protocole post-quantique partagé avec l’extension |
| [browser-extension](browser-extension) | Extension Chromium et Firefox |
| [native-host](native-host) | Relais Native Messaging |
| [scripts](scripts) | Packaging CLI autonome et outils de maintenance |
| [.github/workflows](.github/workflows) | CI et pipeline de release |

## Licence

Copyright © 2026 [Tiemtore Fahim](https://github.com/Tiemtore-dev). Distribué sous licence [GNU Affero General Public License v3.0 (AGPL-3.0-only)](LICENSE).

Toute modification, redistribution ou exploitation via un réseau/service en ligne impose de publier le code source correspondant sous AGPLv3. Le logiciel est fourni sans garantie, conformément aux termes du fichier [LICENSE](LICENSE).
