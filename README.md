<p align="center">
  <img src="docs/images/logo-256.png" width="88" height="88" alt="Logo FluXlock">
</p>

<h1 align="center">FluXlock</h1>

<p align="center">
  <strong>Coffre-fort local, chiffré et post-quantique pour vos mots de passe, fichiers, notes, passkeys et clés cryptographiques.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-2.8.0-2563eb" alt="Version 2.8.0">
  <img src="https://img.shields.io/badge/plateformes-macOS%20%7C%20Windows%20%7C%20Linux%20%7C%20Android-334155" alt="Plateformes">
  <img src="https://img.shields.io/badge/extension-0.7.0%20(Chromium%20%7C%20Firefox)-0f766e" alt="Extension 0.7.0">
  <img src="https://img.shields.io/badge/licence-AGPLv3-b91c1c" alt="Licence GNU AGPLv3">
</p>

<p align="center">
  <a href="https://github.com/Tiemtore-dev/fluxlock-releases/releases/latest"><strong>Télécharger FluXlock</strong></a>
  · <a href="#interface-en-ligne-de-commande-cli">Commandes CLI</a>
  · <a href="docs/USER_GUIDE.md">Guide utilisateur</a>
  · <a href="#sécurité-et-cryptographie">Sécurité</a>
  · <a href="CHANGELOG.md">Notes de version</a>
  · <a href="LICENSE">Licence</a>
</p>

---

FluXlock fonctionne hors ligne sur **macOS, Windows, Linux et Android**, accompagné d’une **extension navigateur (v0.7.0)** et d’un **CLI personnel (`fluxlock` / `fl`)** avec agent SSH intégré. Vos données sont chiffrées localement sur votre appareil à partir de votre mot de passe maître (ou de la biométrie système). Les échanges entre appareils reposent sur des sauvegardes chiffrées ou un transfert / synchronisation pair-à-pair authentifié sur le réseau local.

<p align="center">
  <img src="docs/images/fluxlock-bureau-2.3.png" width="900" alt="Vue d’ensemble de FluXlock sur ordinateur, avec les compteurs de mots de passe, fichiers et clés ainsi que les raccourcis vers les transferts, les sauvegardes et la sécurité">
</p>

## Sommaire

- [Installation](#installation)
- [Fonctionnalités](#fonctionnalités)
- [Interface en ligne de commande (CLI)](#interface-en-ligne-de-commande-cli)
- [Sécurité et cryptographie](#sécurité-et-cryptographie)
- [Développement et compilation](#développement-et-compilation)
- [Structure du dépôt](#structure-du-dépôt)
- [Licence](#licence)

---

## Installation

Téléchargez l’installeur correspondant à votre système depuis la [dernière version officielle](https://github.com/Tiemtore-dev/fluxlock-releases/releases/latest).

| Plateforme | Fichier publié par le pipeline de release |
| --- | --- |
| macOS Apple Silicon | `FluXlock_*_aarch64.dmg` |
| macOS Intel | `FluXlock_*_x64.dmg` |
| Windows 64 bits | `FluXlock_*_x64-setup.exe` *(archive d’auto-mise à jour : `*_x64_en-US.msi.zip`)* |
| Linux 64 bits | `FluXlock_*_amd64.AppImage` *(archive d’auto-mise à jour : `*_amd64.AppImage.tar.gz`)* |
| Android 7+ (`minSdk 24`) | `FluXlock_*_android.apk` |
| CLI autonome (sans interface graphique) | `FluXlock-cli_*.zip` |

> **Attention** : les paquets « FluXlock Test » produits par GitHub Actions utilisent un profil de coffre isolé. Pour accéder à votre coffre habituel, installez toujours une release officielle.

### Premier démarrage

1. Créez votre coffre local, nommez-le et choisissez un mot de passe maître d’au moins **12 caractères**. Conservez-le en lieu sûr : il est indispensable pour déverrouiller le coffre et restaurer vos sauvegardes.
2. Ajoutez vos entrées manuellement ou importez un export existant via **Mots de passe → Importer**.
3. Créez une archive chiffrée depuis **Sauvegardes** et conservez-la sur un support externe.

FluXlock gère **plusieurs coffres indépendants** sur un même appareil (un seul déverrouillé à la fois). Le bouton **Changer de coffre** verrouille la session active avant de basculer vers un autre coffre.

---

## Fonctionnalités

| Module | Capacités principales |
| --- | --- |
| **Mots de passe** | Enregistrement, recherche, génération CSPRNG, dossiers et sous-dossiers, historique et import multi-formats (Brave, Chrome, Firefox, Apple, Bitwarden, 1Password, LastPass, KeePass/KeePassXC, Dashlane, Proton Pass, FluXlock). |
| **Fichiers (`SENC v2`)** | Chiffrement en streaming par blocs de 64 Kio à mémoire constante (sans plafond à 32 Mio), conservation de l’original et export déchiffré vérifié. |
| **Notes chiffrées** | Titre et contenu chiffrés avec pièces jointes intégrées ou rattachées à un fichier du coffre, recherche et transfert. |
| **Codes 2FA (TOTP)** | Codes temporaires autonomes ou liés à un mot de passe, import structuré. |
| **Cartes & identités** | Stockage sécurisé de cartes de paiement et de documents d’identité. |
| **Passkeys (WebAuthn)** | Enregistrement et authentification passkey via l’application et l’extension navigateur. |
| **Clés cryptographiques** | Génération, import et conservation de clés `Ed25519`, `X25519`, `ML-KEM-768` et `ML-DSA-65`. |
| **Agent SSH & Git** | Exposition bornée de clés `ssh-ed25519` (TTL, budget de signatures, consentement par défaut, refus du forwarding) et signatures Git réversibles. |
| **Synchronisation & transferts** | Échanges locaux chiffrés, groupes de synchronisation, appairage par code ou QR, résolution explicite des conflits et partage sélectif. |
| **Sauvegardes** | Archives locales et sauvegardes distantes multi-destinations (manuelles, incrémentales ou quotidiennes complètes) avec vérification d’intégrité. |
| **Biométrie** | Déverrouillage Touch ID, Windows Hello ou capteur Android lorsque la plateforme le permet. Le mot de passe maître reste toujours actif. |
| **Extension navigateur 0.7.0** | Remplissage contextuel (identifiants, TOTP, cartes, profils, passkeys) pour Chromium et Firefox via canal post-quantique v2 et relais natif. |
| **Langues & thèmes** | Interface bilingue **Français / English**, modes clair/sombre/système et quatre variantes de couleur (`default`, `ocean`, `amethyst`, `sunset`). |

---

## Interface en ligne de commande (CLI)

Le CLI officiel est **`fluxlock`**, accompagné de l’alias court **`fl`**. Il partage exactement les mêmes coffres et services cryptographiques natifs que l’application de bureau.

> Le binaire graphique interne se nomme `fluxlock-desktop`. Le CLI est réservé au bureau (macOS, Windows, Linux) et n’est pas embarqué dans les paquets Android/iOS.

### Installation du CLI

- **Depuis l’application** : ouvrez **Paramètres → Mode développeur** pour installer/retirer `fluxlock` et `fl` en un clic (`~/.local/bin` sur macOS/Linux, `%LOCALAPPDATA%\FluXlock\bin` sur Windows).
- **Depuis une archive CLI autonome** (`FluXlock-cli_<version>_<target>.zip`) :
  ```sh
  python3 install-cli.py --install
  ```
- **Depuis les sources** :
  ```sh
  cargo build --locked --bin fluxlock --manifest-path tauri-desktop/src-tauri/Cargo.toml
  ```

> Les installateurs refusent d’écraser une commande `fl` étrangère sans remplacement explicite. Les anciennes installations `securevault-cli` ne sont pas supprimées automatiquement.

### Sorties et automatisation

- Par défaut, les réponses sont affichées en **texte lisible** (tableaux Unicode, libellés en français, neutralisation des caractères de contrôle terminal). Les erreurs sont écrites sur `stderr`.
- Pour les scripts et intégrations, passez explicitement **`--json`** (même lorsque `stdout` est redirigé). La commande `rpc` émet toujours du JSON.
- Aucune session n’est persistée sur disque. Utilisez `serve --unlock` pour maintenir une session locale bornée en mémoire.

### Options globales

Ces options s’appliquent à toutes les sous-commandes (avant ou après le nom de la commande) :

| Option | Description |
| --- | --- |
| `--root <CHEMIN>` | Racine du catalogue de coffres (défaut : profil de l’application). |
| `--vault <UUID>` | UUID du coffre ciblé (aucune base alternative n’est créée). |
| `--password-stdin` | Lit le mot de passe maître sur la première ligne de `stdin`. |
| `--password-json-stdin` | Lit la première ligne de `stdin` comme chaîne JSON (utile si le mot de passe contient un saut de ligne). |
| `--json` | Sortie JSON compacte stable pour les scripts. |
| `--timeout <SECONDES>` | Durée maximale de la commande (`1` à `3600`, défaut : `300`). |
| `-h`, `--help` | Affiche l’aide contextuelle. |
| `-V`, `--version` | Affiche la version du CLI. |

---

### Référence complète des commandes

#### 1. Coffres et sessions

| Commande | Description |
| --- | --- |
| `fluxlock vault list` | Liste les coffres disponibles dans le catalogue (sans mot de passe). |
| `fluxlock vault select [ID \| --vault ID]` | Sélectionne le coffre actif (sans mot de passe). |
| `fluxlock vault create --name <NOM> --username <USER> --email <EMAIL>` | Crée un nouveau coffre. |
| `fluxlock vault rename <NOM>` | Renomme le coffre sélectionné. |
| `fluxlock status` | Affiche l’état du coffre actif sans exposer de secret. |
| `fluxlock unlock` | Vérifie le mot de passe maître pour une exécution ponctuelle. |
| `fluxlock lock` | Verrouille immédiatement le coffre sélectionné. |
| `fluxlock serve --unlock [--ttl <1-3600>]` | Démarre le service local mTLS en mémoire avec TTL (défaut : `300` s). |

#### 2. Éléments du coffre (`item`)

Types `<KIND>` pris en charge : `passwords`, `notes`, `totp`, `files`, `cards`, `documents`, `keys`, `passkeys`.

| Commande | Description |
| --- | --- |
| `fluxlock item list <KIND> [--offset <N>] [--limit <N>]` | Liste les éléments (défaut : `offset=0`, `limit=100`). |
| `fluxlock item get <KIND> <ID> [--reveal]` | Consulte un élément (`--reveal` démasque les champs sensibles). |
| `fluxlock item create <KIND> [--input <FICHIER\|->]` | Crée un élément depuis un JSON (`stdin` par défaut). |
| `fluxlock item update <KIND> <ID> [--input <FICHIER\|->]` | Met à jour un élément existant depuis un JSON. |
| `fluxlock item delete <KIND> <ID> [--revision <N>]` | Supprime un élément (avec contrôle optionnel de révision). |

#### 3. Clés cryptographiques (`key`)

| Commande | Description |
| --- | --- |
| `fluxlock key generate --name <NOM> --kind <TYPE> --algorithm <ALGO>` | Génère une nouvelle clé dans le coffre. |
| `fluxlock key import [--input <FICHIER\|->]` | Importe une clé depuis un JSON. |
| `fluxlock key export <ID>` | Exporte une clé (avec révélation). |

#### 4. Codes 2FA TOTP (`totp`)

| Commande | Description |
| --- | --- |
| `fluxlock totp code <ID> [--source standalone\|password]` | Calcule le code TOTP courant (défaut : `standalone`). |
| `fluxlock totp import [--input <FICHIER\|->]` | Importe une entrée TOTP depuis un JSON. |

#### 5. Passkeys WebAuthn (`passkey`)

| Commande | Description |
| --- | --- |
| `fluxlock passkey register --origin <ORIGIN> [--input <FICHIER\|->]` | Enregistre une passkey pour l’origine déclarée. |
| `fluxlock passkey authenticate <ID> --origin <ORIGIN> [--input <FICHIER\|->]` | Produit une assertion passkey pour l’origine déclarée. |

> Note : `--origin` est déclaré manuellement par l’utilisateur, sans vérification par un navigateur.

#### 6. Fichiers et pièces jointes (`file`)

| Commande | Description |
| --- | --- |
| `fluxlock file add <PATH>` | Chiffre et ajoute un fichier au coffre (`SENC v2`). |
| `fluxlock file export <ID> --output <PATH>` | Déchiffre et exporte un fichier du coffre vers `PATH`. |
| `fluxlock file attachment <NOTE_ID> --output <PATH>` | Exporte la pièce jointe d’une note sécurisée. |

#### 7. Sauvegardes (`backup`)

| Commande | Description |
| --- | --- |
| `fluxlock backup create --output <PATH>` | Crée une archive `.svbackup` chiffrée au chemin spécifié (refuse d’écraser un fichier existant). |
| `fluxlock backup inspect <PATH>` | Inspecte les métadonnées d’une archive (sans mot de passe). |
| `fluxlock backup restore <PATH> [--input <FICHIER\|->] [--same-password] [--merge \| --new-vault <NAME>]` | Restaure une archive (remplacement, fusion `--merge`, ou création d’un nouveau coffre `--new-vault`). Sans `--same-password`, le JSON d’entrée doit contenir `{"archive_password": "..."}`. |

#### 8. Import / Export CSV (`csv`)

| Commande | Description |
| --- | --- |
| `fluxlock csv import [--input <FICHIER\|->]` | Importe des mots de passe depuis un JSON décrivant l’import CSV. |
| `fluxlock csv export --confirm-plaintext` | Exporte les mots de passe en clair (confirmation explicite requise). |

#### 9. Synchronisation et appairage (`sync`)

| Commande | Description |
| --- | --- |
| `fluxlock sync status` | Affiche l’état de la synchronisation. |
| `fluxlock sync peers` | Liste les appareils pairs connus. |
| `fluxlock sync enable <PEER> [--group <GROUPE>]` | Active la synchronisation avec un pair (groupe optionnel). |
| `fluxlock sync disable <PEER>` | Désactive la synchronisation avec un pair. |
| `fluxlock sync conflicts [--after <CURSEUR>]` | Liste les conflits de synchronisation en attente. |
| `fluxlock sync version <ID> [--reveal]` | Inspecte une version en conflit (`--reveal` pour le contenu). |
| `fluxlock sync resolve <OBJECT> <CHOSEN>` | Résout un conflit en choisissant la version gagnante. |
| `fluxlock sync pair-start [--cross-network]` | Initialise un appairage avec un nouvel appareil. |
| `fluxlock sync pair-join` | Rejoint un appairage (lit `{"code": "..."}` sur `stdin`). |
| `fluxlock sync pair-status <ID>` | Consulte l’avancement d’un appairage. |
| `fluxlock sync visible` | Rend l’appareil découvrable sur le réseau local. |
| `fluxlock sync hidden` | Masque l’appareil de la découverte locale. |

#### 10. Agent SSH personnel (`ssh`)

| Commande | Description |
| --- | --- |
| `fluxlock ssh status` | Affiche l’état de l’agent SSH et des clés actives. |
| `fluxlock ssh public <ID>` | Exporte uniquement la clé publique OpenSSH sans activer l’agent. |
| `fluxlock ssh start --ids <ID1,ID2,...> [options]` | Active l’agent SSH pour les clés choisies. |
| `fluxlock ssh stop` | Arrête l’agent et révoque les clés actives. |
| `fluxlock ssh revoke <ID>` | Révoque immédiatement une clé spécifique. |
| `fluxlock ssh requests` | Liste les demandes de signature en attente. |
| `fluxlock ssh approve <ID>` | Approuve une demande de signature. |
| `fluxlock ssh deny <ID>` | Refuse une demande de signature. |

Options de `fluxlock ssh start` :
- `--ids <ID1,ID2,...>` *(obligatoire)* : identifiants des clés autorisées.
- `--ttl <1-3600>` : durée de vie en secondes (défaut : `300`).
- `--max-signatures <1-100>` : budget maximal de signatures (défaut : `1`).
- `--purpose <ssh|git|both>` : usage autorisé (défaut : `ssh`).
- `--without-confirmation` : signe sans nouvelle invite pendant le TTL et le budget.
- `--foreground` : héberge l’agent SSH et le service local au premier plan (utile sans application graphique ni `serve --unlock`).

#### 11. Signatures Git (`git`)

| Commande | Description |
| --- | --- |
| `fluxlock git configure <ID> [--input <FICHIER\|->]` | Configure localement et de façon réversible la signature SSH d’un dépôt Git. |
| `fluxlock git restore <REPOSITORY> --git <BINAIRE>` | Restaure la configuration Git précédente d’un dépôt. |
| `fluxlock git revoke <REPOSITORY> --git <BINAIRE>` | Révoque la configuration de signature Git du dépôt. |

#### 12. Exécution sécurisée avec secrets injectés (`run` / alias `exec`)

| Commande | Description |
| --- | --- |
| `fluxlock run [--input <FICHIER\|->] [--cwd <DIR>] [--stdin-file <PATH> \| --inherit-stdin] [--inherit-env] -- <PROGRAMME> [ARGS...]` | Exécute un programme en injectant uniquement les secrets déclarés dans le manifeste JSON. |

> `--inherit-stdin` exige un terminal interactif (TTY), un manifeste passé par fichier et la saisie masquée du mot de passe.

#### 13. Utilitaires

| Commande | Description |
| --- | --- |
| `fluxlock completion <bash\|zsh\|fish>` | Génère la complétion shell couvrant `fluxlock` et `fl`. |
| `fluxlock rpc` | Exécute une requête RPC JSON structurée complète lue sur `stdin` (réponse toujours en JSON). |

### Exemples pratiques

```sh
# Lister les coffres et consulter l'état du coffre actif
fluxlock vault list
fl status

# Lire des éléments en texte puis en JSON pour un script
fluxlock item list passwords
fluxlock item get passwords 1 --reveal
fluxlock --json status

# Générer un code TOTP et créer une sauvegarde chiffrée (.svbackup)
fluxlock totp code 3 --source password
fluxlock backup create --output ./sauvegarde-fluxlock.svbackup

# Démarrer l'agent SSH autonome au premier plan (10 min, 5 signatures max, SSH + Git)
fluxlock ssh start --ids 2 --ttl 600 --max-signatures 5 --purpose both --foreground

# Exporter la clé publique OpenSSH sans démarrer l'agent
fl ssh public 2

# Activer la complétion shell (bash / zsh / fish)
fluxlock completion zsh > "${fpath[1]}/_fluxlock"
```

---

## Sécurité et cryptographie

- **Dérivation & coffre local** : **Argon2id** (`argon2id-m65536-t3-p4` pour les flux de sauvegarde) dérive la clé à partir du mot de passe maître ; les nouveaux enregistrements sont protégés par **ChaCha20-Poly1305**.
- **Fichiers chiffrés (`SENC v2`)** : dérivation d’une clé unique par fichier via **HKDF-SHA3-256**, chiffrement par blocs de 64 Kio en **ChaCha20-Poly1305** à mémoire constante, double empreinte en une passe (`SHA-256` / `BLAKE3`) en temps constant (`DualHashReader`). Lecture rétrocompatible du format `SENC v1`.
- **Transferts pair-à-pair** : authentification par code temporaire via **SPAKE2**, établissement de clé hybride avec **ML-KEM-768** (`HKDF` sur le transcript complet), transport protégé par **ChaCha20-Poly1305** et *safety number* **BLAKE3**.
- **Extension navigateur (canal v2)** : hybride post-quantique **ML-KEM-768 + X25519** avec authentification **ML-DSA-65**, sans repli classique. Voir [`browser-extension/README.md`](browser-extension/README.md).
- **Canal CLI local** : transport **mTLS 1.3** post-quantique (`X25519MLKEM768`, ALPN `fluxlock-cli/2`) et zéroïsation mémoire (`zeroize`) des secrets.
- **Sauvegardes** : vérification cryptographique d’intégrité avant tout remplacement du coffre de destination.

---

## Développement et compilation

### Prérequis

- **Node.js** (avec `npm`)
- **Rust stable** (via `rustup`)
- Dépendances système de [Tauri v2](https://v2.tauri.app/start/prerequisites/)

### Lancer l’application de bureau en développement

```sh
cd tauri-desktop
npm ci
npm run tauri -- dev
```

### Build et tests

```sh
# Interface + application native
cd tauri-desktop
npm run build
cargo test --locked --manifest-path src-tauri/Cargo.toml

# Compilation du CLI seul
cargo build --locked --bin fluxlock --manifest-path src-tauri/Cargo.toml

# Tests du noyau cryptographique (depuis la racine)
cargo test --locked --manifest-path rust-crypto-core/Cargo.toml
```

---

## Structure du dépôt

| Dossier | Rôle |
| --- | --- |
| [`tauri-desktop/src`](tauri-desktop/src) | Interface utilisateur React / TypeScript et design system |
| [`tauri-desktop/src-tauri`](tauri-desktop/src-tauri) | Application native Tauri, CLI (`src/cli`), agent SSH, synchronisation et projet Android |
| [`rust-crypto-core`](rust-crypto-core) | Primitives, formats chiffrés et noyau cryptographique Rust |
| [`autofill-protocol`](autofill-protocol) | Protocole post-quantique v2 partagé entre le bureau et l’extension |
| [`browser-extension`](browser-extension) | Extension navigateur Chromium / Firefox (v0.7.0) |
| [`native-host`](native-host) | Relais Native Messaging local |
| [`scripts`](scripts) | Packaging CLI autonome, outils de diagnostic et scripts de maintenance |
| [`docs`](docs) | Guide utilisateur, audits et notes techniques |
| [`.github/workflows`](.github/workflows) | Intégration continue multiplateforme et pipeline de release |

---

## Licence

Copyright © 2026 **[Tiemtore Fahim](https://github.com/Tiemtore-dev)**.

FluXlock est distribué sous la licence **[GNU Affero General Public License v3.0 (AGPL-3.0-only)](LICENSE)** :

- **Copyleft fort (y compris réseau / SaaS)** : toute modification, redistribution ou exploitation de FluXlock (ou d’une version dérivée) via un serveur ou un service en ligne impose de publier le code source complet correspondant sous la même licence **AGPLv3**.
- **Usage et audit** : vous pouvez consulter, auditer, compiler et utiliser le logiciel en respectant intégralement les termes de la licence [LICENSE](LICENSE), et en conservant les mentions de copyright et la notice de licence.
- **Aucune garantie** : le logiciel est fourni « tel quel », sans garantie d’aucune sorte, conformément aux sections 15 et 16 de l’AGPLv3.

Pour toute demande d’autorisation ou de licence commerciale alternative, contactez l’auteur via [GitHub (`Tiemtore-dev`)](https://github.com/Tiemtore-dev).
