# Chiffrement Streaming de Bout en Bout & CLI / Agent SSH Autonomes — Décisions d’Architecture, Audit Sécurité & Preuves
Date de consultation, d’implémentation et de validation : 29 novembre 2026.

## 1. Objectifs et invariants de sécurité non négociables

L’implémentation couvre quatre exigences de bout en bout sans aucune régression de sécurité :
1. **Éliminer tous les plafonds mémoire à 32 Mio / 48 Mio** sur les fichiers chiffrés, les imports URI/Android (`file://`, `content://`), les pièces jointes de notes sécurisées et les transferts P2P Wormhole en généralisant le chiffrement par flux **`SENC v2`** à mémoire constante (**~128 Kio à ~2 Mio de RAM** quelle que soit la taille : 100 Mio, 2 Go ou plus).
2. **Permettre l’activation de l’Agent SSH aussi bien depuis l’application Desktop que depuis le CLI**, y compris en une seule commande autonome (`securevault-cli ssh start --foreground …`) lorsqu’aucune application graphique ni `serve --unlock` ne tourne.
3. **Permettre l’activation du service CLI et l’installation en 1 clic de la commande `securevault-cli` depuis l’application Desktop (`Mode développeur`)**, tout en produisant des **archives binaires CLI autonomes (`FluXlock-cli_<version>_<target>.zip`)** installables sans application graphique via `scripts/install-cli.py`.
4. **Préserver tous les invariants cryptographiques et d’isolation existants** :
   - **Zéro publication de clair ou de chiffré non authentifié (`StagedOutput`)** : écriture temporaire privée (`0600`), `sync_all`, publication par `persist_noclobber` uniquement après validation AEAD Poly1305 (`flag_final = 0x01`), `ciphertext_sha256` (`file3:`) et `BLAKE3` (`note1:` / transfert P2P), et écrasement par zéros en cas d’erreur, d’annulation ou de panic.
   - **Zéro TOCTOU sur les pièces jointes de notes (`DualHashReader`)** : un seul descripteur `O_NOFOLLOW` alimente simultanément `Sha256` (`file3:`) et `blake3::Hasher` (`note1:`) pendant le déchiffrement `SENC v2`, avec comparaison en temps constant (`subtle::ConstantTimeEq`) et vérification d’absence d’octets résiduels.
   - **Lecture anticipée d’un bloc (*1-chunk lookahead*) sur les transferts P2P** : `send_stream_from_rx` ne transmet jamais `is_last_chunk = true` tant que le producteur `SENC v2` n’a pas validé l’intégralité des tags AEAD et condensats jusqu’à `EOF`.
   - **Sécurité mTLS / OpenSSH intacte** : mTLS 1.3 post-quantique (`X25519MLKEM768`, `ALPN = "fluxlock-cli/2"`), zéroïsation immédiate des mots de passe maîtres en RAM, permissions `0700`/`0600` + `peer_cred` UID / `TokenUser` SID, clés privées SSH jamais conservées dans `ssh_agent::Manager`, refus strict du forwarding (`forwarding == false`), et zéro symbole CLI/SSH dans le bundle Android (`ANDROID_WEB_SURFACE_OK`).

---

## 2. Sources officielles consultées et contrats retenus

| Sujet | Version / Cible projet | Source officielle consultée | Règle retenue et conséquence d’implémentation |
| :--- | :--- | :--- | :--- |
| **Ouverture native des chemins, `file://` et URI Android `content://`** | `tauri = 2.11.6`, `tauri-plugin-fs = 2.4.5`, `@tauri-apps/plugin-fs = 2.4.5` | Documentation Tauri v2 (`plugin-fs` / `FsExt`) & code source verrouillé `tauri-plugin-fs-2.4.5` | Parser via `tauri_plugin_fs::FilePath::from_str`. Sur Desktop (`Path` ou `Url("file:")`), exiger `app.fs_scope().is_allowed(&path)` et ouvrir avec `O_NOFOLLOW` + fichier régulier. Sur Android (`Url("content:")`), refuser toute autorité interne `com.fluxlock*` (insensible à la casse), ouvrir un `std::fs::File` via `app.fs().open(...)` (`ContentResolver` FD), rejeter FIFO/sockets et chiffrer directement en `SENC v2`. |
| **Canaux bornés synchrone/asynchrone pour le streaming P2P** | `tokio = 1.51.6`, `rustc 1.91.1` (édition 2021) | Documentation officielle `tokio::sync::mpsc` (`blocking_send`, `blocking_recv`) & `tokio::task::spawn_blocking` | Canal borné `mpsc::channel(2)` de blocs `Zeroizing<Vec<u8>>` (`CHUNK_DATA_SIZE = 512 Kio`), lecture anticipée d’un bloc côté émetteur, et jointure synchrone (`abort_and_join`) des workers bloquants avant libération du bail `auth_lifecycle`. |
| **Hachage incrémental double passe unique & égalité temps constant** | `blake3 = 1.8.2`, `sha2 = 0.10.9`, `subtle = 2.6` | Documentation officielle `blake3::Hasher`, RustCrypto `sha2::Digest` et `subtle::ConstantTimeEq` | Remplacement des `Vec<u8>` de 48 Mio dans `notes::blob_hash` et `file_catalog::decrypt_verified_note_into` par un flux de 64 Kio (`DualHashReader`) et comparaisons `ConstantTimeEq::ct_eq`. Taille maximale bornée par le compteur 32 bits `SENC v2` (`(u32::MAX as u64) * 65536` ≈ 256 Tio). |
| **Emplacement standard d’installation utilisateur du binaire CLI** | macOS, Linux, Windows (`clap = 4.5.53`) | XDG Base Directory Specification (`$HOME/.local/bin`) & conventions Windows `%LOCALAPPDATA%\FluXlock\bin` | Vérification de l’en-tête exécutable (Mach-O 64 / ELF 64 / PE64), refus des liens symboliques sources et des répertoires accessibles en écriture par des tiers (`mode & 0o022 != 0`), installation atomique dans `~/.local/bin/securevault-cli` (ou `%LOCALAPPDATA%\FluXlock\bin\securevault-cli.exe`) et détection de `$PATH`. |
| **Activation autonome de l’agent SSH depuis le CLI** | `clap = 4.5.53`, protocole OpenSSH Agent (`session-bind@openssh.com`) | Documentation `clap` derive & supervision `cli::rpc::serve_until` / `ssh_agent::supervise` | Option `securevault-cli ssh start --foreground` : démarre en mémoire le serveur mTLS local et le superviseur OpenSSH Agent pour `--ttl` secondes lorsqu’aucun hôte n’est actif, publie immédiatement `SSH_AUTH_SOCK` en JSON sur `stdout`, accepte `ssh stop` / `ssh approve` / `lock` depuis un autre terminal, et révoque tout à l’expiration ou sur `Ctrl-C`. |

---

## 3. Seconde passe d’audit de sécurité (`security-audit-fix`) — Constats et corrections

Conformément à la procédure d’audit seconde passe sur les 8 axes (entrées, injections/chemins, authentification/sessions, autorisations, secrets/zéroïsation, cryptographie/temps constant, réseau/IPC, concurrence/nettoyage), les 7 constats suivants ont été identifiés, corrigés et vérifiés :

1. **SA-1 — Vérification de session et du mode lecture seule avant résolution de fichier/URI (`commands/files.rs`, `commands/notes.rs`)** :
   - *Constat* : `create_secure_file_from_path` et `save_note` appelaient `resolve_picker_file` avant `vault::access`, `validate_session` et `is_readonly()`.
   - *Correction* : Déplacement de `vault::access` / `access_owned`, `validate_session` et `is_readonly()` **avant** tout accès au système de fichiers ou à `ContentResolver`, plus borne `raw_path.len() <= 8192`.
2. **SA-2 — Normalisation d’autorité et filtrage FIFO/socket sur les URI Android `content://` (`commands/files.rs`)** :
   - *Constat* : La comparaison `authority.starts_with("com.fluxlock.")` était sensible à la casse et ne rejetait pas explicitement un descripteur FIFO ou socket retourné par un `ContentProvider` tiers.
   - *Correction* : Normalisation `to_ascii_lowercase()`, rejet de `com.fluxlock` et `com.fluxlock.*`, et rejet explicite de `is_fifo()` / `is_socket()` sur le descripteur ouvert.
3. **SA-3 — Comparaison en temps constant du `blob_hash` dans `notes::read_detail` (`commands/notes.rs`)** :
   - *Constat* : `actual != attachment.blob_hash` utilisait l’égalité standard sur chaîne hexadécimale alors que `file_catalog` utilisait `subtle::ConstantTimeEq`.
   - *Correction* : Remplacement par `subtle::ConstantTimeEq::ct_eq` sur `actual.as_bytes()` et `attachment.blob_hash.as_bytes()`.
4. **SA-4 — Précédence sécurisée du nom explicite validé (`commands/files.rs`, `commands/notes.rs`)** :
   - *Constat* : Lors d’un import par chemin ou URI avec nom explicite fourni (`attachment_name` / `filename`), le nom brut du chemin temporaire prenait le pas sur le nom explicite validé par `valid_export_name`.
   - *Correction* : Priorité donnée à `explicit_name.filter(|n| valid_export_name(n))`, avec repli sécurisé sur `file_name()`.
5. **SA-5 — Zéroïsation explicite du mot de passe maître dans `Request` pour `serve` et `ssh start --foreground` (`cli/program.rs`)** :
   - *Constat* : `Request` ne dérivant pas `ZeroizeOnDrop`, la copie `unlock_req.password` utilisée à l’ouverture d’une session `serve --unlock` ou `ssh start --foreground` n’était pas explicitement effacée avant le `drop`.
   - *Correction* : Appel systématique à `unlock_req.password.zeroize()` (succès comme échec) immédiatement après `access::authorize`.
6. **SA-6 — Validation du répertoire cible et de l’origine FluXlock avant désinstallation CLI (`cli/service.rs`)** :
   - *Constat* : `uninstall_cli_binary_from` devait vérifier que `bin_dir` n’est ni un lien symbolique ni accessible en écriture par des tiers avant `remove_file`, et ne supprimer un lien symbolique orphelin que s’il cible explicitement un chemin `FluXlock`.
   - *Correction* : Ajout de `ensure_safe_dir_step(bin_dir)` en entrée de `uninstall_cli_binary_from` et restriction stricte de `is_fluxlock_managed_install`.
7. **SA-7 — Jointure synchrone des workers de streaming P2P avant retour d’erreur (`transfer/commands.rs`)** :
   - *Constat* : Lorsqu’un transfert streaming > 32 Mio échouait en cours de route (ex. octets chiffrés altérés détectés par le *1-chunk lookahead*), le récepteur libérait `active_item` sans attendre la fin du thread `spawn_blocking` chargé d’écraser par zéros et supprimer le fichier temporaire `StagedOutput`.
   - *Correction* : Ajout de `IncomingItemRx::abort_and_join().await` côté récepteur et jointure systématique de `producer.await` côté émetteur avant propagation d’erreur. Prouvé par le test négatif > 34 Mio (`read_dir(c_files_dir).count() == 0`).

---

## 4. Preuves de vérification exécutées

- **Tests unitaires Python (release guards & packaging CLI autonome)** : `python3 -m unittest discover -s scripts/tests -v` → **16/16 tests PASS**.
- **Tests unitaires et d’intégration Rust** :
  - `cli::service::tests` (bascule dynamique du listener mTLS, persistance `0600`, validation Mach-O/ELF/PE, protection contre l’écrasement de binaires tiers et permissions `0777`) → **PASS**.
  - `commands::personnel_tests::streaming_files_notes_and_transfers_above_32_mib_preserve_integrity_and_reject_tamper` (import fichier > 34 Mio, pièce jointe de note > 34 Mio, transfert P2P note + fichier > 34 Mio, export `DualHashReader`, rejet d’altération de queue `.senc` avec zéro fichier résiduel) → **PASS**.
  - `file_catalog::*`, `commands::files::*`, `commands::notes::tests::*`, `ssh_agent::tests::*`, `cli::rpc::tests::*`, `transfer_real_tcp_tls_and_hybrid_handshake_preserves_notes_files_password_totp` → **100 % PASS**.
- **Builds Frontend & Exclusion de surface Android** :
  - Desktop `npm run build` (`tsc && vite build`) → **PASS (0 erreur)**.
  - Android `TAURI_ENV_PLATFORM=android npx vite build` + scan des marqueurs (`ssh_agent_*`, `cli_service_*`, `fluxlock-cli/2`, `Mode développeur`) → **`ANDROID_WEB_SURFACE_OK files=1 leaked=0`**.
- **Qualification E2E binaire réel `securevault-cli` + OpenSSH natif** :
  - `scripts/qualify-personnel-cli.py` → **50/50 vérifications PASS**.
  - Archive autonome `FluXlock-cli_2.5.0_aarch64-apple-darwin.zip` → extraction + `install-cli.py --install` + aller-retour streaming > 33 Mio (`file add` / `file export`) + signature Git réelle via `securevault-cli ssh start --foreground` (`ssh-add -L`, `ssh-keygen -Y sign`, `ssh-keygen -Y verify`, `securevault-cli ssh stop`) → **PASS**.
