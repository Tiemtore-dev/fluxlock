# Changelog

Tous les changements notables de FluXlock sont documentés dans ce fichier.

Le format est basé sur [Keep a Changelog](https://keepachangelog.com/fr/1.0.0/),
et ce projet adhère au [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [2.8.2] - 2026-12-24

### Extension 0.7.2 et fiabilité Windows

- **Validation automatique à la sélection d’un compte** : lors de la sélection explicite d’un identifiant (menu inline ou popup), le formulaire de connexion vérifié est rempli puis soumis automatiquement (`form.requestSubmit()` / bouton submit explicite) sans clic supplémentaire, en conservant les contrôles d’origine et de signature. Les formulaires de carte bancaire, d’adresse et de génération ne sont jamais soumis automatiquement.
- **Correction restauration Windows (`os error 5`)** : nouvelles tentatives bornées sur `ERROR_ACCESS_DENIED` (5) et `ERROR_SHARING_VIOLATION` (32) lors des renommages transitoires de restauration et de récupération (`backup_manager.rs`), sans retarder le refus légitime d’un fichier sur un répertoire existant.

## [2.8.1] - 2026-12-24

### Extension 0.7.1 et Passkeys desktop

- **Menu inline unique pour les identifiants** : affichage des comptes masqués directement sous les champs `username`/`password` (Shadow DOM fermé, monde `ISOLATED`, déclenché au clic, au focus clavier, au clic sur `<label>` et à l’auto-focus), sans ouverture automatique redondante du popup d’extension. Le bouton « Ouvrir FluXlock… » ouvre l’extension à la demande.
- **Popup unique pour les Passkeys** : suppression de l’overlay doublon en haut à droite afin de conserver uniquement l’ouverture automatique de l’extension.
- **Correction des cérémonies Passkey et WebAuthn** :
  - Respect de WebAuthn Level 3 §9.4 : les extensions optionnelles inconnues/non prises en charge (`prf`, `uvm`, `largeBlob` non requis, etc.) sont ignorées au lieu de faire échouer la cérémonie ; les extensions obligatoires non prises en charge restent refusées.
  - Autorisation de la détection de création de passkey (`create`) lorsque le coffre est verrouillé entre deux opérations ponctuelles.
  - Réouverture du popup après Touch ID si plusieurs comptes ou passkeys exigent un choix manuel, tolérance à la perte brève de focus de l’onglet pendant la boîte biométrique OS, et purge immédiate du cooldown après erreur pour permettre une nouvelle tentative.
  - Encodage base64url par blocs et `structuredClone` dans `passkey-main.ts`, délai de transport relevé à 25 s et délai d’attente Passkey à 90 s.
- **Cache d’indices de connexion (`login_hints`) élargi** : limite portée de 128 entrées / 12 Ko à 512 entrées / 28 Ko.
- **Visibilité des erreurs biométriques** : transmission de `biometric_fallback_error` lorsque la biométrie bascule vers la fenêtre mot de passe maître.
- **Détection élargie des formulaires de connexion** dans `document.ts` (champs texte usuels `user`/`login`/`identifier`/`courriel`, recherche exclue).
- **Aide navigateurs Chromium / Brave** : indication dans les options de l’extension pour désactiver le gestionnaire intégré lorsqu’il recouvre le menu inline.

## [2.8.0] - 2026-12-23

### Interface et extension 0.7.0

- Choix Français / English dans les paramètres de l’application, conservé sur l’appareil.
- Palette claire et sombre commune à l’application et à l’extension, avec quatre couleurs d’accent et préférences persistantes.
- Amélioration des parcours de remplissage navigateur, passkeys et Android.

### Coffre et sauvegardes

- Dossiers et sous-dossiers, import de formats de coffres supplémentaires et association des pièces jointes.
- Sauvegardes distantes multi-destinations, modes manuels, incrémentaux et complets quotidiens.
- Administration des groupes de synchronisation, appairage et transferts par QR, partage chiffré sélectif par identité ou token.
- Évolutions cryptographiques et de compatibilité des imports et partages.

## [2.7.1] - 2026-12-04

### Synchronisation

- Correction des interruptions provoquées par les contrôles périodiques de session et le superviseur du relais : une simple consultation ne demande plus le verrou exclusif qui annulait les échanges. Le verrouillage et l'expiration réels continuent de révoquer la session.
- Correction d'une inversion de verrous et d'un réveil manuel perdu ; reprise de la synchronisation sans effacement des versions reçues.
- Jauge circulaire en haut du coffre avec état de synchronisation et compteurs réels ; l'ancienne erreur est masquée pendant la nouvelle tentative.
- Prise en charge des tailles historiques erronées des documents après validation cryptographique. Outil ponctuel `scripts/repair-legacy-documents.py` pour réparer les métadonnées et les chemins historiques, après authentification, sans modifier le contenu chiffré.

### Extension 0.6.2 et CLI

- Correction de l'erreur Chromium `args[2]: Value is unserializable` lors du remplissage après authentification biométrique ou par mot de passe maître.
- Affichage des listes CLI sous forme de tableaux, avec libellés français, gestion des largeurs Unicode et neutralisation des caractères de contrôle. Le format explicite `--json` reste disponible pour les scripts.

### Vérifications

- Régressions natives : 355 tests réussis ; échanges physiques Mac/Android répétés avec 374 versions, aucune erreur ni version en attente dans les reçus observés.
- Tests de remplissage dans un worker Chromium MV3 réel, tests CLI et interface de progression. La validation manuelle du navigateur installé reste à effectuer après mise à jour et redémarrage du relais.
- Mettre à jour le Mac et le téléphone pour bénéficier des corrections des deux côtés.

## [2.7.0] - 2026-12-03

### Interface et CLI

- Thème sombre harmonisé sur les pages, formulaires et dialogues, avec conservation des états sensibles et du focus clavier.
- Commande console renommée `fluxlock`, alias `fl` installé depuis l’application ou l’archive autonome ; lanceur graphique interne `fluxlock-desktop`.
- Réponses lisibles en texte par défaut ; erreurs sur stderr et séquences de contrôle terminal neutralisées. Les scripts doivent utiliser explicitement `--json`, y compris avec une sortie redirigée ; `rpc` reste en JSON.
- Installation et retrait des deux noms protégés contre le remplacement ou la suppression implicite d’une commande étrangère.

### Synchronisation et extension 0.6.1

- Reprise de la découverte et de la synchronisation après déverrouillage, parsing LAN corrigé et fermeture TLS propre.
- Compatibilité des versions historiques du journal, sans réécriture des instantanés ni contournement des vérifications cryptographiques.
- Relais Native Messaging lancé avant l’interface graphique ; choix biométrique fondé sur l’enrôlement existant et recours au mot de passe conservé.
- Gestion CLI disponible sur un coffre verrouillé via le canal local authentifié ; commandes sensibles toujours vérifiées et sessions ponctuelles nettoyées.

### Migration et validation

- Remplacer les invocations `securevault-cli` par `fluxlock` ou `fl` et ajouter `--json` aux scripts qui analysent les réponses.
- Les anciennes installations ne sont pas retirées automatiquement. Aucun changement du format de coffre par le renommage ou le thème.
- La publication passe par les suites CI natives, les vérifications Android/extension et le pipeline de signature existant.

## [2.6.1] - 2026-11-29

### Correction du démarrage Android

- Correction du blocage « FluXlock utilise déjà ces coffres dans une autre instance »
  à l’ouverture : utilisation du verrou système Android, compatible avec la version
  Rust embarquée. Le redémarrage du téléphone ne résolvait pas cette incompatibilité.
- Conservation de l’exclusivité d’accès aux coffres et distinction entre un vrai
  conflit d’instance et une erreur système. Aucune réinitialisation des données
  n’est nécessaire pour appliquer cette mise à jour.

## [2.6.0] - 2026-11-29

### Chiffrement Streaming Multi-Gio de Bout en Bout (`SENC v2`)

- **Suppression de tous les plafonds mémoire à 32 Mio / 48 Mio** : les fichiers sécurisés, les pièces jointes de notes et les transferts P2P Wormhole utilisent désormais le flux `SENC v2` par blocs de 64 Kio à mémoire vive constante (~128 Kio à ~2 Mio quelle que soit la taille, jusqu’à la limite cryptographique du compteur 32 bits ≈ 256 Tio).
- **Vérification double en une seule passe (`DualHashReader`) & Staging zéroïsé (`StagedOutput`)** : calcul simultané de `SHA-256` (`file3:`) et `BLAKE3` (`note1:`) sur un descripteur unique `O_NOFOLLOW` en comparaisons temps constant (`ConstantTimeEq`), lecture anticipée d’un bloc (*1-chunk lookahead*) sur les transferts P2P, et écrasement par zéros des fichiers temporaires en cas d’erreur, d’altération ou d’annulation.
- **Imports URI directs sur Desktop et Android (`file://`, `content://`)** : ouverture directe du descripteur natif (`ContentResolver` FD sur Android) sans chargement mémoire ni conversion Base64 côté WebView.

### CLI `securevault-cli` & Agent SSH Personnel (Desktop et Autonome)

- **Contrôle et installation en 1 clic depuis l’application Desktop (`Mode développeur`)** : activation/désactivation à chaud du canal local mTLS 1.3 post-quantique (`X25519MLKEM768`, `ALPN = "fluxlock-cli/2"`) et installation/retrait atomique de la commande `securevault-cli` dans `~/.local/bin` (macOS/Linux) ou `%LOCALAPPDATA%\FluXlock\bin` (Windows).
- **Archive binaire CLI indépendante (`FluXlock-cli_<version>_<target>.zip`)** : installation et utilisation 100 % autonomes sur serveur, VM ou poste de travail sans application graphique via `install-cli.py --install`, avec interopérabilité transparente du coffre SQLite.
- **Agent SSH OpenSSH activable depuis le Desktop ou le CLI (`ssh start --foreground`)** : exposition contrôlée des clés `ssh-ed25519` choisies (TTL, budget de signatures, consentement par opération ou temporaire, refus strict du forwarding d’agent) aussi bien via l’interface graphique que directement au premier plan depuis un terminal autonome.

### Extension Navigateur v0.6.0 (Chromium & Firefox), Autofill Android & Synchronisation

- **Extension v0.6.0 autonome sans réouverture de fenêtre native** : authentification biométrique (Touch ID / Windows Hello) ou mot de passe directement depuis le canal post-quantique de l’extension, popover contextuel Shadow DOM sur les champs, remplissage des identifiants, codes TOTP, cartes bancaires (`cc-*`), profils d’adresse, Passkeys WebAuthn, générateur CSPRNG, détection automatique d’enregistrement/mise à jour et support Firefox MV3.
- **Intégration Android `AutofillService` / `CredentialProviderService` & Synchronisation CRDT de contenu** : service natif d’autoremplissage Android, liaisons d’objets `v3:` / `card1:` / `profile1:` / `note1:` / `file3:` et résolution explicite des conflits de synchronisation.

---

## [2.5.0] - 2026-11-25

### Cryptographie Post-Quantique Stable, Clés OpenSSH & Protection AAD

- **Migration vers les crates RustCrypto stables** : mise à niveau de `ml-kem` vers `0.3.4` (FIPS 203), `ml-dsa` vers `0.1.2` (FIPS 204), `pkcs8` vers `0.11.0`, `signature` vers `3.0.0`, et intégration du crate officiel `ssh-key 0.6.7` pour la génération et la sérialisation authentique de paires de clés `ssh-ed25519` (`openssh-key-v1` PEM + empreinte `SHA256:...`), `X25519` (clamping RFC 7748 §5), `ML-DSA-65` et `ML-KEM-768`.
- **Chiffrement authentifié lié par AAD contextuelle (`v2:aad:`) & Lazy Decryption** : chaque colonne sensible SQLite est chiffrée avec `ChaCha20-Poly1305` (RFC 8439) en liant cryptographiquement `(user_id, table, column)` dans l'AAD, empêchant toute attaque par permutation de colonnes ou de lignes. Les secrets critiques (mots de passe, numéros de cartes PAN/CVV, numéros de pièces d'identité, graines TOTP, clés privées) restent chiffrés dans les listes et ne sont déchiffrés qu'unitairement à la demande avec purge mémoire automatique après 60 secondes.
- **Partage de fichiers par clé éphémère HKDF (RFC 5869)** : dérivation d'une clé de partage dédiée par lien via `HKDF-SHA256` sans jamais exposer la clé maître du coffre.

### Authentificateur 2FA (TOTP), Passkeys WebAuthn, Cartes Bancaires & Identité Souveraine

- **Onglet dédié « Codes 2FA (TOTP) » (`/totp`) & Analyseur QR Code 100 % Pur Rust Multiplateforme** : moteur RFC 6238 / RFC 4226 (`HMAC-SHA1`, `HMAC-SHA256`, `HMAC-SHA512`, 6 à 8 chiffres), décodeur Protobuf natif pour l'import groupé depuis Google Authenticator (`otpauth-migration://offline?data=...`), import multi-lignes `otpauth://totp/...` (2FAS, Aegis, Bitwarden, Proton Pass), et analyseur d'images QR Code 100 % pur Rust (`rqrr` + `image`) fonctionnant hors-ligne en mémoire vive sur **macOS, Windows, Linux et Android**.
- **Onglet dédié « Passkeys WebAuthn Level 3 » (`/passkeys`) & Parcours Navigateur 1-Clic** : authentificateur logiciel conforme W3C WebAuthn Level 3 / FIDO2 CTAP2 (clés résidentes COSE `EdDSA -8` `Ed25519`, flags `UP | UV | BE | BS | AT`), relié à l'extension navigateur via le canal post-quantique pour créer une Passkey ou signer une assertion en un geste (Touch ID / Windows Hello / Mot de passe maître) avec vérification anti-phishing stricte du `rp_id`.
- **Onglet dédié « Cartes bancaires » (`/cards`) & Remplissage WHATWG `cc-*`** : validation algorithmique de Luhn (ISO/IEC 7812-1), détection automatique du réseau émetteur et remplissage sécurisé des formulaires de paiement HTTPS (`cc-name`, `cc-number`, `cc-exp`, `cc-exp-month`, `cc-exp-year`, `cc-csc`).
- **Capture de mot de passe à la volée (`ProposeSave`)** : détection des formulaires de création ou de connexion (`new-password` / `current-password`) dans l'extension navigateur et enregistrement chiffré dans le coffre via la fenêtre native de confirmation FluXlock.
- **Onglet dédié « Documents d'identité » (`/identities`) & Preuves IETF SD-JWT** : stockage chiffré des pièces d'identité (CNI, Passeport, Permis, Identité Européenne EUDI Wallet) et émission de justificatifs à divulgation sélective (`draft-ietf-oauth-selective-disclosure-jwt`) salés sur 128 bits CSPRNG et hachés en `SHA-256`.
- **Synchronisation continue P2P multi-appareils (`vault_sync.rs`)** : Horloge Logique Hybride (HLC — Kulkarni et al.) avec garde-fou anti-dérive de 5 minutes, journal d'opérations CRDT LWW-Element-Set signé `ML-DSA-65` et calcul de racine de Merkle `BLAKE3`.

---

## [2.4.2] - 2026-11-24

### Extension Navigateur & Relais Natif Automatique

- **Identifiant d'extension Chromium déterministe (`oifhfkkohaimodaedcjbnfbamhgocndg`)** : épinglage d'une clé publique RSA-2048 SubjectPublicKeyInfo dans `browser-extension/manifest.json` garantissant un identifiant d'extension constant sur Chrome, Brave, Edge et Chromium sous macOS, Windows et Linux.
- **Relais Native Messaging intégré au binaire Desktop** : interception immédiate des invocations `chrome-extension://<id>/` au démarrage de `main()` avant toute initialisation de Tauri, WebView ou SQLite, exécutant un relais `stdio <-> IPC local` isolé avec validation stricte des enveloppes JSON v2 (`MAX = 64 Ko`).
- **Auto-installation et auto-mise à jour des manifestes Native Messaging** : synchronisation automatique de `com.fluxlock.browser.json` (et des clés de registre `HKCU\Software\...\NativeMessagingHosts` sous Windows via FFI Win32 direct) au lancement de FluXlock (`autofill::boot`) et à l'activation de la passerelle (`autofill_enable`), avec écriture atomique en permissions `0600`, protection anti-symlink sur toute l'arborescence, vérification des permissions du binaire et préservation des `allowed_origins` personnalisées.

---

## [2.4.1] - 2026-11-23

### Sécurité & Cryptographie Post-Quantique

- **Handshake P2P hybride (`SPAKE2 + ML-KEM-768`)** : liaison cryptographique du transcript complet (`SPAKE2 A/B || ML-KEM-768 ek || ML-KEM-768 ct`) dans la dérivation `HKDF-SHA3-256` de la clé de session et du `safety_number`.
- **Séparation des clés `Vault v2`** : dérivation de deux sous-clés indépendantes (`fluxlock/vault-v2/aead-key` et `fluxlock/vault-v2/header-mac-key`) via `HKDF-SHA3-256` à partir de la clé maître Argon2id.
- **Durcissement KDF Argon2id (`Vault v2`)** : plafonnement anti-DoS / anti-OOM des paramètres du header non authentifié (`m_cost <= 512 MiB`, `t_cost <= 32`, `p_cost <= 32`).
- **Effacement mémoire PQC (`ML-KEM-768` & `ML-DSA-65`)** : activation de la feature `zeroize` sur `ml-kem`, destruction déterministe via `MaybeUninit` + `drop_in_place` + écritures volatiles (`write_volatile`) et barrière `compiler_fence(SeqCst)`, et retour `Zeroizing<Vec<u8>>` sur les exports de graines et clés PKCS#8 DER.
- **Extension navigateur (`form.ts`, `noise.ts`)** : vérification des attributs HTML5 `formaction` et `formmethod` sur tous les boutons de soumission associés au formulaire, validation de visibilité DOM sur toute la chaîne d'ancêtres (opacité, `pointer-events`, bornes horizontales et verticales), effacement immédiat de la tranche de sortie dans la mémoire linéaire WASM après copie, et encodage Base64 par blocs de 8 Ko.
- **CI / Release** : compilation et empaquetage des relais natifs macOS (`aarch64-apple-darwin` et `x86_64-apple-darwin`) directement au sein des jobs macOS de `build` afin d'éviter la saturation de la file d'attente des runners `macos-latest` lors de la publication vers `fluxlock-releases`.

---

## [2.4.0] - 2026-11-23

### Ajouté

- Notes chiffrées avec pièce jointe, modification, suppression, sauvegarde et restauration.
- Plusieurs coffres locaux avec sessions, clés, caches et sauvegardes isolés ; verrouillage lors du changement de coffre.
- Extension Chromium 0.4.0 et relais natif 0.2.0 pour le remplissage sur l’origine HTTPS exacte. L’authentification reste dans FluXlock ; l’utilisateur choisit un compte, puis le coffre se verrouille avant la remise du seul couple choisi.
- Canal hybride ML-KEM-768/X25519, authentification mutuelle ML-DSA-65 et chiffrement ChaCha20-Poly1305. Les anciens appairages navigateur sont invalidés ; mettre à jour application, relais et extension puis refaire l’appairage.
- Popup compacte de 520 × 330 px à l’accueil, icône FluXlock, cartes arrondies, thèmes clair/sombre et navigation clavier.
- Contrôles CI du coffre, de l’extension et du relais ; publication après validation de main pour une nouvelle version, avec les paquets du relais et de l’extension.

### Corrigé

- Mise à jour de block-buffer 0.12.0 vers 0.12.1 dans le graphe utilisé par le desktop et le protocole d’extension (GHSA-qwgh-2vcv-g2f7).
- Rejet terminal des erreurs de protocole et des appels WASM hors limite ; refus d’établir le canal si l’aléa cryptographique échoue.

### Compatibilité

- L’extension est destinée à Chromium desktop et n’est pas publiée dans un store. Android reçoit l’application, les notes et les coffres ; l’intégration AutofillService Android reste à développer.
- Le profil cryptographique applicatif post-quantique n’a pas encore fait l’objet d’une revue indépendante ; aucune certification FIPS n’est revendiquée.

---

## [2.3.4] - 2026-11-20

### Corrigé

- Windows accepte les connexions de transfert IPv4 et IPv6 sur le même port.
- Les transferts utilisent le port annoncé par l’appareil. L’appairage reste compatible avec la 2.2.23 et les appareils appairés resynchronisent leurs registres signés sur le réseau local.
- Sur macOS, la clé de session reste uniquement en mémoire protégée et est effacée au verrouillage. FluXlock supprime l’ancienne entrée de session du trousseau au démarrage et à la connexion.
- Le mode compatibilité Touch ID est disponible dans les paquets macOS de distribution compilés sans profil Developer ID.

---

## [2.3.1] - 2026-11-20

### Corrigé

- Sur macOS, Touch ID dispose d’un mode compatibilité sans profil Apple. Le Secure Enclave protège le déchiffrement de la clé du coffre.
- Les transferts utilisent le port annoncé par l’appareil et essaient les adresses découvertes jusqu’à authentifier l’offre.
- L’appairage est compatible avec la 2.2.23. Les appareils appairés et visibles resynchronisent leurs registres de confiance signés sur le réseau local.

---

## [2.3.0] - 2026-11-20

### Modifié

- Interface revue sur ordinateur et Android, avec une vue d’ensemble des mots de passe, des fichiers et des clés.
- Pour ouvrir un coffre existant, seul le mot de passe maître est demandé. La biométrie native s’active depuis un coffre déjà déverrouillé. Les anciennes passkeys sont retirées.
- Les transferts valident l’ordre et la taille des blocs. Le registre de confiance est échangé et vérifié lors de l’appairage. Pour utiliser le nouveau protocole de transfert et d’appairage, mettez à jour les deux appareils.
- Les nouveaux fichiers sont chiffrés avec le format SENC v2. FluXlock continue de lire les fichiers SENC v1.

### Corrigé

- La restauration accepte les sauvegardes authentifiées qui contiennent les anciens fichiers de métadonnées. Sur Windows, elle réessaie la publication en cas de verrouillage temporaire.
- L’import de mots de passe prend en charge les exports CSV Brave et Chromium, Firefox, Apple et Bitwarden, en conservant les espaces et les caractères Unicode des mots de passe.

---

## [2.2.23] - 2026-10-18

### Corrigé

- Android : la bannière de mise à jour n'est plus masquée par la barre de navigation du bas.
- Android : les backups sont désormais copiés dans `Documents/FluXlock/` (hors du dossier de l'application) et survivent à une désinstallation. La restauration d'un backup se fait via le sélecteur de fichiers.
- Android : la création et la restauration de backup utilisent le dossier de données réel de l'application.
- Export CSV : le fichier est enregistré dans `Documents/FluXlock/` (Android) ou dans le dossier Téléchargements (bureau), et son emplacement exact est affiché à l'utilisateur.

---

## [2.2.22] - 2026-10-18

### Modifié

- Version de test du mécanisme de mise à jour Android (2.2.20 → 2.2.22). La 2.2.21 n'a jamais été publiée.

---

## [2.2.20] - 2026-10-18

### Modifié

- Android : APK limité aux architectures arm64 et armv7 (taille réduite d'environ 100 Mo)

---

## [2.2.19] - 2026-10-17

### Ajouté

- Android : mise à jour in-app via les releases GitHub (détection, téléchargement en arrière-plan, vérification de l'APK, bouton « Installer »)
- CI : build, signature et publication de l'APK Android avec les autres installeurs

---

## [2.0.0] - 2026-04-10

### Ajouté

- Architecture complète Tauri v2 + Rust + React/TypeScript
- Chiffrement militaire AES-256-GCM et ChaCha20-Poly1305 via la crate `rust-crypto-core`
- Dérivation de clé Argon2id (paramètres adaptatifs desktop/mobile)
- Post-quantum : signatures ML-DSA (CRYSTALS-Dilithium) et échange de clé HKDF/ ML-KEM
- Gestion sécurisée des mots de passe avec SecureMemory (zérotisation automatique)
- Interface graphique desktop cross-platform (macOS, Linux, Windows)
- Système de mise à jour automatique via Tauri Updater (endpoint GitHub Releases)
- Pipeline CI/CD multi-plateforme GitHub Actions (build + release + manifest)
- Support biométrie (SecureEnclave macOS, Windows Hello)
- Module de transfert de coffre-fort (P2P chiffré)
- Système de backup/restauration
- Logs signés et audit trail
- Design system complet (atoms, molecules, organisms)
- Gestion des identités cachées (HiddenStorage)
- Validation de chemins (PathValidator)
- Cache de clés vault (VaultKeyCache)

### Sécurité

- Mémoire protégée avec zérotisation à la libération
- CSP stricte dans Tauri
- Entitlements macOS configurés
- Clé de mise à jour signée (minisign)

---

## [1.0.0] - 2025-01-01

### Ajouté

- Version initiale du projet SecureVault
