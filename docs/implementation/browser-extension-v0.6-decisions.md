# Extension Navigateur FluXlock v0.6 — Décisions d’Architecture & Références Officielles

Date de consultation et de conception : 28 novembre 2026.

## 1. Objectif et invariants de sécurité non négociables

L’objectif de la version `0.6.0` est d’offrir une expérience d’autofill complète et à friction minimale **100 % pilotée depuis l’extension navigateur** après l’authentification (empreinte biométrique OS ou saisie unique du mot de passe maître), **sans jamais rouvrir de fenêtre FluXlock** pour choisir un compte, revoir une sauvegarde, copier une carte Stripe ou saisir un code 2FA, et **sans affaiblir aucun invariant de sécurité** :

1. **Zéro mot de passe maître et zéro `SecureKey` dans le navigateur** : la biométrie passe par le capteur OS (`LocalAuthentication` / Secure Enclave sur macOS, `UserConsentVerifier` sur Windows) côté processus Rust ; le repli mot de passe maître utilise une invite native isolée qui se referme immédiatement (`window.close()`) dès validation.
2. **Zéro secret en clair dans `popup.html` / `sidePanel`** : aucun mot de passe, PAN complet, CVV ni graine TOTP n’est jamais exposé au document UI de l’extension. Les remplissages DOM passent directement du Service Worker au monde `ISOLATED` (`frameId: 0`, `documentId`, `formToken`) avec effacement mémoire en `finally` ; les copies presse-papiers (cartes en iframes tiers Stripe/Adyen, code 2FA de secours) sont exécutées **à l’aveugle côté Rust** directement dans le presse-papiers OS avec marqueurs confidentiels et purge automatique temporisée.
3. **Zéro injection d’UI dans le DOM des pages web & zéro `<all_urls>`** : aucune icône ni menu injecté dans les pages visitées.
4. **Verrouillage immédiat (`lock_vault_data`)** : la clé du coffre est détruite dès la sélection unitaire consommée. Les baux courts post-action (`TotpContinuity` 45 s et `CardCopyLease` 45 s) ne conservent en RAM `Zeroizing` que l’unique champ dérivé nécessaire, lié à `(peer, vault_id, origin, tab_id)` et révoqué immédiatement au verrouillage ou changement d’onglet.
5. **Intégrité AEAD v3 (`record_crypto::Binding`) et `stamp` SHA-256** : chaque lecture ou mise à jour vérifie l’empreinte complète de la ligne SQLite sous transaction.

---

## 2. Sources officielles consultées et contrats retenus

| Sujet | Version / Cible projet | Source officielle consultée | Règle retenue et conséquence d’implémentation |
| :--- | :--- | :--- | :--- |
| **Chrome MV3 `chrome.commands` & `chrome.action.openPopup`** | Chromium ≥ 115 (`openPopup` généralisé Chrome 127+, fallback gracieux) | Chrome Extensions API Reference — `chrome.commands`, `chrome.action.openPopup()` | Déclarer `_execute_action` et `quick-autofill` dans `manifest.json`. Appeler `chrome.action.openPopup?.().catch(() => {})` après repli mot de passe maître ou raccourci clavier sans échouer sur Chromium 115–126 ou Firefox. |
| **Chrome MV3 `chrome.sidePanel` & `chrome.contextMenus`** | Chromium ≥ 116 (`sidePanel`) | Chrome Extensions API Reference — `chrome.sidePanel`, `chrome.contextMenus` | Permettre d’ouvrir la même interface sécurisée `popup.html` dans `sidePanel` (notamment pour la copie assistée de carte sur iframes tiers afin que la vue ne se ferme pas au clic sur la page). Garder des gardes d’existence (`chrome.sidePanel?.open`) pour Firefox. |
| **Traversée Shadow DOM isolée** | Chromium ≥ 88 / Firefox WebExtensions | Chrome `chrome.dom.openOrClosedShadowRoot` & MDN `Element.openOrClosedShadowRoot` | En monde `ISOLATED`, utiliser `chrome.dom?.openOrClosedShadowRoot?.(el) ?? el.openOrClosedShadowRoot ?? el.shadowRoot` avec plafond strict de 4 096 contrôles et vérification de visibilité remontant via `ShadowRoot.host`. |
| **Firefox Manifest V3 & Native Messaging** | Firefox ≥ 115 ESR / ≥ 128 | MDN WebExtensions — `browser_specific_settings.gecko`, `background.scripts`, *Native manifests* (`allowed_extensions`) | Générer un paquet Firefox dédié (`dist-firefox/`) avec `background.scripts: ["worker.js"]` + `type: "module"` et `browser_specific_settings.gecko.id = "fluxlock-autofill@fluxlock.local"`. Installer les manifestes `Mozilla/NativeMessagingHosts` avec `allowed_extensions` et détecter l’invocation Firefox dans `host_relay.rs`. |
| **WebAuthn `RS256` (COSE `-257`)** | `rust-crypto-core` (`rustc 1.91.1`, `rsa =0.9.10`, `ciborium =0.2.2`) | W3C WebAuthn Level 3 §5.8.5, RFC 8230 §4 (RSA COSE Key `kty=3, alg=-257, n=-1, e=-2`), RFC 8017 (RSASSA-PKCS1-v1_5 SHA-256) | Générer une clé RSA 2048 bits (`RsaPrivateKey::new`), signer avec aveuglement aléatoire (`sign_with_rng`), auto-vérifier la signature avant remise, encoder la clé publique COSE sans zéros de tête superflus et vérifier la correspondance SPKI au déchiffrement SQLite. |
| **WHATWG HTML `autocomplete` (2FA, Cartes, Adresses, SPA)** | HTML Living Standard §4.10.18.7 | WHATWG Autofill detail tokens (`one-time-code`, `cc-given-name`, `cc-family-name`, `cc-type`, `given-name`, `family-name`, `street-address`, `postal-code`, `address-level1..2`, `country`, `tel`, `email`) | Supporter ces jetons dans `document.ts`. Autoriser un `<form>` SPA sans attribut `method` uniquement si aucune destination `action`/`formaction` GET externe ou avec query string n’est présente ; maintenir le rejet strict de `method="get"` explicite. |
| **Presse-papiers confidentiel macOS** | macOS AppKit (`NSPasteboard`) | NSPasteboard.org (`org.nspasteboard.ConcealedType`, `TransientType`, `AutoGeneratedType`) & Apple `NSPasteboard.changeCount` | Marquer toute écriture secrète native sur macOS comme confidentielle/transitoire et purger après 15–20 s uniquement si `changeCount` est resté identique (zéro écrasement d’une copie ultérieure de l’utilisateur). Sur Windows/Linux, comparer le condensat SHA-256 en temps constant avant purge. |


---

## 3. Registre d’audit de sécurité de seconde passe (`security-audit-fix`)

Conformément au protocole `security-audit-fix`, une relecture intégrale ligne par ligne a été effectuée sur l’ensemble des fichiers créés et modifiés du périmètre `v0.6.0`. Tous les constats détectés ont été corrigés :

| ID | Sévérité | Fichier(s) | Constat | Correction appliquée |
| :--- | :--- | :--- | :--- | :--- |
| `AUDIT-V06-01` | Élevée | `autofill/mod.rs`, `browser-extension/src/worker.ts` | Liaison du jeton cryptographique `lease_id` et alignement des identifiants de champs (`cardholder`/`holder`, `exp_month`/`month`, `exp_year`/`year`) entre `StartCardCopySession`, `CopyCardField` et `EndCardCopySession`. | Stockage et transmission systématique de `lease_id` (256 bits `OsRng`) dans `worker.ts` + acceptation des alias normalisés côté Rust. |
| `AUDIT-V06-02` | Moyenne | `autofill/mod.rs` (`SelectAndFillProfile`) | Les champs déchiffrés du profil d’adresse transitaient par un `serde_json::Value` imbriqué non encapsulé dans `Zeroizing`. | Remplacement par une structure plate dédiée `ProfileSecretReply<'a>` dont chaque `String` source est enveloppée dans `Zeroizing<String>`, sérialisée directement dans `Zeroizing<Vec<u8>>`. |
| `AUDIT-V06-03` | Moyenne | `autofill/mod.rs` (`ConsumeTotpContinuity`, `SelectAndFillTotp`) | Le code TOTP à 6–8 chiffres était sérialisé via `serde_json::json!` avec l’état `"totp_once"` au lieu de `"fill_totp_once"`. | Sérialisation directe via `TotpContinuityReply<'a>` / `TotpSecretReply<'a>` dans `Zeroizing<Vec<u8>>` et harmonisation de l’état `"fill_totp_once"`. |
| `AUDIT-V06-04` | Moyenne | `autofill/clipboard.rs` | Sur macOS, le tampon temporaire `CString` passé à `fluxlock_clipboard_write_concealed` et, hors macOS, la lecture de vérification `read_text()` n’étaient pas effacés en RAM après usage. | Conversion de `CString` via `Zeroizing::new(cstr.into_bytes_with_nul())` et enveloppement de `current` dans `Zeroizing::new(...)`. |
| `AUDIT-V06-05` | Faible | `autofill/mod.rs` (`ListSaveCandidates`, `CommitSave`), `worker.ts` | Vérification explicite du drapeau `p.extension_save_review` sur les routes IPC d’enregistrement et transmission de `allow_related` lors d’un remplissage `SelectAndFillTotp` sur sous-domaine PSL. | Garde `!p.extension_save_review` ajoutée sur `ListSaveCandidates` et `CommitSave` ; propagation de `allow_related` sur `select_and_fill_totp`. |

---

## 4. Résultats de validation obtenus et note d’environnement disque

- `cargo test --locked --manifest-path native-host/Cargo.toml` : **3 / 3 réussis** (validation Chromium + Firefox).
- `cargo test --locked --manifest-path rust-crypto-core/Cargo.toml webauthn` : **9 / 9 réussis** (incluant `RS256` `-257` et frontières PSL `registrable_https_domain`).
- `cargo test --locked --manifest-path autofill-protocol/Cargo.toml` : **10 / 10 réussis** (canal hybride `ML-KEM-768 + X25519 + ML-DSA-65`).
- `npm run build --prefix browser-extension` : **succès** (`dist/`, `dist-firefox/` et `fluxlock-extension.zip` générés en `v0.6.0`).
- `npm run build --prefix tauri-desktop` (`tsc && vite build`) : **succès** (`1544 modules transformed`, zéro erreur TypeScript).
- `npm test --prefix browser-extension` : **21 / 21 réussis** (incluant auto-remplissage 1 geste `total === 1`, continuité TOTP 2FA, `save_review_v2` dans l’extension, origines liées PSL, profils d’adresses, bail `card_copy_v1` et manifestes Chromium + Firefox).
- **Note environnement hôte (`/`)** : lors de la compilation de `tauri-desktop/src-tauri/target/debug`, la partition `/` (`2.4 Gi` libres au départ) a atteint `0` octet libre (`No space left on device` sur DWARF `debuginfo=2`). Après nettoyage des dossiers `target/` temporaires, exécuter les tests unitaires Tauri sans symboles DWARF via :
  ```sh
  rm -rf native-host/target rust-crypto-core/target tauri-desktop/src-tauri/target
  CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 RUST_MIN_STACK=16777216 cargo test --manifest-path tauri-desktop/src-tauri/Cargo.toml --lib autofill
  CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 RUST_MIN_STACK=16777216 cargo test --manifest-path tauri-desktop/src-tauri/Cargo.toml --lib profile_store
  ```
