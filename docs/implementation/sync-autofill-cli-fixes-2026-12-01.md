# Corrections Synchronisation P2P, Relais Extension Navigateur & Canal IPC CLI — Décisions, Sources & Sécurité

Date de consultation et de conception : 1er décembre 2026.

## 1. Versions verrouillées de l’environnement et du projet

- **Chaîne Rust** : `rustc 1.91.1` / `cargo 1.91.1`, édition `2021`.
- **Dépendances clés (`tauri-desktop/src-tauri/Cargo.lock`)** :
  - `tauri = 2.11.6`
  - `tokio-rustls = 0.25.0` (transfert P2P) et `tokio-rustls-cli = 0.26.4` / `rustls = 0.23.46` (`aws-lc-rs`, groupe hybride `X25519MLKEM768` pour le CLI)
  - `clap = 4.5.53` (macro `derive`)
  - `sqlx = 0.7` (`vendor/sqlx-sqlite`)
- **Runtime JS/Extension** : `node v22.14.0`, TypeScript / WebExtensions Manifest V3 (Chromium + Firefox).

---

## 2. Sources officielles consultées et décisions techniques (`official-docs-first`)

| Tâche / Composant | Version cible | Source officielle consultée (2026-12-01) | Règle retenue et conséquence d’implémentation |
| :--- | :--- | :--- | :--- |
| **Découverte UDP LAN & réveil de synchronisation** | `rustc 1.91.1` (`std::str::splitn`) | Rust Standard Library `str::splitn` (`doc.rust-lang.org/std/primitive.str.html#method.splitn`) | `splitn(n, pat)` retourne au maximum `n` sous-chaînes, le dernier élément contenant le reste non découpé. Pour le format `FLUXLOCK\|name\|transfer_port\|fp\|sync_port` (`rest = name\|transfer_port\|fp\|sync_port`, 4 champs), utiliser `splitn(5, '\|')` (ou `split('\|')` borné) afin d’extraire séparément `fp` (`parts[2]`) et `sync_port` (`parts[3]`) tout en restant rétro-compatible avec les trames à 2 ou 3 champs. |
| **Fermeture propre TLS (`close_notify`)** | `tokio-rustls 0.25.0` / `0.26.4`, `rustls 0.23.46` | Documentation `tokio_rustls::TlsStream` (`AsyncWrite::poll_shutdown`) & `rustls` manual `_03_howto#unexpected-eof` (`docs.rs`) | L’abandon (`drop`) d’un `TlsStream` ferme le socket TCP sans émettre l’alerte TLS `close_notify`, ce qui déclenche `UnexpectedEof` chez le pair. Appeler explicitement `AsyncWriteExt::shutdown(&mut stream).await` (borné par timeout) en sortie de `RegistrySync::exchange` afin de transmettre `close_notify` proprement. |
| **Journal `sync_oplog` & migrations v2 → v3** | SQLite (`vendor/sqlx-sqlite`), `rust-crypto-core` | Référence triggers SQLite (`AFTER UPDATE WHEN ...`) & contrat interne `sync_journal.rs` / `sync_portable.rs` | Conserver les instantanés historiques et leur format propre ; ne pas réécrire une ancienne version avec la valeur courante. Pendant la préparation portable, normaliser les champs TOTP optionnels vides et les anciennes clés importées en `opaque`, après déchiffrement AEAD réussi. Exclure les passkeys locales non réplicables et leurs dépendances purement locales. Les migrations des lignes actives restent transactionnelles dans leurs services existants. |
| **Relais Native Messaging (`main.rs` & biométrie directe)** | Chrome MV3 / Firefox MV3 Native Messaging, `tauri 2.11.6` | Chrome Extensions *Native Messaging* & MDN *Native manifests* ; contrat `autofill/host_relay.rs` | Invoquer `fluxlock_lib::autofill::host_relay::maybe_run_native_host_from_env()` en toute première instruction Desktop de `src/main.rs`, avant tout démarrage de `tauri::Builder` / `AppKit` (`NSApplication`), afin qu’aucune seconde instance graphique ni prise de `vaults.lock` ne se produise. Exposer l’état d’enrôlement biométrique du coffre dans `welcome` pour activer Touch ID / Windows Hello par défaut sans quitter le navigateur, avec bascule contrôlée vers `show_prompt` en cas d’échec/annulation biométrique. |
| **Sélection dynamique d’ALPN mTLS pour le CLI (`LazyConfigAcceptor`)** | `tokio-rustls 0.26.4`, `rustls 0.23.46` | Documentation `tokio_rustls::LazyConfigAcceptor` & `rustls::server::ClientHello::alpn` (`docs.rs`) | Utiliser `LazyConfigAcceptor` côté serveur sous un `timeout` global unique : inspecter `client_hello.alpn()` pour choisir entre `ALPN = b"fluxlock-cli/2"` (mTLS dérivé de la clé du coffre déverrouillé : zéro mot de passe maître sur le fil pour les actions courantes) et `ALPN = b"fluxlock-cli-host/2"` (mTLS 1.3 `X25519MLKEM768` mutuel dérivé d’une graine éphémère `0600` par démon + `peer_cred` UID / SID Windows) permettant les commandes sans secret (`status`, `vault list`, `vault select`, `lock`) et les commandes de coffre avec vérification de mot de passe : session ponctuelle nettoyée lorsque le GUI est verrouillé, vérification supplémentaire si une session existe déjà. |
| **Validation d’arguments conditionnels CLI (`vault select`)** | `clap 4.5.53` | Documentation `clap` derive (`Option<T>` vs `required_unless_present` sur positionnel) | Déclarer `Select { id: Option<String> }` et valider manuellement la résolution `id.or(cli.vault)` (en rejetant deux valeurs contradictoires) pour éviter les panics d’indexation positionnelle de `clap` tout en acceptant `vault select <ID>` comme `vault select --vault <ID>`. |

---

## 3. Journal de suivi et preuves (mis à jour après vérification et audit seconde passe)

### Reprise du 3 décembre 2026 — critères et recherche préalable

1. Synchronisation : exécuter les régressions existantes (découverte, TLS réel, journal historique, altération), vérifier la reprise après déverrouillage et conserver les refus cryptographiques.
2. Extension : lancer le relais stdio avant Tauri ; utiliser la biométrie déjà enrôlée sans deuxième instance, conserver le choix explicite du mot de passe et le contrôle des origines.
3. CLI : accepter `vault select ID` et `vault select --vault ID`, rendre la sélection du coffre courant idempotente ; garder un canal de gestion authentifié disponible quand le coffre est verrouillé ; autoriser les commandes ponctuelles avec leur mot de passe sans imposer un démon distinct.

Sources officielles effectivement relues le 2026-12-03 avant implémentation :

- [Chrome Native Messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging), sections protocole et lancement séparé du host : intercepter l’invocation avant toute initialisation GUI.
- [tokio-rustls 0.26.4, source serveur](https://docs.rs/tokio-rustls/0.26.4/src/tokio_rustls/server.rs.html), `LazyConfigAcceptor::new`, `client_hello`, `into_stream` : sélectionner le certificat par ALPN sous un délai global ; aucun message applicatif avant mTLS.
- [rustls 0.22.4, Unexpected EOF](https://docs.rs/rustls/0.22.4/rustls/manual/_03_howto/index.html#unexpected-eof) : distinguer fermeture TLS et validation d’une version d’objet ; ne jamais ignorer une trame tronquée.
- [clap 4.5.53, derive](https://docs.rs/clap/4.5.53/clap/_derive/index.html), attributs d’arguments et types : positionnel `Option<String>` et résolution explicite du sélecteur global, refus des sélecteurs contradictoires.
- [Rust 1.91.1, OpenOptions](https://doc.rust-lang.org/1.91.1/std/fs/struct.OpenOptions.html), `create_new` : publication exclusive d’une graine de transport éphémère, fichier privé distinct des clés de coffre.
- [Tokio 1.51.6, Mutex](https://docs.rs/tokio/1.51.6/tokio/sync/struct.Mutex.html) : sérialiser les opérations CLI ponctuelles, conserver les baux du cycle de vie pour les changements GUI.

Le canal de gestion garde les vérifications UID/SID, TLS 1.3 mutuel et `X25519MLKEM768`. Sa graine privée est renouvelée au lancement du service et retirée à l’arrêt ; elle n’ouvre aucun coffre. Les actions de coffre sur ce canal vérifient encore le mot de passe et nettoient les sessions ponctuelles. Le canal existant dérivé du coffre reste prioritaire pour les commandes sensibles lorsque le GUI est ouvert ; aucune erreur de canal ne permet de contourner le service en ouvrant directement SQLite.


### Utilisation après reconstruction

- Synchronisation : appareils appairés, contenu autorisé des deux côtés, groupe identique et isolation désactivée. La découverte et le moteur reprennent au déverrouillage interactif si un appareil de contenu est autorisé. « Synchroniser maintenant » déclenche la recherche ; le succès du clic ne signifie pas encore que le pair a reçu les données. Consulter l’état par appareil.
- Extension : remplacer le binaire de bureau et recharger `browser-extension/dist` (Chromium) ou `dist-firefox` (Firefox). L’application doit être en cours d’exécution. Un nouveau processus lancé par Native Messaging sert de relais stdio avant toute initialisation Tauri ; il ne prend jamais le verrou du catalogue. La première association nécessite toujours une confirmation native.
- Biométrie : sans préférence existante, choisir le mode biométrique si le coffre signale un enrôlement admissible. Un choix explicite de désactivation est conservé. Le dialogue reste celui du système ; aucune empreinte n’est lue par le JavaScript. En cas d’échec, la demande reste ouverte pour la fenêtre de mot de passe. L’authentification est limitée à la demande navigateur et ne crée pas de session GUI générale.
- CLI : le service du GUI reste joignable lorsqu’il est verrouillé. `status`, `vault list`, `vault select` et `lock` ne demandent plus le mot de passe uniquement pour ouvrir le transport. Les commandes sensibles le demandent toujours ; un déverrouillage ponctuel est nettoyé après la commande. Le mot de passe traverse le mTLS du processus seulement pour le parcours ponctuel ou les actions qui le requièrent ; les actions ordinaires sur une session déjà ouverte utilisent le mTLS dérivé du coffre sans envoyer le maître.

```sh
securevault-cli vault list
securevault-cli vault select legacy
# Syntaxe équivalente :
securevault-cli vault select --vault legacy
# Pour changer de coffre si un autre est déverrouillé :
securevault-cli lock
securevault-cli vault select IDENTIFIANT
securevault-cli item list passwords
# Sans application graphique, pour héberger une session bornée :
securevault-cli serve --unlock --ttl 300
```

`serve` est une sous-commande de `securevault-cli`. Ne pas lancer un deuxième propriétaire du catalogue pendant que le GUI l’héberge. Un échec d’authentification IPC ne déclenche jamais un accès direct concurrent à la base.

### Seconde passe de sécurité (2026-12-03)

Périmètre relu : entrée du binaire, détection du relais, enveloppes Native Messaging, traitement et nettoyage des demandes navigateur, enrôlement biométrique, parseur CLI, résolution du catalogue, TLS client/serveur, identité de processus, UID/SID, autorisation/exécution/remise RPC, cycle de verrouillage, reprise de synchronisation et services connexes de transfert. Pas d’audit intégral du dépôt ni de test sur des coffres personnels.

| ID | Constat ou risque de conception, préconditions et impact | Correction et preuve |
| --- | --- | --- |
| C-01 | Invocation Native Messaging traitée comme lancement GUI : deuxième propriétaire du catalogue refusé. Défaut de disponibilité, confirmé par le chemin `main.rs` avant correction. | Relais appelé avant `run()` ; tests des invocations Chromium/Firefox et du cadrage, compilation des deux exécutables. |
| C-02 | TLS CLI lié uniquement au coffre ouvert : gestion inaccessible une fois verrouillé. Défaut de disponibilité confirmé par les contrats `tls::accept` et `vault::select`. | Identité de processus distincte, TLS 1.3 mutuel, groupe hybride obligatoire, UID/SID conservés ; tests IPC réels gestion verrouillée, changement et commandes ponctuelles. |
| C-03 | Risque introduit par le nouveau parcours : un coffre par défaut pourrait changer entre la dérivation locale et la reconnexion au canal de processus, notamment si deux coffres ont le même mot de passe. | Le client inscrit l’identifiant résolu dans la requête avant la reconnexion ; le serveur vérifie encore la ressource. Test sur le sélecteur ainsi fixé et sur les contextes révoqués. |
| C-04 | Risques de concurrence et de stockage de la nouvelle identité : emprunt d’une session ponctuelle par une autre commande, ancien démon retirant la graine d’un nouveau, lien ou fichier partagé accepté. | Sérialisation des requêtes CLI ; graine de 32 octets renouvelée, fichier temporaire privé, contrôle du propriétaire/mode Unix et taille, ouverture sans suivi de lien, comparaison avant retrait. Tests de rotation, remplacement, permissions, troncature et lien. |
| C-05 | Le premier essai d’idempotence globale empêchait le remontage natif après restauration (régression détectée par la suite complète). | Idempotence limitée au dispatch CLI lorsque la base courante est montée ; le service natif de sélection garde son contrat de verrouillage et de remontage. Régressions multicoffre et sauvegarde relancées. |
| C-06 | Risque de demande navigateur interrompue pendant le recours au mot de passe si l’échec biométrique est publié comme échec terminal. | Garder `auth_required` pendant la fenêtre de secours, aucune clé conservée ; test natif du recours sans enrôlement et des états de la demande. |
| C-07 | Reprise de synchronisation après libération du verrou de login : risque de travailler sur un coffre changé pendant le démarrage. | Bail de lecture du cycle de vie et session valide durant la reprise ; isolation et consentement préservés. Test reprise réseau réelle, verrouillage et isolation. |

Sources complémentaires consultées avant durcissement : [tempfile 3.23.0](https://docs.rs/tempfile/3.23.0/tempfile/struct.NamedTempFile.html) (création privée, `persist` et limites liées au chemin), [Rust Windows OpenOptionsExt 1.91.1](https://doc.rust-lang.org/1.91.1/std/os/windows/fs/trait.OpenOptionsExt.html) et [Microsoft CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew) (`FILE_FLAG_OPEN_REPARSE_POINT`). La branche Windows et Windows Hello nécessitent encore une validation d’exécution sur Windows.

Avis officiels vérifiés : rustls `0.23.46` inclut les corrections [RUSTSEC-2026-0346](https://rustsec.org/advisories/RUSTSEC-2026-0346.html), [0347](https://rustsec.org/advisories/RUSTSEC-2026-0347.html), [0348](https://rustsec.org/advisories/RUSTSEC-2026-0348.html) et [0349](https://rustsec.org/advisories/RUSTSEC-2026-0349.html). La reprise TLS et l’early data restent désactivées ; aucun contournement des vérificateurs de certificat ni fallback classique n’a été ajouté. Référentiel complémentaire pour les frontières navigateur : [OWASP ASVS](https://asvs.owasp.org/). Ceci ne constitue pas un scan de toutes les dépendances transitives.

### Vérifications et limites

- Avant les nouvelles corrections : suite Rust du code reçu, **326 réussis, 4 ignorés**, dont les régressions historiques de réplication, découverte LAN et TLS réel.
- Après les premières corrections : **14 tests CLI réussis**, incluant le canal réel sur socket local, les refus TLS, les sélecteurs et le nettoyage des sessions ponctuelles.
- Extension Chromium et Firefox : construction complète Rust/WASM + TypeScript réussie ; **22 tests Node réussis**, dont interopérabilité Rust/WASM, preuves ML-DSA altérées, refus de rejeu, origines et choix biométrie/mot de passe.
- Bureau : `npm run build` réussi ; exécutables `fluxlock` et `securevault-cli` compilés avec le verrou de dépendances.
- Les premières tentatives confinées ont refusé les sockets locaux ou l’accès aux registres ; elles ont été relancées avec l’autorisation système. Le cache npm habituel était non inscriptible : utilisation d’un cache temporaire neuf, sans changement de dépendance.
- Vérification finale Rust : **334 réussis, 0 échec, 4 ignorés** (deux sondes mémoire, pont navigateur interactif, volume de 10 000 opérations). La reprise réelle de synchronisation, le recours biométrique et les régressions multicoffre/sauvegarde passent.
- Qualification native du CLI : **PASS, 61 contrôles**, avec mTLS local réel, signatures/vérifications OpenSSH, révocation de l’agent au verrouillage, commande ponctuelle après verrouillage, refus d’un mauvais maître et absence de secret dans les sorties. La recette a été adaptée au nouveau contrat : un mot de passe correct permet désormais une commande ponctuelle après `lock` ; `status` confirme ensuite que le coffre reste verrouillé.
- Preuves persistantes : [verification.json](sync-autofill-cli-fixes-2026-12-03/verification.json) (commandes, limites et empreintes des sources/binaires) et [cli-qualification.json](sync-autofill-cli-fixes-2026-12-03/cli-qualification.json).
- Aucun essai physique avec les deux appareils de l’utilisateur, aucun Touch ID réel, aucune installation ou publication distante. L’origine du message de synchronisation est établie dans le code ; le contenu exact qui le déclenchait sur les appareils n’a pas été lu. Une donnée authentifiée mais réellement corrompue doit toujours être refusée.


Pour la recette Python modifiée : sources [Python 3.9, subprocess.run](https://docs.python.org/3.9/library/subprocess.html#subprocess.run) et [types natifs, comparaisons avec None](https://docs.python.org/3.9/library/stdtypes.html#comparisons), consultées avant modification ; arguments en tableau, `shell=False`, stdin et délais bornés. Compilation syntaxique effectuée avec un cache temporaire. La seconde lecture du script confirme qu’il utilise uniquement des profils, fichiers et clés synthétiques, protège les sorties et arrête son service temporaire. Aucune dépendance ajoutée ou version de bibliothèque modifiée dans ce lot.

Clôture : corrections et contrôles automatisés terminés dans ce périmètre. Aucun constat de sécurité confirmé restant ouvert dans les chemins examinés ; les validations physiques et Windows listées ci-dessus restent à effectuer. Les exécutables compilés ne remplacent pas l’application déjà installée : reconstruire/distribuer le paquet de bureau corrigé et recharger le paquet de l’extension pour utiliser ces changements.
