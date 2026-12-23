# Extension FluXlock — Navigateurs Chromium et Firefox (v0.6.0)

Extension de remplissage haute sécurité pour **Chrome, Brave, Edge, Arc, Vivaldi, Opera** (MV3 Chromium 115+) et **Firefox 128+** (`dist-firefox/`). L’application locale FluXlock issue de ce dépôt doit rester ouverte sur le poste.

## Nouveautés de la version 0.6.0 — Parcours « 1 geste » sans retour vers FluXlock

La version **0.6.0** conserve l’intégralité du modèle cryptographique post-quantique (**ML-KEM-768 + X25519 + ML-DSA-65** en Rust/WASM, zéro permission `<all_urls>`, zéro injection permanente dans le DOM des pages) tout en supprimant tout aller-retour vers la fenêtre native FluXlock :

1. **Authentification directe et auto-remplissage (`total === 1`)** :
   - **Avec biométrie activée** (`Touch ID` / `Windows Hello`) : le dialogue système apparaît directement par-dessus le navigateur ; aucune fenêtre FluXlock ne s’ouvre.
   - **Avec mot de passe maître** : la fenêtre minimale d’authentification se ferme automatiquement dès validation et rouvre l’extension navigateur (`openPopup`).
   - **Correspondance unique** : lorsqu’un seul compte, code 2FA, profil d’adresse ou carte correspond à l’origine exacte, le formulaire est rempli immédiatement et le coffre est reverrouillé sans clic supplémentaire.
2. **Continuité 2FA TOTP automatique (`totp_v1`)** :
   - Après le remplissage d’un identifiant possédant un secret TOTP, une fenêtre de continuité de **45 s** liée à `(pair, coffre, origine, onglet)` permet d’insérer ou copier le code à 6–8 chiffres sur l’écran suivant **sans ressaisir la biométrie**, sans conserver la clé maîtresse en mémoire.
   - Prise en charge des champs `autocomplete="one-time-code"` uniques et des grilles de **6 à 8 cases séparées** (`maxlength="1"`).
3. **Cartes bancaires : formulaires directs, CVV seul et iframes Stripe/Adyen (`card_copy_v1`)** :
   - Remplissage direct enrichi (`cc-given-name`, `cc-family-name`, `cc-type`, revérification CVV seul).
   - Détection automatique des iframes de prestataires de paiement tiers (Stripe, Adyen, Braintree, PayPal, Shopify, etc.) sans aucune injection dans l’iframe : bascule vers une **session de copie masquée** de 45 s écrivant directement dans le presse-papiers natif masqué (`NSPasteboard` `ConcealedType` + `TransientType`, effacement automatique après 15 s si inchangé) sans jamais transmettre le PAN ou le CVV au JavaScript de l’extension.
4. **Panneau latéral (`sidePanel`), raccourcis clavier et menu contextuel** :
   - Bouton d’épinglage dans le **panneau latéral** Chromium (`popup.html?context=sidepanel`) pour garder l’extension ouverte pendant un paiement multi-champs.
   - Raccourcis configurables : `Cmd+Shift+U` / `Ctrl+Shift+U` (ouvrir FluXlock) et `Cmd+Shift+L` / `Ctrl+Shift+L` (remplissage contextuel rapide).
   - Menu clic droit sur tout champ éditable (*Remplir automatiquement*, *Code 2FA*, *Carte*, *Adresse*, *Générer*).
5. **Revue d’enregistrement 100 % dans l’extension (`save_review_v2`)** :
   - Choix entre *Créer une nouvelle fiche* et *Mettre à jour un doublon précis* (avec édition de l’identifiant) directement dans l’extension après biométrie, sans jamais exposer le mot de passe capturé au popup.
6. **Profils d’adresses chiffrés (`profiles_v1`), origines liées PSL (`related_origins_v1`), Passkeys `RS256` et compatibilité SPA / Shadow DOM** :
   - Création et édition des profils d’adresses chiffrés champ par champ (`AEAD v3`, synchronisés CRDT et sauvegardés `.svbackup`) dans **Documents d’identité → Profils d’adresses**.
   - Reconnaissance des sous-domaines partageant le même domaine enregistrable Mozilla PSL avec confirmation explicite (*Remplir 1 fois* ou *Remplir et mémoriser ce site*).
   - Support WebAuthn `ES256` (`-7`), `EdDSA` (`-8`) et `RS256` (`-257`).
   - Support des formulaires SPA sans attribut `method` (lorsqu’aucune `action` GET n’est définie) et traversée des `ShadowRoot` ouverts.

## Corrections du relais et de la biométrie (2026-12-03)

Le binaire de bureau doit être reconstruit avec l’entrée Native Messaging avant Tauri, puis l’extension rechargée. Sans ce correctif, le lancement du relais peut ouvrir une deuxième instance et afficher « FluXlock utilise déjà ces coffres dans une autre instance ».

La biométrie est proposée par défaut pour un coffre déjà enrôlé, sauf désactivation explicite dans les préférences. L’authentification native reste liée à la demande du navigateur. Le premier appairage, le choix du mot de passe maître et le recours après échec biométrique utilisent la fenêtre native dédiée. Une authentification biométrique réussie ne nécessite pas l’ouverture de cette fenêtre.

## Construire

Depuis la racine du dépôt :

```sh
npm run build --prefix browser-extension
```

Cette commande génère :
- `browser-extension/dist/` : paquet MV3 pour Chrome, Brave, Edge, Arc, Vivaldi, Opera ;
- `browser-extension/dist-firefox/` : paquet MV3 pour Firefox 128+ (`fluxlock-autofill@fluxlock.local`) ;
- `browser-extension/fluxlock-extension.zip` : archive synchronisée avec `dist/`.

## Enregistrer l’hôte natif

L’application de bureau FluXlock installe et met à jour automatiquement les manifestes Native Messaging pour Chrome, Brave, Edge, Chromium, Vivaldi, Arc, Opera et Firefox. Pour un enregistrement manuel du relais autonome :

```sh
python3 scripts/install-browser-host.py --browser brave --host /chemin/absolu/fluxlock-browser-host --extension-id oifhfkkohaimodaedcjbnfbamhgocndg --install
python3 scripts/install-browser-host.py --browser firefox --host /chemin/absolu/fluxlock-browser-host --install
```

## Vérification

```sh
cargo test --locked --manifest-path autofill-protocol/Cargo.toml
cargo test --locked --manifest-path rust-crypto-core/Cargo.toml
cargo test --locked --manifest-path native-host/Cargo.toml
cargo build --locked --manifest-path autofill-protocol/Cargo.toml --example interop
npm test --prefix browser-extension
node browser-extension/tests/forms-browser.mjs
node browser-extension/tests/popup-ui.mjs
RUST_MIN_STACK=16777216 cargo test --locked --lib --manifest-path tauri-desktop/src-tauri/Cargo.toml
```

### Apparence

Le sélecteur **Apparence** permet de suivre le système ou de choisir Clair/Sombre. Le sélecteur **Couleur d’accent** propose Par défaut, Océan, Améthyste et Crépuscule, avec les mêmes palettes que l’application. Le choix est enregistré dans le navigateur et appliqué au popup et au panneau latéral.
