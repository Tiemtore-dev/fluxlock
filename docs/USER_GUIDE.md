# Guide Utilisateur — FluXlock

> Votre coffre-fort numérique personnel, protégé par de la cryptographie de nouvelle génération.

---

## Table des matières

1. [Présentation](#présentation)
2. [Installation](#installation)
3. [Premier démarrage](#premier-démarrage)
4. [Tableau de bord](#tableau-de-bord)
5. [Gestion des mots de passe](#gestion-des-mots-de-passe)
6. [Notes chiffrées](#notes-chiffrées)
7. [Coffre-fort de fichiers](#coffre-fort-de-fichiers)
8. [Clés cryptographiques](#clés-cryptographiques)
9. [Transfert entre appareils](#transfert-entre-appareils)
10. [Sécurité système](#sécurité-système)
11. [Sauvegarde et restauration](#sauvegarde-et-restauration)
12. [Paramètres](#paramètres)
13. [Réinitialisation du coffre](#réinitialisation-du-coffre)
14. [Questions fréquentes](#questions-fréquentes)

---

## Présentation

FluXlock est une application de bureau et mobile qui vous permet de :

- **Stocker vos mots de passe** de manière chiffrée
- **Protéger vos fichiers** sensibles dans un coffre-fort numérique
- **Écrire des notes chiffrées** avec une pièce jointe facultative
- **Gérer vos clés cryptographiques** (classiques et post-quantiques)
- **Transférer des données** entre vos appareils de façon sécurisée, sans passer par Internet
- **Détecter automatiquement** les tentatives de ransomware sur votre système

Toutes vos données sont chiffrées localement sur votre machine. Aucun serveur distant n'a accès à vos informations.

### Niveau de protection

FluXlock utilise des algorithmes de chiffrement parmi les plus robustes existants, y compris des algorithmes **post-quantiques** (résistants aux futurs ordinateurs quantiques) :

- Vos mots de passe sont chiffrés avec **ChaCha20-Poly1305** (standard utilisé par Google, Cloudflare, etc.)
- Votre mot de passe maître est transformé en clé de chiffrement via **Argon2id** (protection contre les attaques par force brute, même avec du matériel spécialisé)
- Les transferts utilisent un mélange de **SPAKE2** + **ML-KEM-768** (protection post-quantique)

---

## Installation

### macOS

1. Téléchargez le fichier `.dmg` depuis la [dernière version officielle](https://github.com/Tiemtore-dev/fluxlock-releases/releases/latest)
2. Ouvrez le fichier `.dmg`
3. Glissez FluXlock dans votre dossier Applications
4. Au premier lancement, faites clic droit → **Ouvrir** (nécessaire car l'application n'est pas signée Apple)

### Windows

1. Téléchargez le fichier `_x64-setup.exe` depuis la [dernière version officielle](https://github.com/Tiemtore-dev/fluxlock-releases/releases/latest)
2. Lancez l'installeur
3. Suivez les instructions à l'écran

### Linux

1. Téléchargez le fichier `.deb`, `.rpm` ou `.AppImage` selon votre distribution depuis la [dernière version officielle](https://github.com/Tiemtore-dev/fluxlock-releases/releases/latest)
2. Pour `.deb` : `sudo dpkg -i FluXlock_*.deb`
3. Pour `.rpm` : `sudo rpm -i FluXlock-*.rpm`
4. Pour `.AppImage` : rendez le fichier exécutable (`chmod +x`) et lancez-le

### Android

1. Téléchargez le fichier `.apk` depuis la [dernière version officielle](https://github.com/Tiemtore-dev/fluxlock-releases/releases/latest)
2. Autorisez l'installation depuis des sources inconnues si nécessaire
3. Installez et ouvrez l'application

---

## Premier démarrage

### Création du compte

Au premier lancement, FluXlock vous demande de créer un compte local :

1. **Nom d'utilisateur** : choisissez un identifiant (il sera affiché dans l'interface)
2. **Email** : votre adresse email (utilisée pour l'identification)
3. **Mot de passe maître** : choisissez un mot de passe **d'au moins 12 caractères**. Un indicateur de force vous aide à évaluer sa robustesse

> **Important** : Ce mot de passe est la seule clé d'accès à votre coffre-fort. Il n'est stocké nulle part et ne peut pas être récupéré. Si vous le perdez, vous perdez l'accès à toutes vos données.

> **Note** : Chaque appareil ne peut avoir qu'un seul compte utilisateur.

### Connexion

Après la création du compte, vous pourrez vous connecter avec :

- **Mot de passe maître** : l’application sélectionne le compte local.
- **Biométrie** : Touch ID (macOS), Windows Hello, ou capteur Android — si vous l'avez activée dans les paramètres

Si vous échouez plusieurs fois, un **délai progressif** s'applique (protection anti-brute-force) et peut aller jusqu'à 2 minutes entre les tentatives.

---

## Tableau de bord

Le tableau de bord est la page d'accueil de FluXlock. Il affiche quatre statistiques en un coup d'œil :

| Carte | Description |
|:---|:---|
| **Mots de passe** | Nombre total de mots de passe stockés dans votre coffre |
| **Fichiers chiffrés** | Nombre de fichiers protégés dans le coffre-fort |
| **Sécurité** | Indique « Élevé » si aucune menace n'est détectée, « Alerte » sinon |
| **Alertes** | Nombre d'événements de sécurité de niveau élevé |

---

## Gestion des mots de passe

Depuis la barre latérale, cliquez sur **Mots de passe**.

### Ajouter un mot de passe

1. Cliquez sur le bouton **+ Nouveau** (ou utilisez le raccourci `⌘N` / `Ctrl+N`)
2. Remplissez les champs :
   - **Titre** : le nom du service (ex. « Gmail », « Netflix »)
   - **Nom d'utilisateur** : votre identifiant sur ce service
   - **Mot de passe** : votre mot de passe (ou cliquez sur le bouton **Générer** pour en créer un)
   - **URL** : l'adresse du site (optionnel)
   - **Notes** : informations supplémentaires (optionnel)
   - **Catégorie** : pour organiser vos mots de passe (optionnel)
3. Cliquez sur **Créer**

### Générer un mot de passe fort

Lors de la création ou la modification d'un mot de passe, utilisez le générateur intégré :

- **Longueur** : ajustez la longueur avec le curseur (défaut : 20 caractères)
- **Majuscules** : A-Z
- **Minuscules** : a-z
- **Chiffres** : 0-9
- **Symboles** : !@#$%...

Cliquez sur le bouton de **régénération** pour obtenir un nouveau mot de passe aléatoire.

### Rechercher et filtrer

- Utilisez la **barre de recherche** pour trouver un mot de passe par titre, nom d'utilisateur ou URL
- Filtrez par **catégorie** en cliquant sur les tags disponibles

### Actions rapides

- **Copier** : cliquez sur l'icône de copie pour copier le mot de passe dans le presse-papiers
- **Révéler** : cliquez sur l'icône œil pour afficher le mot de passe en clair
- **Modifier** : cliquez sur l'icône crayon pour éditer les informations
- **Supprimer** : cliquez sur l'icône corbeille (avec confirmation)

Chaque révélation de mot de passe, de carte (PAN/CVV) ou de numéro de document
se masque après **60 secondes**. Révéler une autre entrée ne prolonge pas cette
durée. **Masquer** retire la révélation et annule l'affichage d'une réponse encore
en attente ; quitter la page retire ses révélations. Une copie seule ne crée pas
de révélation conservée. Ces retraits de références ne garantissent pas
l'effacement physique de toutes les copies en mémoire JavaScript.

Si un identifiant possède un TOTP, **Code 2FA** génère puis copie un code courant.
Sa durée est recalculée depuis la fenêtre fournie par le coffre. Un code reçu
après expiration est refusé ; après reprise de la page, un code périmé est masqué.
Une copie qui se termine après expiration est signalée comme échouée et son
effacement est tenté si le presse-papiers peut encore être vérifié.

### Import / Export CSV

- **Importer**. Ouvrez **Mots de passe → Importer un CSV**. La détection automatique reconnaît les exports d’identifiants Brave et Chrome, Firefox, Bitwarden, 1Password, LastPass et FluXlock. L’aperçu affiche les champs importables avec les mots de passe masqués. Vous pouvez inclure les nouvelles fiches et choisir le traitement de chaque doublon avant de confirmer.
- **Exporter** : exportez vos mots de passe en CSV. Votre mot de passe maître est requis pour autoriser l'export (sécurité).

> **Mode lecture seule** : si le système de détection de ransomware a détecté une menace, les modifications sont temporairement bloquées. Vous pourrez uniquement consulter vos mots de passe.

---

## Notes chiffrées

Ouvrez **Notes** depuis la navigation du coffre ; sur mobile, cette page se trouve dans **Plus**. Cliquez sur **Nouvelle note**, saisissez un titre et votre texte, puis cliquez sur **Enregistrer la note**. Le titre et le texte sont chiffrés avant leur enregistrement. La recherche porte sur les titres et les résultats sont paginés.

Une note accepte jusqu’à **1 Mio de texte UTF-8** et une pièce jointe de **32 Mio** maximum. Vous pouvez choisir un fichier de l’appareil ou rattacher un fichier déjà présent dans le coffre. L’import ajoute une copie chiffrée ; l’original reste à son emplacement. Les notes sont rendues en texte brut : le HTML saisi reste du texte.

Cliquez sur une note pour la lire, la modifier ou exporter sa pièce jointe. L’export crée une copie **en clair** à la destination choisie. Le rattachement et l’intégrité du fichier sont vérifiés avant cet export. Une modification simultanée est refusée : rouvrez la note pour repartir de la version enregistrée.

**Détacher** ou supprimer la note conserve le fichier dans **Fichiers**. Un fichier encore rattaché ne peut pas être supprimé depuis Fichiers : détachez-le d’abord de chaque note concernée. Les notes et fichiers joints font partie des sauvegardes du coffre.

Pour envoyer une note, ouvrez **Transferts → Envoyer → Notes**. Sa pièce jointe est incluse et le destinataire rechiffre l’ensemble avec sa propre clé. Les deux appareils doivent prendre en charge le transfert des notes. Le verrouillage ferme l’éditeur et purge les vues du coffre ; enregistrez votre rédaction avant de verrouiller.

## Coffre-fort de fichiers

Depuis la barre latérale, cliquez sur **Fichiers**.

### Chiffrer un fichier

1. Cliquez sur **Chiffrer un fichier**
2. Sélectionnez le fichier à protéger via le sélecteur de fichiers de votre système
3. Une barre de progression s'affiche pendant le chiffrement
4. Une fois terminé, le fichier apparaît dans la liste

Le chiffrement se fait par **flux** (streaming), ce qui permet de traiter des fichiers volumineux sans surcharger la mémoire.

### Déchiffrer et récupérer un fichier

1. Cliquez sur le bouton **Déchiffrer** à côté du fichier
2. Choisissez l'emplacement de sauvegarde
3. Le fichier est déchiffré et enregistré à l'endroit choisi

### Partager un fichier chiffré

1. Cliquez sur l'icône de partage à côté d'un fichier
2. Saisissez l'**email du destinataire**
3. Choisissez la **durée d'expiration** du partage (en jours)
4. Un lien de partage sécurisé est généré

Vous pouvez gérer vos partages actifs depuis la page **Mes Partages** (accessible via le menu), où vous pouvez voir la durée restante et révoquer un partage à tout moment.

### Informations affichées

Chaque fichier affiche :
- Le **nom** du fichier original
- Le **type** de fichier (icône adaptée : image, vidéo, audio, archive, document, etc.)
- La **taille** du fichier
- La **date** de chiffrement

---

## Clés cryptographiques

Depuis la barre latérale, cliquez sur **Clés crypto**.

### Types de clés supportés

| Type | Usage |
|:---|:---|
| **SSH** | Paire Ed25519 au format OpenSSH |
| **Jeton API / local** | Génération d'un jeton local aléatoire de 256 bits, ou stockage d'un jeton fourni par un service |
| **Signature** | Ed25519 ou ML-DSA-65 ; ces clés ne sont pas des certificats OpenPGP |
| **Chiffrement / KEM** | AES-256-GCM, ChaCha20-Poly1305, X25519 ou ML-KEM-768 |
| **Contenu opaque** | Import seulement : texte chiffré sans validation du format cryptographique |

Un jeton local généré n'est pas activé chez un fournisseur d'API. Les anciennes
entrées GPG restent consultables avec leur format indiqué comme non qualifié.

### Générer une clé

1. Cliquez sur **Générer une clé**
2. Choisissez un **nom**, un **type** et un **algorithme** compatible
3. La clé symétrique ou la paire de clés est générée et stockée dans le coffre

### Importer une clé

1. Cliquez sur **Importer**
2. Renseignez un nom, un type et un algorithme, puis collez les données
3. Un import typé doit respecter le format et la correspondance public/privé.
   En cas de refus, corrigez les données ou choisissez explicitement le contenu
   opaque si vous souhaitez seulement le conserver sans validation

Le nom est limité à 256 octets sans caractères de contrôle et le contenu à 64 Kio.
SSH accepte une clé privée OpenSSH Ed25519 non chiffrée seule, ou la paire
`privée|||publique`. Les clés SSH protégées par phrase secrète sont refusées par
cet import. Les formats Ed25519, X25519 et ML-KEM exportés par le coffre utilisent
ses enveloppes propres avec ce séparateur ; ML-DSA utilise PKCS#8 et SPKI en PEM.
Les clés symétriques et jetons locaux typés utilisent exactement 64 caractères
hexadécimaux. Un jeton externe ou un autre format peut être conservé comme opaque.

### Consulter une clé

1. Cliquez sur l'icône œil pour **révéler** les données de la clé
2. Pour les paires reconnues, la clé publique et la clé privée sont affichées séparément
3. Utilisez **Copier** pour récupérer explicitement la partie souhaitée ; le contenu opaque est copié en entier

> L'affichage d'une clé générée ou révélée se ferme après **60 secondes**, même
> en cas d'activité. La fermeture retire sa référence de la vue ; JavaScript ne
> permet pas de garantir l'effacement physique de toutes les copies en mémoire.
> Après une copie, un effacement est tenté dans 30 secondes si le presse-papiers
> contient encore le même texte. Les permissions du système peuvent le refuser.

---

## Transfert entre appareils

Depuis la barre latérale, cliquez sur **Transfert**.

Le transfert P2P permet d'envoyer des mots de passe, fichiers et clés entre deux appareils **sur le même réseau local**, sans passer par Internet.

### Envoyer des données

1. Allez dans l'onglet **Envoyer**
2. Choisissez le type de données à envoyer : **Mots de passe**, **Fichiers** ou **Clés**
3. Sélectionnez les éléments à transférer
4. FluXlock génère un **code wormhole** (ex. `7-guitar-violin`)
5. Communiquez ce code au destinataire

### Recevoir des données

1. Allez dans l'onglet **Recevoir**
2. Saisissez le **code wormhole** reçu de l'expéditeur
3. Les données sont transférées et re-chiffrées automatiquement dans votre coffre

### Vérification de sécurité

Lors du transfert, un **numéro de sécurité** et un **identicon visuel** (grille de couleurs 3×3) sont affichés des deux côtés. Vérifiez qu'ils correspondent pour garantir que personne n'intercepte le transfert.

### Appareils de confiance

L'onglet **Pairs** affiche les appareils avec lesquels vous avez déjà effectué un transfert. Vous pouvez :
- Voir la liste des appareils de confiance
- Supprimer un appareil de confiance

---

## Sécurité système

Depuis la barre latérale, cliquez sur **Sécurité**.

### Surveillance en temps réel

FluXlock surveille votre système de fichiers en temps réel. Le panneau de sécurité affiche :

- **Niveau de menace** : None / Low / Medium / High / Critical
- **Mode lecture seule** : activé automatiquement en cas de menace élevée
- **Menaces actives** : liste des comportements suspects détectés

### Statistiques du système de fichiers

- Nombre total d'événements surveillés
- Modifications, créations, suppressions et renommages de fichiers
- Nombre d'**extensions suspectes** détectées (plus de 50 types de ransomware connus)
- Nombre de **changements rapides** (indicateur de chiffrement massif)

### Actions disponibles

- **Activer/Désactiver la surveillance** du système de fichiers
- **Désactiver le mode lecture seule** (nécessite votre mot de passe maître, en cas de faux positif)

---

## Sauvegarde et restauration

Depuis la barre latérale, cliquez sur **Sauvegardes**.

### Créer une sauvegarde

1. Saisissez le **mot de passe maître** du coffre sélectionné.
2. Cliquez sur **Créer la sauvegarde**.
3. Conservez le fichier chiffré `.svbackup` et son mot de passe dans des lieux appropriés.
4. Sur Android, une copie est enregistrée dans **Documents/FluXlock** ; son emplacement est affiché.

La sauvegarde comprend toute la base du coffre, dont mots de passe, cartes,
TOTP, notes, documents d'identité, passkeys et clés, ainsi que les documents et
pièces jointes stockés dans son dossier de fichiers. Le trousseau système, la
biométrie, les autres coffres, l'identité réseau de l'appareil et la configuration
extérieure au coffre ne sont pas embarqués.

Les nouvelles sauvegardes n'ont pas de plafond fixe de taille totale. Elles sont
traitées par blocs, avec de l'espace disque temporaire. Une pièce jointe
référencée mais absente provoque une erreur de création. Les nouvelles archives
requièrent la version mise à jour de FluXlock ; les anciennes archives JSON
intègres restent lisibles.

### Restaurer une sauvegarde

1. Cliquez sur **Restaurer** à côté d'une archive, ou sur **Ouvrir un fichier .svbackup**.
2. Saisissez le **mot de passe de la sauvegarde** et le **mot de passe du coffre actuel**.
3. Confirmez **Restaurer et remplacer**.
4. Après réussite, déverrouillez le coffre avec le mot de passe de la sauvegarde.

La restauration remplace le contenu du coffre sélectionné et conserve son nom
local. Une archive refusée laisse ses données actuelles préservées. La biométrie
doit être réenrôlée après restauration.

Les métadonnées de l'archive indiquent sa date, sa version, le compte et
l'appareil d'origine et les nombres de mots de passe et de fichiers. La page
présente la date, le compte et l'appareil pour aider au choix ; l'intégrité est
vérifiée à la restauration avec le mot de passe.

---

## Paramètres

Depuis la barre latérale, cliquez sur **Paramètres**.

### Apparence

- **Thème** : basculer entre le mode sombre et le mode clair
- **Couleur d'accentuation** : choisissez entre la couleur par défaut, Océan, Améthyste et Crépuscule.

### Sécurité

- **Verrouillage automatique** : activez/désactivez le verrouillage automatique après une période d'inactivité
- **Délai de verrouillage** : de 1 à 60 minutes d'inactivité avant le verrouillage

### Biométrie

Sur l’écran de connexion, sélectionnez l’empreinte à côté du logo. Lors de la première activation, saisissez votre mot de passe maître puis confirmez dans l’invite du système. Vous pouvez aussi lancer l’activation depuis **Paramètres → Biométrie**.

Après l’activation, l’empreinte permet de déverrouiller le coffre à l’ouverture sur macOS et Android. Le mot de passe reste utilisable si le capteur est indisponible. L’action **Exiger le mot de passe** applique ce choix au prochain déverrouillage, même après un redémarrage.

| Plateforme | Protection |
| :--- | :--- |
| macOS | Touch ID et trousseau de protection des données pour les paquets signés et provisionnés. Le mode compatibilité utilise le Secure Enclave et conserve uniquement la clé chiffrée dans le trousseau de session. |
| Android | Android Keystore et vérification forte à chaque utilisation de la clé. |
| Windows | Windows Hello après une connexion au mot de passe. |

Après une migration depuis une ancienne version macOS, une restauration ou une modification des empreintes de l’appareil, ouvrez d’abord le coffre au mot de passe et réactivez la biométrie.

Sur un Mac compatible qui utilise un paquet sans profil Apple, ouvrez **Paramètres → Biométrie → Activer Touch ID en mode compatibilité**, puis confirmez avec votre mot de passe maître et votre empreinte.

Sur macOS, la clé qui sert aux opérations du coffre reste en mémoire pendant la session. Le verrouillage l’efface. Le trousseau conserve l’entrée d’enrôlement Touch ID pour le prochain déverrouillage.

### Synchronisation entre appareils

Dans **Transferts → Appareils**, créez un code d’appairage sur le premier appareil, puis saisissez-le sur le second. Les appareils compatibles échangent leurs listes signées de pairs de confiance au moment du jumelage.

Pour resynchroniser ces listes automatiquement, déverrouillez les deux coffres et choisissez **Rendre cet appareil visible** dans **Découverte et pairs de confiance** sur chacun. Les deux appareils doivent utiliser une version qui prend en charge cette synchronisation et être sur le même réseau local. Les mots de passe et les fichiers s’échangent depuis **Envoyer** et **Recevoir**.

### Mode isolation

Active des protections supplémentaires qui restreignent les opérations sensibles (utile si vous suspectez une compromission).

### Journal signé

Active la signature cryptographique de chaque entrée du journal d'audit, garantissant que les logs ne peuvent pas être falsifiés.

---

## Réinitialisation du coffre

> **⚠️ Action irréversible**

La réinitialisation supprime définitivement **toutes** vos données :
- Tous vos mots de passe
- Tous vos fichiers chiffrés
- Toutes vos clés cryptographiques
- Votre compte et vos paramètres
- L'historique de sécurité complet
- La base de données intégrale

Pour réinitialiser :

1. Allez dans les **Paramètres** ou accédez à la page de réinitialisation
2. Lisez les avertissements
3. Tapez exactement **`SUPPRIMER TOUT`** dans le champ de confirmation
4. Saisissez votre **mot de passe maître**
5. Confirmez la réinitialisation

Après la réinitialisation, vous serez redirigé vers la page de création de compte.

---

## Questions fréquentes

### Comment utiliser l’extension d’autofill ?

L’extension Chromium est disponible en développement local avec l’application issue des mêmes sources. Suivez [les instructions de construction, d’installation et d’appairage](../browser-extension/README.md). Elle n’est pas encore publiée dans un store.

Dans **Paramètres → Extension de navigateur**, activez la passerelle puis connectez le profil en comparant les empreintes dans les deux fenêtres. Pour remplir une page HTTPS, ouvrez l’extension et authentifiez-vous dans la fenêtre de l’application FluXlock. Revenez ensuite dans l’extension et choisissez l’email/username voulu ; aucun mot de passe n’est affiché dans cette liste. Le coffre se verrouille avant l’envoi du seul mot de passe choisi. Une nouvelle demande exige une nouvelle authentification.

Le nom de site et son port doivent correspondre exactement à l’URL enregistrée, après normalisation IDNA ; `www` et les sous-domaines sont distincts. Le navigateur et le site peuvent lire les valeurs du compte choisi une fois remplies dans le formulaire. Les mots de passe des autres comptes ne leur sont pas envoyés. La révocation d’un profil se fait dans les paramètres du coffre.

### Que se passe-t-il si je perds mon mot de passe maître ?

Malheureusement, il est **impossible de récupérer** votre mot de passe maître. FluXlock est conçu sur le principe du « zéro connaissance » : personne, pas même l'application, ne connaît votre mot de passe. C'est pourquoi nous recommandons fortement de créer des sauvegardes régulières et de conserver votre mot de passe maître dans un endroit sûr.

### Mes données sont-elles envoyées sur Internet ?

**Non.** Toutes vos données restent sur votre appareil. Les transferts entre appareils se font uniquement sur votre réseau local (Wi-Fi), sans passer par aucun serveur distant.

### Que fait le mode lecture seule ?

Le mode lecture seule est activé automatiquement par FluXlock lorsqu'un comportement suspect est détecté sur votre système (par exemple, un ransomware qui tente de chiffrer massivement vos fichiers). Dans ce mode, vous pouvez consulter vos données mais pas les modifier. Vous pouvez le désactiver manuellement avec votre mot de passe maître si c'est un faux positif.

### L'application se met-elle à jour automatiquement ?

Oui. FluXlock vérifie automatiquement les nouvelles versions via GitHub et vous propose de les installer. Les mises à jour sont signées pour garantir leur authenticité.

### Puis-je utiliser FluXlock sur plusieurs appareils ?

Oui. Installez FluXlock sur chaque appareil, créez un compte sur chacun, puis utilisez la fonction **Transfert** pour envoyer vos données d'un appareil à l'autre. Vous pouvez également jumeler vos appareils dans les **Paramètres** pour simplifier les transferts futurs.

### Passkeys — parcours Personnel en qualification

Activez « Passkeys pour ce site » dans l’extension Chromium compatible, puis
lancez la création ou la connexion depuis les réglages du site. Confirmez dans
FluXlock ; lors d’une connexion, choisissez le compte dans l’extension. Le site
doit valider la réponse avant de confirmer votre connexion. Une ancienne entrée
marquée dans le coffre demande une nouvelle inscription depuis le site.

Les cérémonies locales ES256 et Ed25519 sont testées ; la qualification du paquet
installé et des services publics reste ouverte. Aucun statut de certification
FIDO n’est revendiqué. Les anciens documents signalés dans Fichiers gardent
leur lisibilité ; leur nom et leur contenu n’avaient pas de liaison authentifiée.
Vérifiez-les avant réimport pour obtenir le nouveau format lié à leur fiche.

### Extension Chromium0.5.0 : enregistrer une saisie

Dans les options de l’extension, activer les propositions pour le site HTTPS
voulu. Après une saisie envoyée, le badge + mène à une proposition indiquant
le site source. Vérifier que le site a accepté ce mot de passe, puis confirmer
son identité dans FluXlock et choisir une nouvelle fiche ou une fiche précise
à mettre à jour. « Pas cette fois » efface la proposition ; « Ne plus proposer
pour ce site » désactive son observation. Le délai de la proposition est de deux
minutes. La capture manuelle et la génération d’un mot de passe fort sont aussi
accessibles dans les options. L’extension exige l’application native mise à jour.
Voir [les étapes et limites](../browser-extension/README.md).
