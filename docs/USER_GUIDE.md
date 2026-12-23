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

### Partager une archive chiffrée

Dans **Fichiers**, ouvrez **Fichiers partagés**.

1. Créez votre identité de partage. Les clés X-Wing (ML-KEM-768 et X25519) et ML-DSA-65 sont générées indépendamment des clés du coffre. Les clés privées sont protégées dans le coffre.
2. Exportez votre carte publique (.fluxcontact) ou copiez-la. Transmettez-la à votre interlocuteur. Communiquez-lui aussi votre empreinte complète de 64 caractères par un canal indépendant, par exemple de vive voix.
3. Importez les cartes de vos contacts et attribuez-leur un nom local. Un nouveau contact est non vérifié. Pour le vérifier, comparez l'empreinte avec le contact par ce canal indépendant, puis saisissez l'empreinte qu'il vous a communiquée dans **Vérifier l'empreinte**.
4. Dans **Créer un partage**, cochez les éléments à transmettre. Le filtre par type et la recherche permettent de retrouver les mots de passe, OTP, fichiers, notes, cartes, profils, documents d’identité, clés et passkeys réplicables. Vous pouvez sélectionner une seule fiche ou combiner plusieurs types. Les OTP liés et les pièces jointes sont inclus lorsque vous les sélectionnez. Partager un OTP transmet sa graine et ses paramètres, ce qui permet au destinataire de générer les futurs codes.
5. Choisissez **Identité cryptographique**, puis cochez un ou plusieurs contacts vérifiés. En mode **Token**, l'archive est protégée par une capacité secrète aléatoire de 256 bits, à copier lors de la création et à communiquer séparément du fichier.
6. Cliquez sur **Créer l’archive de partage** et enregistrez le fichier .fluxshare. Le chiffrement et la signature sont réalisés localement. Transmettez ce fichier par le canal de votre choix (courriel, WhatsApp, Telegram, clé USB, etc.). Si vous avez sélectionné un fichier unique, **Partager le fichier seul** crée également un document chiffré destiné à être enregistré directement après réception.

Pour recevoir une archive, ouvrez **Recevoir un partage** et sélectionnez le .fluxshare. FluXlock vérifie sa signature et son contenu chiffré avant de présenter l'empreinte et l'état de l'expéditeur. Seul un contact dont l'empreinte a été comparée est identifié comme vérifié. Les expéditeurs non vérifiés, inconnus ou associés à une ancienne clé nécessitent une confirmation explicite. Les expéditeurs révoqués sont refusés. Pour un partage par token, saisissez la capacité communiquée.

Cliquez sur **Importer dans mon coffre**. Les fiches sont déchiffrées, validées puis rechiffrées avec les clés de votre propre coffre. Un rapport indique le nombre de fiches importées, les doublons ignorés et les incompatibilités éventuelles. Les fichiers seuls, y compris ceux créés avec le format précédent, gardent l'action **Déchiffrer et enregistrer**. Les nouveaux partages par identité utilisent HKDF-SHA3-256 pour protéger la clé de l’archive. Les fichiers et archives créés avec les précédentes versions demeurent lisibles dans cette version de FluXlock. Les correspondants doivent utiliser une version prenant en charge les nouveaux manifestes pour ouvrir les nouveaux partages.

**Renouveler mes clés** crée une nouvelle identité et conserve les clés précédentes pour les documents reçus. Exportez la nouvelle carte et communiquez la nouvelle empreinte à vos contacts. Un changement de clé dans le carnet exige une nouvelle comparaison indépendante. Une révocation locale retire la clé des destinations autorisées pour les nouveaux échanges. Elle doit être communiquée aux correspondants ; un destinataire qui détient déjà une clé et un fichier chiffré peut toujours en déchiffrer le contenu.

Une sauvegarde complète conserve les identités et le carnet. La fusion d'une archive peut récupérer les anciennes clés privées manquantes sous forme d'identités historiques, sans les activer. Les partages par ancienne liaison et leurs dates d'expiration restent visibles dans **Liens de partage**.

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

Le transfert P2P permet d’envoyer des mots de passe, fichiers et notes entre deux appareils **sur le même réseau local**, sans passer par Internet.

### Envoyer des données

1. Allez dans l'onglet **Envoyer**
2. Choisissez le type de données à envoyer : **Mots de passe**, **Fichiers** ou **Notes**
3. Sélectionnez les éléments à transférer
4. FluXlock affiche un **QR temporaire de transfert** ; **Utiliser le code manuel** affiche le même code temporaire pour une saisie accessible
5. Communiquez ce code au destinataire

### Recevoir des données

1. Allez dans l'onglet **Recevoir**
2. Saisissez le **code wormhole** reçu de l'expéditeur
3. Comparez le code de vérification affiché sur les deux appareils et confirmez la réception. L’expéditeur doit aussi confirmer l’envoi
4. Les données reçues sont rechiffrées avec la clé du coffre destinataire

### Vérification de sécurité

Pour recevoir par caméra, choisissez **Scanner un QR code** dans **Recevoir**, autorisez la caméra puis cadrez le QR. L’aperçu et le décodage restent locaux, sans microphone ni service Internet. Le scan remplace uniquement la saisie du code ; aucune donnée du coffre n’est transférée à ce stade. Caméra absente, occupée ou refusée : revenez au code manuel. La caméra s’arrête à la lecture, à l’annulation, au changement d’écran, au verrouillage ou en arrière-plan.

Avant le transfert, comparez le **code de vérification** affiché des deux côtés. Refusez si les valeurs diffèrent. La saisie du code temporaire et la comparaison de cette valeur sont deux étapes distinctes.

### Appareils associés

Dans **Transferts → Appareils**, l’appairage associe les identités des appareils. Affichez le QR d’appairage ou saisissez le code manuel, puis comparez le code de vérification sur les deux appareils et confirmez chacun. Le jumelage n’est enregistré qu’après ces accords et la preuve des identités ; annulation, expiration ou verrouillage interrompent l’opération. La synchronisation du contenu nécessite une autorisation distincte sur chacun. Un transfert ponctuel depuis **Envoyer** ou **Recevoir** garde sa propre confirmation et ne donne pas une autorisation permanente de synchronisation.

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

### Langue

Dans **Paramètres → Langue**, choisissez **Français** ou **English**. L’interface change immédiatement. La préférence est enregistrée pour l’application sur cet appareil et reste active après le verrouillage ou le redémarrage. Le français est la langue initiale.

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

Dans **Transferts → Appareils**, créez un code d’appairage sur le premier appareil, puis saisissez-le sur le second. Configurez ensuite l’autorisation de synchronisation du contenu sur les deux appareils, dont les coffres doivent être déverrouillés et joignables sur le réseau local. **Découverte locale** permet d’activer la visibilité et de rechercher les appareils à proximité.

Le groupe identifie l’historique partagé du coffre ; son identifiant public n’est pas un secret et ne donne aucun droit d’accès. Dans **Groupe**, créez un groupe neuf : cet appareil en devient créateur et administrateur. Pour rejoindre, choisissez un appareil administrateur déjà appairé, saisissez l’identifiant public et demandez l’adhésion. Vous pouvez aussi afficher l’identifiant public en QR et le scanner dans **Rejoindre un autre groupe** : cela remplit seulement l’identifiant. Choisissez toujours l’appareil administrateur et envoyez explicitement la même demande. Un administrateur doit accepter ; vérifiez ensuite le groupe et l’identité affichée avant de confirmer. Le contenu nécessite toujours une autorisation distincte.

Le créateur peut nommer un membre administrateur. Un administrateur peut accepter des membres, mais seul le créateur modifie les rôles administratifs. Les demandes expirent après cinq minutes et disparaissent au verrouillage. Pour un groupe existant sans créateur enregistré, proposez explicitement un créateur : chaque appareil recensé doit approuver. Vérifiez aussi les appareils hors ligne ou inconnus avant la migration et conservez une sauvegarde chiffrée : un ancien binaire ne pourra pas ouvrir le journal administré. Retirer un rôle admin arrête les admissions qui dépendent de ce rôle jusqu’à leur réadmission ; les données reçues restent conservées. La révocation se propage lorsque les appareils communiquent.

L’ancienne rubrique **Pairs de confiance** et ses actions dédiées ont été retirées. Les appareils appairés et les autorisations de contenu restent les contrôles utilisés par la synchronisation actuelle.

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

Dans **Paramètres → Extension de navigateur**, activez la passerelle puis connectez le profil en comparant les empreintes dans les deux fenêtres. Avec l’application et l’extension mises à jour, l’ouverture de l’extension démarre FluXlock si nécessaire. L’appairage est conservé pour chaque coffre autorisé entre les redémarrages. Le mot de passe maître ou la biométrie reste nécessaire avant l’accès à une entrée. Si un ancien appairage est incomplet, révoquez-le une fois et confirmez les deux empreintes de nouveau. Pour remplir une page HTTPS, ouvrez l’extension et authentifiez-vous dans la fenêtre de l’application FluXlock. Revenez ensuite dans l’extension et choisissez l’email/username voulu ; aucun mot de passe n’est affiché dans cette liste. Le coffre se verrouille avant l’envoi du seul mot de passe choisi. Une nouvelle demande exige une nouvelle authentification.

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
minutes. La proposition est chiffrée dans le stockage de session du navigateur et supprimée après consommation ou expiration. La capture manuelle et la génération d’un mot de passe fort sont aussi
accessibles dans les options. L’extension exige l’application native mise à jour.
Voir [les étapes et limites](../browser-extension/README.md).

### Sauvegardes distantes chiffrées

La page **Sauvegardes** présente les dernières copies locales et les destinations distantes configurées. **Voir toutes les sauvegardes** ouvre une page qui réunit les archives locales et les archives authentifiées du coffre courant, regroupées par destination distante. Les archives d'une destination sont chargées indépendamment ; un fournisseur indisponible affiche sa propre erreur avec une action de réessai.

Le bouton **Comment ça fonctionne ?** ouvre l'aide intégrée, disponible hors connexion. Elle couvre les types de sauvegardes, la configuration des fournisseurs, l'automatisation, la restauration et la récupération sur un nouvel appareil. Les boutons d'information à côté des modes automatiques expliquent leurs effets et donnent des exemples concrets. Les formulaires de création et de restauration précisent le rôle des mots de passe demandés.

Dans **Sauvegarde distante chiffrée**, utilisez **Ajouter une destination** pour ouvrir l'assistant. Donnez un nom à chaque destination pour identifier vos comptes, y compris plusieurs comptes du même fournisseur. Les quatre étapes sont le choix de la destination, la connexion (indications spécifiques au fournisseur), les modes de sauvegarde et la vérification/activation. Les champs requis sont vérifiés avant chaque étape. Le récapitulatif final ne montre aucun secret. La vérification native de la connexion et du dossier précède l'enregistrement de la destination ; la première sauvegarde confirme le dépôt effectif. **Gérer** ouvre une vue dédiée avec ses archives, son activité et les actions de sauvegarde/restauration. **Modifier la configuration** ouvre le même assistant avec les paramètres existants. Chaque destination dispose de ses propres modes de sauvegarde et de sa propre désactivation. Désactiver une destination conserve les archives déjà déposées. Le bouton **Retour aux sauvegardes** ramène à la liste des destinations.

Activez séparément **Sauvegarde incrémentale continue** et **Sauvegarde complète quotidienne** à une heure locale. Vous pouvez cumuler les deux options sur la même destination, ou les laisser toutes deux désactivées pour un usage manuel. Une échéance complète est prioritaire au prochain passage du worker disponible. Si le coffre est verrouillé à cette heure, la préparation est reportée au prochain déverrouillage. Le mode continu prépare les modifications lorsque le coffre est ouvert et envoie les nouveaux blocs chiffrés avec un manifeste de version. Des transferts déjà préparés peuvent reprendre pendant le verrouillage sans conserver le mot de passe maître.

Pour une sauvegarde complète manuelle, ouvrez **Gérer**, choisissez **Sauvegarder maintenant** puis indiquez un nom dans le dialogue de création. Les noms d'usage et dates sont chiffrés. Les archives sont chargées à l'ouverture de la vue de gestion ou de la page Toutes les sauvegardes. **Choisir pour restaurer** ouvre la restauration après récupération. Celle-ci exige le mot de passe maître d'origine et la confirmation du coffre actuel. Pendant une autorisation externe, **Annuler la connexion** permet d'interrompre l'enrôlement.

Une archive complète peut être copiée et restaurée seule. Chaque archive complète ou manifeste incrémental est publié sous un nom opaque unique ; FluXlock ne remplace pas les versions précédentes et une suppression dans le coffre ne supprime pas les versions déjà déposées. Pour une sauvegarde incrémentale, conservez le manifeste .svbackup ainsi que le dossier opaque repo-… et tous les blocs référencés. Le fournisseur et les personnes autorisées à supprimer les objets distants peuvent néanmoins effacer des sauvegardes. Le dépôt dans un dossier monté ne confirme pas à lui seul la disponibilité Internet ; consultez l'état du client de stockage. Configurez chaque coffre indépendamment. Conservez aussi une sauvegarde complète indépendante.

#### Restaurer une sauvegarde distante

1. Ouvrez **Voir toutes les sauvegardes**, ou **Gérer** sur la destination appropriée. Choisissez l'archive complète autonome ou la version incrémentale à la date voulue.
2. Si le coffre source est différent, connectez le même compte et le même dépôt depuis le coffre de récupération. Dans **Gérer**, choisissez **Récupérer un ancien coffre**, saisissez le mot de passe maître d'origine et sélectionnez **Rechercher les archives d’un ancien coffre**.
3. Choisissez **Choisir pour restaurer**. FluXlock télécharge l'archive et, pour une version incrémentale, les blocs qu'elle référence. Saisissez de nouveau le mot de passe d'origine si demandé.
4. Dans la confirmation, entrez le mot de passe de la sauvegarde (le mot de passe maître du coffre source à la date de l'archive) et le mot de passe actuel du coffre de destination. Choisissez ensuite le remplacement, la fusion ou un nouveau coffre indépendant. Pour récupérer un seul fichier, le mode coffre indépendant permet d'ouvrir la sauvegarde séparément.

Le chiffrement et la reconstruction ont lieu localement. Le mot de passe maître et le sel du coffre permettent de reconstruire sa clé de 256 bits via Argon2id ; HKDF-SHA3-256 dérive des sous-clés propres au dépôt, aux noms de blocs, à leur chiffrement et à l'enveloppe de chaque archive. Les blocs de 1 Mio sont authentifiés et chiffrés par XChaCha20-Poly1305, et leur nom est un MAC d'une empreinte du contenu avec une clé dédiée. Le manifeste chiffré contient la composition intégrale de la version, dont l'ordre des blocs et les chemins. Il est publié après les blocs nécessaires ; les blocs déjà présents sont vérifiés et réutilisés. La sauvegarde complète contient une archive autonome chiffrée avec une clé d'enveloppe distincte et un mot de passe interne dérivé propre à l'archive. Le fournisseur peut observer la taille, le nombre d'objets et leurs dates de transfert, ainsi que la réutilisation des identifiants de blocs dans un même dépôt. Il n'a pas besoin des clés du coffre.

#### Connexion directe à un fournisseur

Choisissez **Fournisseur de stockage** puis **Configurer la connexion dans FluXlock**. Les connecteurs directs utilisent Rclone 1.76.1, un programme libre inclus dans les paquets desktop préparés avec le nouveau workflow de distribution. Renseignez les champs du fournisseur et choisissez un dossier réservé aux sauvegardes. Pour Google Drive, Dropbox, OneDrive et kDrive, enregistrez une application OAuth dédiée auprès du fournisseur. Le bouton « Ouvrir [console du fournisseur] » permet d’enregistrer cette application. Après saisie des identifiants OAuth, du dossier et du mot de passe maître, le bouton « Autoriser et enregistrer » ouvre le navigateur système pour l’autorisation ; FluXlock vérifie les portées accordées. L'application génère automatiquement un mot de passe de configuration distinct du mot de passe maître, protégé dans le trousseau système. Les jetons sont conservés dans le profil chiffré privé.

Si vous possédez déjà un profil Rclone chiffré, choisissez **Utiliser un profil Rclone existant** et sélectionnez son fichier, le nom de connexion et le préfixe. FluXlock conserve une copie chiffrée dédiée pour les renouvellements OAuth. Pour modifier les informations de connexion, utilisez l'assistant ou sélectionnez à nouveau votre profil. Pour Dropbox, choisissez une application App Folder ; pour SFTP, vérifiez la clé hôte. Les comptes commerciaux et la prise en charge mobile des connexions directes restent à qualifier.

Si vous utilisiez un dossier monté, sélectionnez **Dossier local ou monté**. Ce mode convient notamment à un NAS SMB/NFS monté, ou au répertoire d'un client cloud déjà installé. Un montage n'est pas requis en mode direct.

Depuis un nouveau coffre connecté au même dépôt, saisissez le mot de passe du coffre d'origine dans **Rechercher les archives d’un ancien coffre**. Le nom de l'archive est affiché seulement après validation cryptographique. Renseignez le mot de passe d’origine pour rapatrier l’archive et ses blocs éventuels, puis confirmez la restauration.

### Import et récupération du coffre

- Dans Mots de passe, choisissez l'import CSV ou JSON (Bitwarden, ou `export.data` extrait de 1PUX). Sélectionnez le fournisseur pour les formats CSV ambigus. Consultez le rapport avant de valider les lignes à ajouter, ignorer ou remplacer. Les OTP compatibles et les champs personnalisés représentables sont conservés ; les lignes et champs non compatibles sont signalés.
- Pour conserver toutes les catégories de données FluXlock, créez une sauvegarde chiffrée `.svbackup`. L'export CSV des identifiants et des OTP liés est une option en clair nécessitant confirmation explicite et mot de passe maître ou biométrie. Le CLI utilise `csv export --confirm-plaintext`.
- Dans Sauvegardes, la restauration propose un nouveau coffre indépendant (mode par défaut), une fusion, ou le remplacement du coffre actif. La fusion préserve les éléments existants et ignore les doublons exacts ; les incompatibilités sont indiquées dans le résultat. Le remplacement et la fusion créent une sauvegarde de sécurité préalable avec le mot de passe du coffre cible. Le coffre indépendant utilise le mot de passe de l'archive. Le CLI accepte `backup restore <archive> --merge` ou `backup restore <archive> --new-vault "Nom"`.
- Les sauvegardes distantes quotidiennes et continues sont configurables dans l'espace Sauvegardes. La création d'une nouvelle archive nécessite l'accès aux clés du coffre ; la fermeture de l'application ou le verrouillage peut reporter une capture.

Compatibilité des fournisseurs et limites détaillées : [formats d'échange et sauvegardes](fluxlock-roadmap/16-sources.md).


### Dossiers et sous-dossiers

L’onglet **Dossiers** affiche l’arborescence du coffre. Ouvrez un dossier pour voir ses sous-dossiers et ses fiches, tous types confondus. Le sélecteur de type permet de réduire cette liste. Les rubriques **Mots de passe**, **Fichiers**, **Notes**, **Clés cryptographiques**, **Codes 2FA**, **Cartes bancaires**, **Documents d’identité** et **Passkeys** continuent d’afficher toutes les fiches de leur type, quel que soit leur dossier.

- Le dossier système **Par défaut** accueille automatiquement les nouvelles fiches et les anciennes fiches sans classement. Il est toujours présent et protégé contre la suppression et le renommage.
- Cliquez sur **Nouveau dossier** et choisissez son parent. Pour déplacer une fiche, ouvrez le dossier ou **Toutes les fiches**, puis choisissez sa destination dans **Déplacer vers**. Un dossier peut être renommé ou déplacé ; déplacez ses fiches et sous-dossiers avant de le supprimer.
- Les groupes des CSV KeePassXC, dossiers Bitwarden, groupements LastPass et coffres Proton Pass/1Password reconnus alimentent l’arborescence. Les exports structurés compatibles conservent aussi les dossiers vides avec leurs chemins. Les groupes vides absents d’un CSV ne peuvent pas être reconstruits.
- Pour récupérer une base KeePass/KeePassXC, sélectionnez directement le fichier KDBX dans **Mots de passe → Importer des données**. Entrez le mot de passe de la base source et choisissez son fichier-clé si nécessaire, puis authentifiez-vous avec le mot de passe maître FluXlock. L’analyse présente les doublons et les fichiers compatibles. Les groupes de la base sont recréés dans Dossiers. L’export CSV de KeePassXC reste également disponible.
- Les sauvegardes natives chiffrées, y compris les sauvegardes distantes, conservent la hiérarchie et les rattachements. En fusion, les chemins identiques sont réutilisés ; un doublon déjà classé conserve son dossier de destination. Le remplacement et la restauration indépendante reprennent la hiérarchie de l’archive.
- La synchronisation de contenu entre appareils transporte désormais aussi l’arborescence des dossiers et le rattachement des fiches. Les autres appareils du même groupe doivent disposer de cette version de FluXlock. Les modifications concurrentes de dossiers utilisent le même mécanisme de conflits que les fiches. Une restauration native conserve également les dossiers.


### Import direct des archives de fournisseurs

Dans **Mots de passe → Importer des données**, choisissez un fichier KDBX, 1PUX, ZIP de Bitwarden/Dashlane/Proton Pass, PGP de Proton Pass, DASH, un dossier OPVault (ou son ZIP), ou un export CSV/JSON compatible. Pour Bitwarden JSON protégé par mot de passe, saisissez la passphrase de l’export. Pour un export lié au compte historique CBC/HMAC, la clé originale du compte (64 octets encodés en Base64) est nécessaire. Les versions liées au compte V2 et les exports sans clé disponible ne peuvent pas être déchiffrés. DASH prend en charge l’enveloppe authentifiée flexible v1, OPVault le profil `default`. Les fichiers binaires sont limités à 32 Mio et sont lus localement, avec des plafonds de décompression et de dérivation de clé. La lecture KDBX prend en charge les versions 3 et 4, le mot de passe et le fichier-clé, les groupes, les identifiants, OTP liés, notes et fichiers compatibles. Les fichiers KDBX sont classés dans leur groupe d’origine. Les fichiers ZIP externes sont enregistrés dans le dossier **Pièces jointes importées**, avec les noms et chemins fournis par l’archive.

Pour les exports Proton Pass chiffrés, GnuPG doit être installé sur l’ordinateur. Saisissez la passphrase de l’export et le mot de passe du coffre FluXlock. Le flux JSON déchiffré reste en mémoire ; le fichier PGP chiffré est temporairement placé dans un répertoire privé. La lecture PGP n’est pas disponible sur mobile.

Au moment de confirmer, les doublons des identifiants sont présélectionnés pour être ignorés. Les fichiers de contenu et de classement identiques sont dédupliqués. Le rapport distingue les fichiers importés, les fichiers en double, les erreurs et incompatibilités. Les dossiers vides présents dans les exports structurés sont conservés. Les pièces jointes sont des fiches Fichiers chiffrées. Quand une référence source identifie une fiche convertie de manière certaine, elles sont également visibles depuis le mot de passe ou la note. Un fichier sans référence certaine ou dont la fiche a été ignorée reste disponible dans Fichiers et le rapport le signale. Les historiques, certains types de fiches, les cartes et identités non converties, les passkeys non transférables, le KDB historique et XML restent des limites de compatibilité.

Le CLI accepte aussi un objet JSON d’import avec archive_base64, source_password facultatif, keyfile_base64 facultatif, mode et entry_actions. Le mot de passe maître du coffre est fourni par le mécanisme habituel du CLI ; utilisez une entrée de commande adaptée pour éviter d’enregistrer des secrets en clair.
