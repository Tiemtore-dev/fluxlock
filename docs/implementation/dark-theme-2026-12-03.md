# Refonte du thème sombre — 3 décembre 2026

## Périmètre et réussite

Front-end React de `tauri-desktop`, y compris la fenêtre d’autorisation du navigateur, aux largeurs 320, 375, 768 et 1280 px. Le mode clair, ses variantes, les fonctions et les données restent inchangés. L’extension est un produit distinct et n’est pas reconstruite par ce chantier. Les modifications de synchronisation, CLI et biométrie déjà présentes dans l’arbre de travail sont conservées.

Réussite : thème sombre cohérent sur chaque page et dialogue existant ; hiérarchie entre navigation, canevas, surfaces et saisie ; contrastes mesurés ; bascule des thèmes et accents ; clavier et petits écrans ; comparaison des captures claires avant/après ; compilation et seconde passe de sécurité. Les tests d’interface emploient uniquement des données synthétiques et un substitut IPC, sans ouvrir un coffre personnel.

## Direction contract

THESIS : un coffre sobre, précis et lisible, dont les surfaces graphite distinguent immédiatement navigation, contenu et saisie. Le vert omniprésent du sombre précédent est remplacé.

OWN-WORLD : graphite légèrement bleuté, texte argent, accent champagne réservé aux décisions et sélections. Typographie système et chiffres tabulaires ; listes structurées, contours francs des champs et dialogues élevés. Océan, Améthyste et Crépuscule conservent leur identité sur ces nouveaux neutres.

STORY : retrouver le coffre actif, choisir une catégorie, lire une entrée et agir avec un état visible. Les fonctions et libellés sont ceux du produit existant.

FIRST VIEWPORT : navigation sombre à gauche, contexte discret au-dessus du titre, index du coffre et actions sur deux surfaces distinctes ; sur mobile, colonne unique et navigation inférieure. Le déverrouillage occupe une surface centrée sur ordinateur et une composition ouverte sur téléphone. L’interaction distinctive est la sélection nette d’un élément de navigation et le focus champagne, sans animation d’entrée.

FORM : mode Operate, intervention limitée au thème sombre de surfaces existantes. Aucun changement de routes ni de structure partagée. La scène d’usage est un coffre consulté dans une lumière faible : contrastes soutenus, blanc adouci, pas de fond noir absolu ni de lueur décorative.

FINISH : unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance.

## Recherche préalable et décisions

Versions locales : React 18.3.1, TypeScript 5.9.3, Tailwind CSS 3.4.18, Vite 6.4.6. Aucune dépendance ajoutée. Sources officielles consultées le 3 décembre 2026 :

| Question | Source | Décision |
| --- | --- | --- |
| Isoler un thème sans changer le clair | [CSS Custom Properties Level 1, cascade et héritage](https://www.w3.org/TR/css-variables-1/) | Surcharges sous `.dark` uniquement, feuille importée après les styles existants. Les variables et sélecteurs clairs ne sont pas édités. |
| Contrôles natifs sombres | [CSS Color Adjustment, color-scheme](https://www.w3.org/TR/css-color-adjust-1/#color-scheme-prop) | Conserver `color-scheme: dark` existant et les contrôles natifs. |
| Intégration Tailwind 3 | [Documentation officielle v3, dark mode](https://v3.tailwindcss.com/docs/dark-mode) | Conserver la stratégie `class` du projet. Pas de migration vers Tailwind 4 ni de modification de configuration. |
| Texte et métadonnées | [WCAG 2.2, 1.4.3](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html) | Mesurer les couples texte/fond, minimum 4,5:1 pour le texte courant. |
| Focus et champs | [WCAG 2.2, 1.4.11](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html) | Minimum 3:1 pour les contours identifiant les contrôles et les focus. |

## État initial

Les premières captures à 320 px proviennent du rendu courant, avant toute modification, sous `/private/tmp/fluxlock-dark-theme/before`. La suite existante `tests/vault-ui.mjs` échoue avant modification à la ligne 456 : elle attend qu’un fichier de 40 Mio soit désactivé dans le transfert, alors que l’interface actuelle autorise son transfert. Ce problème de cohérence du test préexiste au chantier ; il n’est pas une régression du thème. Les références `*-dark-before.png` produites ensuite aux autres largeurs reconstruisent ce rendu en désactivant uniquement la nouvelle feuille ; les styles originaux et les composants sont conservés.

## Couverture et vérification

Les [76 entrées du registre de fichiers](dark-theme-2026-12-03/files.csv) distinguent les sources d’interface lues intégralement, le support logique hors modification visuelle, le logo, les archives non importées, les dépendances tierces et les constructions générées. Les styles des pages sont hérités de la surcharge et de leurs composants réels ; aucune modification artificielle dans chaque page n’a été ajoutée.

Les [267 contrôles du registre d’écrans](dark-theme-2026-12-03/screens.csv) couvrent 67 états distincts et les 19 points d’entrée React, aux largeurs 320, 375, 768 et 1280 px. Le menu mobile ne s’affiche que sur les trois petites largeurs. Les [résultats bruts](dark-theme-2026-12-03/results.json) identifient chaque capture. Les images complètes sont produites sous `/private/tmp/fluxlock-dark-theme/verified` ; une sélection durable accompagne ce rapport. Les captures historiques du 28 novembre ne servent pas de preuve du rendu final.

Parcours couverts : connexion, erreur et aide, création du coffre, index, les huit catégories de contenu, journal, protection, partages, sauvegardes, transferts et appareils, paramètres et développeur, réinitialisation et confirmation. Sont également couverts les formulaires, détails et confirmations de notes, mots de passe, clés, cartes, identité, profils d’adresse, attestations, TOTP manuel/URI/migration, import/export CSV et les neuf variantes d’autorisation du navigateur.

| Contrôle exécuté | Résultat réel |
| --- | --- |
| `npm run build` | Réussite finale après le correctif de recherche : TypeScript puis Vite, 1544 modules ; CSS produit 44,26 kB (9,87 kB gzip). |
| `node --check tests/dark-theme-ui.mjs` | Analyse syntaxique réussie. |
| `node tests/dark-theme-ui.mjs` | Réussite sur les quatre largeurs : 267 captures, 67 états, navigation, saisie, fermeture/annulation, dialogue mobile, focus, accents et cycle système/clair/sombre. |
| Comparaison claire sans/avec la nouvelle feuille | Styles calculés et géométrie strictement identiques pour les éléments effectivement rendus, dans chacun des 267 contrôles. Les descendants de dialogues fermés et de détails repliés sont exclus jusqu’à leur ouverture. Comparaison PNG avec tolérance de rasterisation de 2/255 par canal et au plus 0,01 % des pixels ; maximum observé 33 pixels. Ce contrôle ne prétend pas une identité binaire des PNG. |
| Contrastes des tokens | Les trois niveaux de texte sur les sept fonds neutres dépassent 4,5:1 ; minimum 4,67:1 pour le texte atténué sur fond actif. Boutons, accents et quatre états sémantiques dépassent 4,5:1 ; contours de champs et focus dépassent 3:1. Quatre accents vérifiés. |
| Parseur PostCSS | 83 règles correctement analysées, toutes limitées à `.dark` ; aucune ressource externe, règle masquant des actions métier ou désactivant les événements. |
| `node tests/content-sync-ui.mjs` | Réussite : consentement, erreur, conflit, expiration des secrets et annulation ; 390 et 1280 px, clair et sombre. |
| `node tests/secret-lifecycle-ui.mjs` | 55 tests réussis, aucun échec : masquage, délais, réponses tardives, presse-papiers, navigation et changement de coffre. IPC synthétique. |
| `node tests/autofill-review-ui.mjs` | 16 scénarios réussis : titres longs aux largeurs 390/450, persistance de la saisie, choix explicite de la fiche, autorisations et refus en clair/sombre dans une fenêtre 450 × 520. |

Les commandes navigateur utilisent Playwright Core 1.65.0 déjà disponible, via `FLUXLOCK_PLAYWRIGHT`, et Brave/Chromium 158.0.8127.92 via `FLUXLOCK_BROWSER` ; `FLUXLOCK_TEST_URL` peut remplacer `http://127.0.0.1:5173`. Aucun paquet ni navigateur n’a été téléchargé. Pour reproduire : lancer `npm run dev -- --host 127.0.0.1 --port 5173` dans `tauri-desktop`, puis les commandes de la table avec ces variables adaptées à l’installation locale.

## Corrections issues de la recette

- La fenêtre d’autorisation recevait une largeur intrinsèque dépassant parfois 320 px et répartissait l’espace vertical dans les lignes de sa grille. `width: 100%` et `align-content: start`, sous `.dark` uniquement, bornent sa largeur et conservent le contenu en haut. Les neuf variantes repassent aux quatre largeurs.
- Les champs `select` et `textarea` locaux héritaient parfois du simple séparateur plutôt que du contour de saisie. Leur surcharge sombre applique `control-border` et un focus visible, sans changer le clair.
- La revue indépendante a relevé deux croix d’effacement dans la recherche : le bouton natif de Chromium et celui du composant. Le pseudo-élément natif redondant est neutralisé uniquement sous `.dark .ui-search` ; le bouton nommé du composant reste accessible et sa remise à zéro est vérifiée. Source primaire : [composant de recherche Chromium](https://chromium.googlesource.com/chromium/src/+/66167fe7d64fe57de3326ad0001614d562d8e5c4/ui/webui/resources/cr_components/searchbox/searchbox.html), complétée par le [comportement WebKit](https://bugs.webkit.org/show_bug.cgi?id=238751).
- Le bruit d’anticrénelage SVG et les styles en cache de descendants repliés sont traités dans la comparaison de recette ; aucun changement produit n’a été fait pour contourner ces différences de moteur.

## Seconde passe de sécurité

Référentiel consulté : [OWASP ASVS 5.0](https://asvs.owasp.org/), limité aux changements et à leurs frontières réelles. Relecture des entrées React, de l’initialisation d’apparence, des primitives sensibles, des dialogues et de la nouvelle feuille. Le résultat de production ne contient ni fixture de recette ni secret synthétique.

| Identifiant | Axe et preuve | État |
| --- | --- | --- |
| DARK-SEC-01 | Identité/permissions : `main.tsx` ajoute uniquement un import CSS ; les gardes de routes, invocations IPC, délais et consentements restent ceux des sources existantes. Tests de synchronisation et 55 tests de cycle des secrets passés. | Aucun constat confirmé dans le périmètre examiné. |
| DARK-SEC-02 | Entrées/données : aucune donnée utilisateur dans la nouvelle feuille, aucun `url()`, `@import`, script, police distante, journal de données ou stockage supplémentaire. Fixtures limitées à `tests/`, absentes de `dist`. | Aucun constat confirmé dans le périmètre examiné. |
| DARK-SEC-03 | Interface : pas de règle de masquage, de superposition trompeuse, de désactivation du pointeur ou de suppression du focus ; avertissements destructifs, origine et destinataire restent visibles dans les captures examinées. | Aucun constat confirmé dans le périmètre examiné. |
| DARK-SEC-04 | Cryptographie, transport natif, nouvelles dépendances et permissions système : aucun changement de ce chantier. Les modifications Rust/CLI/synchronisation préexistantes ne sont pas revendiquées comme auditées ici. | Hors périmètre de cette refonte visuelle. |

## Revue de design et limites

La direction a été choisie directement pour le thème sombre d’une interface existante. Aucun tirage `concept-seed`, aucune carte QUALITY BAR ni comp approuvé n’a été produit ; ces étapes du playbook Impeccable ne sont pas revendiquées comme exécutées. Le hook Impeccable n’a trouvé aucun problème déterministe dans la feuille ; ce résultat ne remplace pas la revue visuelle.

La revue indépendante a inspecté les **267 captures**, couvrant les **67 états** et les quatre largeurs (trois pour le menu mobile). Elle a utilisé des planches et ouvert 70 images à taille réelle, dont les pages principales sur ordinateur. Elle a demandé de terminer la persistance documentaire et de corriger le double effacement de recherche. Les spécifications sombres sont isolées au niveau de `tauri-desktop/DESIGN.md` et de son sidecar ; le document parent renvoie explicitement à cette portée.

Après correction, compilation et recette complète réussies, le reviewer a relu les quatre recaptures de la recherche et les documents. Verdict final : **`ship`**, avec les trois correctifs matériels **résolus** (spécification, registre, recherche). Ce verdict de correction porte sur ces trois points ; la couverture complète est celle de la revue précédente. Aucun correctif matériel restant n’a été signalé.

Les [provenances et empreintes des captures conservées](dark-theme-2026-12-03/provenance.json) rattachent les images au test et à la feuille finale. Aperçus : [coffre ordinateur](dark-theme-2026-12-03/dashboard-1280-dark.png), [coffre mobile](dark-theme-2026-12-03/dashboard-375-dark.png), [déverrouillage](dark-theme-2026-12-03/login-1280-dark.png), [identifiants](dark-theme-2026-12-03/passwords-1280-dark.png), [formulaire mobile](dark-theme-2026-12-03/dialog-passwords-create-375-dark.png), [paramètres](dark-theme-2026-12-03/settings-1280-dark.png), [recherche corrigée](dark-theme-2026-12-03/passwords-empty-320-dark.png), [autorisation étroite](dark-theme-2026-12-03/native-review-default-320-dark.png).

Le sidecar de ce sous-projet fait l’objet d’une exception ciblée dans `.gitignore` ; les captures et autres fichiers de travail `.impeccable` restent ignorés. Les négations et le rétablissement du parent sont conformes à la [documentation Git, format des motifs](https://git-scm.com/docs/gitignore), consultée pour Git 2.54.0. Aucun fichier n’a été mis en index ni publié.

Cette validation porte sur le rendu React dans Chromium et des échanges IPC simulés. Elle ne qualifie ni le capteur biométrique réel, ni une installation native macOS/Windows/Linux/Android, ni Safari/WebKit, ni les fonctionnalités natives du coffre. Aucun coffre personnel n’a été ouvert ; aucune application installée n’a été remplacée. L’échec préexistant de `vault-ui.mjs` sur le transfert de 40 Mio reste consigné ci-dessus, sans modification hors sujet de sa fixture.

Sources complémentaires consultées pour la recette : [Playwright, Page et Clock](https://playwright.dev/docs/api/class-page#page-clock), [Node 22.14, assertions](https://nodejs.org/download/release/v22.14.0/docs/api/assert.html), [Node 22.14, fichiers](https://nodejs.org/download/release/v22.14.0/docs/api/fs.html), [CSS Grid, taille minimale et alignement](https://www.w3.org/TR/css-grid-1/#min-size-auto), [Selectors 4, focus-visible](https://www.w3.org/TR/selectors-4/#the-focus-visible-pseudo).
