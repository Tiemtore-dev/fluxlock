---
name: FluXlock
description: 'Interface de travail discrète : ivoire, encre et sauge ; graphite en thème sombre.'
colors:
  accent: '#344d43'
  accent-hover: '#263c33'
  accent-muted: '#e7eee7'
  accent-text: '#304d3f'
  bg-void: '#f7f7f2'
  bg-surface: '#ffffff'
  bg-input: '#fcfcf9'
  bg-hover: '#eeefe8'
  bg-active: '#e2e6dc'
  text-primary: '#242b26'
  text-secondary: '#515c54'
  text-muted: '#687168'
  text-inverse: '#ffffff'
  border: '#e1e4db'
  border-hover: '#b5bdb2'
  control-border: '#878f83'
  border-focus: '#466b54'
  border-error: '#ae493e'
  danger: '#a8372e'
  danger-fg: '#ffffff'
  danger-muted: '#fbefeb'
  warning: '#845215'
  success: '#376446'
  info: '#3d617d'
  dark-accent: '#c8dbc3'
  dark-accent-hover: '#dcead8'
  dark-accent-muted: '#303e32'
  dark-accent-text: '#c8dbc3'
  dark-bg-void: '#191d1a'
  dark-bg-surface: '#202621'
  dark-bg-input: '#1d231f'
  dark-bg-hover: '#2d362f'
  dark-bg-active: '#3a463c'
  dark-text-primary: '#eef1e9'
  dark-text-secondary: '#c0c9bc'
  dark-text-muted: '#a2ae9e'
  dark-text-inverse: '#1c2c20'
  dark-border: '#384338'
  dark-border-hover: '#5c6b57'
  dark-control-border: '#73826c'
  dark-border-focus: '#c8dbc3'
  dark-border-error: '#e69e91'
  dark-danger: '#f0afa1'
  dark-danger-fg: '#30231e'
  dark-danger-muted: '#392c27'
  dark-warning: '#e8c48b'
  dark-success: '#b6d5ae'
  dark-info: '#b1cede'
typography:
  display:
    fontFamily: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif
    fontSize: 30px
    fontWeight: 550
    lineHeight: 1.25
    letterSpacing: -.035em
  title:
    fontFamily: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif
    fontSize: 16px
    fontWeight: 600
    lineHeight: 1.4
    letterSpacing: -.015em
  body:
    fontFamily: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif
    fontSize: .875rem
    fontWeight: 400
    lineHeight: 1.6
  label:
    fontFamily: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif
    fontSize: 13px
    fontWeight: 500
    lineHeight: 1.4
  mono:
    fontFamily: '''SFMono-Regular'', Consolas, ''Liberation Mono'', monospace'
    fontSize: 24px
    fontWeight: 500
    lineHeight: 1.3
    letterSpacing: .04em
rounded:
  sm: 6px
  md: 8px
  lg: 12px
  xl: 16px
  full: 9999px
spacing:
  '1': .25rem
  '2': .5rem
  '3': .75rem
  '4': 1rem
  '5': 1.25rem
  '6': 1.5rem
  '8': 2rem
  '10': 2.5rem
  '12': 3rem
  '16': 4rem
components:
  button-primary:
    backgroundColor: '{colors.accent}'
    textColor: '{colors.text-inverse}'
    typography: '{typography.label}'
    rounded: '{rounded.md}'
    padding: 10px 16px
    height: 40px
  button-primary-hover:
    backgroundColor: '{colors.accent-hover}'
  button-secondary:
    backgroundColor: transparent
    textColor: '{colors.text-primary}'
    typography: '{typography.label}'
    rounded: '{rounded.md}'
    padding: 10px 16px
    height: 40px
  button-ghost:
    backgroundColor: transparent
    textColor: '{colors.text-secondary}'
    typography: '{typography.label}'
    rounded: '{rounded.md}'
    padding: 10px 16px
    height: 40px
  button-danger:
    backgroundColor: '{colors.danger}'
    textColor: '{colors.danger-fg}'
    typography: '{typography.label}'
    rounded: '{rounded.md}'
    padding: 10px 16px
    height: 40px
  input:
    backgroundColor: '{colors.bg-input}'
    textColor: '{colors.text-primary}'
    rounded: '{rounded.md}'
    padding: 9px 12px
    height: 44px
  nav-active:
    backgroundColor: '{colors.accent-muted}'
    textColor: '{colors.accent-text}'
    rounded: '{rounded.md}'
    padding: 8px 12px
    height: 40px
  badge-accent:
    backgroundColor: '{colors.accent-muted}'
    textColor: '{colors.accent-text}'
    rounded: '{rounded.full}'
    padding: 2px 8px
  panel:
    backgroundColor: '{colors.bg-surface}'
    textColor: '{colors.text-primary}'
    rounded: '{rounded.lg}'
    padding: 24px
  modal:
    backgroundColor: '{colors.bg-surface}'
    textColor: '{colors.text-primary}'
    rounded: '{rounded.xl}'
    width: 520px
---

# Design System: FluXlock

## Overview

Depuis le 3 décembre 2026, le thème sombre du front-end React possède sa spécification dans [tauri-desktop/DESIGN.md](tauri-desktop/DESIGN.md), avec ses métadonnées dans `tauri-desktop/.impeccable/design.json` et ses surcharges dans `tauri-desktop/src/design-system/dark.css`. Cette spécification locale fait autorité pour le sombre de l’application et de sa fenêtre d’autorisation. Le présent document conserve le système clair et la base historique partagée avec l’extension ; ses valeurs `dark-*` décrivent cette base, conservée dans `tokens.css`, et non les nouvelles surcharges de l’application.

**Creative North Star: "Interface de travail discrète"**

Une interface moderne, épurée et distinguée, selon la demande de refonte. Le contenu du coffre, les actions et le site destinataire sont les premiers repères. Le logo existant accompagne une composition sobre, sans illustration ajoutée.

Le papier ivoire, l’encre végétale et la sauge structurent le thème clair ; le thème sombre passe au graphite avec un accent plus lumineux. Les sections ouvertes, les listes séparées par un trait et les contrôles cohérents donnent de la respiration sans réduire la lisibilité. La profondeur sert les dialogues et le mouvement signale un état.

**Key Characteristics:**

- Typographie système précise, sans police distante.
- Sections ouvertes et listes nettes ; surfaces réservées au regroupement utile.
- Navigation stable sur ordinateur, navigation inférieure et dialogue complet sur mobile.
- Thèmes clair, sombre et système ; états de focus visibles.

Capture du système implémenté le 28 novembre 2026, en mode Operate et directement en code. Aucun comp approuvé ni tirage de catalogue n’a fondé cette direction. Les valeurs du frontmatter représentent les rôles communs réellement utilisés. Sources : [tokens](tauri-desktop/src/design-system/tokens.css), [styles globaux](tauri-desktop/src/index.css), [primitives](tauri-desktop/src/design-system/atoms), [layouts](tauri-desktop/src/design-system/layouts), [extension](browser-extension/popup.css). Les métaphores descriptives ci-dessus reformulent le contrat de direction ; elles ne constituent pas une nouvelle décision d’audience ou de marque.

Format : [spécification DESIGN.md](https://raw.githubusercontent.com/google-labs-code/design.md/main/docs/spec.md) consultée le 28 novembre 2026 ; sous-ensemble de frontmatter et sidecar v2 défini par le skill Impeccable 4.11.1. Le JSON suit [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259.html). Aucun ajout de bibliothèque.

## Colors

Le clair associe un ivoire végétal à des encres vertes ; le sombre conserve les mêmes rôles sur des fonds graphite. Les clés `dark-*` du frontmatter documentent les remplacements effectifs sous `.dark`, et ne sont pas de nouveaux noms de variables d’exécution.

### Primary

- **Sauge profonde** (`accent`) : action principale et sélection explicite ; la valeur de survol vient de `accent-hover`.
- **Sauge feutrée** (`accent-muted`) : fond de navigation active, repère d’état et code temporaire ; `accent-text` porte le texte correspondant.
- **Sauge claire** (`dark-accent`) : action sur le graphite ; le texte de bouton utilise le rôle inverse sombre.

### Neutral

- **Ivoire de travail** (`bg-void`) : canevas et navigation continue. **Blanc de surface** (`bg-surface`) : regroupement utile, champ de dialogue et extension.
- **Papier de saisie** (`bg-input`) : contrôle éditable ; `bg-hover` et `bg-active` séparent les états d’interaction.
- **Encre végétale** (`text-primary`), **encre secondaire** (`text-secondary`) et **encre atténuée** (`text-muted`) : hiérarchie du contenu et des métadonnées.
- **Graphite** (`dark-bg-void`, `dark-bg-surface`, `dark-bg-input`) : canevas, surface et saisie du thème sombre.
- Les rôles `border`, `border-hover` et `control-border` distinguent séparateur, bord d’action et contour de champ. Le focus possède son propre rôle.

### États et variantes

Le danger, l’avertissement, le succès et l’information utilisent leurs rôles sémantiques, avec texte ou icône en complément de la couleur. Le bouton destructif de l’application a un fond `danger` et un texte `danger-fg` ; celui de l’extension est atténué sur `danger-muted` avec une bordure d’erreur.

Les variantes d’accent des Paramètres modifient uniquement l’accent, son survol, son texte, son fond atténué et le focus. Les autres rôles gardent le thème clair ou sombre :

| Variante | Accent clair | Survol clair | Texte clair | Fond atténué clair | Accent sombre | Survol sombre | Texte sombre | Fond atténué sombre |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Océan | #315b70 | #24495d | #315b70 | #e7eff3 | #b4d1e0 | #d4e5ed | #c4dce7 | #293942 |
| Améthyste | #665076 | #513e61 | #665076 | #efeaf3 | #d1c3e5 | #e4d9f1 | #e1d1f1 | #382e42 |
| Crépuscule | #885532 | #704227 | #885532 | #f6ece3 | #e3c4a5 | #f3dcc4 | #eed0b6 | #41342b |

Le focus de chaque variante reprend son accent. Le choix système est le défaut ; un choix explicite clair/sombre le remplace. L’application suit ensuite les changements du système et initialise aussi l’apparence de la fenêtre d’autorisation avant le rendu. L’extension possède sa préférence locale système/clair/sombre et partage les tokens copiés lors de sa construction.

**The Semantic Color Rule.** Utiliser les variables sémantiques pour les fonds, le texte, les contrôles et les états ; la préférence de thème peut changer leur valeur.

## Typography

**Display Font / Body Font :** pile système `-apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif`. Les titres utilisent la même famille que le corps. **Mono Font :** `'SFMono-Regular', Consolas, 'Liberation Mono', monospace`.

La précision vient de la hiérarchie, des graisses modérées et des espacements ; aucune police distante n’est chargée par ce système.

- **Display** : titre de page et déverrouillage, selon le rôle `display`. Sur mobile, le titre de page passe à (26px), le titre de déverrouillage à (27px).
- **Title** : titre de section selon `title` ; sous-titre courant (14px, 600). L’index du tableau de bord utilise (15px, 550).
- **Body** : base selon `body` ; les descriptions de page utilisent (13px) et une largeur maximale de (66ch), les paragraphes de surface jusqu’à (72ch).
- **Label** : boutons et étiquettes selon `label` ; navigation (13px), métadonnées (12px). Les libellés restent en casse naturelle.
- **Mono** : codes TOTP selon `mono` ; codes de transfert (19px, 500, interligne 1.6). Les compteurs emploient les chiffres tabulaires.

**The Content First Rule.** Le titre et l’action de la page précèdent le contenu ; les réglages avancés se dévoilent à la demande.

## Layout

Sur ordinateur, la navigation est fixe à gauche (236px). Le contenu reprend cette marge et s’inscrit dans une largeur maximale (1160px), centrée, avec des gouttières (48px). Le contexte du coffre occupe une ligne supérieure (76px minimum), suivie d’une marge (36px), du titre et des actions, puis du contenu. Les pages ont un rythme vertical (28px), les piles internes (16px).

Les colonnes ordinaires sont égales, avec un espace (24px). Le tableau de bord utilise deux colonnes (1.4fr / 1fr) et un espace (48px), complétés par une rangée de trois liens. Les paramètres sont une succession de sections ouvertes, séparées par un trait ; leur largeur est limitée (800px), les contrôles internes à (650px).

À (1100px) et moins, les gouttières passent à (28px), les colonnes ordinaires se réunissent et le tableau de bord réduit son espace à (28px). À (768px) et moins, la navigation latérale disparaît : en-tête (64px minimum), contenu sans marge latérale de navigation, gouttières (20px), contexte (52px), puis navigation basse à cinq entrées (64px minimum plus zone sûre). « Plus » ouvre un dialogue contenant toute la navigation. L’espace inférieur du contenu réserve (88px plus zone sûre).

Sur mobile, les colonnes et paires de champs se réunissent, les actions se replient, les valeurs sensibles peuvent occuper toute la ligne. Les champs d’expiration de carte gardent deux colonnes ; le dernier champ occupe la largeur. Les chaînes longues peuvent se couper sans élargir la page. La base CSS accepte une largeur minimale (320px).

L’authentification est centrée : largeur maximum (460px), réduite à (400px) pour la connexion. La fenêtre d’autorisation dédiée utilise une largeur maximum (620px) et un espace interne (28px).

L’extension a une largeur de popup (520px), un espace interne (16px 20px) et un corps (13px / 1.5). Le panneau latéral utilise la largeur disponible ; le rendu de recette hors extension peut se rétrécir. À (380px) et moins, l’espace interne devient (14px 16px). L’origine exacte reste visible au-dessus de l’action et de la liste.

Le sous-titre de marque et les aides de continuité 2FA, de copie de carte et de domaine associé restent à (12px), y compris sur petite largeur. Les métadonnées et contrôles compacts à (11px) gardent leur rôle secondaire ; aucun texte fonctionnel n’est réduit à (10px).

## Elevation & Depth

L’espace de travail est principalement plat. Le contraste de fond et les traits fins séparent les ensembles ; les listes et notifications n’ont pas d’ombre de repos. Les dialogues portent l’ombre forte. Les tokens d’ombre faible, de halo et d’ombre intérieure sont explicitement `none`.

Les ombres implémentées sont consignées dans le sidecar : `shadow-md` pour le niveau intermédiaire disponible et `shadow-lg` pour les dialogues, avec variantes clair/sombre. Le fond de dialogue utilise l’overlay (clair : #18221f66 ; sombre : #070d09b3). Il ne repose pas sur un flou décoratif.

**The Flat Workspace Rule.** Les sections et listes restent planes ; réserver l’ombre forte aux dialogues.

## Shapes

Les contrôles et éléments de navigation utilisent le rayon `md`. Les regroupements utiles utilisent `lg` ; les dialogues `xl`. Les badges utilisent `full`. Les contours ordinaires sont fins (1px). Des exceptions compactes observées dans l’extension utilisent des rayons (6px, 7px ou 10px), tout en conservant les mêmes rôles de couleur.

Les icônes sont des tracés simples Lucide : (16–18px) dans les boutons, (17px) dans la navigation principale avec une épaisseur (1.65), et (21px) dans les listes. Le logo existant conserve ses proportions ; aucune nouvelle illustration n’est requise.

## Components

### Buttons

Contrôles sobres, texte explicite, icône facultative. La taille par défaut est une hauteur minimale (40px), avec le padding et le rayon des tokens de composant. Petite taille (34px minimum, 8px 12px, texte 12px), grande taille (48px minimum, texte 14px). Les actions de page sur mobile atteignent (44px minimum). Les boutons d’icône seuls mesurent (40px × 40px), avec un nom accessible.

La variante primaire porte l’accent ; la secondaire est transparente et bordée ; la ghost est transparente avec texte secondaire ; le danger signale une destruction. Le survol change la couleur de fond sans déplacement. Le chargement désactive l’action et expose `aria-busy`, avec un indicateur de progression ; l’état désactivé réduit l’opacité à (0.5). Le focus global est un trait (2px) du rôle focus, décalé de (3px).

Dans l’extension, l’action principale occupe la largeur et mesure au moins (42px), avec padding (8px 14px). Les actions contextuelles compactes sont plus petites ; ne pas appliquer à tort la hauteur de l’application à tous leurs cas.

### Inputs / Fields

Un libellé visible précède le contrôle. Le champ partagé utilise le rôle `input`, une hauteur minimale (44px) et le padding documenté ; la grande taille atteint (48px). Le focus interne change la bordure et ajoute un contour atténué (2px, décalage 1px). L’erreur utilise `aria-invalid`, une bordure d’erreur et un message relié par `aria-describedby`. Le désactivé atténue l’ensemble à (0.6).

La recherche est une ligne ouverte (44px minimum), avec un trait inférieur et une action d’effacement nommée. Les sélecteurs gardent leur contrôle natif. Les formulaires se réorganisent sur mobile au lieu de comprimer les libellés.

### Chips

Les badges de statut sont de petites capsules, sans ombre, padding (2px 8px) ou (4px 10px), texte (12px) ou (14px), graisse (500). Un point facultatif mesure (6px). Le libellé et l’état sémantique complètent la couleur.

Les segments d’apparence sont des boutons regroupés sur un fond de survol, avec padding externe (4px), rayon (10px), bouton interne (7px), hauteur minimum (36px) puis (44px) sur mobile. Le bouton choisi expose `aria-pressed` ; la navigation de transfert utilise `aria-current`.

### Cards / Containers

Une surface utile suit le rôle `panel`, avec bordure (1px) et sans ombre. Sur mobile son padding devient (20px 16px). Les sections de paramètres annulent cette surface pour rester ouvertes et séparées par un trait. Les informations d’erreur possèdent un fond atténué, une bordure et du texte sémantique ; elles ne remplacent pas le message.

### Navigation

Le texte et les icônes restent discrets au repos ; l’entrée active utilise un fond accent atténué, du texte accent et une graisse (600). Le survol suit le rôle de fond de survol. Les groupes sont espacés (28px), avec leurs titres (12px). Le coffre actif reste nommé. Les actions de changement de coffre et de verrouillage restent accessibles.

La navigation mobile comporte Accueil, Identifiants, Fichiers, Transferts et Plus. Le menu complet est un `dialog` natif modal ; il se ferme après navigation et rend le focus à Plus. Le lien « Aller au contenu » apparaît au focus clavier.

### Listes et codes

Les listes sont ouvertes, avec trait supérieur et séparateurs. Une ligne ordinaire mesure au moins (80px), avec padding vertical (18px), espace (16px), titre (14px, 550) et métadonnées (12px). Les informations longues et les actions peuvent se replier. L’index du tableau de bord mesure au moins (76px), avec une colonne de compteur et une flèche ; les catégories secondaires sont plus compactes (64px).

Les codes temporaires ont un fond accent atténué, un rayon (12px), un padding (20px) et une typographie mono. Ce traitement sert à lire et confirmer une valeur, sans décoration animée.

### Dialogues et notifications

Les formulaires utilisent `dialog.showModal()` ; le dialogue est centré, avec largeur par défaut (520px), largeur disponible moins (40px), puis moins (24px) sur mobile. Sa hauteur est bornée par le viewport et les zones sûres ; son corps défile indépendamment de l’en-tête. L’en-tête a un padding (20px 28px), le corps (28px) ; sur mobile ils passent à (16px 20px) et (20px). La fermeture dispose d’un bouton nommé (40px carré).

Les notifications sont positionnées en bas à droite (24px), limitées à (420px), avec icône, message et fermeture. Sur mobile elles se placent au-dessus de la navigation et prennent la largeur entre gouttières. Les erreurs utilisent `role=alert` ; les autres résultats `role=status`.

Les transitions communes sont courtes (`160ms ease-out`, avec niveaux disponibles `220ms` et `300ms`). Aucun défilement animé ni animation d’entrée répétée n’est nécessaire. `prefers-reduced-motion: reduce` ramène les durées de transition/animation de l’application à (.01ms) et le défilement à `auto` ; l’extension ramène sa durée de transition à (0ms).

Les extraits du sidecar sont des aperçus autonomes des styles observés, sans logique métier. Leurs rampes tonales OKLCH sont synthétisées uniquement pour les nuanciers du panneau ; elles n’ajoutent aucun token ni variante au produit.

## Do's and Don'ts

### Do:

- Do utiliser les variables sémantiques communes à l’application et à l’extension.
- Do conserver un nom et une origine lisibles, avec retour à la ligne pour les contenus longs.
- Do associer les champs à un libellé et conserver un focus visible au clavier.
- Do adapter les actions et colonnes aux petites largeurs et respecter les zones sûres.
- Do présenter un état d’attente, une erreur ou un résultat réel dans les parcours sensibles.

### Don’t:

- Don’t ajouter de police distante ou d’illustration décorative à ce système.
- Don’t multiplier les cartes emboîtées autour de chaque donnée ou réglage.
- Don’t remplacer les listes par des tuiles de statistiques décoratives.
- Don’t ajouter d’animations d’entrée répétées ; respecter la préférence de mouvement réduit.
- Don’t masquer le site destinataire ou remplacer ses informations par une promesse de sécurité.
