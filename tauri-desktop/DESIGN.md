---
name: FluXlock — surcharge sombre du front-end
description: 'Graphite bleuté, argent et champagne ; valeurs réservées à .dark.'
colors:
  bg-void: '#15191f'
  bg-sidebar: '#101318'
  bg-surface: '#1c222a'
  bg-elevated: '#252d37'
  bg-input: '#131920'
  bg-hover: '#29323d'
  bg-active: '#35404d'
  bg-overlay: '#080b10cc'
  accent: '#dbc295'
  accent-hover: '#ead7b4'
  accent-muted: '#343129'
  accent-text: '#e1cda9'
  text-primary: '#edf0f5'
  text-secondary: '#c2ccd8'
  text-muted: '#a0aebe'
  text-disabled: '#7d8a9a'
  text-inverse: '#1b2027'
  border: '#35404d'
  border-hover: '#758397'
  control-border: '#758397'
  border-focus: '#dbc295'
  border-error: '#ee9b98'
  danger: '#ffaaa6'
  danger-hover: '#ffc4bf'
  danger-fg: '#331819'
  danger-muted: '#3b2429'
  warning: '#e9c080'
  warning-muted: '#3b3021'
  success: '#9bceae'
  success-muted: '#20352d'
  info: '#accbec'
  info-muted: '#243347'
  ocean-accent: '#9ac9e3'
  ocean-accent-hover: '#c0e2f3'
  ocean-accent-text: '#bbdef3'
  ocean-accent-muted: '#243442'
  amethyst-accent: '#c4b5e5'
  amethyst-accent-hover: '#ded3f4'
  amethyst-accent-text: '#d7c9f1'
  amethyst-accent-muted: '#302d41'
  sunset-accent: '#e5b39b'
  sunset-accent-hover: '#f2d0bd'
  sunset-accent-text: '#f0c5af'
  sunset-accent-muted: '#3c2e2b'
typography:
  display:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif"
    fontSize: 30px
    fontWeight: 600
    lineHeight: 1.25
    letterSpacing: '-.03em'
  title:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif"
    fontSize: 16px
    fontWeight: 600
    lineHeight: 1.4
    letterSpacing: '-.015em'
  body:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif"
    fontSize: .875rem
    fontWeight: 400
    lineHeight: 1.6
  label:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif"
    fontSize: 13px
    fontWeight: 600
    lineHeight: 1.4
  mono:
    fontFamily: "'SFMono-Regular', Consolas, 'Liberation Mono', monospace"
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
    backgroundColor: '{colors.bg-elevated}'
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
    typography: '{typography.label}'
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
  temporary-code:
    backgroundColor: '{colors.accent-muted}'
    textColor: '{colors.accent-text}'
    rounded: '{rounded.lg}'
    padding: 20px
  modal:
    backgroundColor: '{colors.bg-elevated}'
    textColor: '{colors.text-primary}'
    rounded: '{rounded.xl}'
    width: 520px
---

# Design System: FluXlock — sombre

## Overview

**Creative North Star: "Le coffre graphite"**

Le coffre graphite accompagne la consultation dans une lumière faible : des surfaces légèrement bleutées séparent la navigation, le contenu et la saisie. Le texte argent garde les informations lisibles ; le champagne marque les décisions, les sélections et le focus. Le nom FluXlock, son logo et la voix française directe restent les repères du produit.

Les listes structurées et les contours francs donnent une forme précise aux informations sensibles. La profondeur sert les dialogues ; les états d’interaction apparaissent par la couleur et le contour, sans animation d’entrée. Océan, Améthyste et Crépuscule conservent leur identité sur les mêmes neutres graphite.

**Key Characteristics:**

- Surfaces graphite distinctes pour navigation, canevas, contenu, saisie et dialogue.
- Texte argent et accent champagne, avec les variantes d’accent existantes.
- Typographie système, chiffres tabulaires et focus visibles.
- Même contenu et mêmes parcours ; composition adaptée aux petites largeurs.

**Portée normative : surcharge sombre uniquement.** Le [système parent](../DESIGN.md) reste la référence du thème clair et n’est pas modifié par ce document. Les couleurs et variantes ci-dessus décrivent seulement les remplacements sous `.dark`. La typographie, les rayons et le rythme sont hérités, sauf les différences sombres explicites décrites ici. Ne transposer aucune recette de ce fichier vers `:root`, un sélecteur partagé ou une variante claire.

La source de vérité du rendu sombre est [dark.css](src/design-system/dark.css), importée après [index.css](src/index.css) dans [main.tsx](src/main.tsx). Les métriques communes proviennent des [tokens hérités](src/design-system/tokens.css). Capture du système implémenté le 3 décembre 2026, en mode Operate et directement en code : aucun comp approuvé, asset généré ou police distante. Le [contexte produit](../PRODUCT.md) et le [registre du chantier](../docs/implementation/dark-theme-2026-12-03.md) établissent le périmètre ; les fonctions, routes et données sont préservées. Le backend et l’extension ne sont pas modifiés par ce chantier.

La recette `tests/dark-theme-ui.mjs` a contrôlé 267 rendus pour 67 états distincts aux largeurs 320, 375, 768 et 1280 px, sous Chromium 158.0.8127.92, avec données synthétiques et substitut IPC. Le registre local `/private/tmp/fluxlock-dark-theme/verified/results.json` confirme l’identité des styles et géométries clairs comparés ; quelques pixels de capture varient, jusqu’à 33 par rendu. Les contrastes ont été contrôlés dans cette recette. Ces preuves de navigateur ne valident ni le rendu natif macOS/Android, ni la biométrie matérielle, ni les garanties cryptographiques.

Le frontmatter suit le sous-ensemble de la [spécification DESIGN.md](https://raw.githubusercontent.com/google-labs-code/design.md/main/docs/spec.md) attendu par Impeccable ; les métadonnées supplémentaires sont dans [.impeccable/design.json](.impeccable/design.json), schéma v2. Références consultées le 3 décembre 2026 : [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259.html) pour le JSON, [CSS Variables](https://www.w3.org/TR/css-variables-1/) pour la portée et l’héritage, [CSS Color 4, conversions](https://www.w3.org/TR/css-color-4/#color-conversion-code) pour les métadonnées OKLCH. Aucune dépendance produit ajoutée.

## Colors

La palette met une lumière champagne sur une échelle de graphite bleuté ; les rôles sémantiques gardent des noms stables quand l’accent change.

### Primary

- **Champagne de décision** (`accent`, `accent-hover`) : boutons primaires, contour de sélection et focus ; le survol éclaircit l’action sans la déplacer.
- **Champagne lisible** (`accent-text`) : libellé sélectionné, lien d’action et code. **Champagne feutré** (`accent-muted`) : fond de sélection et de code ; il ne remplace pas le contour de focus.
- Le texte inverse reste sombre sur le bouton primaire. `border-focus` reprend l’accent actif.

### Secondary

- **Océan** : les quatre clés `ocean-accent*` représentent les remplacements de `.dark[data-theme='ocean']`. La sélection et le focus deviennent bleus ; les surfaces neutres restent graphite.
- **Améthyste** : les clés `amethyst-accent*` représentent `.dark[data-theme='amethyst']`, avec une lumière mauve mesurée.

### Tertiary

- **Crépuscule** : les clés `sunset-accent*` représentent `.dark[data-theme='sunset']`, avec une lumière cuivrée. Les préfixes du frontmatter sont documentaires : les variables exécutées restent `--accent`, `--accent-hover`, `--accent-text` et `--accent-muted`.

### Neutral

- **Graphite de navigation** (`bg-sidebar`) : barre latérale, en-tête mobile et navigation inférieure ; fond d’authentification sur ordinateur.
- **Graphite de canevas** (`bg-void`) : plan général. **Graphite de contenu** (`bg-surface`) : regroupements et en-têtes de dialogue. **Graphite élevé** (`bg-elevated`) : dialogues, tiroir et bouton secondaire.
- **Graphite de saisie** (`bg-input`) : champ, recherche et pièces jointes. `bg-hover` et `bg-active` expriment l’interaction.
- **Argent principal**, **argent secondaire** et **argent atténué** (`text-primary`, `text-secondary`, `text-muted`) hiérarchisent contenu et métadonnées. Le rôle désactivé sert uniquement l’état inactif.
- `border` sépare les ensembles ; `control-border` et `border-hover` donnent un contour identifiable aux contrôles. L’overlay obscurcit le contenu derrière un dialogue.
- Danger, avertissement, succès et information gardent leurs rôles dédiés, leurs fonds atténués et un libellé explicite. `danger-fg` porte le texte du bouton destructif ; le danger ne remplace pas le champagne d’une action ordinaire.

**The Dark Scope Rule.** Toute surcharge de cette direction reste sous `.dark` ; le clair hérite du système parent sans changement.

Les rampes OKLCH du sidecar sont des nuanciers dérivés pour le panneau, à huit niveaux de luminosité. Elles ne sont ni des tokens supplémentaires ni une palette à appliquer au produit ; les valeurs hexadécimales extraites de `dark.css` restent normatives.

## Typography

**Display Font / Body Font :** pile système du frontmatter. **Mono Font :** pile système à chasse fixe du rôle `mono`. Aucune requête de police distante n’est nécessaire.

- **Display** : titre de page et déverrouillage, plus affirmé en sombre (600, espacement -.03em). Le titre de page passe à (26px) à la largeur mobile ; le titre de déverrouillage à (27px).
- **Title** : titre de surface ; les titres d’index utilisent (15px, 600) et le texte secondaire.
- **Body** : base héritée ; description de page (13px, interligne 1.7, largeur maximum 66ch). Les paragraphes de surface restent limités à (72ch).
- **Label** : boutons et navigation sélectionnée (600). Les libellés de champ gardent (13px, 500). Les groupes de navigation passent à (600). La navigation inférieure sombre utilise (11px).
- **Mono** : codes TOTP, avec chiffres tabulaires et couleur d’accent lisible. Les codes de transfert utilisent (19px, 500, interligne 1.6).

## Layout

La structure héritée conserve la barre latérale (236px), la largeur maximale du contenu (1160px), les gouttières (48px), puis (28px) à (1100px) et moins. Le rythme des pages est (28px) ; les piles et groupes internes suivent l’échelle d’espacement existante.

En sombre, le tableau de bord sépare ses groupes dans des surfaces bordées, avec un espace (24px) et un padding (24px). Les paramètres conservent leur ordre de lecture mais chaque section reçoit une surface bordée (24px de padding) et un espace (16px). Les collections reprennent un padding supérieur (24px). Ces surcharges ne modifient pas les sections ouvertes du clair.

À (768px) et moins : colonne unique, gouttières (20px), barre latérale masquée, navigation basse à cinq entrées et zones sûres conservées. Les surfaces du tableau de bord et des paramètres utilisent un padding (20px 16px), les collections (16px) en haut ; les transferts peuvent occuper toute la largeur. Le contenu réserve (88px plus zone sûre) sous la navigation. La base de mise en page reste (320px) et les chaînes longues se replient.

L’authentification sombre possède une largeur maximum (480px) pour la connexion et (520px) pour l’inscription. La surface de déverrouillage reçoit (32px) de padding sur ordinateur. À (480px) et moins, elle devient ouverte : padding, bordure et rayon sont retirés, et le canevas remplace le fond de navigation. La fenêtre d’autorisation dédiée conserve sa largeur maximale (620px) et son padding (28px), avec une surface sombre sur toute la hauteur.

## Elevation & Depth

La profondeur vient d’abord des valeurs de graphite et des contours : les listes, sections et groupes n’ont pas d’ombre de repos. Les dialogues se détachent sur le niveau élevé avec une ombre large ; leur en-tête reprend la surface de contenu. Le tiroir mobile suit le niveau élevé.

### Shadow Vocabulary

- **shadow-sm** (`0 2px 4px #080b101a`) : niveau faible disponible dans les tokens sombres ; il ne s’ajoute pas aux listes ou cartes au repos.
- **shadow-md** (`0 12px 32px #080b1033`) : niveau intermédiaire disponible, sans application systématique aux regroupements.
- **shadow-lg** (`0 24px 72px #080b1080`) : séparation des dialogues.
- Les rôles hérités `shadow-glow` et `shadow-inner` restent `none`. Le fond d’overlay est le rôle `bg-overlay`, sans flou décoratif.

**The Tonal Depth Rule.** Distinguer les plans par les surfaces et les contours ; réserver l’ombre forte aux dialogues.

## Shapes

Les rayons hérités restent cohérents : contrôle et navigation (`md`), regroupement (`lg`), dialogue et surface d’authentification sur ordinateur (`xl`), badge (`full`). Les contours sont fins (1px), y compris autour de la navigation sélectionnée en sombre. Le focus est un contour distinct (2px), pas une ombre lumineuse.

Les icônes conservent leurs tracés simples et le logo garde ses proportions. Les composants n’exigent aucun nouvel asset. Les segments conservent leur rayon externe (10px) et interne (7px).

## Components

### Buttons

Actions précises, libellés explicites, aucune translation au survol. La hauteur du rôle bouton représente un minimum (40px), avec padding (10px 16px), rayon `md` et graisse sombre (600). Sur mobile, les actions de page atteignent au moins (44px). Le primaire porte le champagne ; le secondaire le graphite élevé et un contour ; le ghost reste transparent ; le destructif emploie `danger` et `danger-fg`.

Le primaire s’éclaircit au survol et retrouve l’accent au clic ; secondaire et ghost utilisent `bg-hover`, puis `bg-active`. Le focus clavier reprend le rôle focus (2px, décalage 3px). Le désactivé réduit l’opacité à (0.5). Les variantes de taille et les états d’attente sont hérités.

### Inputs / Fields

Les champs sont sombres et clairement bordés ; le libellé reste visible. Le contrôle partagé conserve une hauteur minimum (44px), son padding et son rayon. Le focus interne utilise un contour franc (2px, décalage 2px) et la même couleur pour la bordure. Le champ en erreur expose une bordure d’erreur, `aria-invalid` et un message relié ; le désactivé reste atténué (0.6).

La recherche sombre est un contrôle fermé avec fond de saisie, bordure complète, rayon `md` et padding (12px 16px). Son bouton nommé « Effacer la recherche » reste l’unique commande d’effacement visible ; le bouton natif redondant de WebKit/Chromium est neutralisé sous `.dark` uniquement. Sélecteurs et zones de texte gardent leurs contrôles natifs et un focus visible. Le comportement clair de recherche ouverte reste hérité du parent.

### Chips

Les badges gardent la capsule et la graisse (500), avec un libellé d’état. Les segments sombres reposent sur le fond de saisie et un contour : l’option choisie reçoit fond accent atténué, bordure accent, texte accent et graisse (600). Utiliser `aria-pressed` pour un choix et `aria-current` pour une destination. Leur hauteur minimum passe de (36px) à (44px) sur mobile.

### Cards / Containers

Les surfaces de contenu ont un rayon `lg`, un contour sémantique et aucun halo. Les groupes du tableau de bord et des paramètres sont contenus en sombre ; les listes intérieures restent structurées par des séparateurs. Les pièces jointes utilisent le fond de saisie. Les messages de danger gardent fond atténué, bordure d’erreur et texte de danger explicite.

### Navigation

La navigation possède son propre graphite. L’entrée active a un fond accent atténué, une bordure accent et un texte accent ; ce contour maintient la sélection au survol. Le coffre actif reste lisible dans le contexte. Sur mobile, les cinq destinations et le dialogue « Plus » conservent les parcours et le retour du focus existants.

### Codes et dialogues

Le code TOTP est accentué et tabulaire. Les codes de confirmation et de transfert ajoutent une bordure accent au fond atténué, sans animation. Les valeurs montrées dans le sidecar sont synthétiques.

Le dialogue utilise le niveau élevé, l’ombre forte et un en-tête de surface ; son corps peut défiler et sa fermeture reste nommée. Les tailles, zones sûres et comportements `showModal()` sont hérités du code existant. Les notifications gardent un résultat explicite, une erreur ou une attente, avec leurs rôles accessibles.

Les transitions héritées durent (160ms ease-out), avec niveaux disponibles (220ms) et (300ms). `prefers-reduced-motion: reduce` ramène les durées à (.01ms) et le défilement à `auto`. Aucune animation d’entrée n’est ajoutée.

Les dix extraits du sidecar sont des aperçus autonomes en HTML/CSS : classes de composants `ds-*`, variables sémantiques locales dans un conteneur `.dark`, aucune dépendance Tailwind, aucun JavaScript ni appel métier. Le conteneur fixe les valeurs sombres pour une lecture correcte même dans un panneau clair. Ces extraits servent la documentation ; leur injection ne doit jamais poser `.dark` sur l’application claire. Le dialogue d’aperçu est ouvert sans modalité et ne remplace pas la logique du dialogue natif.

## Do's and Don'ts

### Do:

- Do limiter les nouvelles règles de cette direction à `.dark` et conserver le système clair du parent.
- Do employer les rôles sémantiques de `dark.css` pour les surfaces, états, contrôles et variantes.
- Do conserver un libellé, une origine et une valeur longue lisibles sans débordement.
- Do garder les contours de champ et le focus visibles au clavier sur chaque surface sombre.
- Do adapter les actions, colonnes et dialogues aux petites largeurs et aux zones sûres.
- Do distinguer les preuves navigateur des vérifications natives et matérielles.

### Don't:

- Don't modifier `:root`, les styles clairs ou les recettes partagées pour appliquer cette surcharge sombre.
- Don't ajouter de police distante, d’illustration, de halo décoratif ou d’animation d’entrée.
- Don't remplacer les actions, données ou destinations existantes par une démonstration visuelle.
- Don't appliquer les rampes OKLCH du panneau comme de nouveaux tokens du produit.
- Don't présenter les captures avec IPC substitué comme une validation native ou cryptographique.
