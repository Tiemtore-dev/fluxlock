# Product — FluXlock

<!-- impeccable:product-schema 1 -->

## Platform

web

L’interface React est rendue dans une application Tauri destinée à macOS, Windows, Linux et Android. « web » décrit ici son langage d’interface partagé ; il ne désigne pas un service de coffre hébergé. Le dépôt contient aussi une extension Chromium et un paquet source Firefox généré.

## Users

L’utilisateur demande la refonte de son application de coffre personnel existante. L’hypothèse de travail est une personne qui conserve et retrouve ses propres informations sensibles sur ses appareils ; cette audience est inférée du produit et du dépôt, sans entretien d’audience confirmé. Aucun public d’entreprise ni rôle d’administrateur d’organisation n’a été établi.

## Product Purpose

FluXlock est un coffre local pour retrouver et utiliser des mots de passe, fichiers, notes et clés cryptographiques. Le parcours principal consiste à sélectionner un coffre, le déverrouiller, retrouver un élément, le consulter ou agir, puis verrouiller le coffre.

## Operating Context

- Plusieurs coffres peuvent être présents sur un appareil ; un seul est déverrouillé à la fois. Changer de coffre verrouille celui qui est ouvert.
- Le déverrouillage utilise le mot de passe maître. Une option biométrique existe lorsque la plateforme, le capteur et la configuration de l’application le permettent ; elle conserve le recours au mot de passe.
- Les transferts passent par l’application sur le réseau local ; les sauvegardes permettent l’archivage et la restauration.
- Le remplissage dans le navigateur relie l’extension à l’application locale ouverte. Le site destinataire, le consentement et le résultat font partie du parcours.
- L’interface actuelle et les textes de la demande sont en français.

## Capabilities and Constraints

- Les routes couvrent la vue d’ensemble, les mots de passe, fichiers, notes, clés, codes 2FA TOTP, cartes, documents d’identité, passkeys, événements de sécurité, protection, partages, transferts, sauvegardes, paramètres et réinitialisation. La fenêtre d’autorisation du navigateur possède son propre point d’entrée.
- L’extension v0.6 présente à la reprise comprend les parcours d’identifiants, TOTP, profils d’adresses, cartes, domaines associés, revue d’enregistrement et panneau latéral Chromium. L’utilisateur a signalé avoir lui-même corrigé le remplissage pendant le chantier : ces fonctions sont à préserver et ne sont pas des ajouts attribuables à la refonte.
- La construction Firefox retire notamment les permissions `sidePanel` et `webAuthenticationProxy`. La présence du paquet source et sa construction ne qualifient pas à elles seules son fonctionnement dans Firefox.
- L’extension et le relais natif demandent une construction et une installation locale explicites ; le README du dépôt ne les présente pas comme publiés dans un store.
- La demande de refonte conserve les fonctions et données existantes, propose le thème clair, l’authentification biométrique depuis l’extension et le nom du navigateur connecté. Elle n’autorise ni publication ni manipulation du coffre personnel.
- Cette documentation ne constitue ni une validation biométrique matérielle, ni une certification cryptographique, ni la preuve d’une nouvelle livraison native.

## Brand Commitments

Le nom FluXlock et le logo existant sont conservés. La direction demandée est « moderne, épuré et distingué ». Le produit garde une voix française directe, des libellés d’action explicites et la priorité au contenu et au consentement.

## Evidence on Hand

- [README du dépôt](README.md) : fonctionnement local, plateformes annoncées, coffres, fonctions et contraintes d’installation.
- [Routes React](tauri-desktop/src/App.tsx) et [fenêtre d’autorisation](tauri-desktop/src/pages/AutofillAuthPage.tsx) : surfaces réellement présentes.
- [Extension v0.6](browser-extension/README.md) et [construction des paquets](browser-extension/scripts/build.mjs) : périmètre des sources Chromium et Firefox, copie des tokens communs et différences de manifestes.
- [Paramètres](tauri-desktop/src/pages/SettingsPage.tsx) et [initialisation d’apparence](tauri-desktop/src/lib/appearance.ts) : thèmes système/clair/sombre et variantes d’accent.
- Le contexte de refonte et le contrat de direction sont consignés dans `FluXlock-Reprise/personnel/REFONTE-2026-11-28.md`, à côté de ce dépôt dans l’espace de travail.

Aucun témoignage client, résultat d’étude d’audience ou agrément de sécurité n’a été établi pour cette documentation. Les affirmations de compatibilité doivent rester attachées aux vérifications effectivement exécutées dans le registre du chantier.

## Product Principles

- Préserver les fonctions, les données et les corrections existantes de l’utilisateur.
- Montrer le coffre actif et le destinataire d’une action sensible au moment de décider.
- Garder une action principale compréhensible et des réglages avancés accessibles à la demande.
- Distinguer le résultat réel, l’attente et l’erreur ; ne pas transformer une absence de preuve en succès.
