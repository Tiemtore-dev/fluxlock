# Fonctionnalités soumises à validation

| Proposition | Intérêt | Complexité | Impact sécurité |
| --- | --- | --- | --- |
| Notes et documents structurés | Garder codes de récupération, licences et références à côté des fichiers. | Moyenne | Nouveau type chiffré et liaison des champs au type et à l’identifiant. Tester index, recherche et export. |
| Vérification de la santé des identifiants en local | Repérer les mots de passe réutilisés ou trop courts sans envoyer de secrets. | Faible à moyenne | Limiter la durée des valeurs en mémoire et effacer les résultats au verrouillage. |
| Historique chiffré des versions | Récupérer une ancienne valeur après une mauvaise manipulation. | Moyenne | Toute version augmente la surface de conservation. Prévoir rétention, purge et confirmation d’export. |
| Sauvegardes versionnées, vérifiables et par flux | Traiter les gros coffres, tester une sauvegarde et fiabiliser la restauration après interruption. | Élevée | Définir l’enveloppe, la séparation des clés, l’authentification des métadonnées et la procédure de reprise. |
| Partage chiffré à un destinataire vérifié | Envoyer un document précis à un autre appareil sans lui transférer le coffre. | Élevée | Nécessite identité vérifiée et clés dédiées. Une révocation protège les accès futurs lorsque la copie a déjà été lue. |
| Synchronisation sélective des données du coffre | Choisir les dossiers ou entrées à répliquer entre appareils appairés. | Très élevée | Introduit résolution de conflits, rejeu, révocation, provenance de la donnée et gestion multi-appareils. Le mécanisme actuel échange un registre de confiance. |

Aucune de ces propositions n’est engagée. Les choix validés feront l’objet de parcours et de tests communs au desktop et à Android.
