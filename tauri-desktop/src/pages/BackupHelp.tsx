import { translate } from "../lib/language"
import { useId, useState } from 'react'
import { Info } from 'lucide-react'
import { Button } from '../design-system/atoms'
import { Modal } from '../design-system/molecules'

export const backupModes = {
  continuous: {
    title: 'Sauvegarde incrémentale continue',
    summary: 'Enregistre vos modifications lorsque le coffre est ouvert.',
    detail: 'Chaque version référence les blocs chiffrés dont elle a besoin. Les blocs déjà présents sont vérifiés et réutilisés. Une suppression crée une nouvelle version sans effacer les versions précédentes.',
    example: 'Vous ajoutez un document à 10 h. Il sera inclus dans la prochaine version, après préparation et connexion au stockage.',
  },
  daily: {
    title: 'Sauvegarde complète quotidienne',
    summary: 'Crée une archive autonome chaque jour à l’heure choisie.',
    detail: 'Chaque archive complète peut être restaurée seule. Si le coffre est verrouillé à l’heure prévue, la copie est préparée au prochain déverrouillage.',
    example: 'À 22 h, une copie complète est créée. Vous pouvez retrouver cette version même après une suppression locale le lendemain.',
  },
  manual: {
    title: 'Sauvegarde manuelle',
    summary: 'Crée une archive complète à votre demande.',
    detail: 'Dans Gérer, choisissez Sauvegarder maintenant et donnez un nom à l’archive. Pour une copie sur cet appareil, utilisez Créer une sauvegarde dans la section locale.',
    example: 'Avant une opération importante, créez une archive nommée « Avant migration ».',
  },
}

export function BackupModeChoice({ mode, checked, disabled, onChange }: {
  mode: 'continuous' | 'daily'; checked: boolean; disabled: boolean; onChange: (checked: boolean) => void
}) {
  const [expanded, setExpanded] = useState(false)
  const detailId = useId()
  const content = backupModes[mode]
  return <div className="backup-mode-choice">
    <div className="workspace-actions backup-option-heading">
      <label className="workspace-choice"><input type="checkbox" checked={checked} disabled={disabled} onChange={event => onChange(event.target.checked)} /> {translate(content.title)}</label>
      <Button variant="ghost" className="ui-button-square" icon={Info} aria-label={translate("En savoir plus sur {0}", translate(content.title).toLowerCase())} title={translate("En savoir plus sur {0}", translate(content.title).toLowerCase())} aria-expanded={expanded} aria-controls={detailId} onClick={() => setExpanded(!expanded)} />
    </div>
    <p className="workspace-label">{translate(content.summary)}</p>
    <div id={detailId} hidden={!expanded} className="backup-help-note">
      <p>{translate(content.detail)}</p>
      <p>{translate(content.example)}</p>
    </div>
  </div>
}

export function BackupHelp({ open, onClose }: { open: boolean; onClose: () => void }) {
  return <Modal open={open} onClose={onClose} title={translate("Aide sur les sauvegardes")} width={700}>
    <div className="workspace-stack backup-help-guide">
      <p>{translate("Choisissez ce que vous souhaitez faire avec les sauvegardes de votre coffre.")}</p>
      <details className="workspace-details backup-help-topic">
        <summary>{translate("Comprendre les types de sauvegarde")}</summary>
        <div className="workspace-stack">
          {Object.values(backupModes).map(mode => <div key={translate(mode.title)} className="backup-help-mode">
            <strong>{translate(mode.title)}</strong>
            <p>{translate(mode.detail)}</p>
            <p className="workspace-label">{translate(mode.example)}</p>
          </div>)}
          <p>{translate("Les deux modes automatiques peuvent être activés ensemble. Les données sont chiffrées sur votre appareil avant l’envoi.")}</p>
        </div>
      </details>
      <details className="workspace-details backup-help-topic">
        <summary>{translate("Configurer un fournisseur cloud")}</summary>
        <div className="workspace-stack">
          <ol>
            <li>{translate("Dans Sauvegardes, choisissez Ajouter une destination.")}</li>
            <li>{translate("Donnez un nom à la destination et sélectionnez votre fournisseur ou un dossier monté.")}</li>
            <li>{translate("Suivez les indications du fournisseur et choisissez un dossier dédié.")}</li>
            <li>{translate("Sélectionnez les modes de sauvegarde, vérifiez le récapitulatif et confirmez avec votre mot de passe maître.")}</li>
          </ol>
          <p>{translate("FluXlock enregistre la destination après validation de la connexion. Vous pouvez configurer plusieurs destinations indépendantes. Pour un service OAuth, l’autorisation de votre compte se fait dans le navigateur.")}</p>
          <p>{translate("Les connexions directes sont disponibles sur ordinateur. Sur mobile, utilisez la sauvegarde locale chiffrée et votre espace de stockage habituel pour la conserver.")}</p>
        </div>
      </details>
      <details className="workspace-details backup-help-topic">
        <summary>{translate("Activer les sauvegardes automatiques")}</summary>
        <div className="workspace-stack">
          <ol>
            <li>{translate("Choisissez Gérer sur une destination puis Modifier la configuration.")}</li>
            <li>{translate("Rejoignez l’étape Sauvegardes et activez le mode continu, quotidien, ou les deux.")}</li>
            <li>{translate("Pour le mode quotidien, choisissez une heure locale et confirmez les réglages.")}</li>
          </ol>
          <p>{translate("Le coffre doit être ouvert pour préparer de nouvelles données. Les transferts déjà préparés peuvent reprendre sous verrouillage. Aucun mot de passe maître n’est mémorisé pour l’automatisation.")}</p>
        </div>
      </details>
      <details className="workspace-details backup-help-topic">
        <summary>{translate("Restaurer une sauvegarde")}</summary>
        <div className="workspace-stack">
          <ol>
            <li>{translate("Ouvrez Voir toutes les sauvegardes et choisissez une archive locale ou distante à la date voulue.")}</li>
            <li>{translate("Pour une archive distante, sélectionnez Choisir pour restaurer et attendez le téléchargement.")}</li>
            <li>{translate("Renseignez le mot de passe maître du coffre d’origine à la date de l’archive, puis celui du coffre actuel.")}</li>
            <li>{translate("Confirmez le remplacement du coffre sélectionné.")}</li>
          </ol>
          <p className="workspace-danger">{translate("Pour récupérer un seul document, restaurez dans un coffre distinct afin de conserver les données actuelles de votre coffre de travail.")}</p>
          <p>{translate("Une archive complète est autonome. Une version incrémentale exige son manifeste et les blocs associés, récupérés automatiquement depuis le dépôt configuré.")}</p>
        </div>
      </details>
      <details className="workspace-details backup-help-topic">
        <summary>{translate("Récupérer un coffre sur un nouvel appareil")}</summary>
        <div className="workspace-stack">
          <ol>
            <li>{translate("Créez un coffre de récupération et reconnectez le même compte et le même dossier distant.")}</li>
            <li>{translate("Dans Gérer, choisissez Récupérer un ancien coffre.")}</li>
            <li>{translate("Saisissez le mot de passe maître d’origine pour rechercher les archives et sélectionner la version à récupérer.")}</li>
            <li>{translate("Suivez la confirmation de restauration.")}</li>
          </ol>
          <p>{translate("Si vous disposez du fichier complet .svbackup, vous pouvez aussi l’ouvrir depuis les sauvegardes locales. Conservez le mot de passe d’origine et l’accès au stockage pour récupérer vos données.")}</p>
        </div>
      </details>
    </div>
  </Modal>
}
