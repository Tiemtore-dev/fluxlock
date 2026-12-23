import { translate, locale } from "../lib/language"
import { Link } from 'react-router-dom'
import { Check, AlertCircle } from 'lucide-react'
import { useSyncActivity } from '../hooks/useSyncActivity'
import type { SyncActivity } from '../lib/vault-service'

const phases: Record<SyncActivity['phase'], string> = {
  idle: '', searching: 'Recherche de l’autre appareil', authenticating: 'Connexion sécurisée',
  preparing: 'Préparation des versions', sending: 'Envoi des versions',
  receiving: 'Réception des versions', applying: 'Application des versions reçues',
}
export function syncDetail(activity: SyncActivity) {
  if (!activity.running) return activity.error || (activity.recent_success ? translate("Échange terminé") : '')
  const counts = translate("{0} envoyées · {1} reçues · {2} appliquées", activity.sent, activity.received, activity.applied)
  const bytes = activity.bytes_sent + activity.bytes_received
  const volume = bytes ? translate(" · {0} Ko transférés", (bytes / 1024).toLocaleString(locale(), { maximumFractionDigits: 0 })) : ''
  const waiting = activity.unchanged_secs >= 15 ? translate(" · Sans nouvelle progression depuis {0} s", activity.unchanged_secs) : ''
  return `${translate(phases[activity.phase])} · ${counts}${volume}${waiting}`
}
export function SyncIndicator() {
  const activity = useSyncActivity()
  const data = activity.data
  if (!data || activity.isError || (!data.running && !data.error && !data.recent_success)) return null
  const label = data.running ? translate("Synchronisation en cours") : data.error ? translate("Synchronisation interrompue") : translate("Échange terminé")
  return <Link to="/transfer" className={`sync-indicator${data.error ? ' sync-indicator-error' : ''}`} title={syncDetail(data)} aria-label={`${label}. ${syncDetail(data)}`}>
    {data.running ? <span className="sync-ring" role="progressbar" aria-label={translate("Synchronisation en cours")} /> : data.error ? <AlertCircle size={16} aria-hidden="true" /> : <Check size={16} aria-hidden="true" />}
    <span>{label}</span>
  </Link>
}
