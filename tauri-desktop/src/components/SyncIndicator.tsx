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
  if (!activity.running) return activity.error || (activity.recent_success ? 'Échange terminé' : '')
  const counts = `${activity.sent} envoyées · ${activity.received} reçues · ${activity.applied} appliquées`
  const bytes = activity.bytes_sent + activity.bytes_received
  const volume = bytes ? ` · ${(bytes / 1024).toLocaleString('fr-FR', { maximumFractionDigits: 0 })} Ko transférés` : ''
  const waiting = activity.unchanged_secs >= 15 ? ` · Sans nouvelle progression depuis ${activity.unchanged_secs} s` : ''
  return `${phases[activity.phase]} · ${counts}${volume}${waiting}`
}
export function SyncIndicator() {
  const activity = useSyncActivity()
  const data = activity.data
  if (!data || activity.isError || (!data.running && !data.error && !data.recent_success)) return null
  const label = data.running ? 'Synchronisation en cours' : data.error ? 'Synchronisation interrompue' : 'Échange terminé'
  return <Link to="/transfer" className={`sync-indicator${data.error ? ' sync-indicator-error' : ''}`} title={syncDetail(data)} aria-label={`${label}. ${syncDetail(data)}`}>
    {data.running ? <span className="sync-ring" role="progressbar" aria-label="Synchronisation en cours" /> : data.error ? <AlertCircle size={16} aria-hidden="true" /> : <Check size={16} aria-hidden="true" />}
    <span>{label}</span>
  </Link>
}
