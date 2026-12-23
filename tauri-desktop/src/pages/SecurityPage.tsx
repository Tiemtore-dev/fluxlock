import { translate, locale } from "../lib/language"
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { AlertTriangle, Activity, RefreshCw } from 'lucide-react'
import { WorkspacePage } from '../design-system/layouts'
import { Button, Badge, Spinner } from '../design-system/atoms'
import { security } from '../lib/vault-service'

const eventLabels: Record<string, string> = {
  anomaly: 'Anomalie détectée',
  login: 'Connexion',
  file_access: 'Accès à un fichier',
}

const severityLabels: Record<string, string> = {
  critical: 'Critique',
  warning: 'Avertissement',
  info: 'Information',
}

export default function SecurityPage() {
  const [showAlerts, setShowAlerts] = useState(false)
  const query = useQuery({ queryKey: ['securityEvents'], queryFn: security.getEvents, refetchInterval: 30_000 })
  const events = query.data ?? []
  const anomalies = events.filter((event) => event.event_type === 'anomaly' || event.severity === 'critical' || event.severity === 'warning')
  const visibleEvents = showAlerts ? anomalies : events

  return (
    <WorkspacePage title={translate("Journal de sécurité")} description={translate("Consultez les événements et les alertes enregistrés sur cet appareil.")}
      actions={<>
        <Link className="workspace-link" to="/system-security">{translate("Protection du coffre")}</Link>
        <Button variant="secondary" icon={RefreshCw} loading={query.isRefetching} onClick={() => void query.refetch()}>{translate("Actualiser")}</Button>
      </>}>
      <section className="workspace-panel workspace-stack collection-panel" aria-labelledby="security-events">
        <h2 id="security-events">{translate("Événements récents")}</h2>
        <div className="workspace-segments" role="group" aria-label={translate("Type d’événement")}>
          <button type="button" aria-pressed={!showAlerts} onClick={() => setShowAlerts(false)}>{translate("Tous les événements")}</button>
          <button type="button" aria-pressed={showAlerts} onClick={() => setShowAlerts(true)}>{translate("Alertes (")}{anomalies.length})</button>
        </div>
        {query.isPending ? <p className="workspace-label" role="status"><Spinner size={18} />{" " + translate("Chargement…")}</p> : query.isError ? (
          <p className="workspace-error" role="alert">{translate("Impossible de lire le journal.")}</p>
        ) : !visibleEvents.length ? (
          <p className="workspace-empty">{showAlerts ? translate("Aucune alerte enregistrée.") : translate("Aucun événement enregistré.")}</p>
        ) : (
          <ol className="workspace-list security-timeline">{visibleEvents.slice(0, 20).map((event) => (
            <li key={event.id} className="workspace-row">
              <span className="workspace-icon" aria-hidden="true">{event.event_type === 'anomaly' ? <AlertTriangle size={18} /> : <Activity size={18} />}</span>
              <div className="workspace-row-copy">
                <strong>{translate(eventLabels[event.event_type] ?? event.event_type)}</strong>
                <span>{translate(event.description)}</span>
                <span><time dateTime={event.timestamp}>{new Date(event.timestamp).toLocaleString(locale())}</time>{event.ip_address && ` · ${event.ip_address}`}</span>
              </div>
              {event.severity && <Badge variant={event.severity === 'critical' ? 'danger' : event.severity === 'warning' ? 'warning' : 'info'}>
                {translate(severityLabels[event.severity] ?? event.severity)}
              </Badge>}
            </li>
          ))}</ol>
        )}
        {visibleEvents.length > 20 && <p className="workspace-label">{translate("Les 20 derniers événements de cette vue sont affichés.")}</p>}
      </section>
    </WorkspacePage>
  )
}
