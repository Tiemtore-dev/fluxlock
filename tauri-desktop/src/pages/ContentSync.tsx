import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button, Input } from '../design-system/atoms'
import { useRevealedSecrets } from '../hooks/useRevealedSecrets'
import { contentSync, transfer, type ContentConflict } from '../lib/vault-service'
import { useSyncActivity } from '../hooks/useSyncActivity'
import { syncDetail } from '../components/SyncIndicator'

export function ContentSync({ active, disabled }: { active: boolean; disabled: boolean }) {
  const client = useQueryClient()
  const [group, setGroup] = useState('')
  const [after, setAfter] = useState<string>()
  const activity = useSyncActivity()
  const running = !activity.isError && !!activity.data?.running
  const status = useQuery({ queryKey: ['content-sync'], queryFn: contentSync.status, enabled: active, refetchInterval: active ? 5000 : false })
  const devices = useQuery({ queryKey: ['sync-settings'], queryFn: transfer.getSyncSettings, enabled: active })
  const conflicts = useQuery({ queryKey: ['content-conflicts', after], queryFn: () => contentSync.conflicts(after), enabled: active && !!status.data?.conflicts, refetchInterval: 5000 })
  const visibility = useQuery({ queryKey: ['transferVisibility'], queryFn: transfer.getVisibility, enabled: active })
  const refresh = () => { void client.invalidateQueries({ queryKey: ['content-sync'] }); void client.invalidateQueries({ queryKey: ['content-conflicts'] }) }
  const configure = useMutation({ mutationFn: ({ peer, enabled }: { peer: string; enabled: boolean }) => contentSync.configurePeer(peer, enabled, enabled ? group.trim() : undefined), onSuccess: () => { setGroup(''); refresh(); void client.invalidateQueries({ queryKey: ['transferVisibility'] }); void client.invalidateQueries({ queryKey: ['sync-settings'] }) } })
  const syncNow = useMutation({ mutationFn: contentSync.trigger, onSuccess: () => { refresh(); void activity.refetch(); void visibility.refetch() } })
  const visibilityAction = useMutation({ mutationFn: transfer.setVisibility, onSuccess: () => { void visibility.refetch() } })
  return <section className="workspace-panel workspace-stack" aria-labelledby="content-sync-title">
    <h2 id="content-sync-title">Synchronisation du coffre</h2>
    <p>Les appareils autorisés échangent le contenu quand les deux coffres sont déverrouillés et visibles sur le réseau local. Activez chaque appareil des deux côtés. Une suppression se propage : conservez aussi une sauvegarde.</p>
    {status.isError ? <p role="alert">{String(status.error)}</p> : status.data && <>
      <p>Groupe de ce coffre : <code style={{ overflowWrap: 'anywhere' }}>{status.data.space}</code></p>
      <Input label="Groupe de votre autre appareil (pour rejoindre son coffre avant la première synchronisation)" value={group} onChange={e => setGroup(e.target.value)} autoComplete="off" spellCheck={false} disabled={disabled || configure.isPending} />
      <p className="workspace-label">{status.data.versions} versions conservées · {status.data.pending} en attente d’application · {status.data.receiving} réceptions incomplètes · {status.data.conflicts} objets à examiner</p>
      <div className="workspace-actions"><Button disabled={disabled || running || status.data.peers.length === 0} loading={syncNow.isPending} onClick={() => syncNow.mutate()}>{running ? 'Synchronisation en cours' : 'Synchroniser maintenant'}</Button><Button variant="secondary" disabled={disabled || !visibility.isSuccess} loading={visibilityAction.isPending} onClick={() => visibilityAction.mutate(!visibility.data)}>{visibility.data ? 'Suspendre les échanges réseau' : 'Activer les échanges réseau'}</Button></div>
      {activity.data && (running || activity.data.error || activity.data.recent_success) && <p role="status" className={activity.data.error ? 'workspace-error' : 'workspace-label'}>{syncDetail(activity.data)}</p>}
      {!devices.data?.devices.length && <p>Appairez d’abord votre autre appareil ci-dessous.</p>}
      <ul className="workspace-list">{devices.data?.devices.map(device => {
        const peer = status.data.peers.find(p => p.key === device.verifying_key)
        return <li className="workspace-row" key={device.verifying_key}>
          <div className="workspace-row-copy"><strong>{device.name}</strong><span>{peer ? (peer.last_success ? `Dernier échange de contenu : ${new Date(peer.last_success).toLocaleString('fr-FR')}` : 'Autorisé ; en attente du premier échange') : 'Contenu non autorisé'}</span>{peer && <span>Sur cet appareil : {peer.remote_pending} versions en attente · {peer.remote_conflicts} conflits</span>}{peer?.last_error && !running && !activity.data?.error && !activity.data?.recent_success && <span role="alert" className="workspace-error">{peer.last_error}</span>}</div>
          <Button variant="secondary" disabled={disabled || configure.isPending} onClick={() => configure.mutate({ peer: device.verifying_key, enabled: !peer })}>{peer ? 'Désactiver le contenu' : 'Autoriser le contenu'}</Button>
        </li>
      })}</ul>
      {(configure.error || (!running && syncNow.error) || visibilityAction.error) && <p role="alert" className="workspace-error">{String(configure.error || (!running && syncNow.error) || visibilityAction.error)}</p>}
      {status.data.conflicts > 0 && <div className="workspace-stack"><h3>Versions à examiner</h3>
        <p>Les modifications concurrentes sont conservées. Examinez-les avant de choisir la version qui sera appliquée aux appareils. Les versions antérieures restent dans l’historique chiffré.</p>
        {conflicts.error && <p role="alert">{String(conflicts.error)}</p>}
        {conflicts.data?.map(conflict => <Conflict key={conflict.object} conflict={conflict} disabled={disabled || !active} onResolved={refresh} />)}
        <div className="workspace-actions">{after && <Button variant="secondary" onClick={() => setAfter(undefined)}>Revenir au début</Button>}{conflicts.data?.length === 64 && <Button variant="secondary" onClick={() => setAfter(conflicts.data![conflicts.data!.length - 1].object)}>Examiner les suivants</Button>}</div>
      </div>}
    </>}
  </section>
}
function Conflict({ conflict, disabled, onResolved }: { conflict: ContentConflict; disabled: boolean; onResolved: () => void }) {
  const [chosen, setChosen] = useState('')
  const revealed = useRevealedSecrets<string>()
  const [viewError, setViewError] = useState('')
  const preview = revealed.get(0)
  const view = async (reveal: boolean) => { revealed.hide(0); setViewError(''); try { await revealed.toggle(0, async () => JSON.stringify(await contentSync.version(chosen, reveal), null, 2)) } catch (error) { setViewError(String(error)) } }
  const resolve = useMutation({ mutationFn: () => contentSync.resolve(conflict.object, chosen), onSuccess: () => { revealed.hide(0); onResolved() } })
  useEffect(() => { revealed.hide(0) }, [chosen]) // secrets stay outside the query cache
  useEffect(() => { if (disabled) { revealed.hide(0) } }, [disabled])
  return <article className="workspace-stack sync-conflict">
    <p><strong>{conflict.table}</strong> · {conflict.object}<br />{conflict.reason}</p>
    {conflict.versions.map(version => <label key={version.id} className="workspace-choice"><input type="radio" name={conflict.object} checked={chosen === version.id} onChange={() => setChosen(version.id)} disabled={disabled || resolve.isPending} />{version.deleted ? 'Suppression' : 'Version enregistrée'} · {version.created_at}{version.current ? ' · version affichée sur cet appareil' : ''} · {version.id.slice(0, 8)}</label>)}
    <div className="workspace-actions"><Button variant="secondary" disabled={!chosen || disabled} onClick={() => void view(false)}>Examiner la version</Button><Button variant="secondary" disabled={!chosen || disabled} onClick={() => void view(true)}>Révéler ses secrets</Button>{preview && <Button variant="secondary" onClick={() => { revealed.hide(0) }}>Masquer</Button>}<Button disabled={!chosen || disabled || conflict.versions.length < 2} loading={resolve.isPending} onClick={() => { if (confirm('Appliquer cette version et résoudre ce conflit sur vos appareils ?')) resolve.mutate() }}>Conserver cette version</Button></div>
    {preview && <pre style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{preview}</pre>}
    {(viewError || resolve.error) && <p role="alert">{String(viewError || resolve.error)}</p>}
  </article>
}
