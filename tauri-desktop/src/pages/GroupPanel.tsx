import { translate } from "../lib/language"
import { VisualCode, VisualScanner } from './VisualCode'
import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button, Input } from '../design-system/atoms'
import { groups, transfer, type VisualGroup, type GroupAction, type GroupMember } from '../lib/vault-service'

const roles: Record<string, string> = { creator: 'Créateur · Administrateur', admin: 'Administrateur', member: 'Membre', revoked: 'Non autorisé / révoqué', legacy: 'Membre du groupe existant' }
function Identity({ member }: { member: GroupMember }) {
  return <div className="workspace-row-copy"><strong>{member.name}</strong><span>{translate(roles[member.role] || member.role)}</span>
    <details><summary>{translate("Identité cryptographique")}</summary><code style={{ overflowWrap: 'anywhere' }}>{member.key}</code></details></div>
}
export function GroupPanel({ active, disabled }: { active: boolean; disabled: boolean }) {
  const [showQr, setShowQr] = useState(false), [scanning, setScanning] = useState(false)
  useEffect(() => { if (!active || disabled) setScanning(false) }, [active, disabled])
  const client = useQueryClient()
  const status = useQuery({ queryKey: ['group-status'], queryFn: groups.status, enabled: active, refetchInterval: active ? 2000 : false })
  const devices = useQuery({ queryKey: ['sync-settings'], queryFn: transfer.getSyncSettings, enabled: active })
  const [target, setTarget] = useState(''), [peer, setPeer] = useState(''), [creator, setCreator] = useState('')
  const invalid = !!target.trim() && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(target.trim())
  const action = useMutation({ mutationFn: groups.action, onSuccess: () => {
    void client.invalidateQueries({ queryKey: ['group-status'] }); void client.invalidateQueries({ queryKey: ['content-sync'] })
  } })
  const send = (value: GroupAction) => action.mutate(value)
  const data = status.data
  if (!data) return <section className="workspace-panel"><h2>{translate("Groupe")}</h2>{status.isError ? <p role="alert">{String(status.error)}</p> : <p role="status">{translate("Chargement du groupe…")}</p>}</section>
  const busy = disabled || action.isPending
  const ownAdmin = data.role === 'creator' || data.role === 'admin'
  return <section className="workspace-panel workspace-stack" aria-labelledby="group-title">
    <h2 id="group-title">{translate("Groupe")}</h2>
    <p>{translate("Identifiant public :") + " "}<code style={{ overflowWrap: 'anywhere' }}>{data.group}</code></p>
    <div><Button variant="secondary" onClick={() => setShowQr(!showQr)}>{showQr ? translate("Masquer le QR du groupe") : translate("Afficher l’identifiant en QR")}</Button></div>
    {showQr && <VisualCode id={data.group} code={data.group} group active={active && !disabled} />}
    {data.governed ? <p>{translate("Votre rôle :") + " "}<strong>{translate(roles[data.role] || data.role)}</strong>{translate(". Seul le créateur nomme les administrateurs ; les administrateurs acceptent les membres.")}</p>
      : <p>{translate("Le groupe ne possède pas encore d’administration vérifiée. Créez un groupe neuf ou faites approuver la désignation du créateur par les appareils du groupe existant.")}</p>}
    {!data.governed && !data.migration && <>
      {data.can_create && <Button disabled={busy} onClick={() => send({ type: 'create' })}>{translate("Créer un groupe")}</Button>}
      <details className="workspace-details"><summary>{translate("Désigner le créateur du groupe existant")}</summary>
        <p>{translate("Vérifiez tous les appareils recensés. Chacun doit approuver la même désignation dans les cinq minutes, coffre déverrouillé. Les appareils inconnus ou hors ligne doivent être recensés avant de confirmer. Les anciennes versions ne pourront plus ouvrir ce journal administré ; conservez une sauvegarde chiffrée avant migration.")}</p>
        <label>{translate("Appareil créateur")}<select value={creator} onChange={e => setCreator(e.target.value)} disabled={busy}><option value="">{translate("Choisir un appareil membre")}</option>{data.members.map(m => <option key={m.key} value={m.key}>{m.name}{m.key === data.own_key ? translate(" (cet appareil)") : ''}</option>)}</select></label>
        <Button disabled={busy || !creator} onClick={() => send({ type: 'propose_creator', creator })}>{translate("Proposer cette désignation")}</Button>
      </details>
    </>}
    {data.migration && <div className="workspace-stack"><h3>{translate("Désignation à approuver")}</h3>
      <p>{translate("Créateur proposé :") + " "}{data.migration.members.find(m => m.key === data.migration!.creator)?.name}. {data.migration.approved.length}/{data.migration.members.length}{" " + translate("accords ;") + " "}{data.migration.expires_in}{" " + translate("s restantes.")}</p>
      <ul className="workspace-list">{data.migration.members.map(m => <li key={m.key} className="workspace-row"><Identity member={m} /><span>{data.migration!.approved.includes(m.key) ? translate("Approuvé") : translate("Accord attendu")}</span></li>)}</ul>
      <Button disabled={busy || data.migration.own_approved} onClick={() => send({ type: 'approve_creator' })}>{translate("Valider le créateur et tous les appareils recensés")}</Button>
      <Button variant="secondary" disabled={busy} onClick={() => send({ type: 'cancel' })}>{translate("Annuler la désignation")}</Button>
    </div>}
    {!data.governed && data.can_create && !data.join && <details className="workspace-details"><summary>{translate("Rejoindre un autre groupe")}</summary>
      <div><Button id="qr-group-trigger" variant="secondary" disabled={busy} onClick={() => setScanning(true)}>{translate("Scanner l’identifiant du groupe")}</Button></div>
      {scanning && <VisualScanner operation="group_join" active={active && !disabled} onRead={() => {}} onGroup={(group: VisualGroup) => { setTarget(group.group); setScanning(false) }} onCancel={() => { setScanning(false); requestAnimationFrame(() => document.getElementById('qr-group-trigger')?.focus()) }} />}
      <form className="workspace-stack" onSubmit={e => { e.preventDefault(); if (target.trim() && peer && !invalid) send({ type: 'request_join', group: target.trim(), peer }) }}>
        <Input label={translate("Identifiant public du groupe à rejoindre")} value={target} onChange={e => setTarget(e.target.value)} maxLength={36} disabled={busy}
          autoComplete="off" autoCapitalize="none" spellCheck={false} required
          hint={translate("Exemple : 11111111-1111-4111-8111-111111111111. L’identifiant n’accorde aucun droit ; un administrateur doit accepter votre demande.")}
          error={invalid ? translate("Identifiant de groupe invalide : copiez l’identifiant public de l’autre appareil.") : undefined} />
        <label>{translate("Appareil administrateur appairé")}<select value={peer} onChange={e => setPeer(e.target.value)} disabled={busy} required><option value="">{translate("Choisir un appareil")}</option>{devices.data?.devices.map(d => <option value={d.verifying_key} key={d.verifying_key}>{d.name}</option>)}</select></label>
        <p>{translate("Cette demande porte sur l’adhésion au groupe. Le contenu du coffre ne sera échangé qu’après une autorisation distincte.")}</p>
        <Button type="submit" disabled={busy || invalid || !target.trim() || !peer}>{translate("Demander l’adhésion")}</Button>
      </form>
    </details>}
    {data.join && <div className="workspace-stack" role="status">
      <p>{translate("Adhésion au groupe") + " "}<code style={{ overflowWrap: 'anywhere' }}>{data.join.group}</code> via {data.join.name}.</p>
      {data.join.phase === 'waiting' && <p>{translate("Approbation d’un administrateur attendue ·") + " "}{data.join.expires_in} s.</p>}
      {data.join.phase === 'denied' && <p>{translate("Demande refusée : vérifiez le groupe et l’appareil administrateur, puis recommencez.")}</p>}
      {data.join.phase === 'expired' && <p>{translate("Demande expirée. Annulez puis recommencez.")}</p>}
      {data.join.phase === 'approved' && <><p>{translate("L’administrateur a accepté. Vérifiez le groupe et l’identité du créateur avant de confirmer. Aucun contenu ne sera autorisé automatiquement.")}</p><code style={{ overflowWrap: 'anywhere' }}>{data.join.creator}</code><Button disabled={busy} onClick={() => send({ type: 'accept_join' })}>{translate("Confirmer l’adhésion à ce groupe")}</Button></>}
      <Button variant="secondary" disabled={busy} onClick={() => send({ type: 'cancel' })}>{translate("Annuler la demande")}</Button>
    </div>}
    {data.governed && <><h3>{translate("Membres du groupe")}</h3><ul className="workspace-list">{data.members.map(m => <li className="workspace-row" key={m.key}><Identity member={m} />
      {data.role === 'creator' && m.key !== data.own_key && m.role !== 'revoked' && <div className="workspace-actions">
        <Button variant="secondary" disabled={busy} onClick={() => {
          if (m.role !== 'admin' || confirm(translate("Retirer ce rôle arrêtera aussi les autorisations des admissions qui en dépendent, jusqu’à leur réadmission. Continuer ?"))) send({ type: 'set_admin', peer: m.key, admin: m.role !== 'admin' })
        }}>{m.role === 'admin' ? translate("Retirer le rôle admin") : translate("Nommer administrateur")}</Button>
        <Button variant="secondary" disabled={busy} onClick={() => { if (confirm(translate("Révoquer {0} ? Les données déjà reçues restent conservées. La révocation sera appliquée aux échanges après propagation.", m.name))) send({ type: 'revoke', peer: m.key }) }}>{translate("Révoquer le membre")}</Button>
      </div>}
    </li>)}</ul></>}
    {ownAdmin && data.incoming.map(r => <article className="workspace-stack" key={r.peer}><h3>{translate("Demande d’adhésion de") + " "}{r.name}</h3><code style={{ overflowWrap: 'anywhere' }}>{r.peer}</code><p>{translate("Ajout comme membre du groupe courant, sans rôle administrateur ni autorisation automatique du contenu ·") + " "}{r.expires_in} s.</p><div className="workspace-actions"><Button disabled={busy} onClick={() => send({ type: 'decide_join', peer: r.peer, accept: true })}>{translate("Accepter ce membre")}</Button><Button variant="secondary" disabled={busy} onClick={() => send({ type: 'decide_join', peer: r.peer, accept: false })}>{translate("Refuser ce membre")}</Button></div></article>)}

    {data.notice && <p role="status">{data.notice}</p>}
    {action.isError && <p role="alert" className="workspace-error">{String(action.error)}</p>}
  </section>
}
