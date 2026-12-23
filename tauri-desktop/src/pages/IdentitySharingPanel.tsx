import { translate } from "../lib/language"
import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { open, save } from '@tauri-apps/plugin-dialog'
import { Button } from '../design-system/atoms'
import { useClipboard } from '../hooks/useClipboard'
import { captureVaultContext, invoke } from '../lib/vault-context'
import { hasAndroidStorage, saveFileToPublic } from '../lib/public-storage'
import { identitySharing, type IdentityAction, type SharingIdentity, type SharingSender, type ShareItemKind, type ShareSelection } from '../lib/vault-service'

const statusText = {
  active: 'Active', verified: 'Vérifié', unverified: 'Non vérifié', retired: 'Ancienne clé', revoked: 'Révoqué',
}
const trustText = {
  verified: 'Contact vérifié', unverified: 'Contact non vérifié', unknown: 'Expéditeur inconnu',
  retired: 'Ancienne clé du contact', revoked: 'Expéditeur révoqué',
}
const itemKinds: Record<ShareItemKind, string> = {
  passwords: 'Mots de passe',
  password_totp: 'OTP liés',
  totp_entries: 'Authentificateurs OTP',
  secure_files: 'Fichiers',
  secure_notes: 'Notes',
  payment_cards: 'Cartes bancaires',
  autofill_profiles: 'Profils',
  identity_documents: 'Documents d’identité',
  secure_keys: 'Clés cryptographiques',
  passkeys: 'Passkeys réplicables',
}
const sameItem = (a: ShareSelection, b: ShareSelection) => a.kind === b.kind && a.id === b.id

export default function IdentitySharingPanel() {
  const client = useQueryClient()
  const copy = useClipboard()
  const identities = useQuery({ queryKey: ['sharingIdentities'], queryFn: identitySharing.list })
  const catalogue = useQuery({ queryKey: ['selectiveShareItems'], queryFn: identitySharing.items })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [alias, setAlias] = useState('')
  const [card, setCard] = useState('')
  const [replacement, setReplacement] = useState('')
  const [replacementCard, setReplacementCard] = useState('')
  const [verification, setVerification] = useState('')
  const [fingerprint, setFingerprint] = useState('')
  const [selected, setSelected] = useState<ShareSelection[]>([])
  const [category, setCategory] = useState<ShareItemKind | 'all'>('all')
  const [search, setSearch] = useState('')
  const [importDetails, setImportDetails] = useState<string[]>([])
  const [mode, setMode] = useState<'identity' | 'token'>('identity')
  const [recipients, setRecipients] = useState<string[]>([])
  const [token, setToken] = useState('')
  const [input, setInput] = useState('')
  const [sender, setSender] = useState<SharingSender | null>(null)
  const [receiveToken, setReceiveToken] = useState('')
  const [acceptUnknown, setAcceptUnknown] = useState(false)
  const records = identities.data ?? []
  const own = records.filter(r => r.own)
  const contacts = records.filter(r => !r.own)
  const active = own.find(r => r.status === 'active')
  const verified = contacts.filter(r => r.status === 'verified')
  const items = catalogue.data ?? []
  const selectionValid = selected.every(choice => items.some(item => sameItem(choice, item) && item.available))
  const term = search.trim().toLocaleLowerCase()
  const visible = items.filter(item => (category === 'all' || item.kind === category) && item.title.toLocaleLowerCase().includes(term))
  const canSend = active && selected.length > 0 && selectionValid && (mode === 'token' || recipients.length > 0)
  const directFile = selected.length === 1 && selected[0].kind === 'secure_files'

  const run = async (action: () => Promise<void>) => {
    const ensureCurrent = captureVaultContext()
    setBusy(true); setError(''); setNotice(''); setImportDetails([])
    try { await action(); ensureCurrent() }
    catch (e) { setError(String(e)) }
    finally { setBusy(false) }
  }
  const change = (action: IdentityAction) => run(async () => {
    const updated = await identitySharing.change(action)
    client.setQueryData(['sharingIdentities'], updated)
    setVerification(''); setFingerprint(''); setReplacement(''); setReplacementCard(''); setCard(''); setAlias('')
    setRecipients(previous => previous.filter(id => updated.some(r => r.id === id && r.status === 'verified')))
    setNotice(translate("Carnet mis à jour."))
  })
  const startVerify = (record: SharingIdentity) => {
    setVerification(record.id); setFingerprint(''); setReplacement('')
  }
  const exportCard = (record: SharingIdentity) => run(async () => {
    const ensureCurrent = captureVaultContext()
    const output = hasAndroidStorage() ? undefined : await save({ defaultPath: 'contact.fluxcontact' })
    ensureCurrent()
    if (!output && !hasAndroidStorage()) return
    const path = await identitySharing.exportCard(record.id, output || undefined)
    ensureCurrent()
    if (hasAndroidStorage()) {
      try { saveFileToPublic(path, 'contact.fluxcontact', 'application/json') }
      finally { await invoke('cleanup_decrypted_files') }
    }
    setNotice(translate("Carte publique enregistrée."))
  })
  const chooseCard = (replace = false) => run(async () => {
    const ensureCurrent = captureVaultContext()
    const selected = await open({ multiple: false, filters: [{ name: translate("Carte de contact FluXlock"), extensions: ['fluxcontact', 'json'] }] })
    ensureCurrent()
    if (typeof selected !== 'string') return
    const text = await identitySharing.readCard(selected)
    ensureCurrent()
    if (replace) setReplacementCard(text)
    else setCard(text)
  })
  const exportPackage = (direct = false) => run(async () => {
    const ensureCurrent = captureVaultContext()
    setToken('')
    const filename = direct ? 'document.fluxshare' : 'archive.fluxshare'
    const output = hasAndroidStorage() ? undefined : await save({ defaultPath: filename })
    ensureCurrent()
    if (!output && !hasAndroidStorage()) return
    const chosen = mode === 'identity' ? recipients : []
    const result = direct
      ? await identitySharing.create(selected[0].id, chosen, mode === 'token', output || undefined)
      : await identitySharing.createArchive(selected, chosen, mode === 'token', output || undefined)
    ensureCurrent()
    if (hasAndroidStorage()) {
      try { saveFileToPublic(result.path, filename, 'application/octet-stream') }
      finally { await invoke('cleanup_decrypted_files') }
    }
    setToken(result.token ?? '')
    setNotice(direct ? translate("Fichier chiffré et signé enregistré.") : translate("Archive chiffrée et signée enregistrée. Vous pouvez la transmettre par le canal de votre choix."))
  })
  const inspectPackage = () => run(async () => {
    const ensureCurrent = captureVaultContext()
    setSender(null); setInput(''); setReceiveToken(''); setAcceptUnknown(false)
    const selected = await open({ multiple: false, filters: [{ name: translate("Partage FluXlock"), extensions: ['fluxshare'] }] })
    ensureCurrent()
    if (typeof selected !== 'string') return
    const result = await identitySharing.inspect(selected)
    ensureCurrent()
    setInput(selected); setSender(result)
  })
  const decryptPackage = () => run(async () => {
    const ensureCurrent = captureVaultContext()
    if (!sender) return
    if (sender.package_kind === 'archive') {
      const report = await identitySharing.importArchive(input, sender.fingerprint, sender.package_digest, acceptUnknown, sender.token_mode ? receiveToken : undefined)
      ensureCurrent()
      setReceiveToken(''); setSender(null); setInput('')
      setNotice(translate("Archive authentifiée. {0} élément(s) importé(s), {1} doublon(s) ignoré(s).", report.imported, report.duplicates))
      setImportDetails(report.incompatibilities)
      void client.invalidateQueries()
      return
    }
    const output = hasAndroidStorage() ? undefined : await save({ defaultPath: 'document-recu' })
    ensureCurrent()
    if (!output && !hasAndroidStorage()) return
    const path = await identitySharing.decrypt(input, output || undefined, sender.fingerprint, acceptUnknown, sender.token_mode ? receiveToken : undefined)
    ensureCurrent()
    if (hasAndroidStorage()) {
      try { saveFileToPublic(path, 'document-recu', 'application/octet-stream') }
      finally { await invoke('cleanup_decrypted_files') }
    }
    setReceiveToken(''); setSender(null); setInput('')
    setNotice(translate("Document authentifié et déchiffré."))
  })
  return <>
    <section className="workspace-panel workspace-stack" aria-labelledby="identity-sharing-heading">
      <h2 id="identity-sharing-heading">{translate("Identité cryptographique de partage")}</h2>
      {identities.isPending && <p role="status">{translate("Chargement…")}</p>}
      {identities.isError && <p role="alert">{translate("Carnet inaccessible.") + " "}<Button onClick={() => void identities.refetch()}>{translate("Réessayer")}</Button></p>}
      {identities.isSuccess && !active && <Button disabled={busy} onClick={() => void change({ action: 'generate' })}>{translate("Créer mon identité de partage")}</Button>}
      {own.map(record => <div key={record.id} className="workspace-stack">
        <strong>{translate(statusText[record.status])}</strong>
        <label>{translate("Empreinte de l'identité") + " "}<code style={{ overflowWrap: 'anywhere' }}>{record.card.body.fingerprint}</code></label>
        <div className="workspace-actions">
          {record.status === 'active' && <>
            <Button variant="secondary" disabled={busy} onClick={() => void exportCard(record)}>{translate("Exporter la carte")}</Button>
            <Button variant="ghost" disabled={busy} onClick={() => void run(async () => {
              await copy(JSON.stringify(record.card)); setNotice(translate("Carte publique copiée."))
            })}>{translate("Copier la carte")}</Button>
          </>}
          {(record.status === 'active' || (record.status === 'revoked' && !active)) && <Button variant="secondary" disabled={busy} onClick={() => {
            if (confirm(translate("Créer une nouvelle identité ? Les anciennes clés seront conservées pour vos fichiers reçus."))) void change({ action: 'rotate', id: record.id })
          }}>{translate("Renouveler mes clés")}</Button>}
          {record.status !== 'revoked' && <Button variant="ghost" disabled={busy} onClick={() => {
            if (confirm(translate("Révoquer cette identité localement ? Informez vos contacts par un canal indépendant."))) void change({ action: 'revoke', id: record.id })
          }}>{translate("Révoquer")}</Button>}
        </div>
      </div>)}
      <h3>{translate("Carnet de contacts")}</h3>
      <p>{translate("Comparez l'empreinte complète avec votre contact par téléphone ou en personne. La signature de sa carte seule ne confirme pas son identité réelle.")}</p>
      <label className="workspace-field">{translate("Nom du contact")}<input value={alias} onChange={e => setAlias(e.target.value)} maxLength={128} disabled={busy} /></label>
      <label className="workspace-field">{translate("Carte publique (JSON)")}<textarea value={card} onChange={e => setCard(e.target.value)} maxLength={16384} rows={3} disabled={busy} /></label>
      <Button variant="secondary" disabled={busy} onClick={() => void chooseCard()}>{translate("Sélectionner une carte")}</Button>
      <Button variant="secondary" disabled={busy || !alias.trim() || !card.trim()} onClick={() => void change({ action: 'import', alias, card })}>{translate("Importer la carte")}</Button>
      {contacts.map(record => <div key={record.id} className="workspace-stack">
        <strong>{record.alias} · {translate(statusText[record.status])}</strong>
        <code style={{ overflowWrap: 'anywhere' }}>{record.card.body.fingerprint}</code>
        <div className="workspace-actions">
          {record.status === 'unverified' && <Button variant="secondary" disabled={busy} onClick={() => startVerify(record)}>{translate("Vérifier l'empreinte")}</Button>}
          {record.status !== 'retired' && <Button variant="secondary" disabled={busy} onClick={() => { setReplacement(record.id); setVerification(''); setFingerprint(''); setReplacementCard('') }}>{translate("Changer la clé")}</Button>}
          {record.status !== 'revoked' && <Button variant="ghost" disabled={busy} onClick={() => {
            if (confirm(translate("Révoquer cette clé de contact localement ?"))) void change({ action: 'revoke', id: record.id })
          }}>{translate("Révoquer")}</Button>}
        </div>
        {verification === record.id && <div className="workspace-stack">
          <label className="workspace-field">{translate("Empreinte communiquée par le contact via un canal indépendant")}<input value={fingerprint} onChange={e => setFingerprint(e.target.value)} maxLength={64} /></label>
          <Button disabled={busy || fingerprint.length !== 64} onClick={() => void change({ action: 'verify', id: record.id, fingerprint })}>{translate("Confirmer l'identité")}</Button>
        </div>}
        {replacement === record.id && <div className="workspace-stack">
          <label className="workspace-field">{translate("Nouvelle carte (JSON)")}<textarea value={replacementCard} onChange={e => setReplacementCard(e.target.value)} rows={3} maxLength={16384} /></label>
          <label className="workspace-field">{translate("Nouvelle empreinte comparée via un canal indépendant")}<input value={fingerprint} onChange={e => setFingerprint(e.target.value)} maxLength={64} /></label>
          <Button variant="secondary" disabled={busy} onClick={() => void chooseCard(true)}>{translate("Sélectionner la nouvelle carte")}</Button>
          <Button disabled={busy || !replacementCard || fingerprint.length !== 64} onClick={() => void change({ action: 'replace', id: record.id, card: replacementCard, fingerprint })}>{translate("Confirmer le changement de clé")}</Button>
        </div>}
      </div>)}
      <p className="workspace-label">{translate("Les révocations sont locales. Un fichier déjà reçu reste accessible à son destinataire.")}</p>
    </section>
    <section className="workspace-panel workspace-stack" aria-labelledby="send-sharing-heading">
      <h2 id="send-sharing-heading">{translate("Créer un partage")}</h2>
      <h3>{translate("Éléments de l’archive")}</h3>
      <div className="workspace-actions">
        <label className="workspace-field">{translate("Type de fiche")}<select value={category} disabled={busy} onChange={e => setCategory(e.target.value as ShareItemKind | 'all')}>
            <option value="all">{translate("Tous les types")}</option>
            {Object.entries(itemKinds).map(([kind, label]) => <option key={kind} value={kind}>{translate(label)}</option>)}
          </select>
        </label>
        <label className="workspace-field">{translate("Rechercher un élément")}<input value={search} disabled={busy} onChange={e => setSearch(e.target.value)} placeholder={translate("Nom de la fiche")} />
        </label>
      </div>
      <p className="workspace-label" aria-live="polite">{selected.length}{" " + translate("élément(s) sélectionné(s)")}</p>
      {catalogue.isPending && <p role="status">{translate("Chargement du coffre…")}</p>}
      {catalogue.isError && <p role="alert">{translate("Impossible de charger les éléments.") + " "}<Button variant="secondary" onClick={() => void catalogue.refetch()}>{translate("Réessayer")}</Button></p>}
      {catalogue.isSuccess && visible.length === 0 && <p>{translate("Aucun élément correspondant.")}</p>}
      <div style={{ maxHeight: 380, overflowY: 'auto', minWidth: 0 }}>
        {Object.entries(itemKinds).map(([kind, heading]) => {
          const group = visible.filter(item => item.kind === kind)
          if (!group.length) return null
          return <fieldset className="workspace-stack" key={kind} style={{ minWidth: 0, marginBottom: 16 }}>
            <legend>{translate(heading)}</legend>
            {group.map(item => <label key={item.kind + ':' + item.id} className="workspace-row" style={{ overflowWrap: 'anywhere' }}>
              <input type="checkbox" checked={selected.some(choice => sameItem(choice, item))} disabled={busy || !item.available}
                onChange={e => setSelected(previous => e.target.checked ? [...previous, { kind: item.kind, id: item.id }] : previous.filter(choice => !sameItem(choice, item)))} />
              <span className="workspace-row-copy"><strong>{item.title}</strong>{item.reason && <small>{item.reason}</small>}</span>
            </label>)}
          </fieldset>
        })}
      </div>
      <div className="workspace-actions">
        <Button variant="secondary" disabled={busy || !visible.some(item => item.available && !selected.some(choice => sameItem(choice, item)))} onClick={() => {
          setSelected(previous => [...previous, ...visible.filter(item => item.available && !previous.some(choice => sameItem(choice, item))).map(item => ({ kind: item.kind, id: item.id }))])
        }}>{translate("Sélectionner les éléments affichés")}</Button>
        <Button variant="ghost" disabled={busy || !selected.length} onClick={() => setSelected([])}>{translate("Effacer la sélection")}</Button>
      </div>
      {!selectionValid && <p role="alert">{translate("La sélection contient une fiche devenue indisponible. Effacez-la et sélectionnez de nouveau vos éléments.")}</p>}
      <p className="workspace-label">{translate("Les OTP liés et les pièces jointes sont inclus lorsque vous les sélectionnez. Un OTP partagé permet de générer les futurs codes.")}</p>
      <h3>{translate("Destinataires")}</h3>
      <div className="workspace-segments" role="group" aria-label={translate("Mode de partage")}>
        <button type="button" aria-pressed={mode === 'identity'} onClick={() => { setMode('identity'); setToken('') }}>{translate("Identité cryptographique")}</button>
        <button type="button" aria-pressed={mode === 'token'} onClick={() => { setMode('token'); setToken('') }}>Token</button>
      </div>
      {mode === 'identity' ? <fieldset>
        <legend>{translate("Destinataires vérifiés")}</legend>
        {verified.map(record => <label key={record.id} style={{ display: 'block' }}>
          <input type="checkbox" checked={recipients.includes(record.id)} disabled={busy} onChange={e => setRecipients(previous => e.target.checked ? [...previous, record.id] : previous.filter(id => id !== record.id))} /> {record.alias}
        </label>)}
        {!verified.length && <p>{translate("Importez puis vérifiez une carte de contact.")}</p>}
      </fieldset> : <p>{translate("Transmettez le token secret par un canal indépendant du fichier.")}</p>}
      <Button disabled={busy || !canSend} onClick={() => void exportPackage()}>{translate("Créer l’archive de partage")}</Button>
      {directFile && <Button variant="secondary" disabled={busy || !canSend} onClick={() => void exportPackage(true)}>{translate("Partager le fichier seul")}</Button>}
      {!!token && <div className="workspace-stack">
        <p>{translate("Token secret généré. Copiez-le avant de quitter cette page.")}</p>
        <Button variant="secondary" onClick={() => void run(async () => { await copy(token); setNotice(translate("Token copié.")); })}>{translate("Copier le token")}</Button>
        <Button variant="ghost" onClick={() => setToken('')}>{translate("Masquer et effacer le token")}</Button>
      </div>}
    </section>
    <section className="workspace-panel workspace-stack" aria-labelledby="receive-sharing-heading">
      <h2 id="receive-sharing-heading">{translate("Recevoir un partage")}</h2>
      <Button variant="secondary" disabled={busy} onClick={() => void inspectPackage()}>{translate("Sélectionner un fichier partagé")}</Button>
      {sender && <>
        <strong>{translate(trustText[sender.trust])}{sender.alias ? ' · ' + sender.alias : ''}</strong>
        <code style={{ overflowWrap: 'anywhere' }}>{sender.fingerprint}</code>
        <p>{translate("Signature cryptographique valide.") + " "}{sender.package_kind === 'archive' ? translate("Archive à importer dans le coffre.") : translate("Fichier à enregistrer.")}</p>
        {sender.trust !== 'verified' && sender.trust !== 'revoked' && <label>
          <input type="checkbox" checked={acceptUnknown} onChange={e => setAcceptUnknown(e.target.checked)} />{" " + translate("J'accepte d'ouvrir un document dont l'expéditeur n'est pas vérifié.")}</label>}
        {sender.token_mode && <label className="workspace-field">{translate("Token secret")}<input type="password" autoComplete="off" value={receiveToken} onChange={e => setReceiveToken(e.target.value)} maxLength={44} /></label>}
        <Button disabled={busy || sender.trust === 'revoked' || (sender.trust !== 'verified' && !acceptUnknown) || (sender.token_mode && !receiveToken)} onClick={() => void decryptPackage()}>{sender.package_kind === 'archive' ? translate("Importer dans mon coffre") : translate("Déchiffrer et enregistrer")}</Button>
      </>}
      {error && <p role="alert" className="workspace-error">{error}</p>}
      {notice && <p role="status">{notice}</p>}
      {importDetails.length > 0 && <ul>{importDetails.map((detail, index) => <li key={index}>{detail}</li>)}</ul>}
    </section>
  </>
}
