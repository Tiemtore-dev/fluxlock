import { translate, locale } from "../lib/language"
import { useEffect, useId, useState, type FormEvent } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowRight, Check, Download, Files, KeyRound, Send, Smartphone, FileText } from 'lucide-react'
import { WorkspacePage } from '../design-system/layouts'
import { Button, Input, Spinner } from '../design-system/atoms'
import {
  transfer, passwords, files, notes, isolationMode, type TransferOffer, type TransferConnection,
} from '../lib/vault-service'
import { TransferDevices } from './TransferDevices'
import { VisualCode, VisualScanner } from './VisualCode'
import { visual, type VisualTicket } from '../lib/vault-service'

function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : String(error)
}

function sizeLabel(size: number) {
  return size >= 1024 * 1024 * 1024 ? translate("{0} Gio", (size / (1024 * 1024 * 1024)).toLocaleString(locale(), { maximumFractionDigits: 2 }))
    : size >= 1024 * 1024 ? translate("{0} Mio", (size / (1024 * 1024)).toLocaleString(locale(), { maximumFractionDigits: 1 }))
    : size >= 1024 ? translate("{0} Kio", Math.round(size / 1024)) : translate("{0} octets", size)
}

function invalidateVault(client: ReturnType<typeof useQueryClient>) {
  void client.invalidateQueries({ queryKey: ['passwords'] })
  void client.invalidateQueries({ queryKey: ['secureFiles'] })
  void client.invalidateQueries({ queryKey: ['notes'] })
}

function Confirmation({
  number, peer, direction, pending, onConfirm, onReject, children,
}: {
  number: string
  peer?: string
  direction: 'envoyer' | 'recevoir'
  pending: boolean
  onConfirm: () => void
  onReject: () => void
  children?: React.ReactNode
}) {
  const headingId = useId()
  return (
    <section className="workspace-panel workspace-stack" aria-labelledby={headingId}>
      <h2 id={headingId}>{translate("Comparer le code de vérification")}</h2>
      {peer && <p className="workspace-label">{translate("Appareil distant ·") + " "}{peer}</p>}
      <p>{translate("Comparez la valeur affichée avec celle de l’autre appareil. Si les valeurs diffèrent, refusez le transfert.")}</p>
      <output className="verification-code">{number}</output>
      {children}
      <div className="workspace-actions">
        <Button icon={Check} loading={pending} disabled={!number} onClick={onConfirm}>{translate("Confirmer et") + " "}{direction}
        </Button>
        <Button variant="secondary" disabled={pending} onClick={onReject}>{translate("Refuser")}</Button>
      </div>
    </section>
  )
}

function TransferOutcome({ success, onReset, receive, error }: {
  success: boolean
  onReset: () => void
  receive?: boolean
  error?: string
}) {
  return (
    <section className="workspace-panel workspace-stack" role={success ? 'status' : 'alert'}>
      <h2>{success ? (receive ? translate("Données reçues") : translate("Données envoyées")) : translate("Transfert interrompu")}</h2>
      {error && <p>{error}</p>}
      <div><Button variant="secondary" onClick={onReset}>{success ? translate("Nouveau transfert") : translate("Recommencer")}</Button></div>
    </section>
  )
}

type Kind = 'passwords' | 'files' | 'notes'

function SendTransfer({ disabled, active }: { disabled: boolean; active: boolean }) {
  const client = useQueryClient()
  const [kind, setKind] = useState<Kind>('passwords')
  const [selected, setSelected] = useState<number[]>([])
  const [offer, setOffer] = useState<TransferOffer>()
  const [complete, setComplete] = useState(false)
  const [error, setError] = useState('')
  const [crossNetwork, setCrossNetwork] = useState(false)
  const passwordItems = useQuery({ queryKey: ['passwords'], queryFn: passwords.list, enabled: kind === 'passwords' })
  const fileItems = useQuery({ queryKey: ['secureFiles'], queryFn: files.list, enabled: kind === 'files' })
  const [noteOffset, setNoteOffset] = useState(0)
  const noteItems = useQuery({ queryKey: ['notes', 'transfer', noteOffset], queryFn: () => notes.list('', noteOffset, 100), enabled: kind === 'notes' })
  const query = kind === 'passwords' ? passwordItems : kind === 'files' ? fileItems : noteItems
  const items = kind === 'passwords'
    ? (passwordItems.data ?? []).map((item) => ({ id: item.id, name: item.title, detail: item.username, allowed: true }))
    : kind === 'notes' ? (noteItems.data?.items ?? []).map((item) => ({
      id: item.id, name: item.title, detail: item.has_attachment ? translate("Avec pièce jointe") : translate("Texte"), allowed: true,
    })) : (fileItems.data ?? []).map((item) => ({
      id: item.id, name: item.filename, detail: sizeLabel(item.file_size), allowed: true,
    }))
  const availableSelection = selected.filter((id) => items.some((item) => item.id === id && item.allowed))

  const status = useQuery({
    queryKey: ['transfer-status', offer?.transfer_id],
    queryFn: () => transfer.getStatus(offer!.transfer_id),
    enabled: !!offer && !complete && !error,
    refetchInterval: (query) => {
      const state = query.state.data?.state
      return state === 'Completed' || (typeof state === 'object' && 'Failed' in state) ? false : 1200
    },
    staleTime: 0,
    retry: 1,
  })

  function reset() {
    setOffer(undefined)
    setComplete(false)
    setSelected([])
    setError('')
    createOffer.reset()
    finish.reset()
  }

  const createOffer = useMutation({
    gcTime: 0,
    mutationFn: () => transfer.createOffer(kind, availableSelection, crossNetwork),
    onSuccess: response => { setOffer(response); createOffer.reset() },
  })
  const finish = useMutation({
    mutationFn: (accept: boolean) => accept
      ? transfer.confirmAndExecute(offer!.transfer_id, true)
      : transfer.cancel(offer!.transfer_id),
    onSuccess: (ok, accept) => {
      if (!accept) {
        reset()
      } else if (ok) {
        setComplete(true)
        invalidateVault(client)
      } else {
        setError(translate("L’autre appareil a refusé le transfert."))
      }
    },
    onError: (reason, accept) => {
      if (accept) setError(errorMessage(reason))
    },
  })

  if (complete) return <TransferOutcome success onReset={reset} />
  const transferState = status.data?.state
  const remoteError = typeof transferState === 'object' && 'Failed' in transferState ? transferState.Failed.reason : ''
  if (remoteError || error) return <TransferOutcome success={false} error={remoteError || error} onReset={reset} />
  if (offer) {
    if (finish.isPending && finish.variables === true) {
      const progressInfo = typeof transferState === 'object' && transferState && 'Transferring' in transferState
        ? transferState.Transferring
        : undefined
      return <section className="workspace-panel workspace-stack" role="status">
        <h2>{translate("Envoi en cours")}</h2>
        <p>{translate("Laissez les deux appareils connectés jusqu’à la confirmation")}{progressInfo && progressInfo.total_bytes > 0 ? ` (${sizeLabel(progressInfo.bytes_sent)} / ${sizeLabel(progressInfo.total_bytes)})` : '.'}</p>
        <progress value={progressInfo && progressInfo.total_bytes > 0 ? progressInfo.progress_pct : undefined} max={100} aria-label={translate("Envoi en cours")} />
      </section>
    }
    if (status.data?.safety_number) {
      return <Confirmation number={status.data.safety_number} peer={status.data.peer_name} direction="envoyer"
        pending={finish.isPending} onConfirm={() => finish.mutate(true)} onReject={() => finish.mutate(false)}>
        <p>{translate("Envoi ponctuel ·") + " "}{availableSelection.length} {kind === 'files' ? translate("fichier(s)") : kind === 'notes' ? 'note(s)' : translate("mot(s) de passe")}{" " + translate("sélectionné(s).")}</p>
        {finish.isError && <p role="alert" className="workspace-error">{errorMessage(finish.error)}</p>}
      </Confirmation>
    }
    return (
      <section className="workspace-panel workspace-stack">
        <h2>{translate("Transmettre le code temporaire")}</h2>
        <p>{translate("Sur l’autre appareil, ouvrez") + " "}<strong>{translate("Transferts → Recevoir")}</strong>{" " + translate("et saisissez ce code.")}</p>
        <VisualCode id={offer.transfer_id} code={offer.wormhole_code} active={active && !disabled} />
        <div className="workspace-actions">
          <p role="status" className="workspace-label"><Spinner size={15} />{" " + translate("En attente du destinataire")}</p>
          <Button variant="secondary" disabled={finish.isPending} onClick={() => finish.mutate(false)}>{translate("Annuler l’envoi")}</Button>
        </div>
        {(status.isError || finish.isError) && <p role="alert" className="workspace-error">
          {errorMessage(status.error || finish.error)}
        </p>}
      </section>
    )
  }

  return (
    <section className="workspace-panel workspace-stack transfer-selection" aria-labelledby="select-transfer-items">
      <h2 id="select-transfer-items">{translate("Éléments à envoyer")}</h2>
      <div className="workspace-segments transfer-types" role="group" aria-label={translate("Type d’élément")}>
        <button type="button" aria-pressed={kind === 'passwords'} onClick={() => { setKind('passwords'); setSelected([]) }}>
          <KeyRound size={17} aria-hidden="true" />{" " + translate("Mots de passe")}</button>
        <button type="button" aria-pressed={kind === 'files'} onClick={() => { setKind('files'); setSelected([]) }}>
          <Files size={17} aria-hidden="true" />{" " + translate("Fichiers")}</button>
        <button type="button" aria-pressed={kind === 'notes'} onClick={() => { setKind('notes'); setSelected([]) }}>
          <FileText size={17} aria-hidden="true" /> Notes
        </button>
      </div>
      {kind === 'notes' && <div className="workspace-actions">
        <Button variant="secondary" disabled={noteOffset === 0} onClick={() => { setNoteOffset(Math.max(0, noteOffset - 100)); setSelected([]) }}>{translate("Notes précédentes")}</Button>
        <span>{noteItems.data?.total ?? 0} notes</span>
        <Button variant="secondary" disabled={noteOffset + 100 >= (noteItems.data?.total ?? 0)} onClick={() => { setNoteOffset(noteOffset + 100); setSelected([]) }}>{translate("Notes suivantes")}</Button>
      </div>}
      {query.isPending ? <p role="status">{translate("Chargement du coffre…")}</p> : query.isError ? (
        <div className="workspace-actions"><p role="alert">{translate("Impossible de charger les éléments.")}</p><Button variant="secondary" onClick={() => void query.refetch()}>{translate("Réessayer")}</Button></div>
      ) : items.length === 0 ? <p className="workspace-empty">{translate("Aucun élément de ce type dans votre coffre.")}</p> : (
        <ul className="workspace-list transfer-items">
          {items.map((item) => <li key={item.id}>
            <label className="workspace-row transfer-select">
              <input type="checkbox" checked={selected.includes(item.id)} disabled={!item.allowed || createOffer.isPending || disabled}
                onChange={(event) => setSelected(event.target.checked ? [...selected, item.id] : selected.filter((id) => id !== item.id))} />
              <span className="workspace-row-copy">
                <strong>{item.name}</strong>
                {item.detail && <span>{item.detail}</span>}
              </span>
            </label>
          </li>)}
        </ul>
      )}
      <label className="workspace-choice">
        <input type="checkbox" checked={crossNetwork} onChange={(event) => setCrossNetwork(event.target.checked)} />{translate("L’autre appareil se trouve sur un réseau différent")}</label>
      {crossNetwork && <p className="workspace-label">{translate("La connexion directe nécessite une adresse IPv6 publique accessible depuis l’autre appareil.")}</p>}
      {createOffer.isError && <p className="workspace-error" role="alert">{errorMessage(createOffer.error)}</p>}
      <div className="workspace-actions">
        <Button iconRight={ArrowRight} onClick={() => createOffer.mutate()} loading={createOffer.isPending}
          disabled={!availableSelection.length || disabled}>{translate("Générer le code")}</Button>
        <span className="workspace-label">{translate("{0} sélectionné{1}", availableSelection.length, availableSelection.length > 1 ? 's' : '')}</span>
      </div>
    </section>
  )
}

function ReceiveTransfer({ disabled, active }: { disabled: boolean; active: boolean }) {
  const client = useQueryClient()
  const [scanning, setScanning] = useState(false)
  const [qrError, setQrError] = useState('')
  const [connectingQr, setConnectingQr] = useState(false)
  useEffect(() => { if (!active || disabled) setScanning(false) }, [active, disabled])
  const [code, setCode] = useState('')
  const [connection, setConnection] = useState<TransferConnection>()
  const [complete, setComplete] = useState(false)
  const [failure, setFailure] = useState('')

  function reset() {
    setScanning(false); setQrError('')
    setCode('')
    setConnection(undefined)
    setComplete(false)
    setFailure('')
    connect.reset()
    finish.reset()
  }

  const connect = useMutation({
    mutationFn: () => transfer.connect(code.trim()),
    onSuccess: (response) => { setCode(''); setConnection(response) },
  })
  const finish = useMutation({
    mutationFn: (accept: boolean) => transfer.confirmAndExecute(connection!.transfer_id, accept),
    onSuccess: (ok, accept) => {
      if (!accept) return reset()
      if (ok) {
        invalidateVault(client)
        setComplete(true)
      } else {
        setFailure(translate("L’autre appareil a refusé le transfert."))
      }
    },
    onError: (reason, accept) => { if (accept) setFailure(errorMessage(reason)) },
  })

  if (complete || failure) return <TransferOutcome receive success={complete} error={failure} onReset={reset} />
  if (finish.isPending && finish.variables === true) {
    return <section className="workspace-panel workspace-stack" role="status">
      <h2>{translate("Réception en cours")}</h2><progress aria-label={translate("Réception en cours")} />
    </section>
  }
  async function readQr(ticket: VisualTicket) {
    setScanning(false); setQrError(''); setConnectingQr(true)
    try { setConnection(await visual.connect(ticket.id)); setCode('') }
    catch (reason) { setQrError(String(reason)) }
    finally { setConnectingQr(false) }
  }
  if (connectingQr) return <section className="workspace-panel workspace-stack" role="status"><h2>{translate("Vérification de la session de transfert…")}</h2><p>{translate("Aucune donnée ne sera reçue avant la comparaison et votre confirmation.")}</p></section>
  if (scanning) return <VisualScanner operation="transfer" active={active && !disabled} onRead={(ticket) => void readQr(ticket)} onCancel={() => { setScanning(false); requestAnimationFrame(() => document.getElementById('qr-transfer-trigger')?.focus()) } } />
  if (connection) {
    return <Confirmation number={connection.safety_number} peer={connection.peer_name} direction="recevoir"
      pending={finish.isPending} onConfirm={() => finish.mutate(true)} onReject={() => finish.mutate(false)}>
      <p>{translate("Réception ponctuelle ·") + " "}{connection.items.length}{" " + translate("élément")}{connection.items.length === 1 ? '' : 's'}{" " + translate("à recevoir.")}</p>
      <ul className="workspace-list" aria-label={translate("Données proposées pour ce transfert")}>{connection.items.map((item, index) => <li className="workspace-row" key={index}><span className="workspace-row-copy"><strong>{item.name}</strong><span>{({ Password: translate("Mot de passe"), File: translate("Fichier"), SecureNote: 'Note' } as Record<string, string>)[item.item_type] || item.item_type} · {sizeLabel(item.size)}</span></span></li>)}</ul>
      {finish.isError && <p role="alert" className="workspace-error">{errorMessage(finish.error)}</p>}
    </Confirmation>
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (code.trim() && !disabled && !connect.isPending) connect.mutate()
  }

  return (
    <form onSubmit={submit} className="workspace-panel workspace-stack">
      <h2>{translate("Ouvrir un transfert")}</h2>
      <div><Button id="qr-transfer-trigger" variant="secondary" disabled={disabled || connect.isPending} onClick={() => setScanning(true)}>{translate("Scanner un QR code")}</Button></div>
      {qrError && <p role="alert" className="workspace-error">{qrError}</p>}
      <p>{translate("Demandez à l’expéditeur le code temporaire généré sur son appareil.")}</p>
      <Input type="password" label={translate("Code de transfert")} value={code} onChange={(event) => setCode(event.target.value)}
        autoComplete="off" autoCapitalize="none" spellCheck={false} required disabled={connect.isPending || disabled} />
      {connect.isError && <p role="alert" className="workspace-error">{errorMessage(connect.error)}</p>}
      <div><Button icon={Download} type="submit" loading={connect.isPending} disabled={disabled || !code.trim()}>{translate("Rejoindre le transfert")}</Button></div>
    </form>
  )
}

const views = [
  { id: 'send', name: 'Envoyer', icon: Send },
  { id: 'receive', name: 'Recevoir', icon: Download },
  { id: 'devices', name: 'Appareils', icon: Smartphone },
] as const
type View = typeof views[number]['id']

export default function TransferPage() {
  const [params, setParams] = useSearchParams()
  const view = views.find(({ id }) => id === params.get('vue'))?.id ?? 'send'
  const [visited, setVisited] = useState<View[]>([view])
  const isolation = useQuery({ queryKey: ['isolation-mode'], queryFn: isolationMode.get, staleTime: 0 })
  const disabled = isolation.data === true

  return (
    <WorkspacePage className="transfer-page" title={translate("Transférer des données")} description={translate("Échangez des fichiers et des identifiants entre vos appareils.")}>
      {disabled && <p className="workspace-error" role="status">{translate("Le mode isolation bloque les transferts et l’appairage.")}</p>}
      <nav aria-label={translate("Parcours de transfert")} className="workspace-segments transfer-modes">
        {views.map(({ id, name, icon: Icon }) => (
          <button key={id} type="button" aria-current={view === id ? 'page' : undefined} onClick={() => {
            setVisited((previous) => previous.includes(id) ? previous : [...previous, id])
            setParams(id === 'send' ? {} : { vue: id }, { replace: true })
          }}><Icon size={18} aria-hidden="true" />{translate(name)}</button>
        ))}
      </nav>
      {(visited.includes('send') || view === 'send') && <div hidden={view !== 'send'}><SendTransfer disabled={disabled} active={view === 'send'} /></div>}
      {(visited.includes('receive') || view === 'receive') && <div hidden={view !== 'receive'}><ReceiveTransfer disabled={disabled} active={view === 'receive'} /></div>}
      {(visited.includes('devices') || view === 'devices') && <div hidden={view !== 'devices'}><TransferDevices active={view === 'devices'} disabled={disabled} /></div>}
    </WorkspacePage>
  )
}
