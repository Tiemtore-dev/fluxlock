import { translate, locale } from "../lib/language"
import { useEffect, useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Eye, EyeOff, RefreshCw, Smartphone, Trash2 } from 'lucide-react'
import { Button, Input } from '../design-system/atoms'
import { transfer, type SyncPairingResult, type SyncPairingOffer } from '../lib/vault-service'
import { VisualCode, VisualScanner } from './VisualCode'
import { visual, type VisualTicket } from '../lib/vault-service'
import { ContentSync } from './ContentSync'
import { GroupPanel } from './GroupPanel'

export function TransferDevices({ active, disabled }: { active: boolean; disabled: boolean }) {
  const client = useQueryClient()
  const [scanning, setScanning] = useState(false)
  const [qrError, setQrError] = useState('')
  const [connectingQr, setConnectingQr] = useState(false)
  useEffect(() => { if (!active || disabled) setScanning(false) }, [active, disabled])
  const [mode, setMode] = useState<'generate' | 'join'>()
  const [crossNetwork, setCrossNetwork] = useState(false)
  const [joinCode, setJoinCode] = useState('')
  const [offer, setOffer] = useState<SyncPairingOffer>()
  const [pendingJoin, setPendingJoin] = useState<SyncPairingResult>()
  const pairingId = offer?.pairing_id || pendingJoin?.pairing_id
  const [joinedName, setJoinedName] = useState('')
  const sync = useQuery({
    queryKey: ['sync-settings'],
    queryFn: transfer.getSyncSettings,
    enabled: active,
    refetchInterval: (query) => query.state.data?.enabled ? 15000 : false,
  })
  async function readQr(ticket: VisualTicket) {
    setScanning(false); setQrError(''); setConnectingQr(true)
    try { const result = await visual.pair(ticket.id); setPendingJoin(result); setJoinCode('') }
    catch (reason) { setQrError(String(reason)) }
    finally { setConnectingQr(false) }
  }
  const canPair = !disabled && sync.isSuccess && !connectingQr

  function refreshLists() {
    void client.invalidateQueries({ queryKey: ['sync-settings'] })
  }

  const pairing = useQuery({
    queryKey: ['pairing-status', pairingId],
    queryFn: async () => {
      const status = await transfer.getStatus(pairingId!)
      if (status?.state === 'Completed') refreshLists()
      return status
    },
    enabled: !!pairingId,
    retry: 1,
    refetchInterval: (query) => {
      const state = query.state.data?.state
      return state === 'Completed' || (typeof state === 'object' && 'Failed' in state) ? false : 1200
    },
  })
  const start = useMutation({
    gcTime: 0,
    mutationFn: () => transfer.startSyncPairing(crossNetwork),
    onSuccess: result => { setOffer(result); start.reset() },
  })
  const join = useMutation({
    gcTime: 0,
    mutationFn: () => transfer.joinSyncPairing(joinCode.trim()),
    onSuccess: (result) => {
      if (result.pending) { setPendingJoin(result); setJoinCode(''); join.reset() }
      else if (result.success) {
        setJoinedName(result.device_name || translate("Nouvel appareil"))
        setJoinCode('')
        refreshLists()
      }
    },
  })
  const cancel = useMutation({
    mutationFn: () => transfer.cancel(pairingId!),
    onSuccess: reset,
  })
  const remove = useMutation({
    mutationFn: transfer.removeSyncDevice,
    onSuccess: refreshLists,
  })

  const confirmPair = useMutation({
    mutationFn: () => transfer.confirmPairing(pairingId!, true),
    onSuccess: (ok) => { if (ok) { setJoinedName(pairing.data?.peer_name || pendingJoin?.device_name || translate("Nouvel appareil")); refreshLists() } },
  })
  function reset() {
    setScanning(false)
    setQrError('')
    setMode(undefined)
    setJoinedName('')
    setOffer(undefined)
    setPendingJoin(undefined)
    confirmPair.reset()
    setJoinCode('')
    start.reset()
    join.reset()
    cancel.reset()
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!canPair) return
    if (mode === 'generate' && !start.isPending) start.mutate()
    if (mode === 'join' && joinCode.trim() && !join.isPending) join.mutate()
  }

  const paired = joinedName || (pairing.data?.state === 'Completed' ? pairing.data.peer_name || translate("Nouvel appareil") : '')
  const status = pairing.data?.state
  const pairingFailed = typeof status === 'object' && 'Failed' in status ? status.Failed.reason : ''
  const error = pairingFailed || (join.data?.success === false && !join.data.pending ? translate("Appairage refusé.") : '')
    || (start.error || join.error || cancel.error || pairing.error || confirmPair.error ? String(start.error || join.error || cancel.error || pairing.error || confirmPair.error) : '')

  return (
    <div className="workspace-stack transfer-devices">
      <GroupPanel active={active} disabled={disabled} />
      <ContentSync active={active} disabled={disabled} />
      <section className="workspace-panel workspace-stack" aria-labelledby="pair-devices">
        <div>
          <h2 id="pair-devices">{translate("Appairer deux appareils")}</h2>
          <p>{translate("Ce jumelage associe les identités cryptographiques des deux appareils. Autorisez ensuite séparément la synchronisation du contenu sur chacun.")}</p>
        </div>
        {connectingQr ? <p role="status">{translate("Vérification de la session d’appairage… Aucun jumelage avant confirmation des deux appareils.")}</p> : scanning ? <VisualScanner operation="pairing" active={active && !disabled} onRead={(ticket) => void readQr(ticket)} onCancel={() => { setScanning(false); requestAnimationFrame(() => document.getElementById('qr-pairing-trigger')?.focus()) } } /> : paired ? (
          <div className="workspace-stack" role="status">
            <p><strong>{paired}</strong>{" " + translate("est appairé. Vous pouvez configurer la synchronisation du contenu.")}</p>
            <div><Button variant="secondary" onClick={reset}>{translate("Terminer")}</Button></div>
          </div>
        ) : (pairing.data?.safety_number || pendingJoin?.safety_number) && !pairingFailed ? (
          <div className="workspace-stack">
            <h3>{translate("Comparer le code d’appairage")}</h3>
            <p>{translate("Vérifiez la même valeur sur les deux appareils. Confirmez seulement si vous reconnaissez cet appareil. Le contenu du coffre n’est pas autorisé par cet appairage.")}</p>
            <p>{pairing.data?.peer_name || pendingJoin?.device_name}</p>
            <output className="verification-code">{pairing.data?.safety_number || pendingJoin?.safety_number}</output>
            <details><summary>{translate("Identité cryptographique attendue")}</summary><code style={{ overflowWrap: 'anywhere' }}>{pairing.data?.peer_verifying_key || pendingJoin?.device_verifying_key}</code></details>
            <div className="workspace-actions"><Button disabled={disabled} loading={confirmPair.isPending} onClick={() => confirmPair.mutate()}>{translate("Confirmer l’appairage")}</Button>
              <Button variant="secondary" onClick={() => cancel.mutate()}>{translate("Refuser l’appairage")}</Button></div>
          </div>
        ) : offer ? (
          <div className="workspace-stack">
            {pairingFailed ? <div><Button variant="secondary" onClick={reset}>{translate("Recommencer")}</Button></div> : <>
              <p>{translate("Sur l’autre appareil, choisissez") + " "}<strong>{translate("Saisir un code d’appairage")}</strong>.</p>
              <VisualCode id={offer.pairing_id} code={offer.wormhole_code} active={active && !disabled} />
              <div className="workspace-actions">
                <p className="workspace-label" role="status">{translate("En attente de l’autre appareil")}</p>
                <Button variant="secondary" loading={cancel.isPending} onClick={() => cancel.mutate()}>{translate("Annuler l’appairage")}</Button>
              </div>
            </>}
          </div>
        ) : mode ? (
          <form onSubmit={submit} className="workspace-stack">
            {mode === 'generate' ? (
              <label className="workspace-choice"><input type="checkbox" checked={crossNetwork}
                onChange={(event) => setCrossNetwork(event.target.checked)} />{translate("L’autre appareil se trouve sur un réseau différent")}</label>
            ) : (
              <Input type="password" label={translate("Code d’appairage")} value={joinCode} required autoComplete="off" autoCapitalize="none" spellCheck={false}
                onChange={(event) => setJoinCode(event.target.value)} disabled={join.isPending} />
            )}
            <div className="workspace-actions">
              <Button type="submit" loading={start.isPending || join.isPending}
                disabled={!canPair || (mode === 'join' && !joinCode.trim())}>
                {mode === 'generate' ? translate("Créer le code d’appairage") : translate("Rejoindre l’appairage")}
              </Button>
              <Button variant="secondary" onClick={reset} disabled={start.isPending || join.isPending}>{translate("Retour")}</Button>
            </div>
          </form>
        ) : (
          <div className="workspace-actions">
            <Button id="qr-pairing-trigger" variant="secondary" onClick={() => setScanning(true)} disabled={!canPair}>{translate("Scanner un QR d’appairage")}</Button>
            <Button onClick={() => setMode('generate')} disabled={!canPair}>{translate("Créer un code d’appairage")}</Button>
            <Button variant="secondary" onClick={() => setMode('join')} disabled={!canPair}>{translate("Saisir un code d’appairage")}</Button>
          </div>
        )}
        {qrError && <p role="alert" className="workspace-error">{qrError}</p>}
        {error && !paired && <p role="alert" className="workspace-error">{error}</p>}
      </section>

      <section className="workspace-panel workspace-stack" aria-labelledby="paired-list">
        <h2 id="paired-list">{translate("Appareils appairés")}</h2>
        {sync.isPending ? <p role="status">{translate("Chargement des appareils…")}</p> : sync.isError ? (
          <div className="workspace-actions"><p role="alert">{translate("Impossible de lire le registre.")}</p>
            <Button variant="secondary" onClick={() => void sync.refetch()}>{translate("Réessayer")}</Button></div>
        ) : !sync.data?.devices.length ? <p className="workspace-empty">{translate("Aucun appareil appairé sur ce coffre.")}</p> : (
          <ul className="workspace-list">
            {sync.data.devices.map((device) => (
              <li key={device.verifying_key} className="workspace-row">
                <Smartphone size={19} aria-hidden="true" />
                <div className="workspace-row-copy"><strong>{device.name}</strong>
                  <span>{device.last_sync ? translate("Dernier échange le {0}", new Date(device.last_sync).toLocaleDateString(locale())) : translate("Appareil appairé")}</span>
                </div>
                <Button variant="secondary" icon={Trash2} disabled={remove.isPending}
                  onClick={() => {
                    if (confirm(translate("Retirer « {0} » des appareils appairés ?", device.name))) remove.mutate(device.verifying_key)
                  }}>{translate("Retirer")}</Button>
              </li>
            ))}
          </ul>
        )}
        {remove.isError && <p className="workspace-error" role="alert">{String(remove.error)}</p>}
      </section>

      <LocalDiscovery disabled={disabled} />
    </div>
  )
}

function LocalDiscovery({ disabled }: { disabled: boolean }) {
  const client = useQueryClient()
  const [opened, setOpened] = useState(false)
  const visibility = useQuery({ queryKey: ['transferVisibility'], queryFn: transfer.getVisibility, enabled: opened })
  const scan = useQuery({ queryKey: ['discoveredPeers'], queryFn: transfer.scanLocalNetwork, enabled: false })
  const action = useMutation({
    mutationFn: (visible: boolean) => transfer.setVisibility(visible),
    onSuccess: (visible) => client.setQueryData(['transferVisibility'], visible),
  })

  return (
    <details className="workspace-panel workspace-details" onToggle={(event) => setOpened(event.currentTarget.open)}>
      <summary>{translate("Découverte locale")}</summary>
      <div className="workspace-stack">
        <div className="workspace-actions">
          <Button variant="secondary" icon={visibility.data ? EyeOff : Eye} disabled={disabled || !visibility.isSuccess}
            loading={action.isPending} onClick={() => action.mutate(!visibility.data)}>
            {visibility.data ? translate("Masquer cet appareil") : translate("Rendre cet appareil visible")}
          </Button>
          <Button variant="secondary" icon={RefreshCw} disabled={disabled}
            loading={scan.isFetching} onClick={() => void scan.refetch()}>{translate("Rechercher sur le réseau local")}</Button>
        </div>
        {(scan.isError || action.isError) && <p className="workspace-error" role="alert">{String(scan.error || action.error)}</p>}
        {scan.data && (scan.data.length ? (
          <ul className="workspace-list">{scan.data.map((peer) => <li className="workspace-row" key={`${peer.addr}:${peer.port}`}>
            <span className="workspace-row-copy"><strong>{peer.name}</strong><span>{peer.addr}</span></span>
          </li>)}</ul>
        ) : <p className="workspace-label" role="status">{translate("Aucun appareil détecté.")}</p>)}
      </div>
    </details>
  )
}
