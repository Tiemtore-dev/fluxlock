import { translate } from "../lib/language"
import { useState, useEffect, useRef } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Key, Plus, Eye, EyeOff, Copy, Trash2, Shield, Terminal,
  Lock, Fingerprint, Upload, ShieldAlert,
} from 'lucide-react'
import { keys as keysSvc, type SecureKey } from '../lib/vault-service'
import { WorkspacePage } from '../design-system/layouts'
import { Button, Input, Spinner } from '../design-system/atoms'
import { SearchBar, Modal } from '../design-system/molecules'
import { useToast } from '../design-system/organisms'
import { useClipboard } from '../hooks/useClipboard'
import { captureVaultContext } from '../lib/vault-context'

/* ───── helpers ───── */
const keyIcon = (t: string, size = 18) => {
  const s: React.CSSProperties = { width: size, height: size }
  switch (t.toLowerCase()) {
    case 'ssh': return <Terminal style={s} />
    case 'api': return <Key style={s} />
    case 'gpg': return <Fingerprint style={s} />
    case 'signature': return <Fingerprint style={s} />
    case 'encryption': return <Lock style={s} />
    default: return <Shield style={s} />
  }
}
const keyColor = (t: string) => {
  switch (t.toLowerCase()) {
    case 'ssh': return 'var(--accent)'
    case 'api': return 'var(--text-muted)'
    case 'gpg': return 'var(--text-muted)'
    case 'signature': return 'var(--text-muted)'
    case 'encryption': return 'var(--text-muted)'
    default: return 'var(--text-muted)'
  }
}
const DEFAULT_ALGO_BY_TYPE: Record<string, string> = {
  api: 'random-256',
  ssh: 'ssh-ed25519',
  signature: 'ML-DSA-65',
  encryption: 'ChaCha20-Poly1305',
}

const ALGO_OPTIONS_BY_TYPE: Record<string, { value: string; label: string }[]> = {
  api: [
    { value: 'random-256', label: 'Jeton local aléatoire (256 bits)' },
  ],
  ssh: [
    { value: 'ssh-ed25519', label: 'ssh-ed25519 (OpenSSH RFC 8709)' },
  ],
  signature: [
    { value: 'ML-DSA-65', label: 'ML-DSA-65 (Post-Quantique FIPS 204)' },
    { value: 'Ed25519', label: 'Ed25519 (Signature RFC 8032)' },
  ],
  encryption: [
    { value: 'ChaCha20-Poly1305', label: 'ChaCha20-Poly1305 (Symétrique 256b)' },
    { value: 'AES-256-GCM', label: 'AES-256-GCM (Symétrique 256b)' },
    { value: 'ML-KEM-768', label: 'ML-KEM-768 (Post-Quantique FIPS 203)' },
    { value: 'X25519', label: 'X25519 (Diffie-Hellman RFC 7748)' },
  ],
}

const IMPORT_ALGO_BY_TYPE: Record<string, { value: string; label: string }[]> = {
  ...ALGO_OPTIONS_BY_TYPE,
  api: [{ value: 'opaque', label: 'Jeton fourni par un service (non validé)' }, ...ALGO_OPTIONS_BY_TYPE.api],
  opaque: [{ value: 'opaque', label: 'Contenu opaque (format non validé)' }],
}
const KEY_TYPES = [['api', 'Jeton API / local'], ['ssh', 'SSH'], ['signature', 'Signature'], ['encryption', 'Chiffrement / KEM']] as const
const typeLabel = (kind: string) => kind === 'gpg' ? translate("Ancien type GPG (format non qualifié)")
  : kind === 'opaque' ? translate("Contenu opaque (non validé)")
  : translate(KEY_TYPES.find(([value]) => value === kind)?.[1] ?? kind)
const keyError = (error: unknown) => {
  const text = typeof error === 'string' ? error : error instanceof Error ? error.message : ''
  return ['Format de clé invalide ou paire incohérente', 'Combinaison de type et d\'algorithme non prise en charge',
    'Nom de clé invalide', 'Données de clé invalides ou trop volumineuses'].includes(text)
    ? translate(text) : translate("Impossible d’enregistrer ou d’ouvrir la clé. Vérifiez le coffre et réessayez.")
}

/* ───── KeyDataViewer (reusable for SSH split keys) ───── */
function KeyDataViewer({ data, name, onCopy, allowPair = true }: { data: string; name: string; onCopy: (text: string, label: string) => void; allowPair?: boolean }) {
  if (allowPair && data.includes('|||') && data.indexOf('|||') === data.lastIndexOf('|||')) {
    const [priv, pub] = data.split('|||')
    return (
      <div className="flex flex-col gap-4">
        <div>
          <label className="block text-xs font-medium text-tx-secondary font-body mb-1">{translate("Clé privée")}</label>
          <div className="relative">
            <textarea aria-label={translate("Clé privée")} readOnly rows={6} value={priv} className="w-full px-3 py-2.5 bg-input border border-bd rounded-lg text-tx-primary font-mono text-sm resize-y outline-none focus:border-accent" />
            <Button size="sm" className="mt-2" icon={Copy} onClick={() => onCopy(priv, name + ' (Private)')}>{translate("Copier")}</Button>
          </div>
        </div>
        <div>
          <label className="block text-xs font-medium text-tx-secondary font-body mb-1">{translate("Clé publique")}</label>
          <div className="relative">
            <textarea aria-label={translate("Clé publique")} readOnly rows={3} value={pub} className="w-full px-3 py-2.5 bg-input border border-bd rounded-lg text-tx-primary font-mono text-sm resize-y outline-none focus:border-accent" />
            <Button size="sm" className="mt-2" icon={Copy} onClick={() => onCopy(pub, name + ' (Public)')}>{translate("Copier")}</Button>
          </div>
        </div>
      </div>
    )
  }
  return (
    <div>
      <label className="block text-xs font-medium text-tx-secondary font-body mb-1">{translate("Données de la clé")}</label>
      <div className="relative">
        <textarea aria-label={translate("Données de la clé")} readOnly rows={8} value={data} className="w-full px-3 py-2.5 bg-input border border-bd rounded-lg text-tx-primary font-mono text-sm resize-y outline-none focus:border-accent" />
        <Button size="sm" className="mt-2" icon={Copy} onClick={() => onCopy(data, name)}>{translate("Copier")}</Button>
      </div>
    </div>
  )
}

/* ───── component ───── */
type RightPanelState = 
  | null 
  | { type: 'create' } 
  | { type: 'import' } 
  | { type: 'view', key: SecureKey, data: string, expiresAt: number }
  | { type: 'generated', name: string, data: string, expiresAt: number }

export default function KeysPage() {
  const qc = useQueryClient()
  const { toast } = useToast()
  const copy = useClipboard()
  const [search, setSearch] = useState('')
  
  const [rightPanel, setRightPanel] = useState<RightPanelState>(null)
  const [pending, setPending] = useState<'create' | 'import' | 'reveal' | null>(null)
  const [operationError, setOperationError] = useState('')
  const operation = useRef(0)
  const mounted = useRef(false)
  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false; operation.current += 1 }
  }, [])

  const expiresAt = rightPanel && 'expiresAt' in rightPanel ? rightPanel.expiresAt : null
  useEffect(() => {
    if (expiresAt === null) return
    const expire = () => { if (Date.now() >= expiresAt) close() }
    const timer = window.setTimeout(expire, Math.max(0, expiresAt - Date.now()))
    window.addEventListener('focus', expire)
    window.addEventListener('pageshow', expire)
    document.addEventListener('visibilitychange', expire)
    return () => {
      window.clearTimeout(timer)
      window.removeEventListener('focus', expire)
      window.removeEventListener('pageshow', expire)
      document.removeEventListener('visibilitychange', expire)
    }
  }, [expiresAt])

  const [keyName, setKeyName] = useState('')
  const [keyType, setKeyType] = useState('api')
  const [algorithm, setAlgorithm] = useState('random-256')
  const [impName, setImpName] = useState('')
  const [impType, setImpType] = useState('api')
  const [impAlgo, setImpAlgo] = useState('opaque')
  const [impData, setImpData] = useState('')

  const { data: list = [], isLoading, isError, refetch } = useQuery({ queryKey: ['secureKeys'], queryFn: keysSvc.list })

  // Secret-bearing operations deliberately bypass Query's mutation data/variables cache.
  function openPanel(panel: RightPanelState) {
    operation.current += 1
    setPending(null); setOperationError(''); setImpData('')
    setRightPanel(panel)
  }
  function close() {
    openPanel(null)
    setKeyName(''); setKeyType('api'); setAlgorithm('random-256')
    setImpName(''); setImpType('api'); setImpAlgo('opaque')
  }
  async function saveKey(importing: boolean) {
    if (pending) return
    const ensureCurrent = captureVaultContext()
    const requestId = ++operation.current
    const active = () => mounted.current && operation.current === requestId
    const name = keyName
    setPending(importing ? 'import' : 'create'); setOperationError('')
    try {
      const id = importing
        ? await keysSvc.import({ key_name: impName, key_type: impType, key_data: impData, algorithm: impAlgo })
        : await keysSvc.create({ key_name: name, key_type: keyType, algorithm })
      ensureCurrent()
      // A dismissed operation can have saved successfully. Refresh metadata only.
      void qc.invalidateQueries({ queryKey: ['secureKeys'] })
      if (!active()) return
      if (importing) {
        close()
        toast(translate("Clé importée"), 'success')
      } else {
        const data = await keysSvc.decrypt(id)
        ensureCurrent()
        if (!active()) return
        setKeyName('')
        setRightPanel({ type: 'generated', name, data, expiresAt: Date.now() + 60_000 })
        toast(translate("Clé générée"), 'success')
      }
    } catch (error) {
      if (active()) setOperationError(keyError(error))
    } finally {
      if (active()) setPending(null)
    }
  }

  const deleteMut = useMutation({
    mutationFn: (id: number) => keysSvc.delete(id),
    onSuccess: () => { 
      qc.invalidateQueries({ queryKey: ['secureKeys'] })
      toast(translate("Clé supprimée"), 'success')
    },
    onError: (e) => toast(translate("Erreur : ") + e, 'error'),
  })

  const filtered = list.filter(k => k.key_name.toLowerCase().includes(search.toLowerCase()) || k.key_type.toLowerCase().includes(search.toLowerCase()))

  const handleCopy = async (text: string, _label: string) => {
    if (expiresAt === null || Date.now() >= expiresAt) { close(); return }
    try {
      await copy(text)
      if (mounted.current) toast(translate("Clé copiée. Effacement automatique tenté dans 30 s."), 'success')
    } catch {
      if (mounted.current) toast(translate("La copie de la clé a échoué."), 'error')
    }
  }

  const handleReveal = async (k: SecureKey) => {
    openPanel(null)
    const requestId = operation.current
    const ensureCurrent = captureVaultContext()
    const active = () => mounted.current && operation.current === requestId
    setPending('reveal')
    try {
      const data = await keysSvc.decrypt(k.id)
      ensureCurrent()
      if (active()) setRightPanel({ type: 'view', key: k, data, expiresAt: Date.now() + 60_000 })
    } catch {
      if (active()) setOperationError(translate("Impossible d’ouvrir la clé. Vérifiez le coffre et réessayez."))
    } finally {
      if (active()) setPending(null)
    }
  }

  const handleDelete = (k: SecureKey) => {
    if (confirm(translate("Supprimer \"{0}\" ?", k.key_name))) {
      deleteMut.mutate(k.id)
      if (rightPanel?.type === 'view' && rightPanel.key.id === k.id) {
        close()
      }
    }
  }


  const renderForm = () => {
    if (!rightPanel) return null

    if (rightPanel.type === 'create') {
      const algoOptions = ALGO_OPTIONS_BY_TYPE[keyType] ?? ALGO_OPTIONS_BY_TYPE.api
      return (
        <form onSubmit={(e) => { e.preventDefault(); if (!keyName.trim()) { toast(translate("Nom requis"), 'error'); return }; void saveKey(false) }} className="flex flex-col gap-5 h-full">
          <Input label={translate("Nom de la clé")} value={keyName} onChange={e => setKeyName(e.target.value)} placeholder={translate("Ex: GitHub SSH")} required />
          <div>
            <label htmlFor="generate-key-type" className="block text-xs font-medium text-tx-secondary font-body mb-1">Type</label>
            <select id="generate-key-type" value={keyType} onChange={e => {
              const nextType = e.target.value
              setKeyType(nextType)
              setAlgorithm(DEFAULT_ALGO_BY_TYPE[nextType] ?? 'ChaCha20-Poly1305')
            }} className="w-full px-3 py-2.5 bg-input border border-bd rounded-lg text-tx-primary font-body text-sm outline-none focus:border-accent">
              {KEY_TYPES.map(([value, label]) => <option key={value} value={value}>{translate(label)}</option>)}
            </select>
          </div>
          <div>
            <label htmlFor="generate-key-algorithm" className="block text-xs font-medium text-tx-secondary font-body mb-1">{translate("Algorithme")}</label>
            <select id="generate-key-algorithm" value={algorithm} onChange={e => setAlgorithm(e.target.value)} className="w-full px-3 py-2.5 bg-input border border-bd rounded-lg text-tx-primary font-body text-sm outline-none focus:border-accent">
              {algoOptions.map((opt) => (
                <option key={opt.value} value={opt.value}>{translate(opt.label)}</option>
              ))}
            </select>
            <p className="mt-1 text-xs text-tx-muted font-body">{translate("Les clés sont chiffrées dans le coffre.")}</p>
            {keyType === 'api' && <p className="mt-2 text-xs text-tx-secondary">{translate("La génération produit un jeton local ; elle ne crée pas une clé active chez un fournisseur.")}</p>}
            {keyType === 'signature' && <p className="mt-2 text-xs text-tx-secondary">{translate("Paire de signature Ed25519 ou ML-DSA. Aucun certificat OpenPGP n’est créé.")}</p>}
          </div>
          <div className="flex gap-3 pt-2 mt-auto">
            <Button type="submit" fullWidth loading={pending === 'create'}>{translate("Générer")}</Button>
            <Button type="button" variant="secondary" fullWidth onClick={close}>{translate("Annuler")}</Button>
          </div>
        </form>
      )
    }

    if (rightPanel.type === 'import') {
      return (
        <form onSubmit={(e) => { e.preventDefault(); if (!impName.trim() || !impData.trim()) { toast(translate("Nom et données requis"), 'error'); return }; void saveKey(true) }} className="flex flex-col gap-5 h-full">
          <Input label={translate("Nom")} value={impName} onChange={e => setImpName(e.target.value)} placeholder={translate("Ex: Ma clé SSH")} required />
          <div>
            <label htmlFor="import-key-type" className="block text-xs font-medium text-tx-secondary font-body mb-1">Type</label>
            <select id="import-key-type" value={impType} onChange={e => {
              const kind = e.target.value
              setImpType(kind)
              setImpAlgo(IMPORT_ALGO_BY_TYPE[kind]?.[0].value ?? 'opaque')
            }} className="w-full px-3 py-2.5 bg-input border border-bd rounded-lg text-tx-primary font-body text-sm outline-none focus:border-accent">
              {KEY_TYPES.map(([value, label]) => <option key={value} value={value}>{translate(label)}</option>)}
              <option value="opaque">{translate("Autre format (non validé)")}</option>
            </select>
          </div>
          <div>
            <label htmlFor="import-key-algorithm" className="block text-xs font-medium text-tx-secondary font-body mb-1">{translate("Algorithme d'origine")}</label>
            <select id="import-key-algorithm" value={impAlgo} onChange={e => setImpAlgo(e.target.value)} className="w-full px-3 py-2.5 bg-input border border-bd rounded-lg text-tx-primary font-body text-sm outline-none focus:border-accent">
              {(IMPORT_ALGO_BY_TYPE[impType] ?? []).map(({ value, label }) => <option key={value} value={value}>{translate(label)}</option>)}
            </select>
            {impAlgo === 'opaque' ? <p className="mt-2 text-xs text-tx-secondary">{translate("Le contenu sera chiffré sans validation de format cryptographique.")}</p>
              : <p className="mt-2 text-xs text-tx-secondary">{translate("Le format et la cohérence des parties publique et privée seront vérifiés. Un import invalide sera refusé.")}</p>}
          </div>
          <div className="flex-1">
            <label htmlFor="import-key-data" className="block text-xs font-medium text-tx-secondary font-body mb-1">{translate("Données de la clé")}</label>
            <textarea id="import-key-data" value={impData} onChange={e => setImpData(e.target.value)} placeholder={translate("Collez votre clé ici…")} className="w-full h-[150px] px-3 py-2.5 bg-input border border-bd rounded-lg text-tx-primary font-mono text-sm resize-y outline-none focus:border-accent" required />
          </div>
          <div className="flex gap-3 pt-2 mt-auto">
            <Button type="submit" fullWidth loading={pending === 'import'}>{translate("Importer")}</Button>
            <Button type="button" variant="secondary" fullWidth onClick={close}>{translate("Annuler")}</Button>
          </div>
        </form>
      )
    }

    if (rightPanel.type === 'generated') {
      return (
        <div className="flex flex-col gap-5 h-full">
          <div>
            <label className="block text-xs font-medium text-tx-secondary font-body mb-1">{translate("Nom")}</label>
            <div className="px-3 py-2.5 bg-elevated rounded-lg text-tx-primary font-body font-semibold">{rightPanel.name}</div>
          </div>
          <KeyDataViewer data={rightPanel.data} name={rightPanel.name} onCopy={handleCopy} />
          <div className="flex items-start gap-2 p-3 bg-warning-muted border border-warning rounded-lg mt-2">
            <ShieldAlert size={16} className="text-warning shrink-0 mt-0.5" />
            <span className="text-xs text-tx-primary font-body">{translate("Conservez une copie sécurisée si cette clé doit être utilisée hors du coffre.")}</span>
          </div>
          <div className="pt-2 mt-auto">
            <Button fullWidth onClick={close}>{translate("J'ai sauvegardé ma clé")}</Button>
          </div>
        </div>
      )
    }

    if (rightPanel.type === 'view') {
      const k = rightPanel.key
      return (
        <div className="flex flex-col gap-5 h-full">
          <div>
            <label className="block text-xs font-medium text-tx-secondary font-body mb-1">{translate("Nom")}</label>
            <div className="px-3 py-2.5 bg-elevated border border-bd rounded-lg text-tx-primary font-body font-semibold">{k.key_name}</div>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-tx-secondary font-body mb-1">Type</label>
              <div className="px-3 py-2.5 bg-elevated border border-bd rounded-lg text-tx-primary font-body flex items-center gap-2">
                <span style={{ color: keyColor(k.key_type) }}>{keyIcon(k.key_type)}</span>
                {typeLabel(k.key_type)}
              </div>
            </div>
            <div>
              <label className="block text-xs font-medium text-tx-secondary font-body mb-1">{translate("Algorithme")}</label>
              <div className="px-3 py-2.5 bg-elevated border border-bd rounded-lg text-tx-primary font-body">{k.algorithm}</div>
            </div>
          </div>
          <KeyDataViewer data={rightPanel.data} name={k.key_name} onCopy={handleCopy} allowPair={k.algorithm !== 'opaque' && k.key_type !== 'opaque'} />
          
          <div className="flex gap-3 pt-2 mt-auto">
            <Button variant="danger" icon={Trash2} fullWidth onClick={() => handleDelete(k)}>{translate("Supprimer")}</Button>
            <Button variant="secondary" fullWidth onClick={close}>{translate("Fermer")}</Button>
          </div>
        </div>
      )
    }
  }

  const dialogTitle = rightPanel?.type === 'create' ? translate("Générer une clé")
    : rightPanel?.type === 'import' ? translate("Importer une clé")
    : rightPanel?.type === 'generated' ? translate("Clé générée") : translate("Détails de la clé")

  return (
    <WorkspacePage title={translate("Clés cryptographiques")} description={translate("Générez, importez et consultez les clés enregistrées dans le coffre.")}
      actions={<>
        <Button variant="secondary" icon={Upload} onClick={() => openPanel({ type: 'import' })}>{translate("Importer une clé")}</Button>
        <Button icon={Plus} onClick={() => openPanel({ type: 'create' })}>{translate("Générer une clé")}</Button>
      </>}>
      <section className="workspace-panel workspace-stack collection-panel" aria-labelledby="key-list">
        <h2 id="key-list">{translate("Clés enregistrées")}</h2>
        <SearchBar value={search} onChange={setSearch} placeholder={translate("Rechercher une clé…")} />
        {operationError && !rightPanel && <p role="alert" className="workspace-error">{operationError}</p>}
        {isLoading ? <p role="status" className="workspace-label"><Spinner size={18} />{" " + translate("Chargement…")}</p> :
          isError ? <div className="workspace-stack">
            <p role="alert" className="workspace-error">{translate("Impossible de charger les clés.")}</p>
            <div><Button variant="secondary" onClick={() => void refetch()}>{translate("Réessayer")}</Button></div>
          </div> : filtered.length === 0 ? (
          <p className="workspace-empty">{search ? translate("Aucune clé ne correspond à votre recherche.") : translate("Générez ou importez votre première clé.")}</p>
        ) : (
          <ul className="workspace-list">
            {filtered.map((key) => (
              <li key={key.id} className="workspace-row">
                <span className="workspace-icon" style={{ color: keyColor(key.key_type) }} aria-hidden="true">{keyIcon(key.key_type)}</span>
                <div className="workspace-row-copy">
                  <strong>{key.key_name}</strong>
                  <span>{typeLabel(key.key_type)} · {key.algorithm}</span>
                </div>
                <Button variant="secondary" icon={Eye} size="sm" onClick={() => void handleReveal(key)}
                  disabled={pending === 'reveal'} aria-label={translate("Consulter {0}", key.key_name)}>{translate("Consulter")}</Button>
              </li>
            ))}
          </ul>
        )}
      </section>
      <Modal open={rightPanel !== null} onClose={close} title={dialogTitle}>
        {renderForm()}
        {operationError && <p role="alert" className="workspace-error">{operationError}</p>}
      </Modal>
    </WorkspacePage>
  )
}
