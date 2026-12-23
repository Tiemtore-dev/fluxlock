import { translate, locale } from "../lib/language"
import { removeAndroidBiometricEnrollment } from '../lib/biometric-enrollment'
import { useAuthStore } from '../stores/authStore'
import { useState, useEffect, useRef, type FormEvent } from 'react'
import { invoke, captureVaultContext } from '../lib/vault-context'
import { open } from '@tauri-apps/plugin-dialog'
import { ArrowLeft, Archive, HelpCircle, FolderOpen, RefreshCw, HardDriveDownload } from 'lucide-react'
import { useSearchParams } from 'react-router-dom'
import { useIsMutating, useQueryClient } from '@tanstack/react-query'
import { WorkspacePage } from '../design-system/layouts'
import { Button, Input, Spinner } from '../design-system/atoms'
import { Modal } from '../design-system/molecules'
import { useToast } from '../design-system/organisms'
import { hasAndroidStorage, saveFileToPublic } from '../lib/public-storage'
import { RemoteBackupPanel, type BackupView } from './RemoteBackupPanel'
import { BackupHelp } from './BackupHelp'
import { vaults } from '../lib/vault-service'

interface BackupMetadata {
  version: string
  created_at: string
  username: string
  device_name: string
  file_count: number
  password_count: number
  vault_id?: string
  vault_name?: string
}
interface BackupInfo { path: string; metadata: BackupMetadata }
interface CreateBackupResponse { success: boolean; backup_path?: string; message: string }
interface RestoreBackupResponse { success: boolean; message: string; metadata?: BackupMetadata; safety_backup_path?: string; new_vault_id?: string; merge_report?: { imported: number; duplicates: number; incompatibilities: string[] } }
type RestoreMode = 'replace' | 'merge' | 'new_vault'

const filename = (path: string) => path.split(/[\\/]/).pop() || path

export default function BackupRestorePage() {
  const vaultId = useAuthStore(state => state.selectedVault?.id)
  return <BackupRestoreContent key={vaultId} />
}

function BackupRestoreContent() {
  const { toast } = useToast()
  const vaultId = useAuthStore(state => state.selectedVault?.id)
  const client = useQueryClient()
  const remoteImportKey = ['remote-backup-import', vaultId]
  const remoteImporting = useIsMutating({ mutationKey: remoteImportKey }) > 0
  const [params, setParams] = useSearchParams()
  const requestedView = params.get('view')
  const view: BackupView = requestedView === 'archives' || requestedView === 'new' || requestedView === 'manage' || requestedView === 'edit' ? requestedView : 'overview'
  const destinationId = params.get('destination')
  const navigate = (next: BackupView, id?: string, replace = false) => {
    const search = new URLSearchParams()
    if (next !== 'overview') search.set('view', next)
    if (id && (next === 'manage' || next === 'edit')) search.set('destination', id)
    setParams(search, { replace })
  }
  const [backups, setBackups] = useState<BackupInfo[]>([])
  const [loading, setLoading] = useState(false)
  const [restoring, setRestoring] = useState(false)
  const [restoreError, setRestoreError] = useState('')
  const [searchError, setSearchError] = useState('')
  const [searching, setSearching] = useState(false)
  const [masterPw, setMasterPw] = useState('')
  const [showCreate, setShowCreate] = useState(false)
  const [showHelp, setShowHelp] = useState(false)
  const [showRestore, setShowRestore] = useState(false)
  const [restorePw, setRestorePw] = useState('')
  const [restoreMode, setRestoreMode] = useState<RestoreMode>('new_vault')
  const [newVaultName, setNewVaultName] = useState(translate("Coffre restauré"))
  const [restoreReport, setRestoreReport] = useState<RestoreBackupResponse | null>(null)
  const [currentPw, setCurrentPw] = useState('')
  const [restorePath, setRestorePath] = useState<string | null>(null)
  const [lastSavedAt, setLastSavedAt] = useState<string | null>(null)
  const fileInputRef = useRef<HTMLInputElement>(null)
  const isAndroid = hasAndroidStorage()

  const searchBackups = async () => {
    setSearching(true)
    setSearchError('')
    try {
      const r: { backups: BackupInfo[] } = await invoke('search_backups')
      setBackups(r.backups)
    } catch (error) { setSearchError(String(error)) }
    finally { setSearching(false) }
  }

  useEffect(() => { searchBackups() }, [])

  useEffect(() => {
    const heading = document.querySelector<HTMLElement>('.backup-page h1')
    heading?.setAttribute('tabindex', '-1')
    heading?.focus({ preventScroll: true })
    window.scrollTo({ top: 0, behavior: 'auto' })
  }, [view, destinationId])

  const createBackup = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (loading || restoring) return
    if (!masterPw) { toast(translate("Mot de passe maître requis"), 'error'); return }
    setLoading(true)
    try {
      const pending = invoke<CreateBackupResponse>('create_backup', { request: { master_password: masterPw } })
      setMasterPw('')
      const r = await pending
      if (r.success) {
        let location = r.backup_path ?? null
        if (isAndroid && r.backup_path) {
          // Copy outside the app sandbox so the backup survives an uninstall.
          const name = r.backup_path.split('/').pop() ?? 'backup.svbackup'
          try {
            location = saveFileToPublic(r.backup_path, name, 'application/octet-stream')
          } catch (e: any) {
            toast(translate("Backup créé, mais copie vers Documents impossible : ") + (e?.message ?? e), 'error')
            location = null
          }
        }
        setLastSavedAt(location)
        if (location) toast(translate("Backup enregistré : {0}", location), 'success')
        setMasterPw(''); await searchBackups()
        setShowCreate(false)
        navigate('archives')
      }
      else toast(r.message, 'error')
    } catch (e: any) { toast(translate("Erreur : ") + e, 'error') }
    finally { setMasterPw(''); setLoading(false) }
  }

  const closeRestore = () => {
    if (restoring) return
    setShowRestore(false)
    setRestorePath(null)
    setRestorePw('')
    setCurrentPw('')
    setRestoreError('')
  }

  const confirmRestore = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (!restorePath || !restorePw || !currentPw || restoring || loading || (restoreMode === 'new_vault' && !newVaultName.trim())) return
    setRestoring(true)
    setRestoreError('')
    try {
      const pending = invoke<RestoreBackupResponse>('restore_backup', {
        request: { backup_path: restorePath, master_password: restorePw, current_password: currentPw, mode: restoreMode, new_vault_name: restoreMode === 'new_vault' ? newVaultName : null },
      })
      setRestorePw('')
      setCurrentPw('')
      const response = await pending
      if (response.success) {
        setShowRestore(false)
        setRestorePath(null)
        toast(response.message, 'success')
        if (restoreMode !== 'replace') {
          setRestoreReport(response)
          if (restoreMode === 'new_vault') useAuthStore.getState().setOverview(await vaults.list())
          await client.invalidateQueries()
          return
        }
        removeAndroidBiometricEnrollment(useAuthStore.getState().user?.username)
        await useAuthStore.getState().clearAuth()
        return
      }
      setRestoreError(response.message)
    } catch (error) {
      setRestoreError(String(error))
    } finally {
      setRestoring(false)
      setRestorePw('')
      setCurrentPw('')
    }
  }

  // Bound each browser read and IPC call; archive length has no fixed quota.
  const onAndroidFilePicked = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    e.target.value = ''
    if (!file || loading || restoring || client.isMutating({ mutationKey: remoteImportKey })) return
    const ensureCurrent = captureVaultContext()
    let importId: string | null = null
    setLoading(true)
    try {
      importId = await invoke<string>('begin_backup_import')
      let offset = 0
      while (offset < file.size) {
        const data = new Uint8Array(await file.slice(offset, offset + 65536).arrayBuffer())
        ensureCurrent()
        const next = await invoke<number>('append_backup_import', { importId, offset, data: Array.from(data) })
        if (next !== offset + data.length) throw new Error(translate("Import interrompu : position incohérente"))
        offset = next
      }
      const path = await invoke<string>('finish_backup_import', { importId, size: file.size })
      importId = null
      const meta = await invoke<BackupMetadata>('get_backup_metadata', { request: { backup_path: path } })
      setBackups(prev => [{ path, metadata: meta }, ...prev.filter(b => b.path !== path)])
      toast(translate("Backup importé — vous pouvez le restaurer"), 'success')
    } catch (err) { toast(translate("Erreur fichier : ") + String(err), 'error') }
    finally {
      if (importId) await invoke('cancel_backup_import', { importId }).catch(() => {})
      setLoading(false)
    }
  }

  const selectCustom = async () => {
    if (client.isMutating({ mutationKey: remoteImportKey })) return
    const ensureCurrent = captureVaultContext()
    if (isAndroid) { fileInputRef.current?.click(); return }
    try {
      const sel = await open({ multiple: false, filters: [{ name: 'SecureVault Backup', extensions: ['svbackup'] }] })
      ensureCurrent()
      if (sel && typeof sel === 'string') {
        try {
          const meta: BackupMetadata = await invoke('get_backup_metadata', { request: { backup_path: sel } })
          setBackups(previous => [{ path: sel, metadata: meta }, ...previous.filter(b => b.path !== sel)])
        } catch (e: any) { toast(translate("Erreur métadonnées : ") + e, 'error') }
      }
    } catch (e: any) { toast(translate("Erreur fichier : ") + e, 'error') }
  }

  const title = view === 'archives' ? translate("Toutes les sauvegardes") : view === 'new' ? translate("Ajouter une destination") : view === 'edit' ? translate("Modifier la destination") : view === 'manage' ? translate("Gérer la destination") : translate("Sauvegardes")
  const visibleBackups = view === 'overview' ? backups.slice(0, 3) : backups
  const closeCreate = () => { if (!loading) { setShowCreate(false); setMasterPw('') } }
  return (
    <WorkspacePage className="backup-page" title={title} description={view === 'overview' ? translate("Copies chiffrées du coffre « {0} ».", useAuthStore.getState().selectedVault?.name || translate("Coffre")) : undefined}
      actions={<><Button key="help" variant="ghost" icon={HelpCircle} onClick={() => setShowHelp(true)}>{translate("Comment ça fonctionne ?")}</Button>{view === 'overview' ? <Button key="archives" icon={Archive} onClick={() => navigate('archives')}>{translate("Voir toutes les sauvegardes")}</Button> : (view === 'archives' || view === 'manage') && <Button key="back" variant="secondary" icon={ArrowLeft} onClick={() => navigate('overview')}>{translate("Retour aux sauvegardes")}</Button>}</>}>
      {(view === 'overview' || view === 'archives') && <section className="workspace-panel workspace-stack" aria-labelledby="restore-section">
          <div className="workspace-actions backup-section-heading">
            <div className="workspace-row-copy"><h2 id="restore-section">{translate("Sauvegardes locales")}</h2><span>{backups.length}{" " + translate("archive")}{backups.length !== 1 ? 's' : ''}</span></div>
            {view === 'overview' ? <Button icon={HardDriveDownload} disabled={loading || restoring || remoteImporting} onClick={() => setShowCreate(true)}>{translate("Créer une sauvegarde")}</Button> : <div className="workspace-actions"><Button variant="ghost" icon={FolderOpen} onClick={selectCustom} disabled={loading || restoring || remoteImporting}>{translate("Ouvrir un fichier")}</Button><Button variant="ghost" className="ui-button-square" icon={RefreshCw} aria-label={translate("Actualiser")} title={translate("Actualiser")} onClick={searchBackups} loading={searching} /></div>}
          </div>
          {view === 'overview' && <div className="workspace-actions">
            <Button variant="secondary" icon={FolderOpen} onClick={selectCustom} disabled={loading || restoring || remoteImporting}>{translate("Ouvrir un fichier .svbackup")}</Button>
            <Button variant="ghost" icon={RefreshCw} onClick={searchBackups} loading={searching}>{translate("Actualiser")}</Button>
          </div>}
          <input ref={fileInputRef} type="file" hidden onChange={onAndroidFilePicked} />
          {searchError && <p className="workspace-error" role="alert">{translate("Impossible de rechercher les sauvegardes.") + " "}{searchError}</p>}
          {searching && <p role="status" className="workspace-label"><Spinner size={17} />{" " + translate("Recherche des archives…")}</p>}
          {!searching && !backups.length && <p className="workspace-empty">{translate("Aucune archive locale.")}</p>}
          {lastSavedAt && <p role="status">{translate("Sauvegarde enregistrée dans") + " "}{lastSavedAt}</p>}
          {!!visibleBackups.length && <ul className="workspace-list">
            {visibleBackups.map(({ path, metadata }) => (
              <li key={path} className="workspace-row">
                <div className="workspace-row-copy">
                  <strong>{filename(path)}</strong>
                  {metadata.version === 'remote-encrypted-v1'
                    ? <span>{translate("Métadonnées chiffrées · mot de passe du coffre d’origine requis")}</span>
                    : <><span>{new Date(metadata.created_at).toLocaleString(locale())}</span><span>{metadata.username} · {metadata.device_name}</span></>}
                </div>
                <Button variant="secondary" disabled={loading || restoring || remoteImporting} onClick={() => {
                  if (client.isMutating({ mutationKey: remoteImportKey })) return
                  setRestorePath(path)
                  setRestoreError('')
                  setShowRestore(true)
                }} aria-label={translate("Restaurer {0}", filename(path))}>{translate("Restaurer")}</Button>
              </li>
            ))}
          </ul>}
          {view === 'overview' && backups.length > visibleBackups.length && <div><Button variant="ghost" onClick={() => navigate('archives')}>{translate("Afficher les") + " "}{backups.length}{" " + translate("archives locales")}</Button></div>}
        </section>}

      <RemoteBackupPanel view={view} destinationId={destinationId} navigate={navigate} disabled={loading || restoring} onRestore={path => {
        setRestorePath(path)
        setRestoreError('')
        setShowRestore(true)
        void searchBackups()
      }} />

      <BackupHelp open={showHelp} onClose={() => setShowHelp(false)} />
      <Modal open={showCreate} onClose={closeCreate} title={translate("Créer une sauvegarde locale")}>
        <form className="workspace-stack" onSubmit={createBackup}>
          <p>{isAndroid ? translate("Une copie sera enregistrée dans Documents sur cet appareil.") : translate("Une copie sera enregistrée dans le dossier de sauvegardes du coffre.")}</p>
          <Input label={translate("Mot de passe maître")} type="password" autoComplete="current-password" value={masterPw} onChange={event => setMasterPw(event.target.value)} required disabled={loading || restoring} hint={translate("Ce mot de passe permettra de restaurer cette archive, même sur un autre appareil.")} />
          <div className="workspace-actions"><Button variant="secondary" disabled={loading} onClick={closeCreate}>{translate("Annuler")}</Button><Button type="submit" icon={HardDriveDownload} loading={loading} disabled={!masterPw || restoring}>{translate("Créer la sauvegarde")}</Button></div>
        </form>
      </Modal>
      <Modal open={restoreReport !== null} onClose={() => setRestoreReport(null)} title={translate("Résultat de la restauration")}>
        <div className="workspace-stack">
          <p>{restoreReport?.message}</p>
          {restoreReport?.safety_backup_path && <p className="break-all">{translate("Sauvegarde de sécurité :") + " "}{restoreReport.safety_backup_path}</p>}
          {restoreReport?.merge_report?.incompatibilities.map((reason, index) => <p key={index}>{reason}</p>)}
          <Button onClick={() => setRestoreReport(null)}>{translate("Fermer")}</Button>
        </div>
      </Modal>
      <Modal open={showRestore} onClose={closeRestore} title={translate("Restaurer une sauvegarde")}>
        <form className="workspace-stack" onSubmit={confirmRestore}>
          <p>{translate("Archive :") + " "}<strong>{restorePath && filename(restorePath)}</strong></p>
          <label className="workspace-field">{translate("Mode de restauration")}<select value={restoreMode} disabled={restoring} onChange={event => setRestoreMode(event.target.value as RestoreMode)}>
              <option value="new_vault">{translate("Nouveau coffre indépendant")}</option>
              <option value="merge">{translate("Fusionner les éléments")}</option>
              <option value="replace">{translate("Remplacer intégralement le coffre")}</option>
            </select>
          </label>
          {restoreMode === 'new_vault' && <Input label={translate("Nom du nouveau coffre")} value={newVaultName} required disabled={restoring} onChange={event => setNewVaultName(event.target.value)} />}
          {restoreMode === 'replace' && <p className="workspace-danger">{translate("Le contenu actuel sera remplacé après création d’une sauvegarde de sécurité.")}</p>}
          <Input type="password" label={translate("Mot de passe de la sauvegarde")} value={restorePw} required disabled={restoring}
            hint={translate("Utilisez le mot de passe maître du coffre source à la date de la sauvegarde.")}
            onChange={(event) => setRestorePw(event.target.value)} />
          <Input type="password" label={translate("Mot de passe du coffre actuel")} value={currentPw} required disabled={restoring}
            hint={translate("Réauthentification du coffre ouvert.")}
            onChange={(event) => setCurrentPw(event.target.value)} autoComplete="current-password" />
          {restoreError && <p className="workspace-error" role="alert">{restoreError}</p>}
          <div className="workspace-actions">
            <Button variant="secondary" onClick={closeRestore} disabled={restoring}>{translate("Annuler")}</Button>
            <Button variant={restoreMode === 'replace' ? 'danger' : 'primary'} type="submit" loading={restoring} disabled={!restorePw || !currentPw || (restoreMode === 'new_vault' && !newVaultName.trim())}>{restoreMode === 'replace' ? translate("Restaurer et remplacer") : restoreMode === 'merge' ? translate("Fusionner") : translate("Restaurer dans un nouveau coffre")}</Button>
          </div>
        </form>
      </Modal>
    </WorkspacePage>
  )
}
