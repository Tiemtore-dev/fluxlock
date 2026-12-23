import { translate, locale } from "../lib/language"
import { useState, useEffect } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate } from 'react-router-dom'
import { open, save } from '@tauri-apps/plugin-dialog'
import { hasAndroidStorage, saveFileToPublic } from '../lib/public-storage'
import { listen } from '@tauri-apps/api/event'
import { invoke, captureVaultContext } from '../lib/vault-context'
import {
  Upload, Download, Trash2, FileText, Image, Film, Music, Archive,
  File as FileIcon, AlertCircle,
} from 'lucide-react'
import { files as filesSvc, type SecureFile } from '../lib/vault-service'
import { useAuthStore } from '../stores/authStore'
import { WorkspacePage } from '../design-system/layouts'
import { Button, Spinner } from '../design-system/atoms'
import { SearchBar, Modal } from '../design-system/molecules'
import { useToast } from '../design-system/organisms'

/** If a backend error indicates expired session, logout and redirect */
function useSessionGuard() {
  const clearAuth = useAuthStore((s) => s.clearAuth)
  const navigate = useNavigate()
  return (error: unknown) => {
    const msg = String(error)
    if (msg.includes('Non authentifié') || msg.includes('not authenticated')) {
      clearAuth()
      navigate('/login')
    }
  }
}

/* ───── helpers ───── */
const fmtSize = (b: number) => {
  if (b === 0) return '0 B'
  const k = 1024, s = ['B', 'KB', 'MB', 'GB']
  const i = Math.floor(Math.log(b) / Math.log(k))
  return `${parseFloat((b / Math.pow(k, i)).toFixed(2))} ${s[i]}`
}

const fmtDate = (d: string) =>
  new Date(d).toLocaleDateString(locale(), { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })

const mimeIcon = (mime?: string) => {
  const s: React.CSSProperties = { width: 28, height: 28 }
  if (!mime) return <FileIcon style={{ ...s, color: 'var(--text-muted)' }} />
  if (mime.startsWith('image/')) return <Image style={{ ...s, color: 'var(--accent)' }} />
  if (mime.startsWith('video/')) return <Film style={{ ...s, color: 'var(--text-muted)' }} />
  if (mime.startsWith('audio/')) return <Music style={{ ...s, color: 'var(--text-muted)' }} />
  if (mime.includes('zip') || mime.includes('compressed')) return <Archive style={{ ...s, color: 'var(--text-muted)' }} />
  if (mime.startsWith('text/') || mime.includes('pdf')) return <FileText style={{ ...s, color: 'var(--text-muted)' }} />
  return <FileIcon style={{ ...s, color: 'var(--text-muted)' }} />
}

/* ───── component ───── */
const FilesPage = () => {
  const qc = useQueryClient()
  const { toast } = useToast()
  const guardSession = useSessionGuard()
  const [search, setSearch] = useState('')
  const [showUpload, setShowUpload] = useState(false)
  const [selectedName, setSelectedName] = useState<string | null>(null)
  const [selectedPath, setSelectedPath] = useState<string | null>(null)
  const [uploadErr, setUploadErr] = useState('')
  const [uploading, setUploading] = useState(false)
  const [progress, setProgress] = useState(0)
  const [progressMsg, setProgressMsg] = useState('')
  const [showProgress, setShowProgress] = useState(false)
  const [isReadonly, setIsReadonly] = useState(false)

  // Check readonly status
  useEffect(() => {
    invoke<{ is_readonly: boolean }>('get_security_status')
      .then((s) => setIsReadonly(s.is_readonly))
      .catch(() => {})
  }, [])

  /* encryption / decryption progress listeners */
  useEffect(() => {
    let offEnc: (() => void) | null = null
    let offDec: (() => void) | null = null
    const setup = async () => {
      const handler = (e: { payload: { progress: number; message: string } }) => {
        setProgress(e.payload.progress)
        setProgressMsg(e.payload.message)
        setShowProgress(true)
        if (e.payload.progress === 100) setTimeout(() => { setShowProgress(false); setProgress(0); setProgressMsg('') }, 1500)
      }
      offEnc = await listen<any>('file-encryption-progress', handler)
      offDec = await listen<any>('file-decryption-progress', handler)
    }
    setup()
    return () => { offEnc?.(); offDec?.() }
  }, [])

  const { data: list = [], isLoading, isError, error: queryError, refetch } = useQuery({
    queryKey: ['secureFiles'],
    queryFn: filesSvc.list,
    retry: 1,
  })

  // Surface query errors
  useEffect(() => {
    if (isError && queryError) {
      console.error('[FilesPage] list query error:', queryError)
      guardSession(queryError)
    }
  }, [isError, queryError])

  const handleMutError = (label: string) => (e: unknown) => {
    console.error(`[FilesPage] ${label} error:`, e)
    toast(translate("Erreur : ") + String(e), 'error')
    guardSession(e)
  }

  const createMut = useMutation({
    mutationFn: ({ path, name }: { path: string; name?: string }) => filesSvc.createFromPath(path, name),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['secureFiles'] }); closeUpload(); toast(translate("Fichier chiffré et ajouté"), 'success') },
    onError: (e: Error) => { setUploadErr(String(e) || translate("Erreur")); handleMutError('createFromPath')(e) },
  })
  const deleteMut = useMutation({
    mutationFn: (id: number) => filesSvc.delete(id),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['secureFiles'] }); toast(translate("Fichier supprimé"), 'success') },
    onError: handleMutError('delete'),
  })

  const filtered = list.filter((f) => f.filename.toLowerCase().includes(search.toLowerCase()))

  const closeUpload = () => { setShowUpload(false); setSelectedName(null); setSelectedPath(null); setUploadErr('') }

  const handleSelect = async () => {
    const ensureCurrent = captureVaultContext()
    try {
      const sel = await open({ multiple: false })
      ensureCurrent()
      if (!sel || Array.isArray(sel)) return
      setSelectedPath(sel)
      const rawTail = sel.split('/').pop() || sel.split('\\').pop() || 'fichier'
      let decoded = rawTail
      try { decoded = decodeURIComponent(rawTail) } catch { /* keep raw */ }
      setSelectedName(decoded.split(':').pop() || decoded || 'fichier')
      setUploadErr('')
    } catch (e) {
      console.error('[FilesPage] file dialog error:', e)
      setUploadErr(translate("Erreur ouverture du sélecteur de fichier : ") + String(e))
    }
  }

  const handleUpload = async () => {
    if (!selectedPath) return
    const ensureCurrent = captureVaultContext()
    setUploading(true); setShowProgress(true); setProgress(0); setProgressMsg(translate("Préparation du flux chiffré…")); setUploadErr('')
    try {
      ensureCurrent()
      await createMut.mutateAsync({ path: selectedPath, name: selectedName || undefined })
    } catch (e) { console.error('[FilesPage] upload error:', e); setUploadErr(String(e)) }
    finally { setUploading(false) }
  }

  const handleDownload = async (f: SecureFile) => {
    const ensureCurrent = captureVaultContext()
    setShowProgress(true); setProgress(0); setProgressMsg(translate("Préparation…"))
    try {
      if (hasAndroidStorage()) {
        const stagedPath = await filesSvc.decryptToPath(f.id)
        ensureCurrent()
        try {
          const destination = saveFileToPublic(stagedPath, f.filename, f.mime_type || 'application/octet-stream')
          toast(translate("Fichier exporté dans {0}", destination), 'success')
        } finally { await invoke('cleanup_decrypted_files') }
      } else {
        const destination = await save({ defaultPath: f.filename })
        ensureCurrent()
        if (!destination) return
        await filesSvc.decryptToPath(f.id, destination)
        toast(translate("« {0} » exporté", f.filename), 'success')
      }
    } catch (error) {
      toast(translate("Export impossible. {0}", String(error)), 'error')
    } finally {
      setShowProgress(false)
    }

  }

  return (
    <WorkspacePage title={translate("Fichiers chiffrés")} description={translate("Ajoutez des documents au coffre et exportez-les lorsque vous en avez besoin.")}
      actions={<>
        <Link to="/shares" className="workspace-link">{translate("Fichiers partagés")}</Link>
        <Button icon={Upload} onClick={() => setShowUpload(true)} disabled={isReadonly}>{translate("Ajouter un fichier")}</Button>
      </>}>
      {isReadonly && <p role="status" className="workspace-error">{translate("Le coffre est en lecture seule. Les modifications sont désactivées.")}</p>}
      {showProgress && <section className="workspace-panel workspace-stack" role="status">
        <div className="workspace-actions"><h2>{progressMsg}</h2><span className="workspace-label">{progress} %</span></div>
        <progress value={progress} max={100} aria-label={progressMsg || translate("Opération sur un fichier")} />
      </section>}
      <section className="workspace-panel workspace-stack collection-panel" aria-labelledby="file-list">
        <h2 id="file-list">{translate("Documents du coffre")}</h2>
        <SearchBar value={search} onChange={setSearch} placeholder={translate("Rechercher un fichier…")} />
        {isLoading ? <p role="status" className="workspace-label"><Spinner size={18} />{" " + translate("Chargement…")}</p> :
          isError ? <div className="workspace-stack">
            <p role="alert" className="workspace-error">{translate("Impossible de charger les fichiers.") + " "}{String(queryError)}</p>
            <div><Button variant="secondary" onClick={() => void refetch()}>{translate("Réessayer")}</Button></div>
          </div> : filtered.length === 0 ? (
          <p className="workspace-empty">{search ? translate("Aucun fichier ne correspond à votre recherche.") : translate("Ajoutez votre premier document pour le chiffrer.")}</p>
        ) : (
          <ul className="workspace-list">
            {filtered.map((file) => (
              <li key={file.id} className="workspace-row">
                <span className="workspace-icon" aria-hidden="true">{mimeIcon(file.mime_type)}</span>
                <div className="workspace-row-copy">
                  <strong>{file.filename}</strong>
                  {file.legacy_binding && <p>{translate("Ancien format : la liaison entre ce nom et son contenu n’est pas authentifiée. Vérifiez le document avant de le réimporter.")}</p>}
                  <span>{fmtSize(file.file_size)} · {fmtDate(file.created_at)}</span>
                </div>
                <div className="workspace-actions">
                  <Button variant="secondary" size="sm" icon={Download} onClick={() => void handleDownload(file)}
                    aria-label={translate("Exporter {0}", file.filename)}>{translate("Exporter")}</Button>
                  <Button variant="ghost" size="sm" icon={Trash2} disabled={isReadonly}
                    aria-label={translate("Supprimer {0}", file.filename)}
                    onClick={() => { if (confirm(translate("Supprimer « {0} » ?", file.filename))) deleteMut.mutate(file.id) }} />
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* Upload modal */}
      <Modal open={showUpload} onClose={closeUpload} title={translate("Ajouter un fichier")}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-4)' }}>
          <button onClick={handleSelect} style={{
            width: '100%', padding: 'var(--space-6)', border: '1px solid var(--border-hover)', borderRadius: 'var(--radius-lg)',
            background: 'transparent', color: 'var(--text-secondary)', fontFamily: 'var(--font-body)', fontSize: 'var(--text-sm)',
            cursor: 'pointer', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 'var(--space-2)',
            transition: 'border-color var(--transition-fast)',
          }}>
            <Upload size={18} />{" " + translate("Choisir un fichier")}</button>

          {selectedName && (
            <div style={{ background: 'var(--bg-elevated)', borderRadius: 'var(--radius-md)', padding: 'var(--space-3)', display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
              <FileIcon size={18} style={{ color: 'var(--accent)' }} />
              <span style={{ fontSize: 'var(--text-sm)', color: 'var(--text-primary)', fontFamily: 'var(--font-body)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{selectedName}</span>
            </div>
          )}

          {uploadErr && (
            <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)', padding: 'var(--space-3)', background: 'var(--danger-muted)', borderRadius: 'var(--radius-md)' }}>
              <AlertCircle size={16} style={{ color: 'var(--danger)', flexShrink: 0 }} />
              <span style={{ fontSize: 'var(--text-sm)', color: 'var(--danger)', fontFamily: 'var(--font-body)' }}>{uploadErr}</span>
            </div>
          )}

          <p style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', fontFamily: 'var(--font-body)' }}>{translate("Le document est chiffré dès son ajout au coffre.")}</p>

          <div style={{ display: 'flex', gap: 'var(--space-3)', paddingTop: 'var(--space-2)' }}>
            <Button fullWidth onClick={handleUpload} loading={uploading} disabled={!selectedPath}>{translate("Chiffrer et ajouter")}</Button>
            <Button fullWidth variant="secondary" onClick={closeUpload}>{translate("Annuler")}</Button>
          </div>
        </div>
      </Modal>

    </WorkspacePage>
  )
}

export default FilesPage
