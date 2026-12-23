import { translate } from "../lib/language"
import { useState } from 'react'
import { save } from '@tauri-apps/plugin-dialog'
import { Download, Paperclip } from 'lucide-react'
import { Button } from '../design-system/atoms'
import { useToast } from '../design-system/organisms'
import { captureVaultContext, invoke } from '../lib/vault-context'
import { hasAndroidStorage, saveFileToPublic } from '../lib/public-storage'
import { files, type SecureFile } from '../lib/vault-service'

export default function ImportedAttachments({ documents, kind, id }: { documents: SecureFile[]; kind: 'passwords' | 'secure_notes'; id: number }) {
  const linked = documents.filter(file => file.attachment_owners?.some(owner => owner.kind === kind && owner.id === id))
  const [exporting, setExporting] = useState<number | null>(null)
  const { toast } = useToast()
  if (!linked.length) return null

  const exportFile = async (file: SecureFile) => {
    const ensureCurrent = captureVaultContext()
    setExporting(file.id)
    try {
      if (hasAndroidStorage()) {
        const staged = await files.decryptToPath(file.id)
        try { ensureCurrent(); saveFileToPublic(staged, file.filename, file.mime_type || 'application/octet-stream') }
        finally { await invoke('cleanup_decrypted_files') }
      } else {
        const destination = await save({ defaultPath: file.filename })
        ensureCurrent()
        if (!destination) return
        await files.decryptToPath(file.id, destination)
      }
      toast(translate("Pièce jointe exportée"), 'success')
    } catch (error) { toast(translate("Export impossible. {0}", String(error)), 'error') }
    finally { setExporting(null) }
  }

  return <section className="workspace-stack notes-attachment" aria-label={translate("Pièces jointes importées")}>
    {linked.map(file => <div key={file.id} className="workspace-actions">
      <Paperclip size={16} aria-hidden="true" /><span className="break-all">{file.filename}</span>
      <Button variant="secondary" size="sm" icon={Download} loading={exporting === file.id} disabled={exporting !== null && exporting !== file.id} aria-label={translate("Exporter {0}", file.filename)} onClick={() => void exportFile(file)}>{translate("Exporter")}</Button>
    </div>)}
  </section>
}
