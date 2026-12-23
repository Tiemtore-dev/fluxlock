import { translate } from "../lib/language"
import { useEffect, useState } from 'react'
import { useQuery, useQueries, useMutation, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { Folder, FolderPlus, Pencil, Trash2 } from 'lucide-react'
import { WorkspacePage } from '../design-system/layouts'
import { Button, Input, Spinner } from '../design-system/atoms'
import { Modal } from '../design-system/molecules'
import { useToast } from '../design-system/organisms'
import { invoke } from '../lib/vault-context'
import { useAuthStore } from '../stores/authStore'
import { passwords, notes, files, keys, paymentCards, identityDocuments, autofillProfiles, passkeys } from '../lib/vault-service'

type VaultFolder = { id: string; parent_id: string | null; name: string }
type Member = { kind: string; id: number; folder_id: string | null; title?: string }
type Overview = { folders: VaultFolder[]; members: Member[] }
type FolderRequest =
  | { action: 'create'; name: string; parent_id: string | null }
  | { action: 'edit'; id: string; name: string; parent_id: string | null }
  | { action: 'delete'; id: string }
  | { action: 'assign'; kind: string; id: number; folder_id: string | null }

const memberTypes = [
  { kind: 'passwords', label: 'Mots de passe', to: '/passwords', read: async () => (await passwords.list()).map(p => ({ id: p.id, title: p.title })) },
  { kind: 'secure_notes', label: 'Notes', to: '/notes', read: async () => {
    const result = []
    for (let offset = 0; ; offset += 100) {
      const page = await notes.list('', offset, 100)
      result.push(...page.items.map(n => ({ id: n.id, title: n.title })))
      if (offset + page.items.length >= page.total || !page.items.length) return result
    }
  } },
  { kind: 'secure_files', label: 'Fichiers', to: '/files', read: async () => (await files.list()).map(f => ({ id: f.id, title: f.filename })) },
  { kind: 'secure_keys', label: 'Clés cryptographiques', to: '/keys', read: async () => (await keys.list()).map(k => ({ id: k.id, title: k.key_name })) },
  { kind: 'payment_cards', label: 'Cartes bancaires', to: '/cards', read: async () => (await paymentCards.list()).map(c => ({ id: c.id, title: c.title })) },
  { kind: 'identity_documents', label: 'Documents d’identité', to: '/identities', read: async () => (await identityDocuments.list()).map(d => ({ id: d.id, title: d.title })) },
  { kind: 'autofill_profiles', label: 'Profils d’adresses', to: '/identities', read: async () => (await autofillProfiles.list()).map(p => ({ id: p.id, title: p.title })) },
  { kind: 'passkeys', label: 'Passkeys', to: '/passkeys', read: async () => (await passkeys.list()).map(p => ({ id: p.id, title: p.rp_name || p.rp_id })) },
  { kind: 'totp_entries', label: 'Codes 2FA autonomes', to: '/totp', read: async () => [] },
]

function orderedFolders(folders: VaultFolder[], parent: string | null = null, depth = 0): { folder: VaultFolder; depth: number }[] {
  return folders.filter(f => f.parent_id === parent).sort((a, b) => a.name.localeCompare(b.name))
    .flatMap(folder => [{ folder, depth }, ...orderedFolders(folders, folder.id, depth + 1)])
}

function folderLabel(folder: VaultFolder) {
  return folder.id === 'default' ? translate("Par défaut") : folder.name
}

function folderPath(folder: VaultFolder, folders: VaultFolder[]): string {
  const parent = folders.find(f => f.id === folder.parent_id)
  return parent ? folderPath(parent, folders) + ' / ' + folderLabel(folder) : folderLabel(folder)
}

export default function FoldersPage() {
  const vaultId = useAuthStore(s => s.selectedVault?.id)
  const client = useQueryClient()
  const { toast } = useToast()
  const [selected, setSelected] = useState('folders')
  const [kind, setKind] = useState('all')
  const [editor, setEditor] = useState<{ id?: string; name: string; parent_id: string | null } | null>(null)
  const [deleting, setDeleting] = useState<VaultFolder | null>(null)
  const overview = useQuery({ queryKey: ['vault-folders', vaultId], queryFn: () => invoke<Overview>('list_vault_folders') })
  const change = useMutation({
    mutationFn: (request: FolderRequest) => invoke<void>('change_vault_folder', { request }),
    onSuccess: async () => {
      setEditor(null); setDeleting(null)
      await client.invalidateQueries({ queryKey: ['vault-folders', vaultId] })
      toast(translate("Organisation enregistrée"), 'success')
    },
    onError: reason => toast(String(reason), 'error'),
  })
  const folders = overview.data?.folders || []
  const tree = orderedFolders(folders)
  const members = overview.data?.members || []
  const current = folders.find(f => f.id === selected)
  useEffect(() => {
    if (overview.data && selected !== 'folders' && selected !== 'all' && !current) {
      setSelected('folders'); setKind('all')
    }
  }, [overview.data, selected, current])
  const inFolder = members.filter(m => selected === 'all' || (m.folder_id || 'default') === selected)
  const visible = inFolder.filter(m => kind === 'all' || m.kind === kind)
  const labels = useQueries({ queries: memberTypes.map(type => ({
    queryKey: ['folder-titles', vaultId, type.kind],
    queryFn: type.read,
    enabled: !!overview.data && type.kind !== 'totp_entries' && visible.some(member => member.kind === type.kind),
  })) })
  const openFolder = (id: string) => { setSelected(id); setKind('all') }
  const count = (id: string) => members.filter(m => (m.folder_id || 'default') === id).length
  const titleFor = (member: Member) => {
    const result = labels[memberTypes.findIndex(type => type.kind === member.kind)]
    return member.title || result?.data?.find(p => p.id === member.id)?.title || (result?.isFetching ? translate("Chargement…") : translate("Fiche n°{0}", member.id))
  }
  const newFolder = () => setEditor({ name: '', parent_id: current?.id || null })

  return <WorkspacePage title={translate("Dossiers")} description={translate("Organisez les fiches de votre coffre dans des dossiers et sous-dossiers.")}
    actions={<Button icon={FolderPlus} disabled={!overview.data || change.isPending} onClick={newFolder}>{translate("Nouveau dossier")}</Button>}>
    {overview.isError ? <p role="alert" className="workspace-panel">{String(overview.error)}</p> : overview.isLoading ? <p role="status"><Spinner size={20} />{" " + translate("Chargement…")}</p> :
      <div className="folder-layout">
        <section className="workspace-panel workspace-stack" aria-label={translate("Arborescence des dossiers")}>
          <h2>{translate("Arborescence")}</h2>
          <button className="folder-navigation" aria-pressed={selected === 'folders'} onClick={() => openFolder('folders')}>{translate("Tous les dossiers") + " "}<span>{folders.length}</span></button>
          <button className="folder-navigation" aria-pressed={selected === 'all'} onClick={() => openFolder('all')}>{translate("Toutes les fiches") + " "}<span>{members.length}</span></button>
          {tree.map(({ folder, depth }) => <button key={folder.id} className="folder-navigation"
            style={{ paddingInlineStart: 10 + Math.min(depth, 8) * 12 }} aria-pressed={selected === folder.id}
            title={folderPath(folder, folders)} onClick={() => openFolder(folder.id)}>
            <Folder size={17} aria-hidden="true" /><span className="folder-name">{folderLabel(folder)}</span><span>{count(folder.id)}</span>
          </button>)}
        </section>
        <section className="workspace-panel workspace-stack">
          <div className="workspace-actions" style={{ justifyContent: 'space-between', flexWrap: 'wrap' }}>
            <h2>{current ? folderPath(current, folders) : selected === 'folders' ? translate("Dossiers du coffre") : translate("Toutes les fiches")}</h2>
            {current && current.id !== 'default' && <div className="workspace-actions">
              <Button size="sm" variant="ghost" icon={Pencil} onClick={() => setEditor({ ...current })}>{translate("Modifier")}</Button>
              <Button size="sm" variant="ghost" icon={Trash2} onClick={() => setDeleting(current)}>{translate("Supprimer")}</Button>
            </div>}
          </div>
          {(current || selected === 'folders') && <ul className="workspace-list">
            {folders.filter(folder => folder.parent_id === (current?.id || null)).sort((a, b) => a.name.localeCompare(b.name)).map(folder =>
              <li key={folder.id} className="workspace-row">
                <button className="folder-navigation" onClick={() => openFolder(folder.id)}>
                  <Folder size={20} aria-hidden="true" /><span className="folder-name">{folderLabel(folder)}</span><span>{count(folder.id)}{" " + translate("fiche(s)")}</span>
                </button>
              </li>
            )}
          </ul>}
          {selected !== 'folders' && <>
          <label className="workspace-stack"><span>{translate("Type de fiche")}</span>
            <select className="folder-select" value={kind} onChange={e => setKind(e.target.value)}>
              <option value="all">{translate("Tous les types (")}{inFolder.length})</option>
              {memberTypes.map(t => <option key={t.kind} value={t.kind}>{translate(t.label)} ({inFolder.filter(m => m.kind === t.kind).length})</option>)}
            </select>
          </label>
          {labels.filter(label => label.isError).map((label, index) => <p key={index} role="alert">{String(label.error)}</p>)}
          {visible.length === 0 ? <p className="workspace-empty">{translate("Aucune fiche dans cette sélection.")}</p> : <ul className="workspace-list">
            {visible.map(member => {
              const type = memberTypes.find(type => type.kind === member.kind)
              return <li className="workspace-row" key={member.kind + ':' + member.id}>
              <div className="workspace-row-copy"><strong>{titleFor(member)}</strong>
                <span>{type && translate(type.label)}</span>
                {type && <Link to={type.to}>{translate("Ouvrir") + " "}{type.label.toLowerCase()}</Link>}
              </div>
              <label className="workspace-stack"><span>{translate("Déplacer vers")}</span>
                <select className="folder-select" aria-label={translate("Dossier de {0}", titleFor(member))} value={member.folder_id || 'default'}
                  disabled={change.isPending} onChange={e => change.mutate({ action: 'assign', kind: member.kind, id: member.id, folder_id: e.target.value })}>
                  {tree.map(({ folder }) => <option key={folder.id} value={folder.id}>{folderPath(folder, folders)}</option>)}
                </select>
              </label>
            </li>})}
          </ul>}
          </>}
        </section>
      </div>}
    {editor && <Modal open title={editor.id ? translate("Modifier le dossier") : translate("Créer un dossier")} onClose={() => setEditor(null)}>
      <form className="workspace-stack" onSubmit={e => {
        e.preventDefault()
        const { id, name, parent_id } = editor
        change.mutate(id ? { action: 'edit', id, name, parent_id } : { action: 'create', name, parent_id })
      }}>
        <Input label={translate("Nom du dossier")} value={editor.name} required maxLength={256} onChange={e => setEditor({ ...editor, name: e.target.value })} />
        <label className="workspace-stack"><span>{translate("Dossier parent")}</span>
          <select className="folder-select" value={editor.parent_id || ''} onChange={e => setEditor({ ...editor, parent_id: e.target.value || null })}>
            <option value="">{translate("Racine du coffre")}</option>
            {tree.filter(({ folder }) => folder.id !== editor.id).map(({ folder }) => <option key={folder.id} value={folder.id}>{folderPath(folder, folders)}</option>)}
          </select>
        </label>
        <Button type="submit" disabled={change.isPending || !editor.name.trim()}>{translate("Enregistrer")}</Button>
      </form>
    </Modal>}
    {deleting && <Modal open title={translate("Supprimer le dossier")} onClose={() => setDeleting(null)}>
      <div className="workspace-stack"><p>{translate("Supprimer « {0} » ? Le dossier doit être vide de fiches et de sous-dossiers.", deleting.name)}</p>
        <Button variant="danger" disabled={change.isPending} onClick={() => {
          change.mutate({ action: 'delete', id: deleting.id }, { onSuccess: () => openFolder('folders') })
        }}>{translate("Supprimer")}</Button>
      </div>
    </Modal>}
  </WorkspacePage>
}
