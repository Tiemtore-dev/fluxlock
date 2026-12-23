import { translate, locale } from "../lib/language"
import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { Copy, FileText, Trash2 } from 'lucide-react'
import { WorkspacePage } from '../design-system/layouts'
import { Button, Badge, Spinner } from '../design-system/atoms'
import { SearchBar } from '../design-system/molecules'
import { useToast } from '../design-system/organisms'
import { useClipboard } from '../hooks/useClipboard'
import { shares } from '../lib/vault-service'
import IdentitySharingPanel from './IdentitySharingPanel'

export default function SharesPage() {
  const { toast } = useToast()
  const copy = useClipboard()
  const [search, setSearch] = useState('')
  const [filter, setFilter] = useState<'all' | 'active' | 'expired'>('all')
  const client = useQueryClient()
  const query = useQuery({ queryKey: ['userShares'], queryFn: shares.list })

  const revoke = useMutation({
    mutationFn: shares.revoke,
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['userShares'] })
      toast(translate("Partage révoqué"), 'success')
    },
  })

  const term = search.trim().toLocaleLowerCase()
  const now = Date.now()
  const entries = (query.data ?? []).map((share) => ({ share, expired: Date.parse(share.expires_at) <= now }))
  const filtered = entries.filter(({ share, expired }) =>
    (filter === 'all' || (filter === 'expired') === expired) &&
    (share.recipient_email.toLocaleLowerCase().includes(term) || share.filename?.toLocaleLowerCase().includes(term))
  )

  return (
    <WorkspacePage title={translate("Fichiers partagés")} description={translate("Gérez vos contacts et échangez des documents chiffrés.")}
      actions={<Link to="/files" className="workspace-link">{translate("Retour aux fichiers")}</Link>}>
      <IdentitySharingPanel />
      <section className="workspace-panel workspace-stack collection-panel" aria-labelledby="share-list">
        <h2 id="share-list">{translate("Liens de partage")}</h2>
        <SearchBar value={search} onChange={setSearch} placeholder={translate("Rechercher par document ou destinataire…")} />
        <div className="workspace-segments" role="group" aria-label={translate("État des liens")}>
          <button type="button" aria-pressed={filter === 'all'} onClick={() => setFilter('all')}>{translate("Tous")}</button>
          <button type="button" aria-pressed={filter === 'active'} onClick={() => setFilter('active')}>{translate("Actifs")}</button>
          <button type="button" aria-pressed={filter === 'expired'} onClick={() => setFilter('expired')}>{translate("Expirés")}</button>
        </div>
        {query.isPending ? <p role="status" className="workspace-label"><Spinner size={18} />{" " + translate("Chargement…")}</p> :
          query.isError ? <div className="workspace-actions">
            <p role="alert" className="workspace-error">{translate("Impossible de charger les partages.")}</p>
            <Button variant="secondary" onClick={() => void query.refetch()}>{translate("Réessayer")}</Button>
          </div> : filtered.length === 0 ? (
          <p className="workspace-empty">{entries.length ? translate("Aucun lien ne correspond à ce filtre.") : translate("Aucun lien de partage enregistré.")}</p>
        ) : (
          <ul className="workspace-list shares-list">
            {filtered.map(({ share, expired }) => <li key={share.id} className="workspace-row">
              <span className="workspace-icon" aria-hidden="true"><FileText size={18} /></span>
              <div className="workspace-row-copy">
                <strong>{share.filename || translate("Fichier n° {0}", share.file_id)}</strong>
                <span>{share.recipient_email}</span>
                <span>{expired ? translate("Expiré le") : translate("Expire le")} {new Date(share.expires_at).toLocaleString(locale())} · {share.access_count}{" " + translate("accès")}</span>
              </div>
              <Badge variant={expired ? 'warning' : 'success'}>{expired ? translate("Expiré") : translate("Actif")}</Badge>
              <div className="workspace-actions">
                {!expired && <Button size="sm" variant="secondary" icon={Copy} onClick={async () => {
                  try {
                    await copy(`securevault://share/${share.share_token}`)
                    toast(translate("Lien copié"), 'success')
                  } catch {
                    toast(translate("Impossible de copier le lien"), 'error')
                  }
                }}>{translate("Copier le lien")}</Button>}
                <Button size="sm" variant="ghost" icon={Trash2} disabled={revoke.isPending}
                  onClick={() => {
                    if (confirm(translate("Révoquer le partage avec {0} ?", share.recipient_email))) revoke.mutate(share.id)
                  }}>{translate("Révoquer")}</Button>
              </div>
            </li>)}
          </ul>
        )}
        {revoke.isError && <p role="alert" className="workspace-error">{translate("Impossible de révoquer le partage.")}</p>}
      </section>
    </WorkspacePage>
  )
}
