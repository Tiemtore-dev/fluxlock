import { translate } from "../lib/language"
import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Trash2 } from 'lucide-react'
import { passkeys } from '../lib/vault-service'
import { WorkspacePage } from '../design-system/layouts'
import { Button, Spinner, Badge } from '../design-system/atoms'
import { SearchBar } from '../design-system/molecules'
import { useToast } from '../design-system/organisms'

export default function PasskeysPage() {
  const queryClient = useQueryClient()
  const { toast } = useToast()
  const [search, setSearch] = useState('')
  const { data: list = [], isLoading, error } = useQuery({ queryKey: ['passkeys'], queryFn: passkeys.list })
  const deleteMut = useMutation({
    mutationFn: (id: number) => passkeys.delete(id),
    onSuccess: () => { void queryClient.invalidateQueries({ queryKey: ['passkeys'] }); toast(translate("Passkey supprimée du coffre"), 'success') },
    onError: (err) => toast(translate("Erreur : ") + String(err), 'error'),
  })
  const q = search.toLowerCase()
  const filtered = list.filter((p) => [p.rp_id, p.rp_name, p.user_name].some((v) => v.toLowerCase().includes(q)))
  return <WorkspacePage title="Passkeys" description={translate("Gérez les clés enregistrées pour vos comptes en ligne.")}>
    <section className="workspace-panel workspace-stack passkeys-help" aria-labelledby="passkeys-help">
      <h2 id="passkeys-help">{translate("Vos connexions sans mot de passe")}</h2>
      <p>{translate("Ouvrez le site dans votre navigateur Chromium compatible, activez « Passkey » dans l’extension FluXlock, puis lancez la création ou la connexion depuis le site. Validez la demande dans FluXlock ; pour une connexion, choisissez ensuite le compte dans l’extension.")}</p>
      <p>{translate("Une passkey ne peut être enregistrée pour un compte qu’avec la demande du site. La clé privée reste chiffrée dans votre coffre.")}</p>
    </section>
    <section className="workspace-panel workspace-stack collection-panel" aria-labelledby="passkeys-list">
      <h2 id="passkeys-list">{translate("Passkeys enregistrées")}</h2>
      <SearchBar value={search} onChange={setSearch} placeholder={translate("Rechercher par domaine ou compte…")} />
      {error ? <p role="alert">{translate("Impossible de lire les passkeys :") + " "}{String(error)}</p> : isLoading ? <p role="status"><Spinner size={18} />{" " + translate("Chargement…")}</p> : filtered.length === 0 ? <p className="workspace-empty">{translate("Aucune passkey enregistrée dans ce coffre.")}</p> : <ul className="workspace-list">
        {filtered.map((pk) => <li key={pk.id} className="workspace-row">
          <div className="workspace-row-copy">
            <strong>{pk.rp_name} ({pk.rp_id})</strong>
            <span><Badge>{pk.cose_algorithm === -7 ? 'ES256' : pk.cose_algorithm === -8 ? 'Ed25519' : translate("Algorithme inconnu")}</Badge> · {pk.user_name}{" " + translate("· Compteur WebAuthn :") + " "}{pk.sign_count}</span>
            {pk.legacy_binding && <p role="status">{translate("Ancienne entrée : réinscrivez une passkey depuis les réglages du site avant de supprimer celle-ci. Sa liaison au site ne peut pas être vérifiée.")}</p>}
            <span className="font-mono text-xs">{translate("Identifiant :") + " "}{pk.credential_id.slice(0, 24)}…</span>
          </div>
          <Button variant="ghost" size="sm" icon={Trash2} disabled={deleteMut.isPending} aria-label={translate("Supprimer {0}", pk.rp_id)} onClick={() => {
            if (confirm(translate("Supprimer la passkey « {0} ({1}) » du coffre ? Vérifiez vos autres moyens de connexion sur le site.", pk.rp_id, pk.user_name))) deleteMut.mutate(pk.id)
          }} />
        </li>)}
      </ul>}
    </section>
  </WorkspacePage>
}
