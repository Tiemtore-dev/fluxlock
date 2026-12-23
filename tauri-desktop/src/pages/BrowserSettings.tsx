import { translate } from "../lib/language"
import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { invoke } from '../lib/vault-context'
import { Button } from '../design-system/atoms'

export default function BrowserSettings() {
  const client = useQueryClient()
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const status = useQuery({ queryKey: ['browser-settings'], queryFn: () => invoke<{ enabled: boolean; listening: boolean; native_host_installed: boolean; extension_id: string; profiles: { public: string; name: string }[] }>('autofill_settings'), refetchInterval: 3000 })
  async function action(command: string, args?: Record<string, unknown>) {
    setBusy(true); setError(''); setMessage('')
    try {
      await invoke(command, args)
      if (command === 'autofill_start_pairing') setMessage(translate("Pendant 60 secondes, ouvrez l’extension et cliquez sur Connecter. Comparez les empreintes dans les deux fenêtres."))
      await client.invalidateQueries({ queryKey: ['browser-settings'] })
    } catch (e) { setError(String(e)) }
    finally { setBusy(false) }
  }
  return <section className="workspace-panel workspace-stack" id="browser-settings" aria-labelledby="browser-title">
    <h2 id="browser-title">{translate("Extension de navigateur")}</h2>
    <p>{translate("Activez la biométrie dans FluXlock, puis dans les préférences de l’extension, pour vous authentifier depuis le navigateur. Seuls les comptes du site exact sont proposés.")}</p>
    {status.data?.enabled ? <>
      <p role="status">{status.data.listening && status.data.native_host_installed ? translate("La connexion locale est prête.") : translate("La connexion locale est indisponible.")}</p>
      {!status.data.listening && <Button variant="secondary" disabled={busy} onClick={() => void action('autofill_enable')}>{translate("Relancer la passerelle")}</Button>}
      <Button variant="secondary" disabled={busy || !status.data.listening} onClick={() => void action('autofill_start_pairing')}>{translate("Connecter un navigateur")}</Button>
      {!status.data.profiles.length && <p className="workspace-empty">{translate("Aucun navigateur connecté à ce coffre.")}</p>}
      {status.data.profiles.map((profile) => <div className="browser-profile" key={profile.public}>
        <div><strong>{profile.name}</strong><span className="workspace-label">{translate("Connecté à ce coffre")}</span><details className="browser-technical"><summary>{translate("Référence du profil")}</summary><code>{profile.public}</code></details></div>
        <Button variant="secondary" disabled={busy} onClick={() => void action('autofill_revoke', { public: profile.public })}>{translate("Déconnecter")}</Button>
      </div>)}
    </> : <Button variant="secondary" disabled={busy || status.isPending} onClick={() => void action('autofill_enable')}>{translate("Activer la passerelle locale")}</Button>}
    <details className="workspace-details browser-technical"><summary>{translate("Aide et détails de connexion")}</summary><p>{translate("Le premier appairage demande une comparaison d’empreintes dans les deux fenêtres. L’application doit rester ouverte pour le relais local. Les anciens profils doivent être reconnectés après une mise à jour du protocole.")}</p>{status.data?.extension_id && <p>{translate("Extension :") + " "}<code>{status.data.extension_id}</code></p>}</details>
    {message && <p role="status">{message}</p>}
    {(error || status.isError) && <p role="alert" className="workspace-error">{error || String(status.error)}</p>}
  </section>
}
