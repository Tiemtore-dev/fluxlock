import { translate } from "../lib/language"
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Button, Input } from '../design-system/atoms'
import { cliService, keys, sshAgent, type CliServiceChange, type SshChange } from '../lib/vault-service'

export default function DeveloperSettings() {
  const [opened, setOpened] = useState(false)
  const candidates = useQuery({ queryKey: ['secure-keys'], queryFn: keys.list, enabled: opened })
  const status = useQuery({ queryKey: ['ssh-agent'], queryFn: sshAgent.status, enabled: opened, refetchInterval: opened ? 1000 : false, retry: false })
  const cli = useQuery({ queryKey: ['cli-service'], queryFn: cliService.status, enabled: opened, refetchInterval: opened ? 2000 : false, retry: false })
  const [ids, setIds] = useState<number[]>([])
  const [ttl, setTtl] = useState('300')
  const [budget, setBudget] = useState('1')
  const [purpose, setPurpose] = useState('ssh')
  const [automatic, setAutomatic] = useState(false)
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [pending, setPending] = useState(false)
  const [cliPending, setCliPending] = useState(false)
  const [repository, setRepository] = useState('')
  const [git, setGit] = useState('')
  const [keygen, setKeygen] = useState('')
  const [principal, setPrincipal] = useState('')
  const [days, setDays] = useState('365')
  const [notice, setNotice] = useState('')

  async function change(action: SshChange) {
    if (pending) return
    setPending(true); setError(''); setNotice('')
    const credential = password; setPassword('')
    try { await sshAgent.change(action, credential); await status.refetch(); setNotice(translate("Action SSH appliquée")) }
    catch (failure) { setError(String(failure)) }
    finally { setPending(false) }
  }

  async function updateCli(action: CliServiceChange, successMessage: string) {
    if (cliPending) return
    setCliPending(true); setError(''); setNotice('')
    try {
      await cliService.change(action)
      await cli.refetch()
      setNotice(successMessage)
    } catch (failure) {
      setError(String(failure))
    } finally {
      setCliPending(false)
    }
  }

  const eligible = candidates.data?.filter(key => key.key_type === 'ssh' && key.algorithm === 'ssh-ed25519') || []
  const cliBridgeLabel = cli.data?.running
    ? translate("actif (mTLS 1.3 post-quantique)")
    : cli.data?.enabled
      ? translate("initialisation")
      : translate("désactivé")

  return <details className="workspace-panel workspace-details developer-disclosure" id="developer-settings" onToggle={(event) => setOpened(event.currentTarget.open)}>
    <summary>{translate("Mode développeur")}</summary>
    <div className="workspace-stack">
    <h3>{translate("Interface en ligne de commande (fluxlock)")}</h3>
    <p>{translate("Activez le canal local chiffré entre l’application et votre terminal, ou installez la commande") + " "}<code>fluxlock</code>{" " + translate("et son alias") + " "}<code>fl</code>{" " + translate("dans votre dossier binaire utilisateur. Le binaire CLI peut aussi être installé séparément sur une machine sans interface graphique.")}</p>
    <p role="status">{translate("Service CLI local :") + " "}<strong>{cliBridgeLabel}</strong>
      {cli.data?.command_installed
        ? cli.data.install_matches_bundle
          ? translate(" · commande installée et synchronisée")
          : translate(" · binaire externe présent à l’emplacement cible")
        : translate(" · commande non installée")}
    </p>
    {cli.data?.endpoint && cli.data.enabled && (
      <label className="workspace-field">{translate("Canal IPC local du CLI")}<input readOnly value={cli.data.endpoint} /></label>
    )}
    {cli.data?.install_path && (
      <label className="workspace-field">{translate("Emplacement de la commande terminal")}<input readOnly value={cli.data.install_path} /></label>
    )}
    <div className="workspace-actions">
      {cli.data && (
        <Button
          variant={cli.data.enabled ? 'secondary' : 'primary'}
          disabled={cliPending}
          loading={cliPending}
          onClick={() => void updateCli(
            { op: 'set_enabled', enabled: !cli.data?.enabled },
            cli.data?.enabled ? translate("Service CLI local désactivé") : translate("Service CLI local activé"),
          )}
        >
          {cli.data.enabled ? translate("Désactiver le service CLI local") : translate("Activer le service CLI local")}
        </Button>
      )}
      {cli.data?.bundled_available && !cli.data.command_installed && (
        <Button
          disabled={cliPending}
          loading={cliPending}
          onClick={() => void updateCli({ op: 'install_command', replace: false }, translate("Commande fluxlock installée"))}
        >{translate("Installer fluxlock et fl dans le terminal")}</Button>
      )}
      {cli.data?.bundled_available && cli.data.command_installed && !cli.data.install_matches_bundle && (
        <Button
          variant="secondary"
          disabled={cliPending}
          loading={cliPending}
          onClick={() => void updateCli({ op: 'install_command', replace: true }, translate("Commande fluxlock mise à jour vers ce paquet"))}
        >{translate("Remplacer par le binaire de cette application")}</Button>
      )}
      {cli.data?.command_installed && cli.data.install_matches_bundle && (
        <Button
          variant="secondary"
          disabled={cliPending}
          loading={cliPending}
          onClick={() => void updateCli({ op: 'uninstall_command' }, translate("Commande fluxlock retirée du dossier binaire"))}
        >{translate("Retirer la commande du terminal")}</Button>
      )}
    </div>
    {!cli.data?.bundled_available && cli.data && (
      <p>{translate("Le binaire compagnon") + " "}<code>fluxlock</code>{" " + translate("n’est pas présent à côté de cet exécutable (mode développement ou installation séparée) : utilisez") + " "}<code>cargo build --bin fluxlock</code>{" " + translate("ou l’archive autonome") + " "}<code>FluXlock-cli_*.zip</code>.</p>
    )}
    {cli.data?.command_installed && !cli.data.in_path && cli.data.path_hint && (
      <label className="workspace-field">{translate("Ajoutez votre dossier binaire au PATH du shell si nécessaire")}<input readOnly value={cli.data.path_hint} />
      </label>
    )}

    <h3>{translate("Agent SSH Personnel")}</h3>
    <p>{translate("Activez les seules clés nécessaires pour SSH et les signatures Git depuis cette fenêtre ou depuis le CLI (")}<code>fluxlock ssh start --ids …</code>{" " + translate("ou") + " "}<code>--foreground</code>{" " + translate("sans application ouverte). Les autorisations expirent et sont retirées au verrouillage du coffre.")}</p>
    <Link className="workspace-link" to="/keys">{translate("Gérer les clés SSH")}</Link>
    <form className="workspace-stack developer-form" onSubmit={event => { event.preventDefault(); void change({ op: 'enable', configuration: {
      ids, ttl: Number(ttl), max_signatures: Number(budget), without_confirmation: automatic, ssh: purpose !== 'git', git: purpose !== 'ssh',
    } }) }}>
      <fieldset className="workspace-stack"><legend>{translate("Clés autorisées")}</legend>
        {eligible.map(key => <label className="workspace-choice" key={key.id}><input type="checkbox" checked={ids.includes(key.id)} disabled={pending}
          onChange={event => setIds(previous => event.target.checked ? [...previous, key.id] : previous.filter(id => id !== key.id))} />{key.key_name}</label>)}
        {!eligible.length && <p>{translate("Créez ou importez une clé SSH Ed25519 pour activer l’agent.")}</p>}
      </fieldset>
      <Input label={translate("Durée de l’autorisation en secondes")} type="number" min={1} max={3600} required value={ttl} onChange={event => setTtl(event.target.value)} />
      <Input label={translate("Nombre maximal de signatures par clé")} type="number" min={1} max={100} required value={budget} onChange={event => setBudget(event.target.value)} />
      <label className="workspace-field">{translate("Usage autorisé")}<select value={purpose} onChange={event => setPurpose(event.target.value)}>
        <option value="ssh">{translate("Connexion SSH")}</option><option value="git">{translate("Signature Git")}</option><option value="both">{translate("SSH et Git")}</option>
      </select></label>
      <label className="workspace-choice"><input type="checkbox" checked={automatic} onChange={event => setAutomatic(event.target.checked)} />{translate("Autoriser les signatures sans nouvelle confirmation pendant cette durée et ce budget")}</label>
      <Input label={translate("Mot de passe maître pour activer ou approuver")} type="password" autoComplete="current-password" value={password} onChange={event => setPassword(event.target.value)} disabled={pending} />
      <div><Button type="submit" disabled={!ids.length || !password} loading={pending}>{translate("Activer les clés choisies")}</Button></div>
    </form>
    <p role="status">Agent {status.data?.running ? translate("actif") : translate("arrêté")}{" " + translate("· forwarding refusé")}</p>
    {status.data?.endpoint && <label className="workspace-field">SSH_AUTH_SOCK<input readOnly value={status.data.endpoint} /></label>}
    {status.data?.keys.map(key => <div className="workspace-stack" key={key.id}>
      <strong>{key.name}</strong><code style={{ overflowWrap: 'anywhere' }}>{key.fingerprint}</code>
      <p>{key.remaining_signatures}{" " + translate("signature(s) ·") + " "}{key.expires_in_seconds}s · {key.confirmation_required ? translate("confirmation par signature") : translate("autorisation temporaire")}</p>
      <label className="workspace-field">{translate("Clé publique")}<textarea readOnly rows={3} value={key.public_key} /></label>
      <div><Button variant="secondary" disabled={pending} onClick={() => void change({ op: 'revoke', id: key.id })}>{translate("Retirer") + " "}{key.name}</Button></div>
    </div>)}
    {!!status.data?.requests.length && <h3>{translate("Signatures en attente")}</h3>}
    {status.data?.requests.map(request => <article className="workspace-stack" key={request.id}>
      <strong>{request.key_name} · {request.purpose.type === 'git' ? translate("Signature Git") : translate("SSH pour {0}", request.purpose.username)}</strong>
      <code style={{ overflowWrap: 'anywhere' }}>{request.fingerprint}</code>
      {request.purpose.type === 'ssh' && <p style={{ overflowWrap: 'anywhere' }}>{translate("Empreinte de l’hôte :") + " "}{request.purpose.host_fingerprint}</p>}
      <p>{request.bytes}{" " + translate("octets · expire dans") + " "}{request.expires_in_seconds}s</p>
      <code style={{ overflowWrap: 'anywhere' }}>SHA256 : {request.sha256}</code>
      <div className="workspace-actions"><Button disabled={pending || !password} onClick={() => void change({ op: 'decide', id: request.id, allow: true })}>{translate("Approuver cette signature")}</Button>
        <Button variant="secondary" disabled={pending} onClick={() => void change({ op: 'decide', id: request.id, allow: false })}>{translate("Refuser cette signature")}</Button></div>
    </article>)}
    <div><Button variant="secondary" disabled={pending} onClick={() => void change({ op: 'stop' })}>{translate("Arrêter l’agent et retirer les autorisations")}</Button></div>
    {(error || status.error || status.data?.error || cli.error || cli.data?.error || candidates.error) && (
      <p role="alert" className="workspace-error">{error || String(status.error || status.data?.error || cli.error || cli.data?.error || candidates.error)}</p>
    )}
    {notice && <p role="status">{notice}</p>}
    <h3>{translate("Signatures Git dans un dépôt choisi")}</h3>
    <p>{translate("La configuration concerne uniquement ce dépôt. Sélectionnez une seule clé ci-dessus ; le nom et l’adresse de l’auteur Git restent ceux du dépôt.")}</p>
    <form className="workspace-stack developer-form" onSubmit={event => { event.preventDefault(); void change({ op: 'git_configure', id: ids[0], options: {
      repository, git, ssh_keygen: keygen, principal, valid_days: Number(days),
    } }) }}>
      <Input label={translate("Chemin du dépôt Git")} value={repository} required onChange={event => setRepository(event.target.value)} />
      <Input label={translate("Chemin absolu du programme Git")} value={git} required onChange={event => setGit(event.target.value)} />
      <Input label={translate("Chemin absolu de ssh-keygen")} value={keygen} required onChange={event => setKeygen(event.target.value)} />
      <Input label={translate("Signataire autorisé (adresse ou nom)")} value={principal} required onChange={event => setPrincipal(event.target.value)} />
      <Input label={translate("Validité du signataire en jours")} type="number" min={1} max={3650} value={days} required onChange={event => setDays(event.target.value)} />
      <p>{translate("Renseignez le mot de passe maître dans le champ ci-dessus pour appliquer une action Git.")}</p>
      <div className="workspace-actions"><Button type="submit" disabled={pending || ids.length !== 1 || !password}>{translate("Configurer les signatures de ce dépôt")}</Button>
        <Button variant="secondary" disabled={pending || !repository || !git || !password} onClick={() => void change({ op: 'git_policy', repository, git, revoke: true })}>{translate("Révoquer le signataire Git")}</Button>
        <Button variant="secondary" disabled={pending || !repository || !git || !password} onClick={() => void change({ op: 'git_policy', repository, git, revoke: false })}>{translate("Restaurer la configuration Git précédente")}</Button></div>
    </form>
    <p>{translate("La révocation rend les signatures de cette clé invalides selon la politique du dépôt. L’expiration conserve la validité des signatures créées pendant la période autorisée. La restauration préserve vos modifications ultérieures et signale tout conflit.")}</p>
    <p>{translate("Le CLI permet aussi l’accès aux objets, la synchronisation et run/exec. Choisissez ce socket dans votre terminal ; aucune configuration globale d’agent n’est modifiée.")}</p>
    </div>
  </details>
}
