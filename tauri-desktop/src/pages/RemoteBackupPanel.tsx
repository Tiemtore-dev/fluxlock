import { translate, locale } from "../lib/language"
import { useEffect, useRef, useState } from 'react'
import { useIsFetching, useIsMutating, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { open } from '@tauri-apps/plugin-dialog'
import { open as openExternal } from '@tauri-apps/plugin-shell'
import { Button, Input } from '../design-system/atoms'
import { Modal } from '../design-system/molecules'
import { useToast } from '../design-system/organisms'
import { ArrowLeft, ChevronRight, Cloud, Plus, RefreshCw, Settings2 } from 'lucide-react'
import { invoke, captureVaultContext } from '../lib/vault-context'
import { useAuthStore } from '../stores/authStore'
import { hasAndroidStorage } from '../lib/public-storage'
import { BackupModeChoice } from './BackupHelp'

const providers = [
  ['folder', 'Dossier local ou monté'], ['webdav', 'WebDAV'], ['nextcloud', 'Nextcloud'],
  ['kdrive', 'Infomaniak kDrive'], ['google_drive', 'Google Drive'], ['dropbox', 'Dropbox'],
  ['onedrive', 'OneDrive'], ['nas', 'NAS via SMB/CIFS'], ['sftp', 'SFTP'], ['s3', 'Stockage compatible S3'],
] as const
type Provider = typeof providers[number][0]
interface DirectConfig {
  kind: Exclude<Provider, 'folder'>
  config_file: string
  remote: string
  prefix: string
  app_folder_confirmed: boolean
}
const providerHelp: Record<Exclude<Provider, 'folder'>, string> = {
  webdav: 'Connexion WebDAV HTTPS vers un compte et un dossier dédiés.',
  nextcloud: 'Connexion WebDAV avec le profil Nextcloud et un mot de passe applicatif.',
  kdrive: 'Connexion API kDrive avec un dossier privé ou réservé aux sauvegardes.',
  google_drive: 'Application OAuth de bureau dédiée, limitée à la portée drive.file.',
  dropbox: 'Application Dropbox de type App Folder, avec accès limité à son dossier.',
  onedrive: 'Application OAuth dédiée, limitée au dossier applicatif OneDrive.',
  nas: 'Connexion SMB/CIFS à un partage dédié, sans montage préalable.',
  sftp: 'Connexion SSH/SFTP avec clé hôte vérifiée (known_hosts) et compte dédié.',
  s3: 'Connexion S3 HTTPS avec identifiants dédiés et préfixe réservé dans le bucket.',
}

type EnrollmentField = { key: string; label: string; secret?: boolean; optional?: boolean; defaultValue?: string }
const enrollmentFields: Record<Exclude<Provider, 'folder'>, EnrollmentField[]> = {
  webdav: [{ key: 'url', label: 'URL WebDAV HTTPS' }, { key: 'user', label: 'Identifiant WebDAV' }, { key: 'pass', label: 'Mot de passe applicatif', secret: true }],
  nextcloud: [{ key: 'url', label: 'URL WebDAV HTTPS' }, { key: 'user', label: 'Identifiant Nextcloud' }, { key: 'pass', label: 'Mot de passe applicatif', secret: true }],
  kdrive: [{ key: 'client_id', label: 'Identifiant de l’application OAuth Infomaniak' }, { key: 'drive_id', label: 'Identifiant du kDrive' }],
  google_drive: [{ key: 'client_id', label: 'Identifiant client OAuth Google (application de bureau)' }, { key: 'client_secret', label: 'Secret client OAuth Google', secret: true }],
  dropbox: [{ key: 'client_id', label: 'Clé d’application Dropbox' }, { key: 'client_secret', label: 'Secret d’application Dropbox', secret: true, optional: true }],
  onedrive: [{ key: 'client_id', label: 'Identifiant d’application Microsoft Entra' }],
  nas: [{ key: 'host', label: 'Adresse du NAS' }, { key: 'user', label: 'Identifiant SMB' }, { key: 'pass', label: 'Mot de passe SMB', secret: true }, { key: 'domain', label: 'Domaine SMB', optional: true }, { key: 'port', label: 'Port SMB', optional: true }],
  sftp: [{ key: 'host', label: 'Adresse du serveur SSH' }, { key: 'user', label: 'Identifiant SSH' }, { key: 'pass', label: 'Mot de passe SSH', secret: true }, { key: 'port', label: 'Port SSH', optional: true }, { key: 'known_hosts_file', label: 'Chemin du fichier known_hosts vérifié' }],
  s3: [{ key: 'provider', label: 'Type de service S3 (AWS, Other…)', defaultValue: 'Other' }, { key: 'endpoint', label: 'Endpoint HTTPS S3', optional: true }, { key: 'region', label: 'Région S3', optional: true }, { key: 'access_key_id', label: 'Identifiant de clé S3' }, { key: 'secret_access_key', label: 'Clé secrète S3', secret: true }],
}
const oauthConsoles: Partial<Record<Provider, { name: string; url: string }>> = {
  google_drive: { name: 'Google Cloud Console', url: 'https://console.cloud.google.com/' },
  dropbox: { name: 'Dropbox App Console', url: 'https://www.dropbox.com/developers/apps' },
  onedrive: { name: 'Microsoft Entra', url: 'https://entra.microsoft.com/' },
  kdrive: { name: 'Infomaniak Manager', url: 'https://manager.infomaniak.com/v3/ng/accounts/applications/list' },
}
const connectionGuide: Record<Exclude<Provider, 'folder'>, string[]> = {
  google_drive: [
    'Dans Google Cloud Console, créez un projet et activez Google Drive API.',
    'Dans Google Auth Platform, configurez la marque et l’audience. Si l’application est en test, ajoutez votre adresse Google comme utilisateur de test pour éviter l’erreur 403 access_denied.',
    'Dans les accès aux données, choisissez la portée https://www.googleapis.com/auth/drive.file. Dans les clients OAuth, créez une application de bureau et copiez son identifiant et son secret dans les champs ci-dessous.',
    'À la dernière étape, autorisez FluXlock dans la fenêtre Google ouverte par l’assistant. Votre mot de passe Google reste saisi uniquement sur Google.',
  ],
  dropbox: [
    'Dans Dropbox App Console, créez une application avec accès App Folder.',
    'Activez les permissions account_info.read, files.content.read, files.content.write, files.metadata.read et files.metadata.write. Enregistrez http://localhost:53682/ comme URI de redirection.',
    'Copiez la clé d’application et, si nécessaire, son secret. Confirmez que le type App Folder est configuré. Le navigateur s’ouvrira lors de la validation finale.',
  ],
  onedrive: [
    'Dans Microsoft Entra, enregistrez une application publique compatible avec votre type de compte. Ajoutez la plateforme applications mobiles et de bureau avec l’URI http://localhost/ et autorisez les flux clients publics.',
    'Configurez l’autorisation déléguée Microsoft Graph Files.ReadWrite.AppFolder et l’accès offline_access pour le renouvellement.',
    'Copiez l’identifiant de l’application (client). L’assistant ouvrira la connexion Microsoft lors de la validation finale.',
  ],
  kdrive: [
    'Dans le Manager Infomaniak, préparez votre application OAuth publique avec la portée drive et l’URI de redirection http://localhost:53682/.',
    'Renseignez l’identifiant client et l’identifiant de votre kDrive. Choisissez un dossier privé dédié à FluXlock.',
    'Autorisez l’application dans le navigateur lors de la validation finale.',
  ],
  webdav: [
    'Récupérez l’URL WebDAV HTTPS de votre service, puis un identifiant et un mot de passe autorisés à lire et écrire dans le dossier dédié.',
    'Saisissez ces informations et le dossier distant dans les champs ci-dessous.',
  ],
  nextcloud: [
    'Dans Nextcloud, récupérez l’adresse WebDAV de votre compte et créez un mot de passe applicatif dans vos paramètres de sécurité.',
    'Saisissez l’adresse HTTPS, votre identifiant et le mot de passe applicatif. Choisissez un dossier dédié à FluXlock.',
  ],
  nas: [
    'Sur votre NAS, activez SMB/CIFS et préparez un compte disposant des droits de lecture et d’écriture sur un partage dédié.',
    'Saisissez l’hôte du NAS, l’identifiant du compte et son mot de passe. Indiquez le partage et son dossier, par exemple Sauvegardes/FluXlock.',
  ],
  sftp: [
    'Préparez un compte SSH/SFTP ayant accès à un dossier de sauvegarde dédié.',
    'Vérifiez la clé hôte SSH auprès de l’administrateur du serveur et fournissez un fichier known_hosts contenant cette clé. Saisissez l’hôte, le compte, le mot de passe et le port si nécessaire.',
  ],
  s3: [
    'Préparez un bucket et des identifiants S3 limités au bucket et au préfixe dédiés, avec droits de dépôt et de récupération.',
    'Indiquez le service (AWS ou Other), son endpoint HTTPS et sa région selon votre fournisseur.',
    'Saisissez l’identifiant et la clé secrète, puis le bucket suivi du préfixe, par exemple mon-bucket/FluXlock.',
  ],
}
interface RemoteBackupStatus {
  profile_id: string
  profile_name: string
  root: string | null
  remote?: DirectConfig | null
  schedule_time: string | null
  continuous: boolean
  require_reauth: boolean
  busy: boolean
  last_success: string | null
  last_error: string | null
  last_scheduled_day?: string | null
}

interface RemoteBackupStatusList {
  direct_supported: boolean
  destinations: RemoteBackupStatus[]
}

interface RemoteArchive {
  name: string
  label: string | null
  created_at: string | null
  kind?: 'full' | 'incremental' | null
}

function providerName(provider: Provider) {
  return translate(providers.find(([id]) => id === provider)?.[1] ?? provider)
}

export type BackupView = 'overview' | 'archives' | 'new' | 'manage' | 'edit'
type NavigateBackup = (view: BackupView, destinationId?: string, replace?: boolean) => void

function modeLabel(profile: RemoteBackupStatus) {
  return [profile.continuous && translate("Incrémentale continue"), profile.schedule_time && translate("Complète quotidienne à {0}", profile.schedule_time)].filter(Boolean).join(' · ') || translate("Manuelle")
}

function DestinationSummary({ profile }: { profile: RemoteBackupStatus }) {
  return <>
    <strong>{profile.profile_name}</strong>
    <span>{providerName(profile.remote?.kind ?? 'folder')} · {profile.remote?.prefix ?? profile.root}</span>
    <span>{modeLabel(profile)}{profile.busy ? translate(" · Opération en cours") : ''}</span>
    {profile.last_success && <span>{translate("Dernier dépôt") + " "}{profile.remote ? translate("distant") : translate("dans le dossier")}{" " + translate("le") + " "}{new Date(profile.last_success).toLocaleString(locale())}</span>}
    {profile.last_scheduled_day && <span>{translate("Dernière échéance complète le") + " "}{profile.last_scheduled_day}</span>}
    {profile.last_error && <span className="workspace-error">{profile.last_error}</span>}
  </>
}

export function RemoteBackupPanel({ view, destinationId, navigate, disabled, onRestore }: {
  view: BackupView; destinationId: string | null; navigate: NavigateBackup; disabled: boolean; onRestore: (path: string) => void
}) {
  const vaultId = useAuthStore(state => state.selectedVault?.id)
  const client = useQueryClient()
  const queryKey = ['remote-backup-status', vaultId]
  const status = useQuery({ queryKey, queryFn: () => invoke<RemoteBackupStatusList>('remote_sync_status'), enabled: !!vaultId && !hasAndroidStorage(), refetchInterval: 5000 })
  const destinations = status.data?.destinations ?? []
  const selected = destinations.find(profile => profile.profile_id === destinationId)
  if (hasAndroidStorage() || status.data?.direct_supported === false) return <section className="workspace-panel workspace-stack">
    <h2>{translate("Sauvegarde distante")}</h2>
    <p>{translate("Vous pouvez envoyer une archive locale chiffrée vers votre espace de stockage. Les connexions directes sont disponibles sur ordinateur.")}</p>
  </section>
  const back = <Button variant="ghost" icon={ArrowLeft} onClick={() => navigate('overview')}>{translate("Retour aux sauvegardes")}</Button>
  const statusMessage = <>
    {status.error && <p className="workspace-error" role="alert">{translate("Impossible de charger les destinations.") + " "}{String(status.error)} <Button variant="ghost" onClick={() => void status.refetch()}>{translate("Réessayer")}</Button></p>}
    {status.isPending && <p role="status" className="workspace-label">{translate("Chargement des destinations…")}</p>}
  </>
  if (view === 'new' || view === 'edit') return <section className="workspace-panel workspace-stack backup-editor" aria-labelledby="destination-editor-title">
    {statusMessage}
    {status.data && (view === 'new' || selected) ? <DestinationEditor key={`${vaultId}:${view}:${selected?.profile_id ?? 'new'}`} vaultId={vaultId} profile={view === 'new' ? undefined : selected} disabled={disabled}
      onBack={() => navigate(view === 'new' ? 'overview' : 'manage', selected?.profile_id)}
      onSaved={id => navigate('manage', id, true)} /> : <>{back}{status.data && <p role="alert">{translate("Destination introuvable dans ce coffre.")}</p>}</>}
  </section>
  if (view === 'manage') return <section className="workspace-panel workspace-stack" aria-label={translate("Gestion de la destination")}>
    {statusMessage}
    {selected ? <DestinationManagement key={`${vaultId}:${selected.profile_id}`} vaultId={vaultId} profile={selected} disabled={disabled} onRestore={onRestore}
      onEdit={() => navigate('edit', selected.profile_id)} onRemoved={() => navigate('overview', undefined, true)} /> : status.data && <p role="alert">{translate("Destination introuvable dans ce coffre.")}</p>}
  </section>
  if (view === 'archives') return <section className="workspace-panel workspace-stack" aria-labelledby="remote-archive-title">
    <h2 id="remote-archive-title">{translate("Archives distantes")}</h2>
    {statusMessage}
    {status.data && !destinations.length && <p className="workspace-empty">{translate("Aucune destination distante configurée.")}</p>}
    {destinations.map(profile => <section key={`${vaultId}:${profile.profile_id}`} className="workspace-stack backup-archive-group" aria-label={translate("Archives {0}", profile.profile_name)}>
      <DestinationArchives vaultId={vaultId} profile={profile} disabled={disabled} onRestore={onRestore} onManage={() => navigate('manage', profile.profile_id)} />
    </section>)}
  </section>
  return <section className="workspace-panel workspace-stack" aria-labelledby="remote-backup-title">
    <div className="workspace-actions backup-section-heading">
      <div className="workspace-row-copy"><h2 id="remote-backup-title">{translate("Sauvegarde distante chiffrée")}</h2>{status.data && <span>{translate("{0} destination{1} configurée{2}", destinations.length, destinations.length !== 1 ? 's' : '', destinations.length !== 1 ? 's' : '')}</span>}</div>
      <Button variant="secondary" icon={Plus} disabled={disabled || !status.data} onClick={() => navigate('new')}>{translate("Ajouter une destination")}</Button>
    </div>
    {statusMessage}
    {status.data && !destinations.length && <p className="workspace-empty">{translate("Aucune destination configurée. Ajoutez un compte cloud ou un dossier de sauvegarde.")}</p>}
    {!!destinations.length && <ul className="workspace-list" aria-label={translate("Destinations configurées")}>
      {destinations.map(profile => <li key={profile.profile_id} className="workspace-row">
        <span className="workspace-icon" aria-hidden="true"><Cloud /></span>
        <div className="workspace-row-copy"><DestinationSummary profile={profile} /></div>
        <Button variant="secondary" iconRight={ChevronRight} disabled={disabled} onClick={() => navigate('manage', profile.profile_id)}>{translate("Gérer") + " "}{profile.profile_name}</Button>
      </li>)}
    </ul>}
  </section>
}

function DestinationEditor({ vaultId, profile, disabled, onBack, onSaved }: {
  vaultId: string | undefined; profile?: RemoteBackupStatus; disabled: boolean; onBack: () => void; onSaved: (id: string) => void
}) {
  const { toast } = useToast()
  const client = useQueryClient()
  const profileId = profile?.profile_id
  const queryKey = ['remote-backup-status', vaultId]
  const steps = [translate("Destination"), translate("Connexion"), translate("Sauvegardes"), translate("Vérification")]
  const [step, setStep] = useState(0)
  const stepHeading = useRef<HTMLHeadingElement>(null)
  useEffect(() => { stepHeading.current?.focus({ preventScroll: true }); window.scrollTo({ top: 0, behavior: 'auto' }) }, [step])
  const [profileName, setProfileName] = useState(profile?.profile_name ?? '')
  const [root, setRoot] = useState(profile?.root ?? '')
  const [provider, setProvider] = useState<Provider>(profile?.remote?.kind ?? 'folder')
  const [configFile, setConfigFile] = useState(profile?.remote?.config_file ?? '')
  const [useWizard, setUseWizard] = useState(false)
  const [enrollment, setEnrollment] = useState<Record<string, string>>({})
  const [remoteName, setRemoteName] = useState(profile?.remote?.remote ?? '')
  const [prefix, setPrefix] = useState(profile?.remote?.prefix ?? 'FluXlock')
  const [configPassword, setConfigPassword] = useState('')
  const [appFolderConfirmed, setAppFolderConfirmed] = useState(profile?.remote?.app_folder_confirmed ?? false)
  const [scheduled, setScheduled] = useState(!!profile?.schedule_time)
  const [continuous, setContinuous] = useState(profile?.continuous ?? false)
  const [time, setTime] = useState(profile?.schedule_time ?? '09:00')
  const [reauth, setReauth] = useState(profile?.require_reauth ?? true)
  const [password, setPassword] = useState('')
  const [dialogError, setDialogError] = useState('')
  const active = useRef<{ id: string; check: () => void } | null>(null)
  const mounted = useRef(true)
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      const request = active.current
      if (request) {
        try { request.check(); void invoke('remote_sync_cancel', { requestId: request.id }).catch(() => {}) } catch { /* session changed */ }
      }
    }
  }, [])
  const configure = useMutation({
    mutationFn: (requestId: string) => {
      active.current = { id: requestId, check: captureVaultContext() }
      const pending = invoke<string>('remote_sync_configure', { request: {
        request_id: requestId, profile_id: profileId ?? null, profile_name: profileName.trim(),
        root: provider === 'folder' ? root : '',
        remote: provider === 'folder' ? null : {
          kind: provider, config_file: configFile, remote: remoteName, prefix,
          config_password: configPassword, app_folder_confirmed: appFolderConfirmed,
          setup: useWizard ? { fields: provider === 's3' ? { provider: 'Other', ...enrollment } : enrollment } : null,
        },
        schedule_time: scheduled ? time : null, continuous,
        require_reauth: reauth, password,
      } })
      setPassword(''); setConfigPassword(''); setEnrollment({})
      return pending
    },
    onSuccess: async id => {
      active.current = null
      await client.invalidateQueries({ queryKey }, { cancelRefetch: false })
      if (mounted.current) {
        toast(provider === 'folder' ? translate("Destination « {0} » enregistrée", profileName.trim()) : translate("Connexion à « {0} » vérifiée, destination enregistrée", profileName.trim()), 'success')
        onSaved(id)
      }
    },
    onError: () => { if (provider !== 'folder' && mounted.current) setStep(1) },
    onSettled: () => {
      active.current = null
      void client.invalidateQueries({ queryKey }, { cancelRefetch: false })
      void client.invalidateQueries({ queryKey: ['remote-backup-archives', vaultId, profileId] }, { cancelRefetch: false })
    },
  })
  const cancel = useMutation({ mutationFn: (requestId: string) => invoke<void>('remote_sync_cancel', { requestId }) })
  const choose = async (configuration = false) => {
    setDialogError('')
    const ensureCurrent = captureVaultContext()
    try {
      const selected = await open({ directory: !configuration, multiple: false })
      ensureCurrent()
      if (typeof selected === 'string') { if (configuration) setConfigFile(selected); else setRoot(selected) }
    } catch (error) { setDialogError(String(error)) }
  }
  const registration = oauthConsoles[provider]
  const oauthEnrollment = useWizard && !!registration
  const busy = disabled || configure.isPending
  const validTime = !scheduled || /^([01]\d|2[0-3]):[0-5]\d$/.test(time)
  const existingRemote = profile?.remote
  const sameDirect = existingRemote?.kind === provider && existingRemote?.config_file === configFile
    && existingRemote?.remote === remoteName && existingRemote?.app_folder_confirmed === appFolderConfirmed
  const validName = !!profileName.trim() && new TextEncoder().encode(profileName.trim()).length <= 128
  const prefixParts = prefix.split('/')
  const validPrefix = !!prefix.trim() && new TextEncoder().encode(prefix).length <= 1024
    && prefixParts.every(part => part && part !== '.' && part !== '..' && !/[\\:\x00-\x1f\x7f-\x9f]/.test(part))
    && (provider !== 's3' || prefixParts.length >= 2)
  const validRemoteName = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/.test(remoteName)
  const validConnection = provider === 'folder' ? !!root : validPrefix && (provider !== 'dropbox' || appFolderConfirmed)
    && (useWizard ? enrollmentFields[provider].every(field => field.optional || !!(enrollment[field.key] ?? field.defaultValue)?.trim()) : !!configFile && validRemoteName && (sameDirect || !!configPassword))
  const error = configure.error || cancel.error || dialogError
  const canContinue = step === 0 ? validName : step === 1 ? validConnection : validTime
  const submit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (busy) return
    if (step < steps.length - 1) {
      if (canContinue) { setPassword(''); configure.reset(); cancel.reset(); setDialogError(''); setStep(previous => previous + 1) }
      return
    }
    if (profile?.busy || !validName || !validConnection || !validTime || !password) return
    cancel.reset()
    configure.mutate(crypto.randomUUID())
  }
  return <form className="workspace-stack" onSubmit={submit}>
    <div className="workspace-actions backup-section-heading"><h2 id="destination-editor-title">{profile ? translate("Modifier {0}", profile.profile_name) : translate("Nouvelle destination")}</h2><Button variant="ghost" icon={ArrowLeft} disabled={busy} onClick={onBack}>{translate("Retour")}</Button></div>
    <ol className="backup-stepper" aria-label={translate("Progression de la configuration")}>
      {steps.map((name, index) => <li key={name} aria-current={index === step ? 'step' : undefined} className={index < step ? 'backup-step-completed' : ''}><span>{index + 1}</span>{name}</li>)}
    </ol>
    <div className="workspace-stack" key={step}>
      <h3 tabIndex={-1} ref={stepHeading}>{translate("Étape {0} sur {1} — {2}", step + 1, steps.length, steps[step])}</h3>
      {profile?.busy && <p role="status" className="workspace-label">{translate("Une opération est en cours sur cette destination. Vous pouvez préparer vos modifications.")}</p>}
      {error && <p className="workspace-error" role="alert">{String(error)}{configure.error && provider !== 'folder' && translate(" Les secrets ont été effacés après l’envoi. Renseignez les informations nécessaires pour réessayer.")}</p>}
      {step === 0 && <>
        <p>{translate("Choisissez où déposer les copies chiffrées de votre coffre. Le nom permet de reconnaître cette destination dans la liste des sauvegardes.")}</p>
        <Input label={translate("Nom de la destination")} value={profileName} disabled={busy} maxLength={128} error={profileName && !validName ? translate("Utilisez un nom de 128 octets au maximum.") : undefined} onChange={event => { setProfileName(event.target.value) }} placeholder={translate("Ex. Google Drive personnel")} />
        <label className="workspace-field">{translate("Fournisseur de stockage")}<select value={provider} disabled={busy} onChange={event => { setProvider(event.target.value as Provider); setConfigPassword(''); setConfigFile(''); setRemoteName(''); setPrefix('FluXlock'); setUseWizard(event.target.value !== 'folder'); setEnrollment(event.target.value === 's3' ? { provider: 'Other' } : {}); setAppFolderConfirmed(false) }}>
            {providers.map(([id, name]) => <option key={id} value={id}>{translate(name)}</option>)}
          </select>
        </label>
        <p className="workspace-label">{provider === 'folder' ? translate("Un dossier local, un NAS monté ou le dossier de votre client cloud.") : translate(providerHelp[provider])}</p>
      </>}
      {step === 1 && <>
        {provider === 'folder' ? <div className="workspace-stack">
          <p>{translate("Choisissez un dossier accessible sur cet appareil. Pour un NAS monté ou un client cloud, la disponibilité en ligne dépend du montage ou du client.")}</p>
          <div className="workspace-actions">
          <Button variant="secondary" onClick={() => void choose()} disabled={busy}>{translate("Choisir le dossier de sauvegarde")}</Button>
          {root && <span className="workspace-label" style={{ overflowWrap: 'anywhere' }}>{root}</span>}
          </div>
        </div> : <div className="workspace-stack">
          <p className="workspace-label">{translate(providerHelp[provider])}</p>
          <div className="workspace-actions">
            <Button variant={useWizard ? 'primary' : 'secondary'} aria-pressed={useWizard} disabled={busy} onClick={() => { if (!useWizard) { setUseWizard(true); setEnrollment(provider === 's3' ? { provider: 'Other' } : {}) } }}>{translate("Configurer la connexion dans FluXlock")}</Button>
            <Button variant={!useWizard ? 'primary' : 'secondary'} disabled={busy} onClick={() => { setUseWizard(false); setEnrollment({}) }}>{translate("Utiliser un profil Rclone existant")}</Button>
          </div>
          {useWizard ? <>
            <details className="workspace-details backup-help-topic" open>
              <summary>{translate("Préparer la connexion") + " "}{providerName(provider)}</summary>
              <ol className="backup-guide-steps">{connectionGuide[provider].map(instruction => <li key={instruction}>{translate(instruction)}</li>)}</ol>
              {registration && <Button variant="secondary" disabled={busy} onClick={() => { setDialogError(''); void openExternal(registration.url).catch(error => setDialogError(String(error))) }}>{translate("Ouvrir") + " "}{registration.name}</Button>}
            </details>
            {registration && <>
              <p className="workspace-label">{translate("Renseignez les identifiants de l’application OAuth. Le consentement intervient à la dernière étape.")}</p>
            </>}
            {enrollmentFields[provider].map(field => <Input key={field.key} label={translate(field.label)} type={field.secret ? 'password' : 'text'} autoComplete="off" required={!field.optional} hint={field.optional ? translate("Facultatif") : undefined} value={enrollment[field.key] ?? field.defaultValue ?? ''} disabled={busy} onChange={event => setEnrollment(previous => ({ ...previous, [field.key]: event.target.value }))} />)}
          </> : <>
            <p className="workspace-label">{translate("Sélectionnez votre fichier de configuration Rclone chiffré, le nom de la connexion et son mot de passe indépendant du coffre.")}</p>
            <Button variant="secondary" disabled={busy} onClick={() => void choose(true)}>{translate("Choisir la configuration Rclone chiffrée")}</Button>
            {configFile && <span className="workspace-label" style={{ overflowWrap: 'anywhere' }}>{configFile}</span>}
            <Input label={translate("Nom de la connexion Rclone")} value={remoteName} maxLength={64} disabled={busy} error={remoteName && !validRemoteName ? translate("Utilisez des lettres, chiffres, tirets ou underscores, en commençant par une lettre ou un chiffre.") : undefined} onChange={event => { setRemoteName(event.target.value) }} />
            <Input type="password" label={translate("Mot de passe de la configuration cloud")} autoComplete="off" value={configPassword} disabled={busy} onChange={event => { setConfigPassword(event.target.value) }} />
            {sameDirect && <p className="workspace-label">{translate("Laissez ce champ vide pour conserver l’identifiant protégé dans le trousseau système.")}</p>}
          </>}
          <Input label={provider === 's3' ? translate("Bucket et préfixe dédié") : provider === 'nas' ? translate("Partage SMB et dossier dédié") : translate("Dossier distant dédié")} value={prefix} disabled={busy} error={!validPrefix ? (provider === "s3" ? translate("Indiquez le bucket et le préfixe, par exemple mon-bucket/FluXlock.") : translate("Indiquez un dossier dédié sans segments relatifs ou caractères interdits.")) : undefined} onChange={event => { setPrefix(event.target.value) }} />
          {provider === 'dropbox' && <label className="workspace-choice"><input type="checkbox" checked={appFolderConfirmed} onChange={event => { setAppFolderConfirmed(event.target.checked) }} disabled={busy} />{" " + translate("L’application Dropbox est limitée à son dossier App Folder")}</label>}
        </div>}
      </>}
      {step === 2 && <>
        <p>{translate("Activez les sauvegardes automatiques souhaitées. Vous pourrez toujours créer une archive manuelle depuis Gérer.")}</p>
        <fieldset className="workspace-stack">
          <legend>{translate("Sauvegardes automatiques")}</legend>
          <BackupModeChoice mode="continuous" checked={continuous} disabled={busy} onChange={setContinuous} />
          <BackupModeChoice mode="daily" checked={scheduled} disabled={busy} onChange={setScheduled} />
        </fieldset>
        {scheduled && <Input type="time" label={translate("Heure locale de sauvegarde")} value={time} disabled={busy} onChange={event => setTime(event.target.value)} hint={translate("Si le coffre est verrouillé, la préparation reprend au prochain déverrouillage.")} />}
        {!continuous && !scheduled && <p className="workspace-label">{translate("Cette destination fonctionnera en mode manuel.")}</p>}
        <label className="workspace-choice"><input type="checkbox" checked={reauth} disabled={busy} onChange={event => setReauth(event.target.checked)} />{" " + translate("Exiger le mot de passe maître avant une sauvegarde manuelle")}</label>
      </>}
      {step === 3 && <>
        <p>{translate("Vérifiez vos choix. FluXlock testera l’accès à la destination avant de l’enregistrer.")}</p>
        <dl className="backup-config-summary">
          <div><dt>{translate("Destination")}</dt><dd>{profileName.trim()}</dd></div>
          <div><dt>{translate("Fournisseur")}</dt><dd>{providerName(provider)}</dd></div>
          <div><dt>{translate("Emplacement")}</dt><dd>{provider === 'folder' ? root : prefix}</dd></div>
          <div><dt>{translate("Sauvegardes automatiques")}</dt><dd>{[continuous && translate("Incrémentale continue"), scheduled && translate("Complète quotidienne à {0}", time)].filter(Boolean).join(' · ') || translate("Aucune, sauvegardes manuelles")}</dd></div>
          <div><dt>{translate("Réauthentification manuelle")}</dt><dd>{reauth ? translate("Requise") : translate("Désactivée")}</dd></div>
        </dl>
        {oauthEnrollment && <p>{translate("Le navigateur s’ouvrira pour autoriser le compte. La destination sera activée une fois l’autorisation et l’accès au dépôt validés.")}</p>}
        <Input type="password" label={translate("Mot de passe maître pour le stockage distant")} value={password} disabled={busy} onChange={event => setPassword(event.target.value)} autoComplete="current-password" hint={translate("Confirmez cette configuration avec le mot de passe de votre coffre. Il ne sera pas mémorisé pour les sauvegardes automatiques.")} />
      </>}
    </div>
    {configure.isPending && <p role="status" className="workspace-label">{oauthEnrollment ? translate("Autorisation en cours. Consultez le navigateur.") : translate("Vérification de la connexion en cours…")}</p>}
    <div className="workspace-actions backup-step-actions">
      {step > 0 && <Button variant="secondary" disabled={busy} onClick={() => { setPassword(''); setStep(previous => previous - 1) }}>{translate("Précédent")}</Button>}
      {step < steps.length - 1 ? <Button type="submit" disabled={busy || !canContinue}>{translate("Suivant")}</Button> : <Button type="submit" disabled={busy || !!profile?.busy || !validName || !validConnection || !password || !validTime} loading={configure.isPending}>{oauthEnrollment ? translate("Autoriser et enregistrer") : translate("Vérifier et enregistrer")}</Button>}
      {configure.isPending ? <Button variant="secondary" disabled={cancel.isPending || cancel.isSuccess} onClick={() => { if (configure.variables) cancel.mutate(configure.variables) }}>{cancel.isSuccess ? translate("Annulation en cours…") : translate("Annuler la connexion")}</Button> : <Button variant="ghost" disabled={disabled} onClick={onBack}>{translate("Annuler")}</Button>}
    </div>
  </form>
}

function DestinationManagement({ vaultId, profile, disabled, onRestore, onEdit, onRemoved }: {
  vaultId: string | undefined; profile: RemoteBackupStatus; disabled: boolean; onRestore: (path: string) => void; onEdit: () => void; onRemoved: () => void
}) {
  const client = useQueryClient()
  const profileId = profile.profile_id
  const archiveKey = ['remote-backup-archives', vaultId, profileId]
  const fetching = useIsFetching({ queryKey: archiveKey }) > 0
  const recovering = useIsMutating({ mutationKey: ['remote-backup-recovery', vaultId, profileId] }) > 0
  const importing = useIsMutating({ mutationKey: ['remote-backup-import', vaultId, profileId] }) > 0
  const [action, setAction] = useState<'run' | 'disable' | null>(null)
  const [label, setLabel] = useState('')
  const [password, setPassword] = useState('')
  const mounted = useRef(true)
  useEffect(() => { mounted.current = true; return () => { mounted.current = false } }, [])
  const refresh = async () => {
    await client.invalidateQueries({ queryKey: ['remote-backup-status', vaultId] }, { cancelRefetch: false })
    await client.invalidateQueries({ queryKey: archiveKey }, { cancelRefetch: false })
  }
  const run = useMutation({ mutationFn: () => {
    const pending = invoke<void>('remote_sync_run', { profileId, password: password || null, label: label.trim() || null })
    setPassword(''); return pending
  }, onSuccess: () => { setAction(null); setLabel('') }, onSettled: refresh })
  const disable = useMutation({ mutationFn: () => {
    const pending = invoke<void>('remote_sync_disable', { profileId, password })
    setPassword(''); return pending
  }, onSuccess: () => { if (mounted.current) onRemoved() }, onSettled: refresh })
  const pending = run.isPending || disable.isPending
  const close = () => { if (!pending) { setAction(null); setPassword(''); setLabel(''); run.reset(); disable.reset() } }
  const error = run.error || disable.error
  const blocked = disabled || profile.busy || fetching || recovering || importing || pending
  return <>
    <div className="workspace-row-copy"><h2>{profile.profile_name}</h2><span>{providerName(profile.remote?.kind ?? 'folder')} · {profile.remote?.prefix ?? profile.root}</span><span>{modeLabel(profile)}</span>
      {profile.last_success && <span>{translate("Dernier dépôt confirmé") + " "}{profile.remote ? translate("chez le fournisseur") : translate("dans le dossier")}{" " + translate("le") + " "}{new Date(profile.last_success).toLocaleString(locale())}</span>}
      {profile.last_scheduled_day && <span>{translate("Dernière échéance complète le") + " "}{profile.last_scheduled_day}</span>}
      {profile.last_error && <span className="workspace-error" role="alert">{profile.last_error}</span>}
    </div>
    <div className="workspace-actions">
      <Button disabled={blocked} onClick={() => { run.reset(); setAction('run') }}>{translate("Sauvegarder maintenant")}</Button>
      <Button variant="secondary" icon={Settings2} disabled={disabled || pending} onClick={onEdit}>{translate("Modifier la configuration")}</Button>
      <Button variant="ghost" disabled={blocked} onClick={() => { disable.reset(); setAction('disable') }}>{translate("Désactiver la destination")}</Button>
    </div>
    <h3>{translate("Archives du coffre")}</h3>
    <DestinationArchives vaultId={vaultId} profile={profile} disabled={disabled || action !== null || pending} onRestore={onRestore} allowRecovery />
    <Modal open={action !== null} onClose={close} title={action === 'disable' ? translate("Désactiver la destination") : translate("Créer une sauvegarde distante")}>
      <form className="workspace-stack" onSubmit={event => { event.preventDefault(); if (blocked) return; if (action === 'disable' && password) disable.mutate(); else if (action === 'run' && (!profile.require_reauth || password)) run.mutate() }}>
        {action === 'disable' ? <p>{translate("La connexion sera retirée. Les archives déjà déposées resteront sur le stockage distant.")}</p> : <Input label={translate("Nom de la prochaine sauvegarde manuelle")} value={label} maxLength={256} disabled={pending} onChange={event => setLabel(event.target.value)} placeholder={translate("Ex. avant le changement d’ordinateur")} hint={translate("Cette copie complète reste autonome. Son nom est chiffré et permet de la retrouver dans les archives.")} />}
        {(action === 'disable' || profile.require_reauth) && <Input type="password" label={translate("Mot de passe maître pour le stockage distant")} value={password} disabled={pending} onChange={event => setPassword(event.target.value)} autoComplete="current-password" />}
        {error && <p role="alert" className="workspace-error">{String(error)}</p>}
        <div className="workspace-actions"><Button variant="secondary" disabled={pending} onClick={close}>{translate("Annuler")}</Button><Button type="submit" variant={action === 'disable' ? 'danger' : 'primary'} loading={pending} disabled={blocked || ((action === 'disable' || profile.require_reauth) && !password)}>{action === 'disable' ? translate("Désactiver") : translate("Créer la sauvegarde")}</Button></div>
      </form>
    </Modal>
  </>
}

function DestinationArchives({ vaultId, profile, disabled, onRestore, allowRecovery = false, onManage }: {
  vaultId: string | undefined; profile: RemoteBackupStatus; disabled: boolean; onRestore: (path: string) => void; allowRecovery?: boolean; onManage?: () => void
}) {
  const client = useQueryClient()
  const profileId = profile.profile_id
  const [showRecovery, setShowRecovery] = useState(false)
  const [recoveryPassword, setRecoveryPassword] = useState('')
  const [recoveryArchives, setRecoveryArchives] = useState<RemoteArchive[] | null>(null)
  const importing = useIsMutating({ mutationKey: ['remote-backup-import', vaultId] }) > 0
  const mounted = useRef(true)
  useEffect(() => { mounted.current = true; return () => { mounted.current = false } }, [])
  const recovery = useMutation({ mutationKey: ['remote-backup-recovery', vaultId, profileId], mutationFn: () => {
    const pending = invoke<RemoteArchive[]>('remote_backup_list', { profileId, sourcePassword: recoveryPassword })
    setRecoveryPassword(''); return pending
  }, onSuccess: setRecoveryArchives })
  const restore = useMutation({ mutationKey: ['remote-backup-import', vaultId, profileId], mutationFn: (name: string) => {
    const pending = invoke<string>('remote_backup_import', { profileId, name, sourcePassword: recoveryArchives === null ? null : recoveryPassword })
    setRecoveryPassword(''); return pending
  }, onSuccess: path => { if (mounted.current) onRestore(path) } })
  const archives = useQuery({
    queryKey: ['remote-backup-archives', vaultId, profileId],
    queryFn: () => invoke<RemoteArchive[]>('remote_backup_list', { profileId, sourcePassword: null }),
    enabled: !profile.busy && !disabled && !recovery.isPending && !restore.isPending && recoveryArchives === null && !showRecovery,
    retry: false, staleTime: 30000, refetchOnWindowFocus: false,
    refetchInterval: profile.continuous && !showRecovery ? 60000 : false,
  })
  const busy = disabled || profile.busy || recovery.isPending || restore.isPending || archives.isFetching
  const visibleArchives = recoveryArchives ?? archives.data
  const error = recovery.error || restore.error || (recoveryArchives === null && archives.error)
  return <div className="workspace-stack" aria-label={translate("Archives de {0}", profile.profile_name)}>
    <div className={`workspace-actions${onManage ? ' backup-section-heading' : ''}`}>
      {onManage && <div className="workspace-row-copy"><h3>{profile.profile_name}</h3><span>{providerName(profile.remote?.kind ?? 'folder')}</span></div>}
      <div className="workspace-actions">
        {onManage && <Button variant="ghost" iconRight={ChevronRight} disabled={disabled} aria-label={translate("Gérer {0}", profile.profile_name)} onClick={onManage}>{translate("Gérer")}</Button>}
        <Button variant="ghost" icon={RefreshCw} className={onManage ? 'ui-button-square' : ''} aria-label={translate("Actualiser les archives")} title={translate("Actualiser les archives")} disabled={busy || recoveryArchives !== null || showRecovery} loading={archives.isFetching} onClick={() => void archives.refetch()}>{!onManage && translate("Actualiser les archives")}</Button>
        {allowRecovery && <Button variant="ghost" disabled={busy} aria-expanded={showRecovery} onClick={() => { setShowRecovery(!showRecovery); setRecoveryPassword(''); setRecoveryArchives(null); recovery.reset(); restore.reset() }}>{showRecovery ? translate("Revenir aux archives de ce coffre") : translate("Récupérer un ancien coffre")}</Button>}
      </div>
    </div>
    {showRecovery && <div className="workspace-stack backup-recovery">
      <Input type="password" autoComplete="off" label={translate("Mot de passe du coffre d’origine (récupération)")} value={recoveryPassword} disabled={busy} onChange={event => setRecoveryPassword(event.target.value)} hint={translate("Le mot de passe utilisé par le coffre sauvegardé permet de retrouver et d’authentifier ses archives.")} />
      <Button variant="secondary" disabled={busy || !recoveryPassword} loading={recovery.isPending} onClick={() => recovery.mutate()}>{translate("Rechercher les archives d’un ancien coffre")}</Button>
      {recoveryArchives !== null && <p className="workspace-label">{translate("Pour télécharger l’archive choisie, saisissez de nouveau le mot de passe du coffre d’origine.")}</p>}
    </div>}
    {error && <p role="alert" className="workspace-error">{String(error)}</p>}
    {archives.isFetching && <p role="status" className="workspace-label">{translate("Chargement des archives…")}</p>}
    {profile.busy && !archives.isFetching && <p role="status" className="workspace-label">{translate("Une opération est en cours sur cette destination. La liste sera disponible après sa fin.")}</p>}
    {!archives.isFetching && !profile.busy && !error && (recoveryArchives !== null || (!showRecovery && archives.isSuccess)) && !visibleArchives?.length && <p className="workspace-empty">{translate("Aucune archive authentifiée avec cette clé.")}</p>}
    {(!showRecovery || recoveryArchives !== null) && !!visibleArchives?.length && <ul className="workspace-list">
      {visibleArchives.map(archive => <li className="workspace-row" key={archive.name}>
        <div className="workspace-row-copy"><strong>{archive.label ?? translate("Archive non vérifiée")}</strong>
          {archive.kind && <span>{archive.kind === 'full' ? translate("Archive complète autonome") : translate("Version incrémentale")}</span>}
          <span>{archive.created_at ? new Date(archive.created_at).toLocaleString(locale()) : translate("Métadonnées illisibles ou altérées")}</span>
          <span>{archive.name.slice(0, 12)}</span>
        </div>
        <Button variant="secondary" disabled={busy || importing || archive.label === null || (recoveryArchives !== null && !recoveryPassword)} loading={restore.isPending && restore.variables === archive.name} onClick={() => {
          if (!client.isMutating({ mutationKey: ['remote-backup-import', vaultId] })) restore.mutate(archive.name)
        }}>{translate("Choisir pour restaurer")}</Button>
      </li>)}
    </ul>}
  </div>
}
