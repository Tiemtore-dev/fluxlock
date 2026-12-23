import { translate, setLanguage, useLanguage } from "../lib/language"
import { vaultSettingKey } from '../lib/vault-context'
import BrowserSettings from './BrowserSettings'
import DeveloperSettings from './DeveloperSettings'
import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowRight, Fingerprint, Save, Smartphone } from 'lucide-react'
import { WorkspacePage } from '../design-system/layouts'
import { Button, Input } from '../design-system/atoms'
import { Modal } from '../design-system/molecules'
import { useToast } from '../design-system/organisms'
import { biometric, isolationMode, vaults } from '../lib/vault-service'
import { tauriAPI } from '../lib/tauri-api'
import { useAuthStore } from '../stores/authStore'
import { hasAndroidKeystore, androidBiometricAvailable, androidKeystoreDelete, androidHasStoredKey } from '../lib/android-biometric'
import { biometricAccount, enrollBiometrics } from '../lib/biometric-enrollment'
import { applyAppearance, savedAppearance, type Appearance } from '../lib/appearance'

export default function SettingsPage() {
  const { toast } = useToast()
  const language = useLanguage()
  const client = useQueryClient()
  const selectedVault = useAuthStore((state) => state.selectedVault)
  const setSelectedVault = useAuthStore((state) => state.setSelectedVault)
  const [vaultName, setVaultName] = useState(selectedVault?.name || '')
  const rename = useMutation({
    mutationFn: () => vaults.rename(vaultName),
    onSuccess: (vault) => { setSelectedVault(vault); toast(translate("Nom du coffre enregistré"), 'success') },
  })
  const username = useAuthStore((state) => state.user?.username)
  const [appearance, setAppearance] = useState<Appearance>(savedAppearance)
  const [color, setColor] = useState(localStorage.getItem('color-theme') || 'default')
  const [autoLock, setAutoLock] = useState(sessionStorage.getItem(vaultSettingKey('autoLock')) !== 'false')
  const [minutes, setMinutes] = useState(sessionStorage.getItem(vaultSettingKey('lockTimeout')) || '15')
  const [enrollMode, setEnrollMode] = useState<'native' | 'compatibility'>()
  const [password, setPassword] = useState('')
  const bio = useQuery({ queryKey: ['biometric-settings'], queryFn: biometric.checkStatus, staleTime: 0 })
  const isolation = useQuery({ queryKey: ['isolation-mode'], queryFn: isolationMode.get, staleTime: 0 })
  const android = hasAndroidKeystore()
  const bioAvailable = android ? androidBiometricAvailable() : bio.data?.available
  const bioAlias = username ? biometricAccount(username) : undefined
  const enrolled = bio.data?.enrolled && (!android || !!bioAlias && androidHasStoredKey(bioAlias))
  const compatibilityAvailable = !android && bio.data?.compatibility_available
  const activationLabel = compatibilityAvailable ? translate("Activer Touch ID en mode compatibilité") : translate("Activer la biométrie")
  const openEnrollment = () => setEnrollMode(compatibilityAvailable ? 'compatibility' : 'native')

  const refreshBio = () => { void client.invalidateQueries({ queryKey: ['biometric-settings'] }) }
  const closeEnroll = () => {
    setEnrollMode(undefined)
    setPassword('')
    enable.reset()
  }

  const enable = useMutation({
    mutationFn: () => {
      if (!username) throw new Error(translate("Le compte est indisponible."))
      return enrollBiometrics(password, username, enrollMode === 'compatibility')
    },
    onSuccess: () => {
      closeEnroll()
      refreshBio()
      toast(translate("Biométrie activée"), 'success')
    },
    onError: () => setPassword(''),
  })
  const disable = useMutation({
    mutationFn: async () => {
      await biometric.disable()
      if (android && bioAlias) androidKeystoreDelete(bioAlias)
    },
    onSuccess: () => { refreshBio(); toast(translate("Biométrie désactivée"), 'success') },
  })
  const emergency = useMutation({
    mutationFn: biometric.emergencyLock,
    onSuccess: () => { refreshBio(); toast(translate("Mot de passe requis au prochain déverrouillage"), 'success') },
  })
  const toggleIsolation = useMutation({
    mutationFn: (enabled: boolean) => isolationMode.toggle(enabled),
    onSuccess: (_, enabled) => { client.setQueryData(['isolation-mode'], enabled) },
  })
  const saveLock = useMutation({
    mutationFn: async () => {
      const duration = Number(minutes)
      if (autoLock && (!Number.isInteger(duration) || duration < 1 || duration > 60)) {
        throw new Error(translate("Saisissez un délai entre 1 et 60 minutes."))
      }
      await tauriAPI.setAutoLockTimeout(autoLock ? duration : 0)
      sessionStorage.setItem(vaultSettingKey('autoLock'), String(autoLock))
      if (autoLock) sessionStorage.setItem(vaultSettingKey('lockTimeout'), minutes)
      window.dispatchEvent(new Event('fluxlock:auto-lock-settings'))
    },
    onSuccess: () => toast(translate("Verrouillage automatique enregistré"), 'success'),
  })

  function applyTheme(next: Appearance) {
    setAppearance(next)
    applyAppearance(next)
    localStorage.setItem('theme', next)
  }

  function applyColor(nextColor: string) {
    setColor(nextColor)
    if (nextColor === 'default') {
      document.documentElement.removeAttribute('data-theme')
      localStorage.removeItem('color-theme')
    } else {
      document.documentElement.setAttribute('data-theme', nextColor)
      localStorage.setItem('color-theme', nextColor)
    }
  }

  function submitBiometric(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (password && !enable.isPending) enable.mutate()
  }

  return (
    <WorkspacePage title={translate("Paramètres")} description={translate("Adaptez votre espace, vos accès et la protection de ce coffre.")} className="settings-page">
      <nav className="settings-nav" aria-label={translate("Sections des paramètres")}><a href="#vault-settings">{translate("Ce coffre")}</a><a href="#appearance-settings">{translate("Apparence")}</a><a href="#language-settings">{translate("Langue")}</a><a href="#access-settings">{translate("Protection")}</a>{!android && <a href="#browser-settings">{translate("Navigateur")}</a>}{__FLUXLOCK_DESKTOP__ && !android && <a href="#developer-settings" onClick={() => { const section = document.getElementById('developer-settings') as HTMLDetailsElement | null; if (section) section.open = true }}>{translate("Développeur")}</a>}</nav>
      <div className="workspace-columns">
        {android && <section className="workspace-panel workspace-stack" aria-labelledby="android-autofill-title">
          <h2 id="android-autofill-title">{translate("Remplissage automatique Android")}</h2>
          <p>{translate("Activez FluXlock dans les paramètres Android. Le mot de passe maître est demandé pour chaque remplissage. La première utilisation d’une application nécessite une association explicite.")}</p>
          <p>{translate("Applications natives dès Android 8. Dès Android 14, les navigateurs compatibles Credential Manager peuvent demander les mots de passe du site exact. Les passkeys et cartes Android ne sont pas prises en charge par ce service.")}</p>
          <div><Button type="button" variant="secondary" onClick={() => {
            const bridge = (window as Window & { AndroidAutofill?: { openSettings(): void; isSupported(): boolean } }).AndroidAutofill
            if (bridge?.isSupported()) bridge.openSettings()
            else toast(translate("Le remplissage système nécessite Android 8 ou une version ultérieure."), 'error')
          }}>{translate("Configurer le remplissage Android")}</Button></div>
        </section>}
        <form id="vault-settings" className="workspace-panel workspace-stack" onSubmit={(event) => { event.preventDefault(); rename.mutate() }}>
          <h2>{translate("Ce coffre")}</h2>
          <Input label={translate("Nom du coffre")} value={vaultName} maxLength={80} required
            onChange={(event) => setVaultName(event.target.value)} disabled={rename.isPending} />
          <p>{translate("Ce nom est visible avant le déverrouillage.")}</p>
          {rename.isError && <p className="workspace-error" role="alert">{String(rename.error)}</p>}
          <div><Button type="submit" variant="secondary" icon={Save} loading={rename.isPending}>{translate("Enregistrer le nom")}</Button></div>
        </form>
        <section className="workspace-panel workspace-stack" id="appearance-settings" aria-labelledby="appearance-title">
          <h2 id="appearance-title">{translate("Apparence")}</h2>
          <div className="workspace-segments" aria-label={translate("Luminosité")}>
            <button type="button" aria-pressed={appearance === 'system'} onClick={() => applyTheme('system')}>{translate("Système")}</button>
            <button type="button" aria-pressed={appearance === 'light'} onClick={() => applyTheme('light')}>{translate("Clair")}</button>
            <button type="button" aria-pressed={appearance === 'dark'} onClick={() => applyTheme('dark')}>{translate("Sombre")}</button>
          </div>
          <label className="workspace-field">{translate("Couleur d’accent")}<select value={color} onChange={(event) => applyColor(event.target.value)}>
              <option value="default">{translate("Par défaut")}</option>
              <option value="ocean">{translate("Océan")}</option>
              <option value="amethyst">{translate("Améthyste")}</option>
              <option value="sunset">{translate("Crépuscule")}</option>
            </select>
          </label>
        </section>

        <section className="workspace-panel workspace-stack" id="language-settings" aria-labelledby="language-title">
          <h2 id="language-title">{translate("Langue")}</h2>
          <label className="workspace-field">
            <span id="language-label">{translate("Langue de l’application")}</span>
            <select aria-labelledby="language-label" value={language} onChange={(event) => {
              const next = event.target.value
              if (next !== 'fr' && next !== 'en') return
              try { setLanguage(next) }
              catch { toast(translate("Impossible d’enregistrer la langue."), 'error') }
            }}>
              <option value="fr" lang="fr">Français</option>
              <option value="en" lang="en">English</option>
            </select>
          </label>
        </section>

        <form id="access-settings" className="workspace-panel workspace-stack" onSubmit={(event) => { event.preventDefault(); saveLock.mutate() }}>
          <h2>{translate("Verrouillage automatique")}</h2>
          <label className="workspace-choice">
            <input type="checkbox" checked={autoLock} onChange={(event) => setAutoLock(event.target.checked)} />{translate("Verrouiller après une période d’inactivité")}</label>
          {autoLock && <Input type="number" label={translate("Délai en minutes")} min={1} max={60} step={1} required
            value={minutes} onChange={(event) => setMinutes(event.target.value)} />}
          {saveLock.isError && <p className="workspace-error" role="alert">{String(saveLock.error)}</p>}
          <div><Button type="submit" variant="secondary" icon={Save} loading={saveLock.isPending}>{translate("Enregistrer le délai")}</Button></div>
        </form>

        <section className="workspace-panel workspace-stack" aria-labelledby="biometric-title">
          <h2 id="biometric-title">{translate("Biométrie")}</h2>
          {bio.isPending ? <p role="status">{translate("Vérification du capteur…")}</p> : enrolled ? (
            <>
              <p>{bio.data?.compatibility_enrolled ? translate("Touch ID est activé en mode compatibilité.") : translate("Le déverrouillage biométrique est activé.")} {bio.data?.requires_password && translate(bio.data.password_reason || bio.data.unavailable_reason || "")}</p>
              <div className="workspace-actions">
                {!bioAvailable && compatibilityAvailable && <Button variant="secondary" icon={Fingerprint}
                  onClick={openEnrollment}>{activationLabel}</Button>}
                <Button variant="secondary" loading={emergency.isPending} disabled={disable.isPending}
                  onClick={() => emergency.mutate()}>{translate("Exiger le mot de passe")}</Button>
                <Button variant="secondary" loading={disable.isPending} disabled={emergency.isPending}
                  onClick={() => disable.mutate()}>{translate("Désactiver")}</Button>
              </div>
            </>
          ) : bioAvailable || compatibilityAvailable ? <>
            <p>{translate("Confirmez une fois votre mot de passe maître pour pouvoir déverrouiller le coffre avec le capteur de cet appareil.")}</p>
            <div><Button variant="secondary" icon={Fingerprint} onClick={openEnrollment}>{activationLabel}</Button></div>
          </> : (
            <p>{(!android && bio.data?.unavailable_reason && translate(bio.data.unavailable_reason)) || translate("Cette option nécessite un capteur biométrique configuré sur cet appareil.")}</p>
          )}
          {(disable.isError || emergency.isError) && <p role="alert" className="workspace-error">{String(disable.error || emergency.error)}</p>}
        </section>

        <section className="workspace-panel workspace-stack" aria-labelledby="network-title">
          <h2 id="network-title">{translate("Réseau et appareils")}</h2>
          <label className="workspace-choice">
            <input type="checkbox" checked={isolation.data === true} disabled={isolation.isPending || toggleIsolation.isPending}
              onChange={(event) => toggleIsolation.mutate(event.target.checked)} />{translate("Mode isolation")}</label>
          <p>{translate("Bloque le transfert, l’appairage et la découverte locale depuis l’application.")}</p>
          {toggleIsolation.isError && <p role="alert" className="workspace-error">{String(toggleIsolation.error)}</p>}
          <Link className="workspace-link" to="/transfer?vue=devices"><Smartphone size={17} aria-hidden="true" />{" " + translate("Gérer les appareils") + " "}<ArrowRight size={16} aria-hidden="true" /></Link>
        </section>
        {!android && <BrowserSettings />}
        {__FLUXLOCK_DESKTOP__ && !android && <DeveloperSettings />}
      </div>
      <section className="workspace-panel workspace-stack workspace-danger" aria-labelledby="reset-settings">
        <h2 id="reset-settings">{translate("Réinitialisation")}</h2>
        <p>{translate("Supprime le compte et les données du coffre sur cet appareil.")}</p>
        <Link className="workspace-link" to="/reset-vault">{translate("Ouvrir la réinitialisation") + " "}<ArrowRight size={16} aria-hidden="true" /></Link>
      </section>

      <Modal open={!!enrollMode} onClose={() => { if (!enable.isPending) closeEnroll() }}
        title={enrollMode === 'compatibility' ? translate("Activer Touch ID en mode compatibilité") : translate("Activer la biométrie")}>
        <form className="workspace-stack" onSubmit={submitBiometric}>
          {enrollMode === 'compatibility' && <p>{translate("Le trousseau macOS conserve la clé du coffre chiffrée. Seul le Secure Enclave de ce Mac peut la déchiffrer après validation de votre empreinte.")}</p>}
          <p>{translate("Saisissez votre mot de passe maître. L’appareil vous demandera ensuite une vérification biométrique.")}</p>
          <Input label={translate("Mot de passe maître")} type="password" autoComplete="current-password" required autoFocus
            value={password} onChange={(event) => setPassword(event.target.value)} disabled={enable.isPending} />
          {enable.isError && <p role="alert" className="workspace-error">{String(enable.error)}</p>}
          <div className="workspace-actions">
            <Button type="submit" loading={enable.isPending} disabled={!password}>{translate("Activer")}</Button>
            <Button variant="secondary" disabled={enable.isPending} onClick={closeEnroll}>{translate("Annuler")}</Button>
          </div>
        </form>
      </Modal>
    </WorkspacePage>
  )
}
