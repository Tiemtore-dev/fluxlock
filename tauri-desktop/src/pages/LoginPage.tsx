import { translate } from "../lib/language"
import { setVaultToken } from '../lib/vault-context'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { ArrowRight, Eye, EyeOff, Fingerprint } from 'lucide-react'
import { Button, Input, Spinner } from '../design-system/atoms'
import { useToast } from '../design-system/organisms'
import { auth, biometric, vaults, type AuthResponse, type BiometricStatus } from '../lib/vault-service'
import { androidBiometricAvailable, androidHasStoredKey, androidKeystoreRetrieve, hasAndroidKeystore } from '../lib/android-biometric'
import { biometricAccount, enrollBiometrics } from '../lib/biometric-enrollment'
import { useAuthStore } from '../stores/authStore'

export default function LoginPage() {
  const navigate = useNavigate()
  const { toast } = useToast()
  const passwordInput = useRef<HTMLInputElement>(null)
  const startupError = useAuthStore((state) => state.startupError)
  const dbReady = useAuthStore((state) => state.dbReady)
  const locking = useAuthStore((state) => state.locking)
  const selectedVault = useAuthStore((state) => state.selectedVault)
  const availableVaults = useAuthStore((state) => state.vaults)
  const setSelectedVault = useAuthStore((state) => state.setSelectedVault)
  const lockError = useAuthStore((state) => state.lockError)
  const clearAuth = useAuthStore((state) => state.clearAuth)
  const [selecting, setSelecting] = useState(false)
  const setAuth = useAuthStore((state) => state.setAuth)
  const [hasAccount, setHasAccount] = useState<boolean>()
  const [status, setStatus] = useState<BiometricStatus>()
  const [setupBiometrics, setSetupBiometrics] = useState(false)
  const [password, setPassword] = useState('')
  const [visible, setVisible] = useState(false)
  const [pending, setPending] = useState<'password' | 'biometric'>()
  const [retryAt, setRetryAt] = useState(0)
  const [now, setNow] = useState(Date.now)
  const [error, setError] = useState('')
  const android = hasAndroidKeystore()
  const bioAvailable = android ? androidBiometricAvailable() : status?.available
  const enrolled = status?.enrolled && !!status.enrolled_username &&
    (!android || androidHasStoredKey(biometricAccount(status.enrolled_username)))
  const remaining = Math.max(0, Math.ceil((retryAt - now) / 1000))

  function waitForRetry(seconds: number) {
    const timestamp = Date.now()
    setNow(timestamp)
    setRetryAt(timestamp + seconds * 1000)
  }

  useEffect(() => {
    if (!dbReady || locking) return
    setPassword('')
    setVisible(false)
    setStatus(undefined)
    setSetupBiometrics(false)
    setError('')
    setRetryAt(0)
    if (!selectedVault) { setHasAccount(false); return }
    setHasAccount(undefined)
    let active = true
    auth.hasExistingUser().then((exists) => {
      if (!active) return
      setHasAccount(exists)
      if (exists) {
        auth.checkLoginDelay().then((seconds) => {
          if (active) waitForRetry(seconds)
        }).catch(() => {})
        biometric.checkStatus().then((result) => {
          if (active) setStatus(result)
        })
      }
    }).catch(() => {
      if (active) setError(translate("Impossible d’ouvrir le coffre. Redémarrez FluXlock pour réessayer."))
    })
    return () => { active = false }
  }, [dbReady, selectedVault?.id, locking])

  const retryPending = remaining > 0
  useEffect(() => {
    if (!retryPending) return
    const timer = window.setInterval(() => setNow(Date.now()), 250)
    return () => window.clearInterval(timer)
  }, [retryAt, retryPending])

  function authenticatedUser(response: AuthResponse) {
    if (!response.success || !response.token || response.user_id == null || !response.username) {
      throw new Error(translate(response.message || ''))
    }
    return { id: String(response.user_id), username: response.username, email: response.email || '', token: response.token }
  }

  function enterVault(user: ReturnType<typeof authenticatedUser>) {
    setAuth({ id: user.id, username: user.username, email: user.email }, user.token)
    navigate('/', { replace: true })
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (locking || pending || remaining > 0) return
    setPending('password')
    setError('')
    try {
      const user = authenticatedUser(await auth.login(password))
      setVaultToken(user.token)
      if (setupBiometrics && bioAvailable) {
        try {
          await enrollBiometrics(password, user.username)
          toast(translate("Déverrouillage biométrique activé"), 'success')
        } catch (reason) {
          toast(reason instanceof Error ? reason.message : String(reason), 'error')
        }
      }
      enterVault(user)
    } catch (reason) {
      setError(String(reason instanceof Error ? reason.message : reason))
      waitForRetry(await auth.checkLoginDelay().catch(() => 0))
    } finally {
      setPassword('')
      setVisible(false)
      setPending(undefined)
    }
  }

  async function unlockWithBiometrics() {
    if (locking || pending || remaining > 0) return
    if (!enrolled) {
      setSetupBiometrics((active) => !active)
      setError('')
      passwordInput.current?.focus()
      return
    }
    if (!status?.enrolled_username || status.requires_password || !bioAvailable) {
      passwordInput.current?.focus()
      return
    }
    setPending('biometric')
    setError('')
    try {
      if (hasAndroidKeystore()) {
        const account = biometricAccount(status.enrolled_username)
        enterVault(authenticatedUser(await biometric.loginWithKey(await androidKeystoreRetrieve(account))))
      } else {
        enterVault(authenticatedUser(await biometric.login()))
      }
    } catch (reason) {
      setError(String(reason instanceof Error ? reason.message : reason))
      setStatus(await biometric.checkStatus())
      window.requestAnimationFrame(() => passwordInput.current?.focus())
    } finally {
      setPending(undefined)
    }
  }

  async function selectVault(id: string) {
    if (locking || pending || selecting) return
    setSelecting(true)
    setPassword('')
    setVisible(false)
    setError('')
    try { setSelectedVault(await vaults.select(id)) }
    catch (reason) { setError(String(reason)) }
    finally { setSelecting(false) }
  }

  const unavailableReason = !android ? status?.unavailable_reason : undefined
  const hasCompatibilitySetup = !android && status?.compatibility_available && !status.compatibility_enrolled
  const showBiometrics = hasAccount && !unavailableReason && !hasCompatibilitySetup && (bioAvailable || enrolled)
  const biometricHint = hasCompatibilitySetup
    ? translate("Ouvrez le coffre au mot de passe maître pour activer le mode compatibilité Touch ID dans Paramètres.")
    : unavailableReason ?? (setupBiometrics
    ? translate("Saisissez votre mot de passe maître, puis confirmez avec le capteur de votre appareil.")
    : status?.password_reason ?? (enrolled && status?.requires_password
      ? translate("Saisissez votre mot de passe maître pour réactiver la biométrie.")
      : enrolled && !bioAvailable ? translate("Le capteur est indisponible. Utilisez votre mot de passe maître.") : undefined))
  const biometricLabel = enrolled ? translate("Déverrouiller avec la biométrie") : translate("Activer la biométrie")

  return (
    <main className="auth-page auth-page-login">
      <div className="auth-page-inner">
        <div className="auth-unlock auth-login">
          <div className="auth-identity">
            <span className="auth-brand"><img src="/fluxlock-mark.png" alt="" width={44} height={44} />FluXlock</span>
            {showBiometrics && (
              <button type="button" className="auth-biometrics" aria-label={biometricLabel} title={biometricLabel}
                aria-describedby={biometricHint ? 'biometric-hint' : undefined}
                aria-pressed={enrolled ? undefined : setupBiometrics}
                disabled={selecting || locking || !!pending || remaining > 0} onClick={unlockWithBiometrics}>
                {pending === 'biometric' ? <Spinner size={20} /> : <Fingerprint size={23} strokeWidth={1.65} aria-hidden="true" />}
              </button>
            )}
          </div>
          {availableVaults.length > 0 && <label className="workspace-field vault-picker">{translate("Coffre")}<select aria-label={translate("Coffre")} value={selectedVault?.id || ''} disabled={selecting || locking || !!pending}
              onChange={(event) => void selectVault(event.target.value)}>
              {!selectedVault && <option value="" disabled>{translate("Choisir un coffre")}</option>}
              {availableVaults.map((vault) => <option key={vault.id} value={vault.id}>{vault.name}</option>)}
            </select>
          </label>}
          <h1>{hasAccount === false ? translate("Bienvenue dans FluXlock") : translate("Déverrouiller le coffre")}</h1>
          <p className="auth-caption">{hasAccount === false ? translate("Un espace pour garder ce qui compte.") : translate("Vos mots de passe, fichiers et notes vous attendent.")}</p>
          {startupError && <p className="auth-error" role="alert">{translate(startupError)}</p>}
          {lockError && <div role="alert" className="auth-error">
            <p>{translate("Le verrouillage n’a pas pu être confirmé :") + " "}{translate(lockError)}</p>
            <Button variant="secondary" onClick={() => void clearAuth().catch(() => {})}>{translate("Réessayer le verrouillage")}</Button>
          </div>}
          {error && <p className="auth-error" role="alert">{translate(error)}</p>}
          {locking && !lockError && <p role="status"><Spinner size={20} />{" " + translate("Verrouillage du coffre…")}</p>}
          {hasAccount === undefined && !locking && !error && !startupError && <p role="status"><Spinner size={20} />{" " + translate("Ouverture du coffre…")}</p>}
          {hasAccount === false && (
            <Link className="auth-primary-link" to={selectedVault ? "/register?configure=1" : "/register"}>{selectedVault ? translate("Configurer ce coffre") : translate("Créer mon coffre")} <ArrowRight size={18} aria-hidden="true" /></Link>
          )}
          {hasAccount && (
            <>
              <form className="auth-form" onSubmit={submit}>
                <Input ref={passwordInput} label={translate("Mot de passe maître")} size="lg" type={visible ? 'text' : 'password'}
                  autoComplete="current-password" value={password} required disabled={selecting || locking || !!pending}
                  onChange={(event) => {
                    setPassword(event.target.value)
                    if (error) setError('')
                  }}
                  iconRight={visible ? EyeOff : Eye}
                  onIconRightClick={() => setVisible(!visible)}
                  iconRightLabel={visible ? translate("Masquer le mot de passe") : translate("Afficher le mot de passe")} />
                {biometricHint && <p id="biometric-hint" className="auth-notice" role="status">{translate(biometricHint)}</p>}
                {remaining > 0 && <p className="auth-notice" role="status">{translate("Réessayez dans") + " "}{remaining} s.</p>}
                <Button type="submit" size="lg" fullWidth
                  disabled={selecting || locking || !!pending || remaining > 0} loading={pending === 'password'}>
                  {setupBiometrics ? translate("Déverrouiller et activer") : translate("Déverrouiller")}
                </Button>
              </form>
              <details className="auth-help">
                <summary>{translate("Mot de passe oublié ?")}</summary>
                <p>{translate("Le mot de passe maître protège vos données. Saisissez le mot de passe d’origine pour ouvrir le coffre ou restaurer une sauvegarde.")}</p>
              </details>
            </>
          )}
          {hasAccount && !locking && !pending && <Link className="auth-primary-link" to="/register">{translate("Créer un autre coffre") + " "}<ArrowRight size={18} aria-hidden="true" />
          </Link>}
        </div>
      </div>
    </main>
  )
}
