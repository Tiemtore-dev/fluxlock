import { translate } from "../lib/language"
import { removeAndroidBiometricEnrollment } from '../lib/biometric-enrollment'
import { useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Trash2 } from 'lucide-react'
import { invoke } from '../lib/vault-context'
import { WorkspacePage } from '../design-system/layouts'
import { Button, Input } from '../design-system/atoms'
import { useAuthStore } from '../stores/authStore'

export default function ResetVaultPage() {
  const navigate = useNavigate()
  const clearAuth = useAuthStore((state) => state.clearAuth)
  const [confirming, setConfirming] = useState(false)
  const [confirmText, setConfirmText] = useState('')
  const [password, setPassword] = useState('')
  const [isResetting, setIsResetting] = useState(false)
  const [error, setError] = useState('')
  const confirmation = translate("SUPPRIMER TOUT")
  const ready = confirmText === confirmation && !!password && !isResetting

  async function reset(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!ready) return
    setIsResetting(true)
    setError('')
    try {
      await invoke('reset_vault_completely', { password })
      removeAndroidBiometricEnrollment(useAuthStore.getState().user?.username)
      await clearAuth()
      navigate('/register?configure=1', { replace: true })
    } catch (reason) {
      setError(String(reason))
      setPassword('')
    } finally {
      setIsResetting(false)
    }
  }

  return (
    <WorkspacePage title={translate("Réinitialiser le coffre")}
      actions={<Link to="/settings" className="workspace-link">{translate("Retour aux paramètres")}</Link>}>
      {confirming ? (
        <form className="workspace-panel workspace-stack max-w-xl" onSubmit={reset}>
          <h2>{translate("Confirmer la suppression")}</h2>
          <p>{translate("Saisissez") + " "}<strong>{confirmation}</strong>{" " + translate("puis le mot de passe du coffre actuel.")}</p>
          <Input label={translate("Phrase de confirmation")} value={confirmText} onChange={(event) => setConfirmText(event.target.value)}
            autoComplete="off" autoCapitalize="characters" spellCheck={false} disabled={isResetting} required />
          <Input label={translate("Mot de passe maître")} type="password" value={password} onChange={(event) => setPassword(event.target.value)}
            autoComplete="current-password" disabled={isResetting} required />
          {error && <p className="workspace-error" role="alert">{error}</p>}
          <div className="workspace-actions">
            <Button variant="secondary" disabled={isResetting} onClick={() => {
              setConfirmText('')
              setPassword('')
              setError('')
              setConfirming(false)
            }}>{translate("Retour")}</Button>
            <Button variant="danger" icon={Trash2} type="submit" loading={isResetting} disabled={!ready}>{translate("Effacer définitivement")}</Button>
          </div>
        </form>
      ) : (
        <section className="workspace-panel workspace-stack max-w-xl reset-introduction">
          <h2>{translate("Effacer le contenu du coffre")}</h2>
          <p className="workspace-danger">{translate("Le compte, les identifiants, les fichiers chiffrés, les clés et l’historique local seront supprimés.")}</p>
          <p>{translate("Créez une sauvegarde avant de continuer si vous souhaitez conserver une copie.")}</p>
          <div className="workspace-actions">
            <Link to="/backup" className="workspace-link">{translate("Ouvrir les sauvegardes")}</Link>
            <Button variant="danger" onClick={() => setConfirming(true)}>{translate("Continuer vers la confirmation")}</Button>
          </div>
        </section>
      )}
    </WorkspacePage>
  )
}
