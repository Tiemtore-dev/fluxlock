import { useEffect, useState, type FormEvent } from 'react'
import { invoke } from '@tauri-apps/api/core'
import { Button, Input } from '../design-system/atoms'

export default function AutofillAuthPage() {
  const requestId = new URLSearchParams(location.search).get('request') || ''
  const [prompt, setPrompt] = useState<{
    kind: 'fill' | 'fill_card' | 'fill_totp' | 'fill_profile' | 'save' | 'passkey' | 'pair'
    vault_name?: string
    origin?: string
    username?: string
    fingerprint: string
    passkey_mode?: string
    rp_id?: string
    save_review?: boolean
    save_candidates?: { handle: string; title: string; hint: string }[]
  }>()
  const [saveUsername, setSaveUsername] = useState<string>()
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    let active = true
    const refresh = () =>
      invoke<typeof prompt>('autofill_prompt', { requestId })
        .then((value) => {
          if (active) {
            setPrompt(value)
            setSaveUsername((current) => current ?? value?.username ?? '')
          }
        })
        .catch((e) => {
          if (active) {
            setPassword('')
            setPrompt(undefined)
            setError(String(e))
          }
        })
    void refresh()
    const timer = setInterval(() => void refresh(), 1000)
    return () => {
      active = false
      clearInterval(timer)
    }
  }, [requestId])

  async function authenticate(biometric = false) {
    setBusy(true)
    setError('')
    try {
      await invoke('autofill_authenticate', {
        requestId,
        password: biometric ? null : password,
        ...(prompt?.kind === 'save' ? { saveUsername: saveUsername ?? prompt.username ?? '' } : {}),
      })
      if (prompt?.kind === 'save') {
        setPrompt(await invoke<typeof prompt>('autofill_prompt', { requestId }).catch(() => undefined))
      }
    } catch (e) {
      setError(String(e))
    } finally {
      setPassword('')
      setBusy(false)
    }
  }

  async function commitSave(selection: string) {
    if (busy) return
    setBusy(true)
    setError('')
    try {
      await invoke('autofill_commit_save', { requestId, selection })
    } catch (e) {
      setError(String(e))
    } finally {
      setPassword('')
      setBusy(false)
    }
  }

  async function confirmPair() {
    setBusy(true)
    setError('')
    try {
      await invoke('autofill_confirm_pair', { requestId })
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  async function cancel() {
    try {
      await invoke('autofill_cancel_native', { requestId })
    } catch (e) {
      setError(String(e))
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    void authenticate()
  }

  return (
    <main className="workspace workspace-stack autofill-native">
      <h1>FluXlock</h1>
      {prompt?.kind === 'pair' ? (
        <>
          <h2>Connecter un navigateur</h2>
          <p>Comparez cette empreinte avec celle affichée par votre extension. Confirmez seulement si elles sont identiques.</p>
          <code style={{ overflowWrap: 'anywhere', fontSize: 18 }}>{prompt.fingerprint}</code>
          <Button disabled={busy} onClick={() => void confirmPair()}>
            Les empreintes sont identiques
          </Button>
        </>
      ) : prompt?.save_review ? (
        <section className="workspace-stack" aria-labelledby="save-review-title">
          <h2 id="save-review-title">Choisir où enregistrer cette saisie</h2>
          <p>
            Coffre : <strong>{prompt.vault_name}</strong>
          </p>
          <p>
            Site de la saisie :{' '}
            <strong dir="ltr" style={{ overflowWrap: 'anywhere' }}>
              {prompt.origin}
            </strong>
          </p>
          <p>
            Compte : <strong style={{ overflowWrap: 'anywhere' }}>{prompt.username || 'Sans identifiant'}</strong>
          </p>
          <p>
            Vérifiez que le site a accepté votre nouveau mot de passe. Choisissez une fiche à mettre à jour ou créez-en une nouvelle. Cette autorisation expire après 30 secondes.
          </p>
          <div className="native-save-candidates">
            {(prompt.save_candidates || []).map((candidate) => (
              <Button
                key={candidate.handle}
                variant="secondary"
                disabled={busy}
                fullWidth
                style={{ display: 'block', whiteSpace: 'normal', overflowWrap: 'anywhere', textAlign: 'start' }}
                onClick={() => void commitSave(candidate.handle)}
              >
                <span style={{ display: 'block' }}>Mettre à jour « {candidate.title} »</span>
                <span style={{ display: 'block', fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>{candidate.hint}</span>
              </Button>
            ))}
          </div>
          <Button disabled={busy} onClick={() => void commitSave('create')}>
            Créer une nouvelle fiche
          </Button>
          <p>Seul le mot de passe de la fiche choisie sera remplacé.</p>
        </section>
      ) : prompt ? (
        <form className="workspace-stack" onSubmit={submit}>
          <h2>
            {prompt.kind === 'save'
              ? 'Enregistrer ce mot de passe dans FluXlock'
              : prompt.kind === 'passkey'
                ? prompt.passkey_mode === 'create'
                  ? 'Créer une passkey pour ce site'
                  : 'Autoriser une connexion par passkey'
                : prompt.kind === 'fill_card'
                  ? 'Autoriser une carte bancaire'
                  : prompt.kind === 'fill_totp'
                    ? 'Autoriser un code 2FA TOTP'
                    : prompt.kind === 'fill_profile'
                      ? 'Autoriser un profil d’adresse'
                      : 'Autoriser un remplissage'}
          </h2>
          <p>
            Coffre : <strong>{prompt.vault_name}</strong>
          </p>
          {prompt.kind === 'passkey' && (
            <p>
              Domaine de la passkey : <strong>{prompt.rp_id}</strong>
            </p>
          )}
          <p>
            Site exact : <strong style={{ overflowWrap: 'anywhere' }}>{prompt.origin}</strong>
          </p>
          {(prompt.kind === 'save' || prompt.kind === 'passkey') && prompt.username && (
            <p>
              Compte : <strong style={{ overflowWrap: 'anywhere' }}>{prompt.username}</strong>
            </p>
          )}
          <p>
            Confirmez une seule fois votre identité : cette fenêtre se fermera immédiatement et toute la suite s’affichera directement dans votre extension navigateur.
          </p>
          {prompt.kind === 'save' && (
            <Input
              label="Identifiant à enregistrer"
              autoComplete="off"
              maxLength={1024}
              value={saveUsername ?? prompt.username ?? ''}
              disabled={busy}
              onChange={(event) => setSaveUsername(event.target.value)}
            />
          )}
          <Input
            label="Mot de passe maître"
            type="password"
            autoComplete="off"
            autoFocus
            required
            value={password}
            disabled={busy}
            onChange={(event) => setPassword(event.target.value)}
          />
          <Button type="submit" loading={busy} disabled={!password}>
            Valider et continuer dans le navigateur
          </Button>
          <Button type="button" variant="secondary" disabled={busy} onClick={() => void authenticate(true)}>
            Utiliser la biométrie de l’appareil
          </Button>
        </form>
      ) : (
        <p role="status">Vérification de la demande…</p>
      )}
      {error && (
        <p role="alert" className="workspace-error">
          {error}
        </p>
      )}
      <Button variant="secondary" disabled={busy} onClick={() => void cancel()}>
        Annuler
      </Button>
    </main>
  )
}
