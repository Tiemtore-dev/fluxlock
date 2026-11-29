import { preferences, savePreferences, type GeneratorMode, type Preferences } from './preferences.js'
import type { DetectedContext } from './document.js'

let settings: Preferences = { appearance: 'system', biometric: false, generatorMode: 'symbols', generatorLength: 32 }

type CandidateEntry = { handle: string; username: string; has_totp?: boolean; related_origin?: string }
type SaveCandidateEntry = { handle: string; title: string; hint: string }
type View = {
  ok: boolean
  state?: string
  kind?: 'login' | 'card' | 'totp' | 'profile' | 'save' | 'passkey'
  cardDelivery?: 'direct' | 'iframe'
  detectedContext?: DetectedContext
  origin?: string
  fingerprint?: string
  biometricRequest?: boolean
  inExtensionSave?: boolean
  saveReview?: { username: string; candidates: SaveCandidateEntry[] }
  totpContinuity?: { username: string; remainingSeconds: number }
  cardCopy?: { label: string; hasCvv: boolean; remainingSeconds: number; lastCopiedField?: string }
  entries?: CandidateEntry[]
  total?: number
  error?: string
  watchEnabled?: boolean
  watchOrigin?: string
  pendingSave?: { id: string; origin: string; username: string; expires: number }
}

const element = <T extends HTMLElement>(id: string) => document.getElementById(id) as T
let busy = false
let offset = 0
let polling = false
let total = 0
let pendingRelated: CandidateEntry | undefined
let current: View = { ok: true, state: 'idle' }

const isSidePanel = document.documentElement.dataset.sidePanel === 'true'
const presence = chrome.runtime.connect({ name: 'popup-lifecycle' })
presence.onDisconnect.addListener(() => {
  polling = false
})

if (!isSidePanel && typeof chrome !== 'undefined' && chrome.sidePanel?.open) {
  element('open-sidepanel').hidden = false
  element('open-sidepanel').addEventListener('click', () => {
    void chrome.tabs?.query?.({ active: true, currentWindow: true }).then((tabs: { windowId?: number }[]) => {
      const windowId = tabs?.[0]?.windowId
      if (typeof windowId === 'number') {
        void chrome.sidePanel.open({ windowId }).then(() => window.close()).catch(() => {})
      }
    })
  })
}

const copy: Record<string, { title: string; description: string; icon: string }> = {
  idle: { title: 'Remplir ce site', description: 'Authentifiez-vous pour remplir ce site directement ici.', icon: 'lock' },
  connecting: { title: 'Connexion à FluXlock…', description: 'Gardez l’application ouverte sur cet appareil.', icon: 'link' },
  pairing: { title: 'Vérifiez la connexion', description: 'Comparez l’empreinte avec celle de FluXlock, puis confirmez des deux côtés.', icon: 'link' },
  paired: { title: 'Votre navigateur est connecté.', description: 'Vous pouvez maintenant remplir vos sites en un geste.', icon: 'check' },
  auth_required: { title: 'Confirmez votre identité', description: 'Dès validation, tout se poursuit automatiquement ici.', icon: 'lock' },
  ready: { title: 'Choisissez un compte', description: 'Seul l’élément choisi sera transmis à ce formulaire.', icon: 'user' },
  consuming: { title: 'Remplissage en cours…', description: 'Le seul élément choisi est transmis au formulaire.', icon: 'clock' },
  filled: { title: 'Formulaire rempli', description: 'Le coffre est immédiatement reverrouillé.', icon: 'check' },
  totp_filled: { title: 'Code 2FA rempli', description: 'Code à usage unique inséré dans le formulaire.', icon: 'check' },
  totp_copied: { title: 'Code 2FA copié (masqué)', description: 'Collez-le maintenant. Effacement automatique dans 15 s.', icon: 'check' },
  card_copy: { title: 'Module de paiement sécurisé', description: 'Copiez chaque champ masqué vers l’iframe de paiement.', icon: 'card' },
  saved: { title: 'Mot de passe enregistré', description: 'La fiche choisie est chiffrée dans votre coffre FluXlock.', icon: 'check' },
  save_review: { title: 'Où enregistrer ce mot de passe ?', description: 'Créez une nouvelle fiche ou mettez à jour un doublon existant.', icon: 'lock' },
  generated: { title: 'Mot de passe fort rempli', description: 'Validez l’inscription sur le site : FluXlock proposera de l’enregistrer.', icon: 'check' },
  passkey_armed: { title: 'Passkeys activées pour ce site', description: 'Lancez la création ou la connexion par passkey sur la page.', icon: 'shield' },
  passkey_created: { title: 'Passkey WebAuthn créée', description: 'Clé enregistrée dans le coffre et transmise au navigateur.', icon: 'check' },
  passkey_authenticated: { title: 'Connexion Passkey transmise', description: 'Signature WebAuthn transmise au navigateur.', icon: 'check' },
  empty: { title: 'Aucun élément pour ce site', description: 'Ajoutez son URL HTTPS ou un profil dans FluXlock, puis réessayez.', icon: 'search' },
  expired: { title: 'Le délai est écoulé.', description: 'Par sécurité, relancez le remplissage en un clic.', icon: 'clock' },
  error: { title: 'Remplissage interrompu', description: 'Vérifiez que FluXlock est ouvert, puis réessayez.', icon: 'alert' },
}

const contextLabels: Partial<Record<DetectedContext, { badge: string; action: string; op: string }>> = {
  totp: { badge: '2FA détecté', action: 'Remplir le code 2FA', op: 'start_totp' },
  card: { badge: 'Paiement détecté', action: 'Remplir une carte bancaire', op: 'start_card' },
  card_iframe: { badge: 'Iframe paiement', action: 'Copier une carte (masqué)', op: 'start_card_copy' },
  profile: { badge: 'Adresse détectée', action: 'Remplir mon adresse', op: 'start_profile' },
  generate: { badge: 'Inscription', action: 'Générer un mot de passe fort', op: 'generate' },
  login: { badge: 'Connexion', action: 'Remplir ce site', op: 'start' },
}

const fieldFrenchLabels: Record<string, string> = {
  number: 'Numéro de carte copié (15 s)',
  expiry: 'Date d’expiration copiée (15 s)',
  cvv: 'Code CVV copié (15 s)',
  cardholder: 'Nom du titulaire copié (15 s)',
}

function render(view: View, focusAccounts = false) {
  current = view
  const state = view.ok ? view.state || 'idle' : 'error'
  if (state !== 'ready') pendingRelated = undefined
  const detected = view.detectedContext || 'none'
  const smart = contextLabels[detected]

  const content =
    state === 'auth_required' && view.biometricRequest
      ? { title: 'Posez votre doigt sur le capteur', description: 'Le remplissage s’effectue directement ici dès validation.', icon: 'fingerprint' }
      : state === 'idle' && settings.biometric
        ? {
            title: smart ? smart.action : 'Votre coffre, en un geste',
            description: 'Validez par biométrie : aucune fenêtre FluXlock à rouvrir.',
            icon: 'fingerprint',
          }
        : state === 'save_review' && !view.inExtensionSave
          ? { title: 'Choisissez la fiche dans FluXlock', description: 'Confirmez la fiche à enregistrer dans la fenêtre ouverte.', icon: 'lock' }
          : state === 'ready' && view.kind === 'card'
            ? {
                title: view.cardDelivery === 'iframe' ? 'Choisissez la carte à copier' : 'Choisissez une carte',
                description: view.cardDelivery === 'iframe' ? 'Les champs seront copiés de façon masquée sans exposer le numéro.' : 'Seule la carte choisie sera transmise à ce formulaire.',
                icon: 'card',
              }
            : state === 'ready' && view.kind === 'profile'
              ? { title: 'Choisissez une adresse', description: 'Seul ce profil sera rempli dans le formulaire.', icon: 'home' }
              : state === 'ready' && view.kind === 'totp'
                ? { title: 'Choisissez le code 2FA', description: 'Le code à 6 chiffres sera inséré immédiatement.', icon: 'clock' }
                : copy[state] || copy.idle

  document.body.dataset.state = state
  total = view.total || 0
  element('state-title').textContent = content.title
  element('status').textContent = content.description
  element('state-icon').setAttribute('href', `#i-${content.icon}`)
  element('state-symbol').parentElement!.dataset.state = state
  element('origin').textContent = view.origin || 'Ouvrez une page HTTPS'

  const badge = element('context-badge')
  if (state === 'idle' && smart) {
    badge.hidden = false
    badge.textContent = smart.badge
  } else {
    badge.hidden = true
  }

  const totpBanner = element('totp-banner')
  if (view.totpContinuity && ['idle', 'filled'].includes(state)) {
    totpBanner.hidden = false
    element('totp-banner-title').textContent = `2FA prêt (${view.totpContinuity.remainingSeconds}s)`
    element('totp-banner-desc').textContent = view.totpContinuity.username || 'Compte connecté'
  } else {
    totpBanner.hidden = true
  }

  element('error').textContent = view.error || ''
  element('error-panel').hidden = !view.error

  const ready = state === 'ready'
  const pairing = state === 'pairing'
  const inExtSaveReview = state === 'save_review' && !!view.inExtensionSave && !!view.saveReview
  const isCardCopy = state === 'card_copy' && !!view.cardCopy

  const step = ready || inExtSaveReview ? 2 : ['consuming', 'filled', 'totp_filled', 'totp_copied', 'saved', 'card_copy'].includes(state) ? 3 : 1
  element('steps').hidden = pairing
  for (const item of document.querySelectorAll<HTMLElement>('[data-step]')) {
    const index = Number(item.dataset.step)
    const complete = index < step || ['filled', 'totp_filled', 'saved'].includes(state)
    item.dataset.complete = String(complete)
    item.querySelector('span')!.textContent = complete ? '✓' : String(index)
    if (index === step) item.setAttribute('aria-current', 'step')
    else item.removeAttribute('aria-current')
  }

  // Save Review in-extension panel
  const reviewSection = element('save-review-section')
  reviewSection.hidden = !inExtSaveReview
  if (inExtSaveReview && view.saveReview) {
    const userField = element<HTMLInputElement>('save-review-username')
    if (userField.dataset.boundRequest !== (view.origin || '') + view.saveReview.username) {
      userField.value = view.saveReview.username
      userField.dataset.boundRequest = (view.origin || '') + view.saveReview.username
    }
    const listContainer = element('save-candidates')
    const sig = JSON.stringify(view.saveReview.candidates)
    if (listContainer.dataset.signature !== sig) {
      listContainer.replaceChildren()
      listContainer.dataset.signature = sig
      const template = element<HTMLTemplateElement>('account-template')
      for (const cand of view.saveReview.candidates) {
        const frag = template.content.cloneNode(true) as DocumentFragment
        const btn = frag.querySelector('button')!
        frag.querySelector('.avatar')!.textContent = '↻'
        frag.querySelector('.account-name')!.textContent = `Mettre à jour « ${cand.title} »`
        frag.querySelector('.account-kind')!.textContent = cand.hint
        btn.addEventListener('click', () => void call({ op: 'commit_save', selection: cand.handle, username: userField.value }))
        listContainer.append(frag)
      }
    }
  }

  // Blind Card Copy panel
  const cardCopySec = element('card-copy-section')
  cardCopySec.hidden = !isCardCopy
  if (isCardCopy && view.cardCopy) {
    element('card-copy-heading').textContent = view.cardCopy.label
    element('card-copy-timer').textContent = `${view.cardCopy.remainingSeconds}s`
    element<HTMLButtonElement>('copy-card-cvv').hidden = !view.cardCopy.hasCvv
    element('card-copy-feedback').textContent = view.cardCopy.lastCopiedField
      ? fieldFrenchLabels[view.cardCopy.lastCopiedField] || 'Champ copié (15 s).'
      : 'Copie directe vers le presse-papiers système masqué (effacé après 15 s).'
  }

  // Related-origin confirmation panel
  const relatedPanel = element('related-confirm-panel')
  relatedPanel.hidden = !pendingRelated
  if (pendingRelated) {
    element('related-desc').textContent = `Ce compte provient de ${pendingRelated.related_origin} (même domaine racine). Voulez-vous l’utiliser sur ${view.origin} ?`
  }

  // Accounts / Cards / Profiles / TOTP candidates list
  const accounts = element('accounts')
  const entries = view.entries || []
  const signature = JSON.stringify(entries)
  if (accounts.dataset.signature !== signature) {
    accounts.replaceChildren()
    accounts.dataset.signature = signature
    const template = element<HTMLTemplateElement>('account-template')
    for (const entry of entries) {
      const fragment = template.content.cloneNode(true) as DocumentFragment
      const button = fragment.querySelector('button')!
      fragment.querySelector('.avatar')!.textContent = Array.from(entry.username.trim())[0]?.toLocaleUpperCase('fr') || '@'
      fragment.querySelector('.account-name')!.textContent = entry.username || 'Compte sans identifiant'
      const kindLabel = entry.related_origin
        ? `Domaine associé : ${entry.related_origin}`
        : entry.has_totp
          ? 'Identifiant + code 2FA automatique'
          : view.kind === 'card'
            ? 'Carte chiffrée'
            : view.kind === 'profile'
              ? 'Profil d’adresse chiffré'
              : view.kind === 'totp'
                ? 'Code TOTP 2FA'
                : 'Identifiant enregistré'
      fragment.querySelector('.account-kind')!.textContent = kindLabel
      button.setAttribute('aria-label', `Remplir avec ${entry.username || 'ce compte'}`)
      button.addEventListener('click', () => {
        if (entry.related_origin) {
          pendingRelated = entry
          render(current)
          element('related-fill-remember').focus()
          return
        }
        void call({ op: 'fill', handle: entry.handle })
      })
      accounts.append(fragment)
    }
  }
  element('account-section').hidden = !ready
  const unit = view.kind === 'card' ? 'carte' : view.kind === 'profile' ? 'profil' : view.kind === 'totp' ? 'code' : 'compte'
  element('count').textContent = `${total} ${unit}${total > 1 ? 's' : ''}`
  element('pagination').hidden = !ready || total <= 10
  element('page-label').textContent = `${offset + 1}–${Math.min(offset + entries.length, total)} sur ${total}`
  element<HTMLButtonElement>('previous').disabled = offset === 0
  element<HTMLButtonElement>('next').disabled = offset + 10 >= total
  element('fingerprint-panel').hidden = !pairing
  element('fingerprint').textContent = pairing ? view.fingerprint || '' : ''
  element('confirm').hidden = !pairing

  const hideStartControls = ['pairing', 'auth_required', 'save_review', 'ready', 'connecting', 'consuming', 'passkey_armed', 'card_copy'].includes(state)
  element('start').hidden = hideStartControls
  element('start-password').hidden = hideStartControls || !settings.biometric
  element('quick-bar').hidden = hideStartControls
  element('start-passkey').hidden = hideStartControls
  element('start-card').hidden = hideStartControls
  element('start-card-copy').hidden = hideStartControls
  element('start-profile').hidden = hideStartControls
  element('save-captured').hidden = hideStartControls
  element('generate').hidden = hideStartControls
  element('enable-watch').hidden = hideStartControls || !!view.watchEnabled
  element('disable-watch').hidden = hideStartControls || !view.watchEnabled
  element<HTMLButtonElement>('enable-watch').disabled = !view.watchOrigin
  element('watch-description').textContent = view.watchEnabled
    ? 'Les propositions sont activées pour ce site. Aucune écriture dans le coffre sans votre confirmation.'
    : 'Autorisez ce site pour proposer l’enregistrement après une saisie envoyée. Aucun accès aux autres sites.'

  element('pending-save').hidden = hideStartControls || !view.pendingSave
  const showPending = !element('pending-save').hidden
  element('steps').hidden = pairing || showPending || view.kind === 'save'
  element('site-panel').hidden = showPending
  element('state-panel').hidden = showPending || isCardCopy
  if (showPending) {
    element('start').hidden = true
    element('quick-bar').hidden = true
  }
  element('pending-origin').textContent = view.pendingSave?.origin || ''
  element('pending-username').textContent = view.pendingSave?.username || 'Sans identifiant'
  element('cancel').hidden = !['pairing', 'auth_required', 'save_review', 'ready', 'passkey_armed'].includes(state)

  element('start-icon').setAttribute('href', settings.biometric ? '#i-fingerprint' : '#i-arrow')
  const defaultActionLabel =
    state === 'idle' && smart && smart.op !== 'start'
      ? smart.action
      : settings.biometric
        ? 'Remplir avec la biométrie'
        : ['filled', 'totp_filled', 'totp_copied', 'saved', 'passkey_created', 'passkey_authenticated'].includes(state)
          ? 'Remplir à nouveau'
          : ['empty', 'expired', 'error'].includes(state)
            ? 'Réessayer'
            : 'Autoriser et remplir'
  element('start-label').textContent = defaultActionLabel

  element('security-note').querySelector('span')!.textContent = isCardCopy
    ? 'Presse-papiers masqué · coffre verrouillé.'
    : ready
      ? 'Remplissage unique, puis verrouillage immédiat.'
      : settings.biometric
        ? 'Validation biométrique directe sans quitter la page.'
        : 'Clé maîtresse isolée dans FluXlock.'

  polling =
    view.ok &&
    (['pairing', 'auth_required', 'save_review', 'ready', 'card_copy'].includes(state) ||
      !!view.pendingSave ||
      !!view.totpContinuity)
  element<HTMLButtonElement>('connect').disabled = ['pairing', 'auth_required', 'ready', 'consuming', 'connecting'].includes(state)
  if (focusAccounts && ready) accounts.querySelector('button')?.focus({ preventScroll: true })
}

function setBusy(value: boolean) {
  busy = value
  element('main').setAttribute('aria-busy', String(value))
  for (const button of document.querySelectorAll<HTMLButtonElement>('button')) {
    if (value) button.setAttribute('aria-disabled', 'true')
    else button.removeAttribute('aria-disabled')
  }
}

async function call(message: Record<string, unknown>) {
  if (busy) return
  const previousState = current.state
  const previousOrigin = current.origin
  if (
    [
      'start',
      'start_smart',
      'start_password',
      'start_passkey',
      'start_card',
      'start_card_copy',
      'start_totp',
      'start_profile',
      'save_captured',
      'save_pending',
      'generate',
    ].includes(String(message.op))
  ) {
    offset = 0
    render({ ok: true, state: 'connecting', origin: previousOrigin })
  }
  if (message.op === 'fill' || message.op === 'commit_save') render({ ...current, state: 'consuming' })
  setBusy(true)
  try {
    const result = (await chrome.runtime.sendMessage(message)) as View
    if (result.ok && message.op === 'list') offset = Number(message.offset)
    const keepOrigin = !result.ok || ['filled', 'totp_filled', 'totp_copied', 'paired', 'saved'].includes(result.state || '')
    const view = { ...result, origin: result.origin || (keepOrigin ? previousOrigin : undefined) }
    render(view, view.state === 'ready' && (previousState !== 'ready' || message.op === 'list'))
  } catch {
    render({ ok: false, origin: previousOrigin, error: 'L’extension est indisponible. Fermez puis rouvrez cette fenêtre.' })
  } finally {
    setBusy(false)
  }
}

document.addEventListener(
  'click',
  (event) => {
    if (busy && (event.target as Element).closest('button')) {
      event.preventDefault()
      event.stopImmediatePropagation()
    }
  },
  true,
)

element('start').addEventListener('click', () => {
  const smart = current.state === 'idle' && current.detectedContext ? contextLabels[current.detectedContext] : undefined
  if (smart && smart.op !== 'start') {
    void call({ op: smart.op })
    return
  }
  void call({ op: 'start' })
})
element('start-password').addEventListener('click', () => void call({ op: 'start_password' }))

element('quick-totp').addEventListener('click', () => void call({ op: 'start_totp' }))
element('quick-passkey').addEventListener('click', () => void call({ op: 'start_passkey' }))
element('quick-card').addEventListener('click', () => void call({ op: 'start_card' }))
element('quick-profile').addEventListener('click', () => void call({ op: 'start_profile' }))
element('quick-generate').addEventListener('click', () =>
  void call({ op: 'generate', generatorMode: settings.generatorMode, generatorLength: settings.generatorLength }),
)

element('fill-totp-fast').addEventListener('click', () => void call({ op: 'fill_totp_continuity' }))
element('copy-totp-fast').addEventListener('click', () => void call({ op: 'copy_totp_continuity' }))

element('save-create-new').addEventListener('click', () => {
  const username = element<HTMLInputElement>('save-review-username').value
  void call({ op: 'commit_save', selection: 'create', username })
})

element('copy-card-number').addEventListener('click', () => void call({ op: 'copy_card_field', field: 'number' }))
element('copy-card-expiry').addEventListener('click', () => void call({ op: 'copy_card_field', field: 'expiry' }))
element('copy-card-cvv').addEventListener('click', () => void call({ op: 'copy_card_field', field: 'cvv' }))
element('copy-card-holder').addEventListener('click', () => void call({ op: 'copy_card_field', field: 'cardholder' }))
element('end-card-copy').addEventListener('click', () => void call({ op: 'end_card_copy' }))

element('related-fill-once').addEventListener('click', () => {
  if (!pendingRelated) return
  const handle = pendingRelated.handle
  pendingRelated = undefined
  void call({ op: 'fill', handle, allowRelated: true })
})
element('related-fill-remember').addEventListener('click', () => {
  if (!pendingRelated) return
  const handle = pendingRelated.handle
  pendingRelated = undefined
  void call({ op: 'fill', handle, allowRelated: true, authorizeOrigin: true })
})

element('start-passkey').addEventListener('click', () => {
  element<HTMLDetailsElement>('connection').open = false
  void call({ op: 'start_passkey' })
})
element('start-card').addEventListener('click', () => {
  element<HTMLDetailsElement>('connection').open = false
  void call({ op: 'start_card' })
})
element('start-card-copy').addEventListener('click', () => {
  element<HTMLDetailsElement>('connection').open = false
  void call({ op: 'start_card_copy' })
})
element('start-profile').addEventListener('click', () => {
  element<HTMLDetailsElement>('connection').open = false
  void call({ op: 'start_profile' })
})
element('save-captured').addEventListener('click', () => {
  element<HTMLDetailsElement>('connection').open = false
  void call({ op: 'save_captured' })
})
element('generate').addEventListener('click', () => {
  element<HTMLDetailsElement>('connection').open = false
  void call({ op: 'generate', generatorMode: settings.generatorMode, generatorLength: settings.generatorLength })
})

element('pending-accept').addEventListener('click', () => void call({ op: 'save_pending', id: current.pendingSave?.id }))
element('pending-discard').addEventListener('click', () => void call({ op: 'discard_pending' }))
element('pending-never').addEventListener('click', () => void call({ op: 'never_pending', id: current.pendingSave?.id }))
element('disable-watch').addEventListener('click', () => void call({ op: 'disable_watch' }))
element('enable-watch').addEventListener('click', () => {
  if (busy || !current.watchOrigin) return
  const origin = new URL(current.watchOrigin)
  setBusy(true)
  void chrome.permissions
    .request({ origins: [`https://${origin.hostname}/*`] })
    .then(async (granted: boolean) => {
      setBusy(false)
      if (granted) await call({ op: 'enable_watch' })
      else render({ ...current, error: 'Autorisation refusée. La capture manuelle reste disponible.' })
    })
    .catch(() => {
      setBusy(false)
      render({ ...current, error: 'Autorisation indisponible. Réessayez depuis une page HTTPS.' })
    })
})
element('connect').addEventListener('click', () => void call({ op: 'start' }))
element('confirm').addEventListener('click', () => void call({ op: 'pair_confirm' }))
element('cancel').addEventListener('click', () => void call({ op: 'cancel' }))
element('previous').addEventListener('click', () => void call({ op: 'list', offset: Math.max(0, offset - 10) }))
element('next').addEventListener('click', () => void call({ op: 'list', offset: offset + 10 }))

const resetDialog = element<HTMLDialogElement>('reset-dialog')
element('reset').addEventListener('click', () => resetDialog.showModal())
resetDialog.addEventListener('close', () => {
  element('reset').focus()
  if (resetDialog.returnValue === 'confirm') void call({ op: 'reset' })
})

setInterval(() => {
  if (polling && !resetDialog.open) void call({ op: 'status' })
}, 1000)

async function updatePreferences() {
  const previous = settings
  settings = {
    appearance: element<HTMLSelectElement>('appearance').value as Preferences['appearance'],
    biometric: element<HTMLInputElement>('biometric').checked,
    generatorMode: element<HTMLSelectElement>('generator-mode').value as GeneratorMode,
    generatorLength: Number(element<HTMLSelectElement>('generator-length').value) || 32,
  }
  try {
    await savePreferences(settings)
    render(current)
  } catch {
    settings = previous
    element<HTMLSelectElement>('appearance').value = settings.appearance
    element<HTMLInputElement>('biometric').checked = settings.biometric
    element<HTMLSelectElement>('generator-mode').value = settings.generatorMode
    element<HTMLSelectElement>('generator-length').value = String(settings.generatorLength)
    render({ ...current, error: 'Préférences non enregistrées. Réessayez.' })
  }
}

element('appearance').addEventListener('change', () => void updatePreferences())
element('biometric').addEventListener('change', () => void updatePreferences())
element('generator-mode').addEventListener('change', () => void updatePreferences())
element('generator-length').addEventListener('change', () => void updatePreferences())

void preferences()
  .then((value) => {
    settings = value
    element<HTMLSelectElement>('appearance').value = value.appearance
    element<HTMLInputElement>('biometric').checked = value.biometric
    element<HTMLSelectElement>('generator-mode').value = value.generatorMode
    element<HTMLSelectElement>('generator-length').value = String(value.generatorLength)
    void call({ op: 'status' })
  })
  .catch(() => render({ ok: false, error: 'Préférences de l’extension inaccessibles.' }))
