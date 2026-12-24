import { normalizePreferences, preferences, savePreferences, type GeneratorMode, type Preferences } from './preferences.js'
import type { DetectedContext, MappingField } from './document.js'
import type { HistoryItem } from './identity.js'

let settings = normalizePreferences()

type CandidateEntry = { handle: string; username: string; has_totp?: boolean; related_origin?: string }
type SaveCandidateEntry = { handle: string; title: string; hint: string }
type View = {
  ok: boolean
  state?: string
  passkeyMode?: 'get' | 'create'
  mappingMode?: boolean
  mappingFields?: MappingField[]
  mappingUsername?: string
  historyItems?: HistoryItem[]
  historySecret?: string
  kind?: 'login' | 'card' | 'totp' | 'profile' | 'save' | 'passkey' | 'history'
  cardDelivery?: 'direct' | 'iframe'
  detectedContext?: DetectedContext
  origin?: string
  fingerprint?: string
  biometricRequest?: boolean
  biometricFallbackError?: string
  inExtensionSave?: boolean
  saveReview?: { username: string; candidates: SaveCandidateEntry[] }
  totpContinuity?: { username: string; remainingSeconds: number }
  cardCopy?: { label: string; hasCvv: boolean; remainingSeconds: number; lastCopiedField?: string }
  entries?: CandidateEntry[]
  total?: number
  error?: string
  watchEnabled?: boolean
  automaticEnabled?: boolean
  watchOrigin?: string
  pendingSave?: { id: string; origin: string; username: string; expires: number }
}

const element = <T extends HTMLElement>(id: string) => document.getElementById(id) as T
let busy = false
let offset = 0
let polling = false
let total = 0
let pendingRelated: CandidateEntry | undefined
let revealExpiry: ReturnType<typeof setTimeout> | undefined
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
  connecting: { title: 'Connexion à FluXlock…', description: 'Ouverture de l’application locale si nécessaire.', icon: 'link' },
  pairing: { title: 'Vérifiez la connexion', description: 'Comparez l’empreinte avec celle de FluXlock, puis confirmez des deux côtés.', icon: 'link' },
  paired: { title: 'Votre navigateur est connecté.', description: 'Vous pouvez maintenant autoriser le remplissage de vos sites.', icon: 'check' },
  auth_required: { title: 'Confirmez votre identité', description: 'Après validation, choisissez l’entrée à utiliser lorsque nécessaire.', icon: 'lock' },
  ready: { title: 'Choisissez un compte', description: 'Seul l’élément choisi sera transmis à ce formulaire.', icon: 'user' },
  consuming: { title: 'Remplissage en cours…', description: 'Le seul élément choisi est transmis au formulaire.', icon: 'clock' },
  filled: { title: 'Formulaire rempli', description: 'Le coffre est immédiatement reverrouillé.', icon: 'check' },
  totp_filled: { title: 'Code 2FA rempli', description: 'Code à usage unique inséré dans le formulaire.', icon: 'check' },
  totp_copied: { title: 'Code 2FA copié (masqué)', description: 'Collez-le maintenant. Effacement automatique dans 15 s.', icon: 'check' },
  card_copy: { title: 'Module de paiement sécurisé', description: 'Copiez chaque champ masqué vers l’iframe de paiement.', icon: 'card' },
  saved: { title: 'Mot de passe enregistré', description: 'La fiche choisie est chiffrée dans votre coffre FluXlock.', icon: 'check' },
  save_review: { title: 'Où enregistrer ce mot de passe ?', description: 'Créez une nouvelle fiche ou mettez à jour un doublon existant.', icon: 'lock' },
  generated: { title: 'Mot de passe fort rempli', description: 'Validez l’inscription sur le site : FluXlock proposera de l’enregistrer.', icon: 'check' },
  history_ready: {title:'Historique autorisé',description:'Choisissez un brouillon ou un mot de passe généré.',icon:'lock'},
  mapping_edit: {title:'Associez les champs',description:'Choisissez les champs exacts pour cet identifiant.',icon:'shield'},
  mapping_saved: {title:'Association enregistrée',description:'FluXlock utilisera ces champs sur cette origine.',icon:'check'},
  login_offer: { title: 'Choisissez votre compte', description: 'Autorisez ensuite le remplissage avec FluXlock.', icon: 'lock' },
  passkey_offer: { title: 'Passkey disponible', description: 'Ce site demande une passkey compatible. Choisissez votre authentificateur.', icon: 'shield' },
  passkey_armed: { title: 'Passkeys activées pour ce site', description: 'Lancez la création ou la connexion par passkey sur la page.', icon: 'shield' },
  passkey_created: { title: 'Passkey WebAuthn créée', description: 'Clé enregistrée dans le coffre et transmise au navigateur.', icon: 'check' },
  passkey_authenticated: { title: 'Connexion Passkey transmise', description: 'Signature WebAuthn transmise au navigateur.', icon: 'check' },
  empty: { title: 'Aucun élément pour ce site', description: 'Ajoutez son URL HTTPS ou un profil dans FluXlock, puis réessayez.', icon: 'search' },
  expired: { title: 'Le délai est écoulé.', description: 'Par sécurité, relancez le remplissage en un clic.', icon: 'clock' },
  error: { title: 'Remplissage interrompu', description: 'Vérifiez la connexion à FluXlock, puis réessayez.', icon: 'alert' },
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
    state === 'auth_required' && view.biometricFallbackError
      ? { title: 'Utilisez la fenêtre FluXlock', description: view.biometricFallbackError, icon: 'lock' }
      : state === 'auth_required' && view.biometricRequest
      ? { title: 'Posez votre doigt sur le capteur', description: 'Validez cette demande pour poursuivre.', icon: 'fingerprint' }
      : state === 'idle' && settings.biometric
        ? {
            title: smart ? smart.action : 'Votre coffre, en un geste',
            description: 'Utilisez la biométrie lorsqu’elle est disponible, ou le mot de passe maître.',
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
                ? { title: 'Choisissez le code 2FA', description: 'Le code courant sera utilisé après votre choix.', icon: 'clock' }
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
    element('totp-banner-desc').textContent = `${view.totpContinuity.username || 'Compte enregistré'} · Autorisation 2FA requise`
  } else {
    totpBanner.hidden = true
  }

  element('error').textContent = view.error || ''
  element('error-panel').hidden = !view.error

  const ready = state === 'ready' || state === 'login_offer'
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
    element('save-create-new').hidden = view.saveReview.candidates.length > 0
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
  const signature = state + String(view.mappingMode) + JSON.stringify(entries)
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
          ? 'Identifiant avec code TOTP'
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
        if (view.mappingMode) { void call({op:'select_mapping_account',handle:entry.handle}); return }
        if (entry.related_origin) {
          pendingRelated = entry
          render(current)
          element('related-fill-once').focus()
          return
        }
        void call({ op: state === 'login_offer' ? 'accept_login_offer' : 'fill', handle: entry.handle })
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

  const hideStartControls = ['pairing', 'auth_required', 'save_review', 'ready', 'connecting', 'consuming', 'passkey_armed', 'passkey_offer', 'login_offer', 'mapping_edit', 'history_ready', 'card_copy'].includes(state)
  element('accept-passkey-offer').textContent = view.passkeyMode === 'create' ? 'Créer une passkey dans FluXlock' : 'Se connecter avec FluXlock'
  element('accept-passkey-offer').hidden = state !== 'passkey_offer'
  element('accept-passkey-master').hidden = state !== 'passkey_offer' || !settings.biometric
  element('decline-passkey-offer').hidden = state !== 'passkey_offer'
  element('start').hidden = hideStartControls && state !== 'login_offer'
  element('start-password').hidden = hideStartControls || !settings.biometric
  element('quick-bar').hidden = hideStartControls
  element('start-passkey').hidden = hideStartControls
  element('start-mapping').hidden = hideStartControls
  element('start-history').hidden = hideStartControls
  element('history-panel').hidden = state !== 'history_ready'
  const historySecret = element<HTMLInputElement>('history-secret')
  if (state !== 'history_ready') {
    clearTimeout(revealExpiry)
    historySecret.value = ''; historySecret.hidden = true; historySecret.type = 'password'
    element('history-reveal-value').hidden = true
  } else {
    const container=element('history-items')
    const items=view.historyItems || []
    const signature=JSON.stringify(items)
    if (container.dataset.signature !== signature) {
      container.replaceChildren()
      if (!items.length) container.textContent='Aucun brouillon disponible.'
      for (const item of items) {
        const button=document.createElement('button')
        button.type='button';button.className='button button-secondary'
        button.textContent=(item.kind==='generated'?'Mot de passe généré':'Brouillon de formulaire') + ' · ' + new Date(item.created).toLocaleString()
        if (item.username) button.textContent += ' · ' + item.username
        button.addEventListener('click',()=>void call({op:'reveal_history',id:item.id}))
        container.append(button)
      }
      container.dataset.signature=signature
    }
    if (typeof view.historySecret==='string') {
      historySecret.value=view.historySecret; historySecret.type='password';historySecret.hidden=false
      element('history-reveal-value').hidden=false
      view.historySecret=undefined
      clearTimeout(revealExpiry)
      revealExpiry=setTimeout(()=>{historySecret.value='';historySecret.hidden=true;historySecret.type='password';element('history-reveal-value').hidden=true},15000)
    }
  }
  element('mapping-editor').hidden = state !== 'mapping_edit'
  if (state === 'mapping_edit') {
    element('mapping-account').textContent = view.mappingUsername || ''
    for (const [id, password] of [['mapping-username',false],['mapping-password',true]] as const) {
      const select = element<HTMLSelectElement>(id)
      const signature = JSON.stringify(view.mappingFields)
      if (select.dataset.signature !== signature) {
        select.replaceChildren(new Option('Aucun champ',''))
        for (const field of view.mappingFields || []) if ((field.type === 'password') === password) select.add(new Option(field.label || field.type,field.key))
        select.dataset.signature = signature
      }
    }
  }
  element('start-card').hidden = hideStartControls
  element('start-card-copy').hidden = hideStartControls
  element('start-profile').hidden = hideStartControls
  element('save-captured').hidden = hideStartControls
  element('generate').hidden = hideStartControls
  element<HTMLButtonElement>('toggle-automatic').disabled = !view.watchOrigin
  element('toggle-automatic').hidden = hideStartControls
  element('toggle-automatic').textContent = view.automaticEnabled ? 'Désactiver les propositions sur ce site' : 'Réactiver les propositions sur ce site'
  element('enable-watch').hidden = hideStartControls || !!view.watchEnabled
  element('disable-watch').hidden = hideStartControls || !view.watchEnabled
  element<HTMLButtonElement>('enable-watch').disabled = !view.watchOrigin
  element('watch-description').textContent = view.watchEnabled
    ? 'FluXlock peut proposer l’enregistrement après une soumission. Confirmez avant toute écriture.'
    : 'Les propositions d’enregistrement sont désactivées pour ce site. Vous pouvez les réactiver.'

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
  element('cancel').hidden = !['pairing', 'auth_required', 'save_review', 'ready', 'passkey_armed', 'login_offer', 'mapping_edit', 'history_ready'].includes(state)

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
  element('start-label').textContent = state === 'login_offer' ? 'Afficher les comptes après authentification' : defaultActionLabel

  element('security-note').querySelector('span')!.textContent = isCardCopy
    ? 'Presse-papiers masqué · coffre verrouillé.'
    : ready
      ? 'Remplissage unique, puis verrouillage immédiat.'
      : settings.biometric
        ? 'Autorisation biométrique ou mot de passe maître.'
        : 'Clé maîtresse isolée dans FluXlock.'

  polling =
    view.ok &&
    (['pairing', 'auth_required', 'save_review', 'ready', 'card_copy', 'history_ready', 'mapping_edit', 'login_offer'].includes(state) ||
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
      'accept_login_offer',
      'start_mapping',
      'start_history',
      'start_card',
      'start_card_copy',
      'start_totp',
      'fill_totp_continuity',
      'copy_totp_continuity',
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
element('accept-passkey-offer').addEventListener('click', () => void call({ op: 'accept_passkey_offer' }))
element('accept-passkey-master').addEventListener('click', () => void call({ op: 'accept_passkey_offer', biometric: false }))
element('decline-passkey-offer').addEventListener('click', () => void call({ op: 'decline_passkey_offer' }))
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

element('start-history').addEventListener('click',()=>void call({op:'start_history'}))
element('history-reveal-value').addEventListener('click',()=>{const input=element<HTMLInputElement>('history-secret');input.type=input.type==='password'?'text':'password'})
element('start-mapping').addEventListener('click', () => void call({op:'start_mapping'}))
element('save-mapping').addEventListener('click', () => void call({op:'save_mapping',username:element<HTMLSelectElement>('mapping-username').value,password:element<HTMLSelectElement>('mapping-password').value}))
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
element('toggle-automatic').addEventListener('click',()=>void call({op:'set_automatic',enabled:!current.automaticEnabled}))
element('enable-watch').addEventListener('click', () => {
  if (busy || !current.watchOrigin) return
  const origin = new URL(current.watchOrigin)
  setBusy(true)
  void chrome.permissions
    .contains({ origins: [`https://${origin.hostname}/*`] })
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

function showPreferences(value: Preferences) {
  settings = value
  element<HTMLSelectElement>('appearance').value = value.appearance
  element<HTMLSelectElement>('accent-color').value = value.accentColor
  element<HTMLInputElement>('biometric').checked = value.biometric
  element<HTMLSelectElement>('generator-mode').value = value.generatorMode
  element<HTMLSelectElement>('generator-length').value = String(value.generatorLength)
}

async function updatePreferences(update: Partial<Preferences>) {
  try {
    showPreferences(await savePreferences(update))
    render(current)
  } catch {
    showPreferences(settings)
    render({ ...current, error: 'Préférences non enregistrées. Réessayez.' })
  }
}

element('appearance').addEventListener('change', () => void updatePreferences({
  appearance: element<HTMLSelectElement>('appearance').value as Preferences['appearance'],
}))
element('accent-color').addEventListener('change', () => void updatePreferences({
  accentColor: element<HTMLSelectElement>('accent-color').value as Preferences['accentColor'],
}))
element('biometric').addEventListener('change', () => void updatePreferences({
  biometric: element<HTMLInputElement>('biometric').checked,
}))
element('generator-mode').addEventListener('change', () => void updatePreferences({
  generatorMode: element<HTMLSelectElement>('generator-mode').value as GeneratorMode,
}))
element('generator-length').addEventListener('change', () => void updatePreferences({
  generatorLength: Number(element<HTMLSelectElement>('generator-length').value),
}))

let preferencesChanged = false
chrome.storage?.onChanged?.addListener((changes: Record<string, { newValue?: Partial<Preferences> }>, area: string) => {
  if (area !== 'local' || !changes.preferences) return
  preferencesChanged = true
  showPreferences(normalizePreferences(changes.preferences.newValue))
  render(current)
})

void preferences()
  .then((value) => {
    if (!preferencesChanged) showPreferences(value)
    void call({ op: 'wake' })
  })
  .catch(() => render({ ok: false, error: 'Préférences de l’extension inaccessibles.' }))
