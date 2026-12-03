import { Channel, type Message } from './channel.js'
import { canonicalOrigin } from './origin.js'
import { PasskeyProxy, type ProxyRequest } from './passkey-proxy.js'
import { hex } from './noise.js'
import { resetIdentity } from './identity.js'
import { documentAction, type DetectedContext, type ProfileData } from './document.js'
import { SaveWatch } from './save-watch.js'
import { preferences, type GeneratorMode } from './preferences.js'
import { browserName } from './browser.js'

type Target = { origin: string; tab_id: number; frame_id: number; document_id: string; nonce: string }
type Candidate = { handle: string; username: string; has_totp?: boolean; related_origin?: string }
type SaveCandidate = { handle: string; title: string; hint: string }
type TotpContinuityMeta = { origin: string; tabId: number; username: string; expiresAt: number }
type CardCopyMeta = { leaseId: string; target: Target; label: string; hasCvv: boolean; expiresAt: number; lastCopiedField?: string }

const PASSPHRASE_WORDS = [
  'abricot', 'alchimie', 'amande', 'ancre', 'archipel', 'ardoise', 'armure', 'astuce',
  'atelier', 'aurore', 'avalanche', 'azimut', 'balise', 'bambou', 'banquise', 'basalte',
  'boussole', 'brume', 'cabane', 'cadence', 'calanque', 'camelia', 'canopee', 'capuche',
  'caravelle', 'cascade', 'cedre', 'cerise', 'chamois', 'citadelle', 'clairiere', 'comete',
  'corail', 'cristal', 'cyclone', 'dauphin', 'delta', 'diapason', 'dune', 'ecorce',
  'eclipse', 'ecume', 'edifice', 'elixirs', 'emeraude', 'enclume', 'epinoxe', 'escalier',
  'estuaire', 'etoile', 'falaise', 'fanfare', 'faucon', 'feuillage', 'fjord', 'flambeau',
  'fougère', 'framboise', 'fresque', 'galaxie', 'galet', 'garance', 'geyser', 'glacier',
  'granit', 'gravure', 'groseille', 'harmonie', 'helios', 'herbier', 'horizon', 'houle',
  'ibiscus', 'iceberg', 'igloo', 'indice', 'iris', 'ivoire', 'jasmin', 'jonquille',
  'lagune', 'lanterne', 'lavande', 'legende', 'lichen', 'libellule', 'lisiere', 'lucioles',
  'lumiere', 'magnolia', 'manuscrit', 'marbre', 'maree', 'melodie', 'meridien', 'meteore',
  'mirage', 'mosaique', 'mouette', 'murmure', 'nacre', 'nebuleuse', 'nectar', 'nenuphar',
  'noisette', 'nuage', 'oasis', 'obsidienne', 'ocean', 'odysee', 'olivier', 'opale',
  'orbite', 'orchidee', 'origami', 'orage', 'palmier', 'papyrus', 'parchemin', 'passerelle',
  'pavillon', 'peninsule', 'peridot', 'phare', 'pivione', 'planete', 'platane', 'plume',
  'polaris', 'prairie', 'prelude', 'prisme', 'quartz', 'quasar', 'racine', 'rainette',
  'recif', 'refuge', 'rivage', 'romarin', 'roseau', 'rubis', 'ruisseau', 'sablier',
  'safran', 'saphir', 'sarcelle', 'savane', 'sequoia', 'serenade', 'sillage', 'solstice',
  'sommet', 'source', 'statue', 'steppe', 'talisman', 'tamaris', 'tempête', 'terrasse',
  'topaze', 'torrent', 'tourbillon', 'traversee', 'trefle', 'tropique', 'tulipe', 'toundra',
  'univers', 'vallee', 'vanille', 'velours', 'verger', 'verriere', 'vertige', 'vetiver',
  'vigie', 'violon', 'vitrail', 'voilier', 'volcan', 'voyage', 'zenith', 'zephyr',
]

let channel: Channel | undefined
let requestId: string | undefined
let target: Target | undefined
let formToken: string | undefined
let entries: Candidate[] = []
let total = 0
let state = 'idle'
let flowMode: 'login' | 'card' | 'totp' | 'profile' | 'save' | 'passkey' = 'login'
let cardDelivery: 'direct' | 'iframe' = 'direct'
let inExtensionSave = false
let saveReviewUsername = ''
let saveCandidates: SaveCandidate[] = []
let totpContinuity: TotpContinuityMeta | undefined
let cardCopySession: CardCopyMeta | undefined
let fingerprint = ''
let biometricRequest = false
let deadline: ReturnType<typeof setTimeout> | undefined
let queue: Promise<unknown> = Promise.resolve()

const proxy = new PasskeyProxy()
function enqueue(operation: () => Promise<unknown>) {
  queue = queue.then(operation, operation)
}
const watch = new SaveWatch(enqueue)
async function failure() {
  purge()
  state = 'error'
}
proxy.onRequest = (request) =>
  enqueue(async () => {
    try {
      await beginPasskey(request)
    } catch {
      await failure()
    }
  })
proxy.onCanceled = () =>
  enqueue(async () => {
    try {
      await cancel()
    } catch {
      purge()
    }
    state = 'expired'
  })

let backgroundPoll = false
let pollTimer: ReturnType<typeof setInterval> | undefined
function startBackgroundAuthPoll() {
  clearInterval(pollTimer)
  pollTimer = setInterval(() => {
    if (!['auth_required', 'save_review'].includes(state) || backgroundPoll) return
    backgroundPoll = true
    enqueue(async () => {
      try {
        await status()
      } catch {
        await failure()
      } finally {
        backgroundPoll = false
      }
    })
  }, 500)
}

function tryReopenExtensionUi() {
  if (biometricRequest) return
  try {
    void chrome.action?.openPopup?.().catch?.(() => {})
  } catch {
    /* openPopup may be restricted if browser window is not focused */
  }
}

function passkeyOrigin(value: string) {
  const url = new URL(value)
  if (url.protocol === 'http:' && url.hostname === 'localhost' && !url.username && !url.password) return url.origin
  return canonicalOrigin(value)
}

function purge() {
  clearInterval(pollTimer)
  pollTimer = undefined
  void proxy.stop().catch(() => {})
  clearTimeout(deadline)
  deadline = undefined
  channel?.close()
  channel = undefined
  requestId = undefined
  target = undefined
  formToken = undefined
  entries = []
  total = 0
  fingerprint = ''
  flowMode = 'login'
  cardDelivery = 'direct'
  inExtensionSave = false
  saveReviewUsername = ''
  saveCandidates = []
  biometricRequest = false
}

function expire(milliseconds: number) {
  clearTimeout(deadline)
  deadline = setTimeout(() => {
    purge()
    state = 'expired'
  }, milliseconds)
}

function activeTotpContinuity(origin?: string, tabId?: number) {
  if (!totpContinuity) return undefined
  if (Date.now() >= totpContinuity.expiresAt) {
    totpContinuity = undefined
    return undefined
  }
  if (origin && totpContinuity.origin !== origin) return undefined
  if (typeof tabId === 'number' && totpContinuity.tabId !== tabId) return undefined
  return {
    username: totpContinuity.username,
    remainingSeconds: Math.max(1, Math.ceil((totpContinuity.expiresAt - Date.now()) / 1000)),
  }
}

function activeCardCopy(origin?: string, tabId?: number) {
  if (!cardCopySession) return undefined
  if (Date.now() >= cardCopySession.expiresAt) {
    cardCopySession = undefined
    return undefined
  }
  if (origin && cardCopySession.target.origin !== origin) return undefined
  if (typeof tabId === 'number' && cardCopySession.target.tab_id !== tabId) return undefined
  return {
    label: cardCopySession.label,
    hasCvv: cardCopySession.hasCvv,
    remainingSeconds: Math.max(1, Math.ceil((cardCopySession.expiresAt - Date.now()) / 1000)),
    lastCopiedField: cardCopySession.lastCopiedField,
  }
}

async function getTarget(passkey = false): Promise<Target> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
  if (!tab || typeof tab.id !== 'number' || typeof tab.url !== 'string') throw new Error('Ouvrez une page HTTPS')
  const origin = passkey ? passkeyOrigin(tab.url) : canonicalOrigin(tab.url)
  const results = await chrome.scripting.executeScript({
    target: { tabId: tab.id, frameIds: [0] },
    world: 'ISOLATED',
    func: () => ({ origin: location.origin, secure: isSecureContext }),
  })
  const result = results?.[0]
  if (!result?.documentId || result.frameId !== 0 || result.result?.origin !== origin || result.result?.secure !== true) {
    throw new Error('Document non vérifiable')
  }
  return { origin, tab_id: tab.id, frame_id: 0, document_id: result.documentId, nonce: hex(crypto.getRandomValues(new Uint8Array(32))) }
}

async function verifyTarget() {
  if (!target) throw new Error('Demande absente')
  const tab = await chrome.tabs.get(target.tab_id)
  if (!tab.active || canonicalOrigin(tab.url || '') !== target.origin) throw new Error('Le site a changé. Recommencez.')
  const results = await chrome.scripting.executeScript({
    target: { tabId: target.tab_id, documentIds: [target.document_id] },
    world: 'ISOLATED',
    func: documentAction,
    args: [target.origin, 'login', null, formToken ?? ''],
  })
  const result = results?.[0]
  if (
    result?.documentId !== target.document_id ||
    !['password', 'username'].includes(result.result?.mode) ||
    !/^[0-9a-f]{64}$/u.test(result.result?.formToken || '') ||
    (formToken && result.result.formToken !== formToken)
  ) {
    throw new Error('Formulaire incompatible')
  }
  formToken = result.result.formToken
  return result.result.mode as 'password' | 'username'
}

async function verifyCardTarget(forceIframeCopy = false) {
  if (!target) throw new Error('Demande absente')
  const tab = await chrome.tabs.get(target.tab_id)
  if (!tab.active || canonicalOrigin(tab.url || '') !== target.origin) throw new Error('Le site a changé. Recommencez.')
  if (forceIframeCopy) {
    cardDelivery = 'iframe'
    return
  }
  const results = await chrome.scripting.executeScript({
    target: { tabId: target.tab_id, documentIds: [target.document_id] },
    world: 'ISOLATED',
    func: documentAction,
    args: [target.origin, 'card', null, formToken ?? ''],
  })
  const result = results?.[0]
  if (result?.documentId !== target.document_id) throw new Error('Paiement incompatible')
  if (result.result?.mode === 'card_iframe' && !formToken) {
    cardDelivery = 'iframe'
    return
  }
  if (
    result.result?.mode !== 'card' ||
    !/^[0-9a-f]{64}$/u.test(result.result?.formToken || '') ||
    (formToken && formToken !== result.result.formToken)
  ) {
    throw new Error('Paiement incompatible')
  }
  cardDelivery = 'direct'
  formToken = result.result.formToken
}

async function verifyTotpTarget() {
  if (!target) throw new Error('Demande absente')
  const tab = await chrome.tabs.get(target.tab_id)
  if (!tab.active || canonicalOrigin(tab.url || '') !== target.origin) throw new Error('Le site a changé. Recommencez.')
  const results = await chrome.scripting.executeScript({
    target: { tabId: target.tab_id, documentIds: [target.document_id] },
    world: 'ISOLATED',
    func: documentAction,
    args: [target.origin, 'totp', null, formToken ?? ''],
  })
  const result = results?.[0]
  if (
    result?.documentId !== target.document_id ||
    result.result?.mode !== 'totp' ||
    !/^[0-9a-f]{64}$/u.test(result.result?.formToken || '') ||
    (formToken && formToken !== result.result.formToken)
  ) {
    throw new Error('Aucun champ 2FA vérifiable sur cette page')
  }
  formToken = result.result.formToken
}

async function verifyProfileTarget() {
  if (!target) throw new Error('Demande absente')
  const tab = await chrome.tabs.get(target.tab_id)
  if (!tab.active || canonicalOrigin(tab.url || '') !== target.origin) throw new Error('Le site a changé. Recommencez.')
  const results = await chrome.scripting.executeScript({
    target: { tabId: target.tab_id, documentIds: [target.document_id] },
    world: 'ISOLATED',
    func: documentAction,
    args: [target.origin, 'profile', null, formToken ?? ''],
  })
  const result = results?.[0]
  if (
    result?.documentId !== target.document_id ||
    result.result?.mode !== 'profile' ||
    !/^[0-9a-f]{64}$/u.test(result.result?.formToken || '') ||
    (formToken && formToken !== result.result.formToken)
  ) {
    throw new Error('Aucun formulaire d’adresse vérifiable sur cette page')
  }
  formToken = result.result.formToken
}

function snapshot(extraOrigin?: string, tabId?: number) {
  const effectiveOrigin = target?.origin || extraOrigin
  const effectiveTab = target?.tab_id ?? tabId
  const cardCopy = activeCardCopy(effectiveOrigin, effectiveTab)
  return {
    state: state === 'idle' && cardCopy ? 'card_copy' : state,
    kind: flowMode,
    cardDelivery,
    fingerprint,
    origin: effectiveOrigin,
    entries,
    total,
    biometricRequest,
    inExtensionSave,
    saveReview: state === 'save_review' && inExtensionSave ? { username: saveReviewUsername, candidates: saveCandidates } : undefined,
    totpContinuity: activeTotpContinuity(effectiveOrigin, effectiveTab),
    cardCopy,
  }
}

function hasCapability(open: Channel, capability: string) {
  return Array.isArray(open.welcome.capabilities) && open.welcome.capabilities.includes(capability)
}

async function authenticationOptions(open: Channel, allowBiometric = true) {
  biometricRequest = allowBiometric && (await preferences()).biometric && open.welcome.biometric_available === true
  if (!biometricRequest) return {}
  if (!hasCapability(open, 'biometric_v1')) {
    throw new Error('Mettez à jour FluXlock pour utiliser la biométrie ici, ou choisissez le mot de passe maître.')
  }
  return { biometric: true }
}

async function start(allowBiometric = true) {
  purge()
  state = 'connecting'
  flowMode = 'login'
  target = await getTarget()
  await verifyTarget()
  channel = new Channel()
  await channel.open()
  fingerprint = channel.fingerprint
  if (channel.welcome.state === 'pairing') {
    state = 'pairing'
    expire(60000)
    return snapshot()
  }
  const response = await channel.request({ op: 'begin_fill', target, ...(await authenticationOptions(channel, allowBiometric)) })
  if (typeof response.request_id !== 'string' || response.state !== 'auth_required') throw new Error('Demande native refusée')
  requestId = response.request_id
  state = 'auth_required'
  expire(60000)
  startBackgroundAuthPoll()
  return snapshot()
}

async function startCard(forceIframeCopy = false, allowBiometric = true) {
  purge()
  state = 'connecting'
  flowMode = 'card'
  target = await getTarget()
  await verifyCardTarget(forceIframeCopy)
  channel = new Channel()
  await channel.open()
  fingerprint = channel.fingerprint
  if (channel.welcome.state === 'pairing') {
    state = 'pairing'
    expire(60000)
    return snapshot()
  }
  if (cardDelivery === 'iframe' && !hasCapability(channel, 'card_copy_v1')) {
    throw new Error('Mettez à jour FluXlock pour utiliser la copie masquée des cartes bancaires.')
  }
  const response = await channel.request({ op: 'begin_card_fill', target, ...(await authenticationOptions(channel, allowBiometric)) })
  if (typeof response.request_id !== 'string' || response.state !== 'auth_required') throw new Error('Demande native carte refusée')
  requestId = response.request_id
  state = 'auth_required'
  expire(60000)
  startBackgroundAuthPoll()
  return snapshot()
}

async function startTotp(allowBiometric = true) {
  const previewTarget = await getTarget()
  if (activeTotpContinuity(previewTarget.origin, previewTarget.tab_id)) {
    return consumeTotpContinuity(false)
  }
  purge()
  state = 'connecting'
  flowMode = 'totp'
  target = previewTarget
  await verifyTotpTarget()
  channel = new Channel()
  await channel.open()
  fingerprint = channel.fingerprint
  if (channel.welcome.state === 'pairing') {
    state = 'pairing'
    expire(60000)
    return snapshot()
  }
  if (!hasCapability(channel, 'totp_v1')) {
    throw new Error('Mettez à jour FluXlock pour remplir les codes 2FA TOTP.')
  }
  const response = await channel.request({ op: 'begin_totp_fill', target, ...(await authenticationOptions(channel, allowBiometric)) })
  if (typeof response.request_id !== 'string' || response.state !== 'auth_required') throw new Error('Demande native 2FA refusée')
  requestId = response.request_id
  state = 'auth_required'
  expire(60000)
  startBackgroundAuthPoll()
  return snapshot()
}

async function consumeTotpContinuity(copyOnly: boolean) {
  purge()
  state = 'connecting'
  const destination = await getTarget()
  if (!copyOnly) {
    target = destination
    await verifyTotpTarget()
  }
  const singleChannel = new Channel()
  try {
    await singleChannel.open()
    if (singleChannel.welcome.state === 'pairing' || !hasCapability(singleChannel, 'totp_v1')) {
      throw new Error('Continuité 2FA indisponible')
    }
    const response = await singleChannel.request({ op: 'consume_totp_continuity', target: destination, copy_only: copyOnly })
    if (copyOnly) {
      if (response.state !== 'totp_copied') throw new Error('Copie 2FA refusée')
      purge()
      state = 'totp_copied'
      return snapshot(destination.origin, destination.tab_id)
    }
    if (response.state !== 'fill_totp_once' || typeof response.code !== 'string') throw new Error('Code 2FA expiré ou indisponible')
    const payload = { totp: response.code }
    try {
      await verifyTotpTarget()
      const results = await chrome.scripting.executeScript({
        target: { tabId: destination.tab_id, documentIds: [destination.document_id] },
        world: 'ISOLATED',
        func: documentAction,
        args: [destination.origin, 'totp', payload, formToken],
      })
      if (results?.[0]?.documentId !== destination.document_id || !results[0].result?.filled) {
        throw new Error('Le champ 2FA n’a pas été rempli')
      }
    } finally {
      payload.totp = ''
      response.code = undefined
    }
    totpContinuity = undefined
    purge()
    state = 'totp_filled'
    return snapshot(destination.origin, destination.tab_id)
  } finally {
    singleChannel.close()
  }
}

async function startProfile(allowBiometric = true) {
  purge()
  state = 'connecting'
  flowMode = 'profile'
  target = await getTarget()
  await verifyProfileTarget()
  channel = new Channel()
  await channel.open()
  fingerprint = channel.fingerprint
  if (channel.welcome.state === 'pairing') {
    state = 'pairing'
    expire(60000)
    return snapshot()
  }
  if (!hasCapability(channel, 'profiles_v1')) {
    throw new Error('Mettez à jour FluXlock pour remplir vos profils d’adresses.')
  }
  const response = await channel.request({ op: 'begin_profile_fill', target, ...(await authenticationOptions(channel, allowBiometric)) })
  if (typeof response.request_id !== 'string' || response.state !== 'auth_required') throw new Error('Demande de profil refusée')
  requestId = response.request_id
  state = 'auth_required'
  expire(60000)
  startBackgroundAuthPoll()
  return snapshot()
}

async function startSmart(allowBiometric = true) {
  const preview = await inspectActiveTab()
  if (preview.detected === 'totp') return startTotp(allowBiometric)
  if (preview.detected === 'card') return startCard(false, allowBiometric)
  if (preview.detected === 'card_iframe') return startCard(true, allowBiometric)
  if (preview.detected === 'profile') return startProfile(allowBiometric)
  if (preview.detected === 'generate') return generate()
  return start(allowBiometric)
}

async function saveCaptured(allowBiometric = true) {
  purge()
  state = 'connecting'
  flowMode = 'save'
  target = await getTarget()
  const results = await chrome.scripting.executeScript({
    target: { tabId: target.tab_id, documentIds: [target.document_id] },
    world: 'ISOLATED',
    func: documentAction,
    args: [target.origin, 'capture'],
  })
  const captured = results?.[0]?.result
  if (results?.[0]?.documentId !== target.document_id || !captured || typeof captured.password !== 'string' || !captured.password) {
    throw new Error('Aucun mot de passe saisi sur cette page HTTPS')
  }
  try {
    channel = new Channel()
    await channel.open()
    fingerprint = channel.fingerprint
    if (channel.welcome.state === 'pairing') {
      state = 'pairing'
      expire(60000)
      return snapshot()
    }
    requireSaveReview(channel)
    inExtensionSave = hasCapability(channel, 'save_review_v2')
    const authOpts = inExtensionSave ? await authenticationOptions(channel, allowBiometric) : {}
    const response = await channel.request({
      op: 'propose_save',
      target,
      username: String(captured.username || ''),
      password: captured.password,
      ...(inExtensionSave ? { ...authOpts, in_extension: true } : {}),
    })
    if (typeof response.request_id !== 'string' || response.state !== 'auth_required') throw new Error('Demande d’enregistrement refusée')
    requestId = response.request_id
    state = 'auth_required'
    expire(60000)
    startBackgroundAuthPoll()
    return snapshot()
  } finally {
    captured.password = ''
  }
}

function requireSaveReview(open: Channel) {
  if (!hasCapability(open, 'save_review_v1')) {
    throw new Error('Mettez à jour FluXlock pour enregistrer avec un choix de fiche sécurisé')
  }
}

async function activeTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
  if (!tab || typeof tab.id !== 'number' || tab.incognito) throw new Error('Ouvrez un onglet hors navigation privée')
  return tab
}

async function savePending(id: string, allowBiometric = true) {
  const tab = await activeTab()
  const captured = await watch.take(tab.id, id)
  try {
    purge()
    state = 'connecting'
    flowMode = 'save'
    target = captured.target
    channel = new Channel()
    await channel.open()
    fingerprint = channel.fingerprint
    if (channel.welcome.state === 'pairing') throw new Error('Connectez d’abord ce navigateur à FluXlock, puis refaites la saisie')
    requireSaveReview(channel)
    inExtensionSave = hasCapability(channel, 'save_review_v2')
    const authOpts = inExtensionSave ? await authenticationOptions(channel, allowBiometric) : {}
    const response = await channel.request({
      op: 'propose_save',
      target,
      username: captured.username,
      password: captured.password,
      ...(inExtensionSave ? { ...authOpts, in_extension: true } : {}),
    })
    if (typeof response.request_id !== 'string' || response.state !== 'auth_required') throw new Error('Enregistrement refusé')
    requestId = response.request_id
    state = 'auth_required'
    expire(60000)
    startBackgroundAuthPoll()
    return snapshot()
  } finally {
    captured.password = ''
    captured.username = ''
  }
}

async function commitSaveInExtension(selection: string, username?: string) {
  if (!channel || !requestId || !target || state !== 'save_review' || !inExtensionSave) {
    throw new Error('Session d’enregistrement expirée')
  }
  if (selection !== 'create' && !saveCandidates.some((c) => c.handle === selection)) {
    throw new Error('Fiche sélectionnée absente')
  }
  state = 'consuming'
  const response = await channel.request({
    op: 'commit_save',
    request_id: requestId,
    target,
    selection,
    ...(typeof username === 'string' ? { username } : {}),
  })
  if (response.state !== 'saved') throw new Error('Enregistrement interrompu')
  const savedOrigin = target.origin
  purge()
  state = 'saved'
  return snapshot(savedOrigin)
}

function uniformInt(max: number): number {
  const limit = Math.floor(0x100000000 / max) * max
  const buf = new Uint32Array(1)
  let r = 0
  do {
    crypto.getRandomValues(buf)
    r = buf[0]
  } while (r >= limit)
  buf[0] = 0
  return r % max
}

function generateStrongSecret(mode: GeneratorMode, targetLength: number): string {
  if (mode === 'passphrase') {
    const words: string[] = []
    while (words.length < 4 || words.join('-').length + 3 < Math.min(targetLength, 24)) {
      const candidate = PASSPHRASE_WORDS[uniformInt(PASSPHRASE_WORDS.length)]
      if (!words.includes(candidate)) words.push(candidate)
      if (words.length >= 6) break
    }
    const capIdx = uniformInt(words.length)
    words[capIdx] = words[capIdx][0].toUpperCase() + words[capIdx].slice(1)
    const digits = `${uniformInt(10)}${uniformInt(10)}`
    let phrase = `${words.join('-')}-${digits}`
    if (phrase.length > targetLength) {
      phrase = phrase.slice(0, targetLength)
    }
    if (phrase.length >= 16) return phrase
  }

  const upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
  const lower = 'abcdefghijklmnopqrstuvwxyz'
  const digits = '0123456789'
  const symbols = mode === 'symbols' ? '!@#$%^&*_-+=' : '-_'
  const alphabet = upper + lower + digits + symbols
  for (let attempt = 0; attempt < 128; attempt++) {
    const chars: string[] = []
    for (let i = 0; i < targetLength; i++) chars.push(alphabet[uniformInt(alphabet.length)])
    const candidate = chars.join('')
    const hasSymbol = mode === 'symbols' ? /[!@#$%^&*_\-+=]/u.test(candidate) : /[-_]/u.test(candidate)
    if (/[A-Z]/u.test(candidate) && /[a-z]/u.test(candidate) && /[0-9]/u.test(candidate) && hasSymbol) {
      return candidate
    }
  }
  throw new Error('Génération indisponible')
}

async function generate(overrideMode?: GeneratorMode, overrideLength?: number) {
  purge()
  state = 'connecting'
  const prefs = await preferences()
  const chosenMode = overrideMode || prefs.generatorMode
  const requestedLen = overrideLength && Number.isInteger(overrideLength) ? overrideLength : prefs.generatorLength
  const destination = await getTarget()
  const prepare = await chrome.scripting.executeScript({
    target: { tabId: destination.tab_id, documentIds: [destination.document_id] },
    world: 'ISOLATED',
    func: documentAction,
    args: [destination.origin, 'generate'],
  })
  if (prepare?.[0]?.documentId !== destination.document_id || !/^[0-9a-f]{64}$/u.test(prepare[0].result?.formToken || '')) {
    throw new Error('Formulaire d’inscription incompatible')
  }
  const siteMax = prepare[0].result.generationLength
  if (!Number.isInteger(siteMax) || siteMax < 16 || siteMax > 128) throw new Error('Longueur de génération incompatible')
  const effectiveLength = Math.max(16, Math.min(siteMax, requestedLen))
  let password = generateStrongSecret(chosenMode, effectiveLength)
  const payload = { password }
  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId: destination.tab_id, documentIds: [destination.document_id] },
      world: 'ISOLATED',
      func: documentAction,
      args: [destination.origin, 'generate', payload, prepare[0].result.formToken],
    })
    if (results?.[0]?.documentId !== destination.document_id || !results[0].result?.filled) throw new Error('Génération interrompue')
    await watch.authorizeGeneration(destination, password)
    state = 'generated'
    return { ...snapshot(destination.origin, destination.tab_id), origin: destination.origin }
  } finally {
    payload.password = ''
    password = ''
  }
}

async function startPasskey() {
  purge()
  state = 'connecting'
  flowMode = 'passkey'
  target = await getTarget(true)
  channel = new Channel()
  await channel.open()
  fingerprint = channel.fingerprint
  if (channel.welcome.state === 'pairing') {
    state = 'pairing'
    expire(60000)
    return snapshot()
  }
  await proxy.arm(target.origin)
  state = 'passkey_armed'
  expire(60000)
  return snapshot()
}

async function verifyPasskeyTarget() {
  if (!target) throw new Error('Demande absente')
  const tab = await chrome.tabs.get(target.tab_id)
  if (!tab.active || passkeyOrigin(tab.url || '') !== target.origin) throw new Error('Le site a changé')
  const results = await chrome.scripting.executeScript({
    target: { tabId: target.tab_id, documentIds: [target.document_id] },
    world: 'ISOLATED',
    func: () => location.origin,
  })
  if (results?.[0]?.documentId !== target.document_id || results[0].result !== target.origin) throw new Error('Document différent')
}

async function beginPasskey(request: ProxyRequest) {
  if (!channel || !target || state !== 'passkey_armed') throw new Error('Session Passkey expirée')
  await verifyPasskeyTarget()
  const response = await channel.request({
    op: 'begin_passkey',
    target,
    mode: request.mode,
    options_json: request.requestDetailsJson,
    ...(await authenticationOptions(channel)),
  })
  if (typeof response.request_id !== 'string' || response.state !== 'auth_required') throw new Error('Demande native refusée')
  requestId = response.request_id
  state = 'auth_required'
  expire(60000)
  startBackgroundAuthPoll()
}

async function completePasskey() {
  if (!channel || !requestId || !target) throw new Error('Session Passkey expirée')
  state = 'consuming'
  await verifyPasskeyTarget()
  const response = await channel.request({ op: 'complete_passkey', request_id: requestId, target })
  if (response.state !== 'passkey_once' || response.request_id !== requestId || response.mode !== 'create' || !response.credential) {
    throw new Error('Réponse WebAuthn invalide')
  }
  await verifyPasskeyTarget()
  await proxy.deliver(response.credential, 'create')
  const ack = await channel.request({ op: 'commit_passkey', request_id: requestId, target })
  if (ack.state !== 'passkey_committed') throw new Error('Enregistrement local non confirmé. Vérifiez le compte du site.')
  const originDone = target.origin
  purge()
  state = 'passkey_created'
  return snapshot(originDone)
}

async function inspectActiveTab(): Promise<{ origin?: string; tabId?: number; detected: DetectedContext }> {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
    if (!tab || typeof tab.id !== 'number' || typeof tab.url !== 'string') return { detected: 'none' }
    const origin = canonicalOrigin(tab.url)
    try {
      const results = await chrome.scripting.executeScript({
        target: { tabId: tab.id, frameIds: [0] },
        world: 'ISOLATED',
        func: documentAction,
        args: [origin, 'inspect'],
      })
      const detected = results?.[0]?.result?.detected as DetectedContext | undefined
      return { origin, tabId: tab.id, detected: detected || 'none' }
    } catch {
      return { origin, tabId: tab.id, detected: 'none' }
    }
  } catch {
    return { detected: 'none' }
  }
}

async function status() {
  if (!channel || !['pairing', 'auth_required', 'save_review', 'ready'].includes(state)) {
    const inspected = await inspectActiveTab()
    return { ...snapshot(inspected.origin, inspected.tabId), detectedContext: inspected.detected }
  }
  if (target) {
    const tab = await chrome.tabs.get(target.tab_id)
    if (flowMode !== 'save' && (flowMode === 'passkey' ? passkeyOrigin : canonicalOrigin)(tab.url || '') !== target.origin) {
      throw new Error('Le site a changé')
    }
  }
  const response = await channel.request({ op: 'status', request_id: requestId ?? null })
  if (response.state === 'auth_failed') {
    throw new Error(typeof response.error === 'string' ? response.error : 'Authentification biométrique interrompue. Réessayez ou utilisez le mot de passe maître.')
  }
  if (state === 'pairing' && response.state === 'paired') {
    await channel.rememberPeer()
    purge()
    state = 'paired'
    return snapshot()
  }
  if (['auth_required', 'save_review'].includes(state) && response.state === 'saved') {
    purge()
    state = 'saved'
    return snapshot()
  }
  if (flowMode === 'save' && response.state === 'save_review') {
    const wasAuthRequired = state === 'auth_required'
    if (state !== 'save_review') expire(30000)
    state = 'save_review'
    if (inExtensionSave && requestId && (!saveCandidates.length || wasAuthRequired)) {
      const listed = await channel.request({ op: 'list_save_candidates', request_id: requestId })
      if (listed.state !== 'save_review' || !Array.isArray(listed.entries)) throw new Error('Revue d’enregistrement refusée')
      saveReviewUsername = typeof listed.username === 'string' ? listed.username : ''
      saveCandidates = listed.entries.map((raw: unknown) => {
        const c = raw as SaveCandidate
        if (!c || !/^[0-9a-f]{64}$/u.test(c.handle) || typeof c.title !== 'string' || typeof c.hint !== 'string') {
          throw new Error('Fiche candidate invalide')
        }
        return { handle: c.handle, title: c.title, hint: c.hint }
      })
    }
    if (wasAuthRequired) tryReopenExtensionUi()
    return snapshot()
  }
  if (state === 'auth_required' && response.state === 'passkey_ready') {
    const done = await completePasskey()
    tryReopenExtensionUi()
    return done
  }
  if (state === 'auth_required' && response.state === 'ready') {
    state = 'ready'
    expire(30000)
    const listed = await list(0, true)
    tryReopenExtensionUi()
    return listed
  }
  return snapshot()
}

async function list(offset: number, allowAutoSingle = false): Promise<ReturnType<typeof snapshot>> {
  if (!channel || !requestId || state !== 'ready' || !Number.isInteger(offset) || offset < 0 || offset > 128) {
    throw new Error('Demande expirée')
  }
  if (flowMode === 'passkey') {
    await verifyPasskeyTarget()
  } else if (flowMode === 'card') {
    await verifyCardTarget(cardDelivery === 'iframe')
  } else if (flowMode === 'totp') {
    await verifyTotpTarget()
  } else if (flowMode === 'profile') {
    await verifyProfileTarget()
  } else {
    await verifyTarget()
  }
  const listOp =
    flowMode === 'card'
      ? 'list_card_candidates'
      : flowMode === 'totp'
        ? 'list_totp_candidates'
        : flowMode === 'profile'
          ? 'list_profile_candidates'
          : 'list_candidates'
  const response = await channel.request({ op: listOp, request_id: requestId, offset })
  if (response.state !== 'ready' || !Array.isArray(response.entries) || response.entries.length > 10 || typeof response.total !== 'number' || response.total > 128) {
    throw new Error('Liste refusée')
  }
  entries = response.entries.map((entry: unknown) => {
    const e = entry as Candidate
    const allowedKeys = Object.keys(e || {}).every((k) => ['handle', 'username', 'has_totp', 'related_origin'].includes(k))
    if (!e || !allowedKeys || !/^[0-9a-f]{64}$/u.test(e.handle) || typeof e.username !== 'string' || e.username.length > 1024) {
      throw new Error('Compte refusé')
    }
    return {
      handle: e.handle,
      username: e.username,
      ...(e.has_totp === true ? { has_totp: true } : {}),
      ...(typeof e.related_origin === 'string' && e.related_origin.length <= 512 ? { related_origin: e.related_origin } : {}),
    }
  })
  total = response.total
  if (!total) {
    await cancel()
    state = 'empty'
    return snapshot()
  }
  if (allowAutoSingle && offset === 0 && total === 1 && entries.length === 1 && !entries[0].related_origin) {
    return fill(entries[0].handle)
  }
  return snapshot()
}

async function startCardCopyLease(handle: string) {
  if (!channel || !requestId || !target || !['ready', 'consuming'].includes(state)) throw new Error('Authentification requise')
  const destination = { ...target }
  const resp = await channel.request({ op: 'start_card_copy_session', request_id: requestId, handle, target: destination })
  if (resp.state !== 'card_copy_ready' || typeof resp.label !== 'string' || typeof resp.lease_id !== 'string' || !resp.lease_id) {
    throw new Error('Session de copie carte refusée')
  }
  const ttl = typeof resp.ttl_seconds === 'number' && resp.ttl_seconds > 0 ? resp.ttl_seconds : 45
  cardCopySession = {
    leaseId: resp.lease_id,
    target: destination,
    label: resp.label,
    hasCvv: resp.has_cvv === true,
    expiresAt: Date.now() + ttl * 1000,
  }
  purge()
  state = 'card_copy'
  return snapshot(destination.origin, destination.tab_id)
}

async function copyCardField(field: string) {
  if (!cardCopySession || Date.now() >= cardCopySession.expiresAt) {
    cardCopySession = undefined
    state = 'expired'
    throw new Error('Session de copie carte expirée')
  }
  if (!['number', 'expiry', 'exp_month', 'exp_year', 'cvv', 'cardholder'].includes(field)) {
    throw new Error('Champ de carte inconnu')
  }
  const tab = await chrome.tabs.get(cardCopySession.target.tab_id)
  if (!tab.active || canonicalOrigin(tab.url || '') !== cardCopySession.target.origin) {
    await endCardCopy()
    throw new Error('Le site a changé : session de copie carte fermée')
  }
  const singleChannel = new Channel()
  try {
    await singleChannel.open()
    const resp = await singleChannel.request({
      op: 'copy_card_field',
      lease_id: cardCopySession.leaseId,
      target: cardCopySession.target,
      field,
    })
    if (resp.state !== 'card_field_copied') throw new Error('Copie masquée refusée')
    cardCopySession.lastCopiedField = field
    state = 'card_copy'
    return snapshot(cardCopySession.target.origin, cardCopySession.target.tab_id)
  } finally {
    singleChannel.close()
  }
}

async function endCardCopy() {
  const prevOrigin = cardCopySession?.target.origin
  const prevTab = cardCopySession?.target.tab_id
  const leaseId = cardCopySession?.leaseId
  cardCopySession = undefined
  if (!leaseId) {
    if (state === 'card_copy') state = 'idle'
    return snapshot(prevOrigin, prevTab)
  }
  const singleChannel = new Channel()
  try {
    await singleChannel.open()
    await singleChannel.request({ op: 'end_card_copy_session', lease_id: leaseId })
  } catch {
    /* Lease already expired or host unreachable */
  } finally {
    singleChannel.close()
  }
  if (state === 'card_copy') state = 'idle'
  return snapshot(prevOrigin, prevTab)
}

async function cancel() {
  try {
    if (channel && requestId) await channel.request({ op: 'cancel', request_id: requestId })
  } finally {
    purge()
    state = 'idle'
  }
}

async function fill(handle: string, allowRelated = false, authorizeOrigin = false) {
  if (!channel || !requestId || !target || state !== 'ready') throw new Error('Authentification requise')
  const candidate = entries.find((entry) => entry.handle === handle)
  if (!candidate) throw new Error('Compte absent de la liste')
  if (candidate.related_origin && !allowRelated) {
    throw new Error('Confirmez explicitement le remplissage depuis ce domaine associé')
  }
  state = 'consuming'
  const destination = { ...target }

  if (flowMode === 'passkey') {
    try {
      await verifyPasskeyTarget()
      const response = await channel.request({ op: 'select_passkey', request_id: requestId, handle, target: destination })
      if (response.state !== 'passkey_once' || response.request_id !== requestId || response.mode !== 'get' || !response.credential) {
        throw new Error('Réponse WebAuthn invalide')
      }
      await verifyPasskeyTarget()
      await proxy.deliver(response.credential, 'get')
      state = 'passkey_authenticated'
    } finally {
      purge()
    }
    return snapshot(destination.origin, destination.tab_id)
  }

  if (flowMode === 'card') {
    if (cardDelivery === 'iframe') {
      return startCardCopyLease(handle)
    }
    let cardResp: Message | undefined
    try {
      await verifyCardTarget()
      cardResp = await channel.request({ op: 'select_and_fill_card', request_id: requestId, handle, target: destination })
      if (cardResp.state !== 'fill_card_once' || cardResp.request_id !== requestId || typeof cardResp.card_number !== 'string') {
        throw new Error('Réponse de remplissage carte refusée')
      }
      await verifyCardTarget()
      const cardData = {
        cardholder_name: String(cardResp.cardholder_name || ''),
        card_number: String(cardResp.card_number),
        exp_month: String(cardResp.exp_month || ''),
        exp_year: String(cardResp.exp_year || ''),
        cvv: String(cardResp.cvv || ''),
        brand: String(cardResp.brand || ''),
      }
      try {
        const results = await chrome.scripting.executeScript({
          target: { tabId: destination.tab_id, documentIds: [destination.document_id] },
          world: 'ISOLATED',
          func: documentAction,
          args: [destination.origin, 'card', { card: cardData }, formToken],
        })
        if (results?.[0]?.documentId !== destination.document_id || !results[0].result?.filled) {
          throw new Error('Le formulaire de carte n’a pas été rempli')
        }
      } finally {
        cardData.card_number = ''
        cardData.cvv = ''
        cardData.cardholder_name = ''
      }
      state = 'filled'
    } finally {
      if (cardResp) {
        for (const key of ['card_number', 'cvv', 'cardholder_name', 'exp_month', 'exp_year', 'brand']) cardResp[key] = undefined
      }
      purge()
    }
    return snapshot(destination.origin, destination.tab_id)
  }

  if (flowMode === 'totp') {
    let totpResp: Message | undefined
    try {
      await verifyTotpTarget()
      totpResp = await channel.request({
        op: 'select_and_fill_totp',
        request_id: requestId,
        handle,
        target: destination,
        copy_only: false,
        ...(allowRelated ? { allow_related: true } : {}),
      })
      if (totpResp.state !== 'fill_totp_once' || typeof totpResp.code !== 'string') {
        throw new Error('Réponse 2FA refusée')
      }
      await verifyTotpTarget()
      const payload = { totp: String(totpResp.code) }
      try {
        const results = await chrome.scripting.executeScript({
          target: { tabId: destination.tab_id, documentIds: [destination.document_id] },
          world: 'ISOLATED',
          func: documentAction,
          args: [destination.origin, 'totp', payload, formToken],
        })
        if (results?.[0]?.documentId !== destination.document_id || !results[0].result?.filled) {
          throw new Error('Le champ 2FA n’a pas été rempli')
        }
      } finally {
        payload.totp = ''
      }
      state = 'totp_filled'
    } finally {
      if (totpResp) totpResp.code = undefined
      purge()
    }
    return snapshot(destination.origin, destination.tab_id)
  }

  if (flowMode === 'profile') {
    let profResp: Message | undefined
    try {
      await verifyProfileTarget()
      profResp = await channel.request({ op: 'select_and_fill_profile', request_id: requestId, handle, target: destination })
      if (profResp.state !== 'fill_profile_once') throw new Error('Réponse de profil refusée')
      await verifyProfileTarget()
      const profileData: ProfileData = {
        full_name: String(profResp.full_name || ''),
        given_name: String(profResp.given_name || ''),
        family_name: String(profResp.family_name || ''),
        organization: String(profResp.organization || ''),
        email: String(profResp.email || ''),
        phone: String(profResp.phone || ''),
        street_address: String(profResp.street_address || ''),
        postal_code: String(profResp.postal_code || ''),
        city: String(profResp.city || ''),
        region: String(profResp.region || ''),
        country: String(profResp.country || ''),
      }
      try {
        const results = await chrome.scripting.executeScript({
          target: { tabId: destination.tab_id, documentIds: [destination.document_id] },
          world: 'ISOLATED',
          func: documentAction,
          args: [destination.origin, 'profile', { profile: profileData }, formToken],
        })
        if (results?.[0]?.documentId !== destination.document_id || !results[0].result?.filled) {
          throw new Error('Le formulaire d’adresse n’a pas été rempli')
        }
      } finally {
        for (const k of Object.keys(profileData) as (keyof ProfileData)[]) profileData[k] = ''
      }
      state = 'filled'
    } finally {
      if (profResp) {
        for (const k of ['full_name', 'given_name', 'family_name', 'organization', 'email', 'phone', 'street_address', 'postal_code', 'city', 'region', 'country']) {
          profResp[k] = undefined
        }
      }
      purge()
    }
    return snapshot(destination.origin, destination.tab_id)
  }

  const mode = await verifyTarget()
  let response: Message | undefined
  try {
    if (mode === 'username') {
      await channel.request({ op: 'cancel', request_id: requestId })
      response = { username: candidate.username }
    } else {
      response = await channel.request({
        op: 'select_and_fill',
        request_id: requestId,
        handle,
        target: destination,
        ...(allowRelated ? { allow_related: true } : {}),
        ...(authorizeOrigin ? { authorize_origin: true } : {}),
      })
      if (
        response.state !== 'fill_once' ||
        response.request_id !== requestId ||
        typeof response.password !== 'string' ||
        response.password.length > 16384 ||
        response.username !== candidate.username
      ) {
        throw new Error('Réponse de remplissage refusée')
      }
      if (response.totp_available === true) {
        totpContinuity = {
          origin: destination.origin,
          tabId: destination.tab_id,
          username: candidate.username,
          expiresAt: Date.now() + 45000,
        }
      }
    }
    await verifyTarget()
    const credentials = {
      username: String(response.username),
      ...(typeof response.password === 'string' ? { password: response.password } : {}),
    }
    try {
      const results = await chrome.scripting.executeScript({
        target: { tabId: destination.tab_id, documentIds: [destination.document_id] },
        world: 'ISOLATED',
        func: documentAction,
        args: [destination.origin, 'login', credentials, formToken],
      })
      if (results?.[0]?.documentId !== destination.document_id || !results[0].result?.filled) {
        throw new Error('Le document n’a pas été rempli')
      }
    } finally {
      credentials.username = ''
      credentials.password = undefined
    }
    state = 'filled'
  } finally {
    if (response) {
      response.password = undefined
      response.username = undefined
    }
    purge()
  }
  return snapshot(destination.origin, destination.tab_id)
}

async function handle(message: Record<string, unknown>) {
  switch (message.op) {
    case 'start':
      return start()
    case 'start_smart':
      return startSmart(message.biometric !== false)
    case 'start_password':
      return start(false)
    case 'start_card':
      return startCard(message.iframe === true, message.biometric !== false)
    case 'start_card_copy':
      return startCard(true, message.biometric !== false)
    case 'start_totp':
      return startTotp(message.biometric !== false)
    case 'fill_totp_continuity':
      return consumeTotpContinuity(false)
    case 'copy_totp_continuity':
      return consumeTotpContinuity(true)
    case 'start_profile':
      return startProfile(message.biometric !== false)
    case 'start_passkey':
      return startPasskey()
    case 'save_captured':
      return saveCaptured(message.biometric !== false)
    case 'save_pending':
      return savePending(String(message.id), message.biometric !== false)
    case 'commit_save':
      return commitSaveInExtension(String(message.selection), typeof message.username === 'string' ? message.username : undefined)
    case 'copy_card_field':
      return copyCardField(String(message.field))
    case 'end_card_copy':
      return endCardCopy()
    case 'generate':
      return generate(
        typeof message.generatorMode === 'string' ? (message.generatorMode as GeneratorMode) : undefined,
        typeof message.generatorLength === 'number' ? message.generatorLength : undefined,
      )
    case 'discard_pending': {
      await watch.discard((await activeTab()).id)
      return snapshot()
    }
    case 'never_pending': {
      const tab = await activeTab()
      const capture = await watch.metadata(tab.id)
      if (!capture || capture.id !== message.id) throw new Error('Proposition expirée')
      await watch.disable(capture.origin)
      await watch.discard(tab.id)
      return snapshot()
    }
    case 'enable_watch': {
      const t = await getTarget()
      await watch.enable(t.origin, t.tab_id, t.document_id)
      return snapshot(t.origin, t.tab_id)
    }
    case 'disable_watch': {
      await watch.disable(canonicalOrigin((await activeTab()).url || ''))
      return snapshot()
    }
    case 'status':
      return status()
    case 'list':
      return list(Number(message.offset), false)
    case 'fill':
      return fill(String(message.handle), message.allowRelated === true, message.authorizeOrigin === true)
    case 'pair_confirm':
      if (!channel || state !== 'pairing') throw new Error('Appairage absent')
      await channel.request({
        op: 'pair_confirm',
        ...(hasCapability(channel, 'browser_info_v1') ? { browser_name: await browserName() } : {}),
      })
      return snapshot()
    case 'cancel':
      await cancel()
      return snapshot()
    case 'reset':
      await cancel()
      await endCardCopy()
      totpContinuity = undefined
      await watch.clear()
      await resetIdentity()
      return snapshot()
    default:
      throw new Error('Commande refusée')
  }
}

function trustedExtensionUiUrl(url?: string) {
  if (!url) return false
  const base = chrome.runtime.getURL('popup.html')
  return url === base || url.startsWith(`${base}?`)
}

chrome.runtime.onMessage.addListener((message: unknown, sender: { id?: string; url?: string; tab?: unknown }, respond: (value: unknown) => void) => {
  const op = message && typeof message === 'object' && !Array.isArray(message) ? (message as Record<string, unknown>).op : undefined
  if (sender.tab && ['watch_context', 'watch_capture'].includes(String(op))) {
    if (op === 'watch_context') {
      void watch.context(sender as never).then(
        (view) => respond({ ok: true, ...view }),
        () => respond({ ok: false, enabled: false }),
      )
      return true
    }
    const operation = async () => {
      try {
        respond({ ok: true, ...(await watch.capture(message as Record<string, unknown>, sender as never)) })
      } catch {
        respond({ ok: false, enabled: false })
      } finally {
        if (op === 'watch_capture') {
          ;(message as Record<string, unknown>).password = undefined
          ;(message as Record<string, unknown>).username = undefined
        }
      }
    }
    enqueue(operation)
    return true
  }
  if (sender.id !== chrome.runtime.id || sender.tab || !trustedExtensionUiUrl(sender.url)) return false
  const operation = async () => {
    try {
      if (!message || typeof message !== 'object' || Array.isArray(message)) throw new Error('Message refusé')
      const view = await handle(message as Record<string, unknown>)
      const tab = await activeTab().catch(() => undefined)
      let watchEnabled = false
      try {
        if (tab) watchEnabled = await watch.enabled(canonicalOrigin(tab.url || ''))
      } catch {
        /* not an observable HTTPS site */
      }
      let watchOrigin: string | undefined
      try {
        if (tab) watchOrigin = canonicalOrigin(tab.url || '')
      } catch {
        /* non-HTTPS */
      }
      respond({ ok: true, ...view, watchEnabled, watchOrigin, pendingSave: tab ? await watch.metadata(tab.id) : undefined })
    } catch (e) {
      purge()
      state = 'error'
      respond({ ok: false, error: e instanceof Error ? e.message : 'Demande refusée' })
    }
  }
  queue = queue.then(operation, operation)
  return true
})

chrome.runtime.onConnect.addListener((port: any) => {
  const sender = port.sender
  if (port.name !== 'popup-lifecycle' || sender?.id !== chrome.runtime.id || sender.tab || !trustedExtensionUiUrl(sender.url)) {
    port.disconnect()
    return
  }
  port.onDisconnect.addListener(() => {
    if (state !== 'ready' || flowMode === 'passkey') return
    const currentChannel = channel
    const currentRequest = requestId
    const closeSelection = async () => {
      if (channel !== currentChannel || requestId !== currentRequest || state !== 'ready') return
      try {
        await cancel()
      } catch {
        purge()
        state = 'expired'
      }
    }
    queue = queue.then(closeSelection, closeSelection)
  })
})

function setupMenusAndShortcuts() {
  if (chrome.contextMenus?.create) {
    chrome.runtime.onInstalled?.addListener(() => {
      chrome.contextMenus.removeAll?.(() => {
        const items: [string, string][] = [
          ['fluxlock-smart', 'FluXlock — Remplir automatiquement'],
          ['fluxlock-totp', 'FluXlock — Remplir le code 2FA'],
          ['fluxlock-card', 'FluXlock — Remplir ou copier une carte'],
          ['fluxlock-profile', 'FluXlock — Remplir une adresse'],
          ['fluxlock-generate', 'FluXlock — Générer un mot de passe fort'],
        ]
        for (const [id, title] of items) {
          chrome.contextMenus.create({ id, title, contexts: ['editable'] })
        }
      })
    })
    chrome.contextMenus.onClicked?.addListener((info: { menuItemId?: string }) => {
      void chrome.action?.openPopup?.().catch?.(() => {})
      enqueue(async () => {
        try {
          if (info.menuItemId === 'fluxlock-totp') await startTotp()
          else if (info.menuItemId === 'fluxlock-card') await startCard()
          else if (info.menuItemId === 'fluxlock-profile') await startProfile()
          else if (info.menuItemId === 'fluxlock-generate') await generate()
          else await startSmart()
        } catch {
          await failure()
        }
      })
    })
  }
  chrome.commands?.onCommand?.addListener((command: string) => {
    if (command !== 'quick-autofill') return
    void chrome.action?.openPopup?.().catch?.(() => {})
    enqueue(async () => {
      try {
        await startSmart()
      } catch {
        await failure()
      }
    })
  })
}
setupMenusAndShortcuts()

function documentGone(id: number, newUrl?: string) {
  if (cardCopySession?.target.tab_id === id && newUrl) {
    try {
      if (canonicalOrigin(newUrl) !== cardCopySession.target.origin) {
        enqueue(async () => {
          await endCardCopy()
        })
      }
    } catch {
      enqueue(async () => {
        await endCardCopy()
      })
    }
  }
  if (target?.tab_id !== id) return
  enqueue(async () => {
    if (target?.tab_id !== id) return
    try {
      await cancel()
    } catch {
      purge()
    }
    state = 'expired'
  })
}

chrome.tabs.onRemoved.addListener((id: number) => {
  if (cardCopySession?.target.tab_id === id) {
    enqueue(async () => {
      await endCardCopy()
    })
  }
  if (totpContinuity?.tabId === id) totpContinuity = undefined
  documentGone(id)
})
chrome.tabs.onRemoved.addListener((id: number) => enqueue(async () => watch.discard(id)))
chrome.tabs.onUpdated.addListener((id: number, info: { url?: string; status?: string }) => {
  if (info.url || info.status === 'loading') documentGone(id, info.url)
})
