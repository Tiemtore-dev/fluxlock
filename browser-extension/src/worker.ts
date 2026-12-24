import { Channel, type Message } from './channel.js'
import { canonicalOrigin } from './origin.js'
import { PasskeyProxy, type ProxyRequest } from './passkey-proxy.js'
import { hex } from './noise.js'
import { automaticAllowed, setAutomaticAllowed, historyForOrigin, historyPassword, rememberHistory, type HistoryItem, accountMappings, saveAccountMapping, loginHints, rememberLoginHints, type LoginHint, passkeyHints, rememberPasskeyHints, resetIdentity } from './identity.js'
import { documentAction, type DetectedContext, type ProfileData, type MappingRule, type MappingField } from './document.js'
import { SaveWatch } from './save-watch.js'
import { preferences, type GeneratorMode } from './preferences.js'
import { browserName } from './browser.js'

type Target = { origin: string; tab_id: number; frame_id: number; document_id: string; nonce: string }
type Candidate = { handle: string; username: string; has_totp?: boolean; related_origin?: string; entry_ref?: string }
type SaveCandidate = { handle: string; title: string; hint: string }
type TotpContinuityMeta = { origin: string; tabId: number; documentId: string; username: string; expiresAt: number }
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
let flowMode: 'login' | 'card' | 'totp' | 'profile' | 'save' | 'passkey' | 'history' = 'login'
let cardDelivery: 'direct' | 'iframe' = 'direct'
let inExtensionSave = false
let saveReviewUsername = ''
let saveCandidates: SaveCandidate[] = []
let totpContinuity: TotpContinuityMeta | undefined
let totpCopyOnly = false
let otpBadgeTab: number | undefined
let cardCopySession: CardCopyMeta | undefined
let fingerprint = ''
let biometricRequest = false
let biometricFallbackError = ''
let deadline: ReturnType<typeof setTimeout> | undefined
let queue: Promise<unknown> = Promise.resolve()

let loginOffer: { target: Target; token: string; choices: LoginHint[]; offset: number } | undefined
let preselectedLogin: LoginHint | undefined
let mappingMode = false
let mappingFallback = false
let mappingFields: MappingField[] = []
let mappingAccount: Candidate | undefined
let activeMapping: MappingRule | undefined
let historyAccess: { target: Target; expires: number; items: HistoryItem[] } | undefined
const loginOfferDocuments = new Map<string, number>()
let lastLoginOffer = 0

type PagePasskeySender = { id?: string; origin?: string; frameId?: number; documentId?: string; documentLifecycle?: string; tab?: { id?: number; incognito?: boolean } }
type PagePasskey = { id: string; mode: 'get' | 'create'; options: string; conditional: boolean; manual: boolean; target: Target; accepted: boolean; canceled: boolean; respond: (value: unknown) => void }
let pagePasskey: PagePasskey | undefined
let manualPasskeyTarget: Target | undefined
const recentPageRequests = new Map<string, number>()
let lastPageProbe = 0

function finishPagePasskey(response?: unknown) {
  const pending = pagePasskey
  if (!pending) return
  pagePasskey = undefined
  void chrome.action?.setBadgeText?.({ tabId: pending.target.tab_id, text: '' }).catch(() => {})
  pending.respond(response ?? (pending.accepted ? { denied: true } : { fallback: true }))
}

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

// Automatic save proposals are informational. Only a subsequent click may
// start the desktop/authentication. Bound automatic UI per document and time.
let automaticProposalPopup: { tabId: number; expires: number } | undefined
let lastSavePopupAt = 0
const proposedDocuments = new Map<string, number>()
async function showSaveProposal(sender: { tab?: { id?: number }; documentId?: string }) {
  if (channel || cardCopySession || typeof chrome.action?.openPopup !== 'function' || !sender.documentId) return
  const tab = await activeTab(sender.tab?.id).catch(() => undefined)
  if (!tab || tab.id !== sender.tab?.id) return
  const now = Date.now(), document = `${tab.id}/${sender.documentId}`
  for (const [key, expires] of proposedDocuments) if (expires <= now) proposedDocuments.delete(key)
  if (proposedDocuments.has(document) || proposedDocuments.size >= 64 || now - lastSavePopupAt < 30000) return
  proposedDocuments.set(document, now + 120000)
  lastSavePopupAt = now
  const proposal = { tabId: tab.id, expires: now + 10000 }
  automaticProposalPopup = proposal
  try {
    await chrome.action.openPopup({ windowId: tab.windowId })
  } catch {
    // Older browsers and inactive windows still have the proposal badge.
    if (automaticProposalPopup === proposal) automaticProposalPopup = undefined
  }
}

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

function tryReopenExtensionUi(forceForSelection = false) {
  if (biometricRequest && !forceForSelection) return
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
  if (target && flowMode === 'login') {
    void chrome.tabs?.sendMessage?.(target.tab_id, { op: 'login_inline_close' }, { documentId: target.document_id })?.catch?.(() => {})
  }
  if (loginOffer) void chrome.action?.setBadgeText?.({tabId:loginOffer.target.tab_id,text:''}).catch(() => {})
  loginOffer = undefined
  preselectedLogin = undefined
  mappingMode = false
  mappingFallback = false
  mappingFields = []
  mappingAccount = undefined
  activeMapping = undefined
  historyAccess = undefined
  manualPasskeyTarget = undefined
  finishPagePasskey()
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
  totpCopyOnly = false
  cardDelivery = 'direct'
  inExtensionSave = false
  saveReviewUsername = ''
  saveCandidates = []
  biometricRequest = false
  biometricFallbackError = ''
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

async function getTarget(passkey = false, boundTabId?: number): Promise<Target> {
  const tab = await activeTab(boundTabId)
  if (!tab || !tab.active || tab.incognito || typeof tab.id !== 'number' || typeof tab.url !== 'string') throw new Error('Ouvrez une page HTTPS')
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
    args: activeMapping ? [target.origin,'mapped_login',null,formToken ?? '',null,activeMapping] : [target.origin, 'login', null, formToken ?? ''],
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

async function verifyMappingDocument(): Promise<MappingField[]> {
  if (!target) throw new Error('Demande absente')
  const tab = await chrome.tabs.get(target.tab_id)
  if (!tab.active || canonicalOrigin(tab.url || '') !== target.origin) throw new Error('Le site a changé')
  const result = (await chrome.scripting.executeScript({target:{tabId:target.tab_id,documentIds:[target.document_id]},world:'ISOLATED',func:documentAction,args:[target.origin,'mapping_inspect']}))?.[0]
  if (result?.documentId !== target.document_id || !Array.isArray(result.result?.mappingFields) || !result.result.mappingFields.length) throw new Error('Aucun champ associable dans ce document')
  return result.result.mappingFields
}

async function prepareMapping(rule: MappingRule) {
  if (!target) throw new Error('Demande absente')
  const tab = await chrome.tabs.get(target.tab_id)
  if (!tab.active || canonicalOrigin(tab.url || '') !== target.origin) throw new Error('Le site a changé')
  const result = (await chrome.scripting.executeScript({target:{tabId:target.tab_id,documentIds:[target.document_id]},world:'ISOLATED',func:documentAction,args:[target.origin,'mapped_login',null,'',null,rule]}))?.[0]
  if (result?.documentId !== target.document_id || !['username','password'].includes(result.result?.mode) || !/^[0-9a-f]{64}$/u.test(result.result?.formToken || '')) throw new Error('Association incompatible')
  return result.result.formToken as string
}

async function chooseMappingAccount(handle: string) {
  if (!mappingMode || state !== 'ready' || !channel || !requestId) throw new Error('Authentification requise')
  const account = entries.find(entry=>entry.handle===handle && entry.entry_ref && !entry.related_origin)
  if (!account) throw new Error('L’origine doit déjà figurer sur cet identifiant')
  mappingFields = await verifyMappingDocument()
  mappingAccount = account
  state = 'mapping_edit'
  return snapshot()
}

async function commitMapping(username: unknown, password: unknown) {
  if (!mappingMode || state !== 'mapping_edit' || !channel || !requestId || !target || !mappingAccount?.entry_ref) throw new Error('Association expirée')
  const current = await verifyMappingDocument()
  const rule: MappingRule = {}
  if (typeof username === 'string' && username && current.some(field=>field.key===username && field.type!=='password')) rule.username = username
  if (typeof password === 'string' && password && current.some(field=>field.key===password && field.type==='password')) rule.password = password
  if (!rule.username && !rule.password || rule.username && rule.username===rule.password) throw new Error('Choisissez au moins un champ compatible')
  await prepareMapping(rule)
  await saveAccountMapping(target.origin,mappingAccount.entry_ref,rule)
  const origin = target.origin
  await cancel()
  state='mapping_saved'
  return snapshot(origin)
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
    passkeyMode: pagePasskey?.mode,
    mappingMode,
    mappingFields: state === 'mapping_edit' ? mappingFields : undefined,
    mappingUsername: mappingAccount?.username,
    historyItems: state === 'history_ready' ? historyAccess?.items : undefined,
    cardDelivery,
    fingerprint,
    origin: effectiveOrigin,
    entries: state === 'login_offer' && loginOffer ? loginOffer.choices.slice(loginOffer.offset, loginOffer.offset + 10).map(choice => ({handle:choice.handle,username:choice.label,has_totp:choice.has_totp})) : entries,
    total: state === 'login_offer' ? loginOffer?.choices.length ?? 0 : total,
    biometricRequest,
    ...(biometricFallbackError ? { biometricFallbackError } : {}),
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

async function start(allowBiometric = true, selected?: { target: Target; token: string; choice: LoginHint }, mapOnly = false) {
  await clearOtpSuggestion()
  purge()
  state = 'connecting'
  flowMode = 'login'
  const actual = await getTarget(false, selected?.target.tab_id)
  if (selected) {
    if (actual.tab_id !== selected.target.tab_id || actual.document_id !== selected.target.document_id || actual.origin !== selected.target.origin) throw new Error('Le document a changé')
    target = selected.target
    formToken = selected.token
    preselectedLogin = selected.choice
  } else target = actual
  mappingMode = mapOnly
  if (mapOnly) mappingFields = await verifyMappingDocument()
  else {
    try { await verifyTarget() } catch (error) {
      if (selected) throw error
      mappingFields = await verifyMappingDocument()
      mappingFallback = true
    }
  }
  channel = new Channel()
  await channel.open()
  fingerprint = channel.fingerprint
  if (channel.welcome.state === 'pairing') {
    state = 'pairing'
    expire(60000)
    return snapshot()
  }
  if ((mappingMode || mappingFallback) && !hasCapability(channel,'form_mapping_v1')) throw new Error('Mettez à jour FluXlock pour les champs associés.')
  if (selected && !hasCapability(channel, 'login_hints_v1')) throw new Error('Mettez à jour FluXlock pour choisir un compte avant authentification.')
  const response = await channel.request({ op: 'begin_fill', target,
    ...(selected ? {entry_hint:selected.choice.handle,entry_label:selected.choice.label} : {}),
    ...(await authenticationOptions(channel, allowBiometric)) })
  if (typeof response.request_id !== 'string' || response.state !== 'auth_required') throw new Error('Demande native refusée')
  requestId = response.request_id
  state = 'auth_required'
  expire(60000)
  startBackgroundAuthPoll()
  return snapshot()
}

async function showLoginOffer(sender: PagePasskeySender) {
  if (channel || cardCopySession || loginOffer || sender.id !== chrome.runtime.id || sender.frameId !== 0
      || !sender.documentId || sender.tab?.incognito || sender.documentLifecycle && sender.documentLifecycle !== 'active') return
  const actual = await getTarget(false, sender.tab?.id)
  if (actual.tab_id !== sender.tab?.id || actual.document_id !== sender.documentId || actual.origin !== sender.origin) return
  if (!await automaticAllowed(actual.origin)) return
  const choices = (await loginHints()).filter(hint => hint.origin === actual.origin && canonicalOrigin(hint.origin) === actual.origin)
  if (!choices.length || await watch.metadata(actual.tab_id).catch(() => undefined)) return
  const now = Date.now()
  for (const [key, expires] of loginOfferDocuments) if (expires <= now) loginOfferDocuments.delete(key)
  const document = actual.tab_id + '/' + actual.document_id
  if (loginOfferDocuments.has(document) || loginOfferDocuments.size >= 64 || now - lastLoginOffer < 2000) return
  const prepared = await chrome.scripting.executeScript({target:{tabId:actual.tab_id,documentIds:[actual.document_id]},world:'ISOLATED',func:documentAction,args:[actual.origin,'login']})
  const result = prepared?.[0]
  if (result?.documentId !== actual.document_id || !['username','password'].includes(result.result?.mode) || !/^[0-9a-f]{64}$/u.test(result.result?.formToken || '')) return
  loginOfferDocuments.set(document,now+30000)
  lastLoginOffer = now
  target = actual
  formToken = result.result.formToken
  loginOffer = {target:actual,token:formToken!,choices,offset:0}
  state = 'login_offer'
  flowMode = 'login'
  expire(30000)
  await chrome.action?.setBadgeText?.({tabId:actual.tab_id,text:'•'}).catch(() => {})
  if (typeof chrome.action?.openPopup === 'function') {
    automaticProposalPopup = {tabId:actual.tab_id,expires:now+10000}
    const tab = await chrome.tabs.get(actual.tab_id)
    void chrome.action.openPopup({windowId:tab.windowId}).catch(() => {})
  }
}

async function acceptLoginOffer(handle: string, allowBiometric: boolean) {
  const offer = loginOffer
  const choice = offer?.choices.find(item => item.handle === handle)
  if (!offer || !choice || state !== 'login_offer') throw new Error('Choix expiré')
  if (offer.choices.filter(item => item.label === choice.label).length > 1) return start(allowBiometric)
  return start(allowBiometric, {target:offer.target,token:offer.token,choice})
}

async function startHistory(allowBiometric = true) {
  purge()
  state='connecting'
  flowMode='history'
  target=await getTarget()
  channel=new Channel()
  await channel.open()
  if (!hasCapability(channel,'local_history_v1') || channel.welcome.state!=='connected') throw new Error('Connectez FluXlock pour consulter les brouillons.')
  const reply=await channel.request({op:'begin_fill',target,history_only:true,...await authenticationOptions(channel,allowBiometric)})
  if (reply.state!=='auth_required' || typeof reply.request_id!=='string') throw new Error('Historique refusé')
  requestId=reply.request_id
  state='auth_required'
  expire(60000)
  startBackgroundAuthPoll()
  return snapshot()
}
async function authorizeHistory() {
  if (!channel || !target || !requestId) throw new Error('Historique expiré')
  const actual=await getTarget()
  if (actual.tab_id!==target.tab_id || actual.document_id!==target.document_id || actual.origin!==target.origin) throw new Error('Le site a changé')
  const destination={...target}
  const reply=await channel.request({op:'consume_history',target,request_id:requestId})
  if (reply.state!=='history_authorized' || reply.request_id!==requestId) throw new Error('Historique refusé')
  purge()
  target=destination
  flowMode='history'
  historyAccess={target:destination,expires:Date.now()+20000,items:await historyForOrigin(destination.origin)}
  state='history_ready'
  expire(20000)
  return snapshot()
}
async function revealHistory(id:string) {
  const access=historyAccess
  const actual=await getTarget()
  if (!access || Date.now()>=access.expires || actual.tab_id!==access.target.tab_id || actual.document_id!==access.target.document_id || actual.origin!==access.target.origin
    || !access.items.some(item=>item.id===id)) throw new Error('Historique expiré ou origine différente')
  const secret=await historyPassword(actual.origin,id)
  const last=await getTarget()
  if (historyAccess!==access || Date.now()>=access.expires || last.tab_id!==access.target.tab_id || last.document_id!==access.target.document_id || last.origin!==access.target.origin) throw new Error('Historique expiré')
  return {...snapshot(),historySecret:secret}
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

async function verifyTotpDestination() {
  if (!totpCopyOnly) return verifyTotpTarget()
  const actual = await getTarget(false, target?.tab_id)
  if (!target || actual.origin !== target.origin || actual.tab_id !== target.tab_id || actual.document_id !== target.document_id) throw new Error('Le document 2FA a changé')
}

async function startTotp(allowBiometric = true, copyOnly = false, boundTarget?: Target) {
  const previewTarget = boundTarget ?? await getTarget()
  purge()
  state = 'connecting'
  flowMode = 'totp'
  totpCopyOnly = copyOnly
  target = previewTarget
  await verifyTotpDestination()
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

async function useTotpSuggestion(copyOnly: boolean) {
  const destination = await getTarget(false, totpContinuity?.tabId)
  if (!totpContinuity || totpContinuity.documentId !== destination.document_id || !activeTotpContinuity(destination.origin, destination.tab_id)) {
    totpContinuity = undefined
    throw new Error('Le document 2FA a changé. Authentifiez-vous à nouveau.')
  }
  return startTotp(true, copyOnly, destination)
}

async function showTotpProposal(sender: { id?: string; origin?: string; frameId?: number; documentId?: string; tab?: { id?: number; incognito?: boolean }; documentLifecycle?: string }) {
  if (channel || loginOffer || sender.id !== chrome.runtime.id || sender.frameId !== 0 || sender.tab?.incognito
      || !sender.documentId || sender.documentLifecycle && sender.documentLifecycle !== 'active') return
  const actual = await getTarget(false,sender.tab?.id).catch(() => undefined)
  if (!actual || actual.tab_id !== sender.tab?.id || actual.document_id !== sender.documentId || actual.origin !== sender.origin || otpBadgeTab === actual.tab_id) return
  if (!await automaticAllowed(actual.origin).catch(()=>false)) return
  let association = totpContinuity
  if (!association || association.tabId !== actual.tab_id || association.documentId !== actual.document_id || association.origin !== actual.origin || Date.now() >= association.expiresAt) {
    const known = (await loginHints().catch(() => [])).some(hint => hint.origin === actual.origin && hint.has_totp)
    if (!known) return
    association = {origin:actual.origin,tabId:actual.tab_id,documentId:actual.document_id,username:'',expiresAt:Date.now()+45000}
  }
  const inspected = await chrome.scripting.executeScript({ target: { tabId: actual.tab_id, documentIds: [actual.document_id] }, world: 'ISOLATED', func: documentAction, args: [actual.origin, 'inspect'] })
  if (inspected?.[0]?.documentId !== actual.document_id || inspected[0].result?.detected !== 'totp') return
  totpContinuity = association
  if (await watch.metadata(actual.tab_id).catch(() => undefined)) return
  otpBadgeTab = actual.tab_id
  await chrome.alarms.create(`fluxlock-otp:${actual.tab_id}`, { when: association.expiresAt })
  await chrome.action.setBadgeText({ tabId: actual.tab_id, text: '2FA' }).catch(() => {})
  const popup = { tabId: actual.tab_id, expires: Date.now() + 10000 }
  if (typeof chrome.action?.openPopup === 'function') {
    automaticProposalPopup = popup
    try { const tab=await chrome.tabs.get(actual.tab_id); await chrome.action.openPopup({windowId:tab.windowId}) } catch { if (automaticProposalPopup === popup) automaticProposalPopup = undefined }
  }
}

async function clearOtpSuggestion() {
  const tabId = otpBadgeTab
  otpBadgeTab = undefined
  totpContinuity = undefined
  if (tabId !== undefined) {
    await chrome.alarms.clear(`fluxlock-otp:${tabId}`)
    if (!(await watch.metadata(tabId).catch(() => undefined))) await chrome.action.setBadgeText({ tabId, text: '' }).catch(() => {})
  }
}

chrome.alarms.onAlarm.addListener((alarm: { name: string }) => {
  if (!alarm.name.startsWith('fluxlock-otp:')) return
  const tabId = Number(alarm.name.slice('fluxlock-otp:'.length))
  if (!Number.isInteger(tabId) || tabId < 0) return
  enqueue(async () => {
    if (totpContinuity?.tabId === tabId && Date.now() >= totpContinuity.expiresAt) totpContinuity = undefined
    if (otpBadgeTab === tabId) otpBadgeTab = undefined
    if (!(await watch.metadata(tabId).catch(() => undefined))) await chrome.action.setBadgeText({ tabId, text: '' }).catch(() => {})
  })
})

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

async function activeTab(boundTabId?: number) {
  let [tab] = await chrome.tabs.query({active:true,lastFocusedWindow:true})
  // The toolbar popup or native authentication window can temporarily own focus.
  // Ask the browser for its last normal window before considering a bound tab.
  if (!tab && typeof chrome.windows?.getLastFocused === 'function') {
    const window = await chrome.windows.getLastFocused({windowTypes:['normal']}).catch(() => undefined)
    if (typeof window?.id === 'number') [tab] = await chrome.tabs.query({active:true,windowId:window.id})
  }
  if (boundTabId !== undefined) {
    if (tab && tab.id !== boundTabId) throw new Error('Le document a changé')
    tab = await chrome.tabs.get(boundTabId)
  }
  if (!tab || !tab.active || typeof tab.id !== 'number' || tab.incognito) throw new Error('Ouvrez un onglet hors navigation privée')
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
    await rememberHistory(destination.origin,'',password,'generated').catch(()=>{})
    state = 'generated'
    return { ...snapshot(destination.origin, destination.tab_id), origin: destination.origin }
  } finally {
    payload.password = ''
    password = ''
  }
}

async function offerPagePasskey(message: Record<string, unknown>, sender: PagePasskeySender, respond: (value: unknown) => void) {
  const id = message.id
  const mode = message.mode
  const options = message.options
  if (channel || pagePasskey || cardCopySession || sender.id !== chrome.runtime.id || sender.frameId !== 0
      || typeof sender.documentId !== 'string' || sender.documentId.length > 128 || !sender.documentId
      || !Number.isInteger(sender.tab?.id) || sender.documentLifecycle && sender.documentLifecycle !== 'active' || sender.tab?.incognito
      || typeof id !== 'string' || !/^[0-9a-f-]{36}$/u.test(id) || (mode !== 'get' && mode !== 'create')
      || typeof options !== 'string' || options.length > 16384 || typeof message.conditional !== 'boolean') {
    respond({ fallback: true }); return
  }
  const destination = await getTarget(true,sender.tab?.id)
  if (destination.tab_id !== sender.tab?.id || destination.document_id !== sender.documentId
      || sender.origin !== destination.origin || !destination.origin.startsWith('https://')) {
    respond({ fallback: true }); return
  }
  const manual = !!manualPasskeyTarget && manualPasskeyTarget.tab_id===destination.tab_id
    && manualPasskeyTarget.document_id===destination.document_id && manualPasskeyTarget.origin===destination.origin
  if (!manual && !await automaticAllowed(destination.origin)) {respond({fallback:true});return}
  const parsed = JSON.parse(options)
  const hostname = new URL(destination.origin).hostname
  const requestedRp = mode === 'get' ? parsed.rpId : parsed.rp?.id
  if (requestedRp !== undefined && (typeof requestedRp !== 'string' || !requestedRp || /[\s/:@\\?#%]/u.test(requestedRp))) {
    respond({ fallback: true }); return
  }
  const rp = requestedRp === undefined ? hostname : new URL('https://' + requestedRp).hostname
  if (rp !== hostname && !hostname.endsWith('.' + rp)) { respond({ fallback: true }); return }
  const hints = await passkeyHints()
  // Require previously established support to avoid probing older relays that
  // start the application before reading the launch policy.
  if (!hints && !manual) { respond({ fallback: true }); return }
  const knownRp=hints?.rps.includes(rp) === true
  const knownLogin=mode==='create' && (await loginHints().catch(()=>[])).some(item=>item.origin===destination.origin)
  // An arbitrary page may never wake a legacy relay. Only previously verified
  // RP/origin metadata can justify a native availability query.
  if (!knownRp && !knownLogin && !manual) {respond({fallback:true});return}
  const now = Date.now()
  for (const [key, expires] of recentPageRequests) if (expires <= now) recentPageRequests.delete(key)
  const document = destination.tab_id + '/' + destination.document_id
  if (!manual && (recentPageRequests.has(document) || recentPageRequests.size >= 64 || now - lastPageProbe < 2000)) { respond({ fallback: true }); return }
  recentPageRequests.set(document, now + 30000)
  lastPageProbe = now
  const pending: PagePasskey = { id, mode, options, conditional: message.conditional, manual, target: destination, accepted: false, canceled: false, respond }
  pagePasskey = pending
  manualPasskeyTarget = undefined
  target = destination
  flowMode = 'passkey'
  state = 'connecting'
  channel = new Channel()
  try {
    // Cached encrypted metadata is only a launch hint, never authorization.
    // An existing RP may launch the app; a cached login that requests its
    // first passkey can only query the running host.
    await channel.open(!knownRp && !manual)
    if (pending.canceled || channel.welcome.state !== 'connected' || !hasCapability(channel, 'page_passkey_v1')) throw new Error('Passkey indisponible')
    const result = await channel.request({ op: 'passkey_availability', target, mode, options_json: options, ...(manual?{manual:true}:{}) })
    if (pending.canceled || result.state !== 'passkey_availability' || result.available !== true) throw new Error('Passkey indisponible')
    await verifyPasskeyTarget()
    state = 'passkey_offer'
    expire(45000)
    await chrome.action?.setBadgeText?.({ tabId: destination.tab_id, text: 'P' })
    if (!pending.conditional && typeof chrome.action?.openPopup === 'function') {
      automaticProposalPopup = { tabId: destination.tab_id, expires: Date.now() + 10000 }
      const tab=await chrome.tabs.get(destination.tab_id)
      void chrome.action.openPopup({windowId:tab.windowId}).catch(() => {})
    }
  } catch {
    recentPageRequests.delete(document)
    purge()
    state = 'idle'
  }
}

async function acceptPagePasskey(allowBiometric = true) {
  const pending = pagePasskey
  if (!pending || pending.canceled || !channel || state !== 'passkey_offer') throw new Error('Demande Passkey expirée')
  await verifyPasskeyTarget()
  pending.accepted = true
  // Tell the original document that the user chose FluxLock. For conditional
  // mediation this also aborts the concurrent native suggestion.
  const acknowledged = await chrome.tabs.sendMessage(pending.target.tab_id, { op: 'passkey_accepted', id: pending.id }, { documentId: pending.target.document_id })
  if (acknowledged?.ok !== true || pending.canceled) throw new Error('Document Passkey indisponible')
  await beginPasskey({ mode: pending.mode, requestDetailsJson: pending.options } as ProxyRequest, true, allowBiometric)
  return snapshot()
}

async function deliverPasskey(credential: unknown, mode: 'get' | 'create') {
  if (!pagePasskey) return proxy.deliver(credential, mode)
  if (!pagePasskey.accepted || pagePasskey.canceled || pagePasskey.mode !== mode) throw new Error('Demande Passkey annulée')
  finishPagePasskey({ credential })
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
  if (hasCapability(channel,'page_passkey_v1') && target.origin.startsWith('https://')) {
    manualPasskeyTarget=target
    channel.close();channel=undefined
    state='passkey_armed'
    expire(60000)
    return snapshot()
  }
  await proxy.arm(target.origin)
  state = 'passkey_armed'
  expire(60000)
  return snapshot()
}

async function verifyPasskeyTarget(requireActive = true) {
  if (!target || pagePasskey?.canceled) throw new Error('Demande absente')
  const tab = await chrome.tabs.get(target.tab_id)
  if ((requireActive && !tab.active) || passkeyOrigin(tab.url || '') !== target.origin) throw new Error('Le site a changé')
  const results = await chrome.scripting.executeScript({
    target: { tabId: target.tab_id, documentIds: [target.document_id] },
    world: 'ISOLATED',
    func: () => location.origin,
  })
  if (pagePasskey?.canceled || results?.[0]?.documentId !== target.document_id || results[0].result !== target.origin) throw new Error('Document différent')
}

async function beginPasskey(request: ProxyRequest, page = false, allowBiometric = true) {
  if (!channel || !target || state !== (page ? 'passkey_offer' : 'passkey_armed')) throw new Error('Session Passkey expirée')
  await verifyPasskeyTarget()
  const response = await channel.request({
    op: 'begin_passkey',
    target,
    mode: request.mode,
    options_json: request.requestDetailsJson,
    ...(page ? { page: true, ...(pagePasskey?.manual ? {manual:true} : {}) } : {}),
    ...(await authenticationOptions(channel, allowBiometric)),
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
  // Validate the destination document BEFORE consuming or committing anything.
  await verifyPasskeyTarget(false)
  const response = await channel.request({ op: 'complete_passkey', request_id: requestId, target })
  if (response.state !== 'passkey_once' || response.request_id !== requestId || response.mode !== 'create' || !response.credential) {
    throw new Error('Réponse WebAuthn invalide')
  }
  await verifyPasskeyTarget(false)
  const ack = await channel.request({ op: 'commit_passkey', request_id: requestId, target })
  if (ack.state !== 'passkey_committed') throw new Error('Enregistrement local non confirmé. Vérifiez le compte du site.')
  if (typeof ack.rp_id === 'string') {
    const hints = await passkeyHints().catch(() => undefined)
    if (hints) await rememberPasskeyHints([...new Set([...hints.rps, ack.rp_id])]).catch(() => {})
  }
  await verifyPasskeyTarget(false)
  await deliverPasskey(response.credential, 'create')
  const originDone = target.origin
  purge()
  state = 'passkey_created'
  return snapshot(originDone)
}

async function inspectActiveTab(): Promise<{ origin?: string; tabId?: number; detected: DetectedContext }> {
  try {
    const tab = await activeTab(target?.tab_id ?? totpContinuity?.tabId ?? automaticProposalPopup?.tabId)
    if (typeof tab.url !== 'string') return { detected: 'none' }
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
  if (response.state === 'auth_required' && typeof response.biometric_fallback_error === 'string' && response.biometric_fallback_error) {
    biometricFallbackError = response.biometric_fallback_error
    biometricRequest = false
    tryReopenExtensionUi(true)
  }
  if (state === 'pairing' && response.state === 'paired') {
    await channel.rememberPeer()
    purge()
    state = 'paired'
    // Refresh capability and known RP hints after the initial confirmed pair.
    const probe = new Channel()
    try { await probe.open(false, true) } catch { /* Pairing is already durable. */ } finally { probe.close() }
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
    if (flowMode === 'history') {
      const view=await authorizeHistory()
      tryReopenExtensionUi()
      return view
    }
    state = 'ready'
    expire(30000)
    const listed = await list(0, true)
    // If multiple accounts/passkeys require manual choice after Touch ID closed
    // the popup, reopen the extension UI even during a biometric flow.
    tryReopenExtensionUi(listed.state === 'ready' && listed.total > 1)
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
    await verifyTotpDestination()
  } else if (flowMode === 'profile') {
    await verifyProfileTarget()
  } else if (mappingMode || mappingFallback) {
    mappingFields = await verifyMappingDocument()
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
    const allowedKeys = Object.keys(e || {}).every((k) => ['handle', 'username', 'has_totp', 'related_origin', 'entry_ref'].includes(k))
    if (!e || !allowedKeys || !/^[0-9a-f]{64}$/u.test(e.handle) || typeof e.username !== 'string' || e.username.length > 1024) {
      throw new Error('Compte refusé')
    }
    return {
      handle: e.handle,
      username: e.username,
      ...(e.has_totp === true ? { has_totp: true } : {}),
      ...(typeof e.entry_ref === 'string' && /^[0-9a-f]{64}$/u.test(e.entry_ref) ? {entry_ref:e.entry_ref} : {}),
      ...(typeof e.related_origin === 'string' && e.related_origin.length <= 512 ? { related_origin: e.related_origin } : {}),
    }
  })
  total = response.total
  if (flowMode === 'login' && offset === 0 && hasCapability(channel, 'login_hints_v1')) await rememberLoginHints(response.login_hints).catch(() => {})
  if (!total) {
    await cancel()
    state = 'empty'
    return snapshot()
  }
  if (!mappingMode && allowAutoSingle && (flowMode === 'totp' || flowMode === 'passkey' || flowMode === 'profile' || flowMode === 'login' && !!preselectedLogin) && offset === 0 && total === 1 && entries.length === 1 && !entries[0].related_origin) {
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
  const current = await getTarget().catch(() => undefined)
  if (!current || current.tab_id !== cardCopySession.target.tab_id || current.origin !== cardCopySession.target.origin || current.document_id !== cardCopySession.target.document_id) {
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
      await verifyPasskeyTarget(false)
      const response = await channel.request({ op: 'select_passkey', request_id: requestId, handle, target: destination })
      if (response.state !== 'passkey_once' || response.request_id !== requestId || response.mode !== 'get' || !response.credential) {
        throw new Error('Réponse WebAuthn invalide')
      }
      await verifyPasskeyTarget(false)
      await deliverPasskey(response.credential, 'get')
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
      await verifyTotpDestination()
      totpResp = await channel.request({
        op: 'select_and_fill_totp',
        request_id: requestId,
        handle,
        target: destination,
        copy_only: totpCopyOnly,
        ...(allowRelated ? { allow_related: true } : {}),
      })
      if (totpCopyOnly) {
        if (totpResp.state !== 'totp_copied') throw new Error('Copie 2FA refusée')
        await clearOtpSuggestion()
        state = 'totp_copied'
      } else {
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
        await clearOtpSuggestion()
        state = 'totp_filled'
      }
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

  if (mappingMode) throw new Error('Confirmez l’association des champs')
  if (candidate.entry_ref && !candidate.related_origin) {
    const matches: {rule:MappingRule;token:string}[] = []
    for (const rule of await accountMappings(destination.origin,candidate.entry_ref).catch(()=>[])) {
      try { matches.push({rule,token:await prepareMapping(rule)}) } catch { /* A different login step or a changed form. */ }
    }
    if (matches.length > 1) throw new Error('Plusieurs associations correspondent à ce formulaire')
    if (matches.length === 1) {
      activeMapping = matches[0].rule
      // A failed probe can have replaced the guard, therefore establish the
      // selected mapping again immediately before requesting the secret.
      formToken = await prepareMapping(activeMapping)
    }
  }
  if (mappingFallback && !activeMapping) throw new Error('Associez manuellement les champs de ce formulaire')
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
          documentId: destination.document_id,
          username: candidate.username,
          expiresAt: Date.now() + 45000,
        }
      }
    }
    await verifyTarget()
    const credentials = {
      username: String(response.username),
      ...(typeof response.password === 'string' ? { password: response.password } : {}),
      autoSubmit: true,
    }
    try {
      const results = await chrome.scripting.executeScript({
        target: { tabId: destination.tab_id, documentIds: [destination.document_id] },
        world: 'ISOLATED',
        func: documentAction,
        args: activeMapping ? [destination.origin,'mapped_login',credentials,formToken,null,activeMapping] : [destination.origin, 'login', credentials, formToken],
      })
      if (results?.[0]?.documentId !== destination.document_id || !results[0].result?.filled) {
        throw new Error('Le document n’a pas été rempli')
      }
      void chrome.tabs?.sendMessage?.(destination.tab_id, { op: 'login_inline_close' }, { documentId: destination.document_id })?.catch?.(() => {})
    } finally {
      credentials.username = ''
      credentials.password = undefined
    }
    state = 'filled'
    if (totpContinuity?.documentId === destination.document_id) {
      void chrome.scripting.executeScript({ target: { tabId: destination.tab_id, documentIds: [destination.document_id] }, world: 'ISOLATED', files: ['otp-observer.js'] }).catch(() => {})
    }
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
    case 'accept_login_offer':
      return acceptLoginOffer(String(message.handle), message.biometric !== false)
    case 'start_mapping':
      return start(message.biometric !== false, undefined, true)
    case 'start_history':
      return startHistory(message.biometric !== false)
    case 'reveal_history':
      return revealHistory(String(message.id))
    case 'select_mapping_account':
      return chooseMappingAccount(String(message.handle))
    case 'save_mapping':
      return commitMapping(message.username, message.password)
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
      return useTotpSuggestion(false)
    case 'copy_totp_continuity':
      return useTotpSuggestion(true)
    case 'start_profile':
      return startProfile(message.biometric !== false)
    case 'start_passkey':
      return startPasskey()
    case 'accept_passkey_offer':
      return acceptPagePasskey(message.biometric !== false)
    case 'decline_passkey_offer':
      if (!pagePasskey || state !== 'passkey_offer') throw new Error('Demande expirée')
      await cancel()
      return snapshot()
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
    case 'set_automatic': {
      const actual=await getTarget()
      await setAutomaticAllowed(actual.origin,message.enabled===true)
      if (message.enabled!==true) {if(pagePasskey || loginOffer) await cancel();await clearOtpSuggestion()}
      return snapshot(actual.origin,actual.tab_id)
    }
    case 'disable_watch': {
      await watch.disable(canonicalOrigin((await activeTab()).url || ''))
      return snapshot()
    }
    case 'wake': {
      const automatic = automaticProposalPopup
      automaticProposalPopup = undefined
      if (automatic && Date.now() < automatic.expires && (await activeTab().catch(() => undefined))?.id === automatic.tabId) return status()
      if (channel || loginOffer || manualPasskeyTarget) return status()
      const probe = new Channel()
      try {
        await probe.open(false, true)
        if (probe.welcome.state === 'pairing') {
          channel = probe
          fingerprint = probe.fingerprint
          state = 'pairing'
          expire(60000)
        }
        return status()
      } finally {
        if (channel !== probe) probe.close()
      }
    }
    case 'status':
      return status()
    case 'list':
      if (state === 'login_offer' && loginOffer) {
        const offset = Number(message.offset)
        if (!Number.isInteger(offset) || offset < 0 || offset >= loginOffer.choices.length) throw new Error('Pagination invalide')
        loginOffer.offset = offset
        return snapshot()
      }
      return list(Number(message.offset), false)
    case 'fill':
      return fill(String(message.handle), message.allowRelated === true, message.authorizeOrigin === true)
    case 'pair_confirm':
      if (!channel || state !== 'pairing') throw new Error('Appairage absent')
      // Persist the explicitly compared peer before the native registry can commit.
      await channel.rememberPeer()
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
      await clearOtpSuggestion()
      await watch.clear().catch(() => {})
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

async function inlineLoginHints(sender: PagePasskeySender) {
  if (sender.id !== chrome.runtime.id || sender.frameId !== 0 || !sender.documentId
      || sender.tab?.incognito || (sender.documentLifecycle && sender.documentLifecycle !== 'active')) {
    return { ok: false, choices: [] }
  }
  const actual = await getTarget(false, sender.tab?.id)
  if (actual.tab_id !== sender.tab?.id || actual.document_id !== sender.documentId || actual.origin !== sender.origin) {
    return { ok: false, choices: [] }
  }
  if (!await automaticAllowed(actual.origin)) return { ok: true, origin: actual.origin, choices: [] }
  const choices = (await loginHints())
    .filter(hint => hint.origin === actual.origin && canonicalOrigin(hint.origin) === actual.origin)
    .slice(0, 10)
    .map(({ handle, label, has_totp }) => ({ handle, label, has_totp }))
  return { ok: true, origin: actual.origin, choices }
}

async function selectInlineLogin(sender: PagePasskeySender, handle: unknown, allowBiometric = true) {
  if (typeof handle !== 'string' || !/^[0-9a-f]{64}$/u.test(handle)) throw new Error('Compte invalide')
  if (sender.id !== chrome.runtime.id || sender.frameId !== 0 || !sender.documentId
      || sender.tab?.incognito || (sender.documentLifecycle && sender.documentLifecycle !== 'active')) {
    throw new Error('Source refusée')
  }
  const actual = await getTarget(false, sender.tab?.id)
  if (actual.tab_id !== sender.tab?.id || actual.document_id !== sender.documentId || actual.origin !== sender.origin) {
    throw new Error('Le document a changé')
  }
  const all = (await loginHints()).filter(hint => hint.origin === actual.origin && canonicalOrigin(hint.origin) === actual.origin)
  const choice = all.find(item => item.handle === handle)
  if (!choice) throw new Error('Compte indisponible')
  const prepared = await chrome.scripting.executeScript({
    target: { tabId: actual.tab_id, documentIds: [actual.document_id] },
    world: 'ISOLATED',
    func: documentAction,
    args: [actual.origin, 'login'],
  })
  const result = prepared?.[0]
  if (result?.documentId !== actual.document_id || !['username', 'password'].includes(result.result?.mode) || !/^[0-9a-f]{64}$/u.test(result.result?.formToken || '')) {
    throw new Error('Formulaire incompatible — ouvrez l’extension FluXlock pour associer les champs')
  }
  if (all.filter(item => item.label === choice.label).length > 1) {
    return start(allowBiometric)
  }
  return start(allowBiometric, { target: actual, token: result.result.formToken, choice })
}

chrome.runtime.onMessage.addListener((message: unknown, sender: { id?: string; url?: string; tab?: unknown }, respond: (value: unknown) => void) => {
  const op = message && typeof message === 'object' && !Array.isArray(message) ? (message as Record<string, unknown>).op : undefined
  if (sender.tab && op === 'login_inline_probe') {
    enqueue(async () => { try { respond(await inlineLoginHints(sender as PagePasskeySender)) } catch { respond({ ok: false, choices: [] }) } })
    return true
  }
  if (sender.tab && op === 'login_inline_select') {
    const m = message as Record<string, unknown>
    enqueue(async () => {
      try {
        const view = await selectInlineLogin(sender as PagePasskeySender, m.handle, m.biometric !== false)
        respond({ ok: true, state: view.state, biometricRequest: view.biometricRequest })
      } catch (e) {
        respond({ ok: false, error: e instanceof Error ? e.message : 'Demande refusée' })
      }
    })
    return true
  }
  if (sender.tab && op === 'login_inline_open_popup') {
    const src = sender as PagePasskeySender
    enqueue(async () => {
      try {
        if (src.id !== chrome.runtime.id || src.frameId !== 0 || !src.documentId || src.tab?.incognito) { respond({ ok: false }); return }
        if (typeof chrome.action?.openPopup === 'function' && typeof src.tab?.id === 'number') {
          const tab = await chrome.tabs.get(src.tab.id)
          await chrome.action.openPopup({ windowId: tab.windowId }).catch(() => {})
        }
        respond({ ok: true })
      } catch { respond({ ok: false }) }
    })
    return true
  }
  if (sender.tab && op === 'login_focused') {
    enqueue(async () => { try { await showLoginOffer(sender as PagePasskeySender); respond({ok:true}) } catch { respond({ok:false}) } })
    return true
  }
  if (sender.tab && op === 'page_passkey') {
    enqueue(async () => {
      try { await offerPagePasskey(message as Record<string, unknown>, sender as PagePasskeySender, respond) }
      catch { respond({ fallback: true }) }
    })
    return true
  }
  if (sender.tab && op === 'page_passkey_cancel') {
    const source = sender as PagePasskeySender
    const matches = (pending: PagePasskey | undefined) => pending && source.id === chrome.runtime.id && source.frameId === 0
        && source.documentId === pending.target.document_id && source.origin === pending.target.origin
        && source.tab?.id === pending.target.tab_id && (message as Record<string, unknown>).id === pending.id
    if (pagePasskey && matches(pagePasskey)) pagePasskey.canceled = true
    enqueue(async () => { if (matches(pagePasskey)) await cancel() })
    respond({ ok: true })
    return false
  }
  if (sender.tab && op === 'otp_detected') {
    enqueue(async () => { try { await showTotpProposal(sender as never); respond({ ok: true }) } catch { respond({ ok: false }) } })
    return true
  }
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
        void showSaveProposal(sender as never).catch(() => {})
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
      let automaticEnabled = false
      try {
        if (tab) {watchOrigin = canonicalOrigin(tab.url || '');automaticEnabled=await automaticAllowed(watchOrigin)}
      } catch {
        /* non-HTTPS */
      }
      respond({ ok: true, ...view, watchEnabled, watchOrigin, automaticEnabled, pendingSave: tab ? await watch.metadata(tab.id).catch(() => undefined) : undefined })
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
    if (state === 'history_ready') { purge(); state='idle'; return }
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

function documentGone(id: number) {
  if (pagePasskey?.target.tab_id === id) pagePasskey.canceled = true
  if (totpContinuity?.tabId === id || otpBadgeTab === id) enqueue(async () => { if (totpContinuity?.tabId === id || otpBadgeTab === id) await clearOtpSuggestion() })
  if (cardCopySession?.target.tab_id === id) {
    enqueue(async () => { if (cardCopySession?.target.tab_id === id) await endCardCopy() })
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
  documentGone(id)
})
chrome.tabs.onRemoved.addListener((id: number) => enqueue(async () => watch.discard(id)))
chrome.tabs.onUpdated.addListener((id: number, info: { url?: string; status?: string }) => {
  if (info.url || info.status === 'loading') documentGone(id)
})
