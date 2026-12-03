import test from 'node:test'
import assert from 'node:assert/strict'
import { Channel } from '../dist/channel.js'
import { memoryApis } from './chrome-memory.mjs'

const memory = memoryApis()
let listener, connectListener, documentId = 'doc-one', nativeAuthenticated = false, nativeCalls = [], inserted = [], connections = 0
let biometricAvailable = false
let cardCompatible = true, cardIframeMode = false, saveReviewSupported = true, v2Capabilities = false, nativeMode = 'login', captureReference
let candidateEntries = [
  { handle: '1'.repeat(64), username: 'one@example.test' },
  { handle: '2'.repeat(64), username: 'two@example.test' },
]
const extensionId = 'a'.repeat(32), origin = 'https://login.example.test'

globalThis.chrome = {
  storage: memory.storage,
  permissions: memory.permissions,
  alarms: memory.alarmApi,
  action: { ...memory.action, openPopup: async () => {} },
  runtime: {
    id: extensionId,
    getURL: (p) => `chrome-extension://${extensionId}/${p}`,
    onMessage: { addListener: (fn) => { listener = fn } },
    onConnect: { addListener: (fn) => { connectListener = fn } },
    onInstalled: { addListener() {} },
  },
  tabs: {
    query: async () => [{ id: 1, active: true, url: origin }],
    get: async () => ({ id: 1, active: true, url: origin }),
    sendMessage: async () => ({}),
    onRemoved: { addListener() {} },
    onUpdated: { addListener() {} },
  },
  scripting: {
    ...memory.scriptApi,
    executeScript: async (args) => {
      if (args.target.documentIds && args.target.documentIds[0] !== documentId) return []
      if (!args.args) return [{ frameId: 0, documentId, result: { origin, secure: true } }]
      if (args.args[1] === 'inspect') return [{ documentId, result: { mode: 'inspect', detected: 'login' } }]
      if (args.args[1] === 'capture') {
        captureReference = { username: 'typed@example.test', password: 'SYNTHETIC_TYPED_SAVE' }
        return [{ documentId, result: captureReference }]
      }
      if (args.args[1] === 'card') {
        if (!cardCompatible) throw new Error('Changed payment form')
        if (!args.args[2] && cardIframeMode) return [{ documentId, result: { mode: 'card_iframe' } }]
      }
      if (args.args[2]) {
        inserted.push(structuredClone(args.args[2]))
        return [{ documentId, result: { filled: true } }]
      }
      const modeMap = { card: 'card', totp: 'totp', profile: 'profile', generate: 'generate', login: 'password' }
      return [{ documentId, result: { mode: modeMap[args.args[1]] || 'password', formToken: 'f'.repeat(64), generationLength: 32 } }]
    },
  },
}

Channel.prototype.open = async function () {
  connections++
  const caps = saveReviewSupported
    ? v2Capabilities
      ? ['save_review_v1', 'save_review_v2', 'biometric_v1', 'browser_info_v1', 'totp_v1', 'card_copy_v1', 'profiles_v1', 'related_origins_v1']
      : ['save_review_v1']
    : []
  this.welcome = { state: 'connected', capabilities: caps, biometric_available: biometricAvailable }
  this.fingerprint = 'test'
}
Channel.prototype.request = async function (message) {
  nativeCalls.push(structuredClone(message))
  switch (message.op) {
    case 'begin_fill':
      nativeMode = 'login'
      return { state: 'auth_required', request_id: 'native-request' }
    case 'begin_card_fill':
      nativeMode = 'card'
      return { state: 'auth_required', request_id: 'native-request' }
    case 'begin_totp_fill':
      nativeMode = 'totp'
      return { state: 'auth_required', request_id: 'native-request' }
    case 'begin_profile_fill':
      nativeMode = 'profile'
      return { state: 'auth_required', request_id: 'native-request' }
    case 'propose_save':
      nativeMode = 'save'
      return { state: 'auth_required', request_id: 'native-request' }
    case 'status':
      return { state: nativeAuthenticated ? (nativeMode === 'save' ? 'save_review' : 'ready') : 'auth_required' }
    case 'list_card_candidates':
    case 'list_totp_candidates':
    case 'list_profile_candidates':
    case 'list_candidates':
      assert.ok(nativeAuthenticated)
      return { state: 'ready', entries: structuredClone(candidateEntries), total: candidateEntries.length }
    case 'list_save_candidates':
      assert.ok(nativeAuthenticated)
      return {
        state: 'save_review',
        username: 'typed@example.test',
        entries: [{ handle: '9'.repeat(64), title: 'Existing Login', hint: 'typed@example.test · mis à jour' }],
        total: 1,
      }
    case 'commit_save':
      assert.ok(nativeAuthenticated)
      return { state: 'saved', request_id: 'native-request' }
    case 'select_and_fill':
      assert.ok(nativeAuthenticated)
      return {
        state: 'fill_once',
        request_id: 'native-request',
        username: candidateEntries.find((c) => c.handle === message.handle)?.username || 'two@example.test',
        password: 'ONLY_SELECTED_SECRET',
        totp_available: v2Capabilities,
      }
    case 'consume_totp_continuity':
      return message.copy_only ? { state: 'totp_copied' } : { state: 'fill_totp_once', code: '654321' }
    case 'select_and_fill_card':
      assert.ok(nativeAuthenticated)
      return {
        state: 'fill_card_once',
        request_id: 'native-request',
        cardholder_name: 'SYNTHETIC HOLDER',
        card_number: '4111111111111111',
        cvv: '123',
        exp_month: '12',
        exp_year: '2030',
      }
    case 'start_card_copy_session':
      assert.ok(nativeAuthenticated)
      return { state: 'card_copy_ready', lease_id: '7'.repeat(64), label: 'Visa •••• 1111', has_cvv: true, ttl_seconds: 45 }
    case 'copy_card_field':
      assert.equal(message.lease_id, '7'.repeat(64))
      return { state: 'card_field_copied', field: message.field, ttl_seconds: 15 }
    case 'end_card_copy_session':
      assert.equal(message.lease_id, '7'.repeat(64))
      return { state: 'card_copy_ended' }
    case 'select_and_fill_profile':
      assert.ok(nativeAuthenticated)
      return {
        state: 'fill_profile_once',
        full_name: 'Marie Curie',
        given_name: 'Marie',
        family_name: 'Curie',
        organization: 'Institut',
        email: 'marie@example.test',
        phone: '+33102030405',
        street_address: '1 rue Pierre Curie',
        postal_code: '75005',
        city: 'Paris',
        region: 'IDF',
        country: 'FR',
      }
    case 'cancel':
      return { state: 'cancelled' }
    default:
      throw new Error(`Unknown request: ${message.op}`)
  }
}

await import('../dist/worker.js')
const sender = { id: extensionId, url: chrome.runtime.getURL('popup.html') }
const sidepanelSender = { id: extensionId, url: chrome.runtime.getURL('popup.html?context=sidepanel') }
const call = (message, customSender = sender) => new Promise((resolve) => listener(message, customSender, resolve))

test('opening the popup previews the site without opening a native channel or querying credentials', async () => {
  const preview = await call({ op: 'status' })
  assert.equal(preview.state, 'idle')
  assert.equal(preview.origin, origin)
  assert.deepEqual(preview.entries, [])
  assert.equal(connections, 0)
  assert.deepEqual(nativeCalls, [])
  const sidePreview = await call({ op: 'status' }, sidepanelSender)
  assert.equal(sidePreview.ok, true)
})

test('popup receives no password, then only its explicit selection is injected', async () => {
  await call({ op: 'start' })
  const before = await call({ op: 'status' })
  assert.equal(before.state, 'auth_required')
  assert.deepEqual(before.entries, [])
  assert.equal(nativeCalls.filter((c) => c.op === 'list_candidates').length, 0)
  nativeAuthenticated = true
  const list = await call({ op: 'status' })
  assert.equal(list.entries.length, 2)
  assert.ok(!JSON.stringify(list).includes('password'))
  const result = await call({ op: 'fill', handle: '2'.repeat(64) })
  assert.equal(result.state, 'filled')
  assert.ok(!JSON.stringify(result).includes('SECRET'))
  assert.deepEqual(inserted, [{ username: 'two@example.test', password: 'ONLY_SELECTED_SECRET' }])
  assert.equal(nativeCalls.filter((c) => c.op === 'select_and_fill').length, 1)
  assert.equal((await call({ op: 'fill', handle: '1'.repeat(64) })).ok, false)
  assert.equal(nativeCalls.filter((c) => c.op === 'select_and_fill').length, 1)
})

test('a navigation between listing and selection prevents retrieving any password', async () => {
  nativeCalls = []
  inserted = []
  nativeAuthenticated = false
  await call({ op: 'start' })
  nativeAuthenticated = true
  await call({ op: 'status' })
  documentId = 'doc-two'
  const result = await call({ op: 'fill', handle: '1'.repeat(64) })
  assert.equal(result.ok, false)
  assert.equal(inserted.length, 0)
  assert.equal(nativeCalls.filter((c) => c.op === 'select_and_fill').length, 0)
  documentId = 'doc-one'
})

test('site/content scripts cannot call privileged worker operations or declare auth success', async () => {
  assert.equal(listener({ op: 'start' }, { id: extensionId, tab: { id: 1 }, url: origin }, () => assert.fail()), false)
  assert.equal(listener({ op: 'start' }, { id: 'b'.repeat(32), url: chrome.runtime.getURL('popup.html') }, () => assert.fail()), false)
  assert.equal((await call({ op: 'authenticated', authenticated: true })).ok, false)
})

test('popup closure preserves native authentication but cancels a displayed selection', async () => {
  nativeCalls = []
  nativeAuthenticated = false
  let disconnected
  connectListener({ name: 'popup-lifecycle', sender, onDisconnect: { addListener(fn) { disconnected = fn } } })
  await call({ op: 'start' })
  disconnected()
  assert.equal((await call({ op: 'status' })).state, 'auth_required')
  nativeAuthenticated = true
  assert.equal((await call({ op: 'status' })).state, 'ready')
  disconnected()
  assert.equal((await call({ op: 'status' })).state, 'idle')
  assert.equal(nativeCalls.filter((c) => c.op === 'cancel').length, 1)
  assert.equal(nativeCalls.filter((c) => c.op === 'select_and_fill').length, 0)
})

test('card preflight and document revalidation precede every selected-card read', async () => {
  nativeCalls = []
  inserted = []
  cardCompatible = false
  nativeAuthenticated = false
  assert.equal((await call({ op: 'start_card' })).ok, false)
  assert.equal(nativeCalls.length, 0)
  cardCompatible = true
  await call({ op: 'start_card' })
  nativeAuthenticated = true
  await call({ op: 'status' })
  cardCompatible = false
  assert.equal((await call({ op: 'fill', handle: '1'.repeat(64) })).ok, false)
  assert.equal(nativeCalls.filter((c) => c.op === 'select_and_fill_card').length, 0)
  assert.equal(inserted.length, 0)
  cardCompatible = true
})

test('a selected card is inserted once and no PAN or CSC reaches the popup', async () => {
  nativeCalls = []
  inserted = []
  nativeAuthenticated = false
  await call({ op: 'start_card' })
  nativeAuthenticated = true
  await call({ op: 'status' })
  const result = await call({ op: 'fill', handle: '1'.repeat(64) })
  assert.equal(result.state, 'filled')
  assert.equal(inserted.length, 1)
  assert.equal(inserted[0].card.card_number, '4111111111111111')
  assert.ok(!JSON.stringify(result).includes('4111111111111111'))
  assert.ok(!JSON.stringify(result).includes('123'))
  assert.equal((await call({ op: 'fill', handle: '1'.repeat(64) })).ok, false)
})

test('saving rejects a legacy native app before transmitting the typed password', async () => {
  nativeCalls = []
  nativeAuthenticated = false
  saveReviewSupported = false
  const result = await call({ op: 'save_captured' })
  assert.equal(result.ok, false)
  assert.match(result.error, /Mettez à jour/u)
  assert.equal(nativeCalls.filter((c) => c.op === 'propose_save').length, 0)
  assert.equal(captureReference.password, '')
  saveReviewSupported = true
})

test('a save proposal waits for a native record review without listing vault accounts to the popup', async () => {
  nativeCalls = []
  nativeAuthenticated = false
  v2Capabilities = false
  assert.equal((await call({ op: 'save_captured' })).state, 'auth_required')
  assert.equal(captureReference.password, '')
  assert.equal(nativeCalls.filter((c) => c.op === 'propose_save').length, 1)
  nativeAuthenticated = true
  const review = await call({ op: 'status' })
  assert.equal(review.state, 'save_review')
  assert.deepEqual(review.entries, [])
  assert.ok(!JSON.stringify(review).includes('SYNTHETIC_TYPED_SAVE'))
  assert.equal(nativeCalls.filter((c) => c.op === 'list_candidates').length, 0)
  await call({ op: 'cancel' })
})

test('v0.6 single exact-origin match auto-fills in 1 gesture and enables zero-reauth TOTP continuity', async () => {
  nativeCalls = []
  inserted = []
  nativeAuthenticated = false
  v2Capabilities = true
  candidateEntries = [{ handle: '1'.repeat(64), username: 'solo@example.test', has_totp: true }]

  await call({ op: 'start' })
  nativeAuthenticated = true
  const afterAuth = await call({ op: 'status' })
  assert.equal(afterAuth.state, 'filled')
  assert.equal(inserted.length, 1)
  assert.equal(inserted[0].username, 'solo@example.test')
  assert.ok(afterAuth.totpContinuity)
  assert.equal(afterAuth.totpContinuity.username, 'solo@example.test')

  const totpFilled = await call({ op: 'fill_totp_continuity' })
  assert.equal(totpFilled.state, 'totp_filled')
  assert.ok(!JSON.stringify(totpFilled).includes('654321'))
  assert.equal(inserted[1].totp, '654321')
})

test('v0.6 save_review_v2, related origins, profiles and blind iframe card copy stay 100% inside extension', async () => {
  nativeCalls = []
  inserted = []
  nativeAuthenticated = false
  v2Capabilities = true

  // 1. In-extension save review & commit
  await call({ op: 'save_captured' })
  assert.equal(nativeCalls.find((c) => c.op === 'propose_save').in_extension, true)
  nativeAuthenticated = true
  const review = await call({ op: 'status' })
  assert.equal(review.state, 'save_review')
  assert.equal(review.inExtensionSave, true)
  assert.equal(review.saveReview.candidates.length, 1)
  assert.ok(!JSON.stringify(review).includes('SYNTHETIC_TYPED_SAVE'))
  const saved = await call({ op: 'commit_save', selection: '9'.repeat(64), username: 'typed@example.test' })
  assert.equal(saved.state, 'saved')

  // 2. Related origin requires explicit confirmation (never auto-fills silently even when total === 1)
  nativeCalls = []
  inserted = []
  nativeAuthenticated = false
  candidateEntries = [{ handle: '3'.repeat(64), username: 'sub@example.test', related_origin: 'https://www.example.test' }]
  await call({ op: 'start' })
  nativeAuthenticated = true
  const relReady = await call({ op: 'status' })
  assert.equal(relReady.state, 'ready')
  assert.equal(inserted.length, 0)
  assert.equal((await call({ op: 'fill', handle: '3'.repeat(64) })).ok, false)

  await call({ op: 'start' })
  nativeAuthenticated = true
  await call({ op: 'status' })
  const relFilled = await call({ op: 'fill', handle: '3'.repeat(64), allowRelated: true, authorizeOrigin: true })
  assert.equal(relFilled.state, 'filled')
  assert.equal(nativeCalls.find((c) => c.op === 'select_and_fill').authorize_origin, true)

  // 3. Payment iframe triggers blind card copy lease with zero PAN/CVV in worker/popup messages
  nativeCalls = []
  cardIframeMode = true
  nativeAuthenticated = false
  candidateEntries = [{ handle: '4'.repeat(64), username: 'Visa •••• 1111' }]
  await call({ op: 'start_card' })
  nativeAuthenticated = true
  const copyLease = await call({ op: 'status' })
  assert.equal(copyLease.state, 'card_copy')
  assert.equal(copyLease.cardCopy.label, 'Visa •••• 1111')
  assert.ok(!JSON.stringify(copyLease).includes('4111111111111111'))
  const copied = await call({ op: 'copy_card_field', field: 'number' })
  assert.equal(copied.state, 'card_copy')
  assert.equal(copied.cardCopy.lastCopiedField, 'number')
  const ended = await call({ op: 'end_card_copy' })
  assert.equal(ended.state, 'idle')
  cardIframeMode = false

  // 4. Address profile single match auto-fills
  inserted = []
  nativeAuthenticated = false
  candidateEntries = [{ handle: '5'.repeat(64), username: 'Domicile · Paris' }]
  await call({ op: 'start_profile' })
  nativeAuthenticated = true
  const profDone = await call({ op: 'status' })
  assert.equal(profDone.state, 'filled')
  assert.equal(inserted[0].profile.city, 'Paris')
})


test('enrolled biometrics are requested directly, respecting password fallback and the explicit preference', async () => {
  saveReviewSupported = true
  v2Capabilities = true
  biometricAvailable = true
  await chrome.storage.local.remove('preferences')
  for (const scenario of [
    { enrolled: true, message: { op: 'start' }, expected: true },
    { enrolled: true, message: { op: 'start_password' }, expected: false },
    { enrolled: true, message: { op: 'start_smart', biometric: false }, expected: false },
    { enrolled: false, message: { op: 'start' }, expected: false },
  ]) {
    biometricAvailable = scenario.enrolled
    nativeAuthenticated = false
    nativeCalls = []
    const response = await call(scenario.message)
    assert.equal(response.state, 'auth_required')
    const begin = nativeCalls.find(c => c.op === 'begin_fill')
    assert.equal(begin?.biometric === true, scenario.expected)
    await call({ op: 'cancel' })
  }
  biometricAvailable = true
  await chrome.storage.local.set({ preferences: { biometric: false } })
  nativeCalls = []
  await call({ op: 'start' })
  assert.equal(nativeCalls.find(c => c.op === 'begin_fill')?.biometric, undefined)
  await call({ op: 'cancel' })
})
