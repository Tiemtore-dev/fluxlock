import test from 'node:test'
import assert from 'node:assert/strict'
import { Channel } from '../dist/channel.js'
import { memoryApis } from './chrome-memory.mjs'

const memory = memoryApis()
let listener, connectListener, documentId = 'doc-one', nativeAuthenticated = false, nativeCalls = [], inserted = [], connections = 0
let additionalFeatures = false, automaticPasskeys = false, biometricAvailable = false, createRequest, commitFails = false, pairMode = false, pairConfirmed = false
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
  webAuthenticationProxy: {
    onCreateRequest: { addListener(fn) { createRequest = fn } },
    onGetRequest: { addListener() {} }, onRequestCanceled: { addListener() {} }, onIsUvpaaRequest: { addListener() {} },
    async attach() {}, async detach() {},
    async completeCreateRequest(message) { nativeCalls.push({ op: message.error ? 'browser_reject' : 'browser_create' }) },
  },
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
    sendMessage: async () => ({ok:true}),
    onRemoved: { addListener() {} },
    onUpdated: { addListener() {} },
  },
  scripting: {
    ...memory.scriptApi,
    executeScript: async (args) => {
      if (args.target.documentIds && args.target.documentIds[0] !== documentId) return []
      if (args.files) return [{ documentId }]
      if (!args.args) return [{ frameId: 0, documentId, result: args.target.documentIds ? origin : { origin, secure: true } }]
      if (args.args[1] === 'mapping_inspect') return [{documentId,result:{mappingFields:[{key:'user-field',label:'Identifiant atypique',type:'text'},{key:'password-field',label:'Mot de passe atypique',type:'password'}]}}]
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
  if (automaticPasskeys) caps.push('page_passkey_v1')
  if (additionalFeatures) caps.push('login_hints_v1','form_mapping_v1','local_history_v1')
  this.welcome = { state: pairMode ? 'pairing' : 'connected', capabilities: caps, biometric_available: biometricAvailable }
  this.fingerprint = 'test'
}
Channel.prototype.rememberPeer = async function () { nativeCalls.push({ op: 'pin_peer' }) }
Channel.prototype.request = async function (message) {
  nativeCalls.push(structuredClone(message))
  switch (message.op) {
    case 'pair_confirm':
      assert.equal(nativeCalls.at(-2).op, 'pin_peer')
      pairConfirmed = true
      return { state: 'pairing' }
    case 'passkey_availability':
      return {state:'passkey_availability',available:true}
    case 'begin_passkey':
      nativeMode = message.mode === 'get' ? 'passkey_get' : 'passkey'
      return { state: 'auth_required', request_id: 'native-request' }
    case 'select_passkey':
      assert.ok(nativeAuthenticated)
      return {state:'passkey_once',request_id:'native-request',mode:'get',credential:{type:'public-key',id:'synthetic'}}
    case 'complete_passkey':
      assert.ok(nativeAuthenticated)
      return { state: 'passkey_once', request_id: 'native-request', mode: 'create', credential: { type: 'public-key', id: 'synthetic' } }
    case 'commit_passkey':
      assert.ok(nativeAuthenticated)
      if (commitFails) throw new Error('Synthetic commit failure')
      return { state: 'passkey_committed' }
    case 'begin_fill':
      nativeMode = message.history_only ? 'history' : 'login'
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
      return { state: pairMode ? (pairConfirmed ? 'paired' : 'pairing') : nativeAuthenticated ? (nativeMode === 'passkey' ? 'passkey_ready' : nativeMode === 'save' ? 'save_review' : 'ready') : 'auth_required' }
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
    case 'select_and_fill_totp':
      assert.ok(nativeAuthenticated)
      return message.copy_only ? { state: 'totp_copied', request_id: 'native-request' } : { state: 'fill_totp_once', code: '654321' }
    case 'consume_totp_continuity':
      throw new Error('Direct TOTP continuity must never release a secret')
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
    case 'consume_history':
      assert.ok(nativeAuthenticated)
      return {state:'history_authorized',request_id:'native-request'}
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

test('popup wake opens the transport without querying credentials, while status only previews the site', async () => {
  const preview = await call({ op: 'status' })
  assert.equal(preview.state, 'idle')
  assert.equal(preview.origin, origin)
  assert.deepEqual(preview.entries, [])
  assert.equal(connections, 0)
  assert.deepEqual(nativeCalls, [])
  const sidePreview = await call({ op: 'status' }, sidepanelSender)
  assert.equal(sidePreview.ok, true)
  const wake = await call({ op: 'wake' })
  assert.equal(wake.state, 'idle')
  assert.equal(connections, 1)
  assert.deepEqual(nativeCalls, [])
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
  assert.deepEqual(inserted, [{ username: 'two@example.test', password: 'ONLY_SELECTED_SECRET', autoSubmit: true }])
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

test('a single login requires selection and TOTP continuity is restricted to its authenticated document', async () => {
  nativeCalls = []
  inserted = []
  nativeAuthenticated = false
  v2Capabilities = true
  candidateEntries = [{ handle: '1'.repeat(64), username: 'solo@example.test', has_totp: true }]

  await call({ op: 'start' })
  nativeAuthenticated = true
  const afterAuth = await call({ op: 'status' })
  assert.equal(afterAuth.state, 'ready')
  assert.equal(inserted.length, 0)
  const selected = await call({ op: 'fill', handle: '1'.repeat(64) })
  assert.equal(selected.state, 'filled')
  assert.equal(inserted.length, 1)
  assert.equal(inserted[0].username, 'solo@example.test')
  assert.ok(selected.totpContinuity)
  assert.equal(selected.totpContinuity.username, 'solo@example.test')

  nativeAuthenticated = false
  const otpRequest = await call({ op: 'fill_totp_continuity' })
  assert.equal(otpRequest.state, 'auth_required')
  assert.equal(inserted.length, 1)
  assert.equal(nativeCalls.filter(c => c.op === 'select_and_fill_totp').length, 0)
  nativeAuthenticated = true
  const totpFilled = await call({ op: 'status' })
  assert.equal(totpFilled.state, 'totp_filled')
  assert.ok(!JSON.stringify(totpFilled).includes('654321'))
  assert.equal(inserted[1].totp, '654321')
  nativeAuthenticated = false
  await call({ op: 'start' })
  nativeAuthenticated = true
  await call({ op: 'status' })
  await call({ op: 'fill', handle: '1'.repeat(64) })
  documentId = 'other-document'
  const previous = nativeCalls.filter(c => c.op === 'begin_totp_fill').length
  assert.equal((await call({ op: 'fill_totp_continuity' })).ok, false)
  assert.equal(nativeCalls.filter(c => c.op === 'begin_totp_fill').length, previous)
  documentId = 'doc-one'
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
  const cardSelection = await call({ op: 'status' })
  assert.equal(cardSelection.state, 'ready')
  assert.equal(nativeCalls.filter(c => c.op === 'start_card_copy_session').length, 0)
  const copyLease = await call({ op: 'fill', handle: '4'.repeat(64) })
  assert.equal(copyLease.state, 'card_copy')
  assert.equal(copyLease.cardCopy.label, 'Visa •••• 1111')
  assert.ok(!JSON.stringify(copyLease).includes('4111111111111111'))
  const copied = await call({ op: 'copy_card_field', field: 'number' })
  assert.equal(copied.state, 'card_copy')
  assert.equal(copied.cardCopy.lastCopiedField, 'number')
  documentId = 'payment-other-document'
  const before = nativeCalls.filter(c => c.op === 'copy_card_field').length
  assert.equal((await call({ op: 'copy_card_field', field: 'number' })).ok, false)
  assert.equal(nativeCalls.filter(c => c.op === 'copy_card_field').length, before)
  documentId = 'doc-one'
  await call({ op: 'cancel' })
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


test('pairing persists the explicitly compared peer before confirming native registration', async () => {
  await call({ op: 'cancel' })
  pairMode = true; pairConfirmed = false; nativeCalls = []
  assert.equal((await call({ op: 'wake' })).state, 'pairing')
  assert.equal((await call({ op: 'pair_confirm' })).ok, true)
  assert.deepEqual(nativeCalls.slice(-2).map(m => m.op), ['pin_peer', 'pair_confirm'])
  assert.equal((await call({ op: 'status' })).state, 'paired')
  pairMode = false
  assert.equal((await call({ op: 'wake' })).ok, true)
})

test('WebAuthn creation reaches the browser only after native commit succeeds', async () => {
  for (const failure of [false, true]) {
    nativeAuthenticated = false; commitFails = failure; nativeCalls = []
    assert.equal((await call({ op: 'start_passkey' })).state, 'passkey_armed')
    createRequest({ requestId: 7, requestDetailsJson: JSON.stringify({ extensions: { remoteDesktopClientOverride: { origin, sameOriginWithAncestors: true } }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }] }) })
    assert.equal((await call({ op: 'status' })).state, 'auth_required')
    nativeAuthenticated = true
    const result = await call({ op: 'status' })
    assert.equal(result.ok, !failure)
    const ops = nativeCalls.map(m => m.op)
    assert.ok(ops.includes('commit_passkey'))
    if (failure) assert.ok(!ops.includes('browser_create'))
    else assert.ok(ops.indexOf('browser_create') > ops.indexOf('commit_passkey'))
  }
  commitFails = false
})

test('automatic known RP request is bound to an active document and requires explicit consent and fresh authentication', async () => {
  await call({op:'cancel'})
  const oldDb = globalThis.indexedDB
  const key = await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt'])
  const iv = crypto.getRandomValues(new Uint8Array(12)), peer = 'a'.repeat(64)
  const wrapped = await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:new TextEncoder().encode('fluxlock/passkey-hints/v1')},key,new TextEncoder().encode(JSON.stringify({expires:Date.now()+60000,rps:['example.test']})))
  const records = {local:{key,peer},'passkey-hints-v1':{iv,wrapped,peer}}
  globalThis.indexedDB = {open(){const request={result:{close(){},transaction(){return {objectStore(){return {get(name){const value={result:records[name]};queueMicrotask(()=>value.onsuccess());return value}}}}}}};queueMicrotask(()=>request.onsuccess());return request}}
  try {
    automaticPasskeys = true; nativeAuthenticated = false; nativeCalls = []; candidateEntries=[{handle:'1'.repeat(64),username:'Synthetic'}]
    const page = {id:extensionId,origin,frameId:0,documentId,documentLifecycle:'active',tab:{id:1}}
    const request = {op:'page_passkey',id:crypto.randomUUID(),mode:'get',options:JSON.stringify({rpId:'example.test',challenge:'AAAAAAAAAAAAAAAAAAAAAA'}),conditional:false}
    for (const bad of [{...page,frameId:1},{...page,origin:'https://attacker.test'},{...page,documentId:'other'}]) {
      assert.deepEqual(await call(request,bad),{fallback:true})
    }
    assert.deepEqual(nativeCalls,[])
    assert.deepEqual(await call({...request,options:JSON.stringify({rpId:'example.test.evil.test'})},page),{fallback:true})
    assert.deepEqual(nativeCalls,[])
    const pending = call(request,page)
    let view
    for(let i=0;i<50;i++) {
      view=await call({op:'status'})
      if(view.state==='passkey_offer') break
      await new Promise(resolve=>setTimeout(resolve,5))
    }
    assert.equal(view.state,'passkey_offer')
    assert.deepEqual(nativeCalls.map(c=>c.op),['passkey_availability'])
    assert.equal(listener({op:'accept_passkey_offer'},page,()=>{}),false)
    assert.equal((await call({op:'accept_passkey_offer',biometric:false})).state,'auth_required')
    assert.equal((await call({op:'status'})).state,'auth_required')
    assert.ok(!nativeCalls.some(c=>c.op==='select_passkey'))
    nativeAuthenticated=true
    await call({op:'status'})
    assert.deepEqual(await pending,{credential:{type:'public-key',id:'synthetic'}})
    assert.equal(nativeCalls.filter(c=>c.op==='select_passkey').length,1)
  } finally {await call({op:'cancel'});globalThis.indexedDB=oldDb;automaticPasskeys=false}
})

test('clicking a recognized field proposes masked accounts; selection precedes native auth, then only that account fills', async () => {
  const oldDb = globalThis.indexedDB
  const key = await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt'])
  const records={local:{key,peer:'a'.repeat(64)}}
  globalThis.indexedDB={open(){const request={result:{close(){},transaction(){const tx={objectStore(){return {get(name){const result={result:records[name]};queueMicrotask(()=>result.onsuccess());return result},put(value,name){records[name]=value;queueMicrotask(()=>tx.oncomplete())}}}};return tx}}};queueMicrotask(()=>request.onsuccess());return request}}
  try {
    additionalFeatures=true
    await call({op:'cancel'})
    const { rememberLoginHints, rememberHistory, historyPassword, accountMappings } = await import('../dist/identity.js')
    const hint={origin,handle:'8'.repeat(64),label:'sy•••ic@example.test',has_totp:true}
    await rememberLoginHints([hint])
    nativeAuthenticated=false;nativeCalls=[];inserted=[]
    candidateEntries=[{handle:'1'.repeat(64),username:'synthetic@example.test',entry_ref:'9'.repeat(64)}]
    const page={id:extensionId,origin,frameId:0,documentId,documentLifecycle:'active',tab:{id:1}}
    await call({op:'login_focused'},{...page,origin:'https://other.example.test'})
    assert.deepEqual(nativeCalls,[])
    await call({op:'login_focused'},page)
    const offer=await call({op:'status'})
    assert.equal(offer.state,'login_offer')
    assert.equal(offer.entries[0].username,hint.label)
    assert.deepEqual(nativeCalls,[])
    assert.equal((await call({op:'accept_login_offer',handle:hint.handle})).state,'auth_required')
    assert.equal(nativeCalls.find(c=>c.op==='begin_fill').entry_hint,hint.handle)
    assert.equal(nativeCalls.find(c=>c.op==='begin_fill').entry_label,hint.label)
    assert.equal(inserted.length,0)
    nativeAuthenticated=true
    assert.equal((await call({op:'status'})).state,'filled')
    assert.equal(inserted[0].password,'ONLY_SELECTED_SECRET')
    // Map fields under fresh authorization and store only encrypted descriptors.
    nativeAuthenticated=false;nativeCalls=[]
    assert.equal((await call({op:'start_mapping'})).state,'auth_required')
    nativeAuthenticated=true
    assert.equal((await call({op:'status'})).state,'ready')
    assert.equal((await call({op:'select_mapping_account',handle:'1'.repeat(64)})).state,'mapping_edit')
    assert.equal((await call({op:'save_mapping',username:'user-field',password:'password-field'})).state,'mapping_saved')
    assert.deepEqual(await accountMappings(origin,'9'.repeat(64)),[{username:'user-field',password:'password-field'}])
    assert.deepEqual(await accountMappings('https://foreign.example.test','9'.repeat(64)),[])
    assert.ok(!JSON.stringify(records['form-mappings-v1']).includes('user-field'))
    // Local history has its own protected key and must be authorized for this document.
    await rememberHistory(origin,'synthetic','SYNTHETIC_GENERATED_HISTORY','generated')
    assert.ok(!JSON.stringify(records['local-history-v1']).includes('SYNTHETIC_GENERATED_HISTORY'))
    nativeAuthenticated=false
    assert.equal((await call({op:'start_history'})).state,'auth_required')
    assert.equal((await call({op:'status'})).historyItems,undefined)
    nativeAuthenticated=true
    const history=await call({op:'status'})
    assert.equal(history.state,'history_ready')
    assert.ok(history.historyItems.length)
    assert.ok(!JSON.stringify(history).includes('SYNTHETIC_GENERATED_HISTORY'))
    const selected=await call({op:'reveal_history',id:history.historyItems[0].id})
    assert.equal(selected.historySecret,'SYNTHETIC_GENERATED_HISTORY')
    await assert.rejects(()=>historyPassword('https://foreign.example.test',history.historyItems[0].id))
  } finally {await call({op:'cancel'});globalThis.indexedDB=oldDb;additionalFeatures=false}
})

test('inline login dropdown probes masked hints only, rejects foreign/iframe/incognito senders, and selects via fresh auth', async () => {
  const oldDb = globalThis.indexedDB
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
  const records = { local: { key, peer: 'a'.repeat(64) } }
  globalThis.indexedDB = { open() { const request = { result: { close() {}, transaction() { const tx = { objectStore() { return { get(name) { const result = { result: records[name] }; queueMicrotask(() => result.onsuccess()); return result }, put(value, name) { records[name] = value; queueMicrotask(() => tx.oncomplete()) } } } }; return tx } } }; queueMicrotask(() => request.onsuccess()); return request } }
  try {
    additionalFeatures = true
    biometricAvailable = true
    await chrome.storage.local.remove('preferences')
    await call({ op: 'cancel' })
    const { rememberLoginHints } = await import('../dist/identity.js')
    const hint = { origin, handle: '7'.repeat(64), label: 'in•••ne@example.test', has_totp: false }
    await rememberLoginHints([hint])
    nativeAuthenticated = false; nativeCalls = []; inserted = []
    candidateEntries = [{ handle: '1'.repeat(64), username: 'inline@example.test', entry_ref: '9'.repeat(64) }]
    const page = { id: extensionId, origin, frameId: 0, documentId, documentLifecycle: 'active', tab: { id: 1 } }
    for (const bad of [{ ...page, frameId: 1 }, { ...page, origin: 'https://evil.test' }, { ...page, tab: { id: 1, incognito: true } }]) {
      const denied = await call({ op: 'login_inline_probe' }, bad)
      assert.equal(denied.ok, false)
      assert.deepEqual(denied.choices, [])
    }
    const probe = await call({ op: 'login_inline_probe' }, page)
    assert.equal(probe.ok, true)
    assert.deepEqual(probe.choices, [{ handle: hint.handle, label: hint.label, has_totp: false }])
    assert.ok(!JSON.stringify(probe).includes('password'))
    assert.equal(nativeCalls.length, 0)
    const selected = await call({ op: 'login_inline_select', handle: hint.handle }, page)
    assert.equal(selected.ok, true)
    assert.equal(selected.state, 'auth_required')
    assert.equal(nativeCalls.find(c => c.op === 'begin_fill').entry_hint, hint.handle)
    assert.equal(inserted.length, 0)
    nativeAuthenticated = true
    assert.equal((await call({ op: 'status' })).state, 'filled')
    assert.equal(inserted[0].password, 'ONLY_SELECTED_SECRET')
  } finally {
    await call({ op: 'cancel' })
    globalThis.indexedDB = oldDb
    additionalFeatures = false
    biometricAvailable = false
  }
})

test('inline login dropdown closes on fill, and passkeys open only the extension popup without duplicate overlay', async () => {
  const sent = []
  const prevSend = chrome.tabs.sendMessage
  chrome.tabs.sendMessage = async (tabId, message, opts) => { sent.push({ tabId, message, opts }); return { ok: true } }
  const oldDb = globalThis.indexedDB
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
  const iv = crypto.getRandomValues(new Uint8Array(12)), peer = 'a'.repeat(64)
  const wrapped = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode('fluxlock/passkey-hints/v1') }, key, new TextEncoder().encode(JSON.stringify({ expires: Date.now() + 60000, rps: ['example.test'] })))
  const records = { local: { key, peer }, 'passkey-hints-v1': { iv, wrapped, peer } }
  globalThis.indexedDB = { open() { const request = { result: { close() {}, transaction() { return { objectStore() { return { get(name) { const value = { result: records[name] }; queueMicrotask(() => value.onsuccess()); return value } } } } } } }; queueMicrotask(() => request.onsuccess()); return request } }
  const prevDoc = documentId
  documentId = 'doc-single-popup-passkey'
  await new Promise(resolve => setTimeout(resolve, 2100))
  try {
    automaticPasskeys = true; nativeAuthenticated = false; nativeCalls = []; candidateEntries = [{ handle: '1'.repeat(64), username: 'Synthetic' }]
    const page = { id: extensionId, origin, frameId: 0, documentId, documentLifecycle: 'active', tab: { id: 1 } }
    const reqId = crypto.randomUUID()
    const request = { op: 'page_passkey', id: reqId, mode: 'get', options: JSON.stringify({ rpId: 'example.test', challenge: 'AAAAAAAAAAAAAAAAAAAAAA' }), conditional: false }
    const pending = call(request, page)
    let view
    for (let i = 0; i < 50; i++) {
      view = await call({ op: 'status' })
      if (view.state === 'passkey_offer') break
      await new Promise(resolve => setTimeout(resolve, 5))
    }
    assert.equal(view.state, 'passkey_offer')
    assert.ok(!sent.some(item => item.message?.op === 'passkey_offer_ui'))
    assert.ok(!sent.some(item => item.message?.op === 'passkey_offer_close'))
    assert.equal((await call({ op: 'accept_passkey_offer', biometric: false })).state, 'auth_required')
    nativeAuthenticated = true
    await call({ op: 'status' })
    assert.deepEqual(await pending, { credential: { type: 'public-key', id: 'synthetic' } })
  } finally {
    await call({ op: 'cancel' })
    chrome.tabs.sendMessage = prevSend
    documentId = prevDoc
    globalThis.indexedDB = oldDb
    automaticPasskeys = false
  }
})
