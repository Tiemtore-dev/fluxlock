import test from 'node:test'
import assert from 'node:assert/strict'
import { SaveWatch } from '../dist/save-watch.js'
import { memoryApis } from './chrome-memory.mjs'
const origin = 'https://login.example.test:8443', id = 'a'.repeat(32)
const sender = { id, frameId: 0, documentId: 'source-document', documentLifecycle: 'active', url: `${origin}/login`, origin, tab: { id: 1 } }
function setup() {
  const memory = memoryApis(), tasks = []
  globalThis.chrome = { runtime: { id }, storage: memory.storage, permissions: memory.permissions, alarms: memory.alarmApi, action: memory.action,
    scripting: { ...memory.scriptApi, async executeScript() { return [{ result: true }] } }, tabs: { async query() { return [{ id: 1 }] }, async sendMessage() {} } }
  const key = crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
  const keyForDraft = () => key
  let origins = []
  const originStore = { async read() { return structuredClone(origins) }, async write(value) { origins = structuredClone(value) } }
  const watch = new SaveWatch((fn) => tasks.push(fn), keyForDraft, originStore)
  return { watch, memory, keyForDraft, originStore, async flush() { while (tasks.length) await tasks.shift()() } }
}
test('watch requires exact consent and a real top-level browser sender before accepting a typed proposal', async () => {
  const { watch, memory } = setup()
  const message = { op: 'watch_capture', username: 'synthetic@example.test', password: 'SYNTHETIC_TYPED', typed: true }
  assert.equal((await watch.context(sender)).enabled, false)
  await assert.rejects(() => watch.capture(message, sender))
  await memory.permissions.request({ origins: ['https://login.example.test/*'] })
  await watch.enable(origin, 1)
  assert.equal((await watch.context(sender)).enabled, true)
  for (const change of [{ id: 'b'.repeat(32) }, { frameId: 2 }, { origin: 'https://foreign.example.test' }, { documentLifecycle: 'cached' }, { tab: { id: 1, incognito: true } }, { documentId: '' }, { url: 'http://login.example.test' }]) await assert.rejects(() => watch.capture(message, { ...sender, ...change }))
  await assert.rejects(() => watch.capture({ ...message, op: 'watch_capture', target: { origin: 'https://forged.example.test' } }, sender))
  await assert.rejects(() => watch.capture(message, { ...sender, url: 'https://login.example.test:9443/login', origin: 'https://login.example.test:9443' }))
  await watch.capture(message, sender)
  const metadata = await watch.metadata(1)
  assert.equal(metadata.origin, origin)
  assert.ok(!JSON.stringify(metadata).includes('SYNTHETIC_TYPED'))
  assert.equal(memory.storage.session.accessLevel, 'TRUSTED_CONTEXTS')
  assert.equal(memory.storage.local.accessLevel, 'TRUSTED_CONTEXTS')
  assert.ok(!JSON.stringify(memory.areas.local).includes('SYNTHETIC_TYPED'))
  assert.ok(!JSON.stringify(memory.areas.session).includes('SYNTHETIC_TYPED'))
  assert.ok(!JSON.stringify(memory.areas.session).includes('synthetic@example.test'))
  const capture = await watch.take(1, metadata.id)
  assert.equal(capture.target.document_id, 'source-document')
  assert.equal(capture.target.origin, origin)
  assert.equal(capture.password, 'SYNTHETIC_TYPED')
  await assert.rejects(() => watch.take(1, metadata.id))
})
test('pending captures expire, survive worker state recreation, remain bounded and are discarded on site revocation', async () => {
  const { watch, memory, flush, keyForDraft, originStore } = setup()
  await memory.permissions.request({ origins: ['https://login.example.test/*'] }); await watch.enable(origin, 1)
  const target = { origin, tab_id: 1, frame_id: 0, document_id: 'source-document', nonce: 'a'.repeat(64) }
  for (let tab = 1; tab <= 6; tab++) await watch.store({ ...target, tab_id: tab }, 'synthetic', `SYNTHETIC_${tab}`)
  assert.equal(Object.keys(memory.areas.session).length, 4)
  assert.equal(await watch.metadata(1), undefined)
  const metadata = await watch.metadata(6)
  const restarted = new SaveWatch((fn) => fn(), keyForDraft, originStore)
  assert.equal((await restarted.metadata(6)).id, metadata.id)
  memory.areas.session['fluxlock-capture:6'].expires = Date.now() - 1
  assert.equal(await restarted.metadata(6), undefined)
  await watch.store(target, 'synthetic', 'SYNTHETIC_REVOKED')
  await watch.disable(origin); await flush()
  assert.equal((await watch.context(sender)).enabled, false)
  assert.equal(await watch.metadata(1), undefined)
  assert.equal(memory.scripts.size, 0)
})
test('generated password permission is document-bound, temporary, and cannot approve an arbitrary programmatic replacement', async () => {
  const { watch, memory } = setup()
  const target = { origin, tab_id: 1, frame_id: 0, document_id: 'source-document', nonce: 'a'.repeat(64) }
  const generated = 'SYNTHETIC_GENERATED_secret_1234-'
  await watch.authorizeGeneration(target, generated)
  assert.deepEqual(await watch.context(sender), { enabled: true, generatedOnly: true, generatedAvailable: true })
  assert.equal((await watch.context({ ...sender, documentId: 'other' })).enabled, false)
  await assert.rejects(() => watch.capture({ op: 'watch_capture', username: 'one', password: 'REPLACED_BY_PAGE', typed: false }, sender))
  await watch.capture({ op: 'watch_capture', username: 'one', password: generated, typed: false }, sender)
  const metadata = await watch.metadata(1)
  assert.ok(metadata)
  assert.equal((await watch.context(sender)).enabled, false)
  assert.ok(!JSON.stringify(memory.areas.local).includes(generated))
  assert.equal(Object.keys(memory.areas.session).filter((key) => key.startsWith('fluxlock-generation:')).length, 0)
})

test('encrypted drafts reject altered ciphertext and origin and discard legacy plaintext', async () => {
  const { watch, memory, keyForDraft, originStore } = setup()
  const target = { origin, tab_id: 1, frame_id: 0, document_id: 'source-document', nonce: 'a'.repeat(64) }
  await watch.store(target, 'synthetic', 'SYNTHETIC_DRAFT')
  const storageKey = 'fluxlock-capture:1'
  const sealed = structuredClone(memory.areas.session[storageKey])
  memory.areas.session[storageKey].target.origin = 'https://other.example.test'
  assert.equal(await watch.metadata(1), undefined)
  memory.areas.session[storageKey] = structuredClone(sealed)
  memory.areas.session[storageKey].ciphertext = (sealed.ciphertext[0] === 'A' ? 'B' : 'A') + sealed.ciphertext.slice(1)
  assert.equal(await watch.metadata(1), undefined)
  memory.areas.session[storageKey] = { ...sealed, username: 'synthetic', password: 'LEGACY_PLAINTEXT' }
  const restarted = new SaveWatch((fn) => fn(), keyForDraft, originStore)
  assert.equal(await restarted.metadata(1), undefined)
  assert.equal(memory.areas.session[storageKey], undefined)
})
