import test from 'node:test'
import assert from 'node:assert/strict'
import { Channel } from '../dist/channel.js'
import { Noise, b64 } from '../dist/noise.js'

// Exercise Channel's Native Messaging lifecycle. Cryptography is covered by
// the native IPC and Rust/WASM interoperability suites, not by this adapter.
async function attempt(welcome, disconnectAt = 0, malformedAt = 0) {
  const previous = { chrome: globalThis.chrome, indexedDB: globalThis.indexedDB, create: Noise.create }
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const record = {
    key, iv,
    wrapped: await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode('fluxlock-profile-v2/ML-DSA-65/Noise') }, key, new Uint8Array(64).fill(1)),
    peer: '02'.repeat(32),
  }
  let cleared = false, disconnected = false, sent = 0, writes = 0, onMessage, onDisconnect
  globalThis.indexedDB = {
    open() {
      const request = { result: {
        close() {},
        transaction(_store, mode) {
          if (mode === 'readwrite') writes++
          return { objectStore: () => ({ get() {
            const value = { result: record }
            queueMicrotask(() => value.onsuccess())
            return value
          } }) }
        },
      } }
      queueMicrotask(() => request.onsuccess())
      return request
    },
    deleteDatabase() {},
  }
  globalThis.chrome = { runtime: {
    connectNative() { return {
      onMessage: { addListener(fn) { onMessage = fn } },
      onDisconnect: { addListener(fn) { onDisconnect = fn } },
      disconnect() { disconnected = true },
      postMessage() {
        sent++
        queueMicrotask(() => {
          if (disconnectAt === sent) {
            chrome.runtime.lastError = { message: 'Native host has exited.' }
            onDisconnect()
            delete chrome.runtime.lastError
          } else if (malformedAt === sent) {
            onMessage({ version: 2, frame: '!invalid-base64!' })
          } else {
            const frame = sent === 1 ? new Uint8Array([2]) : new TextEncoder().encode(JSON.stringify(welcome))
            onMessage({ version: 2, frame: b64(frame) })
          }
        })
      },
    } },
  } }
  Noise.create = async () => ({
    run(op, bytes) {
      if (op === 3) return new Uint8Array(32).fill(2)
      if (op === 4) return new TextEncoder().encode('session-fingerprint')
      if (op === 7) return bytes
      return new Uint8Array([op])
    },
    clear() { cleared = true },
  })
  const channel = new Channel()
  let error
  try { await channel.open() } catch (value) { error = value }
  finally {
    if (!error) channel.close()
    globalThis.chrome = previous.chrome
    globalThis.indexedDB = previous.indexedDB
    Noise.create = previous.create
  }
  return { error, cleared, disconnected, sent, writes, welcome: channel.welcome }
}

test('an authenticated pairing refusal explains both confirmations and releases transport state', async () => {
  const result = await attempt({ state: 'error', code: 'pairing_required', fingerprint: 'session-fingerprint' })
  assert.match(result.error?.message || '', /n’est pas appairé au coffre sélectionné/u)
  assert.match(result.error.message, /confirmez les empreintes dans les deux fenêtres/u)
  assert.equal(result.cleared, true)
  assert.equal(result.disconnected, true)
  assert.equal(result.sent, 2, 'no fill request may follow a pairing refusal')
  assert.equal(result.writes, 0, 'an error must not reset or trust a profile')
})

test('a pre-welcome exit from an older desktop provides guidance without asserting a cause', async () => {
  const result = await attempt(undefined, 2)
  assert.match(result.error?.message || '', /Vérifiez le coffre sélectionné et son appairage/u)
  assert.equal(result.cleared, true)
  assert.equal(result.disconnected, true)
  assert.equal(result.writes, 0)
})

test('a failure before the authenticated handshake is not labelled a pairing refusal', async () => {
  const result = await attempt(undefined, 1)
  assert.match(result.error?.message || '', /n’a pas ouvert sa passerelle locale/u)
  assert.doesNotMatch(result.error?.message || '', /appairage/u)
  assert.equal(result.cleared, true)
  assert.equal(result.disconnected, true)
})

test('a pairing refusal with a different fingerprint is rejected', async () => {
  const result = await attempt({ state: 'error', code: 'pairing_required', fingerprint: 'wrong-session' })
  assert.equal(result.error?.message, 'Empreinte de connexion invalide')
  assert.equal(result.writes, 0)
})

test('an already paired profile opens without another pairing or identity write', async () => {
  const result = await attempt({ state: 'connected', fingerprint: 'session-fingerprint', capabilities: [] })
  assert.equal(result.error, undefined)
  assert.equal(result.welcome.state, 'connected')
  assert.equal(result.sent, 2)
  assert.equal(result.writes, 0)
})

test('a malformed frame rejects the pending handshake and closes immediately', { timeout: 1000 }, async () => {
  const result = await attempt(undefined, 0, 1)
  assert.ok(result.error)
  assert.equal(result.cleared, true)
  assert.equal(result.disconnected, true)
})
test('a mounted-vault refusal is distinguishable from re-pairing', async () => {
  const result = await attempt({ state: 'error', code: 'vault_unavailable', fingerprint: 'session-fingerprint' })
  assert.match(result.error?.message || '', /aucun coffre disponible/u)
  assert.equal(result.disconnected, true)
  assert.equal(result.writes, 0)
})
