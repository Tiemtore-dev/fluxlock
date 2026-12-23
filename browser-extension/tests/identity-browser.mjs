// Real IndexedDB and non-exportable CryptoKey persistence in a synthetic profile.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { cp, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { fileURLToPath } from 'node:url'
const require = createRequire(import.meta.url)
const { chromium } = require(process.env.FLUXLOCK_PLAYWRIGHT || 'playwright')
const root = await mkdtemp(`${tmpdir()}/fluxlock-identity-`)
const extension = `${root}/extension`, profile = `${root}/browser`
const peer = '42'.repeat(32)
let context
try {
  await cp(fileURLToPath(new URL('../dist', import.meta.url)), extension, { recursive: true })
  await writeFile(`${extension}/fixture.html`, '<script type="module" src="fixture.js"></script>')
  await writeFile(`${extension}/fixture.js`, `import {identity, pinPeer, draftKey, resetIdentity} from './identity.js';
    const digest = async () => {const record=await identity();try {const bytes=await crypto.subtle.digest('SHA-256',record.privateKey);return {hash:Array.from(new Uint8Array(bytes)),peer:record.peer}}finally{record.privateKey.fill(0)}};
    globalThis.fixture={digest,pinPeer,draftKey,resetIdentity};`)
  const open = async () => {
    context = await chromium.launchPersistentContext(profile, { headless: true, channel: 'chromium', args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`] })
    const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker')
    const page = await context.newPage()
    await page.goto(worker.url().replace(/worker.js$/, 'fixture.html'))
    await page.waitForFunction(() => !!globalThis.fixture)
    return page
  }
  let page = await open()
  const original = await page.evaluate(() => globalThis.fixture.digest())
  assert.equal(original.peer, undefined)
  await page.evaluate(peer => globalThis.fixture.pinPeer(peer), peer)
  const keyTest = await page.evaluate(async () => {
    const key = await globalThis.fixture.draftKey(), iv = crypto.getRandomValues(new Uint8Array(12))
    const ciphertext = await crypto.subtle.encrypt({name:'AES-GCM',iv}, key, new TextEncoder().encode('synthetic draft'))
    return { extractable:key.extractable, iv:Array.from(iv), ciphertext:Array.from(new Uint8Array(ciphertext)) }
  })
  assert.equal(keyTest.extractable, false)
  await context.close()
  page = await open()
  const reopened = await page.evaluate(() => globalThis.fixture.digest())
  assert.deepEqual(reopened.hash, original.hash)
  assert.equal(reopened.peer, peer)
  await assert.rejects(() => page.evaluate(() => globalThis.fixture.pinPeer('43'.repeat(32))), /Identité FluXlock différente/)
  assert.equal(await page.evaluate(async ({iv,ciphertext}) => {
    const key = await globalThis.fixture.draftKey()
    return new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:new Uint8Array(iv)}, key,new Uint8Array(ciphertext)))
  }, keyTest), 'synthetic draft')
  await page.evaluate(() => globalThis.fixture.resetIdentity())
  const reset = await page.evaluate(() => globalThis.fixture.digest())
  assert.notDeepEqual(reset.hash, original.hash)
  assert.equal(reset.peer, undefined)
  console.log(JSON.stringify({ browser: context.browser()?.version(), tests: ['persistent profile seed and trusted peer across full browser restart','different peer refused','non-extractable draft key across restart','explicit reset rotates identity'] }))
} finally { await context?.close(); await rm(root, { recursive: true, force: true }) }
