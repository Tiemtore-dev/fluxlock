// Real MV3 worker, isolated observer, Chrome session storage and toolbar popup.
// Test manifest grants ONLY synthetic hosts. No native host is registered/run.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdtemp, rm, cp, readFile, writeFile, mkdir } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { fileURLToPath } from 'node:url'
import { toolbarPopup } from './popup-driver.mjs'
const require = createRequire(import.meta.url)
const { chromium } = require(process.env.FLUXLOCK_PLAYWRIGHT || 'playwright')
const profile = await mkdtemp(`${tmpdir()}/fluxlock-watch-`)
const output = process.env.FLUXLOCK_UI_OUTPUT || '/private/tmp/fluxlock-watch-ui'
const checks = [], origin = 'https://login.example.test'
let context
try {
  const extension = `${profile}/extension`
  await cp(fileURLToPath(new URL('../dist', import.meta.url)), extension, { recursive: true })
  const manifest = JSON.parse(await readFile(`${extension}/manifest.json`, 'utf8'))
  manifest.host_permissions = ['https://login.example.test/*', 'https://landing.example.test/*']
  for (const script of manifest.content_scripts || []) script.matches = manifest.host_permissions.filter(pattern => pattern.startsWith("https:"))
  manifest.content_scripts = (manifest.content_scripts || []).filter(script => script.matches.length)
  await writeFile(`${extension}/manifest.json`, JSON.stringify(manifest))
  // The user opening the toolbar now wakes the desktop. Keep this browser-only
  // test isolated by substituting the transport, and fail on any vault request.
  await writeFile(`${extension}/channel.js`, `export class Channel { async open() { globalThis.fixtureOpens = (globalThis.fixtureOpens || 0) + 1; this.welcome = { state: 'connected' }; } close() {} async request() { throw new Error('Unexpected native request in browser-only fixture') } }`)
  const source = await readFile(`${extension}/worker.js`, 'utf8')
  // Pass-through diagnostics only: browser sender and production responses are
  // unchanged; no password/username is copied into these diagnostics.
  await writeFile(`${extension}/worker.js`, `const originalListener=chrome.runtime.onMessage.addListener.bind(chrome.runtime.onMessage);chrome.runtime.onMessage.addListener=fn=>originalListener((m,s,r)=>fn(m,s,v=>{if(m?.op?.startsWith('watch_'))globalThis.lastWatch={op:m.op,frame:s.frameId,lifecycle:s.documentLifecycle,origin:s.origin,result:v};r(v)}));\n` + source)
  context = await chromium.launchPersistentContext(`${profile}/browser`, { headless: true, executablePath: process.env.FLUXLOCK_BROWSER_EXECUTABLE, args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`] })
  let worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker')
  assert.match(worker.url(), /^chrome-extension:\/\/[a-p]{32}\/worker\.js$/u)
  // Playwright can report the target before Chrome has installed its bindings.
  await worker.evaluate(async () => { for (let i = 0; i < 100 && typeof chrome === 'undefined'; i++) await new Promise((resolve) => setTimeout(resolve, 20)); if (typeof chrome === 'undefined') throw new Error('Extension API unavailable in startup context') })
  const guardNative = async () => worker.evaluate(() => { globalThis.nativeCalls = 0; chrome.runtime.connectNative = () => { globalThis.nativeCalls++; throw new Error('Native transport blocked in this browser-only fixture') } })
  await guardNative()
  const page = await context.newPage()
  await page.route('https://**/*', (route) => {
    const path = new URL(route.request().url()).pathname
    if (path === '/redirect') return route.fulfill({ contentType: 'text/html', body: '<!doctype html><script>location.replace("https://landing.example.test/landing")</script>' })
    const registration = path === '/register'
    const html = ['/after', '/landing'].includes(path) ? '<h1>Réponse de test</h1>' : `<form method="post" ${path === '/spa' ? 'onsubmit="event.preventDefault()"' : ''} action="${path === '/cross' ? '/redirect' : '/after'}"><label>Compte<input type="email" autocomplete="username" name="username" value="synthetic@example.test"></label><label>Mot de passe<input name="password" autocomplete="${registration ? 'new-password' : 'current-password'}" type="password"></label>${registration ? '<label>Confirmer<input autocomplete="new-password" type="password"></label>' : ''}<button>Connexion</button></form>`
    return route.fulfill({ contentType: 'text/html', body: `<!doctype html><html><body>${html}</body></html>` })
  })
  const tabId = async () => worker.evaluate(async () => (await chrome.tabs.query({ active: true, currentWindow: true }))[0].id)
  const memory = async () => worker.evaluate(() => chrome.storage.session.get(null))
  const pending = async () => Object.entries(await memory()).filter(([key]) => key.startsWith('fluxlock-capture:'))
  const submitted = async (path = '/login', value = 'SYNTHETIC_TYPED_2379') => {
    await page.bringToFront(); await page.goto(`${origin}${path}`)
    // Ask the real document's observer permission path to settle before typing.
    await page.waitForTimeout(120)
    await page.locator('[name=password]').pressSequentially(value)
    await Promise.all([page.waitForURL(path === '/cross' ? 'https://landing.example.test/landing' : `${origin}/after`), page.locator('button').click()])
  }
  await submitted()
  assert.equal((await pending()).length, 0)
  assert.ok((await worker.evaluate(() => chrome.runtime.getManifest().content_scripts)).some(script=>script.js.includes('observer.js')))
  checks.push('DEFAULT_NO_OBSERVATION_OR_CAPTURE')
  await page.goto(`${origin}/login`); await page.bringToFront()
  let popup = await toolbarPopup(context, worker, page)
  const enabled = await popup.call({ op: 'enable_watch' })
  assert.equal(enabled.ok, true, JSON.stringify(enabled)); assert.equal(enabled.watchEnabled, true)
  assert.equal((await worker.evaluate(() => chrome.scripting.getRegisteredContentScripts())).length, 1)
  checks.push('EXPLICIT_SITE_SETTING_REGISTERS_REAL_ISOLATED_OBSERVER')
  await page.bringToFront(); await page.goto(`${origin}/spa`)
  await page.waitForTimeout(120)
  const beforeAutomatic = await worker.evaluate(() => globalThis.fixtureOpens || 0)
  await page.locator('[name=password]').pressSequentially('SYNTHETIC_SPA_PROPOSAL')
  await page.locator('button').click()
  for (let i = 0; i < 40; i++) {
    if ((await worker.evaluate(() => chrome.runtime.getContexts({ contextTypes: ['POPUP'] }))).length && (await pending()).length) break
    await page.waitForTimeout(50)
  }
  assert.equal((await worker.evaluate(() => chrome.runtime.getContexts({ contextTypes: ['POPUP'] }))).length, 1)
  assert.equal((await pending()).length, 1)
  await page.waitForTimeout(150)
  assert.equal(await worker.evaluate(() => globalThis.fixtureOpens || 0), beforeAutomatic, 'automatic save proposal must not wake native host')
  popup = await toolbarPopup(context, worker, page)
  assert.equal((await popup.call({ op: 'discard_pending' })).pendingSave, undefined)
  checks.push('SPA_SUBMISSION_OPENS_TRUSTED_PROPOSAL_WITHOUT_NATIVE_WAKE')
  await submitted('/cross')
  for (let i = 0; i < 30 && !(await pending()).length; i++) await page.waitForTimeout(50)
  let records = await pending()
  assert.equal(records.length, 1, JSON.stringify(await worker.evaluate(() => ({ last: globalThis.lastWatch, url: location.href }))))
  assert.equal(records[0][1].target.origin, origin)
  assert.equal(records[0][1].version, 1)
  assert.ok(records[0][1].ciphertext)
  assert.ok(!JSON.stringify(records).includes('synthetic@example.test'))
  assert.ok(!JSON.stringify(records).includes('SYNTHETIC_TYPED_2379'))
  assert.equal(await worker.evaluate(() => globalThis.nativeCalls), 0)
  checks.push('TRUSTED_SUBMISSION_SURVIVES_CROSS_ORIGIN_NAVIGATION_WITH_ORIGINAL_ORIGIN_NO_NATIVE_CALL')
  popup = await toolbarPopup(context, worker, page)
  const status = await popup.call({ op: 'status' })
  assert.equal(status.pendingSave.origin, origin)
  assert.equal(status.pendingSave.username, 'synthetic@example.test')
  assert.ok(!JSON.stringify(status).includes('SYNTHETIC_TYPED_2379'))
  await popup.evaluate('new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))')
  assert.equal(await popup.evaluate('!document.getElementById("pending-save").hidden && document.getElementById("pending-origin").textContent === "https://login.example.test"'), true)
  const size = await popup.evaluate('({width:innerWidth,height:innerHeight,scrollWidth:document.documentElement.scrollWidth,clientWidth:document.documentElement.clientWidth})')
  assert.equal(size.width, 520); assert.equal(size.scrollWidth, size.clientWidth)
  await mkdir(output, { recursive: true })
  const shot = await popup.command('Page.captureScreenshot', { format: 'png' })
  await writeFile(`${output}/pending-toolbar.png`, Buffer.from(shot.data, 'base64'))
  checks.push('REAL_POPUP_METADATA_ONLY_SOURCE_ORIGIN_AND_RESPONSIVE_CAPTURE')
  const discard = await popup.call({ op: 'discard_pending' })
  assert.equal(discard.ok, true); assert.equal((await pending()).length, 0)
  checks.push('REJECT_THIS_TIME_REMOVES_EPHEMERAL_CREDENTIAL')
  await page.bringToFront(); await page.goto(`${origin}/login`)
  const currentTab = await tabId()
  const storageAccess = await worker.evaluate(async (id) => {
    const result = await chrome.scripting.executeScript({ target: { tabId: id, frameIds: [0] }, world: 'ISOLATED', func: async () => {
      try { await chrome.storage.session.get(null); return true } catch { return false }
    } })
    return result[0].result
  }, currentTab)
  assert.equal(storageAccess, false)
  checks.push('CONTENT_SCRIPT_CANNOT_READ_TRUSTED_SESSION_STORAGE')
  await page.waitForTimeout(100)
  // Dispatching a synthetic submit with programmatically assigned password must
  // not create a proposal, even when the site is enabled.
  await page.evaluate(() => { document.querySelector('[name=password]').value = 'SYNTHETIC_PROGRAMMATIC'; document.querySelector('form').dispatchEvent(new SubmitEvent('submit', { bubbles: true })) })
  await page.waitForTimeout(100); assert.equal((await pending()).length, 0)
  checks.push('SYNTHETIC_SUBMISSION_WITHOUT_USER_INPUT_REFUSED')
  await submitted('/login', 'SYNTHETIC_RESTART_2379')
  records = await pending(); assert.equal(records.length, 1)
  // Forced worker termination under Playwright/CDP remained in Chrome's
  // `stopping` state. Do not report it as a restart. Fresh module state is
  // covered by save-watch.test; browser-session clearing is checked below.
  popup = await toolbarPopup(context, worker, page)
  const captured = await popup.call({ op: 'status' })
  const never = await popup.call({ op: 'never_pending', id: captured.pendingSave.id })
  // Required synthetic fixture grants cannot be removed through Chrome's API.
  // Preferences, registered scripts and captures must still be disabled first.
  assert.equal(never.ok, true)
  assert.equal((await pending()).length, 0)
  assert.equal((await worker.evaluate(() => chrome.scripting.getRegisteredContentScripts())).length, 0)
  await submitted('/login', 'SYNTHETIC_DISABLED_2379')
  assert.equal((await pending()).length, 0)
  checks.push('NEVER_FOR_SITE_CLEARS_PREFERENCE_SCRIPT_AND_CAPTURE_REQUIRED_FIXTURE_GRANT_REMAINS')
  // Generation is explicit. It grants only one temporary document capability,
  // and must propose at submission without enabling persistent observation.
  await page.bringToFront(); await page.goto(`${origin}/register`)
  popup = await toolbarPopup(context, worker, page)
  const generated = await popup.call({ op: 'generate' })
  assert.equal(generated.ok, true, JSON.stringify(generated)); assert.equal(generated.watchEnabled, false)
  assert.equal(generated.state, 'generated'); assert.equal((await pending()).length, 0)
  const values = await page.locator('[type=password]').evaluateAll((inputs) => inputs.map((el) => el.value))
  assert.equal(values[0].length, 32); assert.equal(values[0], values[1]); assert.match(values[0], /[A-Z]/u); assert.match(values[0], /[a-z]/u); assert.match(values[0], /[0-9]/u); assert.match(values[0], /[!@#$%^&*_\-+=]/u)
  await page.bringToFront()
  await Promise.all([page.waitForURL(`${origin}/after`), page.locator('button').click()])
  for (let i = 0; i < 30 && !(await pending()).length; i++) await page.waitForTimeout(50)
  records = await pending(); assert.equal(records.length, 1)
  assert.equal(records[0][1].version, 1)
  assert.ok(!JSON.stringify(records).includes(values[0]))
  assert.equal(await worker.evaluate(() => globalThis.nativeCalls), 0)
  checks.push('GENERATED_PASSWORD_CONFIRMED_AT_SUBMISSION_WITHOUT_PERMANENT_HOST_WATCH')
  // Logical expiration is checked even if the browser delays an alarm.
  await worker.evaluate(async () => {
    const records = await chrome.storage.session.get(null)
    for (const [key, value] of Object.entries(records)) if (key.startsWith('fluxlock-capture:')) { value.created = Date.now() - 120001; value.expires = value.created + 120000; await chrome.storage.session.set({ [key]: value }) }
  })
  popup = await toolbarPopup(context, worker, page)
  assert.equal((await popup.call({ op: 'status' })).pendingSave, undefined)
  assert.equal((await pending()).length, 0)
  checks.push('EXPIRED_PROPOSAL_REMOVED_BEFORE_UI_OR_HANDOFF')
  const persisted = await worker.evaluate(() => chrome.storage.local.get(null))
  assert.ok(!JSON.stringify(persisted).includes('SYNTHETIC_'))
  const browserVersion = context.browser()?.version()
  await context.close()
  context = await chromium.launchPersistentContext(`${profile}/browser`, { headless: true, executablePath: process.env.FLUXLOCK_BROWSER_EXECUTABLE, args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`] })
  worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker')
  await worker.evaluate(async () => { for (let i = 0; i < 100 && typeof chrome === 'undefined'; i++) await new Promise((resolve) => setTimeout(resolve, 20)) })
  assert.deepEqual(await worker.evaluate(() => chrome.storage.session.get(null)), {})
  checks.push('BROWSER_RESTART_DOES_NOT_RETAIN_CAPTURE_OR_GENERATION_SECRET')
  console.log(JSON.stringify({ browser: browserVersion, scope: 'Actual MV3/POPUP/content scripts/storage and browser restart; synthetic host grants in fixture manifest; native transport blocked; forced worker restart unverified under debugger', size, screenshot: `${output}/pending-toolbar.png`, checks }, null, 2))
} finally { await context?.close(); await rm(profile, { recursive: true, force: true }) }
