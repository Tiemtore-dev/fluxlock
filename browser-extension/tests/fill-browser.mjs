// Exercise the production worker through actual Chrome scripting and POPUP APIs.
// Only the native credential provider is synthetic; no real vault/host is used.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdtemp, rm, cp, readFile, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { fileURLToPath } from 'node:url'
import { toolbarPopup } from './popup-driver.mjs'
const require = createRequire(import.meta.url)
const { chromium } = require(process.env.FLUXLOCK_PLAYWRIGHT || 'playwright')
const profile = await mkdtemp(`${tmpdir()}/fluxlock-fill-`)
const origin = 'https://login.example.test'
const checks = []
let context
try {
  const extension = `${profile}/extension`
  await cp(fileURLToPath(new URL('../dist', import.meta.url)), extension, { recursive: true })
  const manifest = JSON.parse(await readFile(`${extension}/manifest.json`, 'utf8'))
  manifest.host_permissions = [`${origin}/*`]
  await writeFile(`${extension}/manifest.json`, JSON.stringify(manifest))
  const source = await readFile(`${extension}/worker.js`, 'utf8')
  await writeFile(`${extension}/worker.js`, source + '\nglobalThis.fixtureChannel = Channel;\n')
  context = await chromium.launchPersistentContext(`${profile}/browser`, {
    headless: true,
    ...(process.env.FLUXLOCK_BROWSER_EXECUTABLE ? { executablePath: process.env.FLUXLOCK_BROWSER_EXECUTABLE } : { channel: 'chromium' }),
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`],
  })
  const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker')
  await worker.evaluate(async () => {
    const Channel = globalThis.fixtureChannel
    globalThis.fixtureAuth = false
    Channel.prototype.open = async function () {
      this.welcome = { state: 'connected', capabilities: ['save_review_v1', 'biometric_v1', 'profiles_v1', 'totp_v1'], biometric_available: true }
      this.fingerprint = 'synthetic'
    }
    Channel.prototype.request = async function (message) {
      if (message.op.startsWith('begin_')) {
        globalThis.fixtureMode = message.op
        globalThis.fixtureBiometric = message.biometric === true
        return { state: 'auth_required', request_id: 'synthetic-request' }
      }
      if (message.op === 'status') return { state: globalThis.fixtureAuth ? 'ready' : 'auth_required' }
      if (message.op.startsWith('list_')) return { state: 'ready', entries: [{ handle: '1'.repeat(64), username: 'synthetic@example.test' }], total: 1 }
      if (message.op === 'select_and_fill') return { state: 'fill_once', request_id: 'synthetic-request', username: 'synthetic@example.test', password: 'SYNTHETIC_PASSWORD' }
      if (message.op === 'select_and_fill_card') return { state: 'fill_card_once', request_id: 'synthetic-request', cardholder_name: 'SYNTHETIC HOLDER', card_number: '4111111111111111', exp_month: '12', exp_year: '2030', cvv: '123' }
      if (message.op === 'select_and_fill_totp') return { state: 'fill_totp_once', code: '123456' }
      if (message.op === 'select_and_fill_profile') return { state: 'fill_profile_once', full_name: 'Synthetic', given_name: 'Synthetic', family_name: '', organization: '', email: 'synthetic@example.test', phone: '', street_address: '', postal_code: '', city: 'Paris', region: '', country: 'FR' }
      if (message.op === 'cancel') return { state: 'cancelled' }
      throw new Error(`Unexpected fixture operation: ${message.op}`)
    }
  })
  const page = await context.newPage()
  let html = ''
  await page.route(`${origin}/**`, route => route.fulfill({ contentType: 'text/html', body: `<!doctype html><html><body>${html}</body></html>` }))
  for (const scenario of [
    { op: 'start', biometric: true, html: '<input autocomplete="username"><input type="password" autocomplete="current-password">', selector: '[type=password]', value: 'SYNTHETIC_PASSWORD' },
    { op: 'start_password', biometric: false, html: '<input autocomplete="username"><input type="password" autocomplete="current-password">', selector: '[type=password]', value: 'SYNTHETIC_PASSWORD' },
    { op: 'start_card', html: '<form method="post"><input autocomplete="cc-number"><input autocomplete="cc-csc"></form>', selector: '[autocomplete=cc-number]', value: '4111111111111111' },
    { op: 'start_totp', html: '<input autocomplete="one-time-code">', selector: 'input', value: '123456' },
    { op: 'start_profile', html: '<form method="post"><input autocomplete="given-name"><input autocomplete="family-name"><input autocomplete="address-level2"></form>', selector: '[autocomplete=address-level2]', value: 'Paris' },
  ]) {
    html = scenario.html
    await page.goto(origin); await page.bringToFront()
    await worker.evaluate(() => { globalThis.fixtureAuth = false })
    const popup = await toolbarPopup(context, worker, page)
    const started = await popup.call({ op: scenario.op })
    assert.equal(started.state, 'auth_required', JSON.stringify(started))
    if (scenario.biometric !== undefined) assert.equal(await worker.evaluate(() => globalThis.fixtureBiometric), scenario.biometric)
    await worker.evaluate(() => { globalThis.fixtureAuth = true })
    const ready = await popup.call({ op: 'status' })
    const result = ready.state === 'ready' ? await popup.call({ op: 'fill', handle: '1'.repeat(64) }) : ready
    assert.equal(result.ok, true, JSON.stringify(result))
    assert.equal(await page.locator(scenario.selector).inputValue(), scenario.value)
    assert.ok(!JSON.stringify(result).includes(scenario.value))
    checks.push(scenario.op)
    await popup.call({ op: 'cancel' })
  }
  console.log(JSON.stringify({ browser: context.browser().version(), scope: 'Real MV3 worker, Chrome scripting and form insertion; synthetic native authentication/credentials', checks }, null, 2))
} finally { await context?.close(); await rm(profile, { recursive: true, force: true }) }
