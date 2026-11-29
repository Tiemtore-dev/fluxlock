// Real React/Query/clipboard manager; native IPC and OS clipboard are synthetic fixtures.
import assert from 'node:assert/strict'
import { test, after } from 'node:test'
import { createRequire } from 'node:module'
import { mkdir } from 'node:fs/promises'
import path from 'node:path'
const require = createRequire(import.meta.url)
const { chromium } = require(process.env.FLUXLOCK_PLAYWRIGHT || 'playwright')
const browser = await chromium.launch({ executablePath: process.env.FLUXLOCK_BROWSER, headless: true })
after(() => browser.close())
const url = process.env.FLUXLOCK_TEST_URL || 'http://127.0.0.1:5173'

async function fixture(mode = 'normal', width = 1280) {
  const page = await browser.newPage({ viewport: { width, height: 960 } })
  page.setDefaultTimeout(4000)
  const errors = []
  page.on('pageerror', (error) => errors.push(error.message))
  await page.clock.install({ time: new Date('2026-11-26T12:00:00Z') })
  await page.addInitScript((mode) => {
    const vault = { id: 'legacy', name: 'Personnel', schema_version: 1, created_at: 'fixture' }
    let token = null
    let nextId = 2
    const list = [{ id: 1, key_name: 'Clé synthétique', key_type: 'api', algorithm: 'AES-256-GCM' }]
    if (mode === 'legacy-key') list.push({ id: 2, key_name: 'Archive importée', key_type: 'gpg', algorithm: 'RSA-4096' })
    if (mode === 'opaque-key') list[0] = { ...list[0], key_type: 'opaque', algorithm: 'opaque' }
    window.__decryptCalls = 0
    window.__clipboard = ''
    window.__clipboardReads = 0
    window.__clipboardWrites = 0
    window.__claimRequests = []
    window.__keyRequests = []
    window.__secretCalls = 0
    window.__passwordRequests = []
    window.__pendingSecrets = []
    Object.defineProperty(navigator, 'clipboard', { value: {
      writeText: async (text) => {
        if (mode.startsWith('denied')) throw new DOMException('Permission refusée', 'NotAllowedError')
        if (window.__delayWrite) await new Promise((resolve) => { window.__finishWrite = resolve })
        window.__clipboard = text
        window.__clipboardWrites++
      },
      readText: async () => {
        window.__clipboardReads++
        if (mode === 'read-denied') throw new DOMException('Lecture refusée', 'NotAllowedError')
        return window.__clipboard
      },
    } })
    window.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener: () => {} }
    window.__TAURI_INTERNALS__ = { transformCallback: () => 1, invoke: async (command, args = {}) => {
      switch (command) {
        case 'init_local_db': return 'ready'
        case 'list_vaults': return { vaults: [vault], selected_vault_id: vault.id }
        case 'has_existing_user': return true
        case 'check_biometric': return { available: false, enrolled: false, requires_password: true }
        case 'check_login_delay': return 0
        case 'local_login': token = 'fixture-session'; return { success: true, token, user_id: 1, username: 'fixture' }
        case 'local_logout': token = null; return
        case 'check_auto_lock': return { locked: !token }
        case 'get_security_status': return { is_readonly: false }
        case 'get_secure_keys': return structuredClone(list)
        case 'get_passwords': return [{ id: 1, title: 'Identifiant synthétique', password: mode === 'untrusted-password-list' ? 'UNTRUSTED-LIST-VALUE' : 'v2:fixture', has_totp: mode.includes('linked') }, ...(['two-entries', 'delayed-password-edit'].includes(mode) ? [{ id: 2, title: 'Second identifiant', password: 'v2:second' }] : [])]
        case 'generate_password_totp': {
          window.__linkedCalls = (window.__linkedCalls || 0) + 1
          const now = Math.floor(Date.now() / 1000)
          const until = (Math.floor(now / 60) + 1) * 60
          const result = { code: mode === 'eight-linked' ? '00123456' : '012345', period: 60, remaining_seconds: until - now,
            valid_until_unix: mode === 'invalid-linked' ? 0 : mode === 'future-linked' ? until + 120 : until,
            digits: mode === 'eight-linked' ? 8 : 6, algorithm: 'SHA1' }
          if (mode === 'delayed-linked') await new Promise((resolve) => { window.__finishLinked = resolve })
          window.__linkedReturned = true
          return result
        }
        case 'decrypt_password':
          window.__secretCalls++
          window.__passwordRequests.push(structuredClone(args))
          if (mode === 'password-read-denied') throw 'Lecture de fiche refusée'
          if (mode === 'delayed-password') await new Promise((resolve) => { window.__finishPassword = resolve })
          if (mode === 'delayed-secrets' || mode === 'delayed-password-edit') await new Promise((resolve) => window.__pendingSecrets.push(resolve))
          if (!Number.isSafeInteger(args.id) || args.id < 1 || Object.hasOwn(args, 'encrypted')) throw 'Invalid password reveal contract'
          return args.id === 2 ? 'SYNTHETIC-SECOND-PASSWORD' : 'SYNTHETIC-PASSWORD-ONLY'
        case 'get_payment_cards':
          window.__cardReads = (window.__cardReads || 0) + 1
          if (mode === 'card-read-denied' && !window.__allowCardRead) throw 'SYNTHETIC-CIPHER: corrupted card metadata'
          return [{ id: 1, title: 'Carte synthétique', cardholder_name: 'Alice Test', brand: 'Visa', last4: '1111', exp_month: '12', exp_year: '2030' }, ...(mode === 'two-entries' ? [{ id: 2, title: 'Seconde carte', cardholder_name: 'Alice Test', brand: 'Mastercard', last4: '4444', exp_month: '12', exp_year: '2030' }] : [])]
        case 'decrypt_payment_card_secret':
          window.__secretCalls++
          if (mode === 'delayed-secrets') await new Promise((resolve) => window.__pendingSecrets.push(resolve))
          return { card_number: args.id === 2 ? '5555555555554444' : '4111111111111111', cvv: '123' }
        case 'get_identity_documents': return [{ id: 1, title: 'Identité synthétique', full_name: 'Alice Test', doc_type: 'passport' }, ...(mode === 'two-entries' ? [{ id: 2, title: 'Seconde identité', full_name: 'Alice Test', doc_type: 'cni' }] : [])]
        case 'decrypt_identity_document_number':
          window.__secretCalls++
          if (mode === 'delayed-secrets') await new Promise((resolve) => window.__pendingSecrets.push(resolve))
          return `SYNTHETIC-DOCUMENT-${args.id}`
        case 'generate_identity_sd_jwt':
          window.__claimRequests.push(args.selectedClaims)
          if (mode === 'delayed-attestation') await new Promise((resolve) => { window.__finishAttestation = resolve })
          return { compact_sd_jwt: 'SYNTHETIC-TOKEN-ONLY', issuer_public_key_b64url: '', sd_digests: [] }
        case 'get_passkeys_list': return [{ id: 1, rp_id: 'example.test', rp_name: 'Fixture', user_name: 'alice', credential_id: 'fixture', cose_algorithm: -8, sign_count: 0 }]
        case 'authenticate_passkey_entry': return { rp_id: 'example.test', new_sign_count: 1 }
        case 'create_secure_key': {
          window.__keyRequests.push({ command, request: args.request })
          if (mode === 'delayed-create') await new Promise((resolve) => { window.__finishCreate = resolve })
          const id = nextId++
          list.push({ id, ...args.request })
          return id
        }
        case 'import_secure_key': {
          window.__keyRequests.push({ command, request: args.request })
          if (mode === 'invalid-key') throw 'Format de clé invalide ou paire incohérente'
          const id = nextId++
          const { key_data, ...metadata } = args.request
          list.push({ id, ...metadata })
          return id
        }
        case 'decrypt_key':
          window.__decryptCalls++
          if (mode === 'delayed-decrypt') await new Promise((resolve) => { window.__finishDecrypt = resolve })
          if (mode === 'opaque-key') return '  SYNTHETIC|||OPAQUE|||COMPLETE\n  '
          return 'SYNTHETIC-KEY-ONLY'
        case 'plugin:app|version': return '2.5.0'
        case 'plugin:updater|check': return null
        default: return []
      }
    } }
  }, mode)
  await page.goto(`${url}/login`)
  await page.getByLabel('Mot de passe maître', { exact: true }).fill('synthetic password')
  await page.getByRole('button', { name: 'Déverrouiller', exact: true }).click()
  await page.getByRole('heading', { name: 'Votre coffre', exact: true }).waitFor()
  await page.evaluate(() => { history.pushState(null, '', '/keys'); dispatchEvent(new PopStateEvent('popstate')) })
  await page.getByRole('button', { name: 'Consulter Clé synthétique', exact: true }).waitFor()
  assert.match(page.url(), /\/keys$/)
  assert.ok((await page.title()).length > 0)
  assert.equal(await page.locator('vite-error-overlay').count(), 0)
  return { page, errors }
}

async function generate(page) {
  await page.getByRole('button', { name: 'Générer une clé', exact: true }).click()
  await page.getByLabel('Nom de la clé', { exact: true }).fill('Générée synthétique')
  await page.getByRole('button', { name: 'Générer', exact: true }).click()
}

test('card list corruption is an explicit error and retry recovers on mobile and desktop', async () => {
  for (const width of [375, 1280]) {
    const { page, errors } = await fixture('card-read-denied', width)
    try {
      await page.evaluate(() => { history.pushState(null, '', '/cards'); dispatchEvent(new PopStateEvent('popstate')) })
      await page.waitForFunction(() => window.__cardReads > 0)
      await page.clock.fastForward('00:02')
      await page.getByRole('alert').getByText('Impossible de lire les cartes du coffre.', { exact: true }).waitFor()
      assert.equal(await page.getByText('Aucune carte bancaire enregistrée.', { exact: true }).count(), 0)
      assert.equal(await page.getByText(/SYNTHETIC-CIPHER/).count(), 0)
      await page.evaluate(() => { window.__allowCardRead = true })
      await page.getByRole('button', { name: 'Réessayer', exact: true }).click()
      await page.getByText('Carte synthétique', { exact: true }).waitFor()
      assert.equal(await page.getByRole('alert').count(), 0)
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 2))
      assert.deepEqual(errors, [])
    } finally { await page.close() }
  }
})

// Inspect the real provider's caches without adding product-side test exports.
async function cachedSecret(page) {
  return page.evaluate(() => {
    const root = document.getElementById('root')
    const container = root[Object.keys(root).find((key) => key.startsWith('__reactContainer$'))]
    const stack = [container.stateNode.current]
    while (stack.length) {
      const fiber = stack.pop()
      const client = fiber.memoizedProps?.client
      if (client?.getMutationCache) {
        return JSON.stringify({
          mutations: client.getMutationCache().getAll().map((entry) => entry.state),
          queries: client.getQueryCache().getAll().map((entry) => entry.state.data),
        }).includes('SYNTHETIC-KEY-ONLY')
      }
      if (fiber.child) stack.push(fiber.child)
      if (fiber.sibling) stack.push(fiber.sibling)
    }
    throw new Error('QueryClient provider not found')
  })
}

async function retainedInReact(page, sentinel) {
  return page.evaluate((sentinel) => {
    const root = document.getElementById('root')
    const container = root[Object.keys(root).find((key) => key.startsWith('__reactContainer$'))]
    const stack = [container.stateNode.current]
    const seen = new WeakSet()
    const contains = (value, depth = 0) => {
      if (typeof value === 'string') return value.includes(sentinel)
      if (!value || typeof value !== 'object' || depth > 8 || seen.has(value) || value instanceof Node) return false
      seen.add(value)
      const values = value instanceof Map || value instanceof Set ? [...value.values()] : Object.values(value)
      return values.some((entry) => contains(entry, depth + 1))
    }
    while (stack.length) {
      const fiber = stack.pop()
      if (typeof fiber.type === 'function') {
        for (let hook = fiber.memoizedState; hook; hook = hook.next) {
          if (contains(hook.memoizedState)) return true
        }
      }
      if (fiber.child) stack.push(fiber.child)
      if (fiber.sibling) stack.push(fiber.sibling)
    }
    return false
  }, sentinel)
}

for (const spec of [
  { route: '/passwords', first: 'SYNTHETIC-PASSWORD-ONLY', second: 'SYNTHETIC-SECOND-PASSWORD' },
  { route: '/cards', first: '4111111111111111', second: '5555555555554444' },
  { route: '/identities', first: 'SYNTHETIC-DOCUMENT-1', second: 'SYNTHETIC-DOCUMENT-2' },
]) {
  const toggle = (row) => row.getByRole('button', { name: /^(Révéler|Masquer)( N°| le mot de passe)?$/ })
  const go = async (page) => {
    await page.evaluate((route) => { history.pushState(null, '', route); dispatchEvent(new PopStateEvent('popstate')) }, spec.route)
    await page.locator('.workspace-row').first().waitFor()
  }
  test(`independent reveal deadlines ${spec.route}`, async () => {
    const { page, errors } = await fixture('two-entries', process.env.FLUXLOCK_SCREENSHOTS ? 390 : 1280)
    try {
      await go(page)
      const rows = page.locator('.workspace-row')
      await toggle(rows.nth(0)).click()
      await rows.nth(0).getByText(new RegExp(spec.first)).waitFor()
      await page.clock.fastForward('00:50')
      await toggle(rows.nth(1)).click()
      await rows.nth(1).getByText(new RegExp(spec.second)).waitFor()
      await page.clock.fastForward('00:11')
      assert.equal(await rows.nth(0).getByText(new RegExp(spec.first)).count(), 0)
      assert.equal(await rows.nth(1).getByText(new RegExp(spec.second)).count(), 1)
      if (process.env.FLUXLOCK_SCREENSHOTS) {
        await mkdir(process.env.FLUXLOCK_SCREENSHOTS, { recursive: true })
        await page.screenshot({ path: path.join(process.env.FLUXLOCK_SCREENSHOTS, `reveals-${spec.route.slice(1)}-independent-mobile.png`), fullPage: true })
      }
      await page.clock.fastForward('00:50')
      assert.equal(await rows.nth(1).getByText(new RegExp(spec.second)).count(), 0)
      assert.equal(await retainedInReact(page, spec.first), false)
      assert.equal(await retainedInReact(page, spec.second), false)
      assert.deepEqual(errors, [])
    } finally { await page.close() }
  })
  test(`hiding drops revealed data and next reveal reloads ${spec.route}`, async () => {
    const { page, errors } = await fixture()
    try {
      await go(page)
      const row = page.locator('.workspace-row').first()
      await toggle(row).click()
      await row.getByText(new RegExp(spec.first)).waitFor()
      await toggle(row).click()
      assert.equal(await retainedInReact(page, spec.first), false)
      await toggle(row).click()
      await row.getByText(new RegExp(spec.first)).waitFor()
      assert.equal(await page.evaluate(() => window.__secretCalls), 2)
      assert.deepEqual(errors, [])
    } finally { await page.close() }
  })
  test(`cancelled reveal cannot return late ${spec.route}`, async () => {
    const { page, errors } = await fixture('delayed-secrets')
    try {
      await go(page)
      const row = page.locator('.workspace-row').first()
      await toggle(row).click()
      await page.waitForFunction(() => window.__pendingSecrets.length > 0)
      await toggle(row).click()
      await page.evaluate(() => window.__pendingSecrets.forEach((finish) => finish()))
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))))
      assert.equal(await row.getByText(new RegExp(spec.first)).count(), 0)
      assert.equal(await retainedInReact(page, spec.first), false)
      assert.deepEqual(errors, [])
    } finally { await page.close() }
  })
  test(`old reply cannot renew a newer reveal ${spec.route}`, async () => {
    const { page, errors } = await fixture('delayed-secrets')
    try {
      await go(page)
      const row = page.locator('.workspace-row').first()
      await toggle(row).click()
      await page.waitForFunction(() => window.__pendingSecrets.length === 1)
      await toggle(row).click()
      await toggle(row).click()
      await page.waitForFunction(() => window.__pendingSecrets.length === 2)
      await page.evaluate(() => window.__pendingSecrets[1]())
      await row.getByText(new RegExp(spec.first)).waitFor()
      await page.clock.fastForward('00:50')
      await page.evaluate(() => window.__pendingSecrets[0]())
      await page.clock.fastForward('00:11')
      assert.equal(await row.getByText(new RegExp(spec.first)).count(), 0)
      assert.equal(await retainedInReact(page, spec.first), false)
      assert.deepEqual(errors, [])
    } finally { await page.close() }
  })
  test(`clock corrections preserve reveal expiry ${spec.route}`, async () => {
    const { page, errors } = await fixture()
    try {
      await go(page)
      const row = page.locator('.workspace-row').first()
      await toggle(row).click()
      await row.getByText(new RegExp(spec.first)).waitFor()
      await page.clock.setSystemTime(new Date('2026-11-26T11:00:00Z'))
      await page.clock.fastForward('01:01')
      assert.equal(await row.getByText(new RegExp(spec.first)).count(), 0)
      await toggle(row).click()
      await row.getByText(new RegExp(spec.first)).waitFor()
      await page.clock.setSystemTime(new Date('2026-11-26T13:00:00Z'))
      await page.evaluate(() => window.dispatchEvent(new Event('pageshow')))
      await row.getByText(new RegExp(spec.first)).waitFor({ state: 'hidden' })
      assert.equal(await retainedInReact(page, spec.first), false)
      assert.deepEqual(errors, [])
    } finally { await page.close() }
  })
  test(`navigation drops pending reveal ${spec.route}`, async () => {
    const { page, errors } = await fixture('delayed-secrets')
    try {
      await go(page)
      await toggle(page.locator('.workspace-row').first()).click()
      await page.waitForFunction(() => window.__pendingSecrets.length === 1)
      await page.evaluate(() => { history.pushState(null, '', '/keys'); dispatchEvent(new PopStateEvent('popstate')) })
      await page.getByRole('heading', { name: 'Clés cryptographiques', exact: true }).waitFor()
      await page.evaluate(() => window.__pendingSecrets[0]())
      await go(page)
      assert.equal(await page.getByText(new RegExp(spec.first)).count(), 0)
      assert.equal(await retainedInReact(page, spec.first), false)
      assert.deepEqual(errors, [])
    } finally { await page.close() }
  })
}

for (const spec of [{ route: '/passwords', button: 'Copier le mot de passe', secret: 'SYNTHETIC-PASSWORD-ONLY' }, { route: '/cards', button: 'Copier le numéro', secret: '4111111111111111' }]) {
  test(`copy alone does not retain a reveal ${spec.route}`, async () => {
    const { page, errors } = await fixture()
    try {
      await page.evaluate((route) => { history.pushState(null, '', route); dispatchEvent(new PopStateEvent('popstate')) }, spec.route)
      await page.getByRole('button', { name: spec.button, exact: true }).click()
      await page.waitForFunction((secret) => window.__clipboard === secret, spec.secret)
      assert.equal(await retainedInReact(page, spec.secret), false)
      await page.getByRole('button', { name: /^Révéler( N°| le mot de passe)?$/ }).click()
      await page.getByText(new RegExp(spec.secret)).waitFor()
      assert.equal(await page.evaluate(() => window.__secretCalls), 2)
      assert.deepEqual(errors, [])
    } finally { await page.close() }
  })
}

test('password reveal always resolves an owned ID instead of trusting the list value', async () => {
  const { page, errors } = await fixture('untrusted-password-list')
  try {
    await page.evaluate(() => { history.pushState(null, '', '/passwords'); dispatchEvent(new PopStateEvent('popstate')) })
    const row = page.locator('.workspace-row').first()
    await row.getByRole('button', { name: 'Révéler le mot de passe', exact: true }).click()
    await row.getByText('SYNTHETIC-PASSWORD-ONLY', { exact: true }).waitFor()
    assert.equal(await page.getByText('UNTRUSTED-LIST-VALUE', { exact: true }).count(), 0)
    const requests = await page.evaluate(() => window.__passwordRequests)
    assert.equal(requests.length, 1)
    assert.equal(requests[0].id, 1)
    assert.equal(Object.hasOwn(requests[0], 'encrypted'), false)
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

test('cancelled password edit cannot reopen after a late native reply', async () => {
  const { page, errors } = await fixture('delayed-password-edit')
  try {
    await page.evaluate(() => { history.pushState(null, '', '/passwords'); dispatchEvent(new PopStateEvent('popstate')) })
    await page.getByRole('button', { name: 'Modifier Identifiant synthétique', exact: true }).click()
    await page.waitForFunction(() => window.__pendingSecrets.length === 1)
    await page.keyboard.press('Escape')
    await page.evaluate(() => window.__pendingSecrets[0]())
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))))
    assert.equal(await page.getByRole('dialog', { name: 'Modifier le mot de passe' }).count(), 0)
    assert.equal(await retainedInReact(page, 'SYNTHETIC-PASSWORD-ONLY'), false)
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

test('late password edit reply cannot replace another records secret', async () => {
  const { page, errors } = await fixture('delayed-password-edit')
  try {
    await page.evaluate(() => { history.pushState(null, '', '/passwords'); dispatchEvent(new PopStateEvent('popstate')) })
    await page.getByRole('button', { name: 'Modifier Identifiant synthétique', exact: true }).click()
    await page.waitForFunction(() => window.__pendingSecrets.length === 1)
    await page.keyboard.press('Escape')
    await page.getByRole('button', { name: 'Modifier Second identifiant', exact: true }).click()
    await page.waitForFunction(() => window.__pendingSecrets.length === 2)
    await page.evaluate(() => window.__pendingSecrets[1]())
    const edit = page.getByRole('dialog', { name: 'Modifier le mot de passe' })
    await edit.getByLabel('Mot de passe', { exact: true }).waitFor()
    assert.equal(await edit.getByLabel('Mot de passe', { exact: true }).inputValue(), 'SYNTHETIC-SECOND-PASSWORD')
    await page.evaluate(() => window.__pendingSecrets[0]())
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))))
    assert.equal(await edit.getByLabel('Titre', { exact: true }).inputValue(), 'Second identifiant')
    assert.equal(await edit.getByLabel('Mot de passe', { exact: true }).inputValue(), 'SYNTHETIC-SECOND-PASSWORD')
    assert.equal(await retainedInReact(page, 'SYNTHETIC-PASSWORD-ONLY'), false)
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

test('failed password edit closes instead of proposing an empty replacement', async () => {
  const { page, errors } = await fixture('password-read-denied')
  try {
    await page.evaluate(() => { history.pushState(null, '', '/passwords'); dispatchEvent(new PopStateEvent('popstate')) })
    await page.getByRole('button', { name: 'Modifier Identifiant synthétique', exact: true }).click()
    await page.getByText('Impossible d’ouvrir cet identifiant.', { exact: true }).waitFor()
    assert.equal(await page.getByRole('dialog', { name: 'Modifier le mot de passe' }).count(), 0)
    assert.equal(await retainedInReact(page, 'SYNTHETIC-PASSWORD-ONLY'), false)
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

test('a slightly early timer callback reschedules expiry', async () => {
  const { page, errors } = await fixture()
  try {
    await page.evaluate(() => {
      history.pushState(null, '', '/cards'); dispatchEvent(new PopStateEvent('popstate'))
      const schedule = window.setTimeout.bind(window)
      window.setTimeout = (callback, delay, ...args) => schedule(callback, delay > 59_000 && delay <= 60_000 ? delay - 1 : delay, ...args)
    })
    await page.getByRole('button', { name: 'Révéler', exact: true }).click()
    await page.getByText(/4111111111111111/).waitFor()
    await page.clock.runFor(61_000)
    assert.equal(await page.getByText(/4111111111111111/).count(), 0)
    assert.equal(await retainedInReact(page, '4111111111111111'), false)
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

for (const mode of ['delayed-linked', 'invalid-linked', 'future-linked']) {
  test(`linked TOTP rejects an unusable validity window (${mode})`, async () => {
    const { page, errors } = await fixture(mode)
    try {
      await page.evaluate(() => { history.pushState(null, '', '/passwords'); dispatchEvent(new PopStateEvent('popstate')) })
      await page.getByRole('button', { name: 'Code 2FA', exact: true }).click()
      if (mode === 'delayed-linked') {
        await page.waitForFunction(() => typeof window.__finishLinked === 'function')
        await page.clock.fastForward('01:01')
        await page.evaluate(() => window.__finishLinked())
      }
      await page.waitForFunction(() => window.__linkedReturned)
      await page.getByText('Le code 2FA reçu est expiré ou invalide. Réessayez.', { exact: true }).waitFor()
      assert.equal(await page.evaluate(() => window.__clipboardWrites), 0)
      assert.equal(await page.getByText(/012345/).count(), 0)
      assert.deepEqual(errors, [])
    } finally { await page.close() }
  })
}

test('linked TOTP hides at the native boundary on page resume', async () => {
  const { page, errors } = await fixture('linked', 390)
  try {
    await page.evaluate(() => { history.pushState(null, '', '/passwords'); dispatchEvent(new PopStateEvent('popstate')) })
    await page.getByRole('button', { name: 'Code 2FA', exact: true }).click()
    await page.waitForFunction(() => window.__clipboard === '012345')
    await page.getByRole('button', { name: /012345/ }).waitFor()
    await page.clock.setSystemTime(new Date('2026-11-26T12:02:00Z'))
    await page.evaluate(() => window.dispatchEvent(new Event('pageshow')))
    await page.getByRole('button', { name: 'Code 2FA', exact: true }).waitFor()
    assert.equal(await page.getByText(/012345/).count(), 0)
    await page.getByRole('button', { name: 'Code 2FA', exact: true }).click()
    await page.waitForFunction(() => window.__linkedCalls === 2)
    await page.getByRole('button', { name: /012345/ }).waitFor()
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

test('linked TOTP clipboard refusal has no false success or secret toast', async () => {
  const { page, errors } = await fixture('denied-linked')
  try {
    await page.evaluate(() => { history.pushState(null, '', '/passwords'); dispatchEvent(new PopStateEvent('popstate')) })
    await page.getByRole('button', { name: 'Code 2FA', exact: true }).click()
    await page.getByText('La copie a échoué.', { exact: true }).waitFor()
    assert.equal(await page.locator('.toast-item').filter({ hasText: /copié|012345/ }).count(), 0)
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

test('linked TOTP expiring during clipboard write is refused and cleared', async () => {
  const { page, errors } = await fixture('linked')
  try {
    await page.evaluate(() => {
      history.pushState(null, '', '/passwords'); dispatchEvent(new PopStateEvent('popstate'))
      window.__delayWrite = true
    })
    await page.getByRole('button', { name: 'Code 2FA', exact: true }).click()
    await page.waitForFunction(() => typeof window.__finishWrite === 'function')
    await page.clock.fastForward('01:01')
    await page.evaluate(() => { window.__delayWrite = false; window.__finishWrite() })
    await page.getByText('La copie a échoué.', { exact: true }).waitFor()
    assert.equal(await page.evaluate(() => window.__clipboard), '')
    assert.equal(await page.locator('.toast-item').filter({ hasText: /Copié|012345/ }).count(), 0)
    assert.equal(await page.getByText(/012345/).count(), 0)
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

test('linked TOTP preserves eight digits and leading zeros', async () => {
  const { page, errors } = await fixture('eight-linked', 390)
  try {
    await page.evaluate(() => { history.pushState(null, '', '/passwords'); dispatchEvent(new PopStateEvent('popstate')) })
    await page.getByRole('button', { name: 'Code 2FA', exact: true }).click()
    await page.waitForFunction(() => window.__clipboard === '00123456')
    await page.getByRole('button', { name: /00123456/ }).waitFor()
    assert.equal(await page.getByRole('button', { name: 'Copier le mot de passe', exact: true }).locator('svg.lucide-check').count(), 0)
    assert.equal(await page.locator('.toast-item').filter({ hasText: /00123456/ }).count(), 0)
    assert.deepEqual(errors, [])
    if (process.env.FLUXLOCK_SCREENSHOTS) {
      await mkdir(process.env.FLUXLOCK_SCREENSHOTS, { recursive: true })
      await page.screenshot({ path: path.join(process.env.FLUXLOCK_SCREENSHOTS, 'linked-totp-eight-digits-mobile.png'), fullPage: true })
    }
  } finally { await page.close() }
})

test('generated key hides after 60 seconds without a secret in Query caches', async () => {
  const { page, errors } = await fixture('normal', 390)
  try {
    await generate(page)
    await page.locator('textarea[readonly]').waitFor()
    assert.equal(await cachedSecret(page), false)
    await page.clock.fastForward('01:01')
    await page.getByRole('dialog').waitFor({ state: 'hidden' })
    assert.equal(await page.locator('textarea[readonly]').count(), 0)
    assert.deepEqual(errors, [])
    if (process.env.FLUXLOCK_SCREENSHOTS) {
      await mkdir(process.env.FLUXLOCK_SCREENSHOTS, { recursive: true })
      await page.screenshot({ path: path.join(process.env.FLUXLOCK_SCREENSHOTS, 'keys-expired-mobile.png'), fullPage: true })
    }
  } finally { await page.close() }
})

test('closing a revealed key drops caches and next reveal decrypts again', async () => {
  const { page, errors } = await fixture()
  try {
    await page.getByRole('button', { name: 'Consulter Clé synthétique', exact: true }).click()
    await page.locator('textarea[readonly]').waitFor()
    await page.getByRole('dialog').getByRole('button', { name: 'Fermer', exact: true }).first().click()
    assert.equal(await cachedSecret(page), false)
    await page.getByRole('button', { name: 'Consulter Clé synthétique', exact: true }).click()
    await page.locator('textarea[readonly]').waitFor()
    assert.equal(await page.evaluate(() => window.__decryptCalls), 2)
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

test('closed generation never reopens a late result or unnecessarily decrypts', async () => {
  const { page, errors } = await fixture('delayed-create')
  try {
    await generate(page)
    await page.waitForFunction(() => typeof window.__finishCreate === 'function')
    await page.getByRole('dialog').getByRole('button', { name: 'Annuler', exact: true }).click()
    await page.evaluate(() => window.__finishCreate())
    await page.getByRole('button', { name: 'Consulter Générée synthétique', exact: true }).waitFor()
    assert.equal(await page.getByRole('dialog').count(), 0)
    assert.equal(await page.evaluate(() => window.__decryptCalls), 0)
    assert.equal(await cachedSecret(page), false)
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

test('closing the import form drops entered secret data', async () => {
  const { page, errors } = await fixture()
  try {
    await page.getByRole('button', { name: 'Importer une clé', exact: true }).click()
    await page.getByLabel('Données de la clé', { exact: true }).fill('SYNTHETIC-IMPORT-ONLY')
    await page.getByRole('button', { name: 'Annuler', exact: true }).click()
    await page.getByRole('button', { name: 'Importer une clé', exact: true }).click()
    assert.equal(await page.getByLabel('Données de la clé', { exact: true }).inputValue(), '')
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

test('copy refusal has an error and no success notification', async () => {
  const { page, errors } = await fixture('denied')
  try {
    await page.getByRole('button', { name: 'Consulter Clé synthétique', exact: true }).click()
    await page.getByRole('dialog').getByRole('button', { name: 'Copier', exact: true }).click()
    await page.getByText('La copie de la clé a échoué.', { exact: true }).waitFor()
    assert.equal(await page.getByText(/copié —/).count(), 0)
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

for (const route of ['passwords', 'cards', 'identities']) {
  test(`copy refusal is reported by ${route} without false success`, async () => {
    const { page, errors } = await fixture('denied')
    try {
      await page.evaluate((route) => { history.pushState(null, '', `/${route}`); dispatchEvent(new PopStateEvent('popstate')) }, route)
      if (route === 'passwords') await page.getByRole('button', { name: 'Copier le mot de passe', exact: true }).click()
      if (route === 'cards') await page.getByRole('button', { name: 'Copier le numéro', exact: true }).click()
      if (route === 'identities') {
        await page.getByRole('button', { name: 'Attestation déclarative', exact: true }).click()
        await page.getByLabel('Nom complet', { exact: true }).check()
        await page.getByRole('button', { name: 'Générer l’attestation', exact: true }).click()
        await page.getByRole('button', { name: 'Copier l’attestation SD-JWT', exact: true }).click()
      }
      await page.getByText('La copie a échoué.', { exact: true }).waitFor()
      assert.equal(await page.locator('.toast-item').filter({ hasText: /copié/i }).count(), 0)
      assert.deepEqual(errors, [])
    } finally { await page.close() }
  })
}

for (const mode of ['normal', 'read-denied']) {
  test(`clipboard preserves newer user data at expiry (${mode})`, async () => {
    const { page } = await fixture(mode)
    try {
      await page.evaluate(async () => {
        const { copyVaultText } = await import('/src/lib/vault-clipboard.ts')
        await copyVaultText('SYNTHETIC-COPY', 30_000)
        window.__clipboard = 'NEW USER CONTENT'
      })
      await page.clock.fastForward('00:31')
      await page.waitForFunction(() => window.__clipboardReads > 0)
      assert.equal(await page.evaluate(() => window.__clipboard), 'NEW USER CONTENT')
    } finally { await page.close() }
  })
}

test('leaving the password page before decryption finishes prevents a late copy', async () => {
  const { page, errors } = await fixture('delayed-password')
  try {
    await page.evaluate(() => { history.pushState(null, '', '/passwords'); dispatchEvent(new PopStateEvent('popstate')) })
    await page.getByRole('button', { name: 'Copier le mot de passe', exact: true }).click()
    await page.waitForFunction(() => typeof window.__finishPassword === 'function')
    await page.evaluate(() => { history.pushState(null, '', '/keys'); dispatchEvent(new PopStateEvent('popstate')) })
    await page.getByRole('heading', { name: 'Clés cryptographiques', exact: true }).waitFor()
    await page.evaluate(() => window.__finishPassword())
    await page.getByText('La copie a échoué.', { exact: true }).waitFor()
    assert.equal(await page.evaluate(() => window.__clipboard), '')
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

test('late revealed key after a vault switch never appears in the new vault', async () => {
  const { page, errors } = await fixture('delayed-decrypt')
  try {
    await page.getByRole('button', { name: 'Consulter Clé synthétique', exact: true }).click()
    await page.waitForFunction(() => typeof window.__finishDecrypt === 'function')
    await page.evaluate(async () => {
      const { useAuthStore } = await import('/src/stores/authStore.ts')
      useAuthStore.getState().acceptNativeLock()
      useAuthStore.getState().setSelectedVault({ id: 'other-fixture', name: 'Autre coffre', schema_version: 1, created_at: 'fixture' })
      useAuthStore.getState().setAuth({ id: '1', username: 'fixture', email: 'fixture@example.test' }, 'other-token')
      window.__finishDecrypt()
    })
    await page.waitForFunction(async () => {
      const { currentVault } = await import('/src/lib/vault-context.ts')
      return currentVault().id === 'other-fixture'
    })
    assert.equal(await page.locator('textarea[readonly]').count(), 0)
    assert.equal(await cachedSecret(page), false)
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

test('a clipboard write finishing after its page is unmounted is erased and rejected', async () => {
  const { page, errors } = await fixture()
  try {
    await page.getByRole('button', { name: 'Consulter Clé synthétique', exact: true }).click()
    await page.evaluate(() => { window.__delayWrite = true })
    await page.getByRole('dialog').getByRole('button', { name: 'Copier', exact: true }).click()
    await page.waitForFunction(() => typeof window.__finishWrite === 'function')
    await page.evaluate(() => { history.pushState(null, '', '/passwords'); dispatchEvent(new PopStateEvent('popstate')) })
    await page.getByRole('heading', { name: 'Mots de passe', exact: true }).waitFor()
    await page.evaluate(() => { window.__delayWrite = false; window.__finishWrite() })
    await page.waitForFunction(() => window.__clipboardWrites > 0)
    await page.waitForFunction(() => window.__clipboard === '')
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

test('identity attestation requires explicit claims and describes self issuance', async () => {
  const { page, errors } = await fixture('normal', 390)
  try {
    await page.evaluate(() => { history.pushState(null, '', '/identities'); dispatchEvent(new PopStateEvent('popstate')) })
    await page.getByRole('button', { name: 'Attestation déclarative', exact: true }).click()
    const selection = page.getByRole('dialog', { name: 'Choisir les attributs à divulguer', exact: true })
    assert.ok(await selection.getByRole('button', { name: 'Générer l’attestation', exact: true }).isDisabled())
    assert.deepEqual(await page.evaluate(() => window.__claimRequests), [])
    await selection.getByLabel('Nom complet', { exact: true }).check()
    if (process.env.FLUXLOCK_SCREENSHOTS) {
      await mkdir(process.env.FLUXLOCK_SCREENSHOTS, { recursive: true })
      await page.screenshot({ path: path.join(process.env.FLUXLOCK_SCREENSHOTS, 'identity-selected-mobile.png'), fullPage: true })
    }
    await selection.getByRole('button', { name: 'Générer l’attestation', exact: true }).click()
    await page.getByRole('dialog', { name: 'Attestation déclarative SD-JWT', exact: true }).waitFor()
    assert.deepEqual(await page.evaluate(() => window.__claimRequests), [['full_name']])
    await page.getByText(/clé éphémère locale/).waitFor()
    await page.clock.fastForward('01:01')
    await page.getByRole('dialog').waitFor({ state: 'hidden' })
    assert.equal(await page.getByText('SYNTHETIC-TOKEN-ONLY', { exact: true }).count(), 0)
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

test('closing an attestation request discards its late result', async () => {
  const { page, errors } = await fixture('delayed-attestation')
  try {
    await page.evaluate(() => { history.pushState(null, '', '/identities'); dispatchEvent(new PopStateEvent('popstate')) })
    await page.getByRole('button', { name: 'Attestation déclarative', exact: true }).click()
    await page.getByLabel('Nom complet', { exact: true }).check()
    await page.getByRole('button', { name: 'Générer l’attestation', exact: true }).click()
    await page.waitForFunction(() => typeof window.__finishAttestation === 'function')
    await page.getByRole('button', { name: 'Annuler', exact: true }).click()
    await page.evaluate(() => window.__finishAttestation())
    await page.getByRole('button', { name: 'Attestation déclarative', exact: true }).click()
    const dialog = page.getByRole('dialog', { name: 'Choisir les attributs à divulguer', exact: true })
    assert.equal(await dialog.getByRole('checkbox').and(page.locator(':checked')).count(), 0)
    assert.equal(await page.getByText('SYNTHETIC-TOKEN-ONLY', { exact: true }).count(), 0)
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

test('key generation uses signature types and labels local random tokens honestly', async () => {
  const { page, errors } = await fixture()
  try {
    await page.getByRole('button', { name: 'Générer une clé', exact: true }).click()
    const dialog = page.getByRole('dialog')
    await dialog.getByLabel('Type', { exact: true }).selectOption('signature')
    assert.equal(await dialog.getByRole('option').filter({ hasText: /GPG/ }).count(), 0)
    await page.getByLabel('Nom de la clé', { exact: true }).fill('Signature synthétique')
    await page.getByRole('button', { name: 'Générer', exact: true }).click()
    await page.locator('textarea[readonly]').waitFor()
    assert.deepEqual(await page.evaluate(() => window.__keyRequests[0].request), { key_name: 'Signature synthétique', key_type: 'signature', algorithm: 'ML-DSA-65' })
    await dialog.getByRole('button', { name: 'Fermer', exact: true }).first().click()
    await page.getByRole('button', { name: 'Générer une clé', exact: true }).click()
    await page.getByText(/ne crée pas une clé active chez un fournisseur/).waitFor()
    assert.equal(await dialog.getByLabel('Algorithme', { exact: true }).inputValue(), 'random-256')
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

test('opaque key import is explicit and preserves supplied text', async () => {
  const { page, errors } = await fixture()
  try {
    await page.getByRole('button', { name: 'Importer une clé', exact: true }).click()
    const dialog = page.getByRole('dialog')
    await dialog.getByLabel('Type', { exact: true }).selectOption('opaque')
    await page.getByText('Le contenu sera chiffré sans validation de format cryptographique.', { exact: true }).waitFor()
    await page.getByLabel('Nom', { exact: true }).fill('Opaque synthétique')
    const data = '  contenu synthétique\navec espaces  '
    await page.getByLabel('Données de la clé', { exact: true }).fill(data)
    await page.getByRole('button', { name: 'Importer', exact: true }).click()
    await page.getByText('Clé importée', { exact: true }).waitFor()
    const request = await page.evaluate(() => window.__keyRequests[0].request)
    assert.equal(request.key_type, 'opaque')
    assert.equal(request.algorithm, 'opaque')
    assert.equal(request.key_data, data)
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

test('typed key rejection never falls back to opaque import', async () => {
  const { page, errors } = await fixture('invalid-key')
  try {
    await page.getByRole('button', { name: 'Importer une clé', exact: true }).click()
    const dialog = page.getByRole('dialog')
    await dialog.getByLabel('Type', { exact: true }).selectOption('ssh')
    await page.getByLabel('Nom', { exact: true }).fill('Mauvaise clé')
    await page.getByLabel('Données de la clé', { exact: true }).fill('not a valid synthetic key')
    await page.getByRole('button', { name: 'Importer', exact: true }).click()
    await page.getByRole('alert').getByText('Format de clé invalide ou paire incohérente', { exact: true }).waitFor()
    assert.equal(await page.evaluate(() => window.__keyRequests.length), 1)
    assert.equal(await dialog.getByLabel('Type', { exact: true }).inputValue(), 'ssh')
    assert.equal(await page.getByText('Clé importée', { exact: true }).count(), 0)
    assert.deepEqual(errors, [])
    if (process.env.FLUXLOCK_SCREENSHOTS) {
      await mkdir(process.env.FLUXLOCK_SCREENSHOTS, { recursive: true })
      await page.screenshot({ path: path.join(process.env.FLUXLOCK_SCREENSHOTS, 'typed-import-rejected.png'), fullPage: true })
    }
  } finally { await page.close() }
})

test('opaque key reveal and copy preserve every separator and whitespace', async () => {
  const { page, errors } = await fixture('opaque-key', 390)
  try {
    await page.getByRole('button', { name: 'Consulter Clé synthétique', exact: true }).click()
    await page.locator('textarea[readonly]').first().waitFor()
    assert.equal(await page.locator('textarea[readonly]').count(), 1)
    assert.equal(await page.locator('textarea[readonly]').inputValue(), '  SYNTHETIC|||OPAQUE|||COMPLETE\n  ')
    await page.getByRole('dialog').getByRole('button', { name: 'Copier', exact: true }).click()
    await page.waitForFunction(() => window.__clipboard === '  SYNTHETIC|||OPAQUE|||COMPLETE\n  ')
    assert.deepEqual(errors, [])
    if (process.env.FLUXLOCK_SCREENSHOTS) {
      await mkdir(process.env.FLUXLOCK_SCREENSHOTS, { recursive: true })
      await page.screenshot({ path: path.join(process.env.FLUXLOCK_SCREENSHOTS, 'opaque-key-complete-mobile.png'), fullPage: true })
    }
  } finally { await page.close() }
})

test('legacy GPG entries remain readable with their unqualified format label', async () => {
  const { page, errors } = await fixture('legacy-key')
  try {
    await page.getByText('Ancien type GPG (format non qualifié) · RSA-4096', { exact: true }).waitFor()
    await page.getByRole('button', { name: 'Consulter Archive importée', exact: true }).click()
    await page.locator('textarea[readonly]').waitFor()
    assert.equal(await page.getByRole('dialog').getByText('Ancien type GPG (format non qualifié)', { exact: true }).count(), 1)
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

test('clipboard clears its own copy on lock and refuses a late pending copy', async () => {
  const { page, errors } = await fixture()
  try {
    await page.getByRole('button', { name: 'Consulter Clé synthétique', exact: true }).click()
    await page.getByRole('dialog').getByRole('button', { name: 'Copier', exact: true }).click()
    await page.waitForFunction(() => window.__clipboard === 'SYNTHETIC-KEY-ONLY')
    await page.evaluate(async () => {
      const { useAuthStore } = await import('/src/stores/authStore.ts')
      await useAuthStore.getState().clearAuth()
    })
    await page.waitForFunction(() => window.__clipboard === '')
    // Test the still-pending write path separately from already-owned contents.
    await page.evaluate(async () => {
      const { copyVaultText, clearVaultClipboard } = await import('/src/lib/vault-clipboard.ts')
      const { setVaultToken } = await import('/src/lib/vault-context.ts')
      setVaultToken('new-fixture-session')
      window.__delayWrite = true
      window.__copyResult = copyVaultText('LATE-SYNTHETIC-COPY', 30_000).then(() => 'success', () => 'rejected')
      window.__clearLate = clearVaultClipboard
    })
    await page.waitForFunction(() => typeof window.__finishWrite === 'function')
    await page.evaluate(() => { window.__delayWrite = false; void window.__clearLate(); window.__finishWrite() })
    assert.equal(await page.evaluate(() => window.__copyResult), 'rejected')
    assert.equal(await page.evaluate(() => window.__clipboard), '')
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

 test('passkey manager directs enrollment to the site and has no invented local ceremony', async () => {
  const {page,errors}=await fixture('normal')
  try {
    await page.evaluate(()=>{history.pushState(null,'','/passkeys');dispatchEvent(new PopStateEvent('popstate'))})
    await page.getByRole('heading',{name:'Passkeys',exact:true}).waitFor()
    await page.getByText('Fixture (example.test)',{exact:true}).waitFor()
    assert.equal(await page.getByRole('button',{name:/Signer assertion|Nouvelle Passkey|Générer la paire/}).count(),0)
    await page.getByText(/lancez la création ou la connexion depuis le site/).waitFor()
    assert.deepEqual(errors,[])
  } finally {await page.close()}
})
