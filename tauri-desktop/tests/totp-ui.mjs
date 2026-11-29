// Rendered TOTP lifecycle. IPC and clipboard are fixtures; native tests cover persistence.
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

async function fixture(mode, width = 1280) {
  const page = await browser.newPage({ viewport: { width, height: 960 } })
  const errors = []
  page.on('pageerror', (error) => errors.push(error.message))
  await page.clock.install({ time: new Date('2026-11-26T12:00:00Z') })
  await page.addInitScript((mode) => {
    const vault = { id: 'legacy', name: 'Personnel', schema_version: 1, created_at: 'fixture' }
    let token = null
    window.__totpCalls = 0
    window.__totpDelay = false
    Object.defineProperty(navigator, 'clipboard', { value: {
      writeText: async () => { if (mode === 'denied') throw new DOMException('Permission refusée', 'NotAllowedError') },
      readText: async () => '',
    } })
    window.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener: () => {} }
    window.__TAURI_INTERNALS__ = { transformCallback: () => 1, invoke: async (command) => {
      switch (command) {
        case 'init_local_db': return 'ready'
        case 'list_vaults': return { vaults: [vault], selected_vault_id: vault.id, unlocked_vault_id: token ? vault.id : null }
        case 'has_existing_user': return true
        case 'check_biometric': return { available: false, enrolled: false, requires_password: true }
        case 'check_login_delay': return 0
        case 'local_login': token = 'totp-fixture'; return { success: true, token, user_id: 1, username: 'fixture' }
        case 'local_logout': token = null; return
        case 'check_auto_lock': return { locked: !token }
        case 'get_security_status': return { is_readonly: false }
        case 'get_totp_authenticators':
          window.__totpCalls++
          if (mode === 'corrupt') throw new Error('Graine TOTP corrompue (entrée 1)')
          if (window.__totpDelay) await new Promise((resolve) => { window.__finishTotp = resolve })
          return [{ id: 1, source: 'standalone', issuer: 'Service synthétique', account: 'alice+test@example.test',
            code: '123456', period: 60, remaining_seconds: 60, valid_until_unix: 1795694460, digits: 6, algorithm: 'SHA1' }]
        case 'plugin:app|version': return '2.5.0'
        case 'plugin:updater|check': return null
        default: return []
      }
    } }
  }, mode)
  await page.goto(`${url}/login`)
  await page.getByLabel('Mot de passe maître', { exact: true }).fill('synthetic master password')
  await page.getByRole('button', { name: 'Déverrouiller', exact: true }).click()
  await page.getByRole('heading', { name: 'Votre coffre', exact: true }).waitFor()
  await page.evaluate(() => { history.pushState(null, '', '/totp'); dispatchEvent(new PopStateEvent('popstate')) })
  await page.getByRole('heading', { name: 'Authentificateur 2FA (TOTP)', exact: true }).waitFor()
  assert.match(page.url(), /\/totp$/)
  assert.ok((await page.title()).length > 0)
  assert.equal(await page.locator('vite-error-overlay').count(), 0)
  return { page, errors }
}

async function screenshot(page, name) {
  if (process.env.FLUXLOCK_SCREENSHOTS) {
    await mkdir(process.env.FLUXLOCK_SCREENSHOTS, { recursive: true })
    await page.screenshot({ path: path.join(process.env.FLUXLOCK_SCREENSHOTS, name), fullPage: true })
  }
}

test('clipboard refusal gives an error and no success or code in the toast', async () => {
  const { page, errors } = await fixture('denied')
  try {
    await page.getByRole('button', { name: 'Copier le code', exact: true }).click()
    await page.getByText('La copie du code a échoué.', { exact: true }).waitFor({ timeout: 3000 })
    assert.equal(await page.getByText(/copié —/).count(), 0)
    assert.deepEqual(errors, [])
  } finally { await page.close() }
})

test('expired code is hidden and cannot be copied while the next response is pending', async () => {
  const { page, errors } = await fixture('normal', 390)
  try {
    await page.getByText('123 456', { exact: true }).waitFor()
    await page.evaluate(() => { window.__totpDelay = true })
    await page.clock.fastForward('01:01')
    await page.getByText('Actualisation…', { exact: true }).waitFor({ timeout: 3000 })
    assert.equal(await page.getByText('123 456', { exact: true }).count(), 0)
    assert.ok(await page.getByRole('button', { name: 'Copier le code', exact: true }).isDisabled())
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 2))
    assert.deepEqual(errors, [])
    await screenshot(page, 'totp-expire-mobile.png')
  } finally { await page.close() }
})

test('a native corruption error is shown instead of an empty authenticator', async () => {
  const { page, errors } = await fixture('corrupt')
  try {
    await page.getByRole('alert').getByText(/Graine TOTP corrompue/).waitFor({ timeout: 6000 })
    assert.equal(await page.getByText(/Aucun code 2FA TOTP configuré/).count(), 0)
    assert.deepEqual(errors, [])
    await screenshot(page, 'totp-corruption.png')
  } finally { await page.close() }
})
