// Render the application with synthetic IPC, including the dedicated browser authorization window.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'

const require = createRequire(import.meta.url)
const { chromium } = require(process.env.FLUXLOCK_PLAYWRIGHT || 'playwright-core')
const url = process.env.FLUXLOCK_TEST_URL || 'http://127.0.0.1:5173'
const browser = await chromium.launch({ headless: true, executablePath: process.env.FLUXLOCK_BROWSER })

function fixture() {
  let authenticated = false
  let callbacks = 0
  const date = '2026-11-19T00:00:00Z'
  window.__calls = []
  window.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener() {} }
  window.__TAURI_INTERNALS__ = {
    transformCallback: () => ++callbacks,
    invoke: async (command, args) => {
      window.__calls.push(command)
      switch (command) {
        case 'init_local_db': return 'ready'
        case 'list_vaults': return { vaults: [{ id: 'legacy', name: 'Personnel', schema_version: 1, created_at: date }], selected_vault_id: 'legacy', unlocked_vault_id: null }
        case 'has_existing_user': return true
        case 'check_login_delay': return 0
        case 'local_login':
          if (args.credentials.password !== 'synthetic password') return { success: false, message: 'Mot de passe incorrect' }
          authenticated = true
          return { success: true, user_id: 1, token: 'synthetic-token', username: 'test' }
        case 'local_logout': authenticated = false; return
        case 'check_auto_lock': return { locked: !authenticated }
        case 'get_passwords': return [{ id: 1, title: 'Mots de passe', username: 'alice@example.test', password: 'synthetic-ciphertext', category: 'Travail', created_at: date }, { id: 2, title: '<img src=x onerror=window.languageXss=1>', username: 'bob@example.test', password: 'synthetic-ciphertext', created_at: date }]
        case 'list_notes': return { items: [], total: 0 }
        case 'list_vault_folders': return { folders: [], members: [] }
        case 'remote_sync_status': return { direct_supported: true, destinations: [] }
        case 'get_security_status': return { is_readonly: false, is_locked: false, threat_level: 'none', active_threats: [] }
        case 'get_filesystem_stats': return { total_events: 0, modifications: 0, creations: 0, deletions: 0, renames: 0, suspicious_extensions: 0, rapid_changes: 0, threat_level: 'none', monitored_paths: [], active_threats: [], monitoring_enabled: false }
        case 'get_isolation_mode': return false
        case 'check_biometric': return { enrolled: false, available: false }
        case 'autofill_settings': return { enabled: false, profiles: [] }
        case 'ssh_agent_status': return { running: false, keys: [], requests: [] }
        case 'cli_service_status': return { enabled: false, running: false, bundled_available: true, command_installed: false }
        case 'group_status': return { governed: false, own_key: 'self', role: 'legacy', members: [], incoming: [], can_create: false }
        case 'content_sync_status': return { space: 'test', peers: [], versions: 0, pending: 0, receiving: 0, conflicts: 0 }
        case 'transfer_get_sync_settings': return { enabled: false, devices: [] }
        case 'transfer_get_visibility': return false
        case 'search_backups': return { backups: [] }
        case 'autofill_prompt': return { kind: 'pair', fingerprint: 'A19E2D4F-809B164C' }
        case 'plugin:app|version': return '2.7.1'
        case 'plugin:updater|check': return null
        case 'plugin:event|listen': return 1
        default: return []
      }
    },
  }
}

try {
  for (const width of [1280, 375, 320]) {
    const context = await browser.newContext({ viewport: { width, height: 850 } })
    await context.addInitScript(fixture)
    const page = await context.newPage()
    const errors = []
    page.on('pageerror', error => errors.push(error.message))
    await page.goto(url)
    await page.getByRole('heading', { name: 'Déverrouiller le coffre' }).waitFor()
    assert.equal(await page.locator('html').getAttribute('lang'), 'fr')
    await page.getByLabel('Mot de passe maître', { exact: true }).fill('synthetic password')
    await page.getByRole('button', { name: 'Déverrouiller', exact: true }).click()
    await page.getByRole('heading', { name: 'Votre coffre', exact: true }).waitFor()
    if (width < 768) await page.getByRole('button', { name: 'Plus', exact: true }).click()
    await page.getByRole('link', { name: 'Paramètres', exact: true }).click()
    await page.getByRole('heading', { name: 'Paramètres', exact: true }).waitFor()
    await page.getByLabel('Nom du coffre', { exact: true }).fill('Brouillon non enregistré')
    await page.getByLabel('Langue de l’application', { exact: true }).selectOption('en')
    await page.getByRole('heading', { name: 'Settings', exact: true }).waitFor()
    await page.getByText('Developer mode', { exact: true }).waitFor()
    assert.equal(await page.locator('html').getAttribute('lang'), 'en')
    assert.equal(await page.getByLabel('Application language', { exact: true }).inputValue(), 'en')
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'English settings fit the viewport')
    assert.equal(await page.getByLabel('Vault name', { exact: true }).inputValue(), 'Brouillon non enregistré')
    assert.equal(await page.evaluate(() => localStorage.getItem('fluxlock:language')), 'en')
    assert.equal(await page.evaluate(() => window.__calls.filter(c => c === 'local_login' || c === 'local_logout').join(',')), 'local_login')
    if (width < 768) await page.getByRole('button', { name: 'More', exact: true }).click()
    await page.locator(width < 768 ? 'dialog' : 'aside').getByRole('link', { name: 'Passwords', exact: true }).click()
    await page.getByRole('heading', { name: 'Passwords', exact: true }).waitFor()
    await page.getByText('Mots de passe', { exact: true }).waitFor()
    await page.getByText('<img src=x onerror=window.languageXss=1>', { exact: true }).waitFor()
    assert.equal(await page.evaluate(() => window.languageXss), undefined)
    await page.getByRole('button', { name: 'New credential', exact: true }).click()
    await page.getByRole('dialog').getByRole('heading', { name: 'New password', exact: true }).waitFor()
    await page.getByRole('dialog').getByRole('button', { name: 'Cancel', exact: true }).click()

    // Navigate the actual sidebar to exercise the other localized pages.
    if (width === 1280) {
      for (const [link, heading, expected] of [
        ['Overview', 'Your vault', 'Vault contents'],
        ['Files', 'Encrypted files', 'Add file'],
        ['Notes', 'Notes', 'New note'],
        ['Cryptographic keys', 'Cryptographic keys', 'Generate key'],
        ['2FA codes', '2FA authenticator (TOTP)', 'Add a 2FA code'],
        ['Payment cards', 'Payment cards', 'New card'],
        ['Identity documents', 'Identity documents', 'New document'],
        ['Passkeys', 'Passkeys', 'Your passwordless sign-ins'],
        ['Folders', 'Folders', 'New folder'],
        ['Transfers', 'Transfer data', 'Send'],
        ['Backups', 'Backups', 'Local backups'],
        ['Security', 'Vault protection', 'Threat level'],
      ]) {
        await page.locator('aside').getByRole('link', { name: link, exact: true }).click()
        await page.getByRole('heading', { name: heading, exact: true, level: 1 }).waitFor()
        await page.getByText(expected, { exact: true }).first().waitFor()
      }
    }

    // Other webview receives the same preference and updates when it changes.
    const authorization = await context.newPage()
    await authorization.goto(url + '/autofill-auth?request=synthetic')
    await authorization.getByRole('heading', { name: 'Connect a browser' }).waitFor()
    assert.ok(await authorization.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'English authorization fits the viewport')
    if (width < 768) await page.getByRole('button', { name: 'More', exact: true }).click()
    await page.getByRole('link', { name: 'Settings', exact: true }).click()
    await page.getByLabel('Application language', { exact: true }).selectOption('fr')
    await page.getByRole('heading', { name: 'Paramètres', exact: true }).waitFor()
    await authorization.getByRole('heading', { name: 'Connecter un navigateur' }).waitFor()
    await page.getByLabel('Langue de l’application', { exact: true }).selectOption('en')
    await page.getByRole('heading', { name: 'Settings', exact: true }).waitFor()
    await page.getByRole('button', { name: 'Lock vault', exact: true }).click()
    await page.getByRole('heading', { name: 'Unlock vault', exact: true }).waitFor()
    await page.getByLabel('Master password', { exact: true }).fill('incorrect synthetic password')
    await page.getByRole('button', { name: 'Unlock', exact: true }).click()
    await page.getByText('Incorrect password', { exact: true }).waitFor()
    await page.reload()
    await page.getByRole('heading', { name: 'Unlock vault', exact: true }).waitFor()
    assert.equal(await page.locator('html').getAttribute('lang'), 'en')
    await page.evaluate(() => localStorage.setItem('fluxlock:language', 'invalid'))
    await page.reload()
    await page.getByRole('heading', { name: 'Déverrouiller le coffre', exact: true }).waitFor()
    assert.equal(await page.locator('html').getAttribute('lang'), 'fr')
    assert.deepEqual(errors, [])
    await context.close()
    console.log('language preference, session, user data, persistence and authorization window:', width, 'px — OK')
  }
} finally {
  await browser.close()
}
