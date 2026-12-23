import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
const require = createRequire(import.meta.url)
const { chromium } = require(process.env.FLUXLOCK_PLAYWRIGHT || 'playwright-core')
const browser = await chromium.launch({ executablePath: process.env.FLUXLOCK_BROWSER, headless: true })
try {
  for (const width of [375, 1280]) {
    const page = await browser.newPage({ viewport: { width, height: 860 } })
    const errors = []
    page.on('pageerror', error => errors.push(error.message))
    await page.addInitScript(() => {
      const folders = [{ id: 'default', parent_id: null, name: 'Par défaut' }, { id: 'folder-parent', parent_id: null, name: 'Travail' }]
      const members = [
        { kind: 'passwords', id: 1, folder_id: 'default', title: null },
        { kind: 'passwords', id: 2, folder_id: 'folder-parent', title: null },
        { kind: 'secure_files', id: 1, folder_id: 'folder-parent', title: null },
        { kind: 'secure_files', id: 2, folder_id: 'default', title: null },
        { kind: 'totp_entries', id: 1, folder_id: 'folder-parent', title: 'OTP fictif' },
        { kind: 'totp_entries', id: 2, folder_id: 'default', title: 'OTP personnel' },
        { kind: 'secure_keys', id: 1, folder_id: 'folder-parent', title: null },
        { kind: 'secure_keys', id: 2, folder_id: 'default', title: null },
      ]
      window.__folderCalls = []
      window.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener: () => {} }
      window.__TAURI_INTERNALS__ = {
        transformCallback: () => 1,
        invoke: async (command, args) => {
          switch (command) {
            case 'init_local_db': return 'ready'
            case 'list_vaults': return { vaults: [{ id: 'legacy', name: 'Personnel', schema_version: 1, created_at: 'fixture' }], selected_vault_id: 'legacy', unlocked_vault_id: null }
            case 'has_existing_user': return true
            case 'check_login_delay': return 0
            case 'check_biometric': return { available: false, enrolled: false, requires_password: true }
            case 'local_login': return { success: true, token: 'test', user_id: 1, username: 'fixture' }
            case 'check_auto_lock': return { locked: false }
            case 'get_security_status': return { is_readonly: false }
            case 'get_passwords': return ['Compte fictif', 'Compte travail'].map((title, i) => ({ id: i + 1, title, password: '', username: '', user_id: 1, created_at: '2026-12-20', updated_at: '2026-12-20' }))
            case 'get_secure_files': return ['Fichier fictif', 'Fichier personnel'].map((filename, i) => ({ id: i + 1, filename, file_size: 10, mime_type: 'text/plain', created_at: '2026-12-20', user_id: 1 }))
            case 'get_secure_keys': return ['Clé travail', 'Clé personnelle'].map((key_name, i) => ({ id: i + 1, key_name, key_type: 'encryption', algorithm: 'AES-256-GCM', key_data: '', created_at: '2026-12-20' }))
            case 'get_totp_authenticators': return ['OTP fictif', 'OTP personnel'].map((issuer, i) => ({ id: i + 1, issuer, account: 'fixture', source: 'standalone', code: '123456', period: 30, remaining_seconds: 20, valid_until_unix: Math.floor(Date.now()/1000) + 20, digits: 6, algorithm: 'SHA1' }))
            case 'list_vault_folders': return { folders: structuredClone(folders), members: structuredClone(members) }
            case 'change_vault_folder': {
              if (args.context.vault_id !== 'legacy' || args.context.token !== 'test') throw new Error('Session invalide')
              const request = args.request
              window.__folderCalls.push(request)
              switch (request.action) {
                case 'create': folders.push({ id: 'folder-child', parent_id: request.parent_id, name: request.name }); break
                case 'assign': members.find(m => m.id === request.id && m.kind === request.kind).folder_id = request.folder_id; break
                case 'edit': Object.assign(folders.find(f => f.id === request.id), { name: request.name, parent_id: request.parent_id }); break
                case 'delete': folders.splice(folders.findIndex(f => f.id === request.id), 1); break
              }
              return
            }
            default: return []
          }
        },
      }
    })
    await page.goto((process.env.FLUXLOCK_TEST_URL || 'http://127.0.0.1:5173') + '/login')
    await page.getByLabel('Mot de passe maître', { exact: true }).fill('mot de passe fictif')
    await page.getByRole('button', { name: 'Déverrouiller', exact: true }).click()
    await page.waitForURL(url => !url.pathname.includes('login'))
    const navigate = async (name) => {
      if (width < 768) {
        await page.getByRole('button', { name: 'Plus', exact: true }).click()
        await page.getByRole('dialog').getByRole('link', { name, exact: true }).click()
      } else {
        await page.getByRole('navigation', { name: 'Navigation principale' }).getByRole('link', { name, exact: true }).click()
      }
    }
    if (width < 768) {
      const bottom = page.getByRole('navigation', { name: 'Navigation mobile' })
      for (const [name, path] of [['Identifiants', '/passwords'], ['Fichiers', '/files'], ['Transferts', '/transfer']]) {
        assert.equal(await bottom.getByRole('link', { name, exact: true }).getAttribute('href'), path)
      }
    }
    await navigate('Dossiers')
    await page.getByRole('heading', { name: 'Dossiers', exact: true }).waitFor()
    await page.getByRole('button', { name: 'Par défaut 4', exact: true }).waitFor()
    await page.getByRole('button', { name: 'Travail 4', exact: true }).click()
    await page.getByText('Fichier fictif', { exact: true }).waitFor()
    await page.getByText('OTP fictif', { exact: true }).waitFor()
    await page.getByText('Compte travail', { exact: true }).waitFor()
    await page.getByText('Clé travail', { exact: true }).waitFor()
    await page.getByRole('button', { name: 'Nouveau dossier' }).click()
    await page.getByLabel('Nom du dossier').fill('Projets')
    await page.getByRole('button', { name: 'Enregistrer', exact: true }).click()
    await page.getByRole('button', { name: 'Projets 0', exact: true }).waitFor()
    await page.getByRole('button', { name: 'Toutes les fiches 8' }).click()
    await page.getByLabel('Dossier de Compte fictif').selectOption('folder-child')
    await page.getByRole('button', { name: 'Projets 1', exact: true }).click()
    await page.getByText('Compte fictif', { exact: true }).waitFor()
    for (const [type, first, second] of [
      ['Mots de passe', 'Compte fictif', 'Compte travail'],
      ['Fichiers', 'Fichier fictif', 'Fichier personnel'],
      ['Clés cryptographiques', 'Clé travail', 'Clé personnelle'],
      ['Codes 2FA', 'OTP fictif', 'OTP personnel'],
    ]) {
      await navigate(type)
      await page.getByText(first, { exact: true }).first().waitFor()
      await page.getByText(second, { exact: true }).first().waitFor()
    }
    await navigate('Dossiers')
    await page.getByRole('button', { name: 'Projets 1', exact: true }).click()
    await page.getByRole('button', { name: 'Modifier' }).click()
    await page.getByLabel('Nom du dossier').fill('Projets 2026')
    await page.getByRole('button', { name: 'Enregistrer', exact: true }).click()
    await page.getByRole('button', { name: 'Projets 2026 1', exact: true }).waitFor()
    await page.getByLabel('Dossier de Compte fictif').selectOption('default')
    await page.getByRole('button', { name: 'Projets 2026 0', exact: true }).waitFor()
    await page.getByRole('button', { name: 'Supprimer', exact: true }).click()
    await page.getByRole('dialog').getByRole('button', { name: 'Supprimer', exact: true }).click()
    await page.getByRole('button', { name: 'Projets 2026 0', exact: true }).waitFor({ state: 'detached' })
    const calls = await page.evaluate(() => window.__folderCalls)
    assert.deepEqual(calls.map(c => c.action), ['create', 'assign', 'edit', 'assign', 'delete'])
    assert.equal(calls[0].parent_id, 'folder-parent')
    assert.equal(calls[1].folder_id, 'folder-child')
    assert.deepEqual(errors, [])
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true)
    console.log(`PASS dossiers, classement, contenu mixte, navigation globale mots de passe/fichiers/clés/OTP, ${width}px`)
    await page.close()
  }
} finally { await browser.close() }
