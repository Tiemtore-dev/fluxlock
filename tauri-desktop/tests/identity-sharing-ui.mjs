import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
const require = createRequire(import.meta.url)
const { chromium } = require(process.env.FLUXLOCK_PLAYWRIGHT || 'playwright-core')
const browser = await chromium.launch({ executablePath: process.env.FLUXLOCK_BROWSER, headless: true })
try {
  for (const width of [375, 1280]) {
    const page = await browser.newPage({ viewport: { width, height: 900 } })
    const errors = []
    page.on('pageerror', error => errors.push(error.message))
    page.on('dialog', dialog => dialog.accept())
    await page.addInitScript(() => {
      let authenticated = false
      const date = '2026-12-22'
      const identity = (id, alias, status, own, value) => ({
        id, alias, status, own, card: { body: { version: 1, encryption_key: 'fixture', signing_key: 'fixture',
          encryption_fingerprint: 'b'.repeat(64), signing_fingerprint: 'c'.repeat(64), fingerprint: value.repeat(64) }, signature: 'fixture' }
      })
      let records = []
      window.__calls = []
      window.__knownSender = false
      window.__archive = true
      window.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener: () => {} }
      window.__TAURI_INTERNALS__ = {
        transformCallback: () => 1,
        invoke: async (command, args) => {
          window.__calls.push([command, args])
          switch (command) {
            case 'init_local_db': return 'ready'
            case 'list_vaults': return { vaults: [{ id: 'fixture', name: 'Personnel', schema_version: 1, created_at: date }], selected_vault_id: 'fixture' }
            case 'has_existing_user': return true
            case 'check_login_delay': return 0
            case 'check_biometric': return { available: false, enrolled: false }
            case 'local_login': authenticated = true; return { success: true, user_id: 1, token: 'local', username: 'fixture' }
            case 'check_auto_lock': return { locked: !authenticated }
            case 'get_secure_files': return [{ id: 7, filename: 'Test.pdf', file_size: 23, created_at: date }]
            case 'list_selective_share_items': return [
              { kind: 'passwords', id: 1, title: 'Compte fixture', available: true, reason: null },
              { kind: 'password_totp', id: 1, title: 'Compte fixture · OTP lié', available: true, reason: null },
              { kind: 'totp_entries', id: 2, title: 'OTP indépendant', available: true, reason: null },
              { kind: 'secure_files', id: 7, title: 'Test.pdf', available: true, reason: null },
              { kind: 'passkeys', id: 8, title: 'Passkey non réplicable', available: false, reason: 'Non réplicable' },
            ]
            case 'get_user_shares': return []
            case 'sharing_identities': return records
            case 'sharing_identity_action': {
              const a = args.action
              if (a.action === 'generate') records = [...records, identity('own', 'Mon identité', 'active', true, 'a')]
              if (a.action === 'import') records = [...records, identity('id-' + a.alias, a.alias, 'unverified', false, a.alias === 'Alice' ? 'd' : 'e')]
              if (a.action === 'verify') records = records.map(r => r.id === a.id ? { ...r, status: 'verified' } : r)
              if (a.action === 'rotate') records = [...records.map(r => r.id === a.id ? { ...r, status: 'retired' } : r), identity('own2', 'Mon identité', 'active', true, 'f')]
              if (a.action === 'replace') records = [...records.map(r => r.id === a.id ? { ...r, status: 'retired' } : r), identity('new-contact', 'Alice', 'verified', false, '1')]
              if (a.action === 'revoke') records = records.map(r => r.id === a.id ? { ...r, status: 'revoked' } : r)
              return records
            }
            case 'plugin:dialog|save': return '/test/output'
            case 'plugin:dialog|open': return '/test/input'
            case 'export_sharing_card': return '/test/output'
            case 'read_sharing_card': return '{}'
            case 'create_selective_share':
            case 'create_identity_share': return { path: '/test/output', token: args.tokenMode ? 'test-capability' : null }
            case 'inspect_identity_share': return { fingerprint: 'd'.repeat(64), alias: window.__knownSender ? 'Alice' : null, trust: window.__knownSender ? 'verified' : 'unknown', token_mode: false, package_kind: window.__archive ? 'archive' : 'file', package_digest: 'f'.repeat(64) }
            case 'import_selective_share': return { imported: 3, duplicates: 0, incompatibilities: [] }
            case 'decrypt_identity_share': return '/test/output'
            case 'plugin:event|listen': return 1
            default: return []
          }
        }
      }
    })
    await page.goto((process.env.FLUXLOCK_TEST_URL || 'http://127.0.0.1:5173') + '/login')
    await page.getByLabel('Mot de passe maître', { exact: true }).fill('synthetic')
    await page.getByRole('button', { name: 'Déverrouiller', exact: true }).click()
    await page.getByRole('heading', { name: 'Votre coffre' }).waitFor()
    await page.evaluate(() => { history.pushState(null, '', '/shares'); window.dispatchEvent(new PopStateEvent('popstate')) })
    await page.getByRole('button', { name: 'Créer mon identité de partage' }).click()
    await page.getByRole('button', { name: 'Exporter la carte', exact: true }).click()
    await page.getByText('Carte publique enregistrée.').waitFor()
    for (const [alias, fp] of [['Alice', 'd'], ['Bob', 'e']]) {
      await page.getByLabel('Nom du contact').fill(alias)
      await page.getByRole('button', { name: 'Sélectionner une carte', exact: true }).click()
      await page.waitForFunction(() => document.querySelector('textarea').value === '{}')
      await page.getByRole('button', { name: 'Importer la carte' }).click()
      await page.getByRole('button', { name: "Vérifier l'empreinte" }).click()
      await page.getByLabel('Empreinte communiquée par le contact via un canal indépendant').fill(fp.repeat(64))
      await page.getByRole('button', { name: "Confirmer l'identité" }).click()
      await page.getByText(alias + ' · Vérifié', { exact: true }).waitFor()
    }
    const create = page.getByRole('button', { name: 'Créer l’archive de partage' })
    assert.equal(await create.isDisabled(), true)
    await page.getByRole('checkbox', { name: 'Compte fixture', exact: true }).check()
    await page.getByLabel('Type de fiche').selectOption('password_totp')
    await page.getByRole('checkbox', { name: 'Compte fixture · OTP lié', exact: true }).check()
    await page.getByLabel('Type de fiche').selectOption('secure_files')
    await page.getByRole('checkbox', { name: 'Test.pdf', exact: true }).check()
    await page.getByLabel('Type de fiche').selectOption('all')
    assert.equal(await page.getByRole('checkbox', { name: /Passkey non réplicable/ }).isDisabled(), true)
    await page.getByText('3 élément(s) sélectionné(s)').waitFor()
    await page.getByRole('checkbox', { name: 'Alice', exact: true }).check()
    await page.getByRole('checkbox', { name: 'Bob', exact: true }).check()
    await create.click()
    await page.getByText(/Archive chiffrée et signée enregistrée/).waitFor()
    let calls = await page.evaluate(() => window.__calls)
    let archive = calls.find(([name]) => name === 'create_selective_share')[1]
    assert.deepEqual(archive.recipients, ['id-Alice', 'id-Bob'])
    assert.deepEqual(archive.items, [{ kind: 'passwords', id: 1 }, { kind: 'password_totp', id: 1 }, { kind: 'secure_files', id: 7 }])
    await page.getByRole('button', { name: 'Effacer la sélection' }).click()
    await page.getByRole('checkbox', { name: 'OTP indépendant', exact: true }).check()
    await page.getByRole('button', { name: 'Token', exact: true }).click()
    await create.click()
    await page.getByRole('button', { name: 'Copier le token' }).waitFor()
    calls = await page.evaluate(() => window.__calls)
    archive = calls.filter(([name]) => name === 'create_selective_share').at(-1)[1]
    assert.equal(archive.tokenMode, true)
    assert.deepEqual(archive.items, [{ kind: 'totp_entries', id: 2 }])
    await page.getByRole('button', { name: 'Masquer et effacer le token' }).click()
    await page.getByRole('button', { name: 'Effacer la sélection' }).click()
    await page.getByRole('checkbox', { name: 'Test.pdf', exact: true }).check()
    await page.getByRole('button', { name: 'Partager le fichier seul' }).click()
    await page.getByText('Fichier chiffré et signé enregistré.').waitFor()
    await page.getByRole('button', { name: 'Sélectionner un fichier partagé' }).click()
    await page.getByText('Expéditeur inconnu', { exact: true }).waitFor()
    const importArchive = page.getByRole('button', { name: 'Importer dans mon coffre' })
    assert.equal(await importArchive.isDisabled(), true)
    await page.getByRole('checkbox', { name: /J'accepte/ }).check()
    await importArchive.click()
    await page.getByText('Archive authentifiée. 3 élément(s) importé(s), 0 doublon(s) ignoré(s).').waitFor()
    calls = await page.evaluate(() => window.__calls)
    const imported = calls.find(([name]) => name === 'import_selective_share')[1]
    assert.equal(imported.expectedDigest, 'f'.repeat(64))
    assert.equal(imported.allowUnverified, true)
    await page.evaluate(() => { window.__knownSender = true; window.__archive = false })
    await page.getByRole('button', { name: 'Sélectionner un fichier partagé' }).click()
    await page.getByText('Contact vérifié · Alice', { exact: true }).waitFor()
    const decrypt = page.getByRole('button', { name: 'Déchiffrer et enregistrer' })
    assert.equal(await decrypt.isDisabled(), false)
    await decrypt.click()
    await page.getByText('Document authentifié et déchiffré.').waitFor()
    await page.getByRole('button', { name: 'Identité cryptographique', exact: true }).click()
    await page.getByRole('button', { name: 'Renouveler mes clés' }).click()
    await page.getByText('Ancienne clé', { exact: true }).waitFor()
    const alice = page.getByText('Alice · Vérifié', { exact: true }).locator('..')
    await alice.getByRole('button', { name: 'Changer la clé' }).click()
    await page.getByRole('button', { name: 'Sélectionner la nouvelle carte' }).click()
    await page.getByLabel('Nouvelle empreinte comparée via un canal indépendant').fill('1'.repeat(64))
    await page.getByRole('button', { name: 'Confirmer le changement de clé' }).click()
    await page.getByText('Alice · Ancienne clé', { exact: true }).waitFor()
    const current = page.getByText('Alice · Vérifié', { exact: true }).locator('..')
    await current.getByRole('button', { name: 'Révoquer' }).click()
    await page.getByText('Alice · Révoqué', { exact: true }).waitFor()
    assert.equal(await page.getByRole('checkbox', { name: 'Alice', exact: true }).count(), 0)
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false)
    assert.deepEqual(errors, [])
    console.log('Archive sélective, identité/token, import, fichier seul, carte et rotation —', width, 'px : OK')
    await page.close()
  }
} finally {
  await browser.close()
}
