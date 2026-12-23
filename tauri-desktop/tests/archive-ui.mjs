import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
const require = createRequire(import.meta.url)
const { chromium } = require(process.env.FLUXLOCK_PLAYWRIGHT || 'playwright-core')
const binary = await readFile(new URL('./fixtures/keepass/test_db_kdbx4_with_keyfile_v2.kdbx', import.meta.url))
const keyfile = await readFile(new URL('./fixtures/keepass/test_db_kdbx4_with_keyfile_v2.keyx', import.meta.url))
const browser = await chromium.launch({ executablePath: process.env.FLUXLOCK_BROWSER, headless: true })
try {
  for (const width of [375, 1280]) {
    const page = await browser.newPage({ viewport: { width, height: 850 } })
    const errors = []
    page.on('pageerror', error => errors.push(error.message))
    await page.addInitScript(({ archive, key }) => {
      window.__archiveCalls = []
      window.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener: () => {} }
      window.__TAURI_INTERNALS__ = {
        transformCallback: () => 1,
        invoke: async (command, args) => {
          switch (command) {
            case 'init_local_db': return 'ready'
            case 'list_vaults': return { vaults: [{ id:'legacy', name:'Test', schema_version:1, created_at:'fixture' }], selected_vault_id:'legacy', unlocked_vault_id:null }
            case 'has_existing_user': return true
            case 'check_login_delay': return 0
            case 'check_biometric': return { available:false, enrolled:false, requires_password:true }
            case 'local_login': return { success:true, token:'session', user_id:1, username:'test' }
            case 'check_auto_lock': return { locked:false }
            case 'get_security_status': return { is_readonly:false }
            case 'import_vault_archive': {
              const r = args.request
              if (args.context.vault_id !== 'legacy' || args.context.token !== 'session' || r.master_password !== 'destination fictive' ||
                  r.archive_base64 !== archive || r.source_password !== 'demopass' || r.keyfile_base64 !== key) throw new Error('Contrat archive incorrect')
              window.__archiveCalls.push(r.mode)
              const preview = r.mode === 'preview'
              if (!preview && (r.entry_actions.length !== 1 || r.entry_actions[0].action !== 'import')) throw new Error('Sélection invalide')
              return {
                success:true, mode:r.mode, detected_format:'KeePass KDBX', total_parsed:1, duplicate_count:0, new_count:1,error_count:0,
                entries:preview ? [{ index:0,title:'Compte KDBX fictif',username:'alice',password_preview:'••••••••',is_note:false,is_duplicate:false,category:'Travail/Projet' }] : null,
                imported_count:preview ? 0 : 1, skipped_count:0, overwritten_count:0, errors:[], incompatibilities:[],
                available_files:1, imported_files:preview ? 0 : 1, duplicate_files:0, message:'fixture',
              }
            }
            default: return []
          }
        },
      }
    }, { archive:binary.toString('base64'), key:keyfile.toString('base64') })
    await page.goto((process.env.FLUXLOCK_TEST_URL || 'http://127.0.0.1:5173') + '/login')
    await page.getByLabel('Mot de passe maître', { exact: true }).fill('destination fictive')
    await page.getByRole('button', { name:'Déverrouiller', exact:true }).click()
    await page.waitForURL(url => !url.pathname.includes('login'))
    const nav = width < 768 ? page.getByRole('navigation', { name:'Navigation mobile' }) : page.getByRole('navigation', { name:'Navigation principale' })
    await nav.getByRole('link', { name:width < 768 ? 'Identifiants' : 'Mots de passe', exact:true }).click()
    await page.getByRole('button', { name:'Importer des données', exact:true }).click()
    const dialog = page.getByRole('dialog', { name:'Importer des données du coffre' })
    await dialog.getByLabel('Fichier CSV').setInputFiles({ name:'fixture.kdbx',mimeType:'application/octet-stream',buffer:binary })
    await dialog.getByLabel('Mot de passe de la base ou de l’archive source (si nécessaire)').fill('demopass')
    await dialog.getByLabel('Fichier-clé KeePass (facultatif)').setInputFiles({ name:'fixture.keyx',mimeType:'application/octet-stream',buffer:keyfile })
    await dialog.getByLabel('Mot de passe maître', { exact: true }).fill('destination fictive')
    await dialog.getByRole('button', { name:'Analyser le fichier' }).click()
    await dialog.getByText('Compte KDBX fictif', { exact:true }).waitFor()
    await dialog.getByText('1 fichier(s) externe(s) seront chiffrés et importés dans Fichiers.', { exact:true }).waitFor()
    await dialog.getByRole('button', { name:'Importer la sélection, les dossiers et fichiers' }).click()
    await dialog.getByText('1 fichiers importés · 0 fichiers en double', { exact:true }).waitFor()
    assert.deepEqual(await page.evaluate(() => window.__archiveCalls), ['preview','import'])
    assert.deepEqual(errors,[])
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),true)
    console.log(`PASS archive KDBX avec fichier-clé, réauthentification, sélection, rapport fichiers, ${width}px`)
    await page.close()
  }
} finally { await browser.close() }
