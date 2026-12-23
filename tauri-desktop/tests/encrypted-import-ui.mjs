import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
const require = createRequire(import.meta.url)
const { chromium } = require(process.env.FLUXLOCK_PLAYWRIGHT || 'playwright-core')
const fixtureNames = ['synthetic-argon2d.dash','bitwarden_encrypted_export.json','keepassxc-opvault.zip']
if (process.env.FLUXLOCK_OPVAULT_DIR) fixtureNames.push('opvault-directory')
const browser = await chromium.launch({ executablePath: process.env.FLUXLOCK_BROWSER, headless: true })
try {
  for (const fixture of fixtureNames) for (const width of [375, 1280]) {
    const directory = fixture === 'opvault-directory'
    const binary = directory ? null : await readFile(new URL(`./fixtures/encrypted-imports/${fixture}`, import.meta.url))
    const page = await browser.newPage({ viewport: { width, height: 850 } })
    const errors = []
    page.on('pageerror', error => errors.push(error.message))
    await page.addInitScript(({ archive, directory }) => {
      let imported = false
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
            case 'get_passwords': return imported ? [{id:7,user_id:1,title:'Compte fictif',username:'alice',password:'ciphertext',created_at:'2026-12-21',updated_at:'2026-12-21'}] : []
            case 'get_secure_files': return imported ? [{id:9,user_id:1,filename:'preuve.pdf',file_path:'ciphertext',file_size:12,created_at:'2026-12-21',attachment_owners:[{kind:'passwords',id:7}]}] : []
            case 'import_vault_archive': {
              const r = args.request
              if (args.context.vault_id !== 'legacy' || args.context.token !== 'session' || r.master_password !== 'destination fictive' ||
                  (!directory && r.archive_base64 !== archive) || r.source_password !== 'demopass' || r.keyfile_base64 != null) throw new Error('Contrat archive incorrect')
              if (directory) {
                const packed = JSON.parse(atob(r.archive_base64))
                if (!packed.opvaultMembers.some(m => m.path.endsWith('/default/profile.js')) || !packed.opvaultMembers.some(m => m.path.endsWith('.attachment'))) throw new Error('Dossier OPVault incomplet')
              }
              window.__archiveCalls.push(r.mode)
              const preview = r.mode === 'preview'
              if (!preview && (r.entry_actions.length !== 1 || r.entry_actions[0].action !== 'import')) throw new Error('Sélection invalide')
              if (!preview) imported = true
              return {
                success:true, mode:r.mode, detected_format:'Archive chiffrée', total_parsed:1, duplicate_count:0, new_count:1,error_count:0,
                entries:preview ? [{ index:0,title:'Compte fictif',username:'alice',password_preview:'••••••••',is_note:false,is_duplicate:false,category:'Travail/Projet' }] : null,
                imported_count:preview ? 0 : 1, skipped_count:0, overwritten_count:0, errors:[], incompatibilities:[],
                available_files:1, imported_files:preview ? 0 : 1, duplicate_files:0, message:'fixture',
              }
            }
            default: return []
          }
        },
      }
    }, { archive:binary?.toString('base64') ?? null, directory })
    await page.goto((process.env.FLUXLOCK_TEST_URL || 'http://127.0.0.1:5173') + '/login')
    await page.getByLabel('Mot de passe maître', { exact: true }).fill('destination fictive')
    await page.getByRole('button', { name:'Déverrouiller', exact:true }).click()
    await page.waitForURL(url => !url.pathname.includes('login'))
    const nav = width < 768 ? page.getByRole('navigation', { name:'Navigation mobile' }) : page.getByRole('navigation', { name:'Navigation principale' })
    await nav.getByRole('link', { name:width < 768 ? 'Identifiants' : 'Mots de passe', exact:true }).click()
    await page.getByRole('button', { name:'Importer des données', exact:true }).click()
    const dialog = page.getByRole('dialog', { name:'Importer des données du coffre' })
    if (directory) await dialog.locator('input[webkitdirectory]').setInputFiles(process.env.FLUXLOCK_OPVAULT_DIR)
    else await dialog.getByLabel('Fichier CSV').setInputFiles({ name:fixture,mimeType:'application/octet-stream',buffer:binary })
    await dialog.getByLabel('Mot de passe de la base ou de l’archive source (si nécessaire)').fill('demopass')
    await dialog.getByLabel('Mot de passe maître', { exact: true }).fill('destination fictive')
    await dialog.getByRole('button', { name:'Analyser le fichier' }).click()
    await dialog.getByText('Compte fictif', { exact:true }).waitFor()
    await dialog.getByText('1 fichier(s) externe(s) seront chiffrés et importés dans Fichiers.', { exact:true }).waitFor()
    await dialog.getByRole('button', { name:'Importer la sélection, les dossiers et fichiers' }).click()
    await dialog.getByText('1 fichiers importés · 0 fichiers en double', { exact:true }).waitFor()
    assert.deepEqual(await page.evaluate(() => window.__archiveCalls), ['preview','import'])
    await dialog.getByText('Fermer', { exact:true }).click()
    await page.getByRole('region', { name:'Pièces jointes importées' }).getByText('preuve.pdf').waitFor()
    assert.deepEqual(errors,[])
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),true)
    console.log(`PASS ${fixture}, aperçu, réauthentification, rattachement affiché, ${width}px`)
    await page.close()
  }
} finally { await browser.close() }
