// Real React rendering with synthetic IPC. No personal vault or native authentication.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'

const require = createRequire(import.meta.url)
const { chromium } = require(process.env.FLUXLOCK_PLAYWRIGHT || 'playwright-core')
const output = process.env.FLUXLOCK_SCREENSHOTS || '/private/tmp/fluxlock-dark-theme/verified'
const url = process.env.FLUXLOCK_TEST_URL || 'http://127.0.0.1:5173'
const checks = []
const nativeOnly = process.argv.includes('--native-only')
const widths = process.argv.includes('--width=320') ? [320] : [320, 375, 768, 1280]
await mkdir(output, { recursive: true })

function fixture() {
  let authenticated = false
  let callbacks = 0
  const date = '2026-11-19T00:00:00Z'
  window.__themeFixture = { mode: 'content', native: new URLSearchParams(location.search).get('kind') || 'fill' }
  window.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener() {} }
  window.__TAURI_INTERNALS__ = {
    transformCallback: () => ++callbacks,
    invoke: async (command, args) => {
      const state = window.__themeFixture
      if (state.mode === 'error' && command === 'get_passwords') throw new Error('Lecture synthétique indisponible')
      const lists = {
        get_passwords: [{ id: 7, title: 'Messagerie de test', username: 'alice@example.test', password: 'synthetic-ciphertext', category: 'Travail', created_at: date }],
        get_secure_files: [{ id: 8, filename: 'Facture de test.pdf', file_size: 1248, mime_type: 'application/pdf', created_at: date }],
        get_secure_keys: [{ id: 12, key_name: 'Clé de test', key_type: 'ssh', algorithm: 'ssh-ed25519', created_at: date }],
        get_payment_cards: [{ id: 3, title: 'Carte personnelle', cardholder_name: 'Alice Exemple', brand: 'Visa', last4: '4242', exp_month: '08', exp_year: '2029', created_at: date }],
        get_identity_documents: [{ id: 4, title: 'Passeport de test', full_name: 'Alice Exemple', doc_type: 'passport', nationality: 'FRA', expiry_date: '2030-12-01', created_at: date }],
        get_autofill_profiles: [{ id: 10, title: 'Domicile', given_name: 'Alice', family_name: 'Exemple', email: 'alice@example.test', street_address: '1 rue des Exemples', city: 'Paris', postal_code: '75005', country: 'FR', created_at: date }],
        get_passkeys_list: [{ id: 5, rp_id: 'example.test', rp_name: 'Compte de test', user_name: 'alice@example.test', credential_id: 'synthetic-credential-0123456789', cose_algorithm: -7, sign_count: 2, created_at: date }],
        get_totp_authenticators: [{ id: 6, source: 'standalone', issuer: 'Messagerie de test', account: 'alice@example.test', code: '123456', period: 30, valid_until_unix: Math.floor(Date.now() / 1000) + 30, digits: 6, algorithm: 'SHA1' }],
        get_security_events: [{ id: 1, event_type: 'login', description: 'Connexion réussie', severity: 'info', timestamp: date }, { id: 2, event_type: 'anomaly', description: 'Alerte de test', severity: 'warning', timestamp: date }],
        get_user_shares: [{ id: 1, file_id: 8, filename: 'Document de test', recipient_email: 'alice@example.test', expires_at: '2100-01-01', access_count: 0, share_token: 'synthetic-share' }],
      }
      if (command in lists) return state.mode === 'empty' ? [] : lists[command]
      switch (command) {
        case 'init_local_db': return 'ready'
        case 'list_vaults': return { vaults: [{ id: 'legacy', name: 'Personnel', schema_version: 1, created_at: date }], selected_vault_id: 'legacy', unlocked_vault_id: null }
        case 'has_existing_user': return true
        case 'check_login_delay': return 0
        case 'check_biometric': return { enrolled: true, available: true, requires_password: false, enrolled_username: 'compte-test', biometric_type: 'touchid', failed_attempts: 0 }
        case 'local_login':
          if (args.credentials.password !== 'synthetic password') return { success: false, message: 'Mot de passe incorrect' }
          authenticated = true
          return { success: true, user_id: 4, token: 'synthetic-session', username: 'compte-test' }
        case 'local_logout': authenticated = false; return
        case 'check_auto_lock': return { locked: !authenticated }
        case 'list_notes': return { items: [{ id: 22, title: 'Carnet de voyage', revision: 1, has_attachment: true, created_at: date, updated_at: '2026-11-19 10:00:00' }], total: 1 }
        case 'get_note': return { id: 22, title: 'Carnet de voyage', body: 'Données synthétiques.\n\nItinéraire et documents à garder à portée de main.', revision: 1, attachment: { id: 8, filename: 'Facture de test.pdf', file_size: 1248 } }
        case 'decrypt_key': return 'SYNTHETIC-KEY'
        case 'decrypt_password': return 'SYNTHETIC-SECRET'
        case 'generate_identity_sd_jwt': return { compact_sd_jwt: 'synthetic-header.synthetic-claims.synthetic-signature~synthetic-disclosure~' }
        case 'get_security_status': return { is_readonly: !!state.readonly, is_locked: false, threat_level: 'none', active_threats: [] }
        case 'get_filesystem_stats': return { total_events: 12, modifications: 3, creations: 9, deletions: 0, renames: 0, suspicious_extensions: 0, rapid_changes: 0, threat_level: 'none', monitored_paths: [], active_threats: [], monitoring_enabled: false }
        case 'get_isolation_mode': return false
        case 'autofill_settings': return { enabled: true, listening: true, native_host_installed: true, extension_id: 'a'.repeat(32), profiles: [{ public: 'b'.repeat(64), name: 'Brave de test' }] }
        case 'ssh_agent_status': return { running: false, keys: [], requests: [], forwarding: false }
        case 'cli_service_status': return { enabled: false, running: false, bundled_available: true, command_installed: false }
        case 'group_status': return { group:'11111111-1111-4111-8111-111111111111',governed:false,own_key:'self',role:'legacy',creator:null,can_create:false,members:[],incoming:[],join:null,migration:null,notice:null }
        case 'content_sync_status': return { space: 'groupe-synthetique', peers: [], versions: 2, pending: 0, receiving: 0, conflicts: 0 }
        case 'transfer_get_sync_settings': return { enabled: false, devices: [], device_verifying_key: 'synthetic-device' }
        case 'transfer_get_visibility': return false
        case 'search_backups': return { backups: [{ path: '/test/archive.svbackup', metadata: { created_at: date, username: 'compte-test', device_name: 'Mac de test' } }] }
        case 'autofill_prompt': return { kind: state.native === 'review' ? 'save' : state.native, save_review: state.native === 'review', save_candidates: [{ handle: 'a'.repeat(64), title: 'Messagerie de test', hint: 'Fiche n°7 · Données synthétiques' }], vault_name: 'Personnel de test', origin: 'https://example.test', username: 'alice@example.test', fingerprint: 'A19E2D4F-809B164C-3A7DE20F-91B5C604', rp_id: 'example.test', passkey_mode: new URLSearchParams(location.search).get('mode') || 'get' }
        case 'plugin:app|version': return '2.6.0'
        case 'plugin:updater|check': return null
        case 'plugin:event|listen': return 1
        default: return []
      }
    },
  }
}

function contrast(a, b) {
  const luminance = (hex) => {
    assert.match(hex, /^#[\da-f]{6}$/i)
    const values = hex.slice(1).match(/../g).map(v => parseInt(v, 16) / 255).map(v => v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4)
    return values[0] * .2126 + values[1] * .7152 + values[2] * .0722
  }
  const x = luminance(a), y = luminance(b)
  return (Math.max(x, y) + .05) / (Math.min(x, y) + .05)
}

async function lightStyles(page) {
  return page.evaluate(() => {
    const properties = ['color','background-color','border-color','border-width','border-radius','box-shadow','font-family','font-size','font-weight','line-height','letter-spacing','padding','margin','gap','display','grid-template-columns','outline-color','outline-style','outline-width','fill','stroke']
    return Array.from(document.querySelectorAll('body,body *')).filter(el => {
      if (el.closest('[hidden],dialog:not([open])')) return false
      const closed = el.closest('details:not([open])')
      if (closed && closed !== el && !closed.querySelector('summary')?.contains(el)) return false
      const box = el.getBoundingClientRect()
      return box.width > 0 && box.height > 0 && getComputedStyle(el).visibility !== 'hidden'
    }).map(el => {
      const style = getComputedStyle(el), box = el.getBoundingClientRect()
      return [el.tagName, ...properties.map(key => style.getPropertyValue(key)), box.x, box.y, box.width, box.height]
    })
  })
}

async function changedPixels(page, before, after) {
  return page.evaluate(async ([a, b]) => {
    const pixels = async source => {
      const img = new Image(); img.src = `data:image/png;base64,${source}`; await img.decode()
      const canvas = document.createElement('canvas'); canvas.width = img.width; canvas.height = img.height
      const context = canvas.getContext('2d'); context.drawImage(img, 0, 0)
      return { width: img.width, height: img.height, data: context.getImageData(0, 0, img.width, img.height).data }
    }
    const x = await pixels(a), y = await pixels(b)
    if (x.width !== y.width || x.height !== y.height) return { changed: Infinity, total: x.width * x.height }
    let changed = 0
    for (let i = 0; i < x.data.length; i += 4) if ([0,1,2,3].some(channel => Math.abs(x.data[i + channel] - y.data[i + channel]) > 2)) changed++
    return { changed, total: x.width * x.height }
  }, [before.toString('base64'), after.toString('base64')])
}

const browser = await chromium.launch({ headless: true, executablePath: process.env.FLUXLOCK_BROWSER })
try {
  for (const width of widths) {
    const page = await browser.newPage({ viewport: { width, height: 900 }, colorScheme: 'dark', reducedMotion: 'reduce' })
    const errors = []
    page.on('pageerror', error => errors.push(error.message))
    await page.addInitScript(fixture)
    await page.clock.setFixedTime(new Date('2026-12-03T12:00:00Z'))
    await page.goto(`${url}/login`)
    await page.getByLabel('Mot de passe maître', { exact: true }).waitFor()

    const navigate = async (route, title) => {
      await page.evaluate(route => { window.__themeFixture.readonly = route === '/system-security'; history.pushState(null, '', route); dispatchEvent(new PopStateEvent('popstate')); scrollTo(0, 0) }, route)
      await page.getByRole('heading', { level: 1, name: title, exact: true }).waitFor()
    }
    const capture = async (name) => {
      await page.mouse.move(0, 0)
      await page.evaluate(() => { document.documentElement.classList.add('dark'); scrollTo(0, 0) })
      const overflow = await page.evaluate(() => ({ width: innerWidth, scroll: document.documentElement.scrollWidth, scrollX, elements: Array.from(document.querySelectorAll('body *')).filter(el => { const r = el.getBoundingClientRect(); return r.width && (r.right > innerWidth + 1 || r.left < -1) }).slice(-8).map(el => { const r = el.getBoundingClientRect(), s = getComputedStyle(el); return [el.tagName, el.className, r.x, r.width, s.width, s.minWidth, s.margin, s.boxSizing] }) }))
      if (overflow.scroll > overflow.width + 1) await page.screenshot({ path: join(output, `${name}-${width}-overflow.png`), fullPage: true })
      assert.ok(overflow.scroll <= overflow.width + 1, `${name}/${width}: horizontal overflow ${JSON.stringify(overflow)}`)
      const modal = page.locator('dialog[open]')
      if (await modal.count()) {
        const box = await modal.boundingBox()
        assert.ok(box.x >= 0 && box.x + box.width <= width + 1 && box.y >= 0 && box.y + box.height <= 901, `${name}: dialog fits viewport`)
      }
      const darkFile = page.locator('style[data-vite-dev-id$="/design-system/dark.css"]')
      assert.equal(await darkFile.count(), 1, 'Run this test against the Vite dev server to isolate the new stylesheet')
      await page.evaluate(() => { document.documentElement.classList.add('dark'); scrollTo(0, 0) })
      await page.screenshot({ path: join(output, `${name}-${width}-dark.png`), fullPage: true, animations: 'disabled' })
      await darkFile.evaluate(style => { style.sheet.disabled = true })
      if (['login', 'dashboard', 'passwords', 'settings'].includes(name)) await page.screenshot({ path: join(output, `${name}-${width}-dark-before.png`), fullPage: true, animations: 'disabled' })
      await page.evaluate(() => document.documentElement.classList.remove('dark'))
      await page.waitForTimeout(80)
      const stylesBefore = await lightStyles(page)
      const before = await page.screenshot({ animations: 'disabled', fullPage: true })
      await darkFile.evaluate(style => { style.sheet.disabled = false })
      await page.waitForTimeout(80)
      const stylesAfter = await lightStyles(page)
      const styleDifference = stylesAfter.findIndex((row, i) => JSON.stringify(row) !== JSON.stringify(stylesBefore[i]))
      assert.ok(stylesBefore.length === stylesAfter.length && styleDifference === -1, `${name}/${width}: light style difference at element ${styleDifference}: ${JSON.stringify({ before: stylesBefore[styleDifference], after: stylesAfter[styleDifference] })}`)
      const after = await page.screenshot({ animations: 'disabled', fullPage: true })
      const pixels = before.equals(after) ? { changed: 0, total: 1 } : await changedPixels(page, before, after)
      // Ignore only 2/255 channel rounding in Chromium SVG/canvas rasterization.
      // Geometry and computed styles above must remain exactly equal.
      if (pixels.changed / pixels.total > .0001) {
        await writeFile(join(output, `${name}-${width}-light-before.png`), before)
        await writeFile(join(output, `${name}-${width}-light-after.png`), after)
      }
      assert.ok(pixels.changed / pixels.total <= .0001, `${name}/${width}: light appearance changed (${pixels.changed} pixels)`)
      await page.evaluate(() => document.documentElement.classList.add('dark'))
      checks.push({ name, width, lightStylesIdentical: true, changedLightPixels: pixels.changed, screenshot: `${name}-${width}-dark.png` })
    }

    if (!nativeOnly) {
    await capture('login')
    await page.getByLabel('Mot de passe maître', { exact: true }).fill('incorrect')
    await page.getByRole('button', { name: 'Déverrouiller', exact: true }).click()
    await page.getByRole('alert').waitFor()
    await capture('login-error')
    await page.getByText('Mot de passe oublié ?', { exact: true }).click()
    await capture('login-help')
    await page.getByRole('link', { name: 'Créer un autre coffre' }).click()
    await page.getByRole('heading', { name: 'Créer votre coffre', exact: true }).waitFor()
    await capture('registration')
    await page.getByRole('link', { name: 'Retour aux coffres' }).click()
    await page.getByLabel('Mot de passe maître', { exact: true }).fill('synthetic password')
    await page.getByRole('button', { name: 'Déverrouiller', exact: true }).click()
    await page.getByRole('heading', { name: 'Votre coffre', exact: true }).waitFor()
    await capture('dashboard')
    if (width <= 768) {
      await page.getByRole('button', { name: 'Plus', exact: true }).click()
      await capture('navigation')
      await page.keyboard.press('Escape')
      await page.getByRole('dialog').waitFor({ state: 'hidden' })
      assert.ok(await page.getByRole('button', { name: 'Plus', exact: true }).evaluate(el => el === document.activeElement))
    }
    for (const [route, title] of [
      ['passwords', 'Mots de passe'], ['files', 'Fichiers chiffrés'], ['notes', 'Notes'],
      ['cards', 'Cartes bancaires'], ['identities', 'Documents d’identité'], ['passkeys', 'Passkeys'],
      ['totp', 'Authentificateur 2FA (TOTP)'], ['keys', 'Clés cryptographiques'], ['security', 'Journal de sécurité'],
      ['system-security', 'Protection du coffre'], ['shares', 'Fichiers partagés'], ['backup', 'Sauvegardes'],
      ['transfer', 'Transférer des données'], ['settings', 'Paramètres'], ['reset-vault', 'Réinitialiser le coffre'],
    ]) {
      await navigate(`/${route}`, title)
      await capture(route)
    }
    for (const [route, title, button] of [
      ['passwords', 'Mots de passe', 'Nouvel identifiant'], ['cards', 'Cartes bancaires', 'Nouvelle carte'],
      ['notes', 'Notes', 'Nouvelle note'], ['files', 'Fichiers chiffrés', 'Ajouter un fichier'],
      ['identities', 'Documents d’identité', 'Nouveau document'], ['keys', 'Clés cryptographiques', 'Générer une clé'],
      ['keys', 'Clés cryptographiques', 'Importer une clé'], ['totp', 'Authentificateur 2FA (TOTP)', 'Ajouter un code 2FA'],
      ['backup', 'Sauvegardes', 'Restaurer archive.svbackup'], ['system-security', 'Protection du coffre', 'Désactiver la lecture seule'],
    ]) {
      await navigate(`/${route}`, title)
      await page.getByRole('button', { name: button, exact: true }).click()
      await page.getByRole('dialog').waitFor()
      await capture(`dialog-${route}-${button.startsWith('Importer') ? 'import' : 'create'}`)
      if (route === 'totp') {
        await page.getByRole('button', { name: 'URL otpauth://', exact: true }).click()
        await capture('totp-uri')
        await page.getByRole('button', { name: 'QR code ou migration', exact: true }).click()
        await capture('totp-migration')
      }
      await page.keyboard.press('Escape')
      await page.getByRole('dialog').waitFor({ state: 'hidden' })
    }
    await navigate('/notes', 'Notes')
    await page.getByRole('button', { name: 'Ouvrir Carnet de voyage', exact: true }).click()
    await page.getByRole('dialog').waitFor()
    await capture('note-detail')
    await page.keyboard.press('Escape')
    await page.getByRole('button', { name: 'Modifier Carnet de voyage', exact: true }).click()
    await capture('note-edit')
    await page.getByLabel('Titre', { exact: true }).fill('Note synthétique modifiée')
    await page.getByRole('button', { name: 'Annuler', exact: true }).click()
    await capture('note-discard')
    await page.getByRole('button', { name: 'Abandonner', exact: true }).click()
    await page.getByRole('button', { name: 'Supprimer Carnet de voyage', exact: true }).click()
    await capture('note-delete')
    await page.keyboard.press('Escape')
    await navigate('/passwords', 'Mots de passe')
    for (const button of ['Importer des données', 'Exporter un CSV', 'Modifier Messagerie de test']) {
      await page.getByRole('button', { name: button, exact: true }).click()
      await page.getByRole('dialog').waitFor()
      await capture(button === 'Importer des données' ? 'csv-import' : button === 'Exporter un CSV' ? 'csv-export' : 'password-edit')
      await page.keyboard.press('Escape')
    }
    await navigate('/identities', 'Documents d’identité')
    for (const button of ['Nouveau profil d’adresse', 'Modifier Domicile', 'Attestation déclarative']) {
      await page.getByRole('button', { name: button, exact: true }).click()
      await page.getByRole('dialog').waitFor()
      await capture(button.startsWith('Nouveau') ? 'profile-create' : button.startsWith('Modifier') ? 'profile-edit' : 'attestation-claims')
      if (button === 'Attestation déclarative') {
        await page.getByRole('checkbox', { name: 'Nom complet', exact: true }).check()
        await page.getByRole('button', { name: 'Générer l’attestation', exact: true }).click()
        await page.getByRole('dialog', { name: 'Attestation déclarative SD-JWT', exact: true }).waitFor()
        await capture('attestation-result')
      }
      await page.keyboard.press('Escape')
    }
    await navigate('/keys', 'Clés cryptographiques')
    await page.getByRole('button', { name: 'Consulter Clé de test', exact: true }).click()
    await page.getByRole('dialog').waitFor()
    await capture('key-detail')
    await page.keyboard.press('Escape')
    await navigate('/transfer', 'Transférer des données')
    await page.getByRole('button', { name: 'Recevoir', exact: true }).click()
    await capture('transfer-receive')
    await page.getByRole('button', { name: 'Appareils', exact: true }).click()
    await capture('transfer-devices')
    await page.getByRole('button', { name: 'Créer un code d’appairage', exact: true }).click()
    await capture('pair-generate')
    await page.getByRole('button', { name: 'Retour', exact: true }).click()
    await page.getByRole('button', { name: 'Saisir un code d’appairage', exact: true }).click()
    await capture('pair-join')
    await page.getByText('Découverte locale', { exact: true }).click()
    await capture('transfer-discovery')
    await navigate('/reset-vault', 'Réinitialiser le coffre')
    await page.getByRole('button', { name: 'Continuer vers la confirmation' }).click()
    await capture('reset-confirmation')
    await page.getByRole('button', { name: 'Retour', exact: true }).click()
    await navigate('/settings', 'Paramètres')
    await page.getByText('Mode développeur', { exact: true }).click()
    await capture('settings-developer')
    await page.getByRole('button', { name: 'Clair', exact: true }).click()
    assert.equal(await page.evaluate(() => document.documentElement.classList.contains('dark')), false)
    await page.getByRole('button', { name: 'Sombre', exact: true }).click()
    assert.equal(await page.evaluate(() => document.documentElement.classList.contains('dark')), true)

    for (const accent of ['default', 'ocean', 'amethyst', 'sunset']) {
      await page.getByLabel('Couleur d’accent').selectOption(accent)
      await capture(`accent-${accent}`)
      const tokens = await page.evaluate(() => {
        const style = getComputedStyle(document.documentElement)
        return Object.fromEntries(['bg-void','bg-sidebar','bg-surface','bg-elevated','bg-input','bg-hover','bg-active','text-primary','text-secondary','text-muted','text-inverse','accent','accent-text','accent-muted','border-focus','control-border','danger','danger-fg','danger-muted','warning','warning-muted','success','success-muted','info','info-muted'].map(key => [key, style.getPropertyValue(`--${key}`).trim()]))
      })
      for (const foreground of ['text-primary', 'text-secondary', 'text-muted']) for (const background of ['bg-void','bg-sidebar','bg-surface','bg-elevated','bg-input','bg-hover','bg-active']) {
        const ratio = contrast(tokens[foreground], tokens[background])
        assert.ok(ratio >= 4.5, `${accent}: ${foreground}/${background} = ${ratio.toFixed(2)}`)
      }
      for (const [fg, bg, minimum] of [['text-inverse','accent',4.5], ['accent-text','accent-muted',4.5], ['danger-fg','danger',4.5], ...['danger','warning','success','info'].map(role => [role, `${role}-muted`, 4.5]), ['control-border','bg-input',3], ['border-focus','bg-elevated',3]]) assert.ok(contrast(tokens[fg],tokens[bg]) >= minimum, `${accent}: ${fg}/${bg}`)
      await page.getByRole('button', { name: 'Système', exact: true }).click()
      await page.emulateMedia({ colorScheme: 'light' })
      await page.waitForFunction(() => !document.documentElement.classList.contains('dark'))
      await page.emulateMedia({ colorScheme: 'dark' })
      await page.waitForFunction(() => document.documentElement.classList.contains('dark'))
    }
    await page.getByLabel('Couleur d’accent').selectOption('default')
    await navigate('/passwords', 'Mots de passe')
    await page.getByRole('searchbox').fill('aucun-résultat-synthétique')
    await capture('passwords-empty')
    assert.equal(await page.getByRole('button', { name: 'Effacer la recherche', exact: true }).count(), 1)
    await page.getByRole('button', { name: 'Effacer la recherche' }).click()
    assert.equal(await page.getByRole('searchbox').inputValue(), '')
    await page.getByText('Messagerie de test', { exact: true }).waitFor()
    await page.getByRole('searchbox').focus()
    await page.keyboard.press('Tab')
    assert.equal(await page.evaluate(() => getComputedStyle(document.activeElement).outlineStyle), 'solid')
    await capture('keyboard-focus')
    }
    for (const [kind, mode] of [['pair'], ['fill'], ['fill_card'], ['fill_totp'], ['fill_profile'], ['save'], ['review'], ['passkey','get'], ['passkey','create']]) {
      await page.goto(`${url}/autofill-auth?request=synthetic&kind=${kind}&mode=${mode || 'get'}`)
      await page.locator('.autofill-native h2').waitFor()
      await capture(`native-${kind}-${mode || 'default'}`)
    }
    assert.deepEqual(errors, [], `${width}: console errors`)
    await page.close()
    console.log(`PASS ${width}px: ${nativeOnly ? 'native rendering, light comparison, viewport fit' : 'screens, dialogs, light comparison, 4 accents, contrast, theme cycle, keyboard, overflow'}`)
  }
  await writeFile(join(output, 'results.json'), JSON.stringify({ browser: browser.version(), scope: nativeOnly ? 'native-only' : 'full-theme', checks }, null, 2))
} finally { await browser.close() }
