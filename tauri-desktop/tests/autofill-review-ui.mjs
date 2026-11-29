// Actual React screen; Tauri commands are explicit GUI fixtures, not native proof.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdir } from 'node:fs/promises'
const require = createRequire(import.meta.url)
const { chromium } = require(process.env.FLUXLOCK_PLAYWRIGHT || 'playwright')
const browser = await chromium.launch({ headless: true, executablePath: process.env.FLUXLOCK_BROWSER_EXECUTABLE })
const output = process.env.FLUXLOCK_UI_OUTPUT || '/private/tmp/fluxlock-review-ui'
const checks = []
await mkdir(output, { recursive: true })
try {
  for (const width of [450, 390]) {
    const page = await browser.newPage({ viewport: { width, height: 520 }, reducedMotion: 'reduce' })
    const errors = []
    page.on('pageerror', (error) => errors.push(error.message))
    await page.addInitScript(() => {
      let review = false, account = 'captured@example.test'
      window.__calls = []
      window.__TAURI_INTERNALS__ = { invoke: async (command, args) => {
        window.__calls.push([command, args])
        if (command === 'autofill_prompt') return { kind: 'save', vault_name: 'Personnel de test', origin: 'https://login.example.test:8443', username: account, fingerprint: '', save_review: review, save_candidates: review ? [
          { handle: 'a'.repeat(64), title: 'Compte de test ' + 'TrèsLongTitre'.repeat(18), hint: 'Fiche n°41 · créée le 2026-11-28 10:00:00 UTC' },
          { handle: 'b'.repeat(64), title: 'Compte de test ' + 'TrèsLongTitre'.repeat(18), hint: 'Fiche n°42 · créée le 2026-11-28 11:00:00 UTC' },
        ] : [] }
        if (command === 'autofill_authenticate') { if (args.password !== 'SYNTHETIC_MASTER') throw new Error('Preuve synthétique incorrecte'); account = args.saveUsername; review = true; return }
        if (['autofill_commit_save', 'autofill_cancel_native'].includes(command)) return
        throw new Error(`Unexpected command ${command}`)
      } }
    })
    await page.goto(`${process.env.FLUXLOCK_TEST_URL || 'http://127.0.0.1:5173'}/autofill-auth?request=synthetic-review`)
    await page.getByLabel('Identifiant à enregistrer').fill('edited@example.test')
    await page.waitForTimeout(1150)
    assert.equal(await page.getByLabel('Identifiant à enregistrer').inputValue(), 'edited@example.test')
    await page.getByLabel('Mot de passe maître', { exact: true }).fill('SYNTHETIC_MASTER')
    await page.getByRole('button', { name: 'Valider et continuer dans le navigateur' }).click()
    await page.getByRole('heading', { name: 'Choisir où enregistrer cette saisie' }).waitFor()
    assert.equal(await page.getByText('edited@example.test', { exact: true }).count(), 1)
    assert.equal(await page.getByText('Personnel de test', { exact: true }).count(), 1)
    assert.equal(await page.getByText('https://login.example.test:8443', { exact: true }).count(), 1)
    assert.equal(await page.locator('input[type=password]').count(), 0)
    assert.equal(await page.evaluate(() => window.__calls.filter(([cmd]) => cmd === 'autofill_commit_save').length), 0)
    assert.ok(!(await page.locator('body').innerText()).includes('SYNTHETIC_MASTER'))
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true)
    const buttons = page.getByRole('button', { name: /Mettre à jour/ })
    assert.equal(await buttons.count(), 2)
    const geometry = await buttons.evaluateAll((items) => items.map((button) => {
      const box = button.getBoundingClientRect()
      const hint = button.querySelector('span:last-child').getBoundingClientRect()
      return { top: box.top, bottom: box.bottom, hintBottom: hint.bottom }
    }))
    assert.ok(geometry[0].bottom <= geometry[1].top, 'Long-title choices must not overlap')
    assert.ok(geometry.every((item) => item.hintBottom <= item.bottom), 'Each candidate hint must fit its own button')
    await page.getByText('Fiche n°42', { exact: false }).waitFor()
    await page.screenshot({ path: `${output}/review-${width}.png`, fullPage: true })
    await buttons.nth(1).click()
    const commits = await page.evaluate(() => window.__calls.filter(([cmd]) => cmd === 'autofill_commit_save'))
    assert.deepEqual(commits, [['autofill_commit_save', { requestId: 'synthetic-review', selection: 'b'.repeat(64) }]])
    // The native window closes on success. This GUI fixture remains open to
    // exercise the create button; native replay refusal is tested in Rust.
    await page.getByRole('button', { name: 'Créer une nouvelle fiche' }).click()
    assert.equal((await page.evaluate(() => window.__calls.filter(([cmd]) => cmd === 'autofill_commit_save'))).at(-1)[1].selection, 'create')
    assert.deepEqual(errors, [])
    checks.push(`EDIT_PERSISTS_POLL_NATIVE_REVIEW_NO_IMPLICIT_WRITE_EXPLICIT_HANDLE_OR_CREATE_${width}`)
    await page.close()
  }
  for (const scheme of ['light', 'dark']) {
    for (const [kind, title, mode] of [
      ['pair', 'Connecter un navigateur'], ['fill', 'Autoriser un remplissage'],
      ['fill_card', 'Autoriser une carte bancaire'], ['fill_totp', 'Autoriser un code 2FA TOTP'],
      ['fill_profile', 'Autoriser un profil d’adresse'],
      ['passkey', 'Créer une passkey pour ce site', 'create'], ['passkey', 'Autoriser une connexion par passkey', 'get'],
    ]) {
      const page = await browser.newPage({ viewport: { width: 450, height: 520 }, colorScheme: scheme })
      await page.addInitScript(({ kind, mode }) => {
        window.__TAURI_INTERNALS__ = { invoke: async (command) => {
          if (command === 'autofill_prompt') return { kind, vault_name: 'Personnel de test', origin: 'https://example.test', rp_id: 'example.test', username: 'alice@example.test', passkey_mode: mode, fingerprint: 'A19E2D4F-809B164C-3A7DE20F-91B5C604' }
          if (command === 'autofill_authenticate') throw new Error('Vérification synthétique refusée')
          return undefined
        } }
      }, { kind, mode })
      await page.goto(`${process.env.FLUXLOCK_TEST_URL || 'http://127.0.0.1:5173'}/autofill-auth?request=synthetic-${kind}`)
      await page.getByRole('heading', { name: title, exact: true }).waitFor()
      assert.equal(await page.evaluate(() => document.documentElement.classList.contains('dark')), scheme === 'dark')
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1))
      await page.screenshot({ path: `${output}/native-${kind}-${mode || 'default'}-${scheme}.png`, fullPage: true })
      await page.evaluate(() => scrollTo(0, document.documentElement.scrollHeight))
      await page.screenshot({ path: `${output}/native-${kind}-${mode || 'default'}-${scheme}-bottom.png` })
      if (kind !== 'pair') {
        await page.getByLabel('Mot de passe maître', { exact: true }).fill('SYNTHETIC_MASTER')
        await page.getByRole('button', { name: 'Valider et continuer dans le navigateur' }).click()
        await page.getByRole('alert').waitFor()
        assert.equal(await page.getByLabel('Mot de passe maître', { exact: true }).inputValue(), '')
      } else {
        await page.getByRole('button', { name: 'Les empreintes sont identiques' }).click()
      }
      await page.close()
      checks.push(`NATIVE_${kind}_${mode || 'default'}_${scheme}`)
    }
  }
  console.log(JSON.stringify({ browser: browser.version(), scope: 'React rendering and command arguments only; native authentication/SQL are tested separately in Rust', screenshots: output, checks }, null, 2))
} finally { await browser.close() }
