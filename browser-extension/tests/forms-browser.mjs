import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { documentAction } from '../dist/document.js'
const require = createRequire(import.meta.url)
const { chromium } = require(process.env.FLUXLOCK_PLAYWRIGHT || 'playwright')
const browser = await chromium.launch({ headless: true, ...(process.env.FLUXLOCK_BROWSER_EXECUTABLE ? { executablePath: process.env.FLUXLOCK_BROWSER_EXECUTABLE } : {}) })
const checks = []
try {
  const page = await browser.newPage()
  const origin = 'https://checkout.example.test'
  let body = ''
  await page.route('**/*', (route) => route.fulfill({ contentType: 'text/html', body: `<!doctype html><html><body>${body}</body></html>` }))
  const load = async (html) => { body = html; await page.goto(origin) }
  const cdp = await page.context().newCDPSession(page)
  const run = async (operation, payload, token, expectedOrigin = origin, mapping) => {
    const tree = await cdp.send('Page.getFrameTree')
    const world = await cdp.send('Page.createIsolatedWorld', { frameId: tree.frameTree.frame.id, worldName: 'fluxlock-forms' })
    const reply = await cdp.send('Runtime.evaluate', { contextId: world.executionContextId, expression: `(${documentAction.toString()})(...${JSON.stringify([expectedOrigin, operation, payload, token, null, mapping])})`, returnByValue: true })
    if (reply.exceptionDetails) throw new Error(reply.exceptionDetails.exception?.description || reply.exceptionDetails.text)
    return reply.result.value
  }
  const fill = async (operation, payload) => { const p = await run(operation); return run(operation, payload, p.formToken) }
  const card = { cardholder_name: 'SYNTHETIC HOLDER', card_number: '4111111111111111', exp_month: '12', exp_year: '2030', cvv: '123' }
  const login = '<form method="post" action="/session"><input type="email" autocomplete="section-login username"><input type="password" autocomplete="section-login current-password"><button>Connexion</button></form>'
  await load(login)
  await page.evaluate(() => { window.submits = 0; window.seen = []; document.querySelector('form').addEventListener('submit', (e) => { e.preventDefault(); window.submits++ }); document.querySelector('input[type=password]').addEventListener('input', (e) => window.seen.push(e.target.value)) })
  assert.equal((await fill('login', { username: 'chosen@example.test', password: 'SYNTHETIC_PASSWORD' })).filled, true)
  assert.equal(await page.locator('[type=password]').inputValue(), 'SYNTHETIC_PASSWORD')
  assert.deepEqual(await page.evaluate(() => [window.submits, window.seen]), [0, ['SYNTHETIC_PASSWORD']])
  assert.equal((await run('capture')).username, 'chosen@example.test')
  checks.push('PASSWORD_FILL_CAPTURE_EVENTS_NO_AUTO_SUBMIT')
  await load(login)
  await page.evaluate(() => { window.submits = 0; document.querySelector('form').addEventListener('submit', (e) => { e.preventDefault(); window.submits++ }) })
  const autoRes = await fill('login', { username: 'chosen@example.test', password: 'SYNTHETIC_PASSWORD', autoSubmit: true })
  assert.equal(autoRes.filled, true)
  assert.equal(autoRes.submitted, true)
  assert.equal(await page.evaluate(() => window.submits), 1)
  checks.push('PASSWORD_FILL_EXPLICIT_AUTO_SUBMIT_VALIDATES_POST_FORM')
  await assert.rejects(() => run('login', undefined, undefined, 'https://foreign.example.test'))
  checks.push('FOREIGN_ORIGIN_REFUSED')
  await load('<form method="post"><input autocomplete="username" type="email"></form>')
  assert.equal((await fill('login', { username: 'chosen@example.test' })).mode, 'username')
  await load('<form method="post"><input type="password" autocomplete="current-password"></form>')
  assert.equal((await fill('login', { username: 'chosen@example.test', password: 'SYNTHETIC_SECOND_STEP' })).mode, 'password')
  checks.push('USERNAME_FIRST_AND_PASSWORD_ONLY')
  for (const [method, action, override] of [['get', '/pay', ''], ['post', 'https://collector.example.test/pay', ''], ['post', '/pay', 'formaction="https://collector.example.test/pay"'], ['post', '/pay', 'formmethod="get"']]) {
    await load(`<form method="${method}" action="${action}"><input autocomplete="cc-number"><input autocomplete="cc-csc"><button ${override}>Payer</button></form>`)
    await assert.rejects(() => run('card'))
    assert.equal(await page.locator('[autocomplete=cc-number]').inputValue(), '')
  }
  checks.push('EXT_CARD_01_GET_FOREIGN_AND_OVERRIDES_REFUSED_BEFORE_PAN')
  await load('<form id="pay" method="post"><input name="pan" autocomplete="cc-number"></form><form id="other" method="post"><input name="cvv" autocomplete="cc-csc"></form>')
  await fill('card', { card })
  assert.equal(await page.locator('#pay input').inputValue(), card.card_number)
  assert.equal(await page.locator('#other input').inputValue(), '')
  checks.push('EXT_CARD_02_OTHER_FORM_CSC_UNTOUCHED')
  await load('<form method="post"><input name="pan" autocomplete="section-one cc-number"><input name="cvv" autocomplete="section-two cc-csc"></form>')
  await fill('card', { card })
  assert.equal(await page.locator('[name=cvv]').inputValue(), '')
  checks.push('CARD_SECTIONS_DO_NOT_MIX')
  for (const [type, length, expected] of [['month', '', '2030-12'], ['text', 'maxlength="4"', '1230'], ['text', 'maxlength="7"', '12/2030'], ['text', '', '12/30']]) {
    await load(`<form method="post"><input autocomplete="cc-number"><input name="expiration" type="${type}" autocomplete="cc-exp" ${length}></form>`)
    assert.equal((await fill('card', { card })).filled, true)
    assert.equal(await page.locator('[name=expiration]').inputValue(), expected)
  }
  checks.push('EXT_CARD_03_NATIVE_MONTH_AND_TEXT_FORMATS')
  await load('<form method="post"><input autocomplete="cc-number"><select autocomplete="cc-exp-month"><option value="">Mois</option><option value="12">12</option></select><select autocomplete="cc-exp-year"><option value="30">2030</option></select><input autocomplete="cc-csc"></form>')
  await fill('card', { card })
  assert.equal(await page.locator('[autocomplete=cc-exp-month]').inputValue(), '12')
  assert.equal(await page.locator('[autocomplete=cc-exp-year]').inputValue(), '30')
  assert.equal(await page.locator('[autocomplete=cc-csc]').inputValue(), card.cvv)
  checks.push('CARD_SELECT_EXPIRY_AND_CSC')
  await load('<form method="post"><input autocomplete="cc-number"><select autocomplete="cc-exp-month"><option value="">Mois</option></select></form>')
  await assert.rejects(() => fill('card', { card }))
  assert.equal(await page.locator('[autocomplete=cc-number]').inputValue(), '')
  checks.push('CARD_INCOMPATIBLE_SELECT_REFUSED_BEFORE_ANY_SECRET')
  await load('<form method="post"><input autocomplete="cc-number"><input autocomplete="cc-csc"><input autocomplete="cc-csc"></form>')
  await assert.rejects(() => run('card'))
  checks.push('CARD_DUPLICATE_FIELDS_REFUSED')
  await load('<form method="post"><input autocomplete="cc-number"><input autocomplete="cc-csc"></form>')
  let prepared = await run('card')
  await page.evaluate(() => { document.querySelector('input').outerHTML = '<input autocomplete="cc-number">' })
  await assert.rejects(() => run('card', { card }, prepared.formToken))
  assert.equal(await page.locator('[autocomplete=cc-number]').inputValue(), '')
  checks.push('CARD_REPLACED_FIELD_REFUSED')
  await load(login)
  prepared = await run('login')
  await page.evaluate(() => { document.querySelector('form').action = '/different' })
  await assert.rejects(() => run('login', { username: 'x', password: 'SYNTHETIC' }, prepared.formToken))
  checks.push('LOGIN_FORM_CHANGED_AFTER_AUTH_REFUSED')
  await load(login)
  prepared = await run('login')
  await page.evaluate(() => { document.querySelector('input').addEventListener('input', () => { document.querySelector('input[type=password]').outerHTML = '<input type="password" autocomplete="current-password">' }) })
  await assert.rejects(() => run('login', { username: 'x', password: 'SYNTHETIC' }, prepared.formToken))
  assert.equal(await page.locator('[type=password]').inputValue(), '')
  checks.push('LOGIN_REENTRANT_FIELD_REPLACEMENT_RECEIVES_NO_PASSWORD')
  await load('<form method="post"><input type="email" autocomplete="username" value="first@example.test"><input type="password" value="SYNTHETIC_FIRST"></form><form method="post"><input type="email" autocomplete="username" value="second@example.test"><input id="focused" type="password" value="SYNTHETIC_SECOND"></form>')
  await assert.rejects(() => run('capture'))
  await page.locator('#focused').focus()
  const captured = await run('capture')
  assert.equal(captured.username, 'second@example.test'); assert.equal(captured.password, 'SYNTHETIC_SECOND')
  checks.push('EXT_SAVE_01_AMBIGUITY_REFUSED_FOCUSED_FORM_CAPTURED')
  await load('<form method="post"><input type="email" value="new@example.test"><input type="password" autocomplete="new-password" value="SYNTHETIC_NEW"><input type="password" autocomplete="new-password" value="SYNTHETIC_NEW"><input type="password" autocomplete="new-password" value="SYNTHETIC_DIFFERENT"></form>')
  await assert.rejects(() => run('capture'))
  checks.push('EXT_SAVE_02_ALL_NEW_PASSWORD_CONFIRMATIONS_CHECKED')
  await load('<form method="post"><input type="password" autocomplete="current-password" value="OLD"><input type="password" autocomplete="new-password" value="NEW"><input type="password" autocomplete="new-password" value="NEW"></form>')
  assert.equal((await run('capture')).password, 'NEW')
  checks.push('PASSWORD_CHANGE_CAPTURES_NEW_NOT_OLD')
  await load('<form method="post"><input type="email" autocomplete="username" value="new@example.test"><input type="password" autocomplete="new-password"><input type="password" autocomplete="new-password"></form>')
  await assert.rejects(() => run('login'))
  assert.equal((await fill('generate', { password: 'SYNTHETIC_GENERATED_password_1234-' })).filled, true)
  assert.deepEqual(await page.locator('[type=password]').evaluateAll((els) => els.map((el) => el.value)), ['SYNTHETIC_GENERATED_password_1234-', 'SYNTHETIC_GENERATED_password_1234-'])
  await assert.rejects(() => fill('generate', { password: 'SYNTHETIC_OTHER_password_1234-' }))
  checks.push('GENERATION_NEW_FIELDS_CONFIRMATIONS_NO_OVERWRITE')
  await load(login)
  await assert.rejects(() => run('generate'))
  checks.push('GENERATION_NEVER_FILLS_CURRENT_PASSWORD')
  await load('<form method="post"><input type="password" autocomplete="new-password" minlength="16" maxlength="20"><input type="password" autocomplete="new-password" maxlength="24"></form>')
  prepared = await run('generate')
  assert.equal(prepared.generationLength, 20)
  assert.equal((await run('generate', { password: 'Abcd1234_abcd1234_AB' }, prepared.formToken)).filled, true)
  await load('<form method="post"><input type="password" autocomplete="new-password" maxlength="12"></form>')
  await assert.rejects(() => run('generate'))
  checks.push('GENERATION_ADAPTS_TO_SAFE_LENGTH_LIMIT_REFUSES_WEAK_LIMIT')

  // v0.6 SPA form without method attribute (allowed when no action; refused when action set without method="post")
  await load('<form><input type="email" autocomplete="username"><input type="password" autocomplete="current-password"></form>')
  assert.equal((await fill('login', { username: 'spa@example.test', password: 'SYNTHETIC_SPA_PASSWORD' })).filled, true)
  await load('<form action="/leak-query"><input type="email" autocomplete="username"><input type="password" autocomplete="current-password"></form>')
  await assert.rejects(() => run('login'))
  await load('<form><input name="username" autocomplete="username"><input name="password" type="password" autocomplete="current-password"></form>')
  await assert.rejects(() => run('login'))
  await load('<form><input name="card" autocomplete="cc-number"><input name="csc" autocomplete="cc-csc"></form>')
  await assert.rejects(() => run('card'))
  checks.push('DEFAULT_GET_REFUSED_FOR_NAMED_CREDENTIALS_AND_CARDS')
  checks.push('SPA_FORMLESS_METHOD_ALLOWED_ONLY_WITHOUT_GET_ACTION')

  // v0.6 Open Shadow DOM login + hidden host refusal
  await load('<div id="host"></div>')
  await page.evaluate(() => {
    const root = document.getElementById('host').attachShadow({ mode: 'open' })
    root.innerHTML = '<input id="u" type="email" autocomplete="username"><input id="p" type="password" autocomplete="current-password">'
  })
  assert.equal((await fill('login', { username: 'shadow@example.test', password: 'SYNTHETIC_SHADOW_PW' })).filled, true)
  assert.equal(await page.evaluate(() => document.getElementById('host').shadowRoot.getElementById('p').value), 'SYNTHETIC_SHADOW_PW')
  await page.evaluate(() => { document.getElementById('host').style.opacity = '0' })
  await assert.rejects(() => run('login'))
  checks.push('SHADOW_DOM_OPEN_FILL_AND_HIDDEN_HOST_REFUSED')

  // v0.6 TOTP single input and 6-digit split inputs
  await load('<form method="post"><input name="otp" autocomplete="one-time-code"></form>')
  assert.equal((await run('inspect')).detected, 'totp')
  assert.equal((await fill('totp', { totp: '123456' })).filled, true)
  assert.equal(await page.locator('[name=otp]').inputValue(), '123456')
  await load('<form method="post">' + Array.from({ length: 6 }, (_, i) => `<input class="digit" type="text" maxlength="1" name="otp-${i}">`).join('') + '</form>')
  assert.equal((await fill('totp', { totp: '908172' })).filled, true)
  assert.deepEqual(await page.locator('.digit').evaluateAll((els) => els.map((e) => e.value)), ['9', '0', '8', '1', '7', '2'])
  checks.push('TOTP_SINGLE_AND_SPLIT_DIGIT_INPUTS')
  for (const form of [
    '<form><input name="sms_code" autocomplete="one-time-code"></form>',
    '<form aria-label="Transaction"><input name="otp" autocomplete="one-time-code"></form>',
    '<form><label>Recovery code<input name="otp" autocomplete="one-time-code"></label></form>',
    '<form>' + Array.from({ length: 6 }, (_, i) => `<input type="text" maxlength="1" name="d${i}">`).join('') + '</form>',
  ]) {
    await load(form)
    await assert.rejects(() => run('totp'))
  }
  checks.push('TOTP_REFUSES_EXPLICIT_SMS_RECOVERY_PAYMENT_AND_UNLABELLED_DIGIT_GROUPS')

  // v0.6 Card given/family split, standalone CVV re-auth, and third-party PSP iframe detection
  await load('<form method="post"><input autocomplete="cc-number"><input name="gn" autocomplete="cc-given-name"><input name="fn" autocomplete="cc-family-name"><input autocomplete="cc-csc"></form>')
  assert.equal((await fill('card', { card: { ...card, cardholder_name: 'Ada Lovelace' } })).filled, true)
  assert.equal(await page.locator('[name=gn]').inputValue(), 'Ada')
  assert.equal(await page.locator('[name=fn]').inputValue(), 'Lovelace')
  await load('<form method="post"><input name="reauth_cvv" autocomplete="cc-csc"></form>')
  assert.equal((await fill('card', { card })).filled, true)
  assert.equal(await page.locator('[name=reauth_cvv]').inputValue(), '123')
  await load('<div><iframe src="https://js.stripe.com/v3/elements-inner-card.html" width="320" height="48" title="Secure card payment input frame"></iframe></div>')
  assert.equal((await run('card')).mode, 'card_iframe')
  assert.equal((await run('inspect')).detected, 'card_iframe')
  checks.push('CARD_SPLIT_NAME_STANDALONE_CVV_AND_PSP_IFRAME_DETECTION')

  // v0.6 Address & Contact Profile fill
  await load('<form method="post"><input name="fn" autocomplete="given-name"><input name="ln" autocomplete="family-name"><input name="addr" autocomplete="street-address"><input name="zip" autocomplete="postal-code"><input name="city" autocomplete="address-level2"><select name="country" autocomplete="country"><option value="">Pays</option><option value="FR">France</option></select></form>')
  assert.equal((await run('inspect')).detected, 'profile')
  assert.equal((await fill('profile', { profile: { full_name: 'Marie Curie', given_name: 'Marie', family_name: 'Curie', organization: '', email: 'marie@example.test', phone: '', street_address: '1 rue Pierre Curie', postal_code: '75005', city: 'Paris', region: '', country: 'FR' } })).filled, true)
  assert.equal(await page.locator('[name=city]').inputValue(), 'Paris')
  assert.equal(await page.locator('[name=country]').inputValue(), 'FR')
  checks.push('ADDRESS_PROFILE_INPUTS_AND_COUNTRY_SELECT')

  await load('<form method="post" action="/special"><input name="account-code"><input name="organization"><input name="pin-like-credential" type="password"><input type="hidden" name="hidden"><button>Connexion</button></form>')
  const mapFields=(await run('mapping_inspect')).mappingFields
  const rule={username:mapFields.find(f=>f.label==='account-code').key,password:mapFields.find(f=>f.label==='pin-like-credential').key}
  assert.ok(!mapFields.some(f=>f.label==='hidden'))
  const mapped=await run('mapped_login',null,undefined,origin,rule)
  assert.equal((await run('mapped_login',{username:'synthetic-user',password:'SYNTHETIC_MAPPED'},mapped.formToken,origin,rule)).filled,true)
  assert.equal(await page.locator('[name=account-code]').inputValue(),'synthetic-user')
  assert.equal(await page.locator('[name=organization]').inputValue(),'')
  assert.equal(await page.locator('[name=pin-like-credential]').inputValue(),'SYNTHETIC_MAPPED')
  await page.evaluate(()=>document.querySelector('form').action='https://evil.example.test/collect')
  await assert.rejects(()=>run('mapped_login',null,undefined,origin,rule))
  checks.push('MANUAL_MAPPING_EXACT_FIELDS_AND_HOSTILE_FORM_ACTION_REFUSED')
  console.log(JSON.stringify({ browser: browser.version(), scope: 'Packaged documentAction in a real isolated Chromium world; synthetic HTTPS pages; requests intercepted', checks }, null, 2))
} finally { await browser.close() }
