// Measures the actual toolbar-action popup, not a tab displaying popup.html.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdtemp, rm, mkdir, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
const require = createRequire(import.meta.url)
const { chromium } = require(process.env.FLUXLOCK_PLAYWRIGHT || 'playwright')
const profile = await mkdtemp(path.join(tmpdir(), 'fluxlock-native-popup-'))
const extension = fileURLToPath(new URL('../dist', import.meta.url))
const output = process.env.FLUXLOCK_UI_OUTPUT || '/private/tmp/fluxlock-extension-wide'
let context
try {
  context = await chromium.launchPersistentContext(profile, {
    headless: process.env.FLUXLOCK_HEADED !== '1',
    ...(process.env.FLUXLOCK_BROWSER_EXECUTABLE ? { executablePath: process.env.FLUXLOCK_BROWSER_EXECUTABLE } : { channel: 'chromium' }),
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`],
  })
  const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker', { timeout: 15000 })
  await worker.evaluate(async () => { for (let i = 0; i < 100 && typeof chrome === 'undefined'; i++) await new Promise((resolve) => setTimeout(resolve, 20)); if (typeof chrome === 'undefined') throw new Error('Extension API unavailable in startup context') })
  const backgroundPage = context.pages()[0] || await context.newPage()
  await backgroundPage.bringToFront()
  const cdp = await context.newCDPSession(backgroundPage)
  await worker.evaluate(async () => { const [tab] = await chrome.tabs.query({ active: true, currentWindow: true }); await chrome.action.openPopup({ windowId: tab.windowId }) })
  const nativeContexts = await worker.evaluate(() => chrome.runtime.getContexts({ contextTypes: ['POPUP'] }))
  assert.equal(nativeContexts.length, 1, 'The toolbar action must create one actual POPUP context')
  const targets = await cdp.send('Target.getTargets')
  const target = targets.targetInfos.find((t) => t.url === nativeContexts[0].documentUrl)
  assert.ok(target, 'Native popup DevTools target missing')
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId: target.targetId, flatten: false })
  let commandId = 0
  const command = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++commandId
    const timer = setTimeout(() => { cdp.off('Target.receivedMessageFromTarget', receive); reject(new Error(`Popup ${method} timeout`)) }, 10000)
    const receive = (event) => {
      if (event.sessionId !== sessionId) return
      const message = JSON.parse(event.message)
      if (message.id !== id) return
      clearTimeout(timer); cdp.off('Target.receivedMessageFromTarget', receive)
      if (message.error) reject(new Error(message.error.message)); else resolve(message.result)
    }
    cdp.on('Target.receivedMessageFromTarget', receive)
    cdp.send('Target.sendMessageToTarget', { sessionId, message: JSON.stringify({ id, method, params }) }).catch(reject)
  })
  // The first paint may precede loading preferences and the initial worker reply.
  const ready = await command('Runtime.evaluate', {
    expression: `new Promise(resolve => {
      const deadline = Date.now() + 8000
      function check() {
        if (document.body?.dataset.state && document.getElementById('main')?.getAttribute('aria-busy') === 'false') resolve(true)
        else if (Date.now() >= deadline) resolve(false)
        else setTimeout(check, 25)
      }
      check()
    })`,
    awaitPromise: true, returnByValue: true,
  })
  assert.equal(ready.result.value, true, 'The toolbar popup must finish initialization')
  const evaluated = await command('Runtime.evaluate', {
    expression: `new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve({width: innerWidth, height: innerHeight, contentWidth: document.documentElement.scrollWidth, contentHeight: document.documentElement.scrollHeight, clientWidth: document.documentElement.clientWidth, rootWidth: document.documentElement.getBoundingClientRect().width, state: document.body.dataset.state}))))`,
    awaitPromise: true, returnByValue: true,
  })
  const size = evaluated.result.value
  assert.equal(size.width, 520, JSON.stringify(size))
  assert.equal(size.rootWidth, 520, JSON.stringify(size))
  assert.equal(size.contentWidth, 520, JSON.stringify(size))
  assert.equal(size.clientWidth, 520, JSON.stringify(size))
  assert.ok(size.contentHeight <= size.height + 1, JSON.stringify(size))
  // The real popup probes the relay at startup. In a fresh profile without
  // a registered host it shows its actionable error instead of an idle view.
  assert.ok(['idle', 'error'].includes(size.state), JSON.stringify(size))
  assert.ok(size.height <= (size.state === 'idle' ? 380 : 500), JSON.stringify(size))
  if (size.state === 'error') {
    const error = await command('Runtime.evaluate', {
      expression: "document.getElementById('error-panel').hidden === false && document.getElementById('error').textContent.trim().length > 0",
      returnByValue: true,
    })
    assert.equal(error.result.value, true, 'The unavailable native relay must be reported visibly')
  }
  const passwordFallback = await command('Runtime.evaluate', {
    expression: "document.getElementById('start-password').getBoundingClientRect().height > 0",
    returnByValue: true,
  })
  assert.equal(passwordFallback.result.value, true, 'The actual popup must retain its password fallback')
  const screenshot = await command('Page.captureScreenshot', { format: 'png' })
  await mkdir(output, { recursive: true })
  await writeFile(path.join(output, 'actual-toolbar-popup.png'), Buffer.from(screenshot.data, 'base64'))
  console.log(JSON.stringify({ context: 'POPUP', size, screenshot: path.join(output, 'actual-toolbar-popup.png') }, null, 2))
} finally { await context?.close(); await rm(profile, { recursive: true, force: true }) }
