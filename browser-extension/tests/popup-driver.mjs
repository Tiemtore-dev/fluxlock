import assert from 'node:assert/strict'
export async function toolbarPopup(context, worker, page, reuse = false) {
  const cdp = await context.newCDPSession(page)
  const existing = await worker.evaluate(() => chrome.runtime.getContexts({ contextTypes: ['POPUP'] }))
  if (existing.length && !reuse) {
    const targets = await cdp.send('Target.getTargets')
    for (const popup of existing) {
      const target = targets.targetInfos.find((t) => t.url === popup.documentUrl)
      if (target) await cdp.send('Target.closeTarget', { targetId: target.targetId })
    }
  }
  if (!reuse || !existing.length) {
    await page.bringToFront()
    await worker.evaluate(async (url) => { const tab = (await chrome.tabs.query({active: true})).find(item => item.url === url); if (!tab) throw new Error('Test tab not found'); await chrome.action.openPopup({ windowId: tab.windowId }) },page.url())
  }
  const contexts = await worker.evaluate(() => chrome.runtime.getContexts({ contextTypes: ['POPUP'] }))
  assert.equal(contexts.length, 1)
  const targets = await cdp.send('Target.getTargets')
  const target = targets.targetInfos.find((t) => t.url === contexts[0].documentUrl)
  assert.ok(target)
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId: target.targetId, flatten: false })
  let serial = 0
  const command = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++serial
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
  const evaluate = async (expression) => {
    const result = await command('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true })
    if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description || result.exceptionDetails.text)
    return result.result.value
  }
  return { command, evaluate, call: (message) => evaluate(`chrome.runtime.sendMessage(${JSON.stringify(message)})`) }
}
