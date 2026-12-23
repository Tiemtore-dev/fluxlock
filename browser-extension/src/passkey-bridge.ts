// Only WebAuthn public request options are forwarded. The worker uses the
// browser's sender metadata; the page's message never grants authorization.
const bridgeWorld = globalThis as unknown as { __fluxlockPasskeyBridge?: boolean }
if (top === self && isSecureContext && location.protocol === 'https:' && !bridgeWorld.__fluxlockPasskeyBridge) {
  bridgeWorld.__fluxlockPasskeyBridge = true
  chrome.runtime.onMessage.addListener((message: unknown, sender: { id?: string; tab?: unknown }, respond: (value: unknown) => void) => {
    const m = message as { op?: string; id?: string }
    if (sender.id !== chrome.runtime.id || sender.tab || m?.op !== 'passkey_accepted' || typeof m.id !== 'string') return false
    window.postMessage({ source: 'fluxlock-webauthn-bridge', kind: 'accepted', id: m.id }, location.origin)
    respond({ ok: true })
    return false
  })
  window.addEventListener('message', event => {
    if (event.source !== window || event.origin !== location.origin) return
    const m = event.data
    if (m?.source !== 'fluxlock-webauthn-page' || typeof m.id !== 'string' || !/^[0-9a-f-]{36}$/u.test(m.id)) return
    if (m.kind === 'cancel') {
      void chrome.runtime.sendMessage({ op: 'page_passkey_cancel', id: m.id }).catch(() => {})
      return
    }
    if (m.kind !== 'request' || !['get', 'create'].includes(m.mode) || typeof m.options !== 'string' || m.options.length > 16384 || typeof m.conditional !== 'boolean') return
    const send = (value: unknown) => window.postMessage({ source: 'fluxlock-webauthn-bridge', id: m.id, ...value as object }, location.origin)
    send({ kind: 'ack' })
    void chrome.runtime.sendMessage({ op: 'page_passkey', id: m.id, mode: m.mode, options: m.options, conditional: m.conditional }).then(
      (reply: unknown) => send({ kind: 'result', reply }),
      () => send({ kind: 'result', reply: { fallback: true } }),
    )
  })
}
