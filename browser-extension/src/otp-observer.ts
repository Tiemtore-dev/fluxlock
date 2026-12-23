import { documentAction } from './document.js'

// Injected only into the document of a login that the user just authorized
// and for which the native vault confirmed a TOTP entry exists.
if (top === self && isSecureContext && location.protocol === 'https:') {
  const world = globalThis as unknown as { __fluxlockOtpObserver?: AbortController }
  world.__fluxlockOtpObserver?.abort()
  const controller = new AbortController()
  world.__fluxlockOtpObserver = controller
  const { signal } = controller
  let timer: ReturnType<typeof setTimeout> | undefined
  const detect = () => {
    if (signal.aborted) return
    try {
      if (documentAction(location.origin, 'inspect').detected === 'totp') {
        controller.abort()
        void chrome.runtime.sendMessage({ op: 'otp_detected' }).catch(() => {})
      }
    } catch { /* Ambiguous or changed form. */ }
  }
  const schedule = () => {
    if (!timer) timer = setTimeout(() => { timer = undefined; detect() }, 200)
  }
  const observer = new MutationObserver(schedule)
  observer.observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ['autocomplete', 'type', 'name', 'id', 'style', 'class', 'hidden', 'disabled', 'maxlength'] })
  document.addEventListener('focusin', schedule, { signal })
  window.addEventListener('pagehide', () => controller.abort(), { signal, once: true })
  const expiry = setTimeout(() => controller.abort(), 45000)
  signal.addEventListener('abort', () => { observer.disconnect(); clearTimeout(expiry); clearTimeout(timer) }, { once: true })
  detect()
}
