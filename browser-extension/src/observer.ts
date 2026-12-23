import { documentAction } from './document.js'

// Packaged as an IIFE for registerContentScripts. Nothing is exposed to page JS.
// It can propose a typed submission, never obtain data from the vault.
const observerWorld = globalThis as unknown as { __fluxlockObserver?: AbortController; __fluxlockObserverReady?: Promise<void> }
observerWorld.__fluxlockObserverReady = (async () => {
  if (top !== self || !isSecureContext || location.protocol !== 'https:') return
  const world = observerWorld
  world.__fluxlockObserver?.abort()
  const controller = new AbortController(), { signal } = controller
  world.__fluxlockObserver = controller
  let enabled = false, generatedOnly = false, generatedAvailable = false, gestureAt = 0, gestureForm: HTMLFormElement | null = null
  const stop = (message: unknown) => { const m = message as { op?: unknown; origin?: unknown }; if (m?.op === 'watch_stop' && m.origin === location.origin) { enabled = false; controller.abort() } }
  chrome.runtime.onMessage.addListener(stop)
  signal.addEventListener('abort', () => chrome.runtime.onMessage.removeListener(stop), { once: true })
  try { const context = await chrome.runtime.sendMessage({ op: 'watch_context' }); enabled = context?.enabled === true; generatedOnly = context?.generatedOnly === true; generatedAvailable = context?.generatedAvailable === true } catch { controller.abort(); return }
  if (!enabled || signal.aborted) { controller.abort(); return }
  const typed = new WeakMap<HTMLInputElement, string>()
  document.addEventListener('input', (event) => {
    if (!event.isTrusted || !(event.target instanceof HTMLInputElement) || event.target.type !== 'password' || !event.target.form) return
    const field = event.target
    const form = field.form
    if (!form) return
    const hints = field.autocomplete.toLowerCase().split(/\s+/u)
    if (hints.some(hint => hint.startsWith('cc-') || hint === 'one-time-code')) return
    if (!hints.some(hint => ['current-password','new-password'].includes(hint)) &&
        !Array.from(form.elements).some(control => control instanceof HTMLInputElement && (control.autocomplete.toLowerCase().split(/\s+/u).includes('username') || control.type === 'email'))) return
    typed.set(field, field.value)
  }, { signal, capture: true })
  const gesture = (event: Event) => {
    if (!event.isTrusted || !(event.target instanceof HTMLElement)) return
    if (event instanceof KeyboardEvent && event.key !== 'Enter' && event.key !== ' ') return
    gestureAt = performance.now()
    const control = event.target.closest('input,button,select') as HTMLInputElement | HTMLButtonElement | null
    gestureForm = control?.form || null
  }
  document.addEventListener('pointerdown', gesture, { signal, capture: true })
  document.addEventListener('keydown', gesture, { signal, capture: true })
  document.addEventListener('submit', (event) => {
    if (!enabled || signal.aborted || !event.isTrusted || !(event.target instanceof HTMLFormElement) || gestureForm !== event.target || performance.now() - gestureAt > 5000) return
    const form = event.target
    // Do not capture native/password-manager fills merely because they exist.
    const passwords = Array.from(form.elements).filter((el): el is HTMLInputElement => el instanceof HTMLInputElement && el.type === 'password')
    if (!generatedAvailable && !generatedOnly && !passwords.some((el) => typed.get(el) === el.value && !!el.value)) return
    let captured: ReturnType<typeof documentAction> | undefined
    try {
      captured = documentAction(location.origin, 'capture', undefined, undefined, form)
      const fresh = passwords.filter((el) => el.autocomplete.toLowerCase().split(/\s+/).includes('new-password'))
      if (generatedOnly && !fresh.length) return
      const verifiedInput = (fresh.length ? fresh : passwords).some((el) => typed.get(el) === captured!.password && el.value === captured!.password)
      if (!generatedAvailable && !generatedOnly && !verifiedInput) return
      const message = { op: 'watch_capture', username: captured.username, password: captured.password, typed: verifiedInput }
      void chrome.runtime.sendMessage(message).catch(() => {}).finally(() => { message.password = undefined })
      for (const el of passwords) typed.delete(el)
    } catch { /* Unsupported/ambiguous submissions are never proposed. */ }
    finally { if (captured) captured.password = undefined }
  }, { signal, capture: true })
  window.addEventListener('pagehide', () => { enabled = false; controller.abort() }, { signal, once: true })
})()
