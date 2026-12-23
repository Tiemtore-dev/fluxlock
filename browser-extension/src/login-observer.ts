import { documentAction } from './document.js'

// Only a trusted click on a visible, recognized field opens a proposal.
// No values, key strokes or account names are sent from this script.
if (top === self && isSecureContext && location.protocol === 'https:') {
  let last = 0
  document.addEventListener('pointerdown', event => {
    if (!event.isTrusted || document.visibilityState !== 'visible' || Date.now() - last < 1000) return
    const field = event.composedPath().find(node => node instanceof HTMLInputElement) as HTMLInputElement | undefined
    if (!field || field.disabled || field.readOnly || !['password','email','text','tel'].includes(field.type)) return
    const autocomplete = field.autocomplete.toLowerCase().split(/\s+/u)
    if (autocomplete.includes('new-password') || autocomplete.some(token => token.startsWith('cc-'))) return
    const loginField = field.type === 'password' || autocomplete.includes('username') ||
      field.type === 'email' && !!field.form?.querySelector('input[type="password"]:not([autocomplete="new-password"])')
    const otpField = autocomplete.includes('one-time-code') || /(?:otp|totp)/iu.test(field.name + ' ' + field.id)
    if (!loginField && !otpField) return
    last = Date.now()
    setTimeout(() => {
      try {
        if (document.activeElement !== field && !field.matches(':focus')) return
        const context = documentAction(location.origin,'inspect').detected
        if (context === 'login') void chrome.runtime.sendMessage({op:'login_focused'}).catch(() => {})
        else if (context === 'totp') void chrome.runtime.sendMessage({op:'otp_detected'}).catch(() => {})
      } catch { /* Changed, ambiguous or unsupported form. */ }
    }, 0)
  }, {capture:true,passive:true})

  // Detect a visible semantic OTP form after navigation or SPA updates. The
  // worker checks encrypted known-site metadata before displaying anything.
  let lastOtp = 0
  let timer: ReturnType<typeof setTimeout> | undefined
  const checkOtp = () => {
    timer = undefined
    if (document.visibilityState !== 'visible' || Date.now() - lastOtp < 30000) return
    if (!document.querySelector('input[autocomplete~="one-time-code"],input[name*="otp" i],input[id*="otp" i],input[name*="totp" i],input[id*="totp" i]')) return
    try {
      if (documentAction(location.origin,'inspect').detected === 'totp') {
        lastOtp = Date.now()
        void chrome.runtime.sendMessage({op:'otp_detected'}).catch(() => {})
      }
    } catch { /* Unsupported or ambiguous context. */ }
  }
  const schedule = () => { if (!timer) timer = setTimeout(checkOtp,500) }
  const observer = new MutationObserver(schedule)
  observer.observe(document.documentElement,{childList:true,subtree:true,attributes:true,attributeFilter:['autocomplete','type','name','id','hidden','disabled','style','class']})
  document.addEventListener('visibilitychange',schedule)
  window.addEventListener('pagehide',() => {observer.disconnect();clearTimeout(timer);document.removeEventListener('visibilitychange',schedule)},{once:true})
  schedule()
}
