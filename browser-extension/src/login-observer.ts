import { documentAction } from './document.js'

// Runs exclusively in world: "ISOLATED". Page JavaScript cannot inspect or click
// inside the closed ShadowRoot. Only masked account labels and opaque handles
// ever cross this boundary — never passwords, TOTP codes, or card data.
type InlineChoice = { handle: string; label: string; has_totp?: boolean }

if (top === self && isSecureContext && location.protocol === 'https:') {
  const world = globalThis as unknown as { __fluxlockLoginUi?: boolean }
  if (!world.__fluxlockLoginUi) {
    world.__fluxlockLoginUi = true

    const USER_PATTERN = /(?:^|[\s_-])(?:user(?:name)?|e-?mail|login|account|identifiant|identifier|courriel|uid|signin)(?:$|[\s_-])/iu
    const OTP_PATTERN = /(?:otp|totp)/iu

    const resolveInput = (target: EventTarget | null, path: EventTarget[]): HTMLInputElement | undefined => {
      const direct = path.find(node => node instanceof HTMLInputElement) as HTMLInputElement | undefined
      if (direct) return direct
      const label = (target instanceof Element ? target.closest('label') : null)
      if (label?.control instanceof HTMLInputElement) return label.control
      return undefined
    }

    const isLoginInput = (field: HTMLInputElement): boolean => {
      if (field.disabled || field.readOnly || !['password', 'email', 'text', 'tel'].includes(field.type)) return false
      if (field.getAttribute('role') === 'searchbox' || /^(q|query|search|s)$/iu.test(field.name)) return false
      const tokens = (field.autocomplete || '').toLowerCase().split(/\s+/u).filter(Boolean)
      if (tokens.includes('new-password') || tokens.some(t => t.startsWith('cc-'))) return false
      if (tokens.includes('one-time-code')) return false
      if (field.type === 'password') return true
      if (tokens.includes('username') || tokens.includes('email') || field.type === 'email') return true
      return USER_PATTERN.test(`${field.name} ${field.id} ${field.placeholder || ''} ${field.getAttribute('aria-label') || ''}`)
    }

    const isOtpInput = (field: HTMLInputElement): boolean => {
      if (field.disabled || field.readOnly || !['text', 'tel', 'number', 'password'].includes(field.type)) return false
      const tokens = (field.autocomplete || '').toLowerCase().split(/\s+/u).filter(Boolean)
      if (tokens.some(t => t.startsWith('cc-'))) return false
      return tokens.includes('one-time-code') || OTP_PATTERN.test(`${field.name} ${field.id}`)
    }

    // ─── Closed Shadow DOM Inline Account Dropdown ──────────────────────
    let host: HTMLDivElement | null = null
    let shadow: ShadowRoot | null = null
    let activeField: HTMLInputElement | null = null
    let lastProbeAt = 0
    let lastOfferAt = 0
    let currentChoices: InlineChoice[] = []
    let disposed = false

    const removeMenu = () => {
      host?.remove()
      host = null
      shadow = null
      activeField = null
      currentChoices = []
    }

    const positionHost = () => {
      if (!host || !activeField || !activeField.isConnected) return
      const rect = activeField.getBoundingClientRect()
      if (rect.width < 16 || rect.height < 10) { removeMenu(); return }
      const panelWidth = Math.max(260, Math.min(340, rect.width))
      const topPos = rect.bottom + 6
      const fitsBelow = topPos + 220 <= window.innerHeight
      const leftPos = Math.max(8, Math.min(rect.left, window.innerWidth - panelWidth - 8))
      host.style.left = `${leftPos}px`
      host.style.width = `${panelWidth}px`
      if (fitsBelow) {
        host.style.top = `${topPos}px`
        host.style.bottom = ''
      } else {
        host.style.top = ''
        host.style.bottom = `${Math.max(8, window.innerHeight - rect.top + 6)}px`
      }
    }

    const ensureHost = (): ShadowRoot => {
      if (host && shadow && host.isConnected) return shadow
      host = document.createElement('div')
      host.setAttribute('data-fluxlock-inline', 'login')
      Object.assign(host.style, {
        position: 'fixed',
        zIndex: '2147483647',
        margin: '0',
        padding: '0',
        border: '0',
        background: 'transparent',
        pointerEvents: 'auto',
      })
      shadow = host.attachShadow({ mode: 'closed' })
      const style = document.createElement('style')
      style.textContent = `
        :host { all: initial; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
        .menu {
          box-sizing: border-box;
          width: 100%;
          max-height: 280px;
          overflow-y: auto;
          background: #ffffff;
          color: #16181d;
          border: 1px solid rgba(22, 24, 29, 0.14);
          border-radius: 10px;
          box-shadow: 0 12px 32px rgba(0, 0, 0, 0.18), 0 2px 6px rgba(0, 0, 0, 0.08);
          padding: 6px;
          font-size: 13px;
          line-height: 1.35;
        }
        @media (prefers-color-scheme: dark) {
          .menu {
            background: #1c222a;
            color: #f0f2f5;
            border-color: rgba(255, 255, 255, 0.14);
            box-shadow: 0 14px 36px rgba(0, 0, 0, 0.52);
          }
          .item:hover, .item:focus-visible { background: rgba(255, 255, 255, 0.08); }
          .meta { color: #9ea6b2; }
          .footer { border-top-color: rgba(255, 255, 255, 0.1); }
          .link:hover { background: rgba(255, 255, 255, 0.08); }
          .status { color: #9ea6b2; }
        }
        .header {
          display: flex;
          align-items: center;
          justify-content: space-between;
          padding: 4px 8px 6px;
          font-size: 11px;
          font-weight: 600;
          letter-spacing: 0.01em;
          color: #124f46;
        }
        @media (prefers-color-scheme: dark) {
          .header { color: #dbc295; }
        }
        .close {
          appearance: none;
          border: 0;
          background: transparent;
          color: inherit;
          opacity: 0.65;
          cursor: pointer;
          font-size: 15px;
          line-height: 1;
          padding: 2px 6px;
          border-radius: 5px;
        }
        .close:hover { opacity: 1; background: rgba(127,127,127,0.16); }
        .item {
          display: flex;
          align-items: center;
          gap: 10px;
          width: 100%;
          box-sizing: border-box;
          appearance: none;
          border: 0;
          background: transparent;
          color: inherit;
          text-align: left;
          padding: 8px;
          border-radius: 7px;
          cursor: pointer;
          font: inherit;
        }
        .item:hover, .item:focus-visible { background: rgba(18, 79, 70, 0.09); outline: none; }
        .avatar {
          flex: none;
          width: 28px;
          height: 28px;
          border-radius: 7px;
          display: grid;
          place-items: center;
          font-weight: 600;
          font-size: 12px;
          background: rgba(18, 79, 70, 0.14);
          color: #124f46;
        }
        @media (prefers-color-scheme: dark) {
          .avatar { background: rgba(219, 194, 149, 0.18); color: #dbc295; }
        }
        .copy { flex: 1; min-width: 0; display: grid; gap: 1px; }
        .label { font-weight: 500; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
        .meta { font-size: 11px; color: #5b6472; }
        .status { padding: 8px; font-size: 12px; color: #5b6472; }
        .error { padding: 8px; font-size: 12px; color: #b42318; }
        @media (prefers-color-scheme: dark) { .error { color: #f97066; } }
        .footer {
          border-top: 1px solid rgba(22, 24, 29, 0.1);
          margin-top: 4px;
          padding-top: 4px;
        }
        .link {
          appearance: none;
          border: 0;
          background: transparent;
          color: inherit;
          width: 100%;
          text-align: left;
          padding: 6px 8px;
          border-radius: 6px;
          cursor: pointer;
          font-size: 12px;
          opacity: 0.85;
        }
        .link:hover { opacity: 1; background: rgba(127,127,127,0.1); }
      `
      shadow.append(style)
      document.documentElement.append(host)
      return shadow
    }

    const renderMenu = (field: HTMLInputElement, choices: InlineChoice[], statusText?: string, isError = false) => {
      if (disposed || document.visibilityState !== 'visible') return
      activeField = field
      currentChoices = choices
      const root = ensureHost()
      const existing = root.querySelector('.menu')
      existing?.remove()

      const menu = document.createElement('div')
      menu.className = 'menu'
      menu.setAttribute('role', 'listbox')
      menu.setAttribute('aria-label', 'Comptes FluXlock')

      const header = document.createElement('div')
      header.className = 'header'
      const brand = document.createElement('span')
      brand.textContent = 'FluXlock'
      const closeBtn = document.createElement('button')
      closeBtn.type = 'button'
      closeBtn.className = 'close'
      closeBtn.setAttribute('aria-label', 'Fermer')
      closeBtn.textContent = '×'
      closeBtn.addEventListener('click', (e) => {
        if (!e.isTrusted) return
        e.preventDefault()
        e.stopPropagation()
        removeMenu()
      })
      header.append(brand, closeBtn)
      menu.append(header)

      if (statusText) {
        const msg = document.createElement('div')
        msg.className = isError ? 'error' : 'status'
        msg.setAttribute('role', isError ? 'alert' : 'status')
        msg.textContent = statusText
        menu.append(msg)
      }

      for (const choice of choices) {
        const btn = document.createElement('button')
        btn.type = 'button'
        btn.className = 'item'
        btn.setAttribute('role', 'option')

        const avatar = document.createElement('span')
        avatar.className = 'avatar'
        avatar.setAttribute('aria-hidden', 'true')
        avatar.textContent = Array.from(choice.label.trim())[0]?.toLocaleUpperCase('fr') || '@'

        const copy = document.createElement('span')
        copy.className = 'copy'
        const label = document.createElement('span')
        label.className = 'label'
        label.setAttribute('dir', 'auto')
        label.textContent = choice.label
        const meta = document.createElement('span')
        meta.className = 'meta'
        meta.textContent = choice.has_totp ? 'Identifiant + code 2FA · Touch ID' : 'Identifiant enregistré · Touch ID'
        copy.append(label, meta)

        btn.append(avatar, copy)
        // Prevent the field from blurring before the click fires.
        btn.addEventListener('pointerdown', (e) => {
          if (e.isTrusted) e.preventDefault()
          e.stopPropagation()
        })
        btn.addEventListener('click', (e) => {
          if (!e.isTrusted) return
          e.preventDefault()
          e.stopPropagation()
          renderMenu(field, [], 'Posez votre doigt ou validez dans FluXlock…')
          void chrome.runtime.sendMessage({ op: 'login_inline_select', handle: choice.handle }).then(
            (res: { ok?: boolean; error?: string; state?: string } | undefined) => {
              if (!res?.ok) {
                renderMenu(field, choices, res?.error || 'Remplissage interrompu', true)
                return
              }
              if (res.state === 'filled') removeMenu()
            },
            () => renderMenu(field, choices, 'Extension indisponible. Ouvrez FluXlock.', true),
          )
        })
        menu.append(btn)
      }

      const footer = document.createElement('div')
      footer.className = 'footer'
      const openBtn = document.createElement('button')
      openBtn.type = 'button'
      openBtn.className = 'link'
      openBtn.textContent = 'Ouvrir FluXlock…'
      openBtn.addEventListener('pointerdown', (e) => {
        if (e.isTrusted) e.preventDefault()
        e.stopPropagation()
      })
      openBtn.addEventListener('click', (e) => {
        if (!e.isTrusted) return
        e.preventDefault()
        e.stopPropagation()
        removeMenu()
        void chrome.runtime.sendMessage({ op: 'login_inline_open_popup' }).catch(() => {})
      })
      footer.append(openBtn)
      menu.append(footer)

      root.append(menu)
      positionHost()
    }

    const probeForField = (field: HTMLInputElement) => {
      if (disposed || document.visibilityState !== 'visible') return
      const now = Date.now()
      if (now - lastProbeAt < 350 && activeField === field && currentChoices.length) return
      lastProbeAt = now
      void chrome.runtime.sendMessage({ op: 'login_inline_probe' }).then(
        (res: { ok?: boolean; choices?: InlineChoice[] } | undefined) => {
          if (!res?.ok || !Array.isArray(res.choices) || !res.choices.length) return
          if (document.activeElement !== field && !field.matches(':focus')) return
          renderMenu(field, res.choices)
        },
        () => {},
      )
    }

    const handleTrigger = (event: Event, notifyOtp: boolean) => {
      if (!event.isTrusted || document.visibilityState !== 'visible') return
      const path = event.composedPath()
      if (host && path.includes(host)) return
      const field = resolveInput(event.target, path)
      if (!field) {
        if (event.type === 'pointerdown' && host) removeMenu()
        return
      }
      if (isOtpInput(field)) {
        if (notifyOtp && Date.now() - lastOfferAt >= 1000) {
          lastOfferAt = Date.now()
          setTimeout(() => {
            try {
              if (documentAction(location.origin, 'inspect').detected === 'totp') {
                void chrome.runtime.sendMessage({ op: 'otp_detected' }).catch(() => {})
              }
            } catch { /* ignore */ }
          }, 0)
        }
        return
      }
      if (!isLoginInput(field)) {
        if (event.type === 'pointerdown' && host) removeMenu()
        return
      }
      // Show only the inline dropdown below the field; the extension popup opens
      // only when the user explicitly clicks "Ouvrir FluXlock…".
      probeForField(field)
    }

    const onPointerDown = (event: PointerEvent) => handleTrigger(event, true)
    const onFocusIn = (event: FocusEvent) => handleTrigger(event, false)
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && host) removeMenu()
    }
    const onReposition = () => {
      if (host) positionHost()
    }

    document.addEventListener('pointerdown', onPointerDown, { capture: true, passive: true })
    document.addEventListener('focusin', onFocusIn, { capture: true, passive: true })
    document.addEventListener('keydown', onKeyDown, { capture: true })
    window.addEventListener('scroll', onReposition, { capture: true, passive: true })
    window.addEventListener('resize', onReposition, { passive: true })
    chrome.runtime.onMessage.addListener((message: unknown, sender: { id?: string; tab?: unknown }) => {
      if (sender.id !== chrome.runtime.id || sender.tab) return false
      if ((message as { op?: string } | null)?.op === 'login_inline_close') removeMenu()
      return false
    })

    // If the site auto-focused a login field on load, offer accounts right away.
    const checkAutoFocus = () => {
      if (document.activeElement instanceof HTMLInputElement && isLoginInput(document.activeElement)) {
        probeForField(document.activeElement)
      }
    }
    setTimeout(checkAutoFocus, 150)

    // Detect a visible semantic OTP form after navigation or SPA updates. The
    // worker checks encrypted known-site metadata before displaying anything.
    let lastOtp = 0
    let timer: ReturnType<typeof setTimeout> | undefined
    const checkOtp = () => {
      timer = undefined
      if (document.visibilityState !== 'visible' || Date.now() - lastOtp < 30000) return
      if (!document.querySelector('input[autocomplete~="one-time-code"],input[name*="otp" i],input[id*="otp" i],input[name*="totp" i],input[id*="totp" i]')) return
      try {
        if (documentAction(location.origin, 'inspect').detected === 'totp') {
          lastOtp = Date.now()
          void chrome.runtime.sendMessage({ op: 'otp_detected' }).catch(() => {})
        }
      } catch { /* Unsupported or ambiguous context. */ }
    }
    const schedule = () => { if (!timer) timer = setTimeout(checkOtp, 500) }
    const observer = new MutationObserver(schedule)
    observer.observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ['autocomplete', 'type', 'name', 'id', 'hidden', 'disabled', 'style', 'class'] })
    document.addEventListener('visibilitychange', schedule)
    window.addEventListener('pagehide', () => {
      disposed = true
      removeMenu()
      observer.disconnect()
      clearTimeout(timer)
      document.removeEventListener('pointerdown', onPointerDown, true)
      document.removeEventListener('focusin', onFocusIn, true)
      document.removeEventListener('keydown', onKeyDown, true)
      window.removeEventListener('scroll', onReposition, true)
      window.removeEventListener('resize', onReposition)
      document.removeEventListener('visibilitychange', schedule)
    }, { once: true })
    schedule()
  }
}
