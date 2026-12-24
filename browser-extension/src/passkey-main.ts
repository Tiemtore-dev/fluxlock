// MAIN-world adapter limited to public-key WebAuthn requests. Ordinary
// password/federated credential APIs and unsupported modes retain the browser.
const pageWorld = globalThis as unknown as { __fluxlockPasskeyPage?: boolean }
if (top === self && isSecureContext && location.protocol === 'https:' && navigator.credentials && !pageWorld.__fluxlockPasskeyPage) {
  pageWorld.__fluxlockPasskeyPage = true
  const credentials = navigator.credentials
  const originalGet = credentials.get.bind(credentials)
  const originalCreate = credentials.create.bind(credentials)
  const encode = (value: ArrayBuffer | ArrayBufferView) => {
    const bytes = value instanceof ArrayBuffer ? new Uint8Array(value) : new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
    if (bytes.length > 16384) throw new Error('WebAuthn options too large')
    let binary = ''
    for (let i = 0; i < bytes.length; i += 8192) {
      binary += String.fromCharCode(...bytes.subarray(i, i + 8192))
    }
    return btoa(binary).replace(/\+/gu, '-').replace(/\//gu, '_').replace(/=+$/u, '')
  }
  const decode = (value: string) => Uint8Array.from(atob(value.replace(/-/gu, '+').replace(/_/gu, '/') + '='.repeat((4 - value.length % 4) % 4)), c => c.charCodeAt(0)).buffer
  const own = (prototype: object, values: Record<string, unknown>) => Object.defineProperties(Object.create(prototype), Object.fromEntries(Object.entries(values).map(([key, value]) => [key, { value, enumerable: true }])))
  function asCredential(json: any, mode: 'create' | 'get'): PublicKeyCredential {
    const r = json.response
    const response = mode === 'create'
      ? own(AuthenticatorAttestationResponse.prototype, {
        clientDataJSON: decode(r.clientDataJSON), attestationObject: decode(r.attestationObject),
        getTransports: () => r.transports || [], getAuthenticatorData: () => decode(r.authenticatorData),
        getPublicKey: () => r.publicKey ? decode(r.publicKey) : null, getPublicKeyAlgorithm: () => r.publicKeyAlgorithm,
      })
      : own(AuthenticatorAssertionResponse.prototype, {
        clientDataJSON: decode(r.clientDataJSON), authenticatorData: decode(r.authenticatorData), signature: decode(r.signature), userHandle: r.userHandle ? decode(r.userHandle) : null,
      })
    return own(PublicKeyCredential.prototype, {
      id: json.id, rawId: decode(json.rawId), type: 'public-key', response,
      authenticatorAttachment: json.authenticatorAttachment || 'platform', getClientExtensionResults: () => structuredClone(json.clientExtensionResults || {}), toJSON: () => structuredClone(json),
    })
  }
  function request(mode: 'get' | 'create', publicKey: unknown, conditional: boolean, signal: AbortSignal | undefined, native: (signal?: AbortSignal) => Promise<Credential | null>): Promise<Credential | null> {
    const id = crypto.randomUUID()
    let options: string
    try { options = JSON.stringify(publicKey, (_key, value) => value instanceof ArrayBuffer || ArrayBuffer.isView(value) ? encode(value) : value) } catch { return native(signal) }
    if (options.length > 16384) return native(signal)
    return new Promise((resolve, reject) => {
      let finished = false
      let accepted = false
      let nativePending = conditional
      let extensionActive = true
      let nativeError: unknown
      const nativeController = new AbortController()
      const cancel = () => window.postMessage({ source: 'fluxlock-webauthn-page', kind: 'cancel', id }, location.origin)
      const finish = (operation: () => void) => {
        if (finished) return
        finished = true
        clearTimeout(ack); clearTimeout(deadline)
        window.removeEventListener('message', receive); signal?.removeEventListener('abort', abort)
        nativeController.abort()
        cancel(); operation()
      }
      const fallback = () => {
        if (accepted) { finish(() => reject(new DOMException('Demande FluXlock interrompue', 'NotAllowedError'))); return }
        if (conditional) {
          // The browser's own conditional suggestion is already running.
          // Continue waiting for it without a second WebAuthn invocation.
          extensionActive = false
          cancel()
          if (!nativePending) finish(() => nativeError ? reject(nativeError) : resolve(null))
        } else finish(() => native(signal).then(resolve, reject))
      }
      const abort = () => finish(() => reject(signal?.reason || new DOMException('Demande annulée', 'AbortError')))
      const receive = (event: MessageEvent) => {
        const m = event.data
        if (!extensionActive || event.source !== window || event.origin !== location.origin || m?.source !== 'fluxlock-webauthn-bridge' || m.id !== id) return
        if (m.kind === 'ack') { clearTimeout(ack); return }
        if (m.kind === 'accepted') { accepted = true; nativeController.abort(); return }
        if (m.kind !== 'result') return
        if (m.reply?.fallback || !m.reply) { fallback(); return }
        if (m.reply.credential) finish(() => { try { resolve(asCredential(m.reply.credential, mode)) } catch { reject(new DOMException('Réponse incompatible', 'NotAllowedError')) } })
        else finish(() => reject(new DOMException('Demande FluXlock interrompue', 'NotAllowedError')))
      }
      const ack = setTimeout(fallback, 350)
      const requested = Number((publicKey as { timeout?: number })?.timeout)
      const deadline = setTimeout(() => {
        if (conditional && !accepted) { fallback(); return }
        finish(() => reject(new DOMException('Demande expirée', 'NotAllowedError')))
      }, Number.isFinite(requested) && requested > 0 ? Math.min(requested, 90000) : 90000)
      window.addEventListener('message', receive)
      signal?.addEventListener('abort', abort, { once: true })
      if (signal?.aborted) { abort(); return }
      if (conditional) {
        native(nativeController.signal).then(
          result => {
            nativePending = false
            if (!accepted && (result || !extensionActive)) finish(() => resolve(result))
          },
          error => {
            nativePending = false; nativeError=error
            if (!accepted && !extensionActive) finish(()=>reject(error))
          },
        )
      }
      window.postMessage({ source: 'fluxlock-webauthn-page', kind: 'request', id, mode, options, conditional }, location.origin)
    })
  }
  credentials.get = function(options?: CredentialRequestOptions) {
    const other = options as { password?: unknown; federated?: unknown; otp?: unknown; identity?: unknown } | undefined
    if (!options?.publicKey || options.mediation === 'silent' || other?.password || other?.federated || other?.otp || other?.identity) return originalGet(options)
    // Conditional mediation preserves the browser suggestion until the user
    // selects FluxLock from its badge.
    return request('get', options.publicKey, options.mediation === 'conditional', options.signal, signal => originalGet({ ...options, signal }))
  }
  credentials.create = function(options?: CredentialCreationOptions) {
    if (!options?.publicKey || (options as { mediation?: string }).mediation === 'conditional') return originalCreate(options)
    return request('create', options.publicKey, false, options.signal, signal => originalCreate({ ...options, signal }))
  }
}
