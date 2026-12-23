/** Browser-supplied options only. No DOM challenge or replacement of navigator.credentials. */
export type ProxyRequest = { requestId: number; requestDetailsJson: string; mode: 'create' | 'get' }
export class PasskeyProxy {
  private origin?: string
  private pending?: ProxyRequest
  private attached = false
  private lifecycle: Promise<void> = Promise.resolve()
  onRequest: (request: ProxyRequest) => void = () => {}
  onCanceled: () => void = () => {}
  constructor() {
    const api = chrome.webAuthenticationProxy
    if (!api) return
    // A restarted worker has no document or trusted request state. Release
    // its own stale attachment before allowing a new explicit ceremony.
    this.lifecycle = api.detach().catch(() => {})
    api.onCreateRequest.addListener((r: Omit<ProxyRequest, 'mode'>) => this.receive({ ...r, mode: 'create' }))
    api.onGetRequest.addListener((r: Omit<ProxyRequest, 'mode'>) => this.receive({ ...r, mode: 'get' }))
    api.onRequestCanceled.addListener((requestId: number) => {
      if (this.pending?.requestId !== requestId) return
      this.pending = undefined
      void this.stop().catch(() => {})
      this.onCanceled()
    })
    // Fresh verification is available in the local native prompt when explicitly armed.
    api.onIsUvpaaRequest.addListener((r: { requestId: number }) => {
      void api.completeIsUvpaaRequest({ requestId: r.requestId, isUvpaa: !!this.origin }).catch(() => {})
    })
  }
  private receive(request: ProxyRequest) {
    try {
      if (!this.origin || this.pending || request.requestDetailsJson.length > 16384) throw new Error('NotAllowedError')
      const options = JSON.parse(request.requestDetailsJson)
      const context = options.extensions?.remoteDesktopClientOverride
      if (context?.origin !== this.origin || context?.sameOriginWithAncestors !== true) throw new Error('SecurityError')
      if (request.mode === 'create' && !options.pubKeyCredParams?.some((p: {type: string; alg: number}) => p.type === 'public-key' && [-7, -8, -257].includes(p.alg))) throw new Error('NotSupportedError')
      this.pending = request
      this.onRequest(request)
    } catch (e) {
      void this.reject(request, e instanceof Error ? e.message : 'NotAllowedError').then(async () => {
        if (!this.pending) { await this.stop().catch(() => {}); this.onCanceled() }
      })
    }
  }
  private async reject(request: ProxyRequest, name = 'NotAllowedError') {
    const api = chrome.webAuthenticationProxy
    const method = request.mode === 'create' ? api.completeCreateRequest : api.completeGetRequest
    try { await method({ requestId: request.requestId, error: { name, message: 'Demande FluXlock interrompue' } }) } catch { /* Browser already canceled. */ }
  }
  async arm(origin: string) {
    await this.stop()
    if (!chrome.webAuthenticationProxy) throw new Error('Ce navigateur ne propose pas webAuthenticationProxy (Chrome 115 ou ultérieur).')
    const operation = this.lifecycle.then(async () => {
      await chrome.webAuthenticationProxy.attach()
      this.attached = true; this.origin = origin
    })
    this.lifecycle = operation.catch(() => {})
    await operation
  }
  stop(): Promise<void> {
    this.origin = undefined
    const request = this.pending; this.pending = undefined
    const operation = this.lifecycle.then(async () => {
      this.origin = undefined
      if (request) await this.reject(request)
      if (this.attached) { await chrome.webAuthenticationProxy.detach(); this.attached = false }
    })
    this.lifecycle = operation.catch(() => {})
    return operation
  }
  async deliver(credential: unknown, mode: 'create' | 'get') {
    const request = this.pending
    if (!request || request.mode !== mode) throw new Error('La demande WebAuthn a été annulée')
    const api = chrome.webAuthenticationProxy
    const method = mode === 'create' ? api.completeCreateRequest : api.completeGetRequest
    await method({ requestId: request.requestId, responseJson: JSON.stringify(credential) })
    if (this.pending === request) this.pending = undefined
  }
}
