import { Noise, b64, unb64, hex } from './noise.js'
import { identity, pinPeer, rememberPasskeyHints, rememberLoginHints } from './identity.js'
import { nativeHost } from './config.js'
import { browserName } from './browser.js'
export type Message = Record<string, unknown>
export class Channel {
  private pending?: {resolve: (b: Uint8Array) => void; reject: (e: Error) => void; timer: ReturnType<typeof setTimeout>}
  private port: any
  private noise?: Noise
  private peer = ''
  fingerprint = ''
  welcome: Message = {}
  async open(connectOnly = false, refreshLoginHints = false) {
    try { await this.openTransport(connectOnly, refreshLoginHints) } catch (error) { this.close(); throw error }
  }
  private async openTransport(connectOnly: boolean, refreshLoginHints: boolean) {
    const record = await identity()
    try { this.noise = await Noise.create(record.privateKey) } finally { record.privateKey.fill(0) }
    this.port = chrome.runtime.connectNative(nativeHost)
    this.port.onMessage.addListener((envelope: unknown) => {
      try {
        const v = envelope as { version?: unknown; frame?: unknown }
        if (!v || Object.keys(v).length !== 2 || v.version !== 2 || typeof v.frame !== 'string' || !this.pending) throw new Error('Passerelle incompatible : mettez à jour FluXlock et le relais post-quantique')
        const frame = unb64(v.frame)
        const pending = this.pending; this.pending = undefined; clearTimeout(pending.timer); pending.resolve(frame)
      } catch (e) { this.close(e instanceof Error ? e : new Error('Canal refusé')) }
    })
    this.port.onDisconnect.addListener(() => { const error = chrome.runtime.lastError; this.close(new Error(error?.message || 'Connexion FluXlock fermée')) })
    const second = await this.exchange(this.noise.run(1), connectOnly ? 5000 : 30000, connectOnly).catch(error => {
      if (error instanceof Error && error.message === 'Native host has exited.') throw new Error('FluXlock n’a pas ouvert sa passerelle locale. Vérifiez que l’application est installée et que la passerelle navigateur est activée.')
      throw error
    })
    this.noise.run(2, second)
    this.peer = hex(this.noise.run(3))
    if (record.peer && record.peer !== this.peer) { this.close(); throw new Error('Identité FluXlock différente. Révoquez puis réappairez le profil.') }
    const third = this.noise.run(1)
    this.fingerprint = new TextDecoder().decode(this.noise.run(4))
    this.noise.run(5)
    try {
      this.welcome = this.decode(await this.exchange(third))
    } catch (error) {
      this.close()
      // Older desktop builds close this transport without an encrypted reason.
      // A completed handshake alone does not establish which prerequisite failed.
      if (error instanceof Error && error.message === 'Native host has exited.') {
        throw new Error('FluXlock a fermé la connexion avant l’authentification. Vérifiez le coffre sélectionné et son appairage dans Navigateur → Connecter un navigateur.')
      }
      throw error
    }
    if (this.welcome.fingerprint !== this.fingerprint) throw new Error('Empreinte de connexion invalide')
    if (this.welcome.state === 'error' && this.welcome.code === 'pairing_required') {
      this.close()
      throw new Error('Ce navigateur n’est pas appairé au coffre sélectionné. Dans FluXlock, ouvrez Navigateur → Connecter un navigateur, puis comparez et confirmez les empreintes dans les deux fenêtres.')
    }
    if (this.welcome.state === 'error' && this.welcome.code === 'vault_unavailable') {
      throw new Error('FluXlock est ouvert, mais aucun coffre disponible n’est sélectionné. Sélectionnez votre coffre et réessayez.')
    }
    if (!['connected', 'pairing'].includes(String(this.welcome.state))) throw new Error('Accueil FluXlock refusé')
    if (this.welcome.state === 'connected' && !record.peer) throw new Error('Appairage incomplet. Révoquez ce profil dans FluXlock puis reconnectez-le.')
    if (this.welcome.state === 'connected' && Array.isArray(this.welcome.capabilities) && this.welcome.capabilities.includes('browser_info_v1')) {
      const info = await this.request({ op: 'browser_info', name: await browserName(), ...(refreshLoginHints && this.welcome.capabilities.includes('login_hints_v1') ? {include_login_hints:true} : {}) })
      if (this.welcome.capabilities.includes('page_passkey_v1')) await rememberPasskeyHints(info.passkey_rps).catch(() => {})
      if (this.welcome.capabilities.includes('login_hints_v1')) await rememberLoginHints(info.login_hints).catch(() => {})
    }
  }
  private exchange(frame: Uint8Array, timeout = 12000, connectOnly = false): Promise<Uint8Array> {
    if (this.pending || !this.port) throw new Error('Canal occupé ou fermé')
    return new Promise((resolve, reject) => {
      this.pending = { resolve, reject, timer: setTimeout(() => this.close(new Error('La demande a expiré')), timeout) }
      try { this.port.postMessage({ version: 2, frame: b64(frame), ...(connectOnly ? { connect_only: true } : {}) }) } catch { this.close(new Error('Passerelle indisponible')) }
    })
  }
  private decode(frame: Uint8Array): Message {
    if (!this.noise) throw new Error('Canal fermé')
    const plaintext = this.noise.run(7, frame)
    try {
      const value: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext))
      if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Réponse invalide')
      return value as Message
    } finally { plaintext.fill(0) }
  }
  async request(message: Message): Promise<Message> {
    if (!this.noise) throw new Error('Canal fermé')
    const bytes = new TextEncoder().encode(JSON.stringify(message))
    try {
      if (bytes.length > 32768) throw new Error('Demande trop grande')
      return this.decode(await this.exchange(this.noise.run(6, bytes)))
    } finally { bytes.fill(0) }
  }
  async rememberPeer() { await pinPeer(this.peer) }
  close(error = new Error('Canal fermé')) {
    if (this.pending) { clearTimeout(this.pending.timer); this.pending.reject(error); this.pending = undefined }
    const port = this.port; this.port = undefined; this.noise?.clear(); this.noise = undefined
    try { port?.disconnect() } catch { /* already disconnected */ }
  }
}
