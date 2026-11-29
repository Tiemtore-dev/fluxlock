import { canonicalOrigin } from './origin.js'
export type CaptureTarget = { origin: string; tab_id: number; frame_id: number; document_id: string; nonce: string }
type Capture = { id: string; target: CaptureTarget; username: string; password: string; created: number; expires: number }
type Sender = { id?: string; url?: string; origin?: string; frameId?: number; documentId?: string; documentLifecycle?: string; tab?: { id?: number; incognito?: boolean } }
const prefix = 'fluxlock-capture:', generatedPrefix = 'fluxlock-generation:', settings = 'fluxlock-watch-origins', scriptPrefix = 'fluxlock-watch-'
const lifetime = 120000
export class SaveWatch {
  private ready: Promise<void>
  constructor(enqueue: (operation: () => Promise<unknown>) => void) {
    this.ready = this.initialize()
    void this.ready.catch(() => {}) // Methods still propagate initialization failure.
    chrome.alarms.onAlarm.addListener((alarm: { name: string }) => {
      if (alarm.name.startsWith(prefix) || alarm.name.startsWith(generatedPrefix)) enqueue(async () => { await this.ready; await this.removeKey(alarm.name) })
    })
    chrome.permissions.onRemoved.addListener(() => enqueue(async () => {
      await this.ready
      const origins = await this.origins(), retained: string[] = []
      for (const origin of origins) if (await chrome.permissions.contains({ origins: [this.pattern(origin)] })) retained.push(origin)
      await chrome.storage.local.set({ [settings]: retained })
      await this.reconcile(retained)
      for (const origin of origins) if (!retained.includes(origin)) await this.stopObservers(origin)
      await this.clear()
    }))
  }
  private pattern(origin: string) { return `https://${new URL(origin).hostname}/*` }
  private async origins(): Promise<string[]> {
    const value = (await chrome.storage.local.get(settings))[settings]
    if (!Array.isArray(value) || value.length > 64) return []
    return value.filter((origin: unknown): origin is string => typeof origin === 'string' && (() => { try { return canonicalOrigin(origin) === origin } catch { return false } })())
  }
  private async initialize() {
    await chrome.storage.local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' })
    await chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' })
    await this.cleanup()
    const enabled: string[] = []
    for (const origin of await this.origins()) if (await chrome.permissions.contains({ origins: [this.pattern(origin)] })) enabled.push(origin)
    await chrome.storage.local.set({ [settings]: enabled })
    await this.reconcile(enabled)
  }
  private valid(value: unknown): value is Capture {
    const v = value as Capture
    try {
      return !!v && /^[0-9a-f]{64}$/u.test(v.id) && canonicalOrigin(v.target.origin) === v.target.origin && Number.isInteger(v.target.tab_id) && v.target.tab_id >= 0 && v.target.frame_id === 0 && typeof v.target.document_id === 'string' && v.target.document_id.length > 0 && v.target.document_id.length <= 128 && /^[0-9a-f]{64}$/u.test(v.target.nonce) &&
        typeof v.username === 'string' && v.username.length <= 1024 && !/[\u0000-\u001f\u007f]/u.test(v.username) && typeof v.password === 'string' && v.password.length > 0 && v.password.length <= 16384 &&
        Number.isFinite(v.created) && v.expires === v.created + lifetime && Date.now() >= v.created - 1000 && Date.now() < v.expires
    } catch { return false }
  }
  private async removeKey(key: string) {
    await chrome.storage.session.remove(key)
    await chrome.alarms.clear(key)
    const tab = Number(key.slice(key.startsWith(generatedPrefix) ? generatedPrefix.length : prefix.length))
    if (Number.isInteger(tab)) await chrome.action.setBadgeText({ tabId: tab, text: '' }).catch(() => {})
  }
  private async cleanup() {
    const items = await chrome.storage.session.get(null)
    for (const [key, value] of Object.entries(items)) {
      if (key.startsWith(generatedPrefix)) {
        const v = value as { expires?: number }
        if (typeof v?.expires !== 'number' || v.expires <= Date.now() || v.expires > Date.now() + lifetime) await this.removeKey(key)
        else await chrome.alarms.create(key, { when: v.expires })
        continue
      }
      if (!key.startsWith(prefix)) continue
      if (!this.valid(value)) await this.removeKey(key)
      else await chrome.alarms.create(key, { when: value.expires })
    }
  }
  private async reconcile(origins: string[]) {
    const installed = (await chrome.scripting.getRegisteredContentScripts()).filter((s: { id: string }) => s.id.startsWith(scriptPrefix))
    if (installed.length) await chrome.scripting.unregisterContentScripts({ ids: installed.map((s: { id: string }) => s.id) })
    if (origins.length) await chrome.scripting.registerContentScripts(origins.map((origin, i) => ({ id: `${scriptPrefix}${i}`, matches: [this.pattern(origin)], js: ['observer.js'], allFrames: false, runAt: 'document_start', world: 'ISOLATED', persistAcrossSessions: true })))
  }
  private async stopObservers(origin: string) {
    for (const tab of await chrome.tabs.query({})) if (typeof tab.id === 'number') await chrome.tabs.sendMessage(tab.id, { op: 'watch_stop', origin }, { frameId: 0 }).catch(() => {})
  }
  async enabled(origin: string) {
    await this.ready
    return (await this.origins()).includes(origin) && await chrome.permissions.contains({ origins: [this.pattern(origin)] })
  }
  private async injectObserver(target: { tabId: number; frameIds?: number[]; documentIds?: string[] }) {
    await chrome.scripting.executeScript({ target, world: 'ISOLATED', files: ['observer.js'] })
    const result = await chrome.scripting.executeScript({ target, world: 'ISOLATED', func: async () => {
      const world = globalThis as unknown as { __fluxlockObserver?: AbortController; __fluxlockObserverReady?: Promise<void> }
      await world.__fluxlockObserverReady
      return !!world.__fluxlockObserver && !world.__fluxlockObserver.signal.aborted
    } })
    if (result?.[0]?.result !== true) throw new Error('Le site a changé ou l’observation est refusée')
  }
  async enable(origin: string, tabId: number, documentId?: string) {
    await this.ready
    if (canonicalOrigin(origin) !== origin || !await chrome.permissions.contains({ origins: [this.pattern(origin)] })) throw new Error('Autorisation du site requise')
    const origins = await this.origins()
    if (!origins.includes(origin)) origins.push(origin)
    if (origins.length > 64) throw new Error('Limite de sites atteinte')
    await chrome.storage.local.set({ [settings]: origins })
    await this.reconcile(origins)
    await this.injectObserver({ tabId, ...(documentId ? { documentIds: [documentId] } : { frameIds: [0] }) })
  }
  async disable(origin: string) {
    await this.ready
    const origins = (await this.origins()).filter((value) => value !== origin)
    await chrome.storage.local.set({ [settings]: origins })
    await this.reconcile(origins)
    await this.stopObservers(origin)
    const items = await chrome.storage.session.get(null)
    for (const [key, value] of Object.entries(items)) {
      if ((key.startsWith(prefix) && (value as Capture)?.target?.origin === origin) || (key.startsWith(generatedPrefix) && (value as { origin?: string })?.origin === origin)) await this.removeKey(key)
    }
    // Chrome grants a host pattern across ports. Keep the permission if another
    // explicitly enabled exact origin on this host still needs it.
    if (!origins.some((value) => this.pattern(value) === this.pattern(origin))) await chrome.permissions.remove({ origins: [this.pattern(origin)] })
  }
  private senderTarget(sender: Sender): CaptureTarget {
    if (!sender || typeof sender !== 'object' || sender.id !== chrome.runtime.id || sender.frameId !== 0 || !Number.isInteger(sender.tab?.id) || sender.tab!.id! < 0 || sender.tab?.incognito || typeof sender.documentId !== 'string' || !sender.documentId || sender.documentId.length > 128 || /[\u0000-\u001f\u007f]/u.test(sender.documentId) || (sender.documentLifecycle && sender.documentLifecycle !== 'active')) throw new Error('Source de saisie refusée')
    const origin = canonicalOrigin(sender.url || '')
    if (sender.origin !== origin) throw new Error('Origine de saisie refusée')
    return { origin, tab_id: sender.tab!.id!, frame_id: 0, document_id: sender.documentId, nonce: this.random() }
  }
  private random() { return Array.from(crypto.getRandomValues(new Uint8Array(32)), (n) => n.toString(16).padStart(2, '0')).join('') }
  private async generation(target: CaptureTarget) {
    const value = (await chrome.storage.session.get(`${generatedPrefix}${target.tab_id}`))[`${generatedPrefix}${target.tab_id}`]
    return value && value.origin === target.origin && value.document === target.document_id && value.expires > Date.now() && value.expires <= Date.now() + lifetime && /^[0-9a-f]{64}$/u.test(value.hash || '') ? value as { hash: string } : undefined
  }
  private async hash(value: string) { return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))), (n) => n.toString(16).padStart(2, '0')).join('') }
  async authorizeGeneration(target: CaptureTarget, password: string) {
    await this.ready
    await this.discard(target.tab_id)
    await this.cleanup()
    const previous = Object.entries(await chrome.storage.session.get(null)).filter(([key]) => key.startsWith(generatedPrefix))
    if (previous.length >= 4) {
      previous.sort((a, b) => (a[1] as { expires: number }).expires - (b[1] as { expires: number }).expires)
      await this.removeKey(previous[0][0])
    }
    const key = `${generatedPrefix}${target.tab_id}`, expires = Date.now() + lifetime
    await chrome.storage.session.set({ [key]: { origin: target.origin, document: target.document_id, hash: await this.hash(password), expires } })
    await chrome.alarms.create(key, { when: expires })
    await this.injectObserver({ tabId: target.tab_id, documentIds: [target.document_id] })
  }
  async context(sender: Sender) {
    const target = this.senderTarget(sender), persistent = await this.enabled(target.origin)
    return { enabled: persistent || !!await this.generation(target), generatedOnly: !persistent }
  }
  async capture(message: Record<string, unknown>, sender: Sender) {
    const target = this.senderTarget(sender)
    const persistent = await this.enabled(target.origin), generated = await this.generation(target)
    if ((!persistent && !generated) || Object.keys(message).some((key) => !['op', 'username', 'password', 'typed'].includes(key)) || typeof message.typed !== 'boolean') throw new Error('Observation non autorisée')
    if (!persistent && (!generated || (message.typed !== true && (typeof message.password !== 'string' || await this.hash(message.password) !== generated.hash)))) throw new Error('Mot de passe généré modifié sans saisie vérifiée')
    await this.store(target, message.username, message.password)
    await chrome.storage.session.remove(`${generatedPrefix}${target.tab_id}`)
    await chrome.alarms.clear(`${generatedPrefix}${target.tab_id}`)
    return { accepted: true }
  }
  async store(target: CaptureTarget, username: unknown, password: unknown) {
    await this.ready
    const created = Date.now()
    const record = { id: this.random(), target, username, password, created, expires: created + lifetime }
    if (!this.valid(record) || new TextEncoder().encode(record.password).length > 16384 || new TextEncoder().encode(record.username).length > 1024) throw new Error('Saisie incompatible')
    await this.cleanup()
    const items = Object.entries(await chrome.storage.session.get(null)).filter(([key]) => key.startsWith(prefix))
    if (items.length >= 4 && !items.some(([key]) => key === `${prefix}${target.tab_id}`)) {
      items.sort((a, b) => (a[1] as Capture).created - (b[1] as Capture).created)
      await this.removeKey(items[0][0])
    }
    await chrome.storage.session.set({ [`${prefix}${target.tab_id}`]: record })
    await chrome.alarms.create(`${prefix}${target.tab_id}`, { when: record.expires })
    await chrome.action.setBadgeBackgroundColor({ tabId: target.tab_id, color: '#124f46' }).catch(() => {})
    await chrome.action.setBadgeText({ tabId: target.tab_id, text: '+' }).catch(() => {})
  }
  async metadata(tabId: number) {
    await this.ready
    const key = `${prefix}${tabId}`, record = (await chrome.storage.session.get(key))[key]
    try {
      if (!this.valid(record)) { if (record) await this.removeKey(key); return undefined }
      return { id: record.id, origin: record.target.origin, username: record.username, expires: record.expires }
    } finally { if (record && typeof record === 'object') record.password = '' }
  }
  async take(tabId: number, id: string): Promise<Capture> {
    await this.ready
    const key = `${prefix}${tabId}`, record = (await chrome.storage.session.get(key))[key]
    await this.removeKey(key) // Consume before any native handoff, including errors.
    if (!this.valid(record) || record.id !== id) { if (record && typeof record === 'object') record.password = ''; throw new Error('Proposition expirée ou différente') }
    return record
  }
  async discard(tabId: number) { await this.ready; await this.removeKey(`${prefix}${tabId}`); await this.removeKey(`${generatedPrefix}${tabId}`) }
  async clear() {
    await this.ready
    for (const key of Object.keys(await chrome.storage.session.get(null))) if (key.startsWith(prefix) || key.startsWith(generatedPrefix)) await this.removeKey(key)
  }
}
