import { canonicalOrigin } from './origin.js'
import { draftKey, readWatchOrigins, writeWatchOrigins, readWatchDeniedOrigins, writeWatchDeniedOrigins, hasPairedIdentity, rememberHistory, pruneHistory } from './identity.js'
import { b64, unb64 } from './noise.js'
export type CaptureTarget = { origin: string; tab_id: number; frame_id: number; document_id: string; nonce: string }
type Capture = { id: string; target: CaptureTarget; username: string; password: string; created: number; expires: number }
type EncryptedCapture = Omit<Capture, 'username' | 'password'> & { version: 1; iv: string; ciphertext: string }
type Sender = { id?: string; url?: string; origin?: string; frameId?: number; documentId?: string; documentLifecycle?: string; tab?: { id?: number; incognito?: boolean; active?: boolean } }
const prefix = 'fluxlock-capture:', generatedPrefix = 'fluxlock-generation:', scriptPrefix = 'fluxlock-watch-'
const lifetime = 120000
export class SaveWatch {
  private ready: Promise<void>
  constructor(enqueue: (operation: () => Promise<unknown>) => void, private readonly keyForDraft: () => Promise<CryptoKey> = draftKey, private readonly originStore = { read: readWatchOrigins, write: writeWatchOrigins }) {
    this.ready = this.initialize()
    void this.ready.catch(() => {}) // Methods still propagate initialization failure.
    chrome.alarms.onAlarm.addListener((alarm: { name: string }) => {
      if (alarm.name.startsWith(prefix) || alarm.name.startsWith(generatedPrefix)) enqueue(async () => { await this.ready; await this.removeKey(alarm.name) })
    })
    chrome.permissions.onRemoved.addListener(() => enqueue(async () => {
      await this.ready
      const origins = await this.origins(), retained: string[] = []
      for (const origin of origins) if (await chrome.permissions.contains({ origins: [this.pattern(origin)] })) retained.push(origin)
      await this.originStore.write(retained)
      await this.reconcile(retained)
      for (const origin of origins) if (!retained.includes(origin)) await this.stopObservers(origin)
      await this.clear()
    }))
  }
  private pattern(origin: string) { return `https://${new URL(origin).hostname}/*` }
  private async origins(): Promise<string[]> {
    const value = await this.originStore.read()
    if (!Array.isArray(value) || value.length > 64) return []
    return value.filter((origin: unknown): origin is string => typeof origin === 'string' && (() => { try { return canonicalOrigin(origin) === origin } catch { return false } })())
  }
  private async globalWatch() {
    return chrome.permissions.contains({origins:['https://*/*']})
  }
  private async denied(): Promise<string[]> {
    const value = await readWatchDeniedOrigins()
    if (!Array.isArray(value) || value.length > 256) throw new Error('Préférences d’enregistrement invalides')
    return value.filter((origin): origin is string => typeof origin === 'string' && (() => {try { return canonicalOrigin(origin) === origin } catch { return false }})())
  }
  private async initialize() {
    // Chrome only added local restrictions in 140. The consent list is kept
    // in extension-origin IndexedDB even on versions with that API.
    if (typeof chrome.storage.local.setAccessLevel === 'function') {
      try { await chrome.storage.local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' }) } catch { /* Unsupported before Chromium 140. */ }
    }
    if (typeof chrome.storage.session.setAccessLevel === 'function') {
      await chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' })
    } else if (!/Firefox\//u.test(navigator.userAgent)) {
      throw new Error('Stockage de session protégé indisponible')
    }
    await this.cleanup()
    await pruneHistory().catch(() => {})
    const enabled: string[] = []
    for (const origin of await this.origins()) if (await chrome.permissions.contains({ origins: [this.pattern(origin)] })) enabled.push(origin)
    await this.originStore.write(enabled)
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
  private sealedValid(value: unknown): value is EncryptedCapture {
    const v = value as EncryptedCapture
    return !!v && v.version === 1 && Object.keys(v).length === 7 &&
      typeof v.iv === 'string' && /^[A-Za-z0-9+/]{16}$/u.test(v.iv) &&
      typeof v.ciphertext === 'string' && v.ciphertext.length >= 24 && v.ciphertext.length <= 145000 &&
      this.valid({ id: v.id, target: v.target, created: v.created, expires: v.expires, username: '', password: 'x' })
  }
  private aad(v: Omit<Capture, 'username' | 'password'>) {
    const t = v.target
    return new TextEncoder().encode(JSON.stringify(['fluxlock-draft-v1', v.id, t.origin, t.tab_id, t.frame_id, t.document_id, t.nonce, v.created, v.expires]))
  }
  private async seal(record: Capture): Promise<EncryptedCapture> {
    const { id, target, created, expires, username, password } = record
    const context = { id, target, created, expires }
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const bytes = new TextEncoder().encode(JSON.stringify({ username, password }))
    try {
      const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: this.aad(context) }, await this.keyForDraft(), bytes)
      return { ...context, version: 1, iv: b64(iv), ciphertext: b64(new Uint8Array(ciphertext)) }
    } finally { bytes.fill(0) }
  }
  private async unseal(value: unknown): Promise<Capture | undefined> {
    if (!this.sealedValid(value)) return undefined
    try {
      const bytes = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(value.iv), additionalData: this.aad(value) }, await this.keyForDraft(), Uint8Array.from(atob(value.ciphertext), character => character.charCodeAt(0))))
      try {
        const { username, password } = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
        const record = { id: value.id, target: value.target, created: value.created, expires: value.expires, username, password }
        return this.valid(record) ? record : undefined
      } finally { bytes.fill(0) }
    } catch { return undefined }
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
      if (!this.sealedValid(value)) await this.removeKey(key)
      else await chrome.alarms.create(key, { when: value.expires })
    }
  }
  private async reconcile(origins: string[]) {
    const installed = (await chrome.scripting.getRegisteredContentScripts()).filter((s: { id: string }) => s.id.startsWith(scriptPrefix))
    if (installed.length) await chrome.scripting.unregisterContentScripts({ ids: installed.map((s: { id: string }) => s.id) })
    if (origins.length && !await this.globalWatch()) await chrome.scripting.registerContentScripts(origins.map((origin, i) => ({ id: `${scriptPrefix}${i}`, matches: [this.pattern(origin)], js: ['observer.js'], allFrames: false, runAt: 'document_start', world: 'ISOLATED', persistAcrossSessions: true })))
  }
  private async stopObservers(origin: string) {
    for (const tab of await chrome.tabs.query({})) if (typeof tab.id === 'number') await chrome.tabs.sendMessage(tab.id, { op: 'watch_stop', origin }, { frameId: 0 }).catch(() => {})
  }
  async enabled(origin: string) {
    await this.ready
    if (canonicalOrigin(origin) !== origin || !await chrome.permissions.contains({ origins: [this.pattern(origin)] })) return false
    if (await this.globalWatch()) return await hasPairedIdentity() && !(await this.denied()).includes(origin)
    return (await this.origins()).includes(origin)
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
    if (await this.globalWatch()) {
      await writeWatchDeniedOrigins((await this.denied()).filter(value => value !== origin))
      await this.injectObserver({ tabId, ...(documentId ? { documentIds: [documentId] } : { frameIds: [0] }) })
      return
    }
    const origins = await this.origins()
    if (!origins.includes(origin)) origins.push(origin)
    if (origins.length > 64) throw new Error('Limite de sites atteinte')
    await this.originStore.write(origins)
    await this.reconcile(origins)
    await this.injectObserver({ tabId, ...(documentId ? { documentIds: [documentId] } : { frameIds: [0] }) })
  }
  async disable(origin: string) {
    await this.ready
    if (await this.globalWatch()) {
      const denied = await this.denied()
      if (!denied.includes(origin)) denied.push(origin)
      if (denied.length > 256) throw new Error('Limite de refus atteinte')
      await writeWatchDeniedOrigins(denied)
    }
    const origins = (await this.origins()).filter((value) => value !== origin)
    await this.originStore.write(origins)
    await this.reconcile(origins)
    await this.stopObservers(origin)
    const items = await chrome.storage.session.get(null)
    for (const [key, value] of Object.entries(items)) {
      if ((key.startsWith(prefix) && (value as Capture)?.target?.origin === origin) || (key.startsWith(generatedPrefix) && (value as { origin?: string })?.origin === origin)) await this.removeKey(key)
    }
    // HTTPS access also supports the global WebAuthn adapter. Disabling save
    // watching removes the exact origin, scripts and drafts, not that permission.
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
    const generatedAvailable = !!await this.generation(target)
    return { enabled: persistent || generatedAvailable, generatedOnly: !persistent, generatedAvailable }
  }
  async capture(message: Record<string, unknown>, sender: Sender) {
    const target = this.senderTarget(sender)
    if (sender.tab?.active === false) throw new Error('Onglet inactif')
    const persistent = await this.enabled(target.origin), generated = await this.generation(target)
    if ((!persistent && !generated) || Object.keys(message).some((key) => !['op', 'username', 'password', 'typed'].includes(key)) || typeof message.typed !== 'boolean') throw new Error('Observation non autorisée')
    if (message.typed !== true && (!generated || typeof message.password !== 'string' || await this.hash(message.password) !== generated.hash)) throw new Error('Mot de passe généré modifié sans saisie vérifiée')
    await this.store(target, message.username, message.password)
    if (typeof message.username === 'string' && typeof message.password === 'string') await rememberHistory(target.origin,message.username,message.password,'submitted').catch(()=>{})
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
    await chrome.storage.session.set({ [`${prefix}${target.tab_id}`]: await this.seal(record) })
    await chrome.alarms.create(`${prefix}${target.tab_id}`, { when: record.expires })
    await chrome.action.setBadgeBackgroundColor({ tabId: target.tab_id, color: '#124f46' }).catch(() => {})
    await chrome.action.setBadgeText({ tabId: target.tab_id, text: '+' }).catch(() => {})
  }
  async metadata(tabId: number) {
    await this.ready
    const key = `${prefix}${tabId}`, stored = (await chrome.storage.session.get(key))[key]
    const record = await this.unseal(stored)
    try {
      if (!record) { if (stored) await this.removeKey(key); return undefined }
      return { id: record.id, origin: record.target.origin, username: record.username, expires: record.expires }
    } finally { if (record && typeof record === 'object') record.password = '' }
  }
  async take(tabId: number, id: string): Promise<Capture> {
    await this.ready
    const key = `${prefix}${tabId}`, stored = (await chrome.storage.session.get(key))[key]
    await this.removeKey(key) // Consume before any native handoff, including errors.
    const record = await this.unseal(stored)
    if (!record || record.id !== id) { if (record && typeof record === 'object') record.password = ''; throw new Error('Proposition expirée ou différente') }
    return record
  }
  async discard(tabId: number) { await this.ready; await this.removeKey(`${prefix}${tabId}`); await this.removeKey(`${generatedPrefix}${tabId}`) }
  async clear() {
    await this.ready
    for (const key of Object.keys(await chrome.storage.session.get(null))) if (key.startsWith(prefix) || key.startsWith(generatedPrefix)) await this.removeKey(key)
  }
}
