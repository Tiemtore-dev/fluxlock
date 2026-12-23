type Identity = {key: CryptoKey; iv: Uint8Array; wrapped: ArrayBuffer; peer?: string}
async function db(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open('fluxlock-browser-identity-v2', 1)
    request.onupgradeneeded = () => request.result.createObjectStore('identity')
    request.onerror = () => reject(new Error('Stockage du profil indisponible'))
    request.onsuccess = () => resolve(request.result)
  })
}
async function stored<T = Identity>(name = 'local'): Promise<T | undefined> {
  const database = await db()
  try { return await new Promise((resolve, reject) => {
    const request = database.transaction('identity').objectStore('identity').get(name)
    request.onsuccess = () => resolve(request.result as T | undefined)
    request.onerror = () => reject(new Error('Profil illisible'))
  }) } finally { database.close() }
}
async function save<T>(value: T, name = 'local'): Promise<void> {
  const database = await db()
  try { await new Promise<void>((resolve, reject) => {
    const transaction = database.transaction('identity', 'readwrite', { durability: 'strict' })
    transaction.objectStore('identity').put(value, name)
    transaction.oncomplete = () => resolve()
    transaction.onerror = () => reject(new Error('Enregistrement du profil impossible'))
    transaction.onabort = () => reject(new Error('Enregistrement interrompu'))
  }) } finally { database.close() }
}
export async function identity(): Promise<{privateKey: Uint8Array; peer?: string}> {
  let record = await stored()
  if (!record) {
    const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
    const secret = crypto.getRandomValues(new Uint8Array(64))
    const iv = crypto.getRandomValues(new Uint8Array(12))
    try { record = { key, iv, wrapped: await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode('fluxlock-profile-v2/ML-DSA-65/Noise') }, key, secret) }; await save(record) }
    finally { secret.fill(0) }
  }
  const privateKey = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(record.iv).buffer, additionalData: new TextEncoder().encode('fluxlock-profile-v2/ML-DSA-65/Noise') }, record.key, record.wrapped))
  if (privateKey.length !== 64) { privateKey.fill(0); throw new Error('Profil invalide : nouvel appairage post-quantique nécessaire') }
  // Legacy keys are never read or upgraded into trusted PQ identities.
  indexedDB.deleteDatabase('fluxlock-browser-identity')
  return { privateKey, peer: record.peer }
}
export async function pinPeer(peer: string) {
  if (!/^[0-9a-f]{64}$/u.test(peer)) throw new Error('Identité native invalide')
  const record = await stored()
  if (!record || record.peer && record.peer !== peer) throw new Error('Identité FluXlock différente')
  if (record.peer === peer) return
  record.peer = peer; await save(record)
}
const watchOriginsKey = 'fluxlock-watch-origins'
export async function readWatchOrigins(): Promise<unknown> {
  const current = await stored<unknown>(watchOriginsKey)
  if (current !== undefined) return current
  // Move previously authorized origins out of extension-wide local storage.
  const value = (await chrome.storage.local.get(watchOriginsKey))[watchOriginsKey]
  const previous = Array.isArray(value) && value.length <= 64 ? value.filter(origin => typeof origin === 'string' && origin.length <= 4096) : []
  await save(previous, watchOriginsKey)
  await chrome.storage.local.remove(watchOriginsKey)
  return previous
}
export async function writeWatchOrigins(origins: string[]): Promise<void> {
  await save(origins, watchOriginsKey)
}
const watchDeniedKey = 'fluxlock-watch-denied-v1'
export async function readWatchDeniedOrigins(): Promise<unknown> { return await stored<unknown>(watchDeniedKey) ?? [] }
export async function writeWatchDeniedOrigins(origins: string[]): Promise<void> { await save(origins, watchDeniedKey) }
const automaticDeniedKey='fluxlock-automatic-denied-v1'
export async function automaticAllowed(origin:string):Promise<boolean> {
  const value=await stored<unknown>(automaticDeniedKey)
  if(value===undefined)return true
  if(!Array.isArray(value) || value.length>256)return false
  return !value.includes(origin)
}
export async function setAutomaticAllowed(origin:string,allowed:boolean) {
  const value=await stored<unknown>(automaticDeniedKey)
  const list=Array.isArray(value)?value.filter(item=>typeof item==='string'&&item!==origin):[]
  if(!allowed)list.push(origin)
  if(list.length>256)throw Error('Limite de refus atteinte')
  await save(list,automaticDeniedKey)
}
const passkeyHintName = 'passkey-hints-v1'
const passkeyHintAad = new TextEncoder().encode('fluxlock/passkey-hints/v1')
type PasskeyHints = { expires: number; rps: string[] }
export async function rememberPasskeyHints(rps: unknown) {
  const record = await stored()
  if (!record?.peer || !Array.isArray(rps) || rps.some(rp => typeof rp !== 'string' || !/^[a-z0-9.-]{1,253}$/u.test(rp))) return
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const bytes = new TextEncoder().encode(JSON.stringify({ expires: Date.now() + 7 * 86400000, rps: rps.length > 128 ? [] : rps }))
  try {
    const wrapped = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: passkeyHintAad }, record.key, bytes)
    await save({ iv, wrapped, peer: record.peer }, passkeyHintName)
  } finally { bytes.fill(0) }
}
export async function passkeyHints(): Promise<PasskeyHints | undefined> {
  const record = await stored()
  const hint = await stored<{ iv: Uint8Array; wrapped: ArrayBuffer; peer: string }>(passkeyHintName)
  if (!record?.peer || hint?.peer !== record.peer) return undefined
  try {
    const bytes = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(hint.iv).buffer, additionalData: passkeyHintAad }, record.key, hint.wrapped))
    try {
      const value = JSON.parse(new TextDecoder().decode(bytes)) as PasskeyHints
      if (value.expires > Date.now() && Array.isArray(value.rps) && value.rps.length <= 128) return value
    } finally { bytes.fill(0) }
  } catch { /* A damaged or expired hint cannot authorize startup. */ }
}
const loginHintName = 'login-hints-v1'
const loginHintAad = new TextEncoder().encode('fluxlock/login-hints/v1')
export type LoginHint = { origin: string; handle: string; label: string; has_totp: boolean }
function validLoginHints(value: unknown): value is LoginHint[] {
  return Array.isArray(value) && value.length <= 128 && value.every(hint => hint && typeof hint.origin === 'string'
    && hint.origin.length <= 512 && typeof hint.label === 'string' && hint.label.length <= 128
    && /^[0-9a-f]{64}$/u.test(hint.handle) && typeof hint.has_totp === 'boolean')
}
export async function rememberLoginHints(hints: unknown) {
  const record = await stored()
  if (!record?.peer || !validLoginHints(hints)) return
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const bytes = new TextEncoder().encode(JSON.stringify({ expires: Date.now() + 7 * 86400000, hints }))
  try {
    const wrapped = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: loginHintAad }, record.key, bytes)
    await save({ iv, wrapped, peer: record.peer }, loginHintName)
  } finally { bytes.fill(0) }
}
export async function loginHints(): Promise<LoginHint[]> {
  const record = await stored()
  const storedHints = await stored<{ iv: Uint8Array; wrapped: ArrayBuffer; peer: string }>(loginHintName)
  if (!record?.peer || storedHints?.peer !== record.peer) return []
  try {
    const bytes = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(storedHints.iv).buffer, additionalData: loginHintAad }, record.key, storedHints.wrapped))
    try {
      const value = JSON.parse(new TextDecoder().decode(bytes))
      if (value.expires > Date.now() && validLoginHints(value.hints)) return value.hints
    } finally { bytes.fill(0) }
  } catch { /* No unverified metadata in a security prompt. */ }
  return []
}
const mappingStoreName = 'form-mappings-v1'
type StoredMapping = { origin: string; account: string; rule: { username?: string; password?: string } }
async function mappings(): Promise<StoredMapping[]> {
  const record = await stored()
  const data = await stored<{iv: Uint8Array; wrapped: ArrayBuffer; peer: string}>(mappingStoreName)
  if (!record?.peer || data?.peer !== record.peer) return []
  const bytes = new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:new Uint8Array(data.iv).buffer,additionalData:new TextEncoder().encode(mappingStoreName)}, record.key,data.wrapped))
  try {
    const value = JSON.parse(new TextDecoder().decode(bytes))
    if (value.version !== 1 || !Array.isArray(value.rules) || value.rules.length > 128) throw new Error('Associations incompatibles')
    return value.rules
  } finally { bytes.fill(0) }
}
export async function accountMappings(origin: string, account: string) {
  return (await mappings()).filter(item=>item.origin===origin && item.account===account).map(item=>item.rule)
}
export async function saveAccountMapping(origin: string, account: string, rule: StoredMapping['rule']) {
  const record = await stored()
  if (!record?.peer || !/^[0-9a-f]{64}$/u.test(account) || !rule.username && !rule.password) throw new Error('Association refusée')
  const rules = (await mappings()).filter(item=>!(item.origin===origin && item.account===account &&
    (item.rule.username && item.rule.username===rule.username || item.rule.password && item.rule.password===rule.password)))
  rules.push({origin,account,rule})
  if (rules.length > 128) throw new Error('Limite des associations atteinte')
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const bytes = new TextEncoder().encode(JSON.stringify({version:1,rules}))
  try {
    const wrapped = await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:new TextEncoder().encode(mappingStoreName)},record.key,bytes)
    await save({iv,wrapped,peer:record.peer},mappingStoreName)
  } finally {bytes.fill(0)}
}

async function protectedKey(name: string): Promise<CryptoKey> {
  const existing = await stored<CryptoKey>(name)
  if (existing) {
    if (existing.type !== 'secret' || existing.extractable || existing.algorithm.name !== 'AES-GCM' || (existing.algorithm as AesKeyAlgorithm).length !== 256 || !existing.usages.includes('encrypt') || !existing.usages.includes('decrypt')) throw new Error('Clé locale invalide')
    return existing
  }
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
  await save(key, name)
  return key
}
export async function draftKey(): Promise<CryptoKey> { return protectedKey('draft-key-v1') }
export async function hasPairedIdentity(): Promise<boolean> { return !!(await stored())?.peer }

const historyName = 'local-history-v1'
const historyKeyName = 'local-history-key-v1'
type HistoryKind = 'generated' | 'submitted'
type EncryptedHistory = { version: 1; id: string; kind: HistoryKind; created: number; expires: number; peer: string; iv: Uint8Array; wrapped: ArrayBuffer }
export type HistoryItem = { id: string; kind: HistoryKind; created: number; username: string }
function historyAad(record: Omit<EncryptedHistory,'iv'|'wrapped'>) {
  return new TextEncoder().encode(JSON.stringify([historyName,record.version,record.id,record.kind,record.created,record.expires,record.peer]))
}
async function historyRecords(): Promise<EncryptedHistory[]> {
  const records = await stored<EncryptedHistory[]>(historyName)
  if (!Array.isArray(records)) return []
  const now = Date.now()
  return records.filter(record=>record && record.version===1 && record.expires>now && record.created<=now
    && record.expires-record.created===(record.kind==='generated'?86400000:600000)).slice(0,20)
}
export async function pruneHistory() {
  const previous = await stored<EncryptedHistory[]>(historyName)
  if (Array.isArray(previous)) {
    const records = await historyRecords()
    if (records.length !== previous.length) await save(records,historyName)
  }
}
export async function rememberHistory(origin: string, username: string, password: string, kind: HistoryKind) {
  const profile = await stored()
  if (!profile?.peer || !password || password.length>16384 || username.length>1024) return
  const created=Date.now()
  const metadata = {version:1 as const,id:crypto.randomUUID(),kind,created,expires:created+(kind==='generated'?86400000:600000),peer:profile.peer}
  const iv=crypto.getRandomValues(new Uint8Array(12))
  const bytes=new TextEncoder().encode(JSON.stringify({origin,username,password}))
  try {
    const wrapped=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:historyAad(metadata)},await protectedKey(historyKeyName),bytes)
    await save([{...metadata,iv,wrapped},...(await historyRecords()).filter(record=>record.peer===profile.peer)].slice(0,20),historyName)
  } finally {bytes.fill(0)}
}
async function decodeHistory(record: EncryptedHistory, peer: string) {
  if (record.peer!==peer) return undefined
  const key=await stored<CryptoKey>(historyKeyName)
  if (!key) return undefined
  const bytes=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:new Uint8Array(record.iv).buffer,additionalData:historyAad(record)},key,record.wrapped))
  try {
    const value=JSON.parse(new TextDecoder().decode(bytes))
    if (typeof value.origin==='string' && typeof value.username==='string' && typeof value.password==='string') return value as {origin:string;username:string;password:string}
  } finally {bytes.fill(0)}
}
export async function historyForOrigin(origin: string): Promise<HistoryItem[]> {
  const profile=await stored()
  if (!profile?.peer) return []
  const result: HistoryItem[]=[]
  for (const record of await historyRecords()) {
    const value=await decodeHistory(record,profile.peer).catch(()=>undefined)
    if (value?.origin===origin) result.push({id:record.id,kind:record.kind,created:record.created,username:value.username})
  }
  await pruneHistory()
  return result
}
export async function historyPassword(origin: string,id:string): Promise<string> {
  const profile=await stored()
  const record=(await historyRecords()).find(item=>item.id===id)
  if (!profile?.peer || !record) throw new Error('Brouillon expiré')
  const value=await decodeHistory(record,profile.peer)
  if (!value || value.origin!==origin) throw new Error('Origine du brouillon différente')
  return value.password
}
export async function resetIdentity() {
  const database = await db()
  try { await new Promise<void>((resolve, reject) => {
    const transaction = database.transaction('identity', 'readwrite', { durability: 'strict' }); transaction.objectStore('identity').delete('local'); transaction.objectStore('identity').delete('draft-key-v1'); transaction.objectStore('identity').delete(passkeyHintName); transaction.objectStore('identity').delete(loginHintName); transaction.objectStore('identity').delete(mappingStoreName); transaction.objectStore('identity').delete(historyName); transaction.objectStore('identity').delete(historyKeyName)
    transaction.oncomplete = () => resolve(); transaction.onerror = () => reject(new Error('Suppression impossible')); transaction.onabort = () => reject(new Error('Suppression interrompue'))
  }) } finally { database.close() }
}
