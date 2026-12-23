import { translate } from "./language"
import { captureVaultContext } from './vault-context'

let timer: number | undefined
let ownedDigest: string | null = null
let generation = 0
let queue: Promise<void> = Promise.resolve()

function serialize<T>(action: () => Promise<T>): Promise<T> {
  const result = queue.then(action)
  queue = result.then(() => {}, () => {})
  return result
}

async function digest(text: string) {
  const bytes = new TextEncoder().encode(text)
  try {
    const hash = await crypto.subtle.digest('SHA-256', bytes)
    return Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, '0')).join('')
  } finally { bytes.fill(0) }
}

async function eraseIfMatching(expected: string) {
  try {
    const current = await digest(await navigator.clipboard.readText())
    // The Web API has no atomic compare-and-clear against external OS writers.
    if (current === expected) await navigator.clipboard.writeText('')
  } catch { /* Denied/unsupported read or write: never erase unverified contents. */ }
}

/** Best effort; preserve newer user contents and release our ownership fingerprint. */
export function clearVaultClipboard(): Promise<void> {
  generation += 1
  if (timer !== undefined) window.clearTimeout(timer)
  timer = undefined
  return serialize(async () => {
    const expected = ownedDigest
    ownedDigest = null
    if (expected !== null) await eraseIfMatching(expected)
  })
}

export function copyVaultText(text: string, delay: number, ensureView: () => void = () => {}): Promise<void> {
  const started = generation
  const ensureCurrent = captureVaultContext()
  return serialize(async () => {
    const expected = await digest(text)
    ensureCurrent()
    ensureView()
    if (started !== generation) throw new Error(translate("Copie annulée : le coffre a été verrouillé."))
    await navigator.clipboard.writeText(text)
    try {
      ensureCurrent()
      ensureView()
      if (started !== generation) throw new Error(translate("Copie annulée : le coffre a été verrouillé."))
    } catch (error) {
      await eraseIfMatching(expected)
      throw error
    }
    ownedDigest = expected
    if (timer !== undefined) window.clearTimeout(timer)
    timer = window.setTimeout(() => { void clearVaultClipboard() }, delay)
  })
}
