import { useCallback, useEffect, useRef, useState } from 'react'
import { captureVaultContext } from '../lib/vault-context'

type Revealed<T> = { value: T; expiresAt: number; deadline: number }
const live = <T,>(entry: Revealed<T>) => Date.now() < entry.expiresAt && performance.now() < entry.deadline

/** Local references only: each reveal expires independently and pending replies are cancellable. */
export function useRevealedSecrets<T>() {
  const [ensureCurrent] = useState(() => captureVaultContext())
  const [revision, refresh] = useState(0)
  const values = useRef(new Map<number, Revealed<T>>())
  const pending = useRef(new Map<number, object>())
  const mounted = useRef(false)
  const update = useCallback(() => { if (mounted.current) refresh((value) => value + 1) }, [])
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      values.current.clear()
      pending.current.clear()
    }
  }, [])

  useEffect(() => {
    const prune = () => {
      let changed = false
      try { ensureCurrent() } catch {
        changed = values.current.size > 0 || pending.current.size > 0
        values.current.clear(); pending.current.clear()
      }
      for (const [id, entry] of values.current) {
        if (!live(entry)) { values.current.delete(id); changed = true }
      }
      // Re-arm if clock precision leaves a live entry at the timer callback.
      if (changed || values.current.size > 0) update()
    }
    let delay = Infinity
    for (const entry of values.current.values()) {
      delay = Math.min(delay, entry.expiresAt - Date.now(), entry.deadline - performance.now())
    }
    const timer = Number.isFinite(delay) ? window.setTimeout(prune, Math.max(1, Math.ceil(delay))) : undefined
    window.addEventListener('focus', prune)
    window.addEventListener('pageshow', prune)
    document.addEventListener('visibilitychange', prune)
    return () => {
      if (timer !== undefined) window.clearTimeout(timer)
      window.removeEventListener('focus', prune)
      window.removeEventListener('pageshow', prune)
      document.removeEventListener('visibilitychange', prune)
    }
  }, [revision, ensureCurrent, update])

  const get = (id: number): T | undefined => {
    try { ensureCurrent() } catch { return undefined }
    const entry = values.current.get(id)
    return entry && live(entry) ? entry.value : undefined
  }
  const hide = (id: number) => {
    values.current.delete(id); pending.current.delete(id); update()
  }
  const toggle = async (id: number, load: () => Promise<T>) => {
    if (pending.current.has(id) || get(id) !== undefined) { hide(id); return }
    ensureCurrent()
    const request = {}
    pending.current.set(id, request); update()
    const active = () => mounted.current && pending.current.get(id) === request
    try {
      const value = await load()
      if (!active()) return
      ensureCurrent()
      values.current.set(id, { value, expiresAt: Date.now() + 60_000, deadline: performance.now() + 60_000 })
    } catch (error) {
      if (active()) throw error
    } finally {
      if (active()) { pending.current.delete(id); update() }
    }
  }
  return { get, hide, toggle, isPending: (id: number) => pending.current.has(id) }
}
