import { useSyncExternalStore } from 'react'
import { english } from './translations'
import { desktopEnglish } from './translations-desktop'

const messages = __FLUXLOCK_DESKTOP__ ? { ...english, ...desktopEnglish } : english

export type Language = 'fr' | 'en'

const storageKey = 'fluxlock:language'
const listeners = new Set<() => void>()

function readLanguage(): Language {
  try {
    return localStorage.getItem(storageKey) === 'en' ? 'en' : 'fr'
  } catch {
    return 'fr'
  }
}

let language = readLanguage()

function applyLanguage(next: Language) {
  language = next
  document.documentElement.lang = next
  document.title = next === 'en' ? 'FluXlock — Your secure vault' : 'FluXlock — Votre coffre sécurisé'
  for (const listener of listeners) listener()
}

export function initializeLanguage() {
  applyLanguage(readLanguage())
  window.addEventListener('storage', (event) => {
    if (event.key === storageKey || event.key === null) applyLanguage(readLanguage())
  })
}

export function setLanguage(next: Language) {
  if (next !== 'fr' && next !== 'en') return
  localStorage.setItem(storageKey, next)
  applyLanguage(next)
}

function subscribe(listener: () => void) {
  listeners.add(listener)
  return () => { listeners.delete(listener) }
}

export function useLanguage() {
  return useSyncExternalStore(subscribe, () => language)
}

export function locale() {
  return language === 'en' ? 'en-US' : 'fr-FR'
}

/** Translate application-owned messages only. Interpolated values are rendered as plain text. */
export function translate(message: string, ...values: unknown[]): string {
  const localized = language === 'en' && Object.prototype.hasOwnProperty.call(messages, message)
    ? messages[message] : message
  return values.length ? localized.replace(/\{(\d+)\}/g, (_, index) => String(values[Number(index)])) : localized
}
