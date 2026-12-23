import { normalizePreferences, preferences, type Preferences } from './preferences.js'

// Bundled as a classic script so the system appearance applies before styles.
const isExtensionPage = location.protocol === 'chrome-extension:' || location.protocol === 'moz-extension:'
const isSidePanel = new URLSearchParams(location.search).get('context') === 'sidepanel'
const root = document.documentElement
if (isExtensionPage && !isSidePanel) root.dataset.extensionPopup = 'true'
if (isSidePanel) root.dataset.sidePanel = 'true'

const systemTheme = matchMedia('(prefers-color-scheme: dark)')
let settings = normalizePreferences()
function applyTheme() {
  root.classList.toggle('dark', settings.appearance === 'dark' || settings.appearance === 'system' && systemTheme.matches)
  if (settings.accentColor === 'default') delete root.dataset.theme
  else root.dataset.theme = settings.accentColor
}

applyTheme()
systemTheme.addEventListener('change', applyTheme)

if (typeof chrome !== 'undefined' && chrome.storage?.local) {
  let changed = false
  chrome.storage.onChanged?.addListener((changes: Record<string, { newValue?: Partial<Preferences> }>, area: string) => {
    if (area !== 'local' || !changes.preferences) return
    changed = true
    settings = normalizePreferences(changes.preferences.newValue)
    applyTheme()
  })
  void preferences().then(value => {
    if (!changed) {
      settings = value
      applyTheme()
    }
  }).catch(() => {})
}
