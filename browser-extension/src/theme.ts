// Runs before styles, using the same .dark selector as the desktop app.
const isExtensionPage = location.protocol === 'chrome-extension:' || location.protocol === 'moz-extension:'
const isSidePanel = new URLSearchParams(location.search).get('context') === 'sidepanel'
if (isExtensionPage && !isSidePanel) document.documentElement.dataset.extensionPopup = 'true'
if (isSidePanel) document.documentElement.dataset.sidePanel = 'true'
const systemTheme = matchMedia('(prefers-color-scheme: dark)')
let appearance = 'system'
const applyTheme = () => document.documentElement.classList.toggle('dark', appearance === 'dark' || (appearance === 'system' && systemTheme.matches))
applyTheme()
systemTheme.addEventListener('change', applyTheme)
if (typeof chrome !== 'undefined' && chrome.storage?.local) {
  void chrome.storage.local.get('preferences').then((stored: { preferences?: { appearance?: string } }) => {
    appearance = stored?.preferences?.appearance || 'system'
    applyTheme()
  }).catch(() => {})
  chrome.storage.onChanged?.addListener((changes: Record<string, { newValue?: { appearance?: string } }>, area: string) => {
    if (area !== 'local' || !changes.preferences) return
    appearance = changes.preferences.newValue?.appearance || 'system'
    applyTheme()
  })
}
