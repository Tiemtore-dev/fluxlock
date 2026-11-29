export type Appearance = 'system' | 'light' | 'dark'

export function savedAppearance(): Appearance {
  const value = localStorage.getItem('theme')
  return value === 'light' || value === 'dark' ? value : 'system'
}

export function applyAppearance(appearance: Appearance) {
  document.documentElement.classList.toggle('dark', appearance === 'dark' || appearance === 'system' && matchMedia('(prefers-color-scheme: dark)').matches)
}

/** Also runs in the dedicated browser authorization window, before React renders. */
export function initializeAppearance() {
  applyAppearance(savedAppearance())
  const color = localStorage.getItem('color-theme')
  if (color && ['ocean', 'amethyst', 'sunset'].includes(color)) document.documentElement.dataset.theme = color
  const system = matchMedia('(prefers-color-scheme: dark)')
  system.addEventListener('change', () => { if (savedAppearance() === 'system') applyAppearance('system') })
}
