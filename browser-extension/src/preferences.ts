export type Appearance = 'system' | 'light' | 'dark'
export type AccentColor = 'default' | 'ocean' | 'amethyst' | 'sunset'
export type GeneratorMode = 'symbols' | 'alphanumeric' | 'passphrase'
export type Preferences = {
  appearance: Appearance
  accentColor: AccentColor
  biometric: boolean
  generatorMode: GeneratorMode
  generatorLength: number
}

export function normalizePreferences(value?: Partial<Preferences>): Preferences {
  const mode: GeneratorMode =
    value?.generatorMode === 'alphanumeric' || value?.generatorMode === 'passphrase' ? value.generatorMode : 'symbols'
  const rawLen = Number(value?.generatorLength)
  const generatorLength = Number.isInteger(rawLen) && rawLen >= 16 && rawLen <= 64 ? rawLen : 32
  return {
    appearance: value?.appearance === 'light' || value?.appearance === 'dark' ? value.appearance : 'system',
    accentColor: value?.accentColor === 'ocean' || value?.accentColor === 'amethyst' || value?.accentColor === 'sunset' ? value.accentColor : 'default',
    biometric: value?.biometric !== false,
    generatorMode: mode,
    generatorLength,
  }
}

export async function preferences(): Promise<Preferences> {
  if (typeof chrome === 'undefined' || !chrome.storage?.local) return normalizePreferences()
  const stored = await chrome.storage.local.get('preferences')
  return normalizePreferences(stored?.preferences)
}

export async function savePreferences(value: Partial<Preferences>): Promise<Preferences> {
  const next = normalizePreferences({ ...await preferences(), ...value })
  if (typeof chrome !== 'undefined' && chrome.storage?.local) {
    await chrome.storage.local.set({ preferences: next })
  }
  return next
}
