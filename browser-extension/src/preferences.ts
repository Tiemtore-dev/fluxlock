export type Appearance = 'system' | 'light' | 'dark'
export type GeneratorMode = 'symbols' | 'alphanumeric' | 'passphrase'
export type Preferences = {
  appearance: Appearance
  biometric: boolean
  generatorMode: GeneratorMode
  generatorLength: number
}

export async function preferences(): Promise<Preferences> {
  if (typeof chrome === 'undefined' || !chrome.storage?.local) {
    return { appearance: 'system', biometric: false, generatorMode: 'symbols', generatorLength: 32 }
  }
  const stored = await chrome.storage.local.get('preferences')
  const value = stored?.preferences
  const mode: GeneratorMode =
    value?.generatorMode === 'alphanumeric' || value?.generatorMode === 'passphrase' ? value.generatorMode : 'symbols'
  const rawLen = Number(value?.generatorLength)
  const generatorLength = Number.isInteger(rawLen) && rawLen >= 16 && rawLen <= 64 ? rawLen : 32
  return {
    appearance: value?.appearance === 'light' || value?.appearance === 'dark' ? value.appearance : 'system',
    biometric: value?.biometric === true,
    generatorMode: mode,
    generatorLength,
  }
}

export async function savePreferences(value: Preferences): Promise<void> {
  if (typeof chrome === 'undefined' || !chrome.storage?.local) return
  await chrome.storage.local.set({ preferences: value })
}
