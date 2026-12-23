import { translate } from "../lib/language"
import { useCallback, useEffect, useRef, useState } from 'react'
import { copyVaultText } from '../lib/vault-clipboard'
import { captureVaultContext } from '../lib/vault-context'

/** Best-effort expiry; copies belong to the mounted view and its original session. */
export function useClipboard(clearDelay = 30_000) {
  const [ensureCurrent] = useState(() => captureVaultContext())
  const mounted = useRef(true)
  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false }
  }, [])
  return useCallback(async (text: string, ensureAllowed?: () => void) => {
    const ensureView = () => {
      if (!mounted.current) throw new Error(translate("La vue à l’origine de la copie a été fermée."))
      ensureCurrent()
      ensureAllowed?.()
    }
    ensureView()
    await copyVaultText(text, clearDelay, ensureView)
  }, [clearDelay, ensureCurrent])
}
