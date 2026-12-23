import { translate } from "../lib/language"
import { useState } from 'react'
import { Check, Copy } from 'lucide-react'
import { writeText } from '@tauri-apps/plugin-clipboard-manager'
import { Button } from '../design-system/atoms'

export function TemporaryCode({ code, publicValue = false }: { code: string; publicValue?: boolean }) {
  const [copyState, setCopyState] = useState<'idle' | 'copied' | 'failed'>('idle')

  async function copy() {
    try {
      await writeText(code)
      setCopyState('copied')
    } catch {
      setCopyState('failed')
    }
  }

  return (
    <div className="temporary-code">
      <code aria-label={publicValue ? translate("Identifiant public du groupe") : translate("Code temporaire")}>{code}</code>
      <Button variant="secondary" icon={copyState === 'copied' ? Check : Copy} onClick={copy}>
        {copyState === 'copied' ? (publicValue ? translate("Identifiant copié") : translate("Code copié")) : publicValue ? translate("Copier l’identifiant") : translate("Copier le code")}
      </Button>
      {copyState === 'failed' && <p role="alert">{translate("Sélectionnez le code et copiez-le manuellement.")}</p>}
    </div>
  )
}
