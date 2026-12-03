import type { ReactNode } from 'react'
import { Archive, LockKeyhole } from 'lucide-react'
import { useAuthStore } from '../../stores/authStore'
import { Sidebar } from '../organisms/Sidebar'
import { useAutoLock } from '../../hooks/useAutoLock'
import { SyncIndicator } from '../../components/SyncIndicator'

export function AppShell({ children }: { children: ReactNode }) {
  useAutoLock()
  const vault = useAuthStore((state) => state.selectedVault)

  return (
    <div className="vault-shell">
      <a className="skip-link" href="#vault-main">Aller au contenu</a>
      <Sidebar />
      <main id="vault-main" className="app-main" tabIndex={-1}>
        <div className="app-main-inner">
          <div className="shell-context"><span><Archive size={14} aria-hidden="true" /><strong>{vault?.name || 'Coffre'}</strong></span><span><SyncIndicator /><span className="shell-local"><LockKeyhole size={13} aria-hidden="true" />Sur cet appareil</span></span></div>
          {children}
        </div>
      </main>
    </div>
  )
}
