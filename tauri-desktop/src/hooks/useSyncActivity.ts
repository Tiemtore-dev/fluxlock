import { useEffect } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { contentSync } from '../lib/vault-service'
import { useAuthStore } from '../stores/authStore'

export function useSyncActivity() {
  const vault = useAuthStore(state => state.selectedVault)
  const authenticated = useAuthStore(state => state.isAuthenticated)
  const client = useQueryClient()
  const query = useQuery({
    queryKey: ['content-sync-activity', vault?.id],
    queryFn: contentSync.activity,
    enabled: authenticated && !!vault,
    staleTime: 0,
    refetchOnWindowFocus: true,
    refetchInterval: query => query.state.data?.running ? 1000 : 3000,
    retry: false,
  })
  const running = query.data?.running
  const applied = query.data?.applied
  useEffect(() => {
    if (authenticated && !running && applied && !query.isError) {
      void client.invalidateQueries({ predicate: entry => entry.queryKey[0] !== 'content-sync-activity' })
    }
  }, [authenticated, running, applied, query.isError, client])
  return query
}
