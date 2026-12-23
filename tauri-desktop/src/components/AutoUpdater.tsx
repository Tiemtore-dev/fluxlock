import { translate } from "../lib/language"
import { useEffect } from 'react'
import { check } from '@tauri-apps/plugin-updater'
import { useToast } from '../design-system/organisms'
import { hasAndroidUpdater } from '../lib/android-updater'

export function AutoUpdater() {
  const { toast } = useToast()

  useEffect(() => {
    // Android : géré nativement par AndroidUpdater (le plugin updater est desktop-only)
    if (hasAndroidUpdater()) return

    let mounted = true

    const checkForUpdates = async () => {
      try {
        console.log('[Updater] Vérification de la disponibilité d\'une mise à jour...')
        // Le plugin updater est uniquement disponible sur Desktop
        // S'il n'est pas supporté (ex: navigateur), ça va throw, on catch silencieusement
        const update = await check()
        
        if (update && update.available && mounted) {
          toast(translate("Téléchargement de la mise à jour {0}...", update.version), 'info')
          
          let downloaded = 0
          let contentLength: number | undefined = 0
          
          try {
            // Téléchargement et installation en arrière-plan
            await update.downloadAndInstall((event) => {
              switch (event.event) {
                case 'Started':
                  contentLength = event.data.contentLength
                  console.log(`[Updater] Started downloading ${contentLength} bytes`)
                  break
                case 'Progress':
                  downloaded += event.data.chunkLength
                  console.log(`[Updater] Downloaded ${downloaded} from ${contentLength}`)
                  break
                case 'Finished':
                  console.log('[Updater] Download finished')
                  break
              }
            })

            if (mounted) {
              toast(translate("Mise à jour installée avec succès. Veuillez redémarrer l'application pour l'appliquer."), 'success')
            }
          } catch (installErr: any) {
            console.error('[Updater] Erreur lors de l\'installation de la mise à jour:', installErr)
            if (mounted) {
              toast(translate("Échec de la mise à jour : {0}", installErr?.message || installErr), 'error')
            }
          }
        }
      } catch (error: any) {
        console.error('[Updater] Erreur lors de la vérification des mises à jour:', error)
        // Ne pas afficher de toast pour les simples échecs réseau ou mode dev non-app bundle
      }
    }

    // Vérifier les mises à jour au démarrage, avec un léger délai pour ne pas ralentir l'ouverture de l'app
    const timer = setTimeout(() => {
      checkForUpdates()
    }, 5000)

    return () => {
      mounted = false
      clearTimeout(timer)
    }
  }, [toast])

  // Ce composant ne rend rien visuellement
  return null
}
