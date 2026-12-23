// UI integration with synthetic native IPC. Rust tests cover the real storage and migration.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdir } from 'node:fs/promises'
import { join } from 'node:path'
const require = createRequire(import.meta.url)
const { chromium } = require(process.env.FLUXLOCK_PLAYWRIGHT || 'playwright')
const browser = await chromium.launch({ executablePath: process.env.FLUXLOCK_BROWSER, headless: true })
const url = process.env.FLUXLOCK_TEST_URL || 'http://127.0.0.1:5173'
const screenshots = process.env.FLUXLOCK_SCREENSHOTS
if (screenshots) await mkdir(screenshots, { recursive: true })
try {
 for (const [width,colorScheme] of [[390,'light'],[768,'light'],[1280,'light'],[390,'dark'],[1280,'dark']]) {
  const page=await browser.newPage({ viewport:{width,height:960},colorScheme,reducedMotion:'reduce' })
  const capture=async name=>{if(screenshots) {await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));await page.screenshot({path:join(screenshots,`${name}-${width}-${colorScheme}.png`)})}}
  const errors=[]; page.on('pageerror',error=>errors.push(error.message))
  await page.addInitScript(()=>{
   const vault={id:'legacy',name:'Personnel',schema_version:1,created_at:'fixture'}
   let token=null
   const id='00000000-0000-0000-0000-000000000001'
   const profiles=[{profile_id:id,profile_name:'Dossier existant',root:'/fixture/cloud',schedule_time:null,continuous:false,require_reauth:true,busy:false,last_success:null,last_error:null}]
   const archives=new Map([[id,[{name:'b'.repeat(64)+'.svbackup',label:'Archive historique',created_at:'2026-12-18T12:00:00Z',kind:'incremental'}]]])
   const localBackups=[{path:'/fixture/local/existante.svbackup',metadata:{created_at:'2026-12-18T12:00:00Z',username:'fixture',device_name:'Test'}}]
   let pendingEnrollment
   window.__calls=[];window.__busyProfile=null;window.__holdEnrollment=false;window.__failedProfile=null;window.__emptyDestinations=false
   window.__TAURI_EVENT_PLUGIN_INTERNALS__={unregisterListener:()=>{}}
   window.__TAURI_INTERNALS__={transformCallback:()=>1,invoke:async(command,args={})=>{
    window.__calls.push([command,args])
    switch(command){
     case 'init_local_db':return 'ready'
     case 'list_vaults':return {vaults:[vault],selected_vault_id:vault.id,unlocked_vault_id:token?vault.id:null}
     case 'has_existing_user':return true
     case 'check_login_delay':return 0
     case 'check_biometric':return {available:false,enrolled:false,requires_password:true}
     case 'local_login':token='fixture-session';return {success:true,token,user_id:1,username:'fixture'}
     case 'local_logout':token=null;return
     case 'check_auto_lock':return {locked:!token}
     case 'get_security_status':return {is_readonly:false,active_threats:[]}
     case 'get_isolation_mode':return false
     case 'search_backups':return {backups:localBackups.slice()}
     case 'create_backup':localBackups.unshift({path:'/fixture/local/nouvelle.svbackup',metadata:{created_at:'2026-12-19T12:00:00Z',username:'fixture',device_name:'Test'}});return {success:true,backup_path:'/fixture/local/nouvelle.svbackup'}
     case 'remote_sync_status':return {direct_supported:true,destinations:window.__emptyDestinations?[]:profiles.map(profile=>({...profile,busy:window.__busyProfile===profile.profile_id}))}
     case 'remote_backup_list':if(window.__failedProfile===args.profileId)throw Error('Fournisseur indisponible');return (archives.get(args.profileId)??[]).slice()
     case 'remote_sync_configure':{
       if(window.__rejectEnrollment){window.__rejectEnrollment=false;throw Error('Connexion refusée par le fournisseur')}
       if(window.__holdEnrollment) return new Promise((_,reject)=>{pendingEnrollment={id:args.request.request_id,reject}})
       const profile={...args.request,profile_id:args.request.profile_id??crypto.randomUUID(),busy:false,last_success:null,last_error:null}
       delete profile.password;delete profile.request_id
       if(profile.remote){profile.remote={...profile.remote};if(profile.remote.setup){profile.remote.config_file='/fixture/managed.conf';profile.remote.remote='fluxlock'}delete profile.remote.config_password;delete profile.remote.setup}
       const index=profiles.findIndex(p=>p.profile_id===profile.profile_id)
       if(index<0)profiles.push(profile);else profiles[index]=profile
       return profile.profile_id
     }
     case 'remote_sync_cancel':if(pendingEnrollment?.id===args.requestId){pendingEnrollment.reject('Configuration annulée');pendingEnrollment=undefined;window.__holdEnrollment=false;return}throw Error('Aucune opération')
     case 'plugin:dialog|open':return '/fixture/rclone.conf'
     case 'plugin:shell|open':return
     case 'remote_sync_run':{
       const rows=archives.get(args.profileId)??[];rows.push({name:'a'.repeat(64)+'.svbackup',label:args.label,created_at:'2026-12-19T12:00:00Z',kind:'full'});archives.set(args.profileId,rows);return
     }
     case 'remote_backup_import':if(window.__holdImport)return new Promise(resolve=>{window.__finishImport=()=>{window.__holdImport=false;resolve('/fixture/local/archive.svbackup')}});return '/fixture/local/archive.svbackup'
     case 'remote_sync_disable':profiles.splice(profiles.findIndex(p=>p.profile_id===args.profileId),1);return
     case 'plugin:event|listen':return 1
     case 'plugin:app|version':return '2.7.1'
     case 'plugin:updater|check':return null
     default:return []
    }
   }}
  })
  await page.goto(url+'/login')
  await page.getByLabel('Mot de passe maître',{exact:true}).fill('synthetic password')
  await page.getByRole('button',{name:'Déverrouiller',exact:true}).click()
  await page.getByRole('heading',{name:'Votre coffre',exact:true}).waitFor()
  await page.evaluate(()=>{history.pushState(null,'','/backup');dispatchEvent(new PopStateEvent('popstate'))})
  const section=page.getByRole('region',{name:'Sauvegarde distante chiffrée'})
  const heading=title=>page.getByRole('heading',{name:title,exact:true,level:1})
  const button=name=>page.getByRole('button',{name,exact:true})
  const password=page.getByLabel('Mot de passe maître pour le stockage distant')
  const back=async()=>{await button('Retour aux sauvegardes').click();await heading('Sauvegardes').waitFor()}
  const edit=async()=>{await button('Modifier la configuration').click();await heading('Modifier la destination').waitFor()}
  const next=async()=>{await button('Suivant').click()}
  const previous=async()=>{await button('Précédent').click()}
  const editModes=async()=>{await edit();await next();await next();await page.getByRole('heading',{name:'Étape 3 sur 4 — Sauvegardes'}).waitFor()}
  const review=async()=>{await next();await page.getByRole('heading',{name:'Étape 4 sur 4 — Vérification'}).waitFor()}
  const save=async()=>{await review();await password.fill('fixture master');await button('Vérifier et enregistrer').click();await heading('Gérer la destination').waitFor()}
  const googleFields=async()=>{
    await page.getByLabel('Identifiant client OAuth Google (application de bureau)').fill('fixture-client-id')
    await page.getByLabel('Secret client OAuth Google').fill('synthetic client secret')
  }
  const googleReview=async()=>{await next();await review();await password.fill('fixture master')}

  await section.getByRole('button',{name:'Gérer Dossier existant'}).waitFor()
  await button('Comment ça fonctionne ?').click({timeout:4000})
  const help=page.getByRole('dialog',{name:'Aide sur les sauvegardes'})
  await help.waitFor()
  for(const title of ['Comprendre les types de sauvegarde','Configurer un fournisseur cloud','Activer les sauvegardes automatiques','Restaurer une sauvegarde','Récupérer un coffre sur un nouvel appareil']) {
    const summary=help.getByText(title,{exact:true})
    await summary.click()
    assert.equal(await summary.evaluate(el=>el.parentElement.open),true)
    await summary.click()
  }
  await help.getByText('Comprendre les types de sauvegarde',{exact:true}).click()
  await help.getByText('Sauvegarde manuelle',{exact:true}).waitFor()
  await capture('aide')
  await page.keyboard.press('Escape')
  await help.waitFor({state:'hidden'})
  assert.equal(await page.getByLabel('Fournisseur de stockage').count(),0,'configuration displayed on the overview')
  assert.equal(await page.getByLabel('Mot de passe maître',{exact:true}).count(),0)
  await page.getByRole('button',{name:'Restaurer existante.svbackup'}).waitFor()
  await capture('accueil')
  assert.equal(await page.evaluate(()=>window.__calls.filter(([name])=>name==='remote_backup_list').length),0)
  await button('Voir toutes les sauvegardes').click()
  await heading('Toutes les sauvegardes').waitFor()
  await page.getByText('Archive historique',{exact:true}).waitFor()
  await page.getByText('Version incrémentale',{exact:true}).waitFor()
  await capture('archives')
  await page.getByRole('button',{name:'Restaurer existante.svbackup'}).waitFor()
  await back()
  await button('Ajouter une destination').click()
  await heading('Ajouter une destination').waitFor()
  assert.equal(await button('Suivant').isDisabled(),true)
  await page.getByLabel('Nom de la destination').fill('Ne pas enregistrer')
  await next()
  assert.equal(await button('Suivant').isDisabled(),true)
  await previous()
  assert.equal(await page.getByLabel('Nom de la destination').inputValue(),'Ne pas enregistrer')
  await capture('ajout')
  await button('Annuler').click()
  await heading('Sauvegardes').waitFor()
  assert.equal(await page.getByLabel('Nom de la destination').count(),0)
  await button('Gérer Dossier existant').click()
  await heading('Gérer la destination').waitFor()
  assert.equal(await page.getByLabel('Fournisseur de stockage').count(),0)
  await page.getByText('Archive historique',{exact:true}).waitFor()
  await capture('gestion')
  await page.goBack();await heading('Sauvegardes').waitFor()
  await page.goForward();await heading('Gérer la destination').waitFor()
  await editModes()
  await button('En savoir plus sur sauvegarde complète quotidienne').click()
  await page.getByText('À 22 h, une copie complète est créée.',{exact:false}).waitFor()
  await button('En savoir plus sur sauvegarde complète quotidienne').click()
  await button('En savoir plus sur sauvegarde incrémentale continue').click()
  await page.getByText('Vous ajoutez un document à 10 h.',{exact:false}).waitFor()
  await capture('modes-aide')
  await button('En savoir plus sur sauvegarde incrémentale continue').click()
  await page.getByRole('checkbox',{name:'Sauvegarde complète quotidienne',exact:true}).check()
  await page.getByLabel('Heure locale de sauvegarde').fill('18:30')
  await save()
  await page.waitForFunction(()=>window.__calls.some(([name,args])=>name==='remote_sync_configure'&&args.request.schedule_time==='18:30'&&!args.request.continuous))
  await editModes()
  await page.getByRole('checkbox',{name:'Sauvegarde incrémentale continue',exact:true}).check()
  assert.equal(await page.getByRole('checkbox',{name:'Sauvegarde complète quotidienne',exact:true}).isChecked(),true)
  assert.equal(await page.getByLabel('Heure locale de sauvegarde').inputValue(),'18:30')
  await save()
  await page.waitForFunction(()=>window.__calls.some(([name,args])=>name==='remote_sync_configure'&&args.request.schedule_time==='18:30'&&args.request.continuous))
  await editModes()
  await page.getByRole('checkbox',{name:'Sauvegarde complète quotidienne',exact:true}).uncheck()
  assert.equal(await page.getByRole('checkbox',{name:'Sauvegarde incrémentale continue',exact:true}).isChecked(),true)
  assert.equal(await page.getByLabel('Heure locale de sauvegarde').count(),0)
  await save()
  await page.waitForFunction(()=>window.__calls.some(([name,args])=>name==='remote_sync_configure'&&args.request.schedule_time===null&&args.request.continuous))
  await page.evaluate(()=>window.__busyProfile='00000000-0000-0000-0000-000000000001')
  await page.getByText('Une opération est en cours sur cette destination.',{exact:false}).waitFor({timeout:12000})
  await edit()
  assert.equal(await page.getByLabel('Fournisseur de stockage').isDisabled(),false)
  await button('Retour').click();await heading('Gérer la destination').waitFor()
  await back()
  assert.equal(await button('Ajouter une destination').isDisabled(),false)
  await button('Ajouter une destination').click()
  await page.getByLabel('Nom de la destination').fill('WebDAV secondaire')
  await page.getByLabel('Fournisseur de stockage').selectOption('webdav')
  await next()
  await button('Utiliser un profil Rclone existant').click()
  await button('Choisir la configuration Rclone chiffrée').click()
  await page.getByLabel('Nom de la connexion Rclone').fill('fixture-remote')
  await page.getByLabel('Dossier distant dédié').fill('FluXlock/backup')
  await page.getByLabel('Mot de passe de la configuration cloud').fill('independent config secret')
  await next()
  await save()
  await page.getByText('Connexion à « WebDAV secondaire » vérifiée, destination enregistrée',{exact:true}).waitFor()
  await back()
  await button('Gérer WebDAV secondaire').waitFor()
  assert.equal(await button('Gérer Dossier existant').count(),1)
  await button('Ajouter une destination').click()
  await page.getByLabel('Nom de la destination').fill('Drive personnel')
  const beforeEnrollment=await page.evaluate(()=>window.__calls.filter(([name])=>name==='remote_sync_configure').length)
  for (const [provider, fields] of [
    ['webdav',{'URL WebDAV HTTPS':'https://example.test/dav','Identifiant WebDAV':'fixture','Mot de passe applicatif':'secret'}],
    ['nextcloud',{'URL WebDAV HTTPS':'https://example.test/dav','Identifiant Nextcloud':'fixture','Mot de passe applicatif':'secret'}],
    ['kdrive',{'Identifiant de l’application OAuth Infomaniak':'fixture-client','Identifiant du kDrive':'17'}],
    ['dropbox',{'Clé d’application Dropbox':'fixture-app'}],
    ['onedrive',{'Identifiant d’application Microsoft Entra':'fixture-client'}],
    ['nas',{'Adresse du NAS':'nas.example.test','Identifiant SMB':'fixture','Mot de passe SMB':'secret'}],
    ['sftp',{'Adresse du serveur SSH':'sftp.example.test','Identifiant SSH':'fixture','Mot de passe SSH':'secret','Chemin du fichier known_hosts vérifié':'/fixture/known_hosts'}],
    ['s3',{'Identifiant de clé S3':'fixture','Clé secrète S3':'secret'}],
  ]) {
    await page.getByLabel('Fournisseur de stockage').selectOption(provider)
    await next()
    await page.getByText('Préparer la connexion',{exact:false}).waitFor()
    assert.equal(await button('Suivant').isDisabled(),true)
    for (const [label,value] of Object.entries(fields)) await page.getByLabel(label,{exact:true}).fill(value)
    if(provider==='dropbox')await page.getByLabel('L’application Dropbox est limitée à son dossier App Folder').check()
    if(provider==='s3')await page.getByLabel('Bucket et préfixe dédié').fill('fixture/FluXlock')
    await next();await review()
    assert.equal(await page.locator('.backup-config-summary').getByText('secret',{exact:true}).count(),0)
    assert.equal(await password.inputValue(),'')
    await previous();await previous();await previous()
  }
  assert.equal(await page.evaluate(()=>window.__calls.filter(([name])=>name==='remote_sync_configure').length),beforeEnrollment)
  // S3 displays and submits the default service even after a rejected attempt clears secrets.
  await page.getByLabel('Fournisseur de stockage').selectOption('s3')
  await next()
  await page.getByLabel('Bucket et préfixe dédié').fill('fixture/FluXlock')
  for(let attempt=0;attempt<2;attempt++) {
    await page.getByLabel('Identifiant de clé S3').fill('fixture')
    await page.getByLabel('Clé secrète S3').fill('synthetic S3 secret')
    await next();await review();await password.fill('fixture master')
    await page.evaluate(()=>window.__rejectEnrollment=true)
    await button('Vérifier et enregistrer').click()
    await page.getByText('Connexion refusée par le fournisseur',{exact:false}).waitFor()
    await page.getByRole('heading',{name:'Étape 2 sur 4 — Connexion'}).waitFor()
    assert.equal(await page.evaluate(()=>window.__calls.filter(([name])=>name==='remote_sync_configure').at(-1)[1].request.remote.setup.fields.provider),'Other')
    assert.equal(await page.getByLabel('Clé secrète S3').inputValue(),'')
  }
  await previous()
  await page.getByLabel('Fournisseur de stockage').selectOption('google_drive')
  await next()
  assert.equal(await button('Suivant').isDisabled(),true)
  await page.getByText('403 access_denied',{exact:false}).waitFor()
  await button('Ouvrir Google Cloud Console').click()
  await page.waitForFunction(()=>window.__calls.some(([name,args])=>name==='plugin:shell|open'&&args.path==='https://console.cloud.google.com/'))
  await capture('connexion-google')
  await googleFields()
  await button('Comment ça fonctionne ?').click()
  await help.waitFor();await page.keyboard.press('Escape');await help.waitFor({state:'hidden'})
  await button('Configurer la connexion dans FluXlock').click()
  assert.equal(await page.getByLabel('Identifiant client OAuth Google (application de bureau)').inputValue(),'fixture-client-id')
  await next();await previous()
  assert.equal(await page.getByLabel('Identifiant client OAuth Google (application de bureau)').inputValue(),'fixture-client-id')
  await googleReview()
  assert.equal(await page.locator('.backup-config-summary').getByText('synthetic client secret',{exact:false}).count(),0)
  await capture('verification')
  await page.evaluate(()=>window.__holdEnrollment=true)
  await button('Autoriser et enregistrer').click()
  await button('Annuler la connexion').click()
  await page.getByText('Configuration annulée',{exact:false}).waitFor()
  await page.getByRole('heading',{name:'Étape 2 sur 4 — Connexion'}).waitFor()
  assert.equal(await page.getByLabel('Secret client OAuth Google').inputValue(),'')
  await googleFields();await googleReview()
  await page.evaluate(()=>window.__holdEnrollment=true)
  await button('Autoriser et enregistrer').click()
  await page.getByText('Autorisation en cours.',{exact:false}).waitFor()
  await page.goBack();await heading('Sauvegardes').waitFor()
  await page.waitForFunction(()=>window.__holdEnrollment===false)
  await button('Ajouter une destination').click()
  await page.getByLabel('Nom de la destination').fill('Drive personnel')
  await page.getByLabel('Fournisseur de stockage').selectOption('google_drive')
  await next();await googleFields();await googleReview()
  await page.evaluate(()=>window.__rejectEnrollment=true)
  await button('Autoriser et enregistrer').click()
  await page.getByText('Connexion refusée par le fournisseur',{exact:false}).waitFor()
  await page.getByRole('heading',{name:'Étape 2 sur 4 — Connexion'}).waitFor()
  assert.equal(await page.getByLabel('Secret client OAuth Google').inputValue(),'')
  await googleFields();await googleReview()
  await button('Autoriser et enregistrer').click()
  await heading('Gérer la destination').waitFor()
  await page.getByRole('heading',{name:'Drive personnel',exact:true}).waitFor()
  await button('Sauvegarder maintenant').click()
  const manual=page.getByRole('dialog',{name:'Créer une sauvegarde distante'})
  await manual.getByLabel('Nom de la prochaine sauvegarde manuelle').fill('Avant migration')
  await manual.getByLabel('Mot de passe maître pour le stockage distant').fill('fixture master')
  await manual.getByRole('button',{name:'Créer la sauvegarde',exact:true}).click()
  await page.getByText('Avant migration',{exact:true}).waitFor()
  await page.getByText('Archive complète autonome',{exact:true}).waitFor()
  const sent=await page.evaluate(()=>window.__calls.find(([name])=>name==='remote_sync_run')[1])
  assert.equal(sent.label,'Avant migration');assert.equal(sent.context.vault_id,'legacy');assert.ok(sent.profileId&&sent.profileId!== '00000000-0000-0000-0000-000000000001')
  await button('Récupérer un ancien coffre').click()
  const oldPassword=page.getByLabel('Mot de passe du coffre d’origine (récupération)')
  await oldPassword.fill('synthetic original master')
  await button('Rechercher les archives d’un ancien coffre').click()
  await page.getByText('Pour télécharger l’archive choisie',{exact:false}).waitFor()
  assert.equal(await button('Choisir pour restaurer').isDisabled(),true)
  await oldPassword.fill('synthetic original master')
  await button('Choisir pour restaurer').click()
  await page.getByRole('dialog',{name:'Restaurer une sauvegarde'}).waitFor()
  assert.ok(await page.evaluate(()=>window.__calls.some(([name,args])=>name==='remote_backup_import'&&args.profileId===window.__calls.find(([n])=>n==='remote_sync_run')[1].profileId&&args.sourcePassword==='synthetic original master')))
  await page.getByRole('dialog',{name:'Restaurer une sauvegarde'}).getByRole('button',{name:'Annuler'}).click()
  await back()
  assert.equal(await section.getByRole('list',{name:'Destinations configurées'}).getByRole('listitem').count(),3)
  await page.evaluate(()=>window.__busyProfile=null)
  await button('Voir toutes les sauvegardes').click()
  await heading('Toutes les sauvegardes').waitFor()
  await page.getByRole('region',{name:'Archives Drive personnel',exact:true}).getByText('Avant migration',{exact:true}).waitFor()
  await page.getByRole('region',{name:'Archives Dossier existant',exact:true}).getByText('Archive historique',{exact:true}).waitFor()
  await page.evaluate(()=>window.__holdImport=true)
  await page.getByRole('region',{name:'Archives Drive personnel',exact:true}).getByRole('button',{name:'Choisir pour restaurer'}).click()
  await page.waitForFunction(()=>typeof window.__finishImport==='function')
  await page.getByRole('button',{name:'Restaurer existante.svbackup'}).and(page.locator(':disabled')).waitFor({timeout:5000})
  await page.getByRole('region',{name:'Archives Dossier existant',exact:true}).getByRole('button',{name:'Choisir pour restaurer'}).and(page.locator(':disabled')).waitFor({timeout:5000})
  assert.equal(await page.getByRole('region',{name:'Archives Dossier existant',exact:true}).getByRole('button',{name:'Choisir pour restaurer'}).isDisabled(),true)
  assert.equal(await page.getByRole('button',{name:'Restaurer existante.svbackup'}).isDisabled(),true)
  await page.evaluate(()=>window.__finishImport())
  await page.getByRole('dialog',{name:'Restaurer une sauvegarde'}).getByRole('button',{name:'Annuler'}).click()
  const webdav=page.getByRole('region',{name:'Archives WebDAV secondaire',exact:true})
  await webdav.getByText('Aucune archive authentifiée avec cette clé.').waitFor()
  assert.equal(await webdav.getByText('Avant migration',{exact:true}).count(),0)
  await page.evaluate(()=>window.__failedProfile=window.__calls.find(([n,a])=>n==='remote_backup_list'&&a.profileId!=='00000000-0000-0000-0000-000000000001'&&a.profileId!==window.__calls.find(([n])=>n==='remote_sync_run')[1].profileId)[1].profileId)
  await webdav.getByRole('button',{name:'Actualiser les archives'}).click()
  await webdav.getByText('Fournisseur indisponible',{exact:false}).waitFor()
  await page.getByRole('region',{name:'Archives Drive personnel',exact:true}).getByText('Avant migration',{exact:true}).waitFor()
  await page.evaluate(()=>window.__failedProfile=null)
  await webdav.getByRole('button',{name:'Actualiser les archives'}).click()
  await webdav.getByText('Aucune archive authentifiée avec cette clé.').waitFor()
  await webdav.getByRole('button',{name:'Gérer WebDAV secondaire'}).click()
  await heading('Gérer la destination').waitFor()
  await button('Désactiver la destination').click()
  const disable=page.getByRole('dialog',{name:'Désactiver la destination'})
  await disable.getByLabel('Mot de passe maître pour le stockage distant').fill('fixture master')
  await disable.getByRole('button',{name:'Désactiver',exact:true}).click()
  await heading('Sauvegardes').waitFor()
  await button('Gérer WebDAV secondaire').waitFor({state:'detached'})
  assert.equal(await button('Gérer Dossier existant').count(),1)
  assert.equal(await button('Gérer Drive personnel').count(),1)
  await button('Créer une sauvegarde').click()
  const local=page.getByRole('dialog',{name:'Créer une sauvegarde locale'})
  await local.getByLabel('Mot de passe maître',{exact:true}).fill('fixture master')
  await local.getByRole('button',{name:'Créer la sauvegarde'}).click()
  await heading('Toutes les sauvegardes').waitFor()
  await page.getByRole('button',{name:'Restaurer nouvelle.svbackup'}).waitFor()
  await page.getByRole('button',{name:'Restaurer existante.svbackup'}).waitFor()
  assert.equal(await page.getByLabel('Fournisseur de stockage').count(),0)
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth),true)
  await back()
  await page.evaluate(()=>window.__emptyDestinations=true)
  await page.getByText('Aucune destination configurée.',{exact:false}).waitFor({timeout:12000})
  assert.equal(await page.getByLabel('Fournisseur de stockage').count(),0)
  await button('Ajouter une destination').click()
  await page.getByLabel('Nom de la destination').waitFor()
  await button('Annuler').click()
  await heading('Sauvegardes').waitFor()
  assert.equal(await page.getByLabel('Nom de la destination').count(),0)

  assert.deepEqual(errors,[])
  await page.close()
  console.log('PASS contextual help, guided setup all providers, validation, cancellation/retry, combined modes, archives, recovery and local creation',width,colorScheme)
 }
} finally { await browser.close() }
