// React/Query integration; native IPC is a labelled synthetic fixture.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
const require = createRequire(import.meta.url)
const { chromium } = require(process.env.FLUXLOCK_PLAYWRIGHT || 'playwright')
const browser = await chromium.launch({ executablePath: process.env.FLUXLOCK_BROWSER, headless: true })
const url = process.env.FLUXLOCK_TEST_URL || 'http://127.0.0.1:5173'
try {
 for (const [width,colorScheme] of [[390,'light'],[1280,'light'],[390,'dark'],[1280,'dark']]) {
  const page = await browser.newPage({ viewport:{width,height:960},colorScheme,reducedMotion:'reduce' })
  const capture=async name=>{if(process.env.FLUXLOCK_SCREENSHOTS)await page.screenshot({path:`${process.env.FLUXLOCK_SCREENSHOTS}/${name}-${width}-${colorScheme}.png`,fullPage:true})}
  const errors=[];page.on('pageerror',e=>errors.push(e.message));page.on('dialog',d=>d.accept())
  await page.clock.install({time:new Date('2026-11-27T12:00:00Z')})
  await page.addInitScript(()=>{
   const vault={id:'legacy',name:'Personnel',schema_version:1,created_at:'fixture'}
   let token=null,enabled=false,resolved=false,join=null,pairDone=false
   window.__calls=[];window.__delayVersion=false
   window.__syncActivity={running:false,phase:'idle',sent:0,received:0,applied:0,bytes_sent:0,bytes_received:0,elapsed_secs:0,unchanged_secs:0,error:null,recent_success:false}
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
     case 'transfer_get_visibility':return true
     case 'transfer_get_sync_settings':return {enabled:true,devices:[{name:'Autre appareil',verifying_key:'fixture-peer',added_at:'fixture'}],device_verifying_key:'self'}
     case 'transfer_join_sync_pairing':return {success:false,pending:true,pairing_id:'pending-pair',safety_number:'123 456',device_name:'Pair synthétique',device_verifying_key:'synthetic-pair-key'}
     case 'transfer_get_status':return {state:pairDone?'Completed':'ConfirmingSafetyNumber',safety_number:'123 456',peer_name:'Pair synthétique',peer_verifying_key:'synthetic-pair-key'}
     case 'transfer_confirm_pairing':await new Promise(resolve=>window.__finishPair=resolve);pairDone=true;return true
     case 'group_status':if(window.__groupOverride)return window.__groupOverride;return {group:'11111111-1111-4111-8111-111111111111',governed:false,own_key:'self',role:'legacy',creator:null,can_create:!enabled,members:[{key:'self',name:'Cet appareil',role:'legacy',paired:false}],incoming:[],migration:null,notice:null,join}
     case 'group_action':if(window.__groupOverride&&args.action.type==='set_admin')window.__groupOverride.members.find(m=>m.key===args.action.peer).role=args.action.admin?'admin':'member';if(window.__groupOverride&&args.action.type==='decide_join')window.__groupOverride.incoming=[];if(args.action.type==='request_join')join={peer:args.action.peer,name:'Autre appareil',group:args.action.group,phase:'waiting',creator:null,expires_in:300};if(args.action.type==='cancel')join=null;return
     case 'content_sync_status':return {space:'11111111-1111-4111-8111-111111111111',can_join_group:!enabled,peers:enabled?[{key:'fixture-peer',last_success:null,last_error:'L’autre appareil doit autoriser le contenu',remote_pending:0,remote_conflicts:0}]:[],versions:enabled?10001:0,unprepared:0,pending:0,receiving:0,conflicts:enabled&&!resolved?1:0}
     case 'content_sync_activity':return {...window.__syncActivity}
     case 'trigger_content_sync':window.__syncActivity={...window.__syncActivity,running:true,phase:'searching',error:null};return
     case 'configure_content_peer':if(args.group && args.group!=='11111111-1111-4111-8111-111111111111')throw 'L’adhésion nécessite une approbation vérifiée d’un administrateur du groupe. L’identifiant public seul ne suffit pas.';enabled=args.enabled;return
     case 'get_sync_conflicts':return resolved?[]:[{object:'22222222-2222-4222-8222-222222222222',table:'passwords',reason:'Versions concurrentes à résoudre',versions:[{id:'a',deleted:false,created_at:'2026-11-27',current:true},{id:'b',deleted:true,created_at:'2026-11-27',current:false}]}]
     case 'get_sync_version':if(window.__delayVersion)await new Promise(r=>window.__finishVersion=r);return {title:'Fixture',password:args.reveal?'SYNTHETIC-SYNC-SECRET':'[masqué]'}
     case 'resolve_sync_conflict':resolved=true;return
     case 'plugin:app|version':return '2.5.0'
     case 'plugin:updater|check':return null
     default:return []
    }
   }}
  })
  await page.goto(`${url}/login`)
  await page.getByLabel('Mot de passe maître',{exact:true}).fill('synthetic password')
  await page.getByRole('button',{name:'Déverrouiller',exact:true}).click()
  await page.getByRole('heading',{name:'Votre coffre',exact:true}).waitFor()
  await page.evaluate(()=>{history.pushState(null,'','/transfer');dispatchEvent(new PopStateEvent('popstate'))})
  await page.getByRole('button',{name:'Appareils',exact:true}).click()
  await page.getByRole('heading',{name:'Synchronisation du coffre',exact:true}).waitFor()
  await page.getByText(/^0 versions conservées/).waitFor()
  assert.equal(await page.getByLabel('Identifiant public du groupe à rejoindre',{exact:true}).isVisible(),false)
  await page.getByText('Rejoindre un autre groupe',{exact:true}).click()
  const group=page.getByLabel('Identifiant public du groupe à rejoindre',{exact:true})
  await group.fill('bad')
  assert.equal(await page.getByRole('button',{name:'Demander l’adhésion',exact:true}).isDisabled(),true)
  assert.equal(await group.getAttribute('aria-invalid'),'true')
  await capture('sync-group-invalid')
  assert.equal(await page.evaluate(()=>window.__calls.filter(([c])=>c==='configure_content_peer').length),0)
  await group.fill('22222222-2222-4222-8222-222222222222')
  await page.getByLabel('Appareil administrateur appairé').selectOption('fixture-peer')
  await page.getByRole('button',{name:'Demander l’adhésion',exact:true}).click()
  await page.getByText(/Approbation d’un administrateur attendue/).waitFor()
  assert.equal(await page.getByRole('button',{name:'Désactiver le contenu',exact:true}).count(),0)
  const requested=await page.evaluate(()=>window.__calls.filter(([c])=>c==='group_action').at(-1)[1].action)
  assert.equal(requested.group,'22222222-2222-4222-8222-222222222222');assert.equal(requested.peer,'fixture-peer')
  await page.getByRole('button',{name:'Annuler la demande',exact:true}).click()
  await page.getByRole('button',{name:'Autoriser le contenu',exact:true}).click()
  await page.getByRole('button',{name:'Désactiver le contenu',exact:true}).waitFor()
  await page.getByText(/10001 versions conservées/).waitFor()
  await capture('sync-conflicts')
  assert.equal(await page.evaluate(()=>window.__calls.filter(([c])=>c==='configure_content_peer').at(-1)[1].group),null)
  const context=await page.evaluate(()=>window.__calls.filter(([c])=>c==='configure_content_peer').at(-1)[1].context)
  assert.equal(context.vault_id,'legacy');assert.equal(context.token,'fixture-session')
  await page.getByText('L’autre appareil doit autoriser le contenu',{exact:true}).waitFor()
  await page.getByRole('button',{name:'Synchroniser maintenant',exact:true}).click()
  await page.getByRole('progressbar',{name:'Synchronisation en cours'}).waitFor()
  assert.equal(await page.getByText('L’autre appareil doit autoriser le contenu',{exact:true}).count(),0)
  await page.evaluate(()=>Object.assign(window.__syncActivity,{phase:'receiving',received:12,bytes_received:4096}))
  await page.clock.fastForward(1100)
  await page.getByRole('status').filter({hasText:'12 reçues'}).waitFor()
  await capture('sync-progress')
  await page.evaluate(()=>Object.assign(window.__syncActivity,{running:false,phase:'idle',error:'Connexion synthétique interrompue'}))
  await page.clock.fastForward(1100)
  await page.getByRole('status').filter({hasText:'Connexion synthétique interrompue'}).waitFor()
  assert.equal(await page.getByRole('progressbar').count(),0)
  await page.getByRole('button',{name:'Synchroniser maintenant',exact:true}).click()
  await page.getByRole('progressbar').waitFor()
  assert.equal(await page.getByText('Connexion synthétique interrompue',{exact:true}).count(),0)
  // Indicator belongs to the shell and survives a page change.
  await page.evaluate(()=>{history.pushState(null,'','/');dispatchEvent(new PopStateEvent('popstate'))})
  await page.getByRole('heading',{name:'Votre coffre',exact:true}).waitFor()
  await page.getByRole('progressbar').waitFor()
  await page.evaluate(()=>{history.pushState(null,'','/transfer');dispatchEvent(new PopStateEvent('popstate'))})
  await page.getByRole('button',{name:'Appareils',exact:true}).click()
  await page.evaluate(()=>Object.assign(window.__syncActivity,{running:false,phase:'idle',error:null,recent_success:true}))
  await page.clock.fastForward(1100)
  await page.getByRole('status').filter({hasText:'Échange terminé'}).waitFor()
  assert.equal(await page.getByRole('progressbar').count(),0)
  await page.getByRole('radio').first().check()
  await page.getByRole('button',{name:'Examiner la version',exact:true}).click();await page.locator('pre').filter({hasText:'[masqué]'}).waitFor()
  await capture('sync-version')
  assert.equal(await page.getByText(/SYNTHETIC-SYNC-SECRET/).count(),0)
  await page.getByRole('button',{name:'Révéler ses secrets',exact:true}).click();await page.locator('pre').filter({hasText:'SYNTHETIC-SYNC-SECRET'}).waitFor()
  await page.clock.fastForward(61000);assert.equal(await page.locator('pre').count(),0)
  await page.evaluate(()=>window.__delayVersion=true)
  await page.getByRole('button',{name:'Révéler ses secrets',exact:true}).click()
  await page.waitForFunction(()=>!!window.__finishVersion)
  await page.getByRole('radio').nth(1).check();await page.evaluate(()=>window.__finishVersion())
  await page.waitForTimeout(50);assert.equal(await page.locator('pre').count(),0)
  await page.getByRole('button',{name:'Conserver cette version',exact:true}).click()
  await page.getByRole('heading',{name:'Versions à examiner',exact:true}).waitFor({state:'hidden'})
  await page.locator('summary').filter({hasText:'Découverte'}).click()
  await page.getByRole('button',{name:'Rechercher sur le réseau local',exact:true}).waitFor()
  assert.equal(await page.getByRole('heading',{name:'Pairs enregistrés',exact:true}).count(),0)
  assert.equal(await page.getByRole('button',{name:'Retirer',exact:true}).count(),1)
  assert.equal(await page.evaluate(()=>window.__calls.filter(([c])=>['transfer_get_trusted_peers','transfer_revoke_trust','transfer_add_trusted_peer'].includes(c)).length),0)
  await page.getByRole('button',{name:'Rechercher sur le réseau local',exact:true}).click()
  await page.getByText('Aucun appareil détecté.',{exact:true}).waitFor()
  await capture('local-discovery')
  await page.evaluate(()=>{window.__groupOverride={group:'11111111-1111-4111-8111-111111111111',governed:true,own_key:'self',role:'creator',creator:'self',can_create:false,members:[{key:'self',name:'Créateur synthétique',role:'creator',paired:false},{key:'fixture-peer',name:'Membre synthétique',role:'member',paired:true}],incoming:[],join:null,migration:null,notice:null}})
  await page.clock.fastForward(2500)
  await page.getByRole('button',{name:'Nommer administrateur',exact:true}).click()
  await page.getByRole('button',{name:'Retirer le rôle admin',exact:true}).waitFor()
  const nomination=await page.evaluate(()=>window.__calls.filter(([c])=>c==='group_action').at(-1)[1].action)
  assert.equal(nomination.type,'set_admin');assert.equal(nomination.peer,'fixture-peer');assert.equal(nomination.admin,true)
  await page.evaluate(()=>{window.__groupOverride.role='admin';window.__groupOverride.incoming=[{peer:'pending',name:'Candidat synthétique',group:'11111111-1111-4111-8111-111111111111',expires_in:200}]})
  await page.clock.fastForward(2500)
  await page.getByRole('button',{name:'Accepter ce membre',exact:true}).waitFor()
  assert.equal(await page.getByRole('button',{name:'Nommer administrateur',exact:true}).count(),0)
  assert.equal(await page.getByRole('button',{name:'Retirer le rôle admin',exact:true}).count(),0)
  await page.getByRole('button',{name:'Accepter ce membre',exact:true}).click()
  await page.getByRole('heading',{name:'Demande d’adhésion de Candidat synthétique',exact:true}).waitFor({state:'hidden'})
  const admission=await page.evaluate(()=>window.__calls.filter(([c])=>c==='group_action').at(-1)[1].action)
  assert.equal(admission.type,'decide_join');assert.equal(admission.peer,'pending');assert.equal(admission.accept,true)
  await page.getByRole('button',{name:'Saisir un code d’appairage',exact:true}).click()
  await page.getByLabel('Code d’appairage',{exact:true}).fill('synthetic-pair-code')
  await page.getByRole('button',{name:'Rejoindre l’appairage',exact:true}).click()
  await page.getByRole('heading',{name:'Comparer le code d’appairage',exact:true}).waitFor()
  assert.equal(await page.getByText('est appairé.',{exact:false}).count(),0)
  await page.getByRole('button',{name:'Confirmer l’appairage',exact:true}).click()
  await page.waitForFunction(()=>!!window.__finishPair)
  assert.equal(await page.getByText('est appairé.',{exact:false}).count(),0)
  await page.evaluate(()=>window.__finishPair())
  await page.getByText('est appairé.',{exact:false}).waitFor()
  const chosen=await page.evaluate(()=>window.__calls.find(([c])=>c==='resolve_sync_conflict')[1].chosen)
  assert.equal(chosen,'b');assert.deepEqual(errors,[])
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth+2),false)
  await page.close();console.log(`PASS content consent, live ring/counters, retry/errors, shell navigation, conflict, secret expiry and cancellation ${width}px ${colorScheme} (IPC fixture)`)
 }
}finally{await browser.close()}
