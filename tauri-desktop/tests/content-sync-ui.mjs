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
   let token=null,enabled=false,resolved=false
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
     case 'content_sync_status':return {space:'11111111-1111-4111-8111-111111111111',peers:enabled?[{key:'fixture-peer',last_success:null,last_error:'L’autre appareil doit autoriser le contenu'}]:[],versions:10001,unprepared:0,pending:0,receiving:0,conflicts:resolved?0:1}
     case 'content_sync_activity':return {...window.__syncActivity}
     case 'trigger_content_sync':window.__syncActivity={...window.__syncActivity,running:true,phase:'searching',error:null};return
     case 'configure_content_peer':if(args.group==='bad')throw 'Identifiant de groupe invalide';enabled=args.enabled;return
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
  await page.getByText(/10001 versions conservées/).waitFor()
  await capture('sync-conflicts')
  const group=page.getByLabel(/Groupe de votre autre appareil/)
  await group.fill('bad');await page.getByRole('button',{name:'Autoriser le contenu',exact:true}).click()
  await page.getByText('Identifiant de groupe invalide',{exact:true}).waitFor()
  await group.fill('11111111-1111-4111-8111-111111111111');await page.getByRole('button',{name:'Autoriser le contenu',exact:true}).click()
  await page.getByRole('button',{name:'Désactiver le contenu',exact:true}).waitFor()
  const context=await page.evaluate(()=>window.__calls.find(([c])=>c==='configure_content_peer')[1].context)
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
  const chosen=await page.evaluate(()=>window.__calls.find(([c])=>c==='resolve_sync_conflict')[1].chosen)
  assert.equal(chosen,'b');assert.deepEqual(errors,[])
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth+2),false)
  await page.close();console.log(`PASS content consent, live ring/counters, retry/errors, shell navigation, conflict, secret expiry and cancellation ${width}px ${colorScheme} (IPC fixture)`)
 }
}finally{await browser.close()}
