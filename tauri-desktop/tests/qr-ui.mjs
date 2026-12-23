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
  await page.route('**/*', route => new URL(route.request().url()).origin === new URL(url).origin ? route.continue() : route.abort())
  const errors=[];page.on('pageerror',e=>errors.push(e.message));page.on('dialog',d=>d.accept())
  await page.addInitScript(()=>{
   const vault={id:'legacy',name:'Personnel',schema_version:1,created_at:'fixture'}
   let token=null,enabled=false,resolved=false,join=null,pairDone=false
   window.__calls=[];window.__delayVersion=false;window.__cameraCalls=[];window.__stopped=0;window.__decodeMode='none';window.__cameraMode='ok'
   function stream(){const canvas=document.createElement('canvas');canvas.width=320;canvas.height=240;const context=canvas.getContext('2d');context.fillRect(0,0,320,240);const media=canvas.captureStream(5);const timer=setInterval(()=>context.fillRect(0,0,320,240),100);media.getTracks().forEach(track=>{const stop=track.stop.bind(track);track.stop=()=>{window.__stopped++;clearInterval(timer);stop()}});return media}
   Object.defineProperty(navigator,'mediaDevices',{configurable:true,value:{enumerateDevices:async()=>[{kind:'videoinput',deviceId:'rear',label:'Caméra arrière synthétique'},{kind:'videoinput',deviceId:'front',label:'Caméra avant synthétique'}],getUserMedia:async constraints=>{window.__cameraCalls.push(constraints);if(window.__cameraMode==='late')return new Promise(resolve=>window.__resolveCamera=()=>resolve(stream()));if(window.__cameraMode!=='ok')throw new DOMException('synthetic',window.__cameraMode);return stream()}}})
   window.__syncActivity={running:false,phase:'idle',sent:0,received:0,applied:0,bytes_sent:0,bytes_received:0,elapsed_secs:0,unchanged_secs:0,error:null,recent_success:false}
   window.__TAURI_EVENT_PLUGIN_INTERNALS__={unregisterListener:()=>{}}
   window.__TAURI_INTERNALS__={transformCallback:()=>1,invoke:async(command,args={})=>{
    window.__calls.push([command,command==='qr_decode_frame'?{scanId:args.scanId,width:args.width,height:args.height,operation:args.operation}:args])
    switch(command){
     case 'transfer_start_sync_pairing':return {pairing_id:'qr-offer',wormhole_code:'SYNTHETIC-TEMPORARY-CODE'}
     case 'qr_camera_begin':return 'scan-fixture'
     case 'qr_camera_stop':return
     case 'qr_offer':case 'qr_group_code':return {width:21,dark:Array.from({length:441},(_,i)=>Number(i%3===0)),expires_in:300}
     case 'qr_decode_frame':if(window.__decodeMode==='bad')throw 'QR FluxLock invalide';if(window.__decodeMode!=='valid')return null;return args.operation==='group_join'?{type:'group',group:{group:'22222222-2222-4222-8222-222222222222',}}:{type:'session',ticket:{id:'opaque-ticket',binding:{version:1,session:'session',operation:args.operation,issuer_name:'Pair synthétique',issuer_hash:'a'.repeat(64)},expires_in:300}}
     case 'qr_connect_transfer':return {transfer_id:'receive-fixture',safety_number:'123 456',peer_name:'Pair synthétique',items:[{name:'Donnée synthétique',item_type:'Password',size:1}]}
     case 'qr_join_pairing':return {success:false,pending:true,pairing_id:'pending-pair',safety_number:'123 456',device_name:'Pair synthétique',device_verifying_key:'synthetic-pair-key'}
     case 'transfer_confirm_and_execute':await new Promise(resolve=>window.__finishTransfer=resolve);return true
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
     case 'transfer_get_status':if(args.transferId==='qr-offer')return {state:'WaitingForPeer'};return {state:pairDone?'Completed':'ConfirmingSafetyNumber',safety_number:'123 456',peer_name:'Pair synthétique',peer_verifying_key:'synthetic-pair-key'}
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
  await page.evaluate(()=>{history.pushState(null,'','/transfer?vue=receive');dispatchEvent(new PopStateEvent('popstate'))})
  assert.equal(await page.evaluate(()=>window.__cameraCalls.length),0)
  for(const [mode,message] of [['NotAllowedError','Autorisation caméra refusée'],['NotFoundError','Aucune caméra compatible'],['NotReadableError','Caméra occupée']]){
    await page.evaluate(mode=>window.__cameraMode=mode,mode)
    await page.getByRole('button',{name:'Scanner un QR code',exact:true}).click()
    await page.getByRole('alert').filter({hasText:message}).waitFor()
    await page.getByRole('button',{name:'Annuler et revenir au code manuel',exact:true}).click()
    await page.getByLabel('Code de transfert',{exact:true}).waitFor()
  }
  await page.evaluate(()=>{window.__cameraMode='late'})
  await page.getByRole('button',{name:'Scanner un QR code',exact:true}).click()
  await page.waitForFunction(()=>!!window.__resolveCamera)
  await page.getByRole('button',{name:'Annuler et revenir au code manuel',exact:true}).click()
  // Resolve an old permission only after a new camera session is already live.
  await page.evaluate(()=>{window.__cameraMode='ok';window.__decodeMode='none'})
  await page.getByRole('button',{name:'Scanner un QR code',exact:true}).click()
  await page.getByLabel('Caméra',{exact:true}).waitFor()
  await page.evaluate(()=>window.__resolveCamera())
  await page.waitForFunction(()=>window.__stopped===1)
  assert.ok(await page.evaluate(()=>[...document.querySelectorAll('video')].some(video=>video.srcObject?.getTracks().every(track=>track.readyState==='live'))))
  await page.getByRole('button',{name:'Annuler et revenir au code manuel',exact:true}).click()
  await page.evaluate(()=>{window.__cameraMode='ok';window.__decodeMode='none'})
  await page.getByRole('button',{name:'Scanner un QR code',exact:true}).click()
  await page.getByLabel('Caméra',{exact:true}).waitFor()
  const camerasBefore=await page.evaluate(()=>window.__cameraCalls.length)
  await page.getByLabel('Caméra',{exact:true}).selectOption('front')
  await page.waitForFunction(before=>window.__cameraCalls.length>before,camerasBefore)
  assert.equal(await page.evaluate(()=>window.__cameraCalls.at(-1).video.deviceId.exact),'front')
  const stoppedBefore=await page.evaluate(()=>window.__stopped)
  await page.evaluate(()=>{Object.defineProperty(document,'hidden',{configurable:true,value:true});document.dispatchEvent(new Event('visibilitychange'))})
  await page.waitForFunction(before=>window.__stopped>before,stoppedBefore)
  await page.evaluate(()=>{Object.defineProperty(document,'hidden',{configurable:true,value:false});document.dispatchEvent(new Event('visibilitychange'))})
  await page.getByRole('button',{name:'Annuler et revenir au code manuel',exact:true}).click()
  await page.evaluate(()=>{window.__cameraMode='ok';window.__decodeMode='bad'})
  await page.getByRole('button',{name:'Scanner un QR code',exact:true}).click()
  await page.getByRole('alert').filter({hasText:'QR FluxLock invalide'}).waitFor()
  assert.equal(await page.evaluate(()=>window.__calls.filter(([c])=>c==='qr_connect_transfer').length),0)
  await page.getByRole('button',{name:'Appareils',exact:true}).click()
  await page.waitForFunction(()=>window.__stopped>=3)
  await page.getByText('Rejoindre un autre groupe',{exact:true}).click()
  await page.evaluate(()=>window.__decodeMode='valid')
  const before=await page.evaluate(()=>window.__calls.filter(([c])=>c==='group_action').length)
  await page.getByRole('button',{name:'Scanner l’identifiant du groupe',exact:true}).click()
  await page.getByLabel('Identifiant public du groupe à rejoindre',{exact:true}).waitFor()
  await page.waitForFunction(()=>document.querySelector('input[maxlength="36"]')?.value==='22222222-2222-4222-8222-222222222222')
  assert.equal(await page.getByLabel('Appareil administrateur appairé').inputValue(),'')
  await page.getByLabel('Appareil administrateur appairé').selectOption('fixture-peer')
  assert.equal(await page.evaluate(()=>window.__calls.filter(([c])=>c==='group_action').length),before)
  await page.getByRole('button',{name:'Demander l’adhésion',exact:true}).click()
  const action=await page.evaluate(()=>window.__calls.filter(([c])=>c==='group_action').at(-1)[1].action)
  assert.deepEqual(action,{type:'request_join',group:'22222222-2222-4222-8222-222222222222',peer:'fixture-peer'})
  await page.getByRole('button',{name:'Annuler la demande',exact:true}).click()
  await page.getByRole('button',{name:'Afficher l’identifiant en QR',exact:true}).click()
  await page.getByRole('img',{name:'Identifiant public du groupe en QR'}).waitFor()
  await page.getByRole('button',{name:'Scanner un QR d’appairage',exact:true}).click()
  await page.getByRole('heading',{name:'Comparer le code d’appairage',exact:true}).waitFor()
  assert.equal(await page.getByText('est appairé.',{exact:false}).count(),0)
  await page.getByRole('button',{name:'Refuser l’appairage',exact:true}).click()
  await page.getByRole('button',{name:'Recevoir',exact:true}).click()
  await page.getByRole('button',{name:'Scanner un QR code',exact:true}).click()
  await page.getByRole('heading',{name:'Comparer le code de vérification',exact:true}).waitFor()
  await page.getByRole('list',{name:'Données proposées pour ce transfert'}).waitFor()
  await page.getByText('Donnée synthétique',{exact:true}).waitFor()
  assert.equal(await page.evaluate(()=>window.__calls.filter(([c])=>c==='transfer_confirm_and_execute').length),0)
  await page.getByRole('button',{name:'Confirmer et recevoir',exact:true}).click()
  await page.waitForFunction(()=>!!window.__finishTransfer)
  assert.equal(await page.getByRole('heading',{name:'Données reçues',exact:true}).count(),0)
  await page.evaluate(()=>window.__finishTransfer())
  await page.getByRole('heading',{name:'Données reçues',exact:true}).waitFor()
  await page.getByRole('button',{name:'Appareils',exact:true}).click()
  await page.clock.install()
  await page.getByRole('button',{name:'Créer un code d’appairage',exact:true}).click()
  await page.getByRole('button',{name:'Créer le code d’appairage',exact:true}).click()
  await page.getByRole('img',{name:'QR temporaire FluxLock à scanner sur l’autre appareil'}).waitFor()
  assert.equal(await page.getByText('SYNTHETIC-TEMPORARY-CODE',{exact:true}).count(),0)
  await page.getByRole('button',{name:'Utiliser le code manuel',exact:true}).click()
  await page.getByText('SYNTHETIC-TEMPORARY-CODE',{exact:true}).waitFor()
  await page.clock.fastForward(301000)
  assert.equal(await page.getByText('SYNTHETIC-TEMPORARY-CODE',{exact:true}).count(),0,'manual fallback must expire with the same session')
  const camera=await page.evaluate(()=>window.__cameraCalls)
  assert.ok(camera.every(c=>c.audio===false))
  assert.ok(await page.evaluate(()=>window.__stopped>=6))
  assert.deepEqual(errors,[])
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth+2),false)
  await page.close();console.log(`PASS QR camera refusal/absence/busy/late permission/cancel/screen stop, group input equivalence, pairing and transfer consent ${width}px ${colorScheme} (synthetic camera + IPC)`)
 }
}finally{await browser.close()}
