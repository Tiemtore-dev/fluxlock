// Real React/Query UI; only native IPC/event delivery is a synthetic fixture.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
const require=createRequire(import.meta.url)
const {chromium}=require(process.env.FLUXLOCK_PLAYWRIGHT||'playwright')
const browser=await chromium.launch({executablePath:process.env.FLUXLOCK_BROWSER,headless:true})
try {
 for(const width of [390,1280]) {
  const page=await browser.newPage({viewport:{width,height:960}})
  const errors=[];page.on('pageerror',e=>errors.push(e.message))
  await page.addInitScript(()=>{
   const vault={id:'legacy',name:'Fixture CLI',schema_version:1,created_at:'fixture'}
   const callbacks=new Map(),events=new Map();let id=0,token=null
   window.__title='Avant CLI';window.__lists=0
   window.__emitCLI=payload=>{for(const callback of events.get('fluxlock-cli-change')||[])callbacks.get(callback)?.({event:'fluxlock-cli-change',id:callback,payload})}
   window.__TAURI_EVENT_PLUGIN_INTERNALS__={unregisterListener:(event,handler)=>events.set(event,(events.get(event)||[]).filter(v=>v!==handler))}
   window.__TAURI_INTERNALS__={transformCallback:callback=>{callbacks.set(++id,callback);return id},invoke:async(command,args={})=>{
    switch(command) {
     case 'plugin:event|listen':events.set(args.event,[...(events.get(args.event)||[]),args.handler]);return args.handler
     case 'plugin:event|unlisten':return
     case 'init_local_db':return 'ready'
     case 'list_vaults':return {vaults:[vault],selected_vault_id:vault.id,unlocked_vault_id:token?vault.id:null}
     case 'has_existing_user':return true
     case 'check_login_delay':return 0
     case 'check_biometric':return {available:false,enrolled:false,requires_password:true}
     case 'local_login':token='fixture-session';return {success:true,token,user_id:1,username:'fixture'}
     case 'local_logout':token=null;return
     case 'check_auto_lock':return {locked:!token}
     case 'get_security_status':return {is_readonly:false,active_threats:[]}
     case 'get_passwords':window.__lists++;return [{id:1,user_id:1,title:window.__title,username:'fixture',password:'v2:fixture',created_at:'fixture',has_totp:false}]
     case 'decrypt_password':return 'SYNTHETIC-CLI-UI-SECRET'
     case 'get_isolation_mode':return false
     case 'plugin:app|version':return '2.5.0'
     case 'plugin:updater|check':return null
     default:return []
    }
   }}
  })
  await page.goto(`${process.env.FLUXLOCK_TEST_URL||'http://127.0.0.1:5173'}/login`)
  await page.getByLabel('Mot de passe maître',{exact:true}).fill('synthetic password')
  await page.getByRole('button',{name:'Déverrouiller',exact:true}).click()
  await page.getByRole('heading',{name:'Votre coffre',exact:true}).waitFor()
  await page.evaluate(()=>{history.pushState(null,'','/passwords');dispatchEvent(new PopStateEvent('popstate'))})
  await page.getByText('Avant CLI',{exact:true}).waitFor()
  const before=await page.evaluate(()=>window.__lists)
  await page.evaluate(()=>{window.__title='Après CLI';window.__emitCLI('changed')})
  await page.getByText('Après CLI',{exact:true}).waitFor()
  assert((await page.evaluate(()=>window.__lists))>before)
  await page.getByTitle('Révéler',{exact:true}).click()
  await page.getByText('SYNTHETIC-CLI-UI-SECRET',{exact:true}).waitFor()
  await page.evaluate(()=>window.__emitCLI('locked'))
  await page.getByRole('button',{name:'Déverrouiller',exact:true}).waitFor()
  assert(!(await page.locator('body').innerText()).includes('SYNTHETIC-CLI-UI-SECRET'))
  assert.deepEqual(errors,[])
  console.log(`PASS CLI notification: list refresh and revealed secret unmount at ${width}px (IPC/event mocked)`)
  await page.close()
 }
} finally {await browser.close()}
