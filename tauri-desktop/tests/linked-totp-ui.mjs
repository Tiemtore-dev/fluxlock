// Linked TOTP lengths must match the native 6..8 digit contract.
import assert from 'node:assert/strict'
import {createRequire} from 'node:module'
const require=createRequire(import.meta.url)
const {chromium}=require(process.env.FLUXLOCK_PLAYWRIGHT||'playwright')
const browser=await chromium.launch({executablePath:process.env.FLUXLOCK_BROWSER,headless:true})
try {
 const page=await browser.newPage({viewport:{width:390,height:960}})
 await page.addInitScript(()=>{
  const vault={id:'legacy',name:'Linked fixture',schema_version:1,created_at:'fixture'};let token=null
  window.__copied=[];window.__digits=7
  Object.defineProperty(navigator,'clipboard',{value:{writeText:async text=>window.__copied.push(text),readText:async()=>''}})
  window.__TAURI_EVENT_PLUGIN_INTERNALS__={unregisterListener:()=>{}}
  window.__TAURI_INTERNALS__={transformCallback:()=>1,invoke:async(command)=>{
   switch(command){
    case 'init_local_db':return 'ready'
    case 'list_vaults':return {vaults:[vault],selected_vault_id:vault.id,unlocked_vault_id:token?vault.id:null}
    case 'has_existing_user':return true
    case 'check_login_delay':return 0
    case 'check_biometric':return {available:false,enrolled:false,requires_password:true}
    case 'local_login':token='fixture';return {success:true,token,user_id:1,username:'fixture'}
    case 'check_auto_lock':return {locked:!token}
    case 'get_security_status':return {is_readonly:false,active_threats:[]}
    case 'get_passwords':return [{id:1,user_id:1,title:'Linked TOTP',password:'v2:fixture',has_totp:true,created_at:'fixture'}]
    case 'generate_password_totp':return {code:'1'.repeat(window.__digits),period:60,digits:window.__digits,valid_until_unix:Math.floor(Date.now()/1000)+60,remaining_seconds:60,algorithm:'SHA1'}
    case 'plugin:updater|check':return null
    case 'plugin:app|version':return '2.5.0'
    default:return []
   }
  }}
 })
 await page.goto(`${process.env.FLUXLOCK_TEST_URL||'http://127.0.0.1:4173'}/login`)
 await page.getByLabel('Mot de passe maître',{exact:true}).fill('synthetic master')
 await page.getByRole('button',{name:'Déverrouiller',exact:true}).click()
 await page.getByRole('heading',{name:'Votre coffre',exact:true}).waitFor()
 await page.evaluate(()=>{history.pushState(null,'','/passwords');dispatchEvent(new PopStateEvent('popstate'))})
 await page.getByRole('button',{name:'Code 2FA',exact:true}).click()
 await page.getByRole('button',{name:/1111111 \(/}).waitFor({timeout:3000})
 assert.deepEqual(await page.evaluate(()=>window.__copied),['1111111'])
 await page.evaluate(()=>{history.pushState(null,'','/');dispatchEvent(new PopStateEvent('popstate'))})
 await page.getByRole('heading',{name:'Votre coffre',exact:true}).waitFor()
 await page.evaluate(()=>{window.__digits=9;history.pushState(null,'','/passwords');dispatchEvent(new PopStateEvent('popstate'))})
 await page.getByRole('button',{name:'Code 2FA',exact:true}).click()
 await page.getByText('Le code 2FA reçu est expiré ou invalide. Réessayez.',{exact:true}).waitFor()
 assert.deepEqual(await page.evaluate(()=>window.__copied),['1111111'])
 console.log('PASS linked TOTP: valid native 7-digit code displayed/copied; invalid 9-digit code rejected (IPC mocked)')
}finally{await browser.close()}
