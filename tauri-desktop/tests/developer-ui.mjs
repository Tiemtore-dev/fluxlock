// Actual React/Query bundle. Native IPC is a synthetic fixture, separately tested in Rust/OpenSSH.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
const require=createRequire(import.meta.url)
const {chromium}=require(process.env.FLUXLOCK_PLAYWRIGHT||'playwright')
const browser=await chromium.launch({executablePath:process.env.FLUXLOCK_BROWSER,headless:true})
try {
 for(const width of [390,1280]) {
  const page=await browser.newPage({viewport:{width,height:960}})
  const errors=[];page.on('pageerror',error=>errors.push(error.message))
  await page.addInitScript(()=>{
   const vault={id:'legacy',name:'Developer fixture',schema_version:1,created_at:'fixture'};let token=null
   window.__changes=[];window.__pending=false;window.__developerCalls=[]
   let status={enabled:false,running:false,endpoint:null,error:null,forwarding:false,keys:[],requests:[]}
   window.__TAURI_EVENT_PLUGIN_INTERNALS__={unregisterListener:()=>{}}
   window.__TAURI_INTERNALS__={transformCallback:()=>1,invoke:async(command,args={})=>{
    if(command.startsWith('ssh_agent_'))window.__developerCalls.push(command)
    switch(command) {
     case 'init_local_db':return 'ready'
     case 'list_vaults':return {vaults:[vault],selected_vault_id:vault.id,unlocked_vault_id:token?vault.id:null}
     case 'has_existing_user':return true
     case 'check_login_delay':return 0
     case 'check_biometric':return {available:false,enrolled:false,requires_password:true}
     case 'local_login':token='fixture-token';return {success:true,token,user_id:1,username:'fixture'}
     case 'check_auto_lock':return {locked:!token}
     case 'local_logout':token=null;return
     case 'get_security_status':return {is_readonly:false,active_threats:[]}
     case 'get_isolation_mode':return false
     case 'get_secure_keys':return [{id:1,key_name:'Chosen SSH',key_type:'ssh',algorithm:'ssh-ed25519'},{id:2,key_name:'API excluded',key_type:'api',algorithm:'opaque'}]
     case 'ssh_agent_status':return {...status,requests:window.__pending?[{id:'request-unique',key_id:1,key_name:'Chosen SSH',fingerprint:'SHA256:fixture',bytes:94,sha256:'a'.repeat(64),expires_in_seconds:30,purpose:{type:'git',hash:'sha512'}}]:[]}
     case 'ssh_agent_change':
      window.__changes.push(args)
      if(args.password==='wrong')throw 'Authentification refusée'
      if(args.change.op==='enable')status={...status,enabled:true,running:true,endpoint:'/tmp/fixture-ssh.sock',keys:[{id:1,name:'Chosen SSH',fingerprint:'SHA256:fixture',public_key:'ssh-ed25519 SYNTHETIC-PUBLIC',expires_in_seconds:300,remaining_signatures:1,confirmation_required:!args.change.configuration.without_confirmation,ssh:true,git:true}]}
      if(args.change.op==='stop')status={...status,enabled:false,running:false,endpoint:null,keys:[]}
      if(args.change.op==='decide')window.__pending=false
      return status
     case 'plugin:app|version':return '2.5.0'
     case 'plugin:updater|check':return null
     default:return []
    }
   }}
  })
  await page.goto(`${process.env.FLUXLOCK_TEST_URL||'http://127.0.0.1:4173'}/login`)
  await page.getByLabel('Mot de passe maître',{exact:true}).fill('synthetic master')
  await page.getByRole('button',{name:'Déverrouiller',exact:true}).click()
  await page.getByRole('heading',{name:'Votre coffre',exact:true}).waitFor()
  await page.evaluate(()=>{history.pushState(null,'','/settings');dispatchEvent(new PopStateEvent('popstate'))})
  const section=page.locator('#developer-settings')
  if(process.env.FLUXLOCK_EXPECT_MOBILE==='1') {
   await page.getByRole('heading',{name:'Paramètres',exact:true}).waitFor()
   await page.waitForTimeout(1200)
   assert.equal(await section.count(),0)
   assert.equal(await page.getByText('SSH_AUTH_SOCK',{exact:true}).count(),0)
   assert.deepEqual(await page.evaluate(()=>window.__developerCalls),[])
   assert.deepEqual(errors,[])
   if(process.env.FLUXLOCK_SCREENSHOTS)await page.screenshot({path:`${process.env.FLUXLOCK_SCREENSHOTS}/developer-mobile-${width}.png`,fullPage:true})
   console.log(`PASS Android bundle ${width}px: developer controls absent and no SSH IPC calls, even without an Android bridge (native IPC mocked)`)
   await page.close()
   continue
  }
  await page.getByRole('link',{name:'Développeur',exact:true}).click()
  await section.getByText('Chosen SSH',{exact:true}).waitFor()
  assert.equal(await section.getByText('API excluded',{exact:true}).count(),0)
  const password=section.getByLabel('Mot de passe maître pour activer ou approuver',{exact:true})
  const activate=section.getByRole('button',{name:'Activer les clés choisies',exact:true})
  assert(await activate.isDisabled())
  await section.getByLabel('Chosen SSH',{exact:true}).check()
  await password.fill('wrong');await activate.click()
  await section.getByRole('alert').filter({hasText:'Authentification refusée'}).waitFor()
  assert.equal(await password.inputValue(),'')
  await password.fill('synthetic master');await activate.click()
  await section.getByLabel('SSH_AUTH_SOCK',{exact:true}).waitFor()
  assert.equal(await password.inputValue(),'')
  const config=await page.evaluate(()=>window.__changes.at(-1).change.configuration)
  assert.deepEqual(config,{ids:[1],ttl:300,max_signatures:1,without_confirmation:false,ssh:true,git:false})
  await page.evaluate(()=>window.__pending=true)
  const approve=section.getByRole('button',{name:'Approuver cette signature',exact:true})
  await approve.waitFor();assert(await approve.isDisabled())
  await password.fill('synthetic master');await approve.click()
  await page.waitForFunction(()=>window.__changes.some(c=>c.change.op==='decide'))
  assert.deepEqual(await page.evaluate(()=>window.__changes.find(c=>c.change.op==='decide').change),{op:'decide',id:'request-unique',allow:true})
  await section.getByLabel('Chemin du dépôt Git',{exact:true}).fill('/tmp/selected repo')
  await section.getByLabel('Chemin absolu du programme Git',{exact:true}).fill('/usr/bin/git')
  await section.getByLabel('Chemin absolu de ssh-keygen',{exact:true}).fill('/usr/bin/ssh-keygen')
  await section.getByLabel('Signataire autorisé (adresse ou nom)',{exact:true}).fill('fixture@example.test')
  await password.fill('synthetic master');await section.getByRole('button',{name:'Configurer les signatures de ce dépôt',exact:true}).click()
  await page.waitForFunction(()=>window.__changes.some(c=>c.change.op==='git_configure'))
  const git=await page.evaluate(()=>window.__changes.find(c=>c.change.op==='git_configure').change)
  assert.equal(git.id,1);assert.equal(git.options.repository,'/tmp/selected repo');assert.equal(git.options.valid_days,365)
  const restore=section.getByRole('button',{name:'Restaurer la configuration Git précédente',exact:true})
  await password.fill('synthetic master')
  await section.getByLabel('Chemin absolu du programme Git',{exact:true}).fill('')
  assert(await restore.isDisabled())
  await section.getByLabel('Chemin absolu du programme Git',{exact:true}).fill('/usr/bin/git')
  await restore.click()
  await page.waitForFunction(()=>window.__changes.some(c=>c.change.op==='git_policy'))
  assert.deepEqual(await page.evaluate(()=>window.__changes.find(c=>c.change.op==='git_policy').change),{op:'git_policy',repository:'/tmp/selected repo',git:'/usr/bin/git',revoke:false})
  await section.getByRole('button',{name:'Arrêter l’agent et retirer les autorisations',exact:true}).click()
  await page.waitForFunction(()=>window.__changes.at(-1).change.op==='stop')
  assert.equal(await password.inputValue(),'')
  assert(!(await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage]))).includes('synthetic master'))
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1))
  if(process.env.FLUXLOCK_SCREENSHOTS)await page.screenshot({path:`${process.env.FLUXLOCK_SCREENSHOTS}/developer-${width}.png`,fullPage:true})
  assert.deepEqual(errors,[])
  console.log(`PASS developer UI ${width}px: selected SSH keys, default confirmation, auth failure, cleared password, per-request approval, explicit Git repository and stop (native IPC mocked)`)
  await page.close()
 }
}finally{await browser.close()}
