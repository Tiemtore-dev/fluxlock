// Real Chromium extension, field click, trusted popup, no production vault.
// Native authorization/credential replies are synthetic. IndexedDB is real.
import assert from 'node:assert/strict'
import {createRequire} from 'node:module'
import {mkdtemp,rm,cp,readFile,writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {fileURLToPath} from 'node:url'
import {toolbarPopup} from './popup-driver.mjs'
const require=createRequire(import.meta.url)
const {chromium}=require(process.env.FLUXLOCK_PLAYWRIGHT||'playwright')
const profile=await mkdtemp(tmpdir()+'/fluxlock-focus-')
const origin='https://xn--bcher-kva.de'
let context
try {
  const extension=profile+'/extension'
  await cp(fileURLToPath(new URL('../dist',import.meta.url)),extension,{recursive:true})
  const source=await readFile(extension+'/worker.js','utf8')
  await writeFile(extension+'/worker.js',source+`\nimport {identity,pinPeer} from './identity.js'; globalThis.seedHints=async()=>{const local=await identity();local.privateKey.fill(0);await pinPeer('a'.repeat(64));await rememberLoginHints([{origin:'${origin}',handle:'8'.repeat(64),label:'sy•••ic@example.test',has_totp:true}])};\n`)
  await writeFile(extension+'/channel.js',`
    export class Channel {
      async open(){this.welcome={state:'connected',capabilities:['login_hints_v1','totp_v1','biometric_v1','form_mapping_v1'],biometric_available:true};globalThis.opens++}
      close(){}
      async request(m){
        globalThis.calls.push(m.op)
        switch(m.op){
          case 'begin_fill': if(m.entry_hint!=='8'.repeat(64))throw Error('Unbound preselection');globalThis.mode='login';return {state:'auth_required',request_id:'request'}
          case 'begin_totp_fill':globalThis.mode='totp';return {state:'auth_required',request_id:'request'}
          case 'status':return {state:globalThis.auth?'ready':'auth_required'}
          case 'list_candidates':case 'list_totp_candidates':return {state:'ready',entries:[{handle:'1'.repeat(64),username:'synthetic@example.test'}],total:1}
          case 'select_and_fill':if(!globalThis.auth)throw Error('No auth');return {state:'fill_once',request_id:'request',username:'synthetic@example.test',password:'SYNTHETIC_FOCUS'}
          case 'select_and_fill_totp':if(!globalThis.auth)throw Error('No auth');return {state:'fill_totp_once',code:'654321'}
          case 'cancel':return {state:'cancelled'}
          default:throw Error(m.op)
        }
      }
    }
    globalThis.opens=0;globalThis.calls=[];globalThis.auth=false;
  `)
  context=await chromium.launchPersistentContext(profile+'/browser',{headless:true,executablePath:process.env.FLUXLOCK_BROWSER_EXECUTABLE,args:[`--disable-extensions-except=${extension}`,`--load-extension=${extension}`]})
  const page=await context.newPage()
  let html='<form method="post" onsubmit="event.preventDefault()"><input type="email" autocomplete="username"><input type="password" autocomplete="current-password"><button>Connexion</button></form>'
  await page.route('https://**/*',r=>r.fulfill({contentType:'text/html',body:html}))
  const autoPopup=async()=>{for(let i=0;i<100;i++){if((await worker.evaluate(()=>chrome.runtime.getContexts({contextTypes:['POPUP']}))).length)return;await page.waitForTimeout(50)}throw Error('No automatic popup')}
  await page.goto(origin)
  const worker=context.serviceWorkers()[0]||await context.waitForEvent('serviceworker')
  await worker.evaluate(()=>globalThis.seedHints())
  await page.reload();await page.bringToFront();await page.waitForTimeout(150)
  await page.locator('[type=password]').click()
  await autoPopup()
  assert.equal(await worker.evaluate(()=>globalThis.opens),0)
  assert.equal(await page.locator('[type=password]').inputValue(),'')
  let popup=await toolbarPopup(context,worker,page,true)
  const offer=await popup.call({op:'status'})
  assert.equal(offer.state,'login_offer');assert.equal(offer.entries[0].username,'sy•••ic@example.test')
  const authorization = await popup.call({op:'accept_login_offer',handle:offer.entries[0].handle})
  assert.equal(authorization.state,'auth_required',JSON.stringify(authorization))
  assert.equal(await page.locator('[type=password]').inputValue(),'')
  await worker.evaluate(()=>{globalThis.auth=true})
  for(let i=0;i<60;i++){if(await page.locator('[type=password]').inputValue()==='SYNTHETIC_FOCUS')break;await page.waitForTimeout(50)}
  assert.equal(await page.locator('[type=password]').inputValue(),'SYNTHETIC_FOCUS')
  assert.equal(await page.locator('[type=email]').inputValue(),'synthetic@example.test')
  console.log('FIELD_CLICK_MASKED_CHOICE_THEN_AUTH_EXACT_IDNA_FILL')
  // Independently loaded same-origin OTP, without prior login in this document.
  html='<input autocomplete="one-time-code" name="totp">'
  await page.bringToFront();await page.goto(origin+'/otp');await worker.evaluate(()=>{globalThis.auth=false})
  for(let i=0;i<100;i++){
    const badge=await worker.evaluate(async(url)=>{const tab=(await chrome.tabs.query({active:true})).find(item=>item.url===url);return tab ? chrome.action.getBadgeText({tabId:tab.id}) : ''},page.url())
    if(badge==='2FA')break
    await page.waitForTimeout(50)
  }
  await autoPopup()
  popup=await toolbarPopup(context,worker,page,true)
  const otp=await popup.call({op:'status'})
  assert.ok(otp.totpContinuity,JSON.stringify(otp))
  assert.equal(await page.locator('input').inputValue(),'')
  assert.equal((await popup.call({op:'fill_totp_continuity'})).state,'auth_required')
  await worker.evaluate(()=>{globalThis.auth=true})
  for(let i=0;i<60;i++){if(await page.locator('input').inputValue()==='654321')break;await page.waitForTimeout(50)}
  assert.equal(await page.locator('input').inputValue(),'654321')
  console.log('KNOWN_SITE_OTP_AUTOMATIC_FRESH_AUTH')
  // A new origin is eligible only for a submission-related save proposal,
  // never the previous site's password accounts. No manual origin opt-in.
  html='<form method="post" onsubmit="event.preventDefault()"><input type="email" autocomplete="username" name="username"><input type="password" autocomplete="current-password" name="password"><button>Connexion</button></form>'
  await page.bringToFront();await page.goto('https://xn--bcher-kva.de.evil.test')
  const before=await worker.evaluate(()=>globalThis.opens)
  await page.locator('[name=username]').fill('new@example.test')
  await page.locator('[name=password]').pressSequentially('SYNTHETIC_SAVE_NEW_SITE')
  await page.locator('button').click()
  for(let i=0;i<100;i++){
    if(await worker.evaluate(async()=>Object.keys(await chrome.storage.session.get(null)).some(key=>key.startsWith('fluxlock-capture:'))))break
    await page.waitForTimeout(50)
  }
  await autoPopup()
  popup=await toolbarPopup(context,worker,page,true)
  const save=await popup.call({op:'status'})
  assert.ok(save.pendingSave);assert.equal(save.pendingSave.origin,'https://xn--bcher-kva.de.evil.test')
  assert.equal(await worker.evaluate(()=>globalThis.opens),before)
  const stored=await worker.evaluate(()=>chrome.storage.session.get(null))
  assert.ok(!JSON.stringify(stored).includes('SYNTHETIC_SAVE_NEW_SITE'))
  console.log('NEW_SITE_SUBMISSION_AUTOMATIC_ENCRYPTED_PROPOSAL_WITHOUT_NATIVE_AUTH_OR_FILL')
  console.log('SUCCESS')
}finally{await context?.close();await rm(profile,{recursive:true,force:true})}
