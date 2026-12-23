// Actual Chromium MAIN/ISOLATED scripts, document identity and toolbar popup.
// The native protocol replies below are synthetic. No vault or real secret is used.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdtemp, rm, cp, readFile, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { fileURLToPath } from 'node:url'
import { toolbarPopup } from './popup-driver.mjs'
const require = createRequire(import.meta.url)
const { chromium } = require(process.env.FLUXLOCK_PLAYWRIGHT || 'playwright')
const profile = await mkdtemp(tmpdir() + '/fluxlock-auto-passkey-')
const origin = 'https://xn--bcher-kva.de'
let context
try {
  const extension = profile + '/extension'
  await cp(fileURLToPath(new URL('../dist', import.meta.url)), extension, { recursive: true })
  // The only mocked decisions are native availability, authorization and payload.
  const identity = await readFile(extension + '/identity.js', 'utf8')
  await writeFile(extension + '/identity.js', identity.replace('export async function passkeyHints()', 'async function realHints()') +
    '\nexport async function passkeyHints(){return {rps:["xn--bcher-kva.de"],expires:Date.now()+60000}}\n')
  await writeFile(extension + '/channel.js', `
  export class Channel {
    async open(connectOnly=false) { this.welcome={state:'connected',capabilities:['page_passkey_v1']}; globalThis.opens.push(connectOnly) }
    close() {}
    async request(m) {
      globalThis.calls.push(m.op)
      if (m.op==='passkey_availability') return {state:'passkey_availability',available:m.target.origin==='https://xn--bcher-kva.de'}
      if (m.op==='begin_passkey') {if (!m.page) throw Error('Expected page request'); globalThis.mode=m.mode;return {state:'auth_required',request_id:'test'}}
      if (m.op==='status') return {state:globalThis.auth?(globalThis.mode==='create'?'passkey_ready':'ready'):'auth_required'}
      const credential={id:'AQID',rawId:'AQID',type:'public-key',response:{clientDataJSON:'AQID',authenticatorData:'AQID',signature:'AQID',userHandle:'AQID',attestationObject:'AQID',publicKey:'AQID',publicKeyAlgorithm:-7,transports:['internal']}}
      if (m.op==='list_candidates') return {state:'ready',entries:[{username:'Synthetic account',handle:'1'.repeat(64)}],total:1}
      if (m.op==='select_passkey') {if(!globalThis.auth)throw Error('No auth');return {state:'passkey_once',request_id:'test',mode:'get',credential}}
      if (m.op==='complete_passkey') {if(!globalThis.auth)throw Error('No auth');return {state:'passkey_once',request_id:'test',mode:'create',credential}}
      if (m.op==='commit_passkey') return {state:'passkey_committed'}
      if (m.op==='cancel') return {state:'cancelled'}
      throw Error(m.op)
    }
  }
  globalThis.calls=[];globalThis.opens=[];globalThis.auth=false;
  `)
  context = await chromium.launchPersistentContext(profile+'/browser', {
    headless:true, executablePath:process.env.FLUXLOCK_BROWSER_EXECUTABLE,
    args:[`--disable-extensions-except=${extension}`,`--load-extension=${extension}`],
  })
  const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker')
  const page = await context.newPage()
  await page.route('https://**/*', r => r.fulfill({contentType:'text/html',body:'<!doctype html><title>Controlled RP</title><input autocomplete="username webauthn">'}))
  await page.goto(origin)
  await page.bringToFront()
  // No popup has been opened or Passkey button clicked before this call.
  const ceremony = page.evaluate(async () => {
    const c = await navigator.credentials.get({publicKey:{challenge:new Uint8Array(32).fill(23),rpId:'bücher.de',userVerification:'required',timeout:20000}})
    return {id:c.id,bytes:[...new Uint8Array(c.response.signature)],isPublicKey:c instanceof PublicKeyCredential}
  }).then(value=>({value}),error=>({error:String(error)}))
  for (let i=0;i<100;i++) {
    if ((await worker.evaluate(()=>chrome.runtime.getContexts({contextTypes:['POPUP']}))).length) break
    await page.waitForTimeout(50)
  }
  assert.equal((await worker.evaluate(()=>chrome.runtime.getContexts({contextTypes:['POPUP']}))).length,1,JSON.stringify(await worker.evaluate(()=>({calls:globalThis.calls,opens:globalThis.opens}))))
  assert.deepEqual(await worker.evaluate(()=>globalThis.calls),['passkey_availability'])
  const popup = await toolbarPopup(context,worker,page,true)
  assert.equal((await popup.call({op:'status'})).state,'passkey_offer')
  assert.equal((await popup.call({op:'accept_passkey_offer',biometric:false})).state,'auth_required')
  assert.equal((await popup.call({op:'status'})).state,'auth_required')
  assert.ok(!(await worker.evaluate(()=>globalThis.calls)).includes('select_passkey'))
  await worker.evaluate(()=>{globalThis.auth=true})
  const result=await ceremony
  assert.deepEqual(result,{value:{id:'AQID',bytes:[1,2,3],isPublicKey:true}})
  console.log('AUTO_GET_IDNA_KNOWN_RP_POPUP_WITHOUT_MANUAL_ARM_AND_AUTH_REQUIRED')
  // A new document, same verified RP: creation is staged and committed
  // before the page receives its public credential.
  await page.bringToFront();await page.goto(origin+'/create');await page.waitForTimeout(2100)
  await worker.evaluate(()=>{globalThis.auth=false;globalThis.calls=[]})
  const creation=page.evaluate(async()=>{
    const credential=await navigator.credentials.create({publicKey:{challenge:new Uint8Array(32).fill(7),rp:{id:'bücher.de',name:'Synthetic RP'},user:{id:new Uint8Array([1,2,3]),name:'synthetic',displayName:'Synthetic'},pubKeyCredParams:[{type:'public-key',alg:-7}],timeout:20000}})
    return {id:credential.id,attestation:[...new Uint8Array(credential.response.attestationObject)]}
  }).then(value=>({value}),error=>({error:String(error)}))
  for(let i=0;i<100;i++){
    if((await worker.evaluate(()=>globalThis.calls)).includes('passkey_availability'))break
    await page.waitForTimeout(50)
  }
  await page.waitForTimeout(250)
  const creating=await toolbarPopup(context,worker,page,true)
  assert.equal((await creating.call({op:'status'})).passkeyMode,'create')
  assert.equal((await creating.call({op:'accept_passkey_offer',biometric:false})).state,'auth_required')
  await worker.evaluate(()=>{globalThis.auth=true})
  assert.deepEqual(await creation,{value:{id:'AQID',attestation:[1,2,3]}})
  const ordered=await worker.evaluate(()=>globalThis.calls)
  assert.ok(ordered.indexOf('complete_passkey')>=0 && ordered.indexOf('commit_passkey')>ordered.indexOf('complete_passkey'))
  console.log('AUTO_CREATE_COMMITS_BEFORE_PUBLIC_RESPONSE')

  // Conditional mediation only sets a badge: the native suggestion is left
  // running until FluxLock is selected explicitly.
  await page.bringToFront();await page.goto(origin+'/conditional');await page.waitForTimeout(2100)
  await worker.evaluate(()=>{globalThis.auth=false;globalThis.calls=[]})
  const conditional=page.evaluate(async()=>{
    const credential=await navigator.credentials.get({mediation:'conditional',publicKey:{challenge:new Uint8Array(32).fill(8),rpId:'xn--bcher-kva.de',timeout:20000}})
    return credential?.id
  }).then(value=>({value}),error=>({error:String(error)}))
  for(let i=0;i<100;i++){
    const badge=await worker.evaluate(async(url)=>{const tab=(await chrome.tabs.query({active:true})).find(item=>item.url===url);return tab ? chrome.action.getBadgeText({tabId:tab.id}) : ''},page.url())
    if(badge==='P')break
    await page.waitForTimeout(50)
  }
  assert.ok((await worker.evaluate(()=>globalThis.calls)).includes('passkey_availability'))
  assert.ok(!(await worker.evaluate(()=>globalThis.calls)).includes('begin_passkey'))
  const suggestion=await toolbarPopup(context,worker,page)
  assert.equal((await suggestion.call({op:'status'})).state,'passkey_offer')
  assert.equal((await suggestion.call({op:'accept_passkey_offer',biometric:false})).state,'auth_required')
  await worker.evaluate(()=>{globalThis.auth=true})
  assert.deepEqual(await conditional,{value:'AQID'})
  console.log('CONDITIONAL_BADGE_SELECTION_AUTHENTICATES_WITHOUT_AUTOMATIC_DIALOG')
  // Simulate a foreign RP given by a lookalike page. The page must not prompt FluxLock.
  await page.goto('https://xn--bcher-kva.de.evil.test')
  await page.bringToFront()
  await worker.evaluate(()=>{globalThis.calls=[];globalThis.opens=[]})
  const refused = await page.evaluate(async()=>{
    try {await navigator.credentials.get({publicKey:{challenge:new Uint8Array(32).fill(23),rpId:'xn--bcher-kva.de',timeout:1000}}); return false}
    catch {return true}
  })
  assert.equal(refused,true)
  assert.deepEqual(await worker.evaluate(()=>globalThis.calls),[])
  assert.deepEqual(await worker.evaluate(()=>globalThis.opens),[])
  console.log('FOREIGN_RP_REJECTED_WITHOUT_NATIVE_FLUXLOCK_CONTACT')
  console.log('SUCCESS')
} finally { await context?.close(); await rm(profile,{recursive:true,force:true}) }
