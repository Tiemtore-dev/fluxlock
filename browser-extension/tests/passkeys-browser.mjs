// Real Chromium WebAuthn + production PasskeyProxy + real native SQLite/crypto.
// Synthetic approval and stdin transport: this is NOT the installed native GUI/Noise acceptance test.
import assert from 'node:assert/strict'
import {createHash,createPublicKey,verify,randomBytes} from 'node:crypto'
import {spawn} from 'node:child_process'
import {createInterface} from 'node:readline'
import {createRequire} from 'node:module'
import {mkdtemp,rm,cp,readFile,writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {fileURLToPath} from 'node:url'
const require=createRequire(import.meta.url)
const {chromium}=require(process.env.FLUXLOCK_PLAYWRIGHT||'playwright')
const native=process.env.FLUXLOCK_PASSKEY_TEST_BINARY
assert.ok(native,'Supply the compiled native test binary')
const child=spawn(native,['passkey_service::tests::synthetic_browser_bridge','--exact','--ignored','--nocapture'],{stdio:['pipe','pipe','inherit']})
const iterator=createInterface({input:child.stdout})[Symbol.asyncIterator]()
let requests=Promise.resolve()
function rpc(message){
  const operation=requests.then(async()=>{
    child.stdin.write(JSON.stringify(message)+'\n')
    for(;;){const {value,done}=await iterator.next();assert.equal(done,false,'Native bridge ended');if(value.startsWith('FLUXLOCK_TEST:')){const result=JSON.parse(value.slice(14));if(!result.ok)throw new Error(result.error);return result.value}}
  })
  requests=operation.catch(()=>{})
  return operation
}
const b64=(b)=>Buffer.from(b).toString('base64url'), bytes=(b)=>Buffer.from(b,'base64url'), hash=(b)=>createHash('sha256').update(b).digest()
// Independent bounded CBOR reader for the fixed standard none-attestation and COSE maps.
function cbor(input){let pos=0;function read(){assert.ok(pos<input.length);const tag=input[pos++],kind=tag>>5,info=tag&31;let len=info;if(info===24)len=input[pos++];else if(info===25){len=input.readUInt16BE(pos);pos+=2}else assert.ok(info<24,'unsupported CBOR length');assert.ok(len<=4096);if(kind===0)return len;if(kind===1)return -1-len;if(kind===2||kind===3){assert.ok(pos+len<=input.length);const data=input.subarray(pos,pos+len);pos+=len;return kind===2?data:data.toString('utf8')}if(kind===5){const map=new Map;for(let i=0;i<len;i++){const key=read();assert.ok(!map.has(key));map.set(key,read())}return map}throw new Error('unsupported CBOR type')};const value=read();assert.equal(pos,input.length);return value}
const origin='http://localhost:7396'
function client(data,type,challenge){const c=JSON.parse(bytes(data).toString());assert.equal(c.type,type);assert.equal(c.challenge,challenge);assert.equal(c.origin,origin);assert.equal(c.crossOrigin,false);return bytes(data)}
function registration(credential,challenge,alg,user){
  assert.equal(credential.type,'public-key');assert.equal(credential.id,credential.rawId)
  client(credential.response.clientDataJSON,'webauthn.create',challenge)
  const att=cbor(bytes(credential.response.attestationObject));assert.equal(att.get('fmt'),'none');assert.equal(att.get('attStmt').size,0)
  const auth=att.get('authData');assert.deepEqual(auth.subarray(0,32),hash('localhost'));assert.equal(auth[32],0x4d);assert.equal(auth.readUInt32BE(33),0);assert.deepEqual(auth.subarray(37,53),Buffer.alloc(16))
  const length=auth.readUInt16BE(53);assert.deepEqual(auth.subarray(55,55+length),bytes(credential.id))
  const cose=cbor(auth.subarray(55+length));assert.equal(cose.get(3),alg)
  const jwk=alg===-7?{kty:'EC',crv:'P-256',x:b64(cose.get(-2)),y:b64(cose.get(-3))}:alg===-8?{kty:'OKP',crv:'Ed25519',x:b64(cose.get(-2))}:{kty:'RSA',n:b64(cose.get(-1)),e:b64(cose.get(-2))}
  assert.equal(cose.get(1),alg===-7?2:alg===-8?1:3);if(alg!==-257)assert.equal(cose.get(-1),alg===-7?1:6)
  const key=createPublicKey({key:jwk,format:'jwk'})
  assert.deepEqual(key.export({format:'der',type:'spki'}),bytes(credential.response.publicKey))
  return {id:credential.id,key,alg,user,counter:0,usedChallenges:new Set()}
}
function assertion(credential,challenge,record,consume=false){
  assert.ok(!record.usedChallenges.has(challenge),'Reused RP challenge')
  assert.equal(credential.id,record.id);assert.equal(credential.rawId,record.id)
  const json=client(credential.response.clientDataJSON,'webauthn.get',challenge)
  const auth=bytes(credential.response.authenticatorData);assert.equal(auth.length,37);assert.deepEqual(auth.subarray(0,32),hash('localhost'));assert.equal(auth[32],0x0d);assert.ok((auth.readUInt32BE(33)===0 && record.counter===0) || auth.readUInt32BE(33)>record.counter)
  assert.equal(credential.response.userHandle,record.user)
  const signature=bytes(credential.response.signature)
  assert.equal(verify(record.alg===-8?null:'sha256',Buffer.concat([auth,hash(json)]),record.key,signature),true)
  if(consume)record.usedChallenges.add(challenge)
  return auth.readUInt32BE(33)
}
const profile=await mkdtemp(tmpdir()+'/fluxlock-passkeys-rp-');let context, worker
let pending,sequence=0,hold=false
async function nativeTransport(message){
  switch(message.op){
    case 'begin_passkey': {
      pending={...message,id:String(++sequence)}
      if(message.mode==='create' && !hold) pending.credential=await rpc({op:'prepare',options_json:message.options_json,origin:message.target.origin})
      if(message.mode==='get')pending.names=await rpc({op:'choices',options_json:message.options_json,origin:message.target.origin})
      return {state:'auth_required',request_id:pending.id}
    }
    case 'status':return !pending?{state:'paired'}:{state:hold?'auth_required':pending.mode==='create'?'passkey_ready':'ready'}
    case 'complete_passkey':return {state:'passkey_once',request_id:pending.id,mode:'create',credential:pending.credential}
    case 'commit_passkey':await rpc({op:'commit'});pending=undefined;return {state:'passkey_committed'}
    case 'list_candidates':return {state:'ready',entries:pending.names.map((username,i)=>({username,handle:(i+1).toString(16).padStart(64,'0')})),total:pending.names.length}
    case 'select_passkey':{const credential=await rpc({op:'get',options_json:pending.options_json,origin:pending.target.origin,username:pending.names[Number.parseInt(message.handle,16)-1]});return {state:'passkey_once',mode:'get',request_id:pending.id,credential}}
    case 'cancel':pending=undefined;await rpc({op:'cancel'});return {state:'cancelled'}
    default:throw new Error('Unsupported native fixture message')
  }
}

const checks=[]
try{
  const source=fileURLToPath(new URL('../dist',import.meta.url)),extension=profile+'/test-extension'
  await cp(source,extension,{recursive:true})
  // Only the native transport and activeTab gesture are simulated. Worker,
  // proxy, form/origin checks and browser WebAuthn implementation remain real.
  const manifest=JSON.parse(await readFile(extension+'/manifest.json','utf8'))
  manifest.host_permissions=['http://localhost/*']
  for (const script of manifest.content_scripts || []) script.matches = manifest.host_permissions.filter(pattern => pattern.startsWith("https:"))
  manifest.content_scripts = (manifest.content_scripts || []).filter(script => script.matches.length)
  await writeFile(extension+'/manifest.json',JSON.stringify(manifest))
  // A page opened as a tab has sender.tab; a real action popup has none.
  // Emulate that UI entry only, preserving the production message guard itself.
  const workerSource=await readFile(extension+'/worker.js','utf8')
  await writeFile(extension+'/worker.js',`const add=chrome.runtime.onMessage.addListener.bind(chrome.runtime.onMessage);chrome.runtime.onMessage.addListener=(fn)=>add((m,s,r)=>fn(m,s.url===chrome.runtime.getURL('popup.html')?{...s,tab:undefined}:s,r));\n`+workerSource.replace("catch { await failure() }", "catch (error) { globalThis.fixtureFailure = String(error); await failure() }"))

  await writeFile(extension+'/channel.js',`export class Channel {
    async open(){this.welcome={state:'connected'};this.fingerprint='synthetic test transport'}
    close(){} async rememberPeer(){}
    async request(message){const r=await chrome.runtime.sendMessage({testNativeTransport:message});if(r.error)throw new Error(r.error);return r}
  }`)
  context=await chromium.launchPersistentContext(profile+'/browser',{headless:true,executablePath:process.env.FLUXLOCK_BROWSER_EXECUTABLE,args:[`--disable-extensions-except=${extension}`,`--load-extension=${extension}`]})
  worker=context.serviceWorkers()[0]||await context.waitForEvent('serviceworker')
  const control=await context.newPage();await control.goto(worker.url().replace(/worker.js$/,'popup.html'))
  await control.exposeBinding('nativeBridge',(_source,message)=>nativeTransport(message))
  await control.evaluate(()=>{
    chrome.runtime.onMessage.addListener((m,_sender,respond)=>{
      if(!m.testNativeTransport)return false
      nativeBridge(m.testNativeTransport).then(respond,e=>respond({error:String(e)}));return true
    })
  })
  const arm=async()=>{const result=await control.evaluate(()=>chrome.runtime.sendMessage({op:'start_passkey'}));assert.equal(result.ok,true,JSON.stringify(result));assert.equal(result.state,'passkey_armed')}
  const waitState=async(state)=>control.waitForFunction(async(state)=>(await chrome.runtime.sendMessage({op:'status'})).state===state,state)
  const rp=await context.newPage();await rp.route('http://localhost:*/**',r=>r.fulfill({contentType:'text/html',body:'<!doctype html><title>Synthetic independent RP</title><button>WebAuthn</button>'}));await rp.goto(origin)
  const records=[]
  for(const [alg,name] of [[-7,'alice'],[-8,'bob'],[-257,'charlie']]){
    const challenge=b64(randomBytes(32)),user=b64(Buffer.from([0,255,17,0,alg===-7?1:alg===-8?2:3]))
    await rp.bringToFront();await arm()
    const credential=await rp.evaluate(async({challenge,user,alg,name})=>(await navigator.credentials.create({publicKey:PublicKeyCredential.parseCreationOptionsFromJSON({challenge,rp:{id:'localhost',name:'Independent RP'},user:{id:user,name,displayName:name},pubKeyCredParams:[{type:'public-key',alg}],authenticatorSelection:{residentKey:'required',userVerification:'required'},attestation:'none',extensions:{credProps:true},timeout:15000})})).toJSON(),{challenge,user,alg,name})
    const record=registration(credential,challenge,alg,user);records.push(record)
    await waitState('passkey_created')
    assert.equal((await rpc({op:'stats'})).count,records.length)
    assert.equal(credential.clientExtensionResults.credProps.rk,true)
    checks.push(`${alg}: real navigator.credentials.create, COSE/SPKI/none/UP/UV/BE/BS verified`)
    for(const mutation of ['challenge','origin']){const bad=structuredClone(credential),json=JSON.parse(bytes(bad.response.clientDataJSON));json[mutation]='https://evil.test';bad.response.clientDataJSON=b64(JSON.stringify(json));assert.throws(()=>registration(bad,challenge,alg,user))}
  }
  for(let i=0;i<records.length;i++){
    const record=records[i],challenge=b64(randomBytes(32))
    await rp.bringToFront();await arm()
    const result=rp.evaluate(async({challenge,id})=>(await navigator.credentials.get({publicKey:PublicKeyCredential.parseRequestOptionsFromJSON({challenge,rpId:'localhost',allowCredentials:[{type:'public-key',id}],userVerification:'required',timeout:15000})})).toJSON(),{challenge,id:record.id}).then(value=>({value}),error=>({error:String(error)}))
    let view
    for(let attempt=0;attempt<100;attempt++) {
      view=await control.evaluate(()=>chrome.runtime.sendMessage({op:'status'}))
      if(!view.ok||['ready','passkey_authenticated','error','expired','empty'].includes(view.state))break
      await new Promise(resolve=>setTimeout(resolve,80))
    }
    assert.ok(view?.ok, JSON.stringify(view))
    if(view.state==='ready') {
      const selection=await control.evaluate(()=>chrome.runtime.sendMessage({op:'fill',handle:'1'.padStart(64,'0')}))
      assert.equal(selection.ok,true,JSON.stringify(selection))
    } else assert.equal(view.state,'passkey_authenticated',JSON.stringify(view))
    const outcome=await result
    assert.ok(outcome.value,outcome.error)
    const credential=outcome.value
    const next=assertion(credential,challenge,record)
    for(const mutation of ['signature','authenticatorData','clientDataJSON','userHandle']){const bad=structuredClone(credential);const data=bytes(bad.response[mutation]);data[0]^=1;bad.response[mutation]=b64(data);assert.throws(()=>assertion(bad,challenge,record))}
    record.counter=assertion(credential,challenge,record,true);assert.throws(()=>assertion(credential,challenge,record),'Used RP challenge replay rejected')
    assert.equal(next,0,'Multi-device key deliberately has no synchronized signature counter')
    checks.push(`${record.alg}: real navigator.credentials.get, independent OpenSSL signature, zero multi-device counter, opaque handle, tampering and consumed challenge replay verified`)
    await waitState('passkey_authenticated')
  }
  await rp.bringToFront();await arm()
  const unsupported=await rp.evaluate(async()=>{try{await navigator.credentials.create({publicKey:{challenge:crypto.getRandomValues(new Uint8Array(32)),rp:{id:'localhost',name:'RP'},user:{id:new Uint8Array([1]),name:'a',displayName:'A'},pubKeyCredParams:[{type:'public-key',alg:-999}],timeout:3000}});return 'unexpected'}catch(e){return e.name}})
  assert.equal(unsupported,'NotSupportedError');await control.evaluate(()=>chrome.runtime.sendMessage({op:'cancel'}));checks.push('Unsupported algorithm rejected by browser API; no enrollment')
  await rp.bringToFront();await arm()
  const foreign=await context.newPage();await foreign.route('http://localhost:7397/**',r=>r.fulfill({contentType:'text/html',body:'<!doctype html><title>Foreign origin</title>'}));await foreign.goto('http://localhost:7397')
  const refusal=await foreign.evaluate(async()=>{try{await navigator.credentials.get({publicKey:{challenge:crypto.getRandomValues(new Uint8Array(32)),rpId:'localhost',timeout:3000}});return 'unexpected'}catch(e){return e.name}})
  assert.equal(refusal,'SecurityError');await foreign.close();await control.evaluate(()=>chrome.runtime.sendMessage({op:'cancel'}))
  checks.push('Different browser-supplied origin rejected before native ceremony')
  hold=true;await rp.bringToFront();await arm()
  await rp.evaluate(()=>{window.abort=new AbortController();window.abortResult=navigator.credentials.get({publicKey:{challenge:crypto.getRandomValues(new Uint8Array(32)),rpId:'localhost',timeout:15000},signal:abort.signal}).then(()=> 'unexpected',e=>e.name)})
  await waitState('auth_required')
  await rp.evaluate(()=>abort.abort());assert.equal(await rp.evaluate(()=>abortResult),'AbortError')
  await waitState('expired');assert.equal((await rpc({op:'stats'})).count,3);checks.push('AbortSignal cancels real browser request without new stored credential')
  assert.equal((await control.evaluate(()=>chrome.runtime.sendMessage({op:'status'}))).state,'expired')
  console.log(JSON.stringify({browser:context.browser()?.version(),scope:'Real WebAuthn API and native crypto/SQLite; simulated native approval/transport activeTab gesture and popup sender metadata; production worker body/proxy unchanged',checks},null,2))
}catch(error){console.error('Synthetic harness worker failure:',await worker?.evaluate(()=>globalThis.fixtureFailure).catch(()=>undefined));throw error}finally{await context?.close();child.stdin.end();await rm(profile,{recursive:true,force:true})}
