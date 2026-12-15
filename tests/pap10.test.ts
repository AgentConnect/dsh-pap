import test from 'node:test';
import {fixture as productFixture} from './helpers/product-fixture.js';
import assert from 'node:assert/strict';
import {mkdtemp,readFile,readdir,rm,stat,writeFile} from 'node:fs/promises';
import {execFileSync} from 'node:child_process';
import https from 'node:https';
import lockfile from 'proper-lockfile';
import type {ServerResponse} from 'node:http';
import {tmpdir} from 'node:os';
import {setTimeout as delay} from 'node:timers/promises';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {resourceCooldownKey} from '../src/cooldown.js';
import {PapDiscovery} from '../src/discovery.js';
import {SafeHttpsTransport} from '../src/network.js';
import {PapClient} from '../src/client.js';
import type {HttpTransport} from '../src/types.js';
import {isUcpRead,negotiateUcp,UCP_VERSION} from '../src/ucp.js';
import {operationRef,prepareOperation,publicOperations} from '../src/product-operations.js';
import {binding,FixtureHost,FixtureTransport,jsonResponse,secretKey,secrets} from './fixture.js';
import {jwtParts} from '../src/util.js';
const origin='https://shop.example';
const platformUrl='https://agent.example/ucp-platform';
const profile=(endpoint?:string)=>({ucp:{version:UCP_VERSION,payment_handlers:{},services:endpoint?{'dev.ucp.shopping':[{transport:'rest',version:UCP_VERSION,endpoint}]}:{},capabilities:Object.fromEntries(['catalog.search','catalog.lookup','cart','checkout','order'].map(name=>[`dev.ucp.shopping.${name}`,[{version:UCP_VERSION}]]))}});
function fixture(protocolVersion='1.0'){
  const transport=new FixtureTransport();
  transport.override=url=>{
    if(url.endsWith('/poppy.json'))return jsonResponse(url,{protocol_version:protocolVersion,organization:{name:'Shop',domain:'shop.example'},extensions:{ucp:[{version:'1'}]},apis:[{type:'openapi',url:`${origin}/openapi.json`}]});
    if(url===`${origin}/.well-known/ucp`)return jsonResponse(url,profile(`${origin}/ucp/v1`));
    if(url===platformUrl)return jsonResponse(url,profile());
    if(url.includes('/.well-known/oauth-protected-resource/'))return jsonResponse(url,{},404);
    if(url.includes('/ucp/v1'))return jsonResponse(url,{ucp:{version:UCP_VERSION},id:'cart_one'});
  };
  return transport;
}
async function setup(t:test.TestContext,transport=fixture()){
  const root=await mkdtemp(join(tmpdir(),'pap10-unit-'));t.after(()=>rm(root,{recursive:true,force:true}));
  const host=new FixtureHost();
  const options={stateRoot:root,binding,identityHost:host,secretStore:{...secrets},ucpPlatformProfileUrl:platformUrl,callbackHandoff:{register:async()=>({callbackRef:'fixture'}),collect:async()=>({})}};
  const client=new PapClient(options,transport);
  const company=await client.resolvePapCompany('shop.example');const subject=await client.getOrCreatePapUser(company.companyRef);const session=await client.openPapSession(subject.subjectRef);
  return {client,transport,host,options,...company,...subject,...session};
}
test('PAP 1.0 discovery negotiates the configured product profile',async()=>{
  const transport=fixture();const company=await new PapDiscovery(transport,()=>Date.now(),platformUrl).resolve('shop.example');
  assert.equal(company.protocolVersion,'1.0');assert.deepEqual(company.extensions,{ucp:'1'});assert.equal(company.ucp?.platformProfileUrl,platformUrl);
  assert.equal(company.routes.filter(r=>r.channel==='ucp').length,13);
  assert(company.routes.filter(r=>r.operationId==='search_catalog').every(isUcpRead));
  assert(!isUcpRead({...company.routes.find(r=>r.operationId==='create_cart')!,policyEvidence:{hasRequestBody:true,declaredEffect:'read'}}));
  const plain=await new PapDiscovery(transport).resolve('shop.example');assert.equal(plain.protocolVersion,'1.0');assert(!plain.ucp);assert(!plain.routes.some(r=>r.channel==='ucp'));
});
async function askFixture(t:test.TestContext,sharedResource=false){
  const endpoint=`${origin}/common/v1`,path=endpoint+'/ask',ask='dev.ucp.common.ask',common='dev.ucp.common';
  const platform=profile();
  Object.assign(platform.ucp.services,{[common]:[{version:UCP_VERSION,transport:'rest'}]});
  Object.assign(platform.ucp.capabilities,{[ask]:[{version:UCP_VERSION}]});
  const business=profile(`${origin}/ucp/v1`);
  Object.assign(business.ucp.services,{[common]:[{version:UCP_VERSION,transport:'rest',endpoint}]});
  Object.assign(business.ucp.capabilities,{[ask]:[{version:UCP_VERSION}]});
  const transport=fixture(),previous=transport.override!;
  transport.override=(url,options)=>{
    if(url===platformUrl)return jsonResponse(url,platform);
    if(url===`${origin}/.well-known/ucp`)return jsonResponse(url,business);
    if(url===`${origin}/.well-known/oauth-protected-resource/common/v1` && !sharedResource)return jsonResponse(url,{resource:endpoint});
    if(url===path)return jsonResponse(url,{answer:{plain:'Size up once.'}});
    return previous(url,options);
  };
  const f=await setup(t,transport);
  const company=(await f.client.store.read()).companies[f.companyRef]!;
  const route=company.routes.find(value=>value.operationId==='ask_business')!;
  assert(isUcpRead(route));
  assert.equal(route.template,path);
  assert.equal(route.resource,sharedResource?origin:endpoint);
  assert.equal(company.routes.find(value=>value.operationId==='search_catalog')?.template,`${origin}/ucp/v1/catalog/search`);
  const idempotencyKey='54fdf38e-2454-4db9-bade-f569caa338a9';
  const body=JSON.stringify({query:'Does it fit?',ids:['product-1']});
  const operation={url:path,method:'POST',body,idempotencyKey};
  return {f,company,route,platform,business,transport,common,ask,endpoint,path,operation,idempotencyKey,body};
}

for(const change of ['same discovery','new metadata','parallel cooldown'] as const){
  test('in-flight Ask delivery during '+change, async t=>{
    const {f,company,route,business,transport,operation,idempotencyKey}=await askFixture(t);
    const control={operationRef:operationRef(company,route)};
    let dispatch!:()=>void,finish!:()=>void;
    const started=new Promise<void>(resolve=>{dispatch=resolve;});
    const held=new Promise<void>(resolve=>{finish=resolve;});
    const safe=new SafeHttpsTransport();
    Object.assign(safe,{request:transport.request.bind(transport),
      async requestAsk(url:string,options:{headers:Record<string,string>},dispatched:()=>void,gate:(start:()=>void)=>Promise<void>){
        await gate(dispatched);
        if(options.headers['idempotency-key']!==idempotencyKey)
          return {...jsonResponse(url,{},429),headers:{'retry-after':'60'}};
        dispatch();
        await held;
        return jsonResponse(url,{answer:{plain:'Size up once.'}});
      }});
    Object.assign(f.client,{transport:safe});
    const received:(number|undefined)[]=[];
    const pending=f.client.dispatchPap(f.sessionRef,operation,{...control,observeBusiness(event,status){
      if(event==='response') received.push(status);
    }});
    try{
      await Promise.race([started,pending]);
      if(change==='parallel cooldown'){
        const other={...operation,idempotencyKey:'75dd5d36-2cdd-4361-b613-a25fb566be01'};
        await assert.rejects(f.client.dispatchPap(f.sessionRef,other,control),{code:'rate_limited'});
      }else{
        if(change==='new metadata') Object.assign(business.ucp,{revision:2});
        await f.client.resolvePapCompany('shop.example');
        const next=(await f.client.store.read()).companies[f.companyRef]!;
        assert.notEqual(next.generation,company.generation);
        assert.equal(next.metadataDigest===company.metadataDigest,change==='same discovery');
      }
    }finally{finish();}
    if(change==='new metadata') await assert.rejects(pending,{code:'state_conflict'});
    else assert.equal((await pending).status,200);
    assert.deepEqual(received,[200]);
    if(change==='parallel cooldown'){
      const cooldowns=Object.values((await f.client.store.read()).cooldowns);
      assert.equal(cooldowns.length,1);
      assert.ok(Number(cooldowns[0]!.notBeforeMs)>Date.now());
    }
  });
}

async function connectAskSdk(t:test.TestContext,transport:HttpTransport,idempotencyKey:string){
  const f=await productFixture(t,{autoConnect:true,businessConsumers:['example/shop'],transport,ucpPlatformProfileUrl:platformUrl});
  const context=[...f.loader.entries()].find(entry=>entry.options.name==='example/shop')!.fiber!.ctx;
  const sdk=f.service.acquireBusiness(context);
  const value=(r:{ok:boolean;value?:unknown})=>{assert(r.ok);return r.value as any;};
  value(await sdk.connect('shop.example'));
  const {sessionRef}=value(await f.manager.status()).sessions[0];
  const {operationRef,askBinding}=value(await sdk.operations()).find((op:any)=>op.operationId==='ask_business');
  const request={operationRef,expectedAskBinding:askBinding,idempotencyKey,body:{query:'Does it fit?'}};
  return {f,sdk,value,request,operationRef,sessionRef};
}

async function signedServer(t:test.TestContext, hold?:()=>boolean) {
  const root=await mkdtemp(join(tmpdir(),'pap-dispatch-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-keyout',join(root,'key'),
    '-out',join(root,'crt'),'-days','1','-subj','/CN=shop.example','-addext','subjectAltName=DNS:shop.example'],{stdio:'ignore'});
  const ca=await readFile(join(root,'crt'));
  const calls:string[]=[];
  const server=https.createServer({key:await readFile(join(root,'key')),cert:ca},(req,res)=>{
    req.resume();
    assert(req.headers['poppy-session']);
    calls.push(req.url!);
    if(hold?.())return;
    res.writeHead(200,{'content-type':'application/json'});
    res.end('{}');
  });
  await new Promise<void>(resolve=>server.listen(0,'127.0.0.1',resolve));
  t.after(()=>new Promise<void>(resolve=>server.close(()=>resolve())));
  const address=server.address();
  assert(address && typeof address!=='string');
  return {calls,ca,port:address.port};
}

for(const stage of ['create','renew'] as const)for(const end of ['cancel','timeout'] as const){
  test('Ask delegation '+stage+' on '+end+' preserves custody and releases the store', {timeout:15000},async t=>{
    const {f,operation,path,transport}=await askFixture(t);
    const renew=stage==='renew';
    if(renew){
      await f.client.dispatchPap(f.sessionRef,operation);
      await f.client.store.transaction(state=>{state.delegations[f.subjectRef]!.expiresAt=Date.now()+15000;});
      transport.calls.length=0;
    }
    const safe=new SafeHttpsTransport({timeoutMs:end==='timeout'?500:5000});
    safe.requestAsk=async(url,options,dispatched,gate)=>{
      await gate!(dispatched);
      return transport.request(url,options);
    };
    Object.assign(f.client,{transport:safe});
    let enter!:()=>void,release!:()=>void;
    const entered=new Promise<void>(resolve=>{enter=resolve;});
    const held=new Promise<void>(resolve=>{release=resolve;});
    const acquire=f.host.acquire.bind(f.host);
    let armed=true;
    f.host.acquire=async(...args)=>{
      const lease=await acquire(...args);
      return {...lease,async createDelegatedKey(...input){
        const key=await lease.createDelegatedKey(...input);
        if(armed&&!renew){armed=false;enter();await held;}
        return key;
      },async issuePapDelegation(...input){
        const proof=await lease.issuePapDelegation(...input);
        if(armed&&renew){armed=false;enter();await held;}
        return proof;
      }};
    };
    const controller=new AbortController();
    const pending=f.client.dispatchPap(f.sessionRef,operation,{signal:controller.signal})
      .then(()=> 'sent',error=>error.code);
    try {
      await Promise.race([entered,pending.then(()=>assert.fail('did not enter custody'))]);
      if(end==='cancel')controller.abort();
      assert.equal(await Promise.race([pending,delay(1800,'blocked',{ref:false})]),
        end==='cancel'?'disconnected':'request_not_sent');
      // Read from a second store while the original Host operation is still held.
      const independent=new PapClient(f.options,transport);
      const state=await independent.store.read();
      assert.equal(state.delegationAttempts[f.subjectRef]!.status,renew?'failed':'reserved');
      assert.equal(Object.keys(state.retirements).length,renew?1:0);
      assert(!transport.calls.some(c=>c.url===path));
      assert.equal((await independent.dispatchPap(f.sessionRef,operation)).status,200);
    } finally { release();await pending; }
    const after=await f.client.store.read();
    assert.equal(after.delegationAttempts[f.subjectRef]!.sequence,renew?3:1);
    assert.equal(Object.keys(after.retirements).length,0);
    assert.equal(f.host.createCount,renew?3:1);
    assert.equal(f.host.delegationCount,renew?3:1);
    assert.equal(f.host.keys.size,1);
    assert.equal(transport.calls.filter(c=>c.url===path).length,1);
  });
}

for(const stage of ['failed issue','renewal','receipt save'] as const)for(const end of ['cancel','timeout'] as const){
  test('Ask retirement during '+stage+' on '+end+' survives a late success', {timeout:10000},async t=>{
    const {f,operation,path,transport}=await askFixture(t);
    const expire=()=>f.client.store.transaction(state=>{state.delegations[f.subjectRef]!.expiresAt=Date.now()+15000;});
    if(stage!=='failed issue'){
      await f.client.dispatchPap(f.sessionRef,operation);
      await expire();
      transport.calls.length=0;
    }
    const safe=new SafeHttpsTransport({timeoutMs:end==='timeout'?500:5000});
    safe.requestAsk=async(url,options,dispatched,gate)=>{
      await gate!(dispatched);
      return transport.request(url,options);
    };
    Object.assign(f.client,{transport:safe});
    let enter!:()=>void, release!:()=>void;
    const entered=new Promise<void>(resolve=>{enter=resolve;});
    const held=new Promise<void>(resolve=>{release=resolve;});
    const acquire=f.host.acquire.bind(f.host);
    let failIssue=stage==='failed issue', holdStore=false, first=true;
    f.host.acquire=async(...args)=>{
      const lease=await acquire(...args);
      return {...lease,async issuePapDelegation(...input){
        if(failIssue){failIssue=false;throw new Error('interrupted issuance');}
        return lease.issuePapDelegation(...input);
      },async retireTemporaryKey(...input){
        // The real Host advances the generation. Retiring the old key twice fails.
        await lease.retireTemporaryKey(...input);
        if(!first)return;
        first=false;
        if(stage==='receipt save')holdStore=true;
        else{enter();await held;}
      }};
    };
    const readKey=f.options.secretStore.getEncryptionKey;
    f.options.secretStore.getEncryptionKey=async(...args)=>{
      if(holdStore){holdStore=false;enter();await held;}
      return readKey(...args);
    };
    const controller=new AbortController();
    const pending=f.client.dispatchPap(f.sessionRef,operation,{signal:controller.signal})
      .then(()=> 'sent',error=>error.code);
    const independent=new PapClient(f.options,transport);
    try {
      await Promise.race([entered,pending.then(()=>assert.fail('retirement not reached'))]);
      if(end==='cancel')controller.abort();
      assert.equal(await Promise.race([pending,delay(1300,'blocked',{ref:false})]),
        end==='cancel'?'disconnected':'request_not_sent');
      // A paused Host must not keep the lock. Before its receipt, even a
      // missing key does not establish success and cannot permit replacement.
      const state=await independent.store.read();
      if(stage!=='failed issue')await expire();
      if(stage!=='receipt save'){
        assert.equal(Object.keys(state.retirements).length,1);
        await assert.rejects(independent.dispatchPap(f.sessionRef,operation),{code:'delegation_blocked'});
      }
      assert(!transport.calls.some(c=>c.url===path));
    } finally {release();await pending;}
    const restarted=new PapClient(f.options,transport);
    await restarted.recover();
    assert.equal((await restarted.dispatchPap(f.sessionRef,operation)).status,200);
    const after=await restarted.store.read();
    assert.equal(Object.keys(after.retirements).length,0);
    assert.equal(after.delegationAttempts[f.subjectRef]!.sequence,stage==='failed issue'?2:3);
    assert.equal(f.host.keys.size,1);
    assert.equal(transport.calls.filter(c=>c.url===path).length,1);
  });
}

test('Ask retirement receipts require the exact pending key and survive an interrupted state commit',async t=>{
  const {f,operation,transport}=await askFixture(t);
  await f.client.dispatchPap(f.sessionRef,operation);
  const state=await f.client.store.read();
  const {key}=state.delegations[f.subjectRef]!;
  const item={subjectRef:f.subjectRef,key};
  const root=f.options.stateRoot;
  const receipts=async()=>(await readdir(root)).filter(name=>name.startsWith('pap-retired-'));
  await f.client.rotateDelegation(f.subjectRef);
  const [receipt]=await receipts();
  assert(receipt && /^pap-retired-[0-9a-f]{64}$/.test(receipt));
  const file=await stat(join(root,receipt));
  if(process.platform!=='win32')assert.equal(file.mode&0o777,0o600);
  assert.equal(file.size,0);
  const restarted=new PapClient(f.options,transport);
  await assert.rejects(restarted.store.transaction(current=>{
    assert(!current.retirements[key.handle]);
    throw new Error('rollback');
  }),/rollback/);
  assert.deepEqual(await receipts(),[receipt]);
  await restarted.recover();
  assert.deepEqual(await receipts(),[]);
  assert(!Object.keys((await restarted.store.read()).retirements).length);
  // Neither a forged marker nor a valid stale receipt can acknowledge another key.
  for(const other of [
    {...item,subjectRef:'other'},
    {...item,key:{...key,generation:key.generation+1}},
    {...item,key:{...key,thumbprint:'other'}},
    {...item,key:{...key,handle:'replacement'}},
  ]){
    await restarted.store.transaction(current=>{current.retirements={[other.key.handle]:other};});
    await writeFile(join(root,receipt),'');
    await writeFile(join(root,'pap-retired-'+'0'.repeat(64)),'');
    await restarted.recover();
    assert.deepEqual((await restarted.store.read()).retirements[other.key.handle],other);
    assert.deepEqual(await receipts(),[]);
  }
});

for(const phase of ['before DNS','during DNS','after DNS','preflight lock','state lock','cooldown lock','after launch'] as const)
for(const end of ['timeout','cancel'] as const){
  test('HTTPS admission ends on '+end+' '+phase,{timeout:15000},async t=>{
    const {transport,idempotencyKey}=await askFixture(t);
    let enter!:()=>void,release!:()=>void;
    const entered=new Promise<void>(resolve=>{enter=resolve;});
    const held=new Promise<void>(resolve=>{release=resolve;});
    let armed=true, resolved=false, unlock:(()=>Promise<void>)|undefined;
    const launched=phase==='after launch';
    const {calls,ca,port}=await signedServer(t,()=>{
      if(!launched||!armed)return false;
      armed=false; enter(); return true;
    });
    const safe=new SafeHttpsTransport({ca,timeoutMs:end==='timeout'?500:5000,maxConcurrent:1,
      privateOrigins:[origin],portOverrides:{[origin]:port},lookup:async()=>{
        resolved=true;
        if(armed&&phase==='during DNS'){armed=false; enter(); await held;}
        if(armed&&(phase==='state lock'||phase==='cooldown lock')){
          armed=false;
          unlock=phase==='state lock'?await lockfile.lock(state):await lockfile.lock(join(state,'pap-ask-cooldowns.enc'),{realpath:false});
          enter();
        }
        return [{address:'127.0.0.1',family:4}];
      }});
    safe.request=(url,options)=>transport.request(url,options);
    const {f,sdk,request}=await connectAskSdk(t,safe,idempotencyKey);
    const dir=(await readdir(f.root)).find(name=>name.startsWith('identity-'));
    assert(dir);
    const state=join(f.root,dir);
    const acquire=f.host.acquire.bind(f.host);
    f.host.acquire=async(...args)=>{
      const lease=await acquire(...args);
      return {...lease,async assertActive(){
        if(armed&&phase==='preflight lock'){
          armed=false; unlock=await lockfile.lock(state); enter();
        }
        if(armed&&((phase==='before DNS'&&!resolved&&f.host.sessionCount>0)||(phase==='after DNS'&&resolved))){
          armed=false; enter(); await held;
        }
        await lease.assertActive();
      }};
    };
    const controller=new AbortController(), progress:string[]=[];
    const pending=sdk.request(request,controller.signal,phase=>progress.push(phase));
    try {
      await Promise.race([entered,pending.then(()=>assert.fail('did not reach the intended stage'))]);
      if(unlock) await delay(60); // At least one lock retry before cancellation.
      if(end==='cancel') controller.abort();
      const result=await Promise.race([pending,delay(1800,undefined,{ref:false})]);
      assert(result&&!result.ok,'pending authorization must not keep the request alive');
      assert.equal(result.error.businessRequest,launched?'unknown':'not_sent');
      assert.equal(result.error.code,launched?'request_uncertain':end==='cancel'?'disconnected':'request_not_sent');
      await unlock?.(); unlock=undefined;
      // The original Host check is still suspended. A second call must be able
      // to use the single HTTPS slot and both locks with a fresh key.
      const second=await sdk.request({...request,idempotencyKey:'75dd5d36-2cdd-4361-b613-a25fb566be01'});
      assert(second.ok);
    } finally {
      await unlock?.(); release(); await pending;
    }
    await delay(120);
    assert.deepEqual(progress,launched?['request']:[]);
    assert.deepEqual(calls,Array(launched?2:1).fill('/common/v1/ask'));
    assert((await sdk.operations()).ok);
  });
}

for(const write of [true,false])test('check '+(write?'one-time consent':'read policy')+' after key restoration before signing',async t=>{
  const {transport,idempotencyKey}=await askFixture(t);
  const {f,sdk,request,value}=await connectAskSdk(t,transport,idempotencyKey);
  value(await sdk.request(request));
  const route=value(await sdk.operations()).find((op:any)=>write
    ?op.method==='POST'&&op.path==='/api/cart':op.operationId==='search_catalog');
  if(write) f.consent.approve();
  const register=f.protocol.registerValidatedTarget.bind(f.protocol);
  let restores=0;
  f.protocol.registerValidatedTarget=async input=>{
    const raw=await register(input);
    const restore=raw.restorePapKey;
    raw.restorePapKey=async(ref,key)=>{
      const result=await restore(ref,key);
      restores++;
      if(write)f.consent.revoke();
      else f.policy.set('read','deny');
      return result;
    };
    return raw;
  };
  const before=f.host.sessionCount,progress:string[]=[];
  const result=await sdk.request({operationRef:route.operationRef,...(write?{idempotencyKey,body:{sku:'shirt'}}:{body:{query:'cup'}})},
    undefined,phase=>progress.push(phase));
  assert.equal(restores,1);
  assert(!result.ok);
  assert.equal(result.error.code,write?'grant_inactive':'protocol_policy_changed');
  assert.equal(result.error.businessRequest,'not_sent');
  assert.deepEqual(progress,[]);
  assert.equal(transport.calls.filter(c=>c.url===origin+route.path).length,0);
  assert.equal(f.host.sessionCount,before);
});

for (const wait of ['cooldown lock', 'state lock', 'signing lease'] as const)
for (const change of ['policy', 'lease', 'once grant', 'abort', 'disable Ask', 'disable cart', 'unchanged'] as const) {
  if(change.startsWith('disable')&&wait!=='signing lease')continue;
  test('HTTPS rechecks '+change+' after DNS while waiting on the '+wait, {timeout:15000}, async t=>{
    const {transport,idempotencyKey}=await askFixture(t);
    const {calls,ca,port}=await signedServer(t);
    const controller=new AbortController();
    let released:Promise<void>|undefined;
    let resolved=false;
    const revoke=async()=>{
      if(change==='policy') f.policy.set('read','deny');
      if(change==='lease') f.host.active=false;
      if(change==='once grant') f.consent.revoke();
      if(change==='abort') controller.abort();
      if(change==='disable Ask'||change==='disable cart'){
        // A separate owner action must complete while the Host is suspended.
        const operationRef=change==='disable Ask'?request.operationRef:cart.operationRef;
        value(await f.manager.manage({action:'operation/disable',operationRef}));
      }
    };
    const safe=new SafeHttpsTransport({ca,privateOrigins:[origin],portOverrides:{[origin]:port},
      lookup:async()=>{
        resolved=true;
        if(wait==='signing lease') return [{address:'127.0.0.1',family:4}];
        // Force the first post-DNS authorization to contend for a lock.
        const unlock=wait==='state lock'?await lockfile.lock(join(f.root,dir!)):await lockfile.lock(cooldowns,{realpath:false});
        released=new Promise<void>(resolve=>setImmediate(resolve)).then(revoke).finally(unlock);
        return [{address:'127.0.0.1',family:4}];
      }});
    const send=safe.request.bind(safe);
    safe.request=(url,options,gate)=>url.endsWith('/api/cart')?send(url,options,gate):transport.request(url,options);
    const {f,sdk,value,request}=await connectAskSdk(t,safe,idempotencyKey);
    const dir=(await readdir(f.root)).find(name=>name.startsWith('identity-'));
    assert(dir);
    const cooldowns=join(f.root,dir,'pap-ask-cooldowns.enc');
    if(wait==='signing lease'){
      const acquire=f.host.acquire.bind(f.host);
      f.host.acquire=async(...args)=>{
        const lease=await acquire(...args);
        return {...lease,async assertActive(){
          // Identity may still be reading publication and native key status
          // when the owner changes the independent policy or one-time permit.
          if(resolved&&!released){
            released=new Promise<void>(resolve=>setImmediate(resolve)).then(revoke);
            await released;
          }
          await lease.assertActive();
        }};
      };
    }
    const cart=value(await sdk.operations()).find((op:any)=>op.method==='POST'&&op.path==='/api/cart');
    const write=change==='once grant'||change==='disable cart'||change==='unchanged';
    if(write) f.consent.approve();
    const progress:string[]=[];
    const result=await sdk.request(write?{operationRef:cart.operationRef,idempotencyKey,body:{sku:'shirt'}}:request,
      controller.signal,phase=>progress.push(phase));
    assert(released);
    await released;
    assert.equal(f.host.sessionCount,1);
    assert.equal(f.consent.executions,write?1:0);
    if(change==='unchanged'){
      assert(result.ok);
      assert.deepEqual(calls,['/api/cart']);
      assert.deepEqual(progress,['request','response']);
      return;
    }
    assert.deepEqual(calls,[]);
    assert.deepEqual(progress,[]);
    assert(!result.ok);
    assert.equal(result.error.businessRequest,'not_sent');
    assert.equal(result.error.code,({policy:'protocol_policy_changed',lease:'permission_denied',
      'once grant':'grant_inactive',abort:'disconnected','disable Ask':'permission_denied','disable cart':'permission_denied'})[change]);
  });
}

for(const proof of ['pap_session','pap_dpop'] as const) for(const shared of [true,false]){
  test(`Ask 429 during ${proof} key restoration, shared resource=${shared}`,{timeout:15000},async t=>{
    const {transport,idempotencyKey}=await askFixture(t,shared);
    if(proof==='pap_dpop'){
      transport.mode='account';
      const previous=transport.override!;
      transport.override=(url,options)=>url.endsWith('/.well-known/oauth-authorization-server')
        ?jsonResponse(url,{issuer:transport.issuer,protected_resources:[origin,origin+'/common/v1'],
          token_endpoint:transport.issuer+'/token',authorization_endpoint:transport.issuer+'/authorize',
          grant_types_supported:['authorization_code','refresh_token'],token_endpoint_auth_methods_supported:['private_key_jwt'],
          revocation_endpoint:transport.issuer+'/revoke',code_challenge_methods_supported:['S256'],
          dpop_signing_alg_values_supported:['ES256'],scopes_supported:['orders:read']})
        :previous(url,options);
    }
    let dispatch!:()=>void,finish!:()=>void,limited!:()=>void;
    const started=new Promise<void>(resolve=>{dispatch=resolve;});
    const held=new Promise<void>(resolve=>{finish=resolve;});
    const recorded=new Promise<void>(resolve=>{limited=resolve;});
    const safe=new SafeHttpsTransport();
    safe.request=async(url,options,gate)=>{
      if(!gate)return transport.request(url,options);
      let sent!:ReturnType<typeof transport.request>;
      await gate(()=>{sent=transport.request(url,options);});
      return sent;
    };
    safe.requestAsk=async(url,_options,dispatched,gate)=>{
      await gate!(dispatched);
      dispatch();
      await held;
      return jsonResponse(url,{},429,{'retry-after':'60'});
    };
    const {f,sdk,value,request,sessionRef}=await connectAskSdk(t,safe,idempotencyKey);
    const operations=value(await sdk.operations());
    const route=operations.find((op:any)=>proof==='pap_session'
      ? op.operationId==='search_catalog':op.method==='GET'&&op.path==='/api/cart');
    if(proof==='pap_dpop'){
      const scopes=['orders:read'];
      const auth=value(await f.manager.manage({action:'account/sign-in',sessionRef,operationRef:route.operationRef,scopes}));
      f.setResponse({state:new URL(auth.authorizationUrl).searchParams.get('state')!,iss:transport.issuer,code:'fixture-code'});
      value(await f.manager.manage({action:'account/collect',transactionRef:auth.transactionRef}));
      const account=value(await f.manager.manage({action:'session/connect',companyRef:route.companyRef,accountSlot:auth.accountSlot}));
      value(await f.manager.manage({action:'operation/enable',operationRef:route.operationRef,sessionRef:account.sessionRef,scopes}));
      f.consent.approve();
    }
    const register=f.protocol.registerValidatedTarget.bind(f.protocol);
    let restores=0;
    f.protocol.registerValidatedTarget=async input=>{
      const raw=await register(input);
      const restore=raw.restorePapKey;
      raw.restorePapKey=async(ref,key)=>{
        if(key.purpose===proof){
          restores++;
          finish();
          await recorded;
        }
        return restore(ref,key);
      };
      return raw;
    };
    const first=sdk.request(request,undefined,phase=>{if(phase==='response') limited();});
    await Promise.race([started,first]);
    const signatures=()=>proof==='pap_session'?f.host.sessionCount:f.host.dpopCount;
    const before=signatures();
    const next=await sdk.request({operationRef:route.operationRef,...(proof==='pap_session'?{body:{query:'cup'}}:{})});
    finish();
    const limit=await first;
    assert(!limit.ok && limit.error.httpStatus===429);
    assert.equal(restores,1);
    assert.equal(signatures()-before,shared?0:1);
    const calls=transport.calls.filter(c=>c.url===origin+route.path);
    assert.equal(calls.length,shared?0:1);
    if(shared) assert(!next.ok && next.error.code==='rate_limited'&&next.error.businessRequest==='not_sent');
    else {
      assert(next.ok);
      assert(calls[0]?.options?.headers?.['poppy-session']);
      if(proof==='pap_dpop') assert(calls[0]?.options?.headers?.dpop);
    }
  });
}

for(const body of ['stalled','interrupted','busy store','pending DNS','response progress','response headers'] as const){
  test('HTTPS Ask honors Retry-After with '+body,async t=>{
    const {transport,idempotencyKey}=await askFixture(t);
    const root=await mkdtemp(join(tmpdir(),'pap-ask-429-'));
    t.after(()=>rm(root,{recursive:true,force:true}));
    execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-keyout',join(root,'key'),
      '-out',join(root,'crt'),'-days','1','-subj','/CN=shop.example','-addext','subjectAltName=DNS:shop.example'],{stdio:'ignore'});
    const ca=await readFile(join(root,'crt'));
    const overlap=body==='pending DNS'||body==='response progress'||body==='response headers';
    let observed!:()=>void;
    const received=new Promise<void>(resolve=>{observed=resolve;});
    let sends=0;
    let receiveAsk!: (response:ServerResponse)=>void;
    const firstAsk=new Promise<ServerResponse>(resolve=>{receiveAsk=resolve;});
    let finishShopping: (()=>void)|undefined;
    const server=https.createServer({key:await readFile(join(root,'key')),cert:ca},(req,res)=>{
      req.resume();
      if(req.url==='/ucp/v1/catalog/search'){
        // The signed shopping request holds the main store lock through the response.
        finishShopping=()=>{res.writeHead(200,{'content-type':'application/json'});res.end('{}');};
        void firstAsk.then(ask=>{ask.writeHead(429,{'retry-after':'60'});ask.end('{}');});
        return;
      }
      assert.equal(req.url,'/common/v1/ask');
      if(++sends>1) return res.end('{}');
      if(body==='busy store'||overlap) return receiveAsk(res);
      res.writeHead(429,{'retry-after':'60','content-type':'application/json'});
      // Never send the final chunk. A broken error body must not undo the header.
      res.write('{"answer":',()=>{if(body==='interrupted') res.destroy();});
    });
    await new Promise<void>(resolve=>server.listen(0,'127.0.0.1',resolve));
    t.after(()=>new Promise<void>(resolve=>server.close(()=>resolve())));
    const address=server.address();
    assert(address && typeof address!=='string');
    let lookups=0;
    let firstResult:Promise<unknown>;
    const safe=new SafeHttpsTransport({ca,timeoutMs:body==='busy store'?10000:2500,privateOrigins:[origin],
      portOverrides:{[origin]:address.port},lookup:async()=>{
        if(overlap&&++lookups===2){
          // Release DNS at the transport, SDK progress, or completed-call boundary.
          const held=await firstAsk;
          held.writeHead(429,{'retry-after':'60'});
          held.end('{}');
          await (body==='pending DNS'?firstResult:received);
        }
        return [{address:'127.0.0.1',family:4}];
      }});
    // Keep discovery local and drive signed business requests through HTTPS.
    const send=safe.request.bind(safe);
    safe.request=(url,options,gate)=>url.endsWith('/catalog/search')?send(url,options,gate):transport.request(url,options);
    const {sdk,request,value}=await connectAskSdk(t,safe,idempotencyKey);
    const catalog=value(await sdk.operations()).find((op:any)=>op.operationId==='search_catalog');
    if(body==='response headers'){
      // Observe the actual HTTPS result independently of SDK progress or persistence.
      const ask=safe.requestAsk.bind(safe);
      safe.requestAsk=(...args)=>{
        const response=ask(...args);
        void response.then(r=>{if(r.status===429)observed();},()=>{});
        return response;
      };
    }
    const pending=sdk.request(request,undefined,phase=>{
      if(body==='response progress'&&phase==='response')observed();
    });
    firstResult=pending;
    const progress:string[]=[];
    const retry=()=>sdk.request({...request,idempotencyKey:'75dd5d36-2cdd-4361-b613-a25fb566be01'},undefined,phase=>progress.push(phase));
    let resolving;
    if(overlap){
      await Promise.race([firstAsk,pending]);
      resolving=retry();
    }
    let shopping;
    if(body==='busy store'){
      await Promise.race([firstAsk,pending]);
      shopping=sdk.request({operationRef:catalog.operationRef,body:{query:'cup'},idempotencyKey:'75dd5d36-2cdd-4361-b613-a25fb566be09'});
    }
    const result=await pending;
    // A retry must be rejected while shopping is still holding the main lock.
    const next=await (resolving??retry());
    finishShopping?.();
    if(shopping) assert((await shopping).ok);
    assert(!result.ok);
    assert.equal(result.error.code,'rate_limited');
    assert.equal(result.error.businessRequest,'response_received');
    assert.equal(result.error.httpStatus,429);
    assert(Number(result.error.retryAfterSeconds)>1);
    assert.equal(sends,1);
    if(overlap) assert.equal(lookups,2);
    assert(!progress.includes('request'));
    assert(!next.ok && next.error.code==='rate_limited' && next.error.businessRequest==='not_sent');
    assert(Number(next.error.retryAfterSeconds)>0 && Number(next.error.retryAfterSeconds)<=Number(result.error.retryAfterSeconds));
  });
}

function childCannotAsk(stateRoot:string,sessionRef:string,operation:unknown){
  const result=execFileSync(process.execPath,['--import','tsx',fileURLToPath(new URL('./helpers/cooldown-child.ts',import.meta.url))],{
    input:JSON.stringify({stateRoot,binding,master:secretKey.toString('base64url'),sessionRef,operation}),encoding:'utf8',timeout:8000,
  });
  const observed=JSON.parse(result);
  assert.equal(observed.code,'rate_limited');
  assert.equal(observed.signerCalls,0);
  assert.equal(observed.networkCalls,0);
}

for (const shared of [true, false]) for (const phase of ['signing', 'HTTPS'] as const) {
  test(`Ask 429 during ${phase} admission, same client=${shared}`, {timeout:15000}, async t => {
    const {f,company,route,operation}=await askFixture(t);
    const root=f.client.store.root;
    execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-keyout',join(root,'key'),
      '-out',join(root,'crt'),'-days','1','-subj','/CN=shop.example','-addext','subjectAltName=DNS:shop.example'],{stdio:'ignore'});
    const ca=await readFile(join(root,'crt'));
    let sends=0,lookups=0;
    let first!:(response:ServerResponse)=>void;
    const received=new Promise<ServerResponse>(resolve=>{first=resolve;});
    const server=https.createServer({key:await readFile(join(root,'key')),cert:ca},(req,res)=>{
      req.resume();
      assert.equal(req.url,'/common/v1/ask');
      if(++sends===1) first(res);
      else res.end('{}');
    });
    await new Promise<void>(resolve=>server.listen(0,'127.0.0.1',resolve));
    t.after(()=>new Promise<void>(resolve=>server.close(()=>resolve())));
    const address=server.address();
    assert(address && typeof address!=='string');
    const safe=new SafeHttpsTransport({ca,privateOrigins:[origin],portOverrides:{[origin]:address.port},
      lookup:async()=>{lookups++;return [{address:'127.0.0.1',family:4}];}});
    Object.assign(f.client,{transport:safe});
    const other=shared?f.client:new PapClient(f.options,safe);
    const control={operationRef:operationRef(company,route)};
    const pending=assert.rejects(f.client.dispatchPap(f.sessionRef,operation,control),{code:'rate_limited'});
    const held=await received;
    const limit=()=>{held.writeHead(429,{'retry-after':'60'});held.end('{}');};
    let recording!:()=>void,release!:()=>void;
    const entered=new Promise<void>(resolve=>{recording=resolve;});
    const paused=new Promise<void>(resolve=>{release=resolve;});
    // Delay only the 429 writer's first key read, after actual response headers.
    const slowKey=()=>{
      f.options.secretStore.getEncryptionKey=async()=>{
        f.options.secretStore.getEncryptionKey=secrets.getEncryptionKey;
        recording();
        await paused;
        return secretKey;
      };
      limit();
      return entered;
    };
    if (phase==='signing') await slowKey();
    // Pause the final Host check after DNS. The 429 writer must publish
    // before the check returns, even while the secret provider is stalled.
    let triggered=false;
    const assertConsent=async()=>{if(lookups===2&&!triggered){triggered=true;await slowKey();}};
    const events:string[]=[];
    const next={...operation,idempotencyKey:'75dd5d36-2cdd-4361-b613-a25fb566be01'};
    try {
      await assert.rejects(other.dispatchPap(f.sessionRef,next,{...control,assertConsent,observeBusiness:event=>events.push(event)}),{code:'rate_limited'});
      assert.deepEqual(events,[]);
      assert.equal(f.host.sessionCount,phase==='signing'?1:2);
      assert.equal(lookups,phase==='signing'?1:2);
      assert.equal(sends,1);
      // A separate process must observe the fence before the writer resumes.
      if(phase==='signing' && !shared) childCannotAsk(root,f.sessionRef,operation);
    } finally { release(); await pending; }
    assert.deepEqual(await readdir(join(root,'pap-ask-pending')),[]);
  });
}

for (const shared of [true,false]) for (const failure of ['none','before signing','before sending'] as const) {
  test(`Ask 429 gates only the same catalog resource, shared=${shared}, Common PRM failure=${failure}`,async t=>{
    const {f,company,route,operation,transport}=await askFixture(t,shared);
    const resource=resourceCooldownKey(company.companyId,route.resource);
    let record!:(response:ReturnType<typeof jsonResponse>,at:number)=>Promise<void>;
    await f.client.store.transaction((_state,_refresh,prepare)=>{record=prepare(resource);});
    if (failure!=='none') {
      // Rediscovery can withdraw Common while the original Ask is still in flight.
      const previous=transport.override!;
      transport.override=(url,options)=>url===origin+'/.well-known/oauth-protected-resource/common/v1'
        ?jsonResponse(url,{},503):previous(url,options);
      await f.client.resolvePapCompany('shop.example');
    }
    const current=(await f.client.store.read()).companies[company.ref]!;
    assert.equal(current.routes.some(candidate=>candidate.operationId==='ask_business'),failure==='none');
    const catalog=current.routes.find(candidate=>candidate.operationId==='search_catalog')!;
    assert.equal(route.resource===catalog.resource,shared);
    const reader=new PapClient(f.options,transport);
    let release!:()=>void;
    const paused=new Promise<void>(resolve=>{release=resolve;});
    let pending:Promise<void>|undefined;
    const receiveLimit=()=>{
      f.options.secretStore.getEncryptionKey=async()=>{
        f.options.secretStore.getEncryptionKey=secrets.getEncryptionKey;
        await paused;
        return secretKey;
      };
      pending=record(jsonResponse(operation.url,{},429,{'retry-after':'60'}),Date.now());
    };
    const late=failure==='before sending';
    if (!late) receiveLimit();
    try {
      const request=reader.dispatchPap(f.sessionRef,{url:catalog.template,method:catalog.method,body:'{"query":"socks"}'},
        late ? {assertConsent:async()=>{if(f.host.sessionCount&&!pending) receiveLimit();}} : {});
      if (shared) await assert.rejects(request,{code:'rate_limited'});
      else assert.equal((await request).status,200);
      assert(pending);
      assert.equal(f.host.sessionCount,shared&&!late?0:1);
      assert.equal(transport.calls.filter(call=>call.url===catalog.template).length,shared?0:1);
    } finally {release();await pending;}
  });
}

test('Ask 429 survives a failed commit, rejects corrupt pending records and recovers in another process',async t=>{
  const {f,company,route,operation}=await askFixture(t);
  const resource=resourceCooldownKey(company.companyId,route.resource);
  const root=f.client.store.root;
  const now=Date.now();
  let record!:(response:ReturnType<typeof jsonResponse>,at:number)=>Promise<void>;
  await f.client.store.transaction((_state,_refresh,prepare)=>{record=prepare(resource);});
  f.options.secretStore.getEncryptionKey=async()=>{throw Error('Fixture key provider unavailable');};
  await assert.rejects(record(jsonResponse(operation.url,{},429,{'retry-after':'60'}),now),{code:'credential_unavailable'});
  f.options.secretStore.getEncryptionKey=secrets.getEncryptionKey;
  const directory=join(root,'pap-ask-pending');
  const files=await readdir(directory);
  assert.equal(files.length,1);
  const path=join(directory,files[0]!);
  const bytes=await readFile(path);
  assert(!bytes.includes(Buffer.from(resource)) && !bytes.includes(Buffer.from(String(now+60000))));
  await writeFile(path,bytes.subarray(0,20));
  await assert.rejects(f.client.dispatchPap(f.sessionRef,operation),{code:'state_corrupt'});
  assert.equal(f.host.sessionCount,0);
  await writeFile(path,bytes);
  await assert.rejects(f.client.dispatchPap(f.sessionRef,operation),{code:'rate_limited'});
  assert.equal(f.host.sessionCount,0);
  childCannotAsk(root,f.sessionRef,operation);
  assert.deepEqual(await readdir(directory),[]);
  assert.equal((await f.client.store.read()).cooldowns[resource]?.notBeforeMs,String(now+60000));
  const clock=()=>now+61000;
  const later=new PapClient({...f.options,clock,identityHost:new FixtureHost(binding,clock)},f.transport);
  assert.equal((await later.dispatchPap(f.sessionRef,operation)).status,200);
});

test('Ask 429 survives a stale shopping commit and a new Node process without shortening older windows',async t=>{
  const {f,company,route,operation}=await askFixture(t);
  const resource=resourceCooldownKey(company.companyId,route.resource);
  const catalog=resourceCooldownKey(company.companyId,origin+'/ucp/v1');
  const now=Date.now();
  const limited=(seconds:string)=>jsonResponse(operation.url,{},429,{'retry-after':seconds});
  const store=f.client.store;
  await store.transaction(async (state,_refresh,prepareAsk)=>{
    state.cooldowns[catalog]={notBeforeMs:String(now+120000),generation:7};
    await Promise.all([
      prepareAsk(resource)(limited('60'),now),
      prepareAsk(resource)(limited('5'),now+1000),
      prepareAsk(catalog)(limited('10'),now),
    ]);
    // Simulate a shopping request completing from a snapshot taken before the 429.
    assert.equal(state.cooldowns[resource],undefined);
  });
  childCannotAsk(store.root,f.sessionRef,operation);
  const current=await store.read();
  assert.equal(current.cooldowns[resource]?.notBeforeMs,String(now+60000));
  assert.deepEqual(current.cooldowns[catalog],{notBeforeMs:String(now+120000),generation:7});
});

test('Ask checks a concurrent 429 again after the last consent wait before sending',async t=>{
  const {f,company,route,operation,transport}=await askFixture(t);
  const resource=resourceCooldownKey(company.companyId,route.resource);
  let record!:(response:ReturnType<typeof jsonResponse>,at:number)=>Promise<void>;
  await f.client.store.transaction((_state,_refresh,prepareAsk)=>{record=prepareAsk(resource);});
  let pending:Promise<void>|undefined;
  await assert.rejects(f.client.dispatchPap(f.sessionRef,operation,{
    operationRef:operationRef(company,route),
    assertConsent:async()=>{
      if(!f.host.sessionCount)return;
      await (pending??=record(jsonResponse(operation.url,{},429,{'retry-after':'60'}),Date.now()));
    },
  }),{code:'rate_limited'});
  assert(!transport.calls.some(call=>call.url===operation.url));
});

test('revoking Ask in flight keeps the received 429 and blocks dispatch after reauthorization', async t=>{
  const {transport,idempotencyKey}=await askFixture(t);
  const safe=new SafeHttpsTransport();
  let sends=0;
  Object.assign(safe,{request:transport.request.bind(transport),
    async requestAsk(url:string,_options:unknown,dispatched:()=>void,gate:(start:()=>void)=>Promise<void>){
      await gate(dispatched);
      sends++;
      if(sends===1) {
        value(await f.manager.manage({action:'operation/disable',operationRef}));
        return jsonResponse(url,{answer:{plain:'withheld'}},429,{'retry-after':'60'});
      }
      return jsonResponse(url,{answer:{plain:'unexpected retry'}});
    }});
  const {f,sdk,value,request,operationRef,sessionRef}=await connectAskSdk(t,safe,idempotencyKey);
  const denied=await sdk.request(request);
  assert(!denied.ok && denied.error.code==='permission_denied');
  assert(!JSON.stringify(denied).includes('withheld'));
  value(await f.manager.manage({action:'operation/enable',operationRef,sessionRef}));
  const next=await sdk.request({...request,idempotencyKey:'75dd5d36-2cdd-4361-b613-a25fb566be01'});
  assert.equal(sends,1);
  assert(!next.ok && next.error.code==='rate_limited' && next.error.businessRequest==='not_sent');
  assert(Number(next.error.retryAfterSeconds)>0);
  assert.equal(denied.error.phase,'response');
  assert.equal(denied.error.businessRequest,'response_received');
  assert.equal(denied.error.httpStatus,429);
});

test('UCP Ask negotiates Common REST independently and signs only the discovered public route',async t=>{
  const {f,company,route,platform,business,transport,common,ask,endpoint,path,operation,idempotencyKey,body}=await askFixture(t);
  await f.client.dispatchPap(f.sessionRef,operation,{operationRef:operationRef(company,route)});
  const request=transport.calls.at(-1)!;
  assert.equal(request.url,path);
  assert.equal(request.options?.body,body);
  const headers=request.options?.headers;
  assert(headers?.['poppy-session']);
  assert.equal(jwtParts(headers['poppy-session']).payload.htu,path);
  assert.equal(headers['ucp-agent'],`profile="${platformUrl}"`);
  assert.equal(headers['idempotency-key'],idempotencyKey);
  assert.equal(headers.authorization,undefined);
  assert.equal(headers.dpop,undefined);
  const count=transport.calls.length;
  await assert.rejects(f.client.dispatchPap(f.sessionRef,{...operation,scopes:['dev.ucp.common.ask:read']}),{code:'permission_denied'});
  await assert.rejects(f.client.dispatchPap(f.sessionRef,{...operation,url:path+'?target=another'}),{code:'unsafe_destination'});
  assert.equal(transport.calls.length,count);

  // A second store user must be able to revoke a session while the merchant is thinking.
  let dispatch!:()=>void,finish!:()=>void;
  const started=new Promise<void>(resolve=>{dispatch=resolve;});
  const held=new Promise<void>(resolve=>{finish=resolve;});
  const safe=new SafeHttpsTransport();
  Object.assign(safe,{request:transport.request.bind(transport),
    async requestAsk(url:string,_options:unknown,dispatched:()=>void,gate:(start:()=>void)=>Promise<void>){
      await gate(dispatched);
      dispatch();
      await held;
      return jsonResponse(url,{answer:{plain:'late'}});
    }});
  Object.assign(f.client,{transport:safe});
  const late=f.client.dispatchPap(f.sessionRef,operation,{operationRef:operationRef(company,route)});
  const rejected=assert.rejects(late,{code:'state_conflict'});
  const timer=setTimeout(finish,3000);
  try{
    await Promise.race([started,late]);
    await f.client.store.transaction(state=>{state.sessions[f.sessionRef]!.generation++;});
  }finally{clearTimeout(timer);finish();}
  await rejected;

  const select=(merchant:Parameters<typeof negotiateUcp>[0],agent:Parameters<typeof negotiateUcp>[1])=>
    negotiateUcp(merchant,agent,origin+'/.well-known/ucp',platformUrl,origin);
  const platformWithoutCommon={ucp:{...platform.ucp,services:{}}};
  assert(!select(business,platformWithoutCommon).routes.some(value=>value.operationId==='ask_business'));
  const foreign={ucp:{...business.ucp,services:{...business.ucp.services,[common]:[{version:UCP_VERSION,transport:'rest',endpoint:'https://other.example/v1'}]}}};
  assert(!select(foreign,platform).routes.some(value=>value.operationId==='ask_business'));
  const ambiguous={ucp:{...business.ucp,services:{...business.ucp.services,[common]:[endpoint,origin].map(endpoint=>({version:UCP_VERSION,transport:'rest',endpoint}))}}};
  const shoppingRoutes=select(ambiguous,platform).routes;
  assert(shoppingRoutes.some(value=>value.operationId==='search_catalog'));
  assert(!shoppingRoutes.some(value=>value.operationId==='ask_business'));
  for (const malformed of [[null], ['not-an-entry'], [null, {version:UCP_VERSION}]]) {
    const badBusiness={ucp:{...business.ucp,capabilities:{...business.ucp.capabilities,[ask]:malformed}}};
    const badPlatform={ucp:{...platform.ucp,capabilities:{...platform.ucp.capabilities,[ask]:malformed}}};
    for (const result of [select(badBusiness,platform),select(business,badPlatform)]) {
      assert(result.routes.some(value=>value.operationId==='search_catalog'));
      assert(!result.routes.some(value=>value.operationId==='ask_business'));
    }
  }
  const askOnly={ucp:{...business.ucp,services:{[common]:[{version:UCP_VERSION,transport:'rest',endpoint}]}}};
  assert.deepEqual(select(askOnly,platform).routes.map(value=>value.operationId),['ask_business']);
});
test('An invalid optional Common resource binding leaves verified Shopping routes usable',async()=>{
  const ask='dev.ucp.common.ask',common='dev.ucp.common';
  const platform=profile(),business=profile(`${origin}/ucp/v1`);
  Object.assign(platform.ucp.services,{[common]:[{version:UCP_VERSION,transport:'rest'}]});
  Object.assign(business.ucp.services,{[common]:[{version:UCP_VERSION,transport:'rest',endpoint:`${origin}/common/v1`}]});
  for (const declaration of [platform,business]) Object.assign(declaration.ucp.capabilities,{[ask]:[{version:UCP_VERSION}]});
  const transport=fixture(),previous=transport.override!;
  const metadataUrl=`${origin}/.well-known/oauth-protected-resource/common/v1`;
  let resourceStatus: number | 'dns'=503;
  const failingDns=new SafeHttpsTransport({lookup:async()=>{
    throw Object.assign(new Error('Temporary DNS failure'),{code:'EAI_AGAIN'});
  }});
  transport.override=(url,options)=>{
    if(url===platformUrl)return jsonResponse(url,platform);
    if(url===`${origin}/.well-known/ucp`)return jsonResponse(url,business);
    if(url===metadataUrl) {
      if(resourceStatus==='dns')return failingDns.request(url,options);
      return jsonResponse(url,{resource:`${origin}/other`,scopes_supported:['unverified:scope']},resourceStatus);
    }
    return previous(url,options);
  };
  for (const status of [503,200,'dns'] as const) {
    resourceStatus=status;
    const resolved=await new PapDiscovery(transport,()=>Date.now(),platformUrl).resolve('shop.example');
    assert(resolved.routes.some(value=>value.operationId==='search_catalog'));
    assert(!resolved.routes.some(value=>value.operationId==='ask_business'));
    assert(!resolved.ucp?.capabilities.includes(ask));
    assert.equal(resolved.ucp?.commonEndpoint,undefined);
    assert(!resolved.scopes.includes('unverified:scope'));
    assert(!resolved.sources.some(value=>value.url===metadataUrl));
  }
});
test('Frontvia reads require matching extension versions and parents on both profiles',()=>{
  const store='com.frontvia.shopping.store_context', history='com.frontvia.shopping.order_history';
  const withExtensions=(endpoint?:string)=>{
    const result=profile(endpoint);
    Object.assign(result.ucp.capabilities,{
      [store]:[{version:UCP_VERSION,extends:'dev.ucp.shopping.catalog.search'}],
      [history]:[{version:UCP_VERSION,extends:'dev.ucp.shopping.order'}],
    });
    return result;
  };
  const business=withExtensions(`${origin}/ucp/v1`), platform=withExtensions();
  const negotiate=(b=business,p=platform)=>negotiateUcp(b,p,`${origin}/.well-known/ucp`,platformUrl,origin);
  const {routes}=negotiate();
  const route=(id:string)=>routes.find(route=>route.operationId===id)!;
  assert.deepEqual([route('get_store_context').template,route('list_orders').template],
    [`${origin}/ucp/v1/store-context`,`${origin}/ucp/v1/orders`]);
  assert(isUcpRead(route('get_store_context'))&&isUcpRead(route('list_orders')));
  assert.deepEqual(route('get_store_context').parameters,[]);
  assert.deepEqual(route('list_orders').parameters,
    ['limit','cursor'].map(name=>({name,in:'query',required:false})));
  for(const [name,parent] of [[store,'dev.ucp.shopping.catalog.search'],[history,'dev.ucp.shopping.order']] as const){
    const id=name===store?'get_store_context':'list_orders';
    for(const side of ['business','platform']){
      for(const invalid of ['version','extends','parent']){
        const b=structuredClone(business),p=structuredClone(platform);
        const capabilities=(side==='business'?b:p).ucp.capabilities;
        if(invalid==='parent')delete capabilities[parent];
        else Object.assign(capabilities[name]![0]!,{[invalid]:'invalid'});
        assert(!negotiate(b,p).routes.some(route=>route.operationId===id));
      }
    }
  }
});
test('PAP binds a cross-origin UCP endpoint without enabling Frontvia merchant reads',async t=>{
  const apiOrigin='https://api.shop.example', endpoint=apiOrigin+'/ucp/v1';
  const store='com.frontvia.shopping.store_context', history='com.frontvia.shopping.order_history';
  const confirmation='com.frontvia.shopping.checkout_confirmation';
  const transport=fixture(),previous=transport.override!;
  transport.override=(url,options)=>{
    if(url===apiOrigin+'/.well-known/oauth-protected-resource/ucp/v1')
      return jsonResponse(url,{resource:endpoint});
    if(url!==platformUrl && url!==origin+'/.well-known/ucp')return previous(url,options);
    const data=profile(url===platformUrl?undefined:endpoint);
    Object.assign(data.ucp.capabilities,{
      [store]:[{version:UCP_VERSION,extends:'dev.ucp.shopping.catalog.search'}],
      [history]:[{version:UCP_VERSION,extends:'dev.ucp.shopping.order'}],
      [confirmation]:[{version:UCP_VERSION,extends:'dev.ucp.shopping.checkout'}],
    });
    return jsonResponse(url,data);
  };
  const f=await setup(t,transport);
  const state=await f.client.store.read(),company=state.companies[f.companyRef]!;
  assert.equal(company.ucp?.endpoint,endpoint);
  assert(!company.ucp?.capabilities.includes(store));
  assert(!company.ucp?.capabilities.includes(history));
  assert(company.routes.some(route=>route.operationId==='prepare_checkout'));
  const search=company.routes.find(route=>route.operationId==='search_catalog')!;
  assert.equal(search.resource,endpoint);
  assert.equal(search.template,endpoint+'/catalog/search');
  await f.client.dispatchPap(f.sessionRef,{url:search.template,method:'POST',body:'{}'});
  const sent=transport.calls.at(-1)!;
  assert.equal(sent.url,search.template);
  assert(sent.options?.headers?.['poppy-session']);
  const count=transport.calls.length;
  for(const path of ['/store-context','/orders'])
    await assert.rejects(f.client.dispatchPap(f.sessionRef,{url:endpoint+path}),{code:'unsafe_destination'});
  assert.equal(transport.calls.length,count);
});
test('Frontvia order history uses the negotiated PAP Session and only its allowed query names',async t=>{
  const transport=fixture(),previous=transport.override!;
  transport.override=(url,options)=>{
    if(url!==platformUrl && url!==`${origin}/.well-known/ucp`)return previous(url,options);
    const data=profile(url===platformUrl?undefined:`${origin}/ucp/v1`);
    Object.assign(data.ucp.capabilities,{
      'com.frontvia.shopping.order_history':[{version:UCP_VERSION,extends:'dev.ucp.shopping.order'}],
      'com.frontvia.shopping.store_context':[{version:UCP_VERSION,extends:'dev.ucp.shopping.catalog.search'}],
    });
    return jsonResponse(url,data);
  };
  const f=await setup(t,transport),url=`${origin}/ucp/v1/orders?limit=3&cursor=next`;
  const state=await f.client.store.read(),company=state.companies[f.companyRef]!;
  const history=company.routes.find(route=>route.operationId==='list_orders')!;
  const reference=operationRef(company,history);
  assert.throws(()=>prepareOperation(state,{operationRef:reference}),{code:'permission_denied'});
  state.product={operations:{[reference]:{companyRef:company.ref,sessionRef:f.sessionRef,
    method:history.method,template:history.template,resource:history.resource,scopes:[],generation:1}}};
  assert.equal(prepareOperation(state,{operationRef:reference,query:{limit:'3',cursor:'next'}}).operation.url,url);
  assert.throws(()=>prepareOperation(state,{operationRef:reference,query:{destination:'other'}}),{code:'unsafe_destination'});
  await f.client.dispatchPap(f.sessionRef,{url});
  const sent=transport.calls.at(-1)!;
  assert.equal(sent.url,url);
  assert(sent.options?.headers?.['poppy-session']);
  assert.equal(sent.options?.headers?.['ucp-agent'],`profile="${platformUrl}"`);
  const count=transport.calls.length;
  for(const path of ['/orders?tenant_id=other','/orders?limit=1&limit=3','/store-context?cursor=next'])
    await assert.rejects(f.client.dispatchPap(f.sessionRef,{url:`${origin}/ucp/v1${path}`}),{code:'unsafe_destination'});
  assert.equal(transport.calls.length,count);
});
test('PAP rejects malformed preferred versions and incompatible offers without following an alternate',async()=>{
  for(const [version,alternate] of [['1.x','0.4'],['1.0.1','1.0'],['0.3','0.2'],['2.0','2.1']] as const){
    const transport=fixture();
    transport.override=url=>jsonResponse(url,{protocol_version:version,supported_versions:{[alternate]:`${origin}/poppy/${alternate}.json`},organization:{name:'Shop',domain:'shop.example'}});
    await assert.rejects(new PapDiscovery(transport,()=>Date.now(),platformUrl).resolve('shop.example'),{code:'unsupported_profile'});
    assert.equal(transport.calls.length,1);
  }
});
test('Session pins version and extension headers and protects caller overrides',async t=>{
  const f=await setup(t,fixture('1.1'));await f.client.dispatchPap(f.sessionRef,{url:`${origin}/ucp/v1/catalog/search`,method:'POST',body:'{}'});
  const sent=f.transport.calls.at(-1)!.options!.headers!;
  assert.equal(sent['poppy-version'],'1.0');assert.equal(sent['poppy-extensions'],'"ucp";v="1"');assert.equal(sent['ucp-agent'],`profile="${platformUrl}"`);
  for(const header of ['Poppy-Version','Poppy-Extensions','UCP-Agent','Signature','Signature-Input','Content-Digest'])await assert.rejects(f.client.dispatchPap(f.sessionRef,{url:`${origin}/api/cart`,headers:{[header]:'bad'}}));
  await f.client.store.transaction(state=>{delete (state.sessions[f.sessionRef] as Partial<typeof state.sessions[string]>).protocolVersion;});
  const count=f.transport.calls.length;
  await assert.rejects(f.client.dispatchPap(f.sessionRef,{url:`${origin}/api/cart`}),{code:'version_unsupported'});
  assert.equal(f.transport.calls.length,count);
});
test('PAR is preferred, carries consent, assertion and the same DPoP key as token exchange',async t=>{
  const transport=new FixtureTransport();transport.mode='account';
  transport.override=url=>url.includes('oauth-authorization-server')?jsonResponse(url,{issuer:transport.issuer,protected_resources:[origin],token_endpoint:`${transport.issuer}/token`,authorization_endpoint:`${transport.issuer}/authorize`,revocation_endpoint:`${transport.issuer}/revoke`,pushed_authorization_request_endpoint:`${transport.issuer}/par`,require_pushed_authorization_requests:true,grant_types_supported:['authorization_code','refresh_token'],token_endpoint_auth_methods_supported:['private_key_jwt'],code_challenge_methods_supported:['S256'],dpop_signing_alg_values_supported:['ES256']}):url.endsWith('/par')?jsonResponse(url,{request_uri:'urn:ietf:params:oauth:request_uri:test',expires_in:60},201):undefined;
  const f=await setup(t,transport);const login=await f.client.startSignIn(f.subjectRef,{scopes:['orders:read'],resource:origin,redirectUri:'https://agent.example/pap-callback',callbackMode:'handoff'});
  const url=new URL(login.authorizationUrl);assert.deepEqual([...url.searchParams.keys()].sort(),['client_id','request_uri']);
  const par=transport.calls.find(c=>c.url.endsWith('/par'))!;const fields=new URLSearchParams(par.options!.body);assert.equal(fields.get('prompt'),'consent');assert(fields.get('client_assertion'));assert(par.options!.headers!.dpop);assert(!par.options!.headers!['poppy-session']);
  const state=await f.client.store.read(),tx=state.transactions[login.transactionRef]!;
  const result=await f.client.completeSignIn(tx.ref,{state:tx.state,iss:tx.issuer,code:'fixture-code'});
  assert.equal((await f.client.store.read()).grants[result.grantRef]!.dpopKey!.handle,tx.dpopKey!.handle);
});
test('resource tokens rotate one shared refresh grant with its original DPoP key',async t=>{
  const transport=new FixtureTransport();transport.mode='account';const f=await setup(t,transport);
  const login=await f.client.startSignIn(f.subjectRef,{scopes:['orders:read'],resource:origin,redirectUri:'https://agent.example/pap-callback',callbackMode:'handoff'});
  const tx=(await f.client.store.read()).transactions[login.transactionRef]!;const result=await f.client.completeSignIn(tx.ref,{state:tx.state,iss:tx.issuer,code:'fixture-code'});
  const original=(await f.client.store.read()).grants[result.grantRef]!;
  await f.client.store.transaction(state=>state.companies[f.companyRef]!.routes.push({method:'GET',template:`${origin}/api/second`,resource:`${origin}/second`}));
  await f.client.refreshAccountGrant(result.grantRef,undefined,`${origin}/second`);
  const state=await f.client.store.read();assert.equal(Object.keys(state.grants).length,1);assert.equal(state.grants[result.grantRef]!.resource,`${origin}/second`);assert.equal(state.grants[result.grantRef]!.dpopKey!.handle,original.dpopKey!.handle);
});

test('UCP writes require UUID idempotency and always supply a UUID Request-Id',async t=>{
  const f=await setup(t);
  for(const idempotencyKey of [undefined,'legacy-command'])await assert.rejects(f.client.dispatchPap(f.sessionRef,{url:`${origin}/ucp/v1/carts`,method:'POST',body:'{}',idempotencyKey}));
  assert(!f.transport.calls.some(call=>call.url===`${origin}/ucp/v1/carts`));
  const idempotencyKey='7a66afff-4d4a-4d28-9dfb-247e7e72f7f1';await f.client.dispatchPap(f.sessionRef,{url:`${origin}/ucp/v1/carts`,method:'POST',body:'{}',idempotencyKey});
  const headers=f.transport.calls.at(-1)!.options!.headers!;assert.equal(headers['idempotency-key'],idempotencyKey);assert.match(headers['request-id']!,/^[a-f0-9-]{36}$/);
});
test('version_unsupported refreshes without retrying or changing the Session',async t=>{
  const discovery = `${origin}/.well-known/poppy.json`;
  const target = `${origin}/api/cart`;
  for (const outcome of ['unchanged', 'unsupported', 'changed issuer'] as const) await t.test(outcome, async t => {
    const f = await setup(t);
    const before = await f.client.store.read();
    const previous = f.transport.override!;
    const callCount = f.transport.calls.length;
    if (outcome === 'changed issuer') f.transport.mode = 'account';
    f.transport.override = (url, options) => {
      if (url === target) return jsonResponse(url, { error: 'version_unsupported' }, 400);
      if (url === discovery && outcome === 'unsupported') return jsonResponse(url, {
        protocol_version: '2.0', organization: { name: 'Shop', domain: 'shop.example' },
      });
      return previous(url, options);
    };
    await assert.rejects(f.client.dispatchPap(f.sessionRef,{url:target}),
      {code: outcome === 'changed issuer' ? 'namespace_changed' : 'version_unsupported'});
    const calls = f.transport.calls.slice(callCount);
    assert.equal(calls.filter(call => call.url === target).length, 1);
    assert.equal(calls.filter(call => call.url === discovery).length, 1);
    assert.equal(calls.find(call => call.url === discovery)?.options?.headers?.['poppy-session'], undefined);
    const after = await f.client.store.read();
    assert.deepEqual(after.sessions, before.sessions);
    if (outcome === 'unsupported') assert.deepEqual(after.companies, before.companies);
    if (outcome === 'changed issuer') {
      assert.deepEqual(after.companies, { ...before.companies,
        [f.companyRef]: { ...before.companies[f.companyRef], expiresAt: 0 } });
      await assert.rejects(f.client.dispatchPap(f.sessionRef,{url:target}), {code:'namespace_changed'});
      assert.equal(f.transport.calls.filter(call => call.url === target).length, 1);
      const explicitlyDiscovered = await f.client.resolvePapCompany('shop.example');
      assert.notEqual(explicitlyDiscovered.companyRef, f.companyRef);
    }
  });
});
test('UCP Session errors require the detected channel, error envelope and HTTP 400', async t => {
  const f = await setup(t);
  const before = (await f.client.store.read()).sessions[f.sessionRef]!.sid;
  const cart = `${origin}/ucp/v1/carts/cart_one`;
  const error = (code: string, version = UCP_VERSION) => ({
    ucp: { version, status: 'error' }, messages: [{ type: 'error', code, content: code }],
  });
  const previous = f.transport.override!;
  const cases = [
    { url: cart, status: 401, body: error('authentication_required') },
    { url: cart, status: 409, body: error('session_ended') },
    { url: cart, status: 400, body: error('session_ended', '2026-01-01') },
    { url: cart, status: 400, body: { ...error('session_ended'), ucp: { version: UCP_VERSION } } },
    { url: cart, status: 400, body: { ...error('session_ended'), messages: [{ type: 'warning', code: 'session_ended' }] } },
    { url: cart, status: 400, body: { error: 'session_ended' } },
    { url: `${origin}/api/cart`, status: 400, body: error('session_ended') },
  ];
  for (const {url, status, body} of cases) {
    f.transport.override = (target, options) => target === url ? jsonResponse(url, body, status) : previous(target, options);
    assert.equal((await f.client.dispatchPap(f.sessionRef, {url})).status, status);
  }
  for (const code of ['invalid_session', 'version_unsupported']) {
    f.transport.override = (target, options) => target === cart ? jsonResponse(cart, error(code), 400) : previous(target, options);
    await assert.rejects(f.client.dispatchPap(f.sessionRef, {url:cart}), {code});
  }
  assert.equal((await f.client.store.read()).sessions[f.sessionRef]!.sid, before);
});
test('UCP session_ended rotates once and retries only within the existing consent policy', async t => {
  const f = await setup(t);
  const cart = `${origin}/ucp/v1/carts`;
  const previous = f.transport.override!;
  f.transport.override = (url, options) => url === cart ? jsonResponse(url, {
    ucp: { version: UCP_VERSION, status: 'error' },
    messages: [{ type: 'error', code: 'session_ended', content: 'Session ended' }],
  }, 400) : previous(url, options);

  const operation = { url: cart, method: 'POST', body: '{"line_items":[]}', idempotencyKey: '7a66afff-4d4a-4d28-9dfb-247e7e72f7f1' };
  await assert.rejects(f.client.dispatchPap(f.sessionRef, operation), { code: 'session_ended' });
  const calls = f.transport.calls.filter(call => call.url === cart);
  assert.equal(calls.length, 2);
  const [first, second] = calls.map(call => call.options!.headers!['poppy-session']!);
  assert.notEqual(jwtParts(first!).payload.sid, jwtParts(second!).payload.sid);
  for (const call of calls) {
    assert.equal(call.options!.headers!['idempotency-key'], operation.idempotencyKey);
    assert.equal(call.options!.body, operation.body);
  }

  await assert.rejects(f.client.dispatchPap(f.sessionRef, operation, {singleOperation: true}), { code: 'session_ended' });
  assert.equal(f.transport.calls.filter(call => call.url === cart).length, 3);
});
test('service PRM must match its exact resource rather than broad origin metadata',async()=>{
  const transport=fixture(),prior=transport.override!;transport.override=(url,options)=>url===`${origin}/.well-known/oauth-protected-resource/ucp/v1`?jsonResponse(url,{resource:origin}):prior(url,options);
  await assert.rejects(new PapDiscovery(transport,()=>Date.now(),platformUrl).resolve('shop.example'));
});

test('legacy Company aliases retain the buyer ID while opening a current-version Session',async t=>{
  const f=await setup(t);
  const before=await f.client.store.read();
  const original=before.subjects[f.subjectRef]!;
  const current=original.companyRef;
  await f.client.store.transaction(state=>{
    const legacy={...state.companies[current]!,ref:'legacy-company-alias',generation:0};
    delete (legacy as Partial<typeof legacy>).protocolVersion;
    delete legacy.ucp;
    state.companies[legacy.ref]=legacy;
    state.subjects[f.subjectRef]!.companyRef=legacy.ref;
    delete (state.sessions[f.sessionRef] as Partial<typeof state.sessions[string]>).protocolVersion;
  });
  const next=await f.client.getOrCreatePapUser(current);
  assert.notEqual(next.subjectRef,f.subjectRef);
  const session=await f.client.openPapSession(next.subjectRef);
  const state=await f.client.store.read();
  assert.equal(state.subjects[next.subjectRef]!.userId,original.userId);
  assert.equal(state.subjects[f.subjectRef]!.companyRef,'legacy-company-alias');
  assert.equal(state.sessions[session.sessionRef]!.protocolVersion,'1.0');
  assert.equal(state.sessions[f.sessionRef]!.protocolVersion,undefined);
});

test('catalog and checkout require a common Fulfillment parent at the negotiated version', () => {
  const fulfillment = 'dev.ucp.shopping.fulfillment', checkout = 'dev.ucp.shopping.checkout', catalog = 'dev.ucp.shopping.catalog.search';
  const make = (parents: string[], endpoint?: string) => {
    const doc = profile(endpoint);
    Object.assign(doc.ucp.capabilities, { [fulfillment]: [{ version: UCP_VERSION, extends: parents }] });
    return doc;
  };
  const select = (business: string[], platform: string[]) => negotiateUcp(make(business,origin + '/ucp/v1'),make(platform),
    origin + '/.well-known/ucp',platformUrl,origin).ucp;
  assert.deepEqual(select([checkout,catalog],[catalog]).fulfillmentParents, [catalog]);
  for (const parents of [[checkout,catalog],[catalog,checkout]]) {
    const business = make([],origin + '/ucp/v1');
    const platform = make([catalog]);
    delete platform.ucp.capabilities[checkout];
    Object.assign(business.ucp.capabilities, {
      [fulfillment]: parents.map(parent => ({version: UCP_VERSION, extends: parent})),
    });
    const {ucp} = negotiateUcp(business,platform,origin + '/.well-known/ucp',platformUrl,origin);
    assert(ucp.capabilities.includes(fulfillment));
    assert.deepEqual(ucp.fulfillmentParents, [catalog]);
  }
  const disjoint = select([catalog],[checkout]);
  assert.deepEqual(disjoint.fulfillmentParents, []);
  assert(!disjoint.capabilities.includes(fulfillment));
});

test('Ask checks the selected discovery generation before approval and again before signing',async t=>{
  const {transport,path,idempotencyKey}=await askFixture(t);
  const {f,sdk,value,request}=await connectAskSdk(t,transport,idempotencyKey);
  const generation=async()=>value(await sdk.status()).companies[0].discoveryGeneration as number;
  const pinned={...request,expectedAskDiscoveryGeneration:await generation()};
  f.policy.set('read','ask');
  let approval!:()=>void;
  const waiting=new Promise<void>(resolve=>{approval=resolve;});
  const pending=sdk.request(pinned,undefined,phase=>{if(phase==='approval')approval();});
  await Promise.race([waiting,pending]);
  assert.equal(f.consent.requests,1);
  // Same route, session and metadata, but the store was checked against an older discovery.
  value(await sdk.connect('shop.example'));
  const latest=await generation();
  assert(latest>pinned.expectedAskDiscoveryGeneration);
  f.consent.approve();
  const during=await pending;
  assert(!during.ok && during.error.code==='state_conflict' && during.error.businessRequest==='not_sent');
  const stale=await sdk.request(pinned);
  assert(!stale.ok && stale.error.code==='state_conflict' && stale.error.businessRequest==='not_sent');
  assert.equal(f.consent.requests,1);
  assert.equal(f.host.sessionCount,0);
  assert(!transport.calls.some(call=>call.url===path));
  f.policy.set('read','allow');
  const current={...request,expectedAskDiscoveryGeneration:latest};
  assert.equal(value(await sdk.request(current)).status,200);
  const sent=transport.calls.filter(call=>call.url===path);
  assert.equal(sent.length,1);
  assert.equal(sent[0]!.options?.body,JSON.stringify(request.body));
  assert(!Object.keys(sent[0]!.options!.headers!).some(key=>/discovery|binding/i.test(key)));
  const catalog=value(await sdk.operations()).find((op:any)=>op.operationId==='search_catalog');
  for (const invalid of [
    {...current,expectedAskBinding:undefined},
    {...current,operationRef:catalog.operationRef,expectedAskBinding:undefined},
    ...[0,-1,1.5,Number.MAX_SAFE_INTEGER+1].map(expectedAskDiscoveryGeneration=>({...current,expectedAskDiscoveryGeneration})),
  ]) {
    const result=await sdk.request(invalid);
    assert(!result.ok && result.error.businessRequest==='not_sent');
  }
  assert.equal(f.host.sessionCount,1);
});

test('Ask keeps a dispatched reply after identical rediscovery with a pinned generation',async t=>{
  const {transport,idempotencyKey}=await askFixture(t);
  const safe=new SafeHttpsTransport();
  safe.request=transport.request.bind(transport);
  const {sdk,value,request}=await connectAskSdk(t,safe,idempotencyKey);
  const generation=async()=>value(await sdk.status()).companies[0].discoveryGeneration as number;
  const expectedAskDiscoveryGeneration=await generation();
  safe.requestAsk=async(url,_options,dispatched,gate)=>{
    await gate!(dispatched);
    value(await sdk.connect('shop.example'));
    return jsonResponse(url,{answer:{plain:'Size up once.'}});
  };
  const answer=value(await sdk.request({...request,expectedAskDiscoveryGeneration}));
  assert.equal(answer.body.answer.plain,'Size up once.');
  assert(await generation()>expectedAskDiscoveryGeneration);
});

for (const autoConnect of [false, true]) for (const mode of ['regular', 'anonymous'] as const) test(
  'Ask pins the approved session across disable and re-enable, autoConnect='+autoConnect+' mode='+mode, async t => {
  const {transport, path, idempotencyKey} = await askFixture(t);
  const f = await productFixture(t, {autoConnect, businessConsumers:['example/shop'], transport, ucpPlatformProfileUrl:platformUrl});
  const context = [...f.loader.entries()].find(entry => entry.options.name === 'example/shop')!.fiber!.ctx;
  const sdk = f.service.acquireBusiness(context);
  const value = (r: {ok:boolean; value?:unknown}) => { assert(r.ok); return r.value as any; };
  if (!autoConnect) value(await f.select());
  const company = autoConnect ? value(await sdk.connect('shop.example')).company
    : value(await f.manager.manage({action:'company/discover', domain:'shop.example'}));
  const isAsk = (op:{operationId:string}) => op.operationId === 'ask_business';
  const {operationRef} = value(await f.manager.operations()).find(isAsk);
  const read = async () => value(await sdk.operations()).find(isAsk);
  const connect = async () => value(await f.manager.manage({action:'session/connect',companyRef:company.companyRef,mode}));
  const enable = async (sessionRef:string) => value(await f.manager.manage({action:'operation/enable',operationRef,sessionRef}));
  const implicit = autoConnect && mode === 'regular';
  const owner = implicit ? value(await f.manager.status()).sessions[0] : await connect();
  if (!implicit) await enable(owner.sessionRef);
  const first = await read();
  const other = await connect();
  const current = await read();
  assert.match(current.askBinding, /^[a-f0-9]{64}$/);
  assert.equal(first.askBinding, current.askBinding);
  const unbound = {operationRef:first.operationRef, idempotencyKey, body:{query:'Does it fit?'}};
  const rejectUnbound = async () => {
    const result = await sdk.request(unbound);
    assert(!result.ok && result.error.code === 'state_conflict' && result.error.businessRequest === 'not_sent');
  };
  await rejectUnbound();
  assert.equal(transport.calls.filter(c => c.url === path).length, 0);
  const request = {...unbound, expectedAskBinding:first.askBinding};
  assert.equal(value(await sdk.request(request)).status, 200);
  const count = () => transport.calls.filter(c => c.url === path).length;
  const before = count();
  assert.equal(before, 1);
  value(await f.manager.manage({action:'operation/disable',operationRef}));
  if (autoConnect) value(await sdk.connect('shop.example'));
  assert.equal((await read())?.askBinding, undefined);
  const disabled = await sdk.request(request);
  assert(!disabled.ok && disabled.error.businessRequest === 'not_sent');
  assert.equal(count(), before);
  await enable(owner.sessionRef);
  assert.equal((await read()).askBinding, first.askBinding);
  await enable(other.sessionRef);
  const next = await read();
  assert.equal(next.operationRef, first.operationRef);
  assert.notEqual(next.askBinding, first.askBinding);
  await rejectUnbound();
  const stale = await sdk.request(request);
  assert(!stale.ok && stale.error.code === 'state_conflict' && stale.error.businessRequest === 'not_sent');
  assert.equal(count(), before);
  assert.equal(value(await sdk.request({...request,expectedAskBinding:next.askBinding,idempotencyKey:'83b11c34-97a0-4995-bbdc-15199534ddb3'})).status, 200);
  assert.equal(count(), before + 1);
  assert.equal(transport.calls.filter(c=>c.url===path).at(-1)?.options?.body,JSON.stringify(request.body));
  // The ordinary PAP tool never consumes the private business binding.
  assert.equal(value(await f.execute('pap_operations')).find(isAsk).askBinding, undefined);
  assert.equal(value(await f.execute('pap_request',{...unbound,idempotencyKey:'08cf087a-dfdf-4caf-8492-97309d569416'})).status, 200);
  assert.equal(count(), before + 2);
  const [initial, switched, ordinary] = transport.calls.filter(c => c.url === path)
    .map(c => jwtParts(c.options!.headers!['poppy-session']!).payload.sid);
  assert.notEqual(switched, initial);
  assert.equal(ordinary, switched);
});

test('Ask cannot be enabled on a public session opened before UCP negotiation', async t => {
  const {transport, path, idempotencyKey} = await askFixture(t);
  const previous = transport.override!;
  let upgraded = false;
  transport.override = (url,options) => !upgraded && url.endsWith('/poppy.json')
    ? jsonResponse(url,{protocol_version:'1.0',organization:{name:'Shop',domain:'shop.example'},
      extensions:{},apis:[{type:'openapi',url:origin+'/openapi.json'}]})
    : previous(url,options);
  const f = await productFixture(t, {autoConnect:true, businessConsumers:['example/shop'], transport, ucpPlatformProfileUrl:platformUrl});
  const context = [...f.loader.entries()].find(entry => entry.options.name === 'example/shop')!.fiber!.ctx;
  const sdk = f.service.acquireBusiness(context);
  const value = (r: {ok:boolean; value?:unknown}) => { assert(r.ok); return r.value as any; };
  value(await sdk.connect('shop.example'));
  const old = value(await sdk.status()).sessions[0].sessionRef;
  upgraded = true;
  value(await sdk.connect('shop.example'));
  const current = value(await sdk.status()).sessions.find((s:{sessionRef:string})=>s.sessionRef!==old);
  const read = async () => value(await sdk.operations()).find((op:{operationId:string})=>op.operationId==='ask_business');
  const {operationRef} = await read();
  value(await f.manager.manage({action:'operation/disable',operationRef}));
  const stale = await f.manager.manage({action:'operation/enable',operationRef,sessionRef:old});
  assert(!stale.ok && stale.error.code==='operation_reauthorization_required');
  assert.equal((await read()).blocked,true);
  assert.equal(transport.calls.filter(c=>c.url===path).length,0);
  value(await f.manager.manage({action:'operation/enable',operationRef,sessionRef:current.sessionRef}));
  const {askBinding} = await read();
  assert.match(askBinding,/^[a-f0-9]{64}$/);
  assert.equal(value(await sdk.request({operationRef,expectedAskBinding:askBinding,idempotencyKey,body:{query:'Does it fit?'}})).status,200);
});

test('a persisted pre-UCP approval exposes neither a usable binding nor a dispatch',async t=>{
  const {f,company,route,idempotencyKey} = await askFixture(t);
  const state = await f.client.store.read();
  const reference = operationRef(company,route);
  state.sessions[f.sessionRef]!.extensions = {};
  state.product = {operations:{[reference]:{companyRef:company.ref,method:route.method,template:route.template,
    resource:route.resource,sessionRef:f.sessionRef,scopes:[],generation:state.generation}}};
  const entry = publicOperations(state,false,false,true).find((op:any)=>op.operationRef===reference) as any;
  assert.equal(entry.askBinding,undefined);
  assert.equal(entry.unavailableReason,'operation_reauthorization_required');
  assert.throws(()=>prepareOperation(state,{operationRef:reference,idempotencyKey,body:{query:'Question'}}),
    {code:'operation_reauthorization_required'});
});

for (const scenario of ['regular','anonymous','disconnected','new-anonymous'] as const) test(
  'Ask recovery when extensions change without a protocol version change: '+scenario, async t => {
    const mode = scenario === 'regular' ? 'regular' : 'anonymous';
    const {transport, path, idempotencyKey} = await askFixture(t);
    const f = await productFixture(t,{autoConnect:true,businessConsumers:['example/shop'],transport,ucpPlatformProfileUrl:platformUrl});
    const context = [...f.loader.entries()].find(entry => entry.options.name === 'example/shop')!.fiber!.ctx;
    const sdk = f.service.acquireBusiness(context);
    const value = (r:{ok:boolean;value?:unknown}) => { assert(r.ok); return r.value as any; };
    const {company} = value(await sdk.connect('shop.example'));
    const read = async () => value(await sdk.operations()).find((op:any)=>op.operationId==='ask_business');
    const {operationRef} = await read();
    const old = mode==='regular' ? value(await f.manager.status()).sessions[0]
      : value(await f.manager.manage({action:'session/connect',companyRef:company.companyRef,mode}));
    const enable = (sessionRef:string)=>f.manager.manage({action:'operation/enable',operationRef,sessionRef});
    value(await enable(old.sessionRef));
    const original = await read();
    const previous = transport.override!;
    transport.override = (url,options) => url.endsWith('/poppy.json')
      ? jsonResponse(url,{protocol_version:'1.0',organization:{name:'Shop',domain:'shop.example'},
          extensions:{ucp:[{version:'1'}],operations:[{version:'3'}]},apis:[{type:'openapi',url:origin+'/openapi.json'}]})
      : previous(url,options);
    const engine = (f.service as unknown as {client:PapClient}).client;
    await engine.resolvePapCompany('shop.example');
    assert.equal((await read()).unavailableReason,'operation_reauthorization_required');
    assert.equal((await read()).askBinding,undefined);
    const status = value(await f.manager.status()).sessions.find((s:any)=>s.sessionRef===old.sessionRef);
    const hint = async () => value(await f.manager.operations()).find((op:any)=>op.operationRef===operationRef).reauthorization;
    if (mode==='regular') {
      assert.equal(status.staleVersion,true);
      // Business rediscovery can open a compatible session, but cannot approve it.
      value(await sdk.connect('shop.example'));
      assert.equal((await read()).askBinding,undefined);
      assert.equal((await read()).unavailableReason,'operation_reauthorization_required');
      assert(!(await sdk.request({operationRef,idempotencyKey,body:{query:'Does it fit?'},expectedAskBinding:original.askBinding})).ok);
      assert.equal(transport.calls.filter(call=>call.url===path).length,0);
      const next = value(await f.manager.manage({action:'session/reconnect',sessionRef:old.sessionRef}));
      assert.notEqual(next.sessionRef,old.sessionRef);
      assert.equal((await hint()).sessionRef,next.sessionRef);
      value(await enable(next.sessionRef));
    } else {
      const oldRef = (await hint()).anonymousSessionRef;
      assert.equal(oldRef,old.sessionRef);
      const restart = () => f.manager.manage({action:'operation/restart-anonymous',operationRef,previousSessionRef:oldRef});
      if (scenario !== 'anonymous') {
        value(await f.manager.manage({action:'session/disconnect',sessionRef:oldRef}));
        const state = await engine.store.read();
        assert.equal(state.subjects[state.sessions[oldRef]!.subjectRef],undefined);
        assert.equal((await read()).askBinding,undefined);
        assert.equal((await read()).reauthorization,undefined);
        assert.deepEqual(await hint(),{scopes:[],anonymousSessionRef:oldRef});
        const regular = value(await f.manager.status()).sessions.find((s:any)=>!s.anonymous && s.connected);
        const fresh = value(await f.manager.manage({action:'session/reconnect',sessionRef:regular.sessionRef}));
        assert.equal((await enable(fresh.sessionRef)).ok,false);
      }
      if (scenario === 'new-anonymous') {
        const next = value(await f.manager.manage({action:'session/connect',companyRef:company.companyRef,mode}));
        value(await enable(next.sessionRef));
      } else value(await restart());
      assert.equal((await restart()).ok,false);
      assert.equal(await hint(),undefined);
      assert.equal(status.staleVersion,true);
    }
    const next = await read();
    assert.notEqual(next.askBinding,original.askBinding);
    assert.match(next.askBinding,/^[a-f0-9]{64}$/);
    const request = {operationRef,idempotencyKey,body:{query:'Does it fit?'}};
    const denied = await sdk.request({...request,expectedAskBinding:original.askBinding});
    assert(!denied.ok && denied.error.businessRequest==='not_sent');
    assert.equal(transport.calls.filter(c=>c.url===path).length,0);
    assert.equal(value(await sdk.request({...request,expectedAskBinding:next.askBinding})).status,200);
    assert.equal(transport.calls.filter(c=>c.url===path).length,1);
  });

test('regular Ask reconnect exposes explicit reauthorization without a version change',async t=>{
  const {transport,path,idempotencyKey}=await askFixture(t);
  const f=await productFixture(t,{autoConnect:true,businessConsumers:['example/shop'],transport,ucpPlatformProfileUrl:platformUrl});
  const context=[...f.loader.entries()].find(entry=>entry.options.name==='example/shop')!.fiber!.ctx;
  const sdk=f.service.acquireBusiness(context);
  const value=(r:{ok:boolean;value?:unknown})=>{assert(r.ok);return r.value as any;};
  const {company}=value(await sdk.connect('shop.example'));
  const ask=(ops:any[])=>ops.find(op=>op.operationId==='ask_business');
  const read=async()=>ask(value(await sdk.operations()));
  const owner=async()=>ask(value(await f.manager.operations()));
  const old=value(await f.manager.status()).sessions[0];
  const {operationRef,askBinding}=await read();
  assert.ok(askBinding);
  value(await f.manager.manage({action:'session/disconnect',sessionRef:old.sessionRef}));
  assert.equal((await read()).enabled,false);
  assert.deepEqual((await owner()).reauthorization,{scopes:[]});
  const next=value(await f.manager.manage({action:'session/connect',companyRef:company.companyRef}));
  value(await sdk.connect('shop.example'));
  const pending=await read();
  assert.equal(pending.askBinding,undefined);
  assert.equal(pending.unavailableReason,'operation_reauthorization_required');
  assert.equal(pending.reauthorization,undefined);
  assert.deepEqual((await owner()).reauthorization,{scopes:[],sessionRef:next.sessionRef});
  const send=(expectedAskBinding:string)=>sdk.request({operationRef,idempotencyKey,expectedAskBinding,body:{query:'Material?'}});
  assert(!(await send(askBinding)).ok);
  const unrelated=value(await f.manager.manage({action:'session/connect',companyRef:company.companyRef,mode:'anonymous'}));
  const enable=(sessionRef:string)=>f.manager.manage({action:'operation/enable',operationRef,sessionRef});
  assert(!(await enable(unrelated.sessionRef)).ok);
  value(await enable(next.sessionRef));
  const current=await read();
  assert.equal(current.enabled,true);
  assert.notEqual(current.askBinding,askBinding);
  assert(!(await send(askBinding)).ok);
  assert.equal(transport.calls.filter(call=>call.url===path).length,0);
  assert.equal(value(await send(current.askBinding)).status,200);
  assert.equal(transport.calls.filter(call=>call.url===path).length,1);
});

for (const anonymous of [true,false]) test('late Ask remains bound after disconnect, anonymous='+anonymous,async t=>{
  const {transport,path,idempotencyKey,business,ask:cap}=await askFixture(t);
  delete business.ucp.capabilities[cap];
  const f=await productFixture(t,{autoConnect:true,businessConsumers:['example/shop'],transport,ucpPlatformProfileUrl:platformUrl});
  const context=[...f.loader.entries()].find(entry=>entry.options.name==='example/shop')!.fiber!.ctx;
  const sdk=f.service.acquireBusiness(context);
  const value=(r:{ok:boolean;value?:unknown})=>{assert(r.ok);return r.value as any};
  const read=async()=>value(await sdk.operations()).find((op:any)=>op.operationId==='ask_business');
  const {company}=value(await sdk.connect('shop.example'));
  const session=value(await f.manager.status()).sessions[0];
  assert.equal(await read(),undefined);
  business.ucp.capabilities[cap]=[{version:UCP_VERSION}];
  const engine=(f.service as unknown as {client:PapClient}).client;
  await engine.resolvePapCompany('shop.example');
  const {operationRef}=await read();
  const send=(expectedAskBinding?:string)=>sdk.request({operationRef,idempotencyKey,expectedAskBinding,body:{query:'Material?'}});
  // Refreshing a profile alone must not select an arbitrary active session.
  assert.equal((await read()).askBinding,undefined);
  assert(!(await send()).ok);
  value(await sdk.connect('shop.example'));
  const current=await read();
  assert.ok(current.askBinding);
  assert.equal(value(await send(current.askBinding)).status,200);
  if(anonymous)value(await f.manager.manage({action:'session/connect',companyRef:company.companyRef,mode:'anonymous'}));
  value(await f.manager.manage({action:'session/disconnect',sessionRef:session.sessionRef}));
  if(!anonymous){
    value(await f.manager.manage({action:'session/connect',companyRef:company.companyRef}));
    value(await sdk.connect('shop.example'));
  }
  const pending=await read();
  assert.equal(pending.enabled,false);
  assert.equal(pending.unavailableReason,'operation_reauthorization_required');
  assert.equal(pending.askBinding,undefined);
  assert(!(await send(current.askBinding)).ok);
  assert(!(await send()).ok);
  assert.equal(transport.calls.filter(c=>c.url===path).length,1);
});
