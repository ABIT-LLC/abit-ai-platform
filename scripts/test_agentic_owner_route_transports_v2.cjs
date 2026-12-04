'use strict';
// Offline synthetic owner routes. No live jobs, provider, ERP, or network.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {pathToFileURL}=require('node:url');
const root=path.resolve(__dirname,'../deployment/linux/abit-ai/agentic-gateway');
const w=require(path.join(root,'wire.cjs'));
const route=require(path.join(root,'route_v2.cjs'));
const {createGatewayAdapter,expectedReceipt}=require(path.join(root,'relay.cjs'));
const key=crypto.generateKeyPairSync('ed25519');
const rawPublic=key.publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('hex');
const keySha=w.sha256(Buffer.from(rawPublic,'hex'));
const OWNER='fixture-owner', TARGET='fixture-target', EPOCH=7;
const CLIENT='fixture-client', FAMILY='fixture-family';
const HASH=w.digest([CLIENT,FAMILY]);
const SECOND_HASH=w.digest(['other-client','other-family']);
const CONTROL='fixture-control-secret-00000000000000000001';
const LEGACY_CONTROL='fixture-legacy-control-secret-00000000000001';
const EDGE='fixture-target-secret-000000000000000000001';
const domain={offer:'abit-orch21-owner-route-proof-v2\n',binding:'abit-orch21-owner-route-admission-v2\n'};
function sign(label,payload){return {[label]:payload,signature_ed25519:crypto.sign(null,Buffer.from(domain[label]+w.canonical(payload)),key.privateKey).toString('hex')};}
function sample(issuedAt=Math.floor(Date.now()/1000)){
  const scope={owner:OWNER,account_id:'a'.repeat(64),dot_id:'fixture-dot',project_id:'PROJ-TEST',task_id:'TASK-TEST',role:'developer',agent_id:'fixture-agent',erp_user:'fixture@example.invalid',repository:'https://example.invalid/repo',environment:'isolated',tool_scopes:['execute_development','read_project'],work_packet_digest:'b'.repeat(64),invocation_id:'fixture-invocation',run_id:'fixture-run',job_id:'aibit_'+'c'.repeat(48)};
  const now=issuedAt;
  const p={protocol_version:1,scope,scope_digest:w.digest(scope),enforced:true,read_only:true,default_deny:true,enforcement_mode:w.MODE,enforcement_boundary:w.BOUNDARY,excluded_surfaces:w.EXCLUDED,gateway_session_id:'agws_fixture_v2_session_0001',enforced_tool_scopes:scope.tool_scopes,external_write_allowlist:['execute_development'],proof_id:'fixture-proof-id-001',issued_at:now,expires_at:now+30};
  const q={...p,proof_id:'fixture-proof-id-002'};
  const offer=proof=>sign('offer',{protocol_version:2,owner:OWNER,connection_hash:HASH,target_id:TARGET,route_epoch:EPOCH,session_id:proof.gateway_session_id,scope_digest:proof.scope_digest,proof_digest:w.digest(proof),proof_id:proof.proof_id,issued_at:proof.issued_at,expires_at:proof.expires_at,key_sha256:keySha});
  const governance_scope={protocol_version:2,scope,preflight_proof:p,submission_proof:q,preflight_offer:offer(p),submission_offer:offer(q)};
  return {owner:OWNER,account_id:scope.account_id,job_id:scope.job_id,message:'Original synthetic task',governance_scope};
}
function inner(body){const v=body.governance_scope;return {protocol_version:1,scope:v.scope,preflight_proof:v.preflight_proof,submission_proof:v.submission_proof};}
function receipt(body){
  const v=inner(body), unsigned=expectedReceipt(v);
  const receipt_hmac_sha256=crypto.createHmac('sha256',EDGE).update('agov-admission-receipt-v2\n'+w.canonical(unsigned)).digest('hex');
  const binding=sign('binding',{protocol_version:2,owner:OWNER,connection_hash:HASH,target_id:TARGET,route_epoch:EPOCH,session_id:v.submission_proof.gateway_session_id,scope_digest:w.digest(v.scope),admission_digest:w.digest(v),issued_at:v.submission_proof.issued_at,key_sha256:keySha});
  return {...unsigned,receipt_hmac_sha256,route_binding:binding};
}
const files=fs.mkdtempSync(path.join(os.tmpdir(),'orch21-route-v2-'));
fs.chmodSync(files,0o700);
const controlPath=path.join(files,'control'),v2ControlPath=path.join(files,'control-v2'),edgePath=path.join(files,'target-edge');
fs.writeFileSync(controlPath,LEGACY_CONTROL,{mode:0o600});fs.writeFileSync(v2ControlPath,CONTROL,{mode:0o600});fs.writeFileSync(edgePath,EDGE,{mode:0o600});
const V2_CONTROL_FILE='/srv/abit-dev-linux/abit-ai/config/erp-assignment/owner-route-control-token-v2';
const originalSecretFile=w.secretFile;
w.secretFile=filename=>originalSecretFile(filename===V2_CONTROL_FILE?v2ControlPath:filename);
const relayConfig={owner:OWNER,connectionHash:HASH,targetId:TARGET,coreUrl:'http://127.0.0.1:32123',publicKeyRawHex:rawPublic};
const edgeConfig={connections:{[HASH]:OWNER},targets:{[TARGET]:{coreUrl:'http://127.0.0.1:32123',secretFile:edgePath,publicKeyRawHex:rawPublic}}};
const response=(data,headers={})=>new Response(JSON.stringify(data),{status:200,headers:{'content-type':'application/json',...headers}});
function relayFixture(body=sample(),mutate=null){
  let requests=[];const accepted=receipt(body);
  const fetchImpl=async(url,options)=>{
    assert.equal(options.headers['X-ABIT-ERP-Control'],CONTROL);
    requests.push({url,body:JSON.parse(options.body),control:options.headers['X-ABIT-ERP-Control']});
    const routePath=new URL(url).pathname.split('/gateway/')[1];
    let value;
    if(routePath==='v2/proof')value={protocol_version:2,proof:body.governance_scope.preflight_proof,route_offer:body.governance_scope.preflight_offer};
    else if(routePath==='v2/admit'||routePath==='v2/receipt')value={protocol_version:2,admission_receipt:accepted};
    else throw Error('wrong route');
    return response(mutate?mutate(value,routePath):value);
  };
  return {adapter:createGatewayAdapter({routeV2:relayConfig,tokenFile:controlPath,fetchImpl}),requests};
}
function edgeFixture({mutateResponse=null,mutateMac=null,state='completed'}={}){
  let requests=[],work=0,seen=new Map();
  const fetchImpl=async(url,options)=>{
    const body=JSON.parse(options.body),stamp=options.headers['X-ABIT-Gateway-Time'];
    requests.push({url,body});
    const expected=crypto.createHmac('sha256',EDGE).update(stamp+'\n'+w.canonical(body)).digest('hex');
    assert.equal(options.headers['X-ABIT-Gateway-Signature'],expected);
    const previous=seen.get(body.call_id);
    if(!previous){work++;seen.set(body.call_id,w.digest(body));}
    else assert.equal(previous,w.digest(body),'duplicate must keep exact request');
    const answer={call_id:body.call_id,state,result:{work},replayed:!!previous};
    const bytes=Buffer.from(mutateResponse?mutateResponse(answer):JSON.stringify(answer));
    let mac=crypto.createHmac('sha256',EDGE).update('agov-action-response-v2\n'+stamp+'\n'+w.canonical(body)+'\n').update(bytes).digest('hex');
    if(mutateMac)mac=mutateMac(mac,body,bytes,stamp);
    return new Response(bytes,{status:200,headers:{'content-type':'application/json','x-abit-gateway-response-signature':mac}});
  };
  const auth={clientId:CLIENT,family:FAMILY,scopes:['development'],expiresAt:Math.floor(Date.now()/1000)+300};
  const makeRpc=(binding=receipt(sample()).route_binding,changes={})=>({jsonrpc:'2.0',id:'rpc-0001',method:'tools/call',params:{name:'agentic_governance_action',arguments:{session_id:'agws_fixture_v2_session_0001',call_id:'fixture-call-id-0001',operation:'context.read',arguments:{},route_binding:binding,...changes},_meta:{'openai/session':'fixture-client-session-001'}}});
  return {fetchImpl,requests,auth,makeRpc,get work(){return work}};
}
function denied(reply){return reply.result?.isError===true;}

test('Relay verifies signed proof, admission, recovery and exact digest',async()=>{
  const body=sample(),f=relayFixture(body);
  const p=await f.adapter.proof({protocol_version:2,scope:body.governance_scope.scope,scope_digest:w.digest(body.governance_scope.scope)},{owner:OWNER,dotId:'fixture-dot'});
  assert.equal(p.route_offer.offer.target_id,TARGET);
  const result=await f.adapter.admit(body);
  assert.equal(result.receipt.route_binding.binding.admission_digest,w.digest(inner(body)));
  assert.ok(result.payload.message.includes('route_binding='));
  const recovered=await f.adapter.observe(body);
  assert.deepEqual(recovered.receipt,result.receipt);
  assert.deepEqual(f.requests.map(x=>new URL(x.url).pathname.split('/gateway/')[1]),['v2/proof','v2/admit','v2/receipt']);
});
test('Relay recovers the one original v2 admission after acknowledgement loss without another admit',async()=>{
  const body=sample(),f=relayFixture(body,(value,routePath)=>{
    if(routePath==='v2/admit')throw Error('Synthetic lost admission acknowledgement');
    return value;
  });
  assert.equal(receipt(body).route_binding.binding.issued_at,body.governance_scope.submission_proof.issued_at);
  await assert.rejects(f.adapter.admit(body));
  const recovered=await f.adapter.observe(body);
  assert.deepEqual(recovered.receipt,receipt(body));
  assert.deepEqual(f.requests.map(x=>new URL(x.url).pathname.split('/gateway/')[1]),['v2/admit','v2/receipt']);
});
test('Relay can read an expired original v2 receipt but cannot readmit or accept missing/tampered receipts',async()=>{
  const body=sample(Math.floor(Date.now()/1000)-120),f=relayFixture(body);
  await assert.rejects(f.adapter.admit(body));
  assert.equal(f.requests.length,0);
  const observed=await f.adapter.observe(body);
  assert.deepEqual(observed.receipt,receipt(body));
  assert.equal(f.requests.length,1);
  for(const mutate of [
    value=>({...value,admission_receipt:null}),
    value=>({...value,admission_receipt:{...value.admission_receipt,route_binding:null}}),
    value=>({...value,admission_receipt:{...value.admission_receipt,work_packet_digest:'0'.repeat(64)}}),
    value=>({...value,admission_receipt:{...value.admission_receipt,route_binding:{...value.admission_receipt.route_binding,signature_ed25519:'0'.repeat(128)}}}),
  ]){
    const bad=relayFixture(body,(value,routePath)=>routePath==='v2/receipt'?mutate(value):value);
    await assert.rejects(bad.adapter.observe(body));
    assert.deepEqual(bad.requests.map(x=>new URL(x.url).pathname.split('/gateway/')[1]),['v2/receipt']);
  }
});
test('Relay rejects forged offer, changed owner, target, epoch and receipt before Send',async()=>{
  const body=sample();
  for(const bad of [
    v=>{v.preflight_offer.signature_ed25519='0'.repeat(128)},
    v=>{v.submission_offer.offer.owner='other-owner'},
    v=>{v.submission_offer.offer.target_id='other-target'},
    v=>{v.submission_offer.offer.route_epoch=8},
  ]){
    const copy=structuredClone(body),f=relayFixture(copy);bad(copy.governance_scope);
    await assert.rejects(f.adapter.admit(copy));assert.equal(f.requests.length,0);
  }
  for(const mutate of [
    r=>({...r,admission_receipt:{...r.admission_receipt,route_binding:null}}),
    r=>({...r,admission_receipt:{...r.admission_receipt,receipt_hmac_sha256:'0'.repeat(63)}}),
    r=>({...r,admission_receipt:{...r.admission_receipt,work_packet_digest:'0'.repeat(64)}}),
    r=>({...r,admission_receipt:{...r.admission_receipt,route_binding:{...r.admission_receipt.route_binding,signature_ed25519:'0'.repeat(128)}}}),
  ]){const f=relayFixture(body,mutate);await assert.rejects(f.adapter.admit(body));}
});
test('Edge verifies OAuth owner, Ed25519 target and session before any target call',async()=>{
  const f=edgeFixture();const {createGatewayEdge}=await import(pathToFileURL(path.join(root,'edge.mjs')));
  const edge=createGatewayEdge({routesV2:edgeConfig,fetchImpl:f.fetchImpl});
  const valid=f.makeRpc();
  assert.equal(denied(await edge(valid,f.auth)),false);assert.equal(f.requests.length,1);
  assert.equal(f.requests[0].url,'http://127.0.0.1:32123/api/v1/agentic/gateway/v2/call');
  const bad=[
    [f.makeRpc(undefined,{route_binding:null}),f.auth],
    [f.makeRpc(undefined,{session_id:'other-session-0001'}),f.auth],
    [f.makeRpc({...valid.params.arguments.route_binding,signature_ed25519:'0'.repeat(128)}),f.auth],
    [valid,{...f.auth,family:'different-family'}],
    [f.makeRpc(undefined,{route_binding:sign('binding',{...valid.params.arguments.route_binding.binding,target_id:'other-target'})}),f.auth],
  ];
  for(const [rpc,auth] of bad)assert.equal(denied(await edge(rpc,auth)),true);
  assert.equal(f.requests.length,1);
});
test('Edge verifies exact bounded reply bytes with target v2 key and suppresses duplicate work',async()=>{
  const f=edgeFixture();const {createGatewayEdge}=await import(pathToFileURL(path.join(root,'edge.mjs')));
  const edge=createGatewayEdge({routesV2:edgeConfig,fetchImpl:f.fetchImpl});
  const rpc=f.makeRpc();
  assert.equal(denied(await edge(rpc,f.auth)),false);
  const again=await edge(rpc,f.auth);assert.equal(denied(again),false);
  assert.equal(JSON.parse(again.result.content[0].text).replayed,true);assert.equal(f.work,1);
  const wrong=edgeFixture({mutateMac:()=>null});
  const wrongEdge=createGatewayEdge({routesV2:edgeConfig,fetchImpl:wrong.fetchImpl});
  assert.equal(denied(await wrongEdge(wrong.makeRpc(),wrong.auth)),true);
  const old=edgeFixture({mutateMac:(mac,body,bytes,stamp)=>crypto.createHmac('sha256',EDGE).update('agov-action-response-v1\n'+stamp+'\n'+w.canonical(body)+'\n').update(bytes).digest('hex')});
  const oldEdge=createGatewayEdge({routesV2:edgeConfig,fetchImpl:old.fetchImpl});
  assert.equal(denied(await oldEdge(old.makeRpc(),old.auth)),true);
  const changed=edgeFixture({mutateResponse:answer=>JSON.stringify({...answer,replayed:true})});
  const changedEdge=createGatewayEdge({routesV2:edgeConfig,fetchImpl:changed.fetchImpl});
  assert.equal(denied(await changedEdge(changed.makeRpc(),changed.auth)),false,'correct MAC over changed bytes is transport-valid');
  const tooLarge=edgeFixture({mutateResponse:()=>'{"padding":"'+'x'.repeat(w.MAX_BYTES)+'"}'});
  const largeEdge=createGatewayEdge({routesV2:edgeConfig,fetchImpl:tooLarge.fetchImpl});
  assert.equal(denied(await largeEdge(tooLarge.makeRpc(),tooLarge.auth)),true);
});
test('v2 never falls back to a v1 six-field call or a second target',async()=>{
  const f=edgeFixture();const {createGatewayEdge}=await import(pathToFileURL(path.join(root,'edge.mjs')));
  const edge=createGatewayEdge({routesV2:edgeConfig,fetchImpl:f.fetchImpl});
  const rpc=f.makeRpc();delete rpc.params.arguments.route_binding;
  assert.equal(denied(await edge(rpc,f.auth)),true);assert.equal(f.requests.length,0);
  assert.throws(()=>route.edgeRoutes({connections:{[HASH]:OWNER,[SECOND_HASH]:OWNER},targets:edgeConfig.targets}));
});
process.on('exit',()=>fs.rmSync(files,{recursive:true,force:true}));

test('uncertain v2 outcome preserves the original call and never auto-replays',async()=>{
  const f=edgeFixture({state:'uncertain'});const {createGatewayEdge}=await import(pathToFileURL(path.join(root,'edge.mjs')));
  const edge=createGatewayEdge({routesV2:edgeConfig,fetchImpl:f.fetchImpl});
  const rpc=f.makeRpc(),first=await edge(rpc,f.auth);
  assert.equal(denied(first),false);assert.equal(JSON.parse(first.result.content[0].text).state,'uncertain');
  assert.equal(f.requests.length,1);assert.equal(f.work,1);
  const second=await edge(rpc,f.auth);
  assert.equal(JSON.parse(second.result.content[0].text).replayed,true);
  assert.equal(f.requests.length,2);assert.equal(f.work,1);
});
test('v2 network ambiguity is uncertain and never classified as a safe new submission',async()=>{
  const body={connection_hash:HASH,client_session_hash:'d'.repeat(64),session_id:'agws_fixture_v2_session_0001',call_id:'fixture-call-id-0001',operation:'context.read',arguments:{},route_binding:receipt(sample()).route_binding};
  let attempts=0;
  await assert.rejects(w.post('http://127.0.0.1:32123','v2/call',body,{},
    {fetchImpl:async()=>{attempts++;throw Error('lost response')}}),error=>error.notSubmitted===false);
  assert.equal(attempts,1);
});
test('retired HTTP 410 on a v2 proof does not trigger a v1 fallback',async()=>{
  const body=sample(),seen=[];
  const adapter=createGatewayAdapter({routeV2:relayConfig,tokenFile:controlPath,fetchImpl:async url=>{
    seen.push(url);return new Response(JSON.stringify({detail:'retired'}),{status:410,headers:{'content-type':'application/json'}});
  }});
  await assert.rejects(adapter.proof({protocol_version:2,scope:body.governance_scope.scope,scope_digest:w.digest(body.governance_scope.scope)}));
  assert.equal(seen.length,1);assert.match(seen[0],/\/v2\/proof$/);
});
