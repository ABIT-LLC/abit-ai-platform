'use strict';
// Synthetic composer only. No browser, provider or production session.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const path=require('node:path');
const {refreshAdmittedPrompt}=require(path.resolve(__dirname,'../deployment/linux/abit-ai/agentic-gateway/send_boundary_v2.cjs'));
const URL='https://chatgpt.com/g/project-1/c/conversation-1';
const opts=(session,lifecycle,state=()=>({text:'original + signed-binding',url:URL}))=>({
  session,lifecycle,original:'original',expressionFor:text=>'compose:'+text,
  previousProjectId:'project-1',previousConversationId:'conversation-1',
  parseProjectId:value=>value.match(/\/g\/(project-\d+)/)?.[1]||null,
  parseConversationId:value=>value.match(/\/c\/(conversation-\d+)/)?.[1]||null,
  submissionState:state,sleep:async()=>{},
});
test('admission refreshes exact signed prompt before caller can Send',async()=>{
  let evaluations=[];
  const session={location:async()=>URL,evaluate:async expr=>{evaluations.push(expr);return {ok:true}}};
  const value=await refreshAdmittedPrompt(opts(session,{sending:async()=> 'original + signed-binding'}));
  assert.equal(value,'original + signed-binding');
  assert.deepEqual(evaluations,['compose:original + signed-binding']);
});
test('missing or changed composer readback fails closed before Send',async()=>{
  let evaluations=0;
  const session={location:async()=>URL,evaluate:async()=>{evaluations++;return {ok:true}}};
  await assert.rejects(refreshAdmittedPrompt(opts(session,{sending:async()=> 'original + signed-binding'},async()=>({text:'original',url:URL}))));
  assert.equal(evaluations,1);
});
test('conversation switch, failed composer and empty admission all fail before Send',async()=>{
  const session={location:async()=>URL.replace('conversation-1','conversation-2'),evaluate:async()=>({ok:true})};
  await assert.rejects(refreshAdmittedPrompt(opts(session,{sending:async()=> 'original + signed-binding'})));
  await assert.rejects(refreshAdmittedPrompt(opts({...session,location:async()=>URL,evaluate:async()=>({ok:false})},{sending:async()=> 'original + signed-binding'})));
  await assert.rejects(refreshAdmittedPrompt(opts(session,{sending:async()=> ''})));
});
test('legacy unchanged admission adds no composer mutation',async()=>{
  let calls=0;
  const session={location:async()=>URL,evaluate:async()=>{calls++;return {ok:true}}};
  assert.equal(await refreshAdmittedPrompt(opts(session,{sending:async()=>undefined})),'original');
  assert.equal(calls,0);
});
