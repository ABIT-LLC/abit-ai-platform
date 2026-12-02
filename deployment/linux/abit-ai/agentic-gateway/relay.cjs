'use strict';
// Installed only by the reviewed relay release. No browser/account mutation.
const w = require('./wire.cjs');
const route = require('./route_v2.cjs');
const DEFAULT_CORE = 'http://127.0.0.1:8888';
const CONTROL_FILE = '/srv/abit-dev-linux/abit-ai/config/erp-assignment/control-token';
const V2_CONTROL_FILE = '/srv/abit-dev-linux/abit-ai/config/erp-assignment/owner-route-control-token-v2';
const SCOPE_KEYS = ['owner','account_id','dot_id','project_id','task_id','role','agent_id','erp_user','repository','environment','tool_scopes','work_packet_digest','invocation_id','run_id','job_id'];
const PROOF_KEYS = ['protocol_version','scope','scope_digest','enforced','read_only','default_deny','enforcement_mode','enforcement_boundary','excluded_surfaces','gateway_session_id','enforced_tool_scopes','external_write_allowlist','proof_id','issued_at','expires_at'];
function scope(value) {
  w.exact(value, SCOPE_KEYS);
  if (SCOPE_KEYS.filter(x => x !== 'tool_scopes').some(x => typeof value[x] !== 'string') || !w.HASH.test(value.account_id) || !w.HASH.test(value.work_packet_digest) || !/^aibit_[a-f0-9]{48}$/.test(value.job_id) || !Array.isArray(value.tool_scopes) || value.tool_scopes.some(x => typeof x !== 'string')) throw w.fail();
  return value;
}
function proof(value, expected, fresh) {
  w.exact(value, PROOF_KEYS);const now = Math.floor(Date.now() / 1000);
  if (value.protocol_version !== 1 || w.canonical(value.scope) !== w.canonical(expected) || value.scope_digest !== w.digest(expected) || value.enforced !== true || value.read_only !== true || value.default_deny !== true || value.enforcement_mode !== w.MODE || value.enforcement_boundary !== w.BOUNDARY || w.canonical(value.excluded_surfaces) !== w.canonical(w.EXCLUDED) || !w.ID.test(value.gateway_session_id) || !w.ID.test(value.proof_id) || w.canonical(value.enforced_tool_scopes) !== w.canonical(expected.tool_scopes) || !Array.isArray(value.external_write_allowlist) || new Set(value.external_write_allowlist).size !== value.external_write_allowlist.length || value.external_write_allowlist.some(x => !expected.tool_scopes.includes(x)) || !Number.isSafeInteger(value.issued_at) || !Number.isSafeInteger(value.expires_at) || value.issued_at > now + 5 || value.expires_at <= value.issued_at || value.expires_at > value.issued_at + 60 || (fresh && (value.issued_at < now - 5 || value.expires_at <= now))) throw w.fail('Gateway scope proof does not authorize this original job');
}
function binding(body, fresh = true) {
  const value = body.governance_scope;
  w.exact(value, ['protocol_version','scope','preflight_proof','submission_proof']);
  const s = scope(value.scope);
  if (value.protocol_version !== 1 || body.owner !== s.owner || body.account_id !== s.account_id || body.job_id !== s.job_id) throw w.fail();
  proof(value.preflight_proof, s, false);proof(value.submission_proof, s, fresh);
  if (value.preflight_proof.gateway_session_id !== value.submission_proof.gateway_session_id || value.submission_proof.issued_at < value.preflight_proof.issued_at) throw w.fail();
  return value;
}
function expectedReceipt(value) {
  const s = value.scope, p = value.submission_proof;
  return { protocol_version:1, owner:s.owner, account_id:s.account_id, job_id:s.job_id,
    invocation_id:s.invocation_id, run_id:s.run_id, work_packet_digest:s.work_packet_digest,
    scope_digest:w.digest(s), preflight_proof_sha256:w.digest(value.preflight_proof),
    submission_proof_sha256:w.digest(p), proof_id:p.proof_id, gateway_session_id:p.gateway_session_id,
    enforcement_mode:w.MODE, enforcement_boundary:w.BOUNDARY, excluded_surfaces:w.EXCLUDED, accepted:true };
}
function checkedReceipt(result, value) {
  if (!w.object(result) || !w.HASH.test(result.receipt_hmac_sha256)) throw w.fail('Gateway signed receipt is missing');
  const { receipt_hmac_sha256, ...unsigned } = result;
  if (w.canonical(unsigned) !== w.canonical(expectedReceipt(value))) throw w.fail('Gateway receipt belongs to another job, packet or session');
  // Relay has no edge key. Core checks the MAC again before saving or
  // recovering this receipt; Relay only passes through the exact signed shape.
  return result;
}
function toolContext(message, receipt, routeBinding = null) {
  if (typeof message !== 'string' || !message.trim() || !w.ID.test(receipt.gateway_session_id)) throw w.fail();
  const text = message + '\n\nServer-admitted governed tool context:\n' +
    'Use the existing ABIT-DEV-LINUX tool agentic_governance_action for governed operations. ' +
    'Supply session_id=' + receipt.gateway_session_id + '. Keep a stable call_id for each logical operation; ' +
    'repeating an uncertain operation requires its SAME call_id. Begin with operation=context.read, arguments={}. ' +
    'This is a short-lived job capability, not ERP or account credentials. The server validates role, packet, lease, ' +
    'resources and approvals on each call. Unsupported actions fail closed. Owner account plugins are outside this gateway attestation.' +
    (routeBinding ? ' For this owner route, supply route_binding=' + w.canonical(routeBinding) + ' with every governed tool call.' : '');
  if (text.length > 160000) throw w.fail('Governed tool context exceeds the existing relay prompt bound');
  return text;
}
function bindingV2(body, routeConfig, fresh = true) {
  if (!routeConfig) throw w.fail('Pinned v2 Relay owner route is unavailable');
  const value=body.governance_scope;
  w.exact(value,['protocol_version','scope','preflight_proof','submission_proof','preflight_offer','submission_offer']);
  if (value.protocol_version!==2) throw w.fail('Exact v2 owner route envelope required');
  const inner={protocol_version:1,scope:value.scope,
    preflight_proof:value.preflight_proof,submission_proof:value.submission_proof};
  binding({owner:body.owner,account_id:body.account_id,job_id:body.job_id,governance_scope:inner},fresh);
  const fixed={owner:routeConfig.owner,connectionHash:routeConfig.connectionHash,
    targetId:routeConfig.targetId,publicKeyRawHex:routeConfig.publicKeyRawHex};
  const first=route.verifyOffer(value.preflight_offer,{...fixed,proof:value.preflight_proof,fresh:false});
  const last=route.verifyOffer(value.submission_offer,{...fixed,proof:value.submission_proof,fresh});
  for(const key of ['owner','connection_hash','target_id','route_epoch','session_id','scope_digest','key_sha256'])
    if(first[key]!==last[key]) throw w.fail('Original owner route changed between proofs');
  return {value,inner,offer:last};
}
function checkedReceiptV2(response, verified, routeConfig) {
  w.exact(response,['protocol_version','admission_receipt']);
  if(response.protocol_version!==2) throw w.fail('Exact v2 admission response required');
  const accepted=response.admission_receipt;
  if(!w.object(accepted)) throw w.fail('Original v2 admission receipt is missing');
  const {route_binding:routeBinding,...legacy}=accepted;
  checkedReceipt(legacy,verified.inner);
  route.verifyBinding(routeBinding,{owner:routeConfig.owner,
    connectionHash:routeConfig.connectionHash,targetId:routeConfig.targetId,
    sessionId:verified.offer.session_id,scopeDigest:w.digest(verified.inner.scope),
    admissionDigest:w.digest(verified.inner),routeEpoch:verified.offer.route_epoch,
    publicKeyRawHex:routeConfig.publicKeyRawHex});
  return accepted;
}
function createGatewayAdapter({ coreUrl = DEFAULT_CORE, tokenFile = CONTROL_FILE,
                                fetchImpl = fetch, routeV2 = null } = {}) {
  const config=routeV2===null?null:route.relayRoute(routeV2);
  const base = w.localBase(config?config.coreUrl:coreUrl);
  const request = (path, body) => w.post(base, path, body,
    { 'X-ABIT-ERP-Control':w.secretFile(config?V2_CONTROL_FILE:tokenFile) }, { fetchImpl,timeoutMs:30000 });
  return {
    prepare(body) {
      if(config){
        const verified=bindingV2(body,config);
        return {payload:{...body,message:toolContext(body.message,expectedReceipt(verified.inner))}};
      }
      const value = binding(body);const receipt = expectedReceipt(value);
      return { payload:{ ...body, message:toolContext(body.message, receipt) } };
    },
    async proof(body, configured = {}) {
      w.exact(body, ['protocol_version','scope','scope_digest']);scope(body.scope);
      if (body.protocol_version !== (config?2:1) || body.scope_digest !== w.digest(body.scope)) throw w.fail();
      if (configured.owner && body.scope.owner !== configured.owner) throw w.fail();
      if (configured.dotId && body.scope.dot_id !== configured.dotId) throw w.fail();
      if(config){
        if(body.scope.owner!==config.owner) throw w.fail('Proof owner differs from pinned route');
        const result=await request('v2/proof',body);
        w.exact(result,['protocol_version','proof','route_offer']);
        if(result.protocol_version!==2) throw w.fail('Exact v2 proof response required');
        proof(result.proof,body.scope,true);
        route.verifyOffer(result.route_offer,{owner:config.owner,connectionHash:config.connectionHash,
          targetId:config.targetId,publicKeyRawHex:config.publicKeyRawHex,proof:result.proof});
        return result;
      }
      const result = await request('proof', body);proof(result, body.scope, true);return result;
    },
    async admit(body) {
      if(config){
        const verified=bindingV2(body,config,false);
        if(verified.inner.submission_proof.expires_at<=Math.floor(Date.now()/1000))
          throw w.fail('Original gateway admission proof expired before Send');
        const receipt=checkedReceiptV2(await request('v2/admit',verified.value),verified,config);
        return {payload:{...body,message:toolContext(body.message,receipt,receipt.route_binding)},receipt};
      }
      const value = binding(body, false);
      if (value.submission_proof.expires_at <= Math.floor(Date.now()/1000)) throw w.fail('Original gateway admission proof expired before Send');
      const receipt = checkedReceipt(await request('admit', value), value);
      return { payload:{ ...body, message:toolContext(body.message, receipt) }, receipt };
    },
    async observe(body) {
      if(config){
        const verified=bindingV2(body,config,false);
        const receipt=checkedReceiptV2(await request('v2/receipt',verified.value),verified,config);
        return {payload:{...body,message:toolContext(body.message,receipt,receipt.route_binding)},receipt};
      }
      const value = binding(body, false);const receipt = checkedReceipt(await request('receipt', value), value);
      return { payload:{ ...body, message:toolContext(body.message, receipt) }, receipt };
    },
  };
}
module.exports = { createGatewayAdapter, expectedReceipt, binding, bindingV2, checkedReceiptV2, toolContext };
